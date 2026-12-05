import asyncio
import os
import random
import socket
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from tcp_stream_peer import stream_peer

from pytaps import tcp_metrics, transports


def test_xnu_delivery_prefix_and_impossible_counters(monkeypatch):
    monkeypatch.setattr(tcp_metrics, "sys", SimpleNamespace(platform="darwin"))
    data = bytearray(100)
    data[0] = 4  # TCPS_ESTABLISHED
    for offset, fmt, value in ((4, "I", 2), (48, "I", 16384), (52, "I", 0xfffffff0),
                               (64, "I", 8192), (76, "Q", 2**40),
                               (84, "Q", 100), (92, "Q", 4096)):
        struct.pack_into("=" + fmt, data, offset, value)
    sock = Mock()
    sock.getsockopt.return_value = data
    c = tcp_metrics.read_delivery_counters(sock)
    sock.getsockopt.assert_called_once_with(socket.IPPROTO_TCP, 0x200, 100)
    assert (c.flags, c.next_seq, c.transmitted, c.retransmitted, c.notsent) == (2, 0xfffffff0, 2**40, 100, 4096)
    data[0] = 5
    assert tcp_metrics.read_delivery_counters(sock) is None
    data[0] = 4
    sock.getsockopt.return_value = data[:-1]
    assert tcp_metrics.read_delivery_counters(sock) is None
    sock.getsockopt.return_value = data
    struct.pack_into("=Q", data, 92, 8193)
    assert tcp_metrics.read_delivery_counters(sock) is None
    sock.getsockopt.side_effect = OSError("no extended TCP_INFO")
    assert tcp_metrics.read_delivery_counters(sock) is None


@pytest.mark.parametrize("traffic,expected", [
    ("bulk", 128000), ("retransmissions", None), ("retransmissions_only", None),
    ("sequence_rewind", None), ("in_recovery", None),
    ("inflight_only", None), ("buffer_only", None), ("refilled", None), ("closed_window", None),
])
def test_only_unique_acks_with_continuous_backlog_qualify(traffic, expected):
    est = tcp_metrics.DarwinSendRateEstimator()
    rates = []
    for i in range(49):
        unique = 0 if traffic in {"buffer_only", "retransmissions_only"} else 1000 * i
        repeated = 2000 * i if traffic.startswith("retransmissions") else 0
        flight = unique if traffic == "inflight_only" else 0
        # A nonempty queue at *both* polls isn't proof it stayed nonempty.
        queued = 500 if traffic == "refilled" else 10_000 + i
        # Cross the 32-bit sequence wrap even in the clean positive case.
        seq = (0xfffff000 + (-unique if traffic == "sequence_rewind" else unique)) & 0xffffffff
        c = tcp_metrics.DarwinDeliveryCounters(int(traffic == "in_recovery"),
                                               0 if traffic == "closed_window" else 1_000_000,
                                               seq, queued + flight, unique + repeated, repeated, flight)
        rate = est.observe("path", c, i / 16)
        if rate is not None:
            rates.append(rate)
    assert rates == ([] if expected is None else [expected] * 5)


async def drained(sock):
    async with asyncio.timeout(5):
        while True:
            counters = tcp_metrics.read_delivery_counters(sock)
            assert counters is not None
            if not counters.buffered:
                return counters
            await asyncio.sleep(.02)


async def sparse(conn, reader):
    block = b"s" * 65536  # large enough to arm the real sampler
    for _ in range(6):
        await conn.send(block)
        assert await asyncio.wait_for(reader.readexactly(len(block)), 5) == block
        await asyncio.sleep(.25)
    metrics = conn.connection_context.get_performance_metrics()
    assert metrics["sendThroughputSamples"] == 0 and metrics["maxSendThroughputBps"] is None
    return len(block) * 6


@pytest.mark.asyncio
@pytest.mark.skipif(tcp_metrics.sys.platform != "darwin", reason="requires XNU")
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
async def test_live_app_limited_sender_does_not_publish_a_peak(tls):
    async with stream_peer("Unlimited", tls) as (members, peers):
        conn, = members
        reader = await peers.get()
        sock = conn.transports[0]._transport_socket()
        before = await drained(sock)
        size = await sparse(conn, reader)
        after = await drained(sock)
        assert (after.next_seq - before.next_seq) & 0xffffffff >= size


def gate(port, drop):
    subprocess.run(["sh", str(Path(__file__).parent / "interop" / "darwin_tcp_receive.sh"),
                    "--loss", str(port), "on" if drop else "off"], check=True)


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_DARWIN_SEND_PORTS"), reason="requires disposable shaped Darwin VM")
@pytest.mark.parametrize("loss", [False, True], ids=["clear", "loss"])
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
async def test_darwin_shaped_send(tls, loss, monkeypatch):
    for port, link in zip(map(int, os.environ["PYTAPS_DARWIN_SEND_PORTS"].split(",")), (4_000_000, 12_000_000), strict=True):
        # An autotuned multi-MiB receive window otherwise lets XNU hand
        # the *entire* send buffer to dummynet: in flight isn't unsent.
        async with stream_peer("Unlimited", tls, port=port, recvbuf=128 * 1024) as (members, peers):
            conn, = members
            reader = await peers.get()
            sock = conn.transports[0]._transport_socket()
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
            await sparse(conn, reader)
            before = await drained(sock)
            block = random.Random(42).randbytes(65536)
            blocks = link * 8 // (8 * len(block))
            polls = []

            def trace(probed):
                counters = tcp_metrics.read_delivery_counters(probed)
                if probed.fileno() == sock.fileno() and counters is not None:
                    polls.append(counters)
                return counters

            monkeypatch.setattr(transports, "read_delivery_counters", trace)

            async def consume():
                loop = asyncio.get_running_loop()
                peak = 0
                for i in range(blocks):
                    assert await asyncio.wait_for(reader.readexactly(len(block)), 12) == block
                    now = loop.time()
                    if not i:
                        first = start = now
                        start_block = i
                    elif now - start >= 1:
                        peak = max(peak, (i - start_block) * len(block) * 8 / (now - start))
                        start, start_block = now, i
                return (blocks - 1) * len(block) * 8 / (now - first), peak

            if loss:
                gate(port, True)
            try:
                for _ in range(blocks):
                    await conn.send(block)
                if loss:
                    # Longer than two estimator windows, after the handshake.
                    with pytest.raises(TimeoutError):
                        await asyncio.wait_for(reader.read(1), 1.25)
                    blocked = tcp_metrics.read_delivery_counters(sock)
                    print(f"Darwin TCP send: blocked protocol={conn.protocol} link={link} "
                          f"unsent={blocked.notsent} peer_bytes=0 "
                          f"retransmitted={blocked.retransmitted - before.retransmitted}")
                    assert blocked.notsent > 0 and blocked.retransmitted > before.retransmitted, blocked
                    assert not conn.connection_context.get_performance_metrics()["sendThroughputSamples"]
            finally:
                if loss:
                    gate(port, False)
            peer, peer_peak = await consume()
            after = await drained(sock)
            # At both drained endpoints SND.NXT == SND.MAX == SND.UNA.
            delivered = (after.next_seq - before.next_seq) & 0xffffffff
            size = blocks * len(block)
            if tls:
                assert size < delivered < 1.01 * size  # TCP counts TLS records
            else:
                assert delivered == size
            metrics = conn.connection_context.get_performance_metrics(sock.getsockname(), sock.getpeername(),
                                                                      conn.protocol, network_id=conn._performance_network_id())
            peak, samples = metrics["maxSendThroughputBps"], metrics["sendThroughputSamples"]
            print(f"Darwin TCP send: protocol={conn.protocol} loss={loss} link={link} "
                  f"peer={peer:.0f} peer_peak={peer_peak:.0f} peak={peak} samples={samples} plaintext={size} acked={delivered} "
                  f"retransmitted={after.retransmitted - before.retransmitted}")
            if samples < 2:
                pairs = list(zip(polls, polls[1:]))
                print(f"Darwin TCP send: polls={len(polls)} empty={sum(not c.notsent for c in polls)} "
                      f"recovery={sum(bool(c.flags & 1) for c in polls)} "
                      f"possible_drain={sum(((b.next_seq-a.next_seq) & 0xffffffff) >= a.notsent for a,b in pairs)} "
                      f"sequence_mismatch={sum(((b.next_seq-a.next_seq) & 0xffffffff) != b.transmitted-a.transmitted for a,b in pairs)}")
            assert samples >= 2
            assert 0 < peer <= 1.15 * link and 0 < peer_peak <= 1.15 * link
            if not loss:
                assert peer >= .85 * link
            # Recovery windows aren't eligible; the fastest peer second
            # can precede qualification. Still bound any reported peak by it.
            assert .85 * (peer if loss else peer_peak) <= peak <= 1.15 * peer_peak
