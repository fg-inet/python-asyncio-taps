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

from pytaps import tcp_metrics


def test_xnu_delivery_prefix_and_impossible_counters(monkeypatch):
    monkeypatch.setattr(tcp_metrics, "sys", SimpleNamespace(platform="darwin"))
    data = bytearray(100)
    data[0] = 4  # TCPS_ESTABLISHED
    for offset, fmt, value in ((48, "I", 16384), (64, "I", 8192), (76, "Q", 2**40),
                               (84, "Q", 100), (92, "Q", 4096)):
        struct.pack_into("=" + fmt, data, offset, value)
    sock = Mock()
    sock.getsockopt.return_value = data
    c = tcp_metrics.read_delivery_counters(sock)
    sock.getsockopt.assert_called_once_with(socket.IPPROTO_TCP, 0x200, 100)
    assert (c.acked, c.notsent) == (2**40 - 100 - 4096, 4096)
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
    ("bulk", 128000), ("retransmissions", 128000), ("retransmissions_only", None),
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
        c = tcp_metrics.DarwinDeliveryCounters(0 if traffic == "closed_window" else 1_000_000,
                                               queued + flight, unique + repeated, repeated, flight)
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


@pytest.mark.asyncio
@pytest.mark.skipif(tcp_metrics.sys.platform != "darwin", reason="requires XNU")
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
async def test_live_app_limited_sender_does_not_publish_a_peak(tls):
    async with stream_peer("Unlimited", tls) as (members, peers):
        conn, = members
        reader = await peers.get()
        sock = conn.transports[0]._transport_socket()
        before = await drained(sock)
        block = b"s" * 65536  # large enough to arm the real sampler
        for _ in range(6):
            await conn.send(block)
            assert await reader.readexactly(len(block)) == block
            await asyncio.sleep(.25)
        after = await drained(sock)
        assert after.acked - before.acked >= len(block) * 6
        assert conn.connection_context.get_performance_metrics()["sendThroughputSamples"] == 0


def gate(port, drop):
    subprocess.run(["sh", str(Path(__file__).parent / "interop" / "darwin_tcp_receive.sh"),
                    "--loss", str(port), "on" if drop else "off"], check=True)


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_DARWIN_SEND_PORTS"), reason="requires disposable shaped Darwin VM")
@pytest.mark.parametrize("loss", [False, True], ids=["clear", "loss"])
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
async def test_darwin_shaped_send(tls, loss):
    for port, link in zip(map(int, os.environ["PYTAPS_DARWIN_SEND_PORTS"].split(",")), (4_000_000, 12_000_000), strict=True):
        async with stream_peer("Unlimited", tls, port=port) as (members, peers):
            conn, = members
            reader = await peers.get()
            sock = conn.transports[0]._transport_socket()
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 512 * 1024)
            before = await drained(sock)
            block = random.Random(42).randbytes(65536)
            blocks = link * 6 // (8 * len(block))

            async def consume():
                loop = asyncio.get_running_loop()
                for i in range(blocks):
                    assert await asyncio.wait_for(reader.readexactly(len(block)), 12) == block
                    if not i:
                        first = loop.time()
                return (blocks - 1) * len(block) * 8 / (loop.time() - first)

            if loss:
                gate(port, True)
            try:
                for _ in range(blocks):
                    await conn.send(block)
                if loss:
                    # Longer than two estimator windows, after the handshake.
                    await asyncio.sleep(1.25)
                    blocked = tcp_metrics.read_delivery_counters(sock)
                    print(f"Darwin TCP send: blocked protocol={conn.protocol} link={link} "
                          f"unsent={blocked.notsent} acked={blocked.acked - before.acked} "
                          f"retransmitted={blocked.retransmitted - before.retransmitted}")
                    assert blocked.notsent > 0 and blocked.retransmitted > before.retransmitted, blocked
                    assert blocked.acked == before.acked
                    assert not conn.connection_context.get_performance_metrics()["sendThroughputSamples"]
            finally:
                if loss:
                    gate(port, False)
            peer = await consume()
            after = await drained(sock)
            delivered = after.acked - before.acked
            size = blocks * len(block)
            if tls:
                assert size < delivered < 1.01 * size  # TCP counts TLS records
            else:
                assert delivered == size
            metrics = conn.connection_context.get_performance_metrics(sock.getsockname(), sock.getpeername(),
                                                                      conn.protocol, network_id=conn._performance_network_id())
            peak, samples = metrics["maxSendThroughputBps"], metrics["sendThroughputSamples"]
            print(f"Darwin TCP send: protocol={conn.protocol} loss={loss} link={link} "
                  f"peer={peer:.0f} peak={peak} samples={samples} plaintext={size} acked={delivered} "
                  f"retransmitted={after.retransmitted - before.retransmitted}")
            assert samples >= 2
            assert .6 * link <= peer <= 1.15 * link
            assert .85 * peer <= peak <= 1.15 * peer
