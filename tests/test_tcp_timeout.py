"""RFC 9622 Section 8.1.3: interrupt real TCP delivery, not asyncio writes."""
import asyncio
import math
import os
import re
import socket
import struct
import subprocess
import sys
from contextlib import contextmanager, nullcontext

import pytest
from tcp_stream_peer import stream_peer
from test_partial_stream_sends import check_outcomes, observe
from test_quic_integration import _wait_until

import pytaps as taps
from pytaps.tcp_metrics import read_delivery_counters


pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.skipif(sys.platform not in {"linux", "darwin"}, reason="needs native TCP counters"),
]


@contextmanager
def suppress_acknowledgments(sock):
    """The established peer reads but sends no application data in this interval."""
    host, port = sock.getsockname()[:2]
    assert host in {"127.0.0.1", "::1"}
    if sys.platform == "linux":
        # Never change traffic control in the host network namespace.
        if os.readlink("/proc/self/ns/net") != os.environ["PYTAPS_TCP_ACK_LOSS"]:
            pytest.fail("ACK loss requires tests/interop/linux_tcp_timeout.sh")
        protocol = "ipv6" if ":" in host else "ip"
        rule = ["dev", "lo", "ingress", "protocol", protocol, "pref", "10"]
        tc = ["sudo", "-n", "tc"]
        subprocess.run([*tc, "filter", "add", *rule, "flower", "ip_proto", "tcp",
                        "dst_ip", host, "dst_port", str(port), "action", "drop"], check=True)
        try:
            yield
            stats = subprocess.check_output([*tc, "-s", "filter", "show", *rule], text=True)
            assert re.search(r"dropped [1-9][0-9]*", stats), stats
        finally:
            subprocess.run([*tc, "filter", "del", *rule], check=True)
    else:
        # Only the disposable macOS runner can install a loopback loss rule.
        script = ["sh", "tests/interop/darwin_tcp_timeout.sh"]
        subprocess.run([*script, "drop", host, str(port)], check=True)
        try:
            yield
        finally:
            subprocess.run([*script, "restore"], check=True)


def stall_observed(sock, loss):
    if sys.platform == "darwin":
        counters = read_delivery_counters(sock)
        if counters is None:
            return False
        if loss:
            return counters.retransmitted > 0 and counters.inflight > 0
        return counters.window == 0 and counters.notsent > 0
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    # linux/tcp.h: unacked, total_retrans, notsent_bytes, snd_wnd.
    unacked, retrans, unsent, window = struct.unpack_from("=24xI72xI40xI80xI", info)
    return (retrans > 0 and unacked > 0) if loss else (window == 0 and unsent > 0)


async def round_trip(conn, peer):
    reader, writer = peer
    await conn.send(b"ping")
    assert await reader.readexactly(4) == b"ping"
    writer.write(b"pong")
    assert (await conn.receive(4, 4, timeout=3)).data == b"pong"


def check_native_timeout(conn, seconds):
    sock = conn.transports[0]._transport_socket()
    if sys.platform == "darwin":
        option, scale = 0x80, 1
    else:
        option, scale = socket.TCP_USER_TIMEOUT, 1000
    expected = 0 if seconds == "Disabled" else math.ceil(seconds * scale)
    assert sock.getsockopt(socket.IPPROTO_TCP, option) == expected


@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
async def test_idle_socket_and_local_rate_wait_do_not_expire(tls):
    async with stream_peer(32, tls, duplex=True, conn_timeout=0.25) as ([conn], peers):
        reader, writer = await peers.get()
        check_native_timeout(conn, 0.25)
        await asyncio.sleep(1.1)
        await conn.send(b"abcdefgh")
        # A local rate wait lasts longer than the requested delivery timeout.
        assert await asyncio.wait_for(reader.readexactly(8), 3) == b"abcdefgh"
        await asyncio.sleep(0.35)
        assert conn.last_error is None and conn.transports[0]._persist_timer is None
        conn.default_property("connTimeout")
        check_native_timeout(conn, "Disabled")
        writer.transport.abort()


async def fill_darwin_window(conn, writer):
    # A bulk write on lo0 can leave a nonzero, sub-MSS window indefinitely.
    # Measure the record overhead so the final write fills the exact remainder.
    writer.transport.pause_reading()
    sock = conn.transports[0]._transport_socket()
    total = overhead = 0
    async with asyncio.timeout(5):
        while True:
            before = read_delivery_counters(sock)
            if not before.window:
                return total
            if before.buffered:
                await asyncio.sleep(0.005)
                continue
            size = min(14000, before.window - overhead)
            assert size > 0
            await conn.send(bytes(size))
            await _wait_until(lambda: not conn.transports[0]._send_tasks)
            after = read_delivery_counters(sock)
            if not total:
                overhead = ((after.next_seq - before.next_seq) % (1 << 32)) - size
                assert 0 <= overhead <= 128
            total += size


@pytest.mark.parametrize("host", ["127.0.0.1", "::1"], ids=["ipv4", "ipv6"])
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
@pytest.mark.parametrize("loss", [False, True], ids=["zero-window", "ack-loss"])
@pytest.mark.parametrize("action", ["expire", "recover", "shorten", "extend", "disable"])
async def test_delivery_stall(host, tls, loss, action):
    if loss and not os.getenv("PYTAPS_TCP_ACK_LOSS"):
        pytest.skip("ACK loss requires the isolated TCP timeout runner")
    initial = {"shorten": 12, "recover": 5}.get(action, 1)
    async with asyncio.timeout(22), stream_peer(
        "Unlimited", tls, duplex=True, host=host, conn_timeout=initial,
    ) as (members, peers):
        primary, = members
        first = await peers.get()
        clone = await primary.clone()
        members.append(clone)
        await clone.wait_ready(timeout=3)
        second = await peers.get()
        # Both the original and the clone must survive the other's failure.
        if action == "shorten":
            primary, clone, first, second = clone, primary, second, first
        reader, writer = first
        await round_trip(primary, first)
        await round_trip(clone, second)
        assert primary.connection_group is clone.connection_group
        assert clone.get_property("connTimeout") == initial
        for member in members:
            check_native_timeout(member, initial)
        tx = primary.transports[0]
        sock = tx._transport_socket()
        assert sock.getsockname()[0] == host
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
        tx.transport.set_write_buffer_limits(high=16384)
        prefix = 0
        if not loss and sys.platform == "darwin":
            prefix = await fill_darwin_window(primary, writer)
        results = observe(primary)
        errors = []

        async def failed(error, conn):
            errors.append((error, conn))

        primary.on_connection_error(failed)
        payload = b"sent" if loss else bytes(range(256)) * 16384
        pending = asyncio.create_task(primary.receive(1, 1))
        try:
            with suppress_acknowledgments(sock) if loss else nullcontext():
                start = asyncio.get_running_loop().time()
                mid = await primary.send(payload)
                if loss:
                    assert await reader.readexactly(len(payload)) == payload
                else:
                    await _wait_until(lambda: tx._write_paused)
                    queued = await primary.send(b"tail")
                await _wait_until(lambda: stall_observed(sock, loss))
                await round_trip(clone, second)
                changed = {"shorten": 1, "extend": 8, "disable": "Disabled"}.get(action)
                if changed is not None:
                    clone.set_property("connTimeout", changed)
                    assert primary.get_property("connTimeout") == changed
                    for member in members:
                        check_native_timeout(member, changed)
                if action in ("expire", "shorten"):
                    await primary.wait_closed(timeout=6)
                    elapsed = asyncio.get_running_loop().time() - start
                    assert 0.8 <= elapsed < 7
                    assert isinstance(primary.last_error, TimeoutError)
                    with pytest.raises(TimeoutError) as failure:
                        await pending
                    assert failure.value is primary.last_error
                    expected = [("sent", mid)] if loss else [("send_error", mid), ("send_error", queued)]
                    await check_outcomes(primary, results, expected, after_setup=True)
                    if not loss:
                        partial = results[0][2]
                        assert isinstance(partial, taps.PartialSendError)
                        assert 0 < partial.bytes_sent < len(payload)
                        assert partial.__cause__ is results[1][2] is primary.last_error
                    await _wait_until(lambda: errors)
                    assert errors == [(primary.last_error, primary)]
                    assert [e["name"] for e in primary.get_event_history()
                            if e["name"] in ("connection_error", "closed")] == ["connection_error"]
                    clone.set_property("connTimeout", 3)
                    check_native_timeout(clone, 3)
                    await round_trip(clone, second)
                    print(f"TCP timeout: {host} {primary.protocol} {'loss' if loss else 'zero'} "
                          f"{action} elapsed={elapsed:.2f}s sibling=healthy")
                    return
                if action in ("extend", "disable"):
                    await asyncio.sleep(initial + 0.5)
                    assert stall_observed(sock, loss)
                assert primary.last_error is None and not pending.done()
            if not loss:
                if prefix:
                    writer.transport.resume_reading()
                    assert await reader.readexactly(prefix) == bytes(prefix)
                assert await reader.readexactly(len(payload)) == payload
                assert await reader.readexactly(4) == b"tail"
            writer.write(b"+")
            assert (await pending).data == b"+"
            expected = [("sent", mid)] if loss else [("sent", mid), ("sent", queued)]
            await check_outcomes(primary, results, expected, after_setup=True)
            await round_trip(primary, first)
            await round_trip(clone, second)
            assert not errors
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
            writer.transport.abort()
            second[1].transport.abort()
