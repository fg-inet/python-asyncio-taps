"""RFC 9622 sections 9.1.3.9 and 9.1.3.10, against a raw UDP peer."""
import asyncio
import errno
import gc
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
from contextlib import AsyncExitStack, asynccontextmanager

import pytest

import pytaps as taps
from pytaps import udp


@asynccontextmanager
async def udp_pair(listen=False, family=socket.AF_INET):
    async with AsyncExitStack() as stack:
        host = "127.0.0.1" if family == socket.AF_INET else "::1"
        peer = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        peer.bind((host, 0))
        peer.setblocking(False)
        config = dict(transport_properties=taps.TransportProperties().unreliable_datagram().allow_unchecked_receive(),
                      security_parameters=taps.SecurityParameters.disabled())
        if listen:
            local = taps.LocalEndpoint().with_address(host).with_port(0).with_protocol("udp")
            listener = await taps.Preconnection(local_endpoint=local, **config).listen(timeout=3)
            stack.push_async_callback(listener.stop)
            peer.sendto(b"open", listener.handler.local_sockname)
            conn = await listener.accept(timeout=3)
            transport = listener.handler.transport
        else:
            remote = taps.RemoteEndpoint().with_address(host).with_port(peer.getsockname()[1])
            remote.with_protocol("udp")
            conn = await taps.Preconnection(remote_endpoint=remote, **config).initiate(timeout=3)
            transport = conn.transports[0].transport
        async def close():
            if not conn._is_terminal():
                await conn.close()
        stack.push_async_callback(close)
        assert conn.protocol == "udp"
        events = asyncio.Queue()

        async def sent(message, connection):
            events.put_nowait(("sent", message.message_id, None))

        async def failed(message, error, connection):
            events.put_nowait(("error", message.message_id, error))

        conn.on_sent(sent)
        conn.on_send_error(failed)
        yield conn, peer, transport.get_extra_info("socket"), events


async def submit(conn, events, data, msg_id, **properties):
    await conn.send(data, taps.MessageContext(message_id=msg_id, **properties))
    kind, received_id, reason = await asyncio.wait_for(events.get(), 3)
    assert received_id == msg_id
    return kind, reason


async def receive(peer):
    return await asyncio.wait_for(asyncio.get_running_loop().sock_recv(peer, 65535), 3)


@pytest.mark.asyncio
@pytest.mark.parametrize("listen", [False, True], ids=["initiator", "listener-peer"])
@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6], ids=["ipv4", "ipv6"])
async def test_capacity_override_marks_only_one_udp_datagram(listen, family):
    async with udp_pair(listen, family) as (conn, peer, sock, events):
        if family == socket.AF_INET:
            level, opt, rxopt = socket.IPPROTO_IP, socket.IP_TOS, getattr(socket, "IP_RECVTOS", None)
        else:
            level, opt, rxopt = socket.IPPROTO_IPV6, socket.IPV6_TCLASS, getattr(socket, "IPV6_RECVTCLASS", None)
        if rxopt is None or not hasattr(peer, "recvmsg"):
            pytest.skip("receiver cannot inspect traffic class")
        peer.setsockopt(level, rxopt, 1)
        conn.set_property("connCapacityProfile", "Capacity-Seeking")
        original = sock.getsockopt(level, opt)
        for i, (props, expected) in enumerate([
            ({}, 10), ({"capacity_profile": "Scavenger", "no_fragmentation": True}, 1),
            ({"capacity_profile": "Default"}, 0), ({}, 10),
        ], 1):
            assert await submit(conn, events, bytes([i]), i, **props) == ("sent", None)
            data, ancillary, _, _ = await asyncio.wait_for(asyncio.to_thread(
                _receive_class, peer
            ), 3)
            assert data == bytes([i])
            traffic_class, = [int.from_bytes(v, sys.byteorder) for lvl, kind, v in ancillary
                              if lvl == level and kind in (opt, rxopt)]
            assert traffic_class >> 2 == expected
            assert sock.getsockopt(level, opt) == original


def _receive_class(peer):
    peer.settimeout(2)
    return peer.recvmsg(1024, 256)


def force_ipv4_df_off(sock):
    opt = 28 if sys.platform == "darwin" else 10  # IP_DONTFRAG / IP_MTU_DISCOVER
    sock.setsockopt(socket.IPPROTO_IP, opt, 0)
    return opt


@pytest.mark.asyncio
@pytest.mark.parametrize("prop", ["no_fragmentation", "no_segmentation"])
async def test_oversized_udp_send_is_message_local(prop):
    async with udp_pair() as (conn, peer, sock, events):
        # Even on a 64K loopback, a framed/encoded message can exceed the
        # kernel limit after its application length has passed validation.
        large = "\u00e9" * 33000
        kind, reason = await submit(conn, events, large, 1, **{prop: True})
        assert kind == "error", reason
        assert (isinstance(reason, OSError) and reason.errno == errno.EMSGSIZE
                or "exceeds" in str(reason))
        assert await submit(conn, events, b"next", 2) == ("sent", None)
        assert await receive(peer) == b"next"
        assert conn.get_property("canSend") and events.empty()


@pytest.mark.asyncio
@pytest.mark.parametrize("listen", [False, True])
async def test_partial_udp_message_is_one_datagram_per_context(listen):
    async with udp_pair(listen) as (conn, peer, _, events):
        first, second = taps.MessageContext(), taps.MessageContext()
        mutable = bytearray(b"hel")
        conn.enqueue_message(mutable, first, end_of_message=False)
        mutable[:] = b"bad"
        await conn.send(b"a", second, end_of_message=False)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(receive(peer), 0.04)
        await conn.send(b"b", second)
        assert await receive(peer) == b"ab"
        await conn.send(b"lo", first)  # deferred prefix still needs a flush
        await conn.flush_messages()
        assert await receive(peer) == b"hello"
        expected = [first.message_id, second.message_id, second.message_id, first.message_id]
        assert [await asyncio.wait_for(events.get(), 2) for _ in expected] == [
            ("sent", msg_id, None) for msg_id in expected
        ]
        assert events.empty()


@pytest.mark.asyncio
async def test_parts_queued_before_udp_selection_are_sent_together():
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as peer:
        peer.bind(("::1", 0))
        peer.setblocking(False)
        remote = taps.RemoteEndpoint().with_address("::1").with_port(peer.getsockname()[1]).with_protocol("udp")
        conn = await taps.Preconnection(remote_endpoint=remote, security_parameters=taps.SecurityParameters.disabled(),
                                        transport_properties=taps.TransportProperties().unreliable_datagram()).initiate()
        try:
            assert conn.protocol is None
            ctx = taps.MessageContext()
            await conn.send(b"before", ctx, False)
            await conn.wait_ready(timeout=2)
            await conn.send(b"-after", ctx)
            assert await receive(peer) == b"before-after"
            assert [e["details"]["message_id"] for e in conn.get_event_history() if e["name"] == "sent"] == [
                ctx.message_id, ctx.message_id,
            ]
        finally:
            await conn.close()


@pytest.mark.asyncio
async def test_empty_partial_final_is_one_empty_udp_datagram():
    async with udp_pair() as (conn, peer, _, events):
        ctx = taps.MessageContext(final=True)
        await conn.send(b"", ctx, False)
        await conn.send(b"", ctx)
        assert await receive(peer) == b""
        for _ in range(2):
            assert await asyncio.wait_for(events.get(), 2) == ("sent", ctx.message_id, None)
        assert not conn.get_property("canSend") and events.empty()


@pytest.mark.asyncio
async def test_partial_datagram_oversize_poisons_only_that_message():
    async with udp_pair() as (conn, peer, _, events):
        context = taps.MessageContext(final=True)
        await conn.send(bytes(60000), context, end_of_message=False)
        await conn.send(bytes(6000), context, end_of_message=False)
        await conn.send(b"late suffix", context)
        for _ in range(3):
            kind, msg_id, error = await asyncio.wait_for(events.get(), 2)
            assert (kind, msg_id) == ("error", context.message_id)
            assert "sendMsgMaxLen" in str(error)
        assert await submit(conn, events, b"whole", 2) == ("sent", None)
        assert await receive(peer) == b"whole"
        assert conn.get_property("canSend") and events.empty()


@pytest.mark.asyncio
async def test_partial_datagram_expires_before_final_even_in_batch():
    async with udp_pair() as (conn, peer, _, events):
        async def expired(context, _):
            events.put_nowait(("expired", context.message_id, None))
        conn.on_expired(expired)
        ctx = taps.MessageContext(lifetime=0.03)
        conn.start_batch()
        for data in [b"a", b"b"]:
            await conn.send(data, ctx, end_of_message=False)
        for _ in range(2):
            assert await asyncio.wait_for(events.get(), 2) == ("expired", ctx.message_id, None)
        await conn.send(b"late", ctx)
        await conn.end_batch()
        assert await asyncio.wait_for(events.get(), 2) == ("expired", ctx.message_id, None)
        assert await submit(conn, events, b"next", 2) == ("sent", None)
        assert await receive(peer) == b"next" and events.empty()


@pytest.mark.asyncio
@pytest.mark.parametrize("limit, part", [("MAX_BYTES", b"x"), ("MAX_PARTS", b"")])
async def test_partial_datagram_limits_across_contexts(monkeypatch, limit, part):
    async with udp_pair() as (conn, peer, _, events):
        monkeypatch.setattr(conn._datagram_sends, limit, 2)
        a, b = taps.MessageContext(), taps.MessageContext()
        await conn.send(part, a, False)
        await conn.send(part, b, False)
        await conn.send(part, a, False)  # exceeds shared budget; B remains intact
        await conn.send(b"!", b)
        await conn.send(b"suffix", a)
        assert await receive(peer) == part + b"!"
        outcomes = [await asyncio.wait_for(events.get(), 2) for _ in range(5)]
        assert [kind for kind, _, _ in outcomes] == ["error", "sent", "error", "sent", "error"]
        assert all(isinstance(error, BufferError) for kind, _, error in outcomes if kind == "error")
        assert not conn._datagram_sends.bytes and not conn._datagram_sends.parts


@pytest.mark.asyncio
async def test_abandoned_partial_datagram_does_not_block_later_completions():
    async with udp_pair() as (conn, peer, _, events):
        ctx = taps.MessageContext()
        msg_id = await conn.send(b"abandoned", ctx, False)
        await conn.send(b"independent")
        del ctx
        gc.collect()
        kind, correlated_id, error = await asyncio.wait_for(events.get(), 2)
        assert (kind, correlated_id) == ("error", msg_id) and "abandoned" in str(error)
        assert await asyncio.wait_for(events.get(), 2) == ("sent", msg_id + 1, None)
        assert await receive(peer) == b"independent"
        assert not conn._datagram_sends.active and events.empty()


@pytest.mark.asyncio
async def test_partial_datagram_backend_error_completes_every_part(monkeypatch):
    async with udp_pair() as (conn, peer, _, events):
        writes = []

        async def fail(data, **kwargs):
            writes.append(data)
            raise OSError(errno.EMSGSIZE, "datagram too large for path")

        ctx = taps.MessageContext()
        with monkeypatch.context() as patch:
            patch.setattr(conn.transports[0], "_write_raw", fail)
            await conn.send(b"one", ctx, False)
            await conn.send(b"two", ctx)
            for _ in range(2):
                kind, msg_id, error = await asyncio.wait_for(events.get(), 2)
                assert (kind, msg_id, error.errno) == ("error", ctx.message_id, errno.EMSGSIZE)
        assert writes == [b"onetwo"]
        await conn.send(b"reused", ctx)
        assert await asyncio.wait_for(events.get(), 2) == ("sent", ctx.message_id, None)
        assert await receive(peer) == b"reused" and events.empty()


@pytest.mark.asyncio
@pytest.mark.parametrize("abort", [False, True], ids=["close", "abort"])
async def test_shutdown_discards_incomplete_datagram(abort):
    async with udp_pair() as (conn, peer, _, events):
        ctx = taps.MessageContext(lifetime=60)
        await conn.send(b"not", ctx, False)
        conn.enqueue_message(b"complete", ctx, False)
        if abort:
            conn.abort()
        else:
            await asyncio.wait_for(conn.close(), 2)
        for _ in range(2):
            kind, msg_id, _ = await asyncio.wait_for(events.get(), 2)
            assert (kind, msg_id) == ("error", ctx.message_id)
        with pytest.raises(BlockingIOError):
            peer.recv(100)
        assert not conn._datagram_sends.active and not conn._send_calls


@pytest.mark.asyncio
async def test_missing_df_control_fails_only_the_requested_send(monkeypatch):
    def unavailable(family):
        raise NotImplementedError("no DF control")

    monkeypatch.setattr(udp, "_df_option", unavailable)
    async with udp_pair() as (conn, peer, _, events):
        kind, reason = await submit(conn, events, b"must not arrive", 1, no_fragmentation=True)
        assert kind == "error" and isinstance(reason, NotImplementedError)
        assert await submit(conn, events, b"ordinary", 2) == ("sent", None)
        assert await receive(peer) == b"ordinary"
        assert events.empty()


@pytest.mark.asyncio
@pytest.mark.parametrize("prop", ["no_fragmentation", "no_segmentation"])
async def test_udp_message_one_byte_over_loopback_mtu(prop):
    if sys.platform == "darwin":
        mtu = int(re.search(r"\bmtu (\d+)", subprocess.check_output(
            ["/sbin/ifconfig", "lo0"], text=True
        )).group(1))
    elif sys.platform == "linux":
        import fcntl

        # unshare --net does not remount sysfs. Query lo in the socket's
        # namespace, independently of the UDP path MTU reported by PyTAPS.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            ifreq = fcntl.ioctl(probe, 0x8921, struct.pack("16s24x", b"lo"))  # SIOCGIFMTU
        mtu, = struct.unpack_from("i", ifreq, 16)
    else:
        pytest.skip("no loopback MTU fixture for this OS")
    if mtu >= 65535:
        if os.environ.get("PYTAPS_REQUIRE_UDP_CAPTURE") == "1":
            pytest.fail("wire-test namespace needs a loopback MTU below 65535")
        pytest.skip("loopback MTU fits every legal IPv4 UDP datagram")

    async with udp_pair() as (conn, peer, sock, events):
        opt = force_ipv4_df_off(sock)
        large = bytes(mtu - 28 + 1)
        if sys.platform == "linux":
            assert conn.get_property("singularTransmissionMsgMaxLen") == mtu - 28
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * mtu)
        assert await submit(conn, events, large, 1) == ("sent", None)
        assert await receive(peer) == large
        kind, error = await submit(conn, events, large, 2, **{prop: True})
        assert kind == "error"
        assert (getattr(error, "errno", None) == errno.EMSGSIZE
                or "singularTransmissionMsgMaxLen" in str(error))
        assert sock.getsockopt(socket.IPPROTO_IP, opt) == 0
        assert await submit(conn, events, b"still here", 3) == ("sent", None)
        assert await receive(peer) == b"still here"
        assert events.empty()


@asynccontextmanager
async def capture_udp(port):
    tcpdump = shutil.which("tcpdump")
    if not tcpdump or sys.platform not in {"linux", "darwin"}:
        if os.environ.get("PYTAPS_REQUIRE_UDP_CAPTURE") == "1":
            pytest.fail("required loopback capture is unavailable")
        pytest.skip("IPv4 wire check requires tcpdump on Linux or macOS")
    capture = await asyncio.create_subprocess_exec(
        tcpdump, "-p", "-i", "lo0" if sys.platform == "darwin" else "lo",
        "-n", "-l", "-v", "-c", "3", f"ip and udp and dst host 127.0.0.1 and dst port {port}",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "LC_ALL": "C"},
    )
    try:
        while True:
            line = await asyncio.wait_for(capture.stderr.readline(), 5)
            if b"listening on" in line:
                break
            if any(reason in line.lower() for reason in (b"permission", b"operation not permitted")):
                if os.environ.get("PYTAPS_REQUIRE_UDP_CAPTURE") == "1":
                    pytest.fail(line.decode().strip())
                pytest.skip(f"capture permission unavailable: {line.decode().strip()}")
            assert line, "tcpdump exited before capture started"
        yield capture
    finally:
        if capture.returncode is None:
            try:
                capture.terminate()
            except ProcessLookupError:
                pass
        await capture.wait()


@pytest.mark.asyncio
@pytest.mark.parametrize("listen", [False, True], ids=["initiator", "listener-peer"])
async def test_udp_ipv4_df_on_wire(listen):
    async with udp_pair(listen) as (conn, peer, sock, events):
        async with capture_udp(peer.getsockname()[1]) as capture:
            # Linux commonly sets DF by default. Start from a known DF-off
            # socket so a no-op implementation cannot pass either assertion.
            opt = force_ipv4_df_off(sock)
            for msg_id, props in enumerate([{"no_fragmentation": True}, {"no_segmentation": True}, {}], 1):
                data = bytes([msg_id]) * msg_id
                assert await submit(conn, events, data, msg_id, **props) == ("sent", None)
                assert await receive(peer) == data
                assert sock.getsockopt(socket.IPPROTO_IP, opt) == 0
            out, err = await asyncio.wait_for(capture.communicate(), 5)
            assert capture.returncode == 0, err
            flags = re.findall(rb"flags \[([^\]]*)\]", out)
            assert [b"DF" in flag for flag in flags] == [True, True, False], out.decode()
            assert re.findall(rb"UDP, length (\d+)", out) == [b"1", b"2", b"3"], out.decode()
