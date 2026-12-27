"""RFC 9623 section 5.3: Fast Open candidate ownership and real Linux SYNs."""
import asyncio
import errno
import os
import socket
import struct
from contextlib import AsyncExitStack, asynccontextmanager

import pytest
from loopback_capture import capture_loopback, ip_packets

import pytaps as taps
from pytaps import tcp_fastopen


HOSTS = ["127.0.0.1", "::1"]


@asynccontextmanager
async def listening(host, *, fast=False):
    props = taps.TransportProperties()
    if fast:
        props.require("zeroRttMsg")
    local = taps.LocalEndpoint().with_address(host).with_port(0).with_protocol("tcp")
    listener = await taps.Preconnection(
        local_endpoint=local, transport_properties=props, security_parameters=taps.SecurityParameters.disabled(),
    ).listen(timeout=3)
    try:
        yield listener
    finally:
        await listener.stop()


def client_for(host, *listeners, preference="prefer"):
    props = taps.TransportProperties()
    props.set_property("zeroRttMsg", preference)
    return taps.Preconnection(
        local_endpoint=taps.LocalEndpoint().with_address(host),
        remote_endpoints=[taps.RemoteEndpoint().with_address(host).with_port(listener.local_endpoint.port)
                          .with_protocol("tcp") for listener in listeners],
        transport_properties=props, security_parameters=taps.SecurityParameters.disabled(),
    )


async def transfer(pre, listener, payload, *, safe=True, final=False):
    context = taps.MessageContext(safely_replayable=safe, final=final)
    async with AsyncExitStack() as stack:
        client = await pre.initiate_with_send(payload, context, timeout=4)
        stack.push_async_callback(client.close)
        if not final:
            await client.send(b"|next", taps.MessageContext(final=True))
        server = await listener.accept(timeout=3)
        stack.push_async_callback(server.close)
        received = await server.receive(timeout=3)  # Read through FIN, including any duplicated prefix.
        assert received.data == (payload if final else payload + b"|next")
        outcomes = [(e["name"], e["details"]["message_id"]) for e in client.get_event_history()
                    if e["name"] in {"sent", "expired", "send_error"}]
        assert outcomes == ([("sent", 1)] if final else [("sent", 1), ("sent", 2)])
        await asyncio.wait_for(client.race_task, 3)
        assert not client.pending
        return client.get_property("backendCapabilities")["zeroRttMsg"]


@pytest.mark.asyncio
@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("consumed", [None, 0, 3, 8])
async def test_fast_open_fallback_and_short_write(monkeypatch, host, consumed):
    # Exercise the handoff on all platforms, independently of the kernel's
    # choice of how many bytes to accept into the initial write.
    calls = []

    async def open_prefix(loop, remote, local, data):
        calls.append(data)
        if consumed is None:
            return None
        sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
        sock.setblocking(False)
        sock.bind(local)
        await loop.sock_connect(sock, remote)
        await loop.sock_sendall(sock, data[:consumed])
        return sock, consumed

    monkeypatch.setattr(tcp_fastopen, "available", lambda *, listener: not listener)
    monkeypatch.setattr(tcp_fastopen, "connect", open_prefix)
    async with listening(host) as listener:
        pre = client_for(host, listener)
        capable = await transfer(pre, listener, b"abcdefgh")
        assert capable == (consumed is not None)
        assert calls == [b"abcdefgh"]


@pytest.mark.asyncio
@pytest.mark.parametrize("host", HOSTS)
async def test_only_winners_progress_counts(monkeypatch, host):
    async with listening(host) as slow, listening(host) as winner:
        cancelled = asyncio.Event()
        started = asyncio.Event()

        async def open_prefix(loop, remote, local, data):
            sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
            sock.setblocking(False)
            sock.bind(local)
            await loop.sock_connect(sock, remote)
            if remote[1] == slow.local_endpoint.port:
                try:
                    await loop.sock_sendall(sock, data[:4])
                    started.set()
                    await asyncio.Future()
                finally:
                    sock.close()
                    cancelled.set()
            assert started.is_set()
            await loop.sock_sendall(sock, data[:1])
            return sock, 1

        monkeypatch.setattr(tcp_fastopen, "available", lambda *, listener: not listener)
        monkeypatch.setattr(tcp_fastopen, "connect", open_prefix)
        await transfer(client_for(host, slow, winner), winner, b"race-and-suffix")
        assert cancelled.is_set()
        peer = await slow.accept(timeout=2)
        try:
            assert (await peer.receive(timeout=2)).data == b"race"
        finally:
            await peer.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("control", ["unsafe", "prohibit", "ignore", "isolate", "capped", "unavailable"])
async def test_no_speculative_data(monkeypatch, control):
    async def unexpected(*args):
        pytest.fail("unexpected TCP Fast Open attempt")

    monkeypatch.setattr(tcp_fastopen, "available", lambda *, listener: control != "unavailable")
    monkeypatch.setattr(tcp_fastopen, "connect", unexpected)
    async with listening(HOSTS[0]) as listener:
        pre = client_for(HOSTS[0], listener, preference=control if control in {"prohibit", "ignore"} else "prefer")
        if control == "isolate":
            pre.set_property("isolateSession", True)
        if control == "capped":
            pre.set_property("maxSendRate", 1024)
        await transfer(pre, listener, b"ordinary", safe=control != "unsafe")


@pytest.mark.asyncio
async def test_failure_after_fast_open_prefix_reports_progress(monkeypatch):
    async def open_prefix(loop, remote, local, data):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setblocking(False)
        await loop.sock_connect(sock, remote)
        await loop.sock_sendall(sock, data[:3])
        return sock, 3

    async def interrupted(*args, **kwargs):
        raise ConnectionError("interrupted suffix")

    monkeypatch.setattr(tcp_fastopen, "available", lambda *, listener: not listener)
    monkeypatch.setattr(tcp_fastopen, "connect", open_prefix)
    monkeypatch.setattr("pytaps.transports.TcpTransport._write_raw", interrupted)
    async with listening(HOSTS[0]) as listener:
        pre = client_for(HOSTS[0], listener)
        client = await pre.initiate_with_send(b"abcdefgh", taps.MessageContext(safely_replayable=True))
        await client.send(b"never")
        await client.wait_closed(timeout=3)
        peer = await listener.accept(timeout=3)
        try:
            assert (await peer.receive(timeout=3)).data == b"abc"
            outcomes = [e for e in client.get_event_history() if e["name"] in {"sent", "expired", "send_error"}]
            assert [(e["name"], e["details"]["message_id"]) for e in outcomes] == [
                ("send_error", 1), ("send_error", 2),
            ]
            assert outcomes[0]["details"]["bytesSent"] == 3
            assert outcomes[0]["details"]["totalBytes"] == 8
            assert "bytesSent" not in outcomes[1]["details"]
        finally:
            await peer.close()


@pytest.mark.asyncio
async def test_established_tcp_uses_committed_capabilities(monkeypatch):
    async with listening(HOSTS[0]) as listener, AsyncExitStack() as stack:
        pre = client_for(HOSTS[0], listener)
        client = await pre.initiate(timeout=3)
        stack.push_async_callback(client.close)
        server = await listener.accept(timeout=3)
        stack.push_async_callback(server.close)

        def unexpected(*, listener):
            pytest.fail("established TCP must not re-read kernel Fast Open policy")

        monkeypatch.setattr(tcp_fastopen, "available", unexpected)
        await client.send(b"ordinary")
        assert (await server.receive(8, 8, timeout=3)).data == b"ordinary"
        assert client.get_property("backendCapabilities")["name"] == "tcp"


@pytest.mark.asyncio
async def test_unsupported_kernel_closes_socket(monkeypatch):
    class Unsupported(socket.socket):
        def sendto(self, *args):
            raise OSError(errno.EOPNOTSUPP, "no Fast Open")

    sock = Unsupported()
    monkeypatch.setattr(socket, "MSG_FASTOPEN", 0, raising=False)
    monkeypatch.setattr(socket, "socket", lambda *args: sock)
    assert await tcp_fastopen.connect(asyncio.get_running_loop(), ("127.0.0.1", 1), None, b"a") is None
    assert sock.fileno() == -1


def fast_open_cookie(options):
    """Distinguish no option (None), a request (empty) and an issued cookie."""
    while options:
        kind = options[0]
        if kind == 0:
            break
        if kind == 1:
            options = options[1:]
            continue
        size = options[1]
        assert 2 <= size <= len(options)
        if kind == 34:
            return options[2:size]
        options = options[size:]
    return None


@asynccontextmanager
async def handshakes(host, listener):
    port = listener.local_endpoint.port
    async with capture_loopback(
        "tcp", port, "--immediate-mode", "-s", "1024", "-U", "-w", "-", host=host, bidirectional=True,
    ) as capture:
        packets = ip_packets(capture.stdout, 6 if ":" in host else 4, socket.IPPROTO_TCP, snaplen=1024)

        async def handshake(expected, *, accepted=True):
            async with asyncio.timeout(4):
                async for ip, offset, total, _, _ in packets:
                    tcp = ip[offset:total]
                    if not tcp[13] & 2:
                        continue
                    src, dst, seq, _ = struct.unpack_from("!HHII", tcp)
                    assert dst == port and not tcp[13] & 16
                    header = (tcp[12] >> 4) * 4
                    assert tcp[header:] == expected
                    cookie = fast_open_cookie(tcp[20:header])
                    break
                ip, offset, total, _, _ = await anext(packets)
                reply = ip[offset:total]
                local, peer, _, ack = struct.unpack_from("!HHII", reply)
                assert (local, peer) == (port, src) and reply[13] & 18 == 18
                assert (ack - seq - 1) % (1 << 32) == (len(expected) if accepted else 0)
                return cookie, fast_open_cookie(reply[20:(reply[12] >> 4) * 4])

        yield handshake


@pytest.mark.asyncio
@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.skipif(os.getenv("PYTAPS_TCP_FASTOPEN_WIRE") != "1", reason="requires fresh Linux TFO namespace")
async def test_fast_open_on_wire(host, monkeypatch):
    assert tcp_fastopen.available(listener=False) and tcp_fastopen.available(listener=True)
    async with listening(host, fast=True) as listener, handshakes(host, listener) as handshake:
        pre = client_for(host, listener, preference="require")
        assert await transfer(pre, listener, b"cold")
        request, issued = await handshake(b"")
        assert request == b"" and issued and 4 <= len(issued) <= 16
        assert await transfer(pre, listener, b"warm", final=True)
        reused, _ = await handshake(b"warm")
        assert reused == issued
        print(f"TFO: {host} cold request, issued and reused cookie, SYN data acknowledged")

        await transfer(pre, listener, b"unsafe", safe=False)
        assert (await handshake(b""))[0] is None
        prohibited = client_for(host, listener, preference="prohibit")
        await transfer(prohibited, listener, b"blocked")
        assert (await handshake(b""))[0] is None
        large = bytes(range(256)) * 12
        await transfer(pre, listener, large)
        assert (await handshake(large[:tcp_fastopen.MAX_PREFIX]))[0] == issued
        print(f"TFO: {host} unsafe and prohibited SYNs empty, {tcp_fastopen.MAX_PREFIX}/{len(large)} "
              "prefix acknowledged, ordered suffix and next Send")

        # Hold a real, connected first candidate just before asyncio handoff.
        # The second wins. Only that leaf's accepted prefix may advance its Send.
        async with listening(host, fast=True) as other, handshakes(host, other) as second:
            waiting = asyncio.Event()
            lost = []
            wait = tcp_fastopen._wait_connected

            async def delay_first(loop, sock):
                await wait(loop, sock)
                if sock.getpeername()[1] == listener.local_endpoint.port:
                    lost.append(sock)
                    waiting.set()
                    await asyncio.Future()
                else:
                    assert waiting.is_set()

            with monkeypatch.context() as patch:
                patch.setattr(tcp_fastopen, "_wait_connected", delay_first)
                await transfer(client_for(host, listener, other), other, b"race")
            assert len(lost) == 1 and lost[0].fileno() == -1
            assert (await handshake(b"race"))[0] == issued
            assert (await second(b"race"))[0] == issued
            loser = await listener.accept(timeout=2)
            try:
                assert (await loser.receive(timeout=2)).data == b"race"
            finally:
                await loser.close()
            print(f"TFO: {host} racing SYNs, loser closed and one completion per Send")

        # Linux caches TFO cookies per IP pair. A different port on the
        # same host without TFO declines SYN data; TCP retries it, not PyTAPS.
        async with listening(host) as plain, handshakes(host, plain) as fallback:
            await transfer(client_for(host, plain), plain, b"fallback")
            offered, _ = await fallback(b"fallback", accepted=False)
            assert offered == issued
            print(f"TFO: {host} peer declined SYN bytes; ordinary TCP recovered without duplicate payload")
