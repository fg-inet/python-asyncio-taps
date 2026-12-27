"""Independent TCP and TLS/TCP sockets in one TAPS Connection Group."""

import asyncio
import errno
import socket
import ssl
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

import pytest

import pytaps as taps


KEYS = Path(__file__).parent / "keys"
pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.parametrize("host", ["127.0.0.1", "::1"], ids=["ipv4", "ipv6"]),
]
roles = pytest.mark.parametrize("accepted", [False, True], ids=["initiated", "accepted"])
both = pytest.mark.parametrize("protocol", ["tcp", "tls-tcp"])


def peer_socket(host):
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    # Only the test peer shares its outgoing source port with a listener.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    return sock


class Peer:
    def __init__(self, host):
        self.host = host
        self.port = 0
        self.incoming = asyncio.Queue()
        self.writers = []
        self.server = None

    def connected(self, reader, writer):
        self.writers.append(writer)
        self.incoming.put_nowait((reader, writer))

    async def listen(self, protocol):
        context = None
        if protocol == "tls-tcp":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(KEYS / "localhost.pem")
        sock = peer_socket(self.host)
        try:
            sock.bind((self.host, self.port))
            self.port = sock.getsockname()[1]
            self.server = await asyncio.start_server(self.connected, sock=sock, ssl=context)
        except BaseException:
            sock.close()
            raise

    async def next(self):
        return await asyncio.wait_for(self.incoming.get(), 3)

    async def close(self):
        if self.server:
            self.server.close()
        for writer in self.writers:
            writer.close()
        await asyncio.gather(*(w.wait_closed() for w in self.writers), return_exceptions=True)
        if self.server:
            await self.server.wait_closed()


@asynccontextmanager
async def stream_parent(host, protocol, accepted, *, fixed=False):
    async with AsyncExitStack() as stack:
        peer = Peer(host)
        stack.push_async_callback(peer.close)
        port = 0
        if fixed:
            with peer_socket(host) as probe:
                probe.bind((host, 0))
                port = probe.getsockname()[1]
        local = taps.LocalEndpoint().with_address(host).with_port(port).with_protocol(protocol)
        security = taps.SecurityParameters.disabled()
        if protocol == "tls-tcp":
            security = taps.SecurityParameters()
            security.with_server_name("localhost")
            if accepted:
                # An explicit listener CA would also require a client certificate.
                env = stack.enter_context(pytest.MonkeyPatch.context())
                env.setenv("SSL_CERT_FILE", str(KEYS / "MyRootCA.pem"))
                security.add_identity(str(KEYS / "localhost.pem"))
            else:
                security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
        pre = taps.Preconnection(local_endpoint=local, security_parameters=security)
        pre.set_property("isolateSession", True)
        if accepted:
            listener = await pre.listen(timeout=3)
            stack.push_async_callback(listener.stop)
            # A Clone is always an active open, even on a passive parent.
            # Make the original peer reachable for a reverse connection.
            sock = stack.enter_context(peer_socket(host))
            sock.bind((host, 0))
            peer.port = sock.getsockname()[1]
            await asyncio.get_running_loop().sock_connect(sock, (host, listener.local_endpoint.port))
            tls = {}
            if protocol == "tls-tcp":
                tls = dict(ssl=ssl.create_default_context(cafile=KEYS / "MyRootCA.pem"), server_hostname="localhost")
            original = await asyncio.open_connection(sock=sock, **tls)
            peer.writers.append(original[1])
            parent = await listener.accept(timeout=3)
            await peer.listen(protocol)
        else:
            await peer.listen(protocol)
            pre.add_remote_endpoint(taps.RemoteEndpoint().with_address(host).with_port(peer.port).with_protocol(protocol))
            parent = await pre.initiate(timeout=3)
            original = await peer.next()
        stack.push_async_callback(parent.close)
        assert parent.connection_context is not pre.connection_context
        assert parent.protocol == protocol and parent.active is not accepted
        assert parent.remote_endpoint.port == peer.port
        assert parent.local_endpoint.port and (not fixed or parent.local_endpoint.port == port)
        yield parent, peer, original, stack


async def exchange(conn, streams, payload):
    reader, writer = streams
    await conn.send(payload)
    assert await asyncio.wait_for(reader.readexactly(len(payload)), 3) == payload
    writer.write(payload[::-1])
    await writer.drain()
    assert (await conn.receive(len(payload), len(payload), timeout=3)).data == payload[::-1]


@both
@roles
async def test_stream_clone_ports_and_live_group(host, protocol, accepted):
    async with stream_parent(host, protocol, accepted) as (parent, peer, original, stack):
        ctx = parent.connection_context
        ctx.note_alternate_remote(host, "2001:db8::1" if ":" in host else "127.0.0.2", protocol=protocol)
        parent.set_property("msgPriority", 13)
        parent.set_property("connPriority", 7)
        clone = await parent.clone(connection_properties={"maxRecvRate": 8000})
        stack.push_async_callback(clone.close)
        await clone.wait_ready(timeout=3)
        sibling = await peer.next()
        assert clone.active and clone.protocol == protocol
        assert clone.remote_endpoint.address == host and clone.remote_endpoint.port == peer.port
        assert clone.local_endpoint.port != parent.local_endpoint.port
        assert sibling[1].get_extra_info("peername")[:2] == (host, clone.local_endpoint.port)
        assert (sibling[1].get_extra_info("ssl_object") is not None) == (protocol == "tls-tcp")
        assert clone.connection_context is ctx and clone.connection_group is parent.connection_group
        assert clone.get_property("previousPath") == {"local": None, "remote": None}
        assert clone.connection_group.path_change_count == 0
        assert clone.get_property("currentPath")["local"] == (host, clone.local_endpoint.port)
        assert parent.get_property("maxRecvRate") == clone.get_property("maxRecvRate") == 8000
        assert clone.get_property("connPriority") == 7 and clone.get_property("msgPriority") == 13
        clone.set_property("connPriority", 2)
        clone.set_property("msgPriority", 4)
        assert parent.get_property("connPriority") == 7 and parent.get_property("msgPriority") == 13
        parent.default_property("maxRecvRate")
        assert clone.get_property("maxRecvRate") == "Unlimited"
        await asyncio.gather(exchange(parent, original, b"parent"), exchange(clone, sibling, b"sibling"))
        await parent.close()
        await parent.wait_closed(timeout=3)
        assert clone.grouped_connections() == [clone]
        assert ctx.get_snapshot()["connectionGroups"] == 1
        await exchange(clone, sibling, b"still open")
        await clone.close()
        await clone.wait_closed(timeout=3)
        assert ctx.get_snapshot()["connectionGroups"] == 0
        assert ctx.get_snapshot()["connectionCounts"]["active"] == 0
        with pytest.raises(ConnectionError):
            await clone.clone()


def assert_unchanged(parent, clone):
    assert parent.grouped_connections() == [parent]
    assert clone.connection_group is None and not clone.transports
    assert parent.get_property("maxRecvRate") == "Unlimited"
    assert parent.transports[0]._recv_window.byte_limit is None
    snapshot = parent.connection_context.get_snapshot()
    assert snapshot["connectionGroups"] == snapshot["connectionCounts"]["active"] == 1
    assert [event["name"] for event in clone.get_event_history()] == ["establishment_error"]


@both
@roles
@pytest.mark.parametrize("fixed", [False, True], ids=["refused", "fixed-port"])
async def test_stream_clone_open_failure(host, protocol, accepted, fixed):
    async with stream_parent(host, protocol, accepted, fixed=fixed) as (parent, peer, original, stack):
        if not fixed:
            peer.server.close()
        for _ in range(2):
            clone = await parent.clone(connection_properties={"maxRecvRate": 8000})
            stack.push_async_callback(clone.close)
            with pytest.raises(OSError) as exc:
                await clone.wait_ready(timeout=3)
            assert exc.value.errno == (errno.EADDRINUSE if fixed else errno.ECONNREFUSED)
            assert_unchanged(parent, clone)
        await exchange(parent, original, b"survived")


@roles
@pytest.mark.parametrize("cancel", [False, True], ids=["bad-handshake", "cancel-handshake"])
async def test_tls_clone_interrupted_handshake(host, accepted, cancel):
    async with stream_parent(host, "tls-tcp", accepted) as (parent, peer, original, stack):
        peer.server.close()
        await peer.listen("tcp")
        clone = await parent.clone(connection_properties={"maxRecvRate": 8000})
        stack.push_async_callback(clone.close)
        reader, writer = await peer.next()
        assert (await asyncio.wait_for(reader.read(4096), 3)).startswith(b"\x16")
        assert parent.get_property("maxRecvRate") == "Unlimited"
        if cancel:
            clone.abort()
            await clone.wait_closed(timeout=3)
            with pytest.raises(ConnectionAbortedError):
                await clone.wait_ready(timeout=3)
            assert clone.race_task.done() and not clone.pending and clone.connection_group is None
            assert not await asyncio.wait_for(reader.read(), 3)
        else:
            writer.write(b"not a TLS handshake")
            await writer.drain()
            with pytest.raises(ssl.SSLError):
                await clone.wait_ready(timeout=3)
            assert_unchanged(parent, clone)
        assert parent.grouped_connections() == [parent]
        assert parent.get_property("maxRecvRate") == "Unlimited"
        await exchange(parent, original, b"secure")
        peer.server.close()
        await peer.listen("tls-tcp")
        retry = await parent.clone()
        stack.push_async_callback(retry.close)
        await retry.wait_ready(timeout=3)
        await exchange(retry, await peer.next(), b"retry")


@both
@roles
async def test_stream_clone_rolls_back_live_limits(host, protocol, accepted, monkeypatch):
    async with stream_parent(host, protocol, accepted) as (parent, peer, original, stack):
        first = await parent.clone()
        stack.push_async_callback(first.close)
        await first.wait_ready(timeout=3)
        sibling = await peer.next()
        parent.set_property("maxSendRate", 16000)
        tx = first.transports[0]
        apply = tx.apply_connection_properties

        def reject(*, strict_property=None):
            if strict_property == "maxSendRate":
                raise RuntimeError("rejected second setting")
            apply(strict_property=strict_property)

        with monkeypatch.context() as patch:
            patch.setattr(tx, "apply_connection_properties", reject)
            failed = await first.clone(connection_properties={"maxRecvRate": 8, "maxSendRate": 8})
            stack.push_async_callback(failed.close)
            with pytest.raises(RuntimeError, match="rejected second setting"):
                await failed.wait_ready(timeout=3)
        reader, _ = await peer.next()
        assert not await asyncio.wait_for(reader.read(), 3)
        assert failed.connection_group is None and not failed.transports
        assert set(parent.grouped_connections()) == {parent, first}
        for member in (parent, first):
            assert member.get_property("maxRecvRate") == "Unlimited"
            assert member.get_property("maxSendRate") == 16000
            assert member.transports[0]._recv_window.byte_limit is None
            assert member.transports[0]._send_window.byte_limit == 2000
        await asyncio.gather(exchange(parent, original, b"still"), exchange(first, sibling, b"working"))


@both
@roles
@pytest.mark.parametrize("abort", [False, True], ids=["close", "abort"])
async def test_stream_clone_chain_shutdown(host, protocol, accepted, abort):
    async with stream_parent(host, protocol, accepted) as (parent, peer, original, stack):
        first = await parent.clone()
        stack.push_async_callback(first.close)
        await first.wait_ready(timeout=3)
        middle = await peer.next()
        child = await first.clone(connection_properties={"connPriority": 1})
        stack.push_async_callback(child.close)
        await child.wait_ready(timeout=3)
        last = await peer.next()
        group = parent.connection_group
        assert len({c.local_endpoint.port for c in group}) == 3
        assert parent.grouped_connections()[0] is child
        first.abort()
        await first.wait_closed(timeout=3)
        assert set(group) == {parent, child}
        assert not await asyncio.wait_for(middle[0].read(), 3)
        await asyncio.gather(exchange(parent, original, b"one"), exchange(child, last, b"three"))
        pending = asyncio.create_task(child.receive())
        await asyncio.sleep(0)
        await asyncio.wait_for(child.abort_group() if abort else child.close_group(), 3)
        if protocol == "tls-tcp" and not abort:
            # The peer's close_notify completes the partial read from exchange().
            final = await asyncio.wait_for(pending, 3)
            assert final.data == b"" and final.end_of_message and final.context.final
        else:
            with pytest.raises(ConnectionError):
                await asyncio.wait_for(pending, 3)
        assert not group
        for member in (parent, child):
            assert member.connection_group is None
            events = [e["name"] for e in member.get_event_history() if e["name"] in {"closed", "connection_error"}]
            assert events == ["connection_error" if abort else "closed"]
        for reader, _ in (original, last):
            assert not await asyncio.wait_for(reader.read(), 3)
        snapshot = parent.connection_context.get_snapshot()
        assert snapshot["connectionGroups"] == snapshot["connectionCounts"]["active"] == 0


@both
@roles
@pytest.mark.parametrize("action", ["reject", "abort", "close_group", "abort_group"])
async def test_stream_clone_during_framer_start(host, protocol, accepted, action):
    started, stopped = asyncio.Event(), []

    class Gate(taps.Framer):
        async def start(self, connection):
            started.set()
            if action == "reject":
                raise RuntimeError("rejected clone")
            await asyncio.Event().wait()

        async def stop(self, connection):
            await asyncio.sleep(0)
            stopped.append(connection)

    async with stream_parent(host, protocol, accepted) as (parent, peer, original, stack):
        clone = await parent.clone(framer=Gate(), connection_properties={"maxRecvRate": 8000})
        stack.push_async_callback(clone.close)
        await asyncio.wait_for(started.wait(), 3)
        reader, _ = await peer.next()
        assert parent.get_property("maxRecvRate") == "Unlimited"
        if action == "reject":
            with pytest.raises(RuntimeError, match="rejected clone"):
                await clone.wait_ready(timeout=3)
            assert_unchanged(parent, clone)
        else:
            # Cancelling one Ready waiter must not cancel the underlying open.
            waiting = asyncio.create_task(clone.wait_ready())
            await asyncio.sleep(0)
            waiting.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiting
            assert not clone.race_task.done() and parent.get_property("groupSize") == 2
            if action == "abort":
                clone.abort()
            elif action == "close_group":
                await asyncio.wait_for(parent.close_group(), 3)
            else:
                await asyncio.wait_for(parent.abort_group(), 3)
        await clone.wait_closed(timeout=3)
        assert stopped == [clone]
        assert clone.race_task.done() and not clone.pending and not clone.transports
        assert clone.connection_group is None
        assert not await asyncio.wait_for(reader.read(), 3)
        if action.endswith("_group"):
            assert parent.connection_group is None
            assert parent.connection_context.get_snapshot()["connectionGroups"] == 0
        else:
            assert parent.grouped_connections() == [parent]
            await exchange(parent, original, b"still open")


async def test_failed_tls_handshakes_do_not_create_listener_groups(host):
    async with AsyncExitStack() as stack:
        local = taps.LocalEndpoint().with_address(host).with_port(0).with_protocol("tls-tcp")
        identity = taps.SecurityParameters()
        identity.add_identity(str(KEYS / "localhost.pem"))
        server = taps.Preconnection(local_endpoint=local, security_parameters=identity)
        listener = await server.listen(timeout=3)
        stack.push_async_callback(listener.stop)
        port = listener.local_endpoint.port
        remote = taps.RemoteEndpoint().with_address(host).with_hostname("localhost").with_port(port).with_protocol("tls-tcp")
        policy = taps.SecurityParameters()
        policy.add_trust_ca(str(KEYS / "MyRootCA.pem"))
        client = taps.Preconnection(remote_endpoint=remote, security_parameters=policy)
        parent = await client.initiate(timeout=3)
        stack.push_async_callback(parent.close)
        original = await listener.accept(timeout=3)
        stack.push_async_callback(original.close)

        for _ in range(2):
            context = ssl.create_default_context(cafile=KEYS / "MyRootCA.pem")
            with pytest.raises(ssl.SSLCertVerificationError):
                await asyncio.wait_for(asyncio.open_connection(
                    host, port, ssl=context, server_hostname="wrong.invalid",
                ), 3)
            snapshot = listener.connection_context.get_snapshot()
            assert snapshot["connectionGroups"] == snapshot["connectionCounts"]["active"] == 1

        clone = await parent.clone()
        stack.push_async_callback(clone.close)
        await clone.wait_ready(timeout=3)
        sibling = await listener.accept(timeout=3)
        stack.push_async_callback(sibling.close)
        assert sibling.connection_group is not original.connection_group
        assert listener.connection_context.get_snapshot()["connectionGroups"] == 2
        await clone.send(b"ok")
        assert (await sibling.receive(2, 2, timeout=3)).data == b"ok"
        await parent.close_group()
        await asyncio.gather(original.wait_closed(timeout=3), sibling.wait_closed(timeout=3))
        assert listener.connection_context.get_snapshot()["connectionGroups"] == 0
