"""Unicast UDP Clone (RFC 9623 section 10.3) against independent UDP peers."""
import asyncio
import errno
import socket
from contextlib import AsyncExitStack, asynccontextmanager

import pytest

import pytaps as taps


pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.parametrize("host", ["127.0.0.1", "::1"], ids=["ipv4", "ipv6"]),
    pytest.mark.parametrize("listen", [False, True], ids=["initiated", "accepted"]),
]


@asynccontextmanager
async def udp_parent(host, listen, *, fixed=False, wildcard=False):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    async with AsyncExitStack() as stack:
        peer = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        peer.bind((host, 0))
        peer.settimeout(2)
        port = 0
        if fixed:
            with socket.socket(family, socket.SOCK_DGRAM) as probe:
                probe.bind((host, 0))
                port = probe.getsockname()[1]
        bind = ("::" if ":" in host else "0.0.0.0") if wildcard else host
        local = taps.LocalEndpoint().with_address(bind).with_port(port).with_protocol("udp")
        props = taps.TransportProperties().unreliable_datagram().allow_unchecked_receive()
        props.set_property("isolateSession", True)
        config = dict(local_endpoint=local, transport_properties=props,
                      security_parameters=taps.SecurityParameters.disabled())
        listener = None
        if listen:
            pre = taps.Preconnection(**config)
            listener = await pre.listen(timeout=2)
            stack.push_async_callback(listener.stop)
            peer.sendto(b"open", (host, listener.local_endpoint.port))
            parent = await listener.accept(timeout=2)
            assert (await parent.receive(timeout=1)).data == b"open"
        else:
            remote = taps.RemoteEndpoint().with_address(host).with_port(peer.getsockname()[1]).with_protocol("udp")
            pre = taps.Preconnection(remote_endpoint=remote, **config)
            parent = await pre.initiate(timeout=2)
        stack.push_async_callback(parent.close)
        assert parent.connection_context is not pre.connection_context
        assert parent.local_endpoint.port and (not fixed or parent.local_endpoint.port == port)
        yield parent, peer, listener, stack


async def send_from(conn, peer, data):
    await conn.send(data)
    received, source = await asyncio.to_thread(peer.recvfrom, 2048)
    assert received == data
    assert source[:2] == (peer.getsockname()[0], conn.local_endpoint.port)
    return source


def assert_released(peer, address):
    with socket.socket(peer.family, socket.SOCK_DGRAM) as probe:
        probe.bind(address)


@pytest.mark.parametrize("wildcard", [False, True], ids=["concrete", "wildcard"])
async def test_udp_clone_uses_own_port_and_independent_queues(host, listen, wildcard):
    async with udp_parent(host, listen, wildcard=wildcard) as (parent, peer, listener, stack):
        ctx = parent.connection_context
        parent.set_property("connPriority", 20)
        parent.set_property("groupConnLimit", 1)
        parent.set_property("msgPriority", 12)
        # A clone must keep this peer even if new Initiates can use an alternative.
        ctx.note_alternate_remote(host, "2001:db8::1" if ":" in host else "127.0.0.2", protocol="udp")
        clone = await parent.clone(connection_properties={"maxRecvRate": 8000})
        stack.push_async_callback(clone.close)
        assert await clone.wait_ready(timeout=2) is clone
        assert clone.protocol == "udp" and clone.remote_endpoint.address == host
        assert clone.remote_endpoint.port == peer.getsockname()[1]
        assert clone.local_endpoint.port != parent.local_endpoint.port
        assert clone.connection_context is ctx and clone.connection_group is parent.connection_group
        assert clone.get_property("previousPath") == {"local": None, "remote": None}
        assert clone.get_property("currentPath")["local"] == (host, clone.local_endpoint.port)
        assert parent.connection_group.path_change_count == 0
        assert parent.get_property("groupSize") == 2 and clone.get_property("connPriority") == 20
        assert clone.get_property("msgPriority") == 12
        clone.set_property("connPriority", 5)
        clone.set_property("msgPriority", 7)
        assert parent.get_property("connPriority") == 20 and parent.get_property("msgPriority") == 12
        assert parent.get_property("maxRecvRate") == clone.get_property("maxRecvRate") == 8000
        assert ctx.get_snapshot()["connectionGroups"] == 1
        if listener is not None:
            assert not listener._accepted_connections
            await listener.stop()

        original = await send_from(parent, peer, b"parent")
        duplicate = await send_from(clone, peer, b"clone")
        assert original != duplicate
        # Both sockets get a full rate window. Read out of order across
        # Connections and check that cancelling one doesn't steal a reply.
        peer.sendto(b"p" * 1000, original)
        peer.sendto(b"c" * 1000, duplicate)
        assert (await clone.receive(timeout=0.5)).data == b"c" * 1000
        assert (await parent.receive(timeout=0.5)).data == b"p" * 1000
        peer.sendto(b"queued", duplicate)
        with pytest.raises(asyncio.TimeoutError):
            await clone.receive(timeout=0.03)
        parent.default_property("maxRecvRate")
        assert clone.get_property("maxRecvRate") == "Unlimited"
        assert (await clone.receive(timeout=1)).data == b"queued"
        await parent.close()
        assert clone.grouped_connections() == [clone]
        assert_released(peer, original)
        assert await send_from(clone, peer, b"still here") == duplicate
        peer.sendto(b"reply", duplicate)
        assert (await clone.receive(timeout=1)).data == b"reply"
        await clone.close()
        assert_released(peer, duplicate)
        assert ctx.get_snapshot()["connectionGroups"] == 0
        assert ctx.get_snapshot()["connectionCounts"]["active"] == 0


async def test_udp_explicit_port_conflict_never_changes_parent(host, listen):
    async with udp_parent(host, listen, fixed=True) as (parent, peer, _, _stack):
        original = await send_from(parent, peer, b"before")
        for _ in range(2):
            clone = await parent.clone(connection_properties={"maxRecvRate": 8000})
            with pytest.raises(OSError) as exc:
                await clone.wait_ready(timeout=2)
            assert exc.value.errno == errno.EADDRINUSE
            assert clone.local_endpoint.port == parent.local_endpoint.port
            assert clone.connection_group is None and not clone.transports
            assert [e["name"] for e in clone.get_event_history()] == ["establishment_error"]
            assert parent.grouped_connections() == [parent]
            assert parent.get_property("maxRecvRate") == "Unlimited"
            snapshot = parent.connection_context.get_snapshot()
            assert snapshot["connectionGroups"] == snapshot["connectionCounts"]["active"] == 1
        assert await send_from(parent, peer, b"after") == original
        peer.sendto(b"still works", original)
        assert (await parent.receive(timeout=1)).data == b"still works"


@pytest.mark.parametrize("abort", [False, True], ids=["close", "abort"])
async def test_udp_clone_chain_group_shutdown(host, listen, abort):
    async with udp_parent(host, listen) as (parent, peer, listener, stack):
        clone = await parent.clone()
        stack.push_async_callback(clone.close)
        await clone.wait_ready(timeout=2)
        child = await clone.clone(connection_properties={"connPriority": 1})
        stack.push_async_callback(child.close)
        await child.wait_ready(timeout=2)
        assert child.get_property("connPriority") == 1
        assert child.grouped_connections()[0] is child
        group = parent.connection_group
        endpoints = [await send_from(conn, peer, bytes([i])) for i, conn in enumerate((parent, clone, child))]
        assert len(set(endpoints)) == 3
        clone.abort()
        await clone.wait_closed(timeout=1)
        assert set(parent.grouped_connections()) == {parent, child}
        pending = asyncio.create_task(child.receive())
        await asyncio.sleep(0)
        if abort:
            await parent.abort_group()
        else:
            await parent.close_group()
        with pytest.raises(ConnectionError):
            await asyncio.wait_for(pending, 1)
        assert len(group) == 0
        assert parent.connection_context.get_snapshot()["connectionGroups"] == 0
        with pytest.raises(ConnectionError):
            await child.clone()
        if listener is not None:
            peer.sendto(b"new publisher", endpoints[0])
            replacement = await listener.accept(timeout=2)
            assert (await replacement.receive(timeout=1)).data == b"new publisher"
            await replacement.close()
            await listener.stop()
        for address in endpoints:
            assert_released(peer, address)


async def test_udp_clone_shared_overrides_are_atomic(host, listen, monkeypatch):
    async with udp_parent(host, listen) as (parent, peer, _, _stack):
        tx = parent.transports[0]
        apply = tx.apply_connection_properties

        def reject(*, strict_property=None):
            if strict_property == "maxSendRate":
                raise RuntimeError("unsupported second override")
            apply(strict_property=strict_property)

        with monkeypatch.context() as patch:
            patch.setattr(tx, "apply_connection_properties", reject)
            clone = await parent.clone(connection_properties={"maxRecvRate": 8, "maxSendRate": 8})
            with pytest.raises(RuntimeError, match="unsupported second override"):
                await clone.wait_ready(timeout=2)
        assert parent.grouped_connections() == [parent]
        for prop in ("maxRecvRate", "maxSendRate"):
            assert parent.get_property(prop) == parent.connection_group.shared_connection_properties[prop] == "Unlimited"
        assert tx._recv_window.byte_limit is None and tx._send_window.byte_limit is None
        original = await send_from(parent, peer, b"still unlimited")
        peer.sendto(b"not capped", original)
        assert (await parent.receive(timeout=1)).data == b"not capped"
        assert_released(peer, (host, clone.local_endpoint.port))


@pytest.mark.parametrize("action", ["abort", "close_group", "abort_group", "reject"])
async def test_udp_clone_cleanup_during_framer_start(host, listen, action):
    opened, stopped = asyncio.Event(), []
    addresses = []

    class Gate(taps.Framer):
        async def start(self, connection):
            addresses.append(connection.transports[0].transport.get_extra_info("sockname"))
            opened.set()
            if action == "reject":
                raise RuntimeError("Framer rejected clone")
            await asyncio.Event().wait()

        async def stop(self, connection):
            await asyncio.sleep(0)
            stopped.append(connection)

    async with udp_parent(host, listen) as (parent, peer, _, stack):
        clone = await parent.clone(framer=Gate(), connection_properties={"maxSendRate": 8})
        stack.push_async_callback(clone.close)
        await asyncio.wait_for(opened.wait(), 2)
        if action == "reject":
            with pytest.raises(RuntimeError, match="Framer rejected clone"):
                await clone.wait_ready(timeout=2)
        elif action == "abort":
            clone.abort()
        elif action == "close_group":
            await asyncio.wait_for(parent.close_group(), 2)
        else:
            await asyncio.wait_for(parent.abort_group(), 2)
        await clone.wait_closed(timeout=1)
        assert stopped == [clone]
        assert clone.race_task.done() and not clone.pending and not clone.transports
        assert clone.connection_group is None
        assert_released(peer, addresses[0])
        if action.endswith("_group"):
            assert parent.connection_group is None
            assert parent.connection_context.get_snapshot()["connectionCounts"]["active"] == 0
            return
        assert parent.grouped_connections() == [parent]
        assert parent.get_property("maxSendRate") == "Unlimited"
        await send_from(parent, peer, b"survived")
        retry = await parent.clone()
        stack.push_async_callback(retry.close)
        await retry.wait_ready(timeout=2)
        await send_from(retry, peer, b"retried")
