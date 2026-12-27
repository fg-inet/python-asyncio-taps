"""Multicast UDP publisher clones use independent source sockets."""

import asyncio
import socket
from contextlib import AsyncExitStack, asynccontextmanager
from types import SimpleNamespace

import pytest
from test_multicast_dscp import multicast_pair
from test_udp_dscp import PROFILES, options, received_class

import pytaps as taps
from pytaps import transports


pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6], ids=["ipv4", "ipv6"]),
]


def addresses(family):
    return ("::1", "ff02::114") if family == socket.AF_INET6 else ("127.0.0.1", "239.255.42.21")


def assert_free(family, port):
    assert port
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        probe.bind((addresses(family)[0], port))


async def publish(peer, *members):
    peer.settimeout(2)
    expected = {data: (conn.local_endpoint.address, conn.local_endpoint.port) for conn, data in members}
    await asyncio.gather(*(conn.send(data) for conn, data in members))
    for _ in members:
        data, source = await asyncio.to_thread(peer.recvfrom, 2048)
        assert source[:2] == expected.pop(data)
    assert not expected


async def ready_clone(stack, parent, **changes):
    child = await parent.clone(connection_properties=changes)
    stack.push_async_callback(child.close)
    return await child.wait_ready(timeout=2)


@pytest.mark.parametrize("source_port", [None, 0], ids=["implicit", "zero"])
async def test_live_publications_are_independent(family, source_port):
    async with AsyncExitStack() as stack:
        parent, peer, duplicate, _ = await stack.enter_async_context(multicast_pair(family, source_port=source_port))
        duplicate.close()  # A duplicate descriptor would keep the source port bound.
        group = parent.connection_group
        parent.set_property("connPriority", 7)
        parent.set_property("msgPriority", 12)
        clone = await ready_clone(stack, parent, maxSendRate=8000)
        assert clone.remote_endpoint.multicast_group == addresses(family)[1]
        assert clone.remote_endpoint.port == peer.getsockname()[1]
        assert clone.remote_endpoint.hop_limit == 0
        assert clone.connection_context is parent.connection_context
        assert clone.connection_group is group and len(group) == 2
        assert clone.transports[0].publication is not parent.transports[0].publication
        assert clone.multicast_open and parent.multicast_open
        assert clone.local_endpoint.port != parent.local_endpoint.port
        assert clone.get_property("previousPath") == {"local": None, "remote": None}
        assert group.path_change_count == 0
        assert clone.get_property("connPriority") == 7 and clone.get_property("msgPriority") == 12
        clone.set_property("connPriority", 3)
        clone.set_property("msgPriority", 4)
        assert parent.get_property("connPriority") == 7 and parent.get_property("msgPriority") == 12
        assert clone.get_property("maxSendRate") == parent.get_property("maxSendRate") == 8000
        # Both sockets receive a full one-second allowance.
        await publish(peer, (parent, b"p" * 1000), (clone, b"c" * 1000))
        parent.default_property("maxSendRate")
        assert clone.get_property("maxSendRate") == "Unlimited"
        await parent.close()
        assert not parent.multicast_open and parent.connection_group is None
        assert_free(family, parent.local_endpoint.port)
        assert clone.grouped_connections() == [clone]
        await publish(peer, (clone, b"survived"))
        with pytest.raises(ConnectionError):
            await parent.clone()
        await clone.close()
        assert_free(family, clone.local_endpoint.port)
        assert not group and clone.connection_context.get_snapshot()["connectionGroups"] == 0


async def test_live_fixed_port_conflict_leaves_publisher_usable(family):
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        probe.bind((addresses(family)[0], 0))
        port = probe.getsockname()[1]
    async with multicast_pair(family, source_port=port) as (parent, peer, duplicate, _):
        duplicate.close()
        assert parent.local_endpoint.port == port
        for _ in range(2):
            failed = await parent.clone(connection_properties={"maxSendRate": 8})
            with pytest.raises(OSError):
                await failed.wait_ready(timeout=2)
            assert failed.local_endpoint.port == port and not failed.transports
            assert failed.connection_group is None and not failed.multicast_open
            assert [e["name"] for e in failed.get_event_history()] == ["establishment_error"]
            assert parent.grouped_connections() == [parent]
            assert parent.get_property("maxSendRate") == "Unlimited"
        await publish(peer, (parent, b"still working"))
    assert_free(family, port)


async def test_live_failed_clone_restores_socket_marking(family, monkeypatch):
    async with AsyncExitStack() as stack:
        parent, peer, sock, _ = await stack.enter_async_context(multicast_pair(family))
        first = await ready_clone(stack, parent)
        level, name, _ = options(family)
        original = sock.getsockopt(level, getattr(socket, name))
        assert original >> 2 == PROFILES["Scavenger"]
        tx = first.transports[0]
        apply = tx.apply_connection_properties

        def reject(*, strict_property=None):
            apply(strict_property=strict_property)
            if strict_property == "maxSendRate" and tx._send_window.byte_limit == 1:
                # Both existing publishers have already applied the new profile.
                assert sock.getsockopt(level, getattr(socket, name)) >> 2 == PROFILES["Capacity-Seeking"]
                raise RuntimeError("rejected rate")

        with monkeypatch.context() as patch:
            patch.setattr(tx, "apply_connection_properties", reject)
            failed = await parent.clone(
                connection_properties={"connCapacityProfile": "Capacity-Seeking", "maxSendRate": 8}
            )
            with pytest.raises(RuntimeError, match="rejected rate"):
                await failed.wait_ready(timeout=2)
        assert failed.connection_group is None and not failed.transports
        assert sock.getsockopt(level, getattr(socket, name)) == original
        peer.settimeout(2)
        for member, payload in ((parent, b"parent"), (first, b"first")):
            assert member.get_property("maxSendRate") == "Unlimited"
            await member.send(payload)
            assert await received_class(peer, payload) == original


@pytest.mark.parametrize("abort", [False, True], ids=["close", "abort"])
async def test_live_chain_shutdown(family, abort):
    async with AsyncExitStack() as stack:
        parent, peer, duplicate, _ = await stack.enter_async_context(multicast_pair(family))
        duplicate.close()
        middle = await ready_clone(stack, parent)
        child = await ready_clone(stack, middle, connPriority=1)
        members = (parent, middle, child)
        group = parent.connection_group
        assert child.grouped_connections()[0] is child
        assert len({c.local_endpoint.port for c in members}) == 3
        await publish(peer, (parent, b"one"), (middle, b"two"), (child, b"three"))
        middle.abort()
        await middle.wait_closed(timeout=2)
        assert_free(family, middle.local_endpoint.port)
        assert set(group) == {parent, child}
        await publish(peer, (parent, b"still"), (child, b"open"))
        await asyncio.wait_for(child.abort_group() if abort else child.close_group(), 2)
        for member in members:
            assert not member.multicast_open and member.connection_group is None
            tx = member.transports[0]
            assert tx.publication is tx.async_publication is tx.mctx_context is None
            assert_free(family, member.local_endpoint.port)
            terminal = [e["name"] for e in member.get_event_history() if e["name"] in {"closed", "connection_error"}]
            assert terminal == ["connection_error" if abort or member is middle else "closed"]
        counts = parent.connection_context.get_snapshot()
        assert not group and counts["connectionGroups"] == counts["connectionCounts"]["active"] == 0


@pytest.mark.parametrize("abort", [False, True], ids=["close", "abort"])
async def test_live_shutdown_with_paced_send(family, abort, monkeypatch):
    async with AsyncExitStack() as stack:
        parent, peer, duplicate, _ = await stack.enter_async_context(multicast_pair(family))
        duplicate.close()
        clone = await ready_clone(stack, parent, maxSendRate=8)
        tx = clone.transports[0]
        waiting = asyncio.Event()
        wait_for_change = tx._wait_for_send_change

        async def observe_wait(delay, context):
            waiting.set()
            await wait_for_change(delay, context)

        monkeypatch.setattr(tx, "_wait_for_send_change", observe_wait)
        await publish(peer, (clone, b"a"))
        await clone.send(b"b")
        await asyncio.wait_for(waiting.wait(), 2)
        if abort:
            await asyncio.wait_for(parent.abort_group(), 2)
        else:
            # Timing out a Close waiter must not abandon the accepted Send.
            closing = clone.close()
            closing.cancel()
            with pytest.raises(asyncio.CancelledError):
                await closing
            parent.default_property("maxSendRate")
            data, source = await asyncio.to_thread(peer.recvfrom, 2048)
            assert data == b"b" and source[1] == clone.local_endpoint.port
        await clone.wait_closed(timeout=2)
        assert not tx._send_tasks and not clone.multicast_open
        outcomes = [e["name"] for e in clone.get_event_history() if e["name"] in {"sent", "send_error"}]
        assert outcomes == ["sent", "send_error" if abort else "sent"]
        assert_free(family, clone.local_endpoint.port)
        if abort:
            assert_free(family, parent.local_endpoint.port)
            peer.setblocking(False)
            with pytest.raises(BlockingIOError):
                peer.recvfrom(2048)
        else:
            await publish(peer, (parent, b"still open"))


@asynccontextmanager
async def controlled_publisher(family, monkeypatch):
    """Keep actual port conflicts and release observable without optional bindings."""
    host, group = addresses(family)
    publications = []

    class Publication:
        def __init__(self, source, port):
            self.sock = socket.socket(family, socket.SOCK_DGRAM)
            self.sock.bind((source, port or 0))
            self.address = self.sock.getsockname()[:2]
            self.removed = 0
            publications.append(self)

        def local_addr(self):
            return self.address

        def remove(self):
            self.removed += 1
            self.sock.close()

    class Context:
        def add_publication(self, destination, port, *, source, source_port, **kwargs):
            assert destination == group and port == 5000
            return Publication(source, source_port)

    provider = SimpleNamespace(Context=Context, AsyncPublication=lambda pub, loop: pub)
    monkeypatch.setattr(transports, "mctx_core", provider)
    props = taps.TransportProperties().unreliable_datagram()
    props.set_property("direction", "Unidirectional Send").set_property("isolateSession", True)
    pre = taps.Preconnection(
        local_endpoint=taps.LocalEndpoint().with_address(host),
        remote_endpoint=taps.RemoteEndpoint().with_multicast_group_ip(group).with_port(5000).with_protocol("udp"),
        transport_properties=props, security_parameters=taps.SecurityParameters.disabled(),
    )
    async with AsyncExitStack() as stack:
        parent = await pre.initiate(timeout=2)
        stack.push_async_callback(parent.close)
        assert parent.connection_context is not pre.connection_context
        yield parent, publications, stack
    assert all(pub.removed == 1 for pub in publications)


@pytest.mark.parametrize("action", ["reject", "abort", "close_group", "abort_group"])
async def test_publication_interrupted_during_start(family, monkeypatch, action):
    started, stopped = asyncio.Event(), []

    class Gate(taps.Framer):
        async def start(self, connection):
            started.set()
            if action == "reject":
                raise RuntimeError("Framer rejected publication")
            await asyncio.Event().wait()

        async def stop(self, connection):
            await asyncio.sleep(0)
            stopped.append(connection)

    async with controlled_publisher(family, monkeypatch) as (parent, pubs, stack):
        clone = await parent.clone(framer=Gate(), connection_properties={"maxSendRate": 8})
        stack.push_async_callback(clone.close)
        await asyncio.wait_for(started.wait(), 2)
        assert parent.get_property("maxSendRate") == "Unlimited"
        if action == "reject":
            with pytest.raises(RuntimeError, match="Framer rejected"):
                await clone.wait_ready(timeout=2)
        else:
            waiting = asyncio.create_task(clone.wait_ready())
            await asyncio.sleep(0)
            waiting.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiting
            assert not clone.race_task.done() and pubs[1].removed == 0
            if action == "abort":
                clone.abort()
            elif action == "close_group":
                await asyncio.wait_for(parent.close_group(), 2)
            else:
                await asyncio.wait_for(parent.abort_group(), 2)
        await clone.wait_closed(timeout=2)
        assert stopped == [clone] and pubs[1].removed == 1
        assert clone.race_task.done() and not clone.pending and not clone.transports
        assert clone.connection_group is None and not clone.multicast_open
        assert_free(family, pubs[1].address[1])
        assert parent.get_property("maxSendRate") == "Unlimited"
        if action.endswith("_group"):
            assert pubs[0].removed == 1 and parent.connection_group is None
        else:
            assert pubs[0].removed == 0 and parent.grouped_connections() == [parent]
            retry = await ready_clone(stack, parent)
            assert retry.connection_context is parent.connection_context


async def test_abort_interrupts_blocked_outbound_framer(family, monkeypatch):
    started, cancelled = asyncio.Event(), asyncio.Event()

    class Gate(taps.Framer):
        async def new_sent_message(self, connection, data, context, end_of_message):
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()

    async with controlled_publisher(family, monkeypatch) as (parent, pubs, stack):
        clone = await parent.clone(framer=Gate())
        stack.push_async_callback(clone.close)
        await clone.wait_ready(timeout=2)
        await clone.send(b"blocked")
        await asyncio.wait_for(started.wait(), 2)
        clone.abort()
        await clone.wait_closed(timeout=2)
        assert cancelled.is_set() and not clone.transports[0]._send_tasks
        assert pubs[1].removed == 1 and parent.grouped_connections() == [parent]
        assert_free(family, pubs[1].address[1])
        outcomes = {"sent", "expired", "send_error", "closed", "connection_error"}
        assert [e["name"] for e in clone.get_event_history() if e["name"] in outcomes] == [
            "send_error", "connection_error",
        ]


async def test_cancel_repeated_close_during_setup_cleanup(family, monkeypatch):
    started, stopping, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

    class Gate(taps.Framer):
        async def start(self, connection):
            started.set()
            await asyncio.Event().wait()

        async def stop(self, connection):
            stopping.set()
            await release.wait()

    async with controlled_publisher(family, monkeypatch) as (parent, pubs, stack):
        clone = await parent.clone(framer=Gate())
        stack.push_async_callback(clone.close)
        try:
            await asyncio.wait_for(started.wait(), 2)
            closing = clone.close()
            await asyncio.wait_for(stopping.wait(), 2)
            # The transport has been detached, but shutdown still owns its Framer.
            second = clone.close()
            second.cancel()
            with pytest.raises(asyncio.CancelledError):
                await second
            assert not closing.done()
        finally:
            release.set()
        await asyncio.wait_for(closing, 2)
        await clone.wait_closed(timeout=2)
        assert pubs[1].removed == 1 and not clone.pending
        assert_free(family, pubs[1].address[1])
        assert parent.grouped_connections() == [parent]


async def test_shared_override_failure_restores_live_window(family, monkeypatch):
    async with controlled_publisher(family, monkeypatch) as (parent, pubs, stack):
        first = await ready_clone(stack, parent)
        parent.set_property("maxSendRate", 16000)
        tx = first.transports[0]
        apply = tx.apply_connection_properties

        def reject(*, strict_property=None):
            if strict_property == "connCapacityProfile":
                raise RuntimeError("rejected second setting")
            apply(strict_property=strict_property)

        with monkeypatch.context() as patch:
            patch.setattr(tx, "apply_connection_properties", reject)
            failed = await parent.clone(connection_properties={"maxSendRate": 8, "connCapacityProfile": "Scavenger"})
            with pytest.raises(RuntimeError, match="rejected second setting"):
                await failed.wait_ready(timeout=2)
        assert failed.connection_group is None and not failed.transports and not failed.multicast_open
        assert set(parent.grouped_connections()) == {parent, first}
        assert pubs[-1].removed == 1
        assert_free(family, pubs[-1].address[1])
        for member in (parent, first):
            assert member.get_property("maxSendRate") == 16000
            assert member.get_property("connCapacityProfile") == "Default"
            assert member.transports[0]._send_window.byte_limit == 2000


async def test_stop_failure_still_releases_publication(family, monkeypatch):
    class BrokenStop(taps.Framer):
        async def stop(self, connection):
            raise RuntimeError("Framer stop failed")

    async with controlled_publisher(family, monkeypatch) as (parent, pubs, stack):
        clone = await parent.clone(framer=BrokenStop())
        stack.push_async_callback(clone.close)
        await clone.wait_ready(timeout=2)
        await clone.close()
        await clone.wait_closed(timeout=2)
        assert isinstance(clone.last_error, RuntimeError)
        assert pubs[1].removed == 1 and not clone.multicast_open
        assert_free(family, clone.local_endpoint.port)
        assert parent.grouped_connections() == [parent] and pubs[0].removed == 0
