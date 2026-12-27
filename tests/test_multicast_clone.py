"""RFC 9623 section 10.5: clone a receiver, not the publisher's socket."""
import asyncio
import socket
from types import SimpleNamespace

import pytest
from test_udp_recv_rate import multicast_receiver, until
from test_udp_throughput import open_peer
from test_udp_wildcard_throughput import peaks

import pytaps as taps
from pytaps import transports
from pytaps.listener import Listener


pytestmark = pytest.mark.asyncio
families = pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6], ids=["ipv4", "ipv6"])
modes = pytest.mark.parametrize("ssm", [False, True], ids=["asm", "ssm"])


@families
@modes
@pytest.mark.parametrize("abort", [False, True], ids=["close", "abort"])
async def test_live_receiver_clone_lifecycle(family, ssm, abort):
    async with multicast_receiver("Unlimited", family=family, ssm=ssm) as (listener, peer, other, addr, stack):
        joined = listener._join_ctx
        parent = await open_peer(listener, peer, addr)
        stack.push_async_callback(parent.close)
        listener.set_new_connection_limit(1)
        parent.set_property("groupConnLimit", 2)
        parent.set_property("connPriority", 20)
        peer.sendto(b"not replayed", addr)
        await until(lambda: parent.transports[0].recv_buffer)
        clone = await parent.clone()
        stack.push_async_callback(clone.close)
        assert await clone.wait_ready(timeout=1) is clone
        assert clone.get_property("canReceive") and not clone.get_property("canSend")
        assert clone.local_endpoint.multicast_group == addr[0]
        assert clone.local_endpoint.multicast_source == (peer.getsockname()[0] if ssm else None)
        assert clone.remote_endpoint.port == peer.getsockname()[1]
        assert clone.connection_context is parent.connection_context
        assert clone.get_property("connPriority") == 20
        clone.set_property("connPriority", 30)
        assert parent.get_property("connPriority") == 20
        assert (await parent.receive(timeout=1)).data == b"not replayed"
        assert [event["name"] for event in clone.get_event_history()].count("ready") == 1

        # A local clone consumes neither the Listener's admission limit nor
        # the group's peer limit. Same address, distinct source port.
        sibling = await open_peer(listener, other, addr)
        stack.push_async_callback(sibling.close)
        assert set(parent.grouped_connections()) == {parent, clone, sibling}
        assert listener._join_ctx is joined and len(listener.get_property("multicastSubscriptions")) == 1
        clone.set_property("maxRecvRate", 8000)
        assert parent.get_property("maxRecvRate") == sibling.get_property("maxRecvRate") == 8000
        for payload in (b"x" * 1000, b"y"):
            peer.sendto(payload, addr)
        for conn in (parent, clone):
            assert (await conn.receive(timeout=0.5)).data == b"x" * 1000
        pending = asyncio.create_task(clone.receive())
        await until(lambda: clone.transports[0].waiters)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        parent.default_property("maxRecvRate")
        assert (await clone.receive(timeout=1)).data == b"y"
        assert (await parent.receive(timeout=1)).data == b"y"
        other.sendto(b"only sibling", addr)
        assert (await sibling.receive(timeout=1)).data == b"only sibling"

        if abort:
            parent.abort()
        else:
            await parent.close()
        await parent.wait_closed(timeout=1)
        assert listener.active_ports[peer.getsockname()[:2]] is clone
        peer.sendto(b"still live", addr)
        assert (await clone.receive(timeout=1)).data == b"still live"
        assert not listener._accepted_connections
        with pytest.raises(ConnectionError):
            await parent.clone()
        pending = asyncio.create_task(clone.receive())
        await until(lambda: clone.transports[0].waiters)
        if abort:
            await clone.abort_group()
        else:
            await clone.close_group()
        with pytest.raises(ConnectionError):
            await pending
        for conn in (parent, clone, sibling):
            terminal = [e["name"] for e in conn.get_event_history() if e["name"] in {"closed", "connection_error"}]
            assert terminal == ["connection_error" if abort else "closed"]
        assert not listener.active_ports and not joined["closed"]
        listener.set_new_connection_limit(1)
        replacement = await open_peer(listener, peer, addr)
        stack.push_async_callback(replacement.close)
        assert replacement.get_property("groupSize") == 1
        await replacement.close()
        await listener.stop()
        assert joined["closed"] and not listener._draining_multicast
        snapshot = listener.connection_context.get_snapshot()
        assert snapshot["connectionCounts"]["active"] == snapshot["connectionGroups"] == 0


@families
@modes
async def test_stopped_listener_drains_clones_without_admitting_new_sources(family, ssm):
    async with multicast_receiver("Unlimited", family=family, ssm=ssm) as (listener, peer, other, addr, stack):
        joined = listener._join_ctx
        parent = await open_peer(listener, peer, addr)
        stack.push_async_callback(parent.close)
        clone = await parent.clone()
        stack.push_async_callback(clone.close)
        last = await clone.clone()
        stack.push_async_callback(last.close)
        await clone.close()
        await listener.stop()
        await listener.stop()
        assert not joined["closed"]
        other.sendto(b"ignored", addr)
        peer.sendto(b"draining", addr)
        for conn in (parent, last):
            assert (await conn.receive(timeout=1)).data == b"draining"
        assert len(listener.active_ports) == 1
        with pytest.raises(ConnectionAbortedError):
            await listener.accept(timeout=1)
        parent.abort()
        peer.sendto(b"last", addr)
        assert (await last.receive(timeout=1)).data == b"last"
        await last.close()
        assert joined["closed"] and not listener.active_ports and not listener._draining_multicast
        # A closed flag alone doesn't show that the native descriptor and
        # the metadata reader's duplicate both released the wildcard port.
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.bind(("", addr[1]))


@families
@modes
async def test_clone_framer_does_not_block_or_consume_parent_input(family, ssm):
    entered, resume = asyncio.Event(), asyncio.Event()

    class Envelope(taps.Framer):
        async def handle_received_data(self, connection):
            data, ctx, eom = self.parse(connection)
            assert eom
            entered.set()
            await resume.wait()
            self.advance_receive_cursor(connection, len(data))
            self.deliver(connection, ctx, data[1:])

    async with multicast_receiver("Unlimited", family=family, ssm=ssm) as (listener, peer, _, addr, stack):
        parent = await open_peer(listener, peer, addr)
        stack.push_async_callback(parent.close)
        clone = await parent.clone(framer=Envelope())
        stack.push_async_callback(clone.close)
        child = await clone.clone()
        stack.push_async_callback(child.close)
        assert clone.framer_stack is not child.framer_stack
        for wire in (b":a", b":b"):
            peer.sendto(wire, addr)
        await asyncio.wait_for(entered.wait(), 1)
        assert [(await parent.receive(timeout=1)).data for _ in range(2)] == [b":a", b":b"]
        resume.set()
        for conn in (child, clone):
            assert [(await conn.receive(timeout=1)).data for _ in range(2)] == [b"a", b"b"]


def simulated_listener():
    local = taps.LocalEndpoint().with_any_source_multicast_group_ip("239.1.1.1").with_port(5000)
    props = taps.TransportProperties().unreliable_datagram().allow_unchecked_receive()
    props.set_property("direction", "Unidirectional Receive")
    listener = Listener(taps.Preconnection(local_endpoint=local, transport_properties=props))
    listener._mark_listening()
    return listener


async def test_stop_reaps_all_unclaimed_publishers_but_not_an_accepted_clone():
    listener = simulated_listener()
    pre = listener.preconnection
    for port in range(6000, 6004):
        pre.got_mc(listener, b"open", port, source_address="192.0.2.2")
    parent = await listener.accept(timeout=1)
    clone = await parent.clone(connection_properties={"connPriority": 15})
    assert clone.get_property("connPriority") == 15
    assert parent.get_property("connPriority") != 15
    await parent.close()
    await listener.stop()
    assert listener.active_ports == {("192.0.2.2", 6000): clone}
    assert clone.grouped_connections() == [clone]
    pre.got_mc(listener, b"after stop", 6000, source_address="192.0.2.2")
    assert (await clone.receive(timeout=1)).data == b"after stop"
    await clone.close()
    assert not listener.active_ports
    assert pre.connection_context.get_snapshot()["connectionCounts"]["active"] == 0


async def test_single_ingress_window_survives_parent_close(monkeypatch):
    listener = simulated_listener()
    now = transports.time.time()
    monkeypatch.setattr(transports, "time", SimpleNamespace(time=lambda: now))

    def feed(count):
        nonlocal now
        for _ in range(count):
            now += 0.0625
            listener.preconnection.got_mc(listener, bytes(100), 6000, source_address="192.0.2.2",
                                          arrival=now, ingress_path=("239.1.1.1", "rx1"), ecn=0)

    feed(1)
    parent = await listener.accept(timeout=1)
    try:
        clone = await parent.clone()
        extra = await clone.clone()
        feed(8)
        await parent.close()
        feed(8)
        ctx = clone.connection_context
        assert peaks(ctx) == {("192.0.2.2", 6000, "239.1.1.1", "rx1"): (1, 12800)}
        feed(8)
        assert peaks(ctx) == {("192.0.2.2", 6000, "239.1.1.1", "rx1"): (2, 12800)}
        for conn in (clone, extra):
            assert (await conn.receive(timeout=1)).get("ecn") == 0
            assert len(conn.transports[0].recv_buffer) == 23
        await extra.close_group()
    finally:
        await listener.stop()


@pytest.mark.parametrize("action", ["fail", "cancel", "abort_group"])
async def test_failed_or_cancelled_clone_unwinds_only_its_own_setup(action):
    entered, stopped = asyncio.Event(), []

    class Pending(taps.Framer):
        async def start(self, connection):
            entered.set()
            if action == "fail":
                raise RuntimeError("Framer failed")
            await asyncio.Event().wait()

        async def stop(self, connection):
            stopped.append(connection)

    listener = simulated_listener()
    pre = listener.preconnection
    pre.got_mc(listener, b"open", 6000, source_address="192.0.2.2")
    parent = await listener.accept(timeout=1)
    try:
        assert (await parent.receive(timeout=1)).data == b"open"
        pending = asyncio.create_task(parent.clone(framer=Pending()))
        await asyncio.wait_for(entered.wait(), 1)
        if action == "cancel":
            pending.cancel()
        elif action == "abort_group":
            await asyncio.wait_for(parent.abort_group(), 1)
        with pytest.raises(RuntimeError if action == "fail" else asyncio.CancelledError):
            await asyncio.wait_for(pending, 1)
        assert len(stopped) == 1 and stopped[0].connection_group is None
        assert stopped[0].transports[0]._decoder is None
        if action != "abort_group":
            assert parent.grouped_connections() == [parent]
            pre.got_mc(listener, b"live", 6000, source_address="192.0.2.2")
            assert (await parent.receive(timeout=1)).data == b"live"
        else:
            assert not listener.active_ports
    finally:
        await parent.close()
        await listener.stop()
    assert listener.connection_context.get_snapshot()["connectionCounts"]["active"] == 0
