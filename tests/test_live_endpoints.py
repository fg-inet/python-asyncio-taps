"""RFC 9622 section 7.5: endpoint edits must reach the live transports."""
import asyncio

import pytest
from test_listener_views import HOSTS, PROTOCOLS
from test_pool import LengthPrefixFramer, service
from test_pool_clone import clone_pool, identify, open_pool
from test_pool_handover import configure as vpn
from test_pool_multipath import PROTOCOLS as SOCKETS, configure, loopback as loopback, paths, update
from test_quic_integration import _wait_until

import pytaps as taps

pytestmark = pytest.mark.asyncio


@HOSTS
@PROTOCOLS
@pytest.mark.parametrize("side", ["local", "remote"])
async def test_last_endpoint_aborts_only_its_pool(host, protocol, side):
    async with service(protocol, host) as (pre, accept, stack):
        pre.set_property("multipath", "Active")
        parent = await open_pool(pre, stack)
        peers = await identify(parent, accept, b"parent")
        child = await clone_pool(parent, stack)
        await identify(child, accept, b"child")
        members = list(child._pool._members)
        waiting = asyncio.create_task(child.receive(timeout=2))
        # On Python 3.11 wait_for schedules the Receive in a separate task.
        await _wait_until(lambda: bool(child._receive_waiters))
        current = getattr(child, side + "_endpoint")
        assert not getattr(child, "remove_" + side)([current.clone(), current])
        assert child._is_terminal()
        assert not child.get_reestablishment_candidates()
        with pytest.raises(ConnectionError, match="Endpoint"):
            await waiting
        await child.wait_closed(timeout=3)
        assert all(m._is_terminal() for m in members)
        assert not child._pool._members and not child._pool._readers and not child._pool._reapers
        assert not child._pool._held and not child._pool._repair and not child._pool._handover
        assert parent.grouped_connections() == [parent]
        await parent.send(b"unaffected")
        assert (await peers[0].receive(timeout=2)).data == b"unaffected"


@HOSTS
@PROTOCOLS
async def test_single_socket_never_reports_an_unconnected_peer(host, protocol):
    async with service(protocol, host) as (pre, accept, stack):
        conn = await pre.initiate(timeout=4)
        stack.push_async_callback(conn.close)
        await conn.send(b"before")
        peer = await accept()
        assert (await peer.receive(timeout=2)).data == b"before"
        active = conn.remote_endpoint.clone()
        extra = active.clone().with_port(1234 if active.port != 1234 else 1235)
        before = len(conn.remote_endpoints)
        assert len(conn.add_remote([extra, extra.clone()])) == before + 1
        assert len(conn.remove_remote([extra])) == before
        conn.remove_remote([extra])
        assert conn.remote_endpoint.port == active.port
        conn.add_remote([extra])
        conn.remove_remote([active])
        assert conn._is_terminal()
        await conn.wait_closed(timeout=3)


@HOSTS
@PROTOCOLS
@pytest.mark.parametrize("policy", ["Handover", "Aggregate", "Interactive"])
async def test_remote_replacement_preserves_view_and_sibling(host, protocol, policy):
    async with (service(protocol, host) as (pre, accept, stack),
                service(protocol, host) as (other, replacement, _)):
        vpn(pre, host)
        pre.set_property("multipathPolicy", policy)
        pool = await open_pool(pre, stack)
        await identify(pool, accept, b"old")
        previous = pool.get_property("currentPath")
        changes = []

        async def changed(old, new, connection):
            changes.append((old, new, connection))

        pool.on_path_change(changed)
        # Clone before adding a new destination: concurrent policies can
        # now recruit it immediately on any pool that knows about it.
        child = await clone_pool(pool, stack)
        peers = await identify(child, accept, b"sibling")
        waiting = asyncio.create_task(pool.receive(timeout=4))
        await _wait_until(lambda: bool(pool._receive_waiters))
        target = other.remote_endpoint.clone()
        pool.add_remote([target.clone().with_network_view("outside"), target, target])
        target.with_port(1)
        old = list(pool._pool._members)
        pool.remove_remote([pre.remote_endpoint])
        assert all(m._is_terminal() for m in old)
        assert pool.get_property("currentPath") == previous and not changes
        await pool.send(b"held")
        peer = await replacement()
        assert (await peer.receive(timeout=2)).data == b"held"
        await peer.send(b"reply")
        assert (await waiting).data == b"reply"
        await _wait_until(lambda: pool.get_property("poolSize") == 2)
        assert changes == [(previous, pool.get_property("currentPath"), pool)]
        assert all(m.remote_endpoint.port == other.remote_endpoint.port and m.local_endpoint.network_view == "work"
                   for m in pool._pool._members)
        await child.send(b"original")
        assert (await peers[0].receive(timeout=2)).data == b"original"
        await pool.close_group()
        assert not pre.connection_context._policy_dependents


@HOSTS
@PROTOCOLS
async def test_incompatible_replacements_are_not_usable(host, protocol):
    async with (service(protocol, host) as (pre, _, stack), service(protocol, host) as (other, _, _)):
        vpn(pre, host)
        pool = await open_pool(pre, stack)
        target = other.remote_endpoint
        pool.add_remote([target.clone().with_network_view("outside"),
                         target.clone().with_hostname("other.invalid"),
                         target.clone().with_protocol("udp" if protocol != "udp" else "tcp")])
        pool.remove_remote([pool.remote_endpoint])
        assert pool._is_terminal()
        await pool.wait_closed(timeout=2)
        assert not pool._pool._members and not pool._pool._joining
        assert not pre.connection_context._policy_dependents


def local(host, interface, view="work"):
    return taps.LocalEndpoint().with_address(host).with_interface(interface).with_network_view(view)


@HOSTS
@PROTOCOLS
@pytest.mark.usefixtures("loopback")
async def test_explicit_local_handover_with_both_links_up(host, protocol):
    async with service(protocol, host) as (pre, accept, stack):
        configure(pre, "Handover")
        update(pre, (host, host))
        a, b = local(host, "alpha"), local(host, "beta")
        pre.local_endpoints = [a]
        pool = await open_pool(pre, stack)
        peers = await identify(pool, accept, b"parent")
        pool.add_local([b, b.clone()])
        assert len(list(pool._pool._paths())) == 1
        child = await clone_pool(pool, stack)
        siblings = await identify(child, accept, b"child")
        assert paths(pool) == paths(child) == {"alpha"}
        pool.remove_local([a])
        await pool.send(b"after")
        await _wait_until(lambda: paths(pool) == {"beta"} and pool.get_property("poolSize") == 2)
        if protocol == "quic":
            await _wait_until(lambda: child.local_endpoint.interface == "beta")
            assert pool._pool._members[0].quic_association.path_validation_successes == 1
            peer = peers[0]
        else:
            peer = await accept()
            assert paths(child) == {"alpha"}
        assert (await peer.receive(timeout=2)).data == b"after"
        await child.send(b"child")
        assert (await siblings[0].receive(timeout=2)).data == b"child"
        assert not list(pool._pool._paths())
        if protocol == "quic":
            child.remove_local([child.local_endpoint])
            await child.wait_closed(timeout=3)
            await pool.send(b"independent")
            assert (await peers[1].receive(timeout=2)).data == b"independent"
        await pool.close_group()
        assert not pool._pool._held and not pool._pool._reapers


@HOSTS
@PROTOCOLS
@pytest.mark.parametrize("mode", ["Aggregate", "Interactive"])
@pytest.mark.usefixtures("loopback")
async def test_concurrent_remove_readd_and_repair(host, protocol, mode):
    async with service(protocol, host) as (pre, _, stack):
        configure(pre, mode)
        update(pre, (host, host))
        a, b = local(host, "alpha"), local(host, "beta")
        pre.local_endpoints = [a]
        pool = await open_pool(pre, stack)
        pool.add_local([local(host, "beta", "outside")])
        assert not list(pool._pool._paths())
        pool.add_local([b])
        await _wait_until(lambda: paths(pool) == {"alpha", "beta"})
        beta = next(m for m in pool._pool._live if m.local_endpoint.interface == "beta")
        pool.remove_local([b])
        assert beta._is_terminal() and paths(pool) == {"alpha"}
        update(pre, (host, host), devices=("alpha",))
        update(pre, (host, host))
        await _wait_until(lambda: pool.get_property("poolSize") == 2)
        assert paths(pool) == {"alpha"} and not list(pool._pool._paths())
        child = await clone_pool(pool, stack)
        assert paths(child) == {"alpha"}
        pool.add_local([b])
        await _wait_until(lambda: paths(pool) == {"alpha", "beta"})
        pool.remove_local([pool.local_endpoint])
        assert paths(pool) == {"beta"} and pool.local_endpoint.interface == "beta"
        assert paths(child) == {"alpha"}
        pool.remove_local([b])
        await pool.wait_closed(timeout=2)
        assert not pool._pool._members and not pool._pool._repair


@HOSTS
@pytest.mark.usefixtures("loopback")
async def test_quic_local_handover_does_not_move_a_clone_on_another_peer(host):
    async with (service("quic", host) as (pre, accept, stack),
                service("quic", host) as (other, backup, _)):
        configure(pre, "Handover")
        update(pre, (host, host))
        pool = await open_pool(pre, stack)
        child = await clone_pool(pool, stack)
        peers = await identify(child, accept, b"sibling")
        old = child._pool._members[0].quic_association
        writers = [m.transports[0].writer for m in pool._pool._live]
        pool.add_remote([other.remote_endpoint])
        pool.remove_remote([pre.remote_endpoint])
        await _wait_until(lambda: pool.remote_endpoint.port == other.remote_endpoint.port and
                          pool.get_property("poolSize") == 2)
        await identify(pool, backup, b"backup")
        assert all(w.is_closing() for w in writers)
        pool.remove_local([local(host, "alpha")])
        await _wait_until(lambda: paths(pool) == {"beta"})
        assert paths(child) == {"alpha"} and child._pool._handover is None
        assert not old.path_validation_successes
        await child.send(b"original")
        assert (await peers[0].receive(timeout=2)).data == b"original"
        await pool.close_group()


@HOSTS
@pytest.mark.usefixtures("loopback")
async def test_quic_validation_on_nonpooled_connection(host):
    async with service("quic", host) as (pre, accept, stack):
        configure(pre, "Handover")
        update(pre, (host, host))
        a, b = local(host, "alpha"), local(host, "beta")
        pre.local_endpoints = [a]
        conn = await pre.initiate(timeout=4)
        stack.push_async_callback(conn.close_group)
        await conn.send(b"before")
        peer = await accept()
        assert (await peer.receive(timeout=2)).data == b"before"
        stream = await conn.clone()
        conn.add_local([b])
        conn.remove_local([conn.local_endpoint])
        await conn.send(b"after")
        assert (await peer.receive(timeout=3)).data == b"after"
        assert stream.local_endpoint.interface == conn.local_endpoint.interface == "beta"
        assert conn.quic_association.path_validation_successes == 1
        with pytest.raises(ValueError, match="withdrawn"):
            await conn.migrate_path(a)


@HOSTS
@SOCKETS
@pytest.mark.parametrize("multipath", ["Disabled", "Passive"])
async def test_no_active_switch_without_permission(host, protocol, multipath):
    async with (service(protocol, host) as (pre, _, stack),
                service(protocol, host) as (other, _, _)):
        pre.set_property("multipath", multipath)
        pool = await open_pool(pre, stack)
        pool.add_remote([other.remote_endpoint])
        pool.remove_remote([pool.remote_endpoint])
        assert pool._is_terminal()
        await pool.wait_closed(timeout=3)
        assert not pool._pool._members


@HOSTS
async def test_last_alternative_removed_during_handshake(host):
    entered, cancelled = asyncio.Event(), asyncio.Event()

    class Gate(LengthPrefixFramer):
        async def start(self, connection):
            if connection.remote_endpoint.port == other.remote_endpoint.port:
                entered.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()

    async with (service("tls-tcp", host) as (pre, _, stack),
                service("tls-tcp", host) as (other, _, _)):
        pre.framers = [Gate()]
        pre.set_property("multipath", "Active")
        pool = await open_pool(pre, stack)
        pool.add_remote([other.remote_endpoint])
        pool.remove_remote([pool.remote_endpoint])
        await pool.send(b"unassigned")
        await asyncio.wait_for(entered.wait(), 2)
        pool.remove_remote([other.remote_endpoint])
        await pool.wait_closed(timeout=3)
        assert cancelled.is_set()
        assert not pool._pool._held and not pool._pool._joining and not pool._pool._reapers
        assert not pool._send_calls
        assert [e["name"] for e in pool.get_event_history() if e["name"] in ("sent", "send_error")] == ["send_error"]


@HOSTS
@PROTOCOLS
async def test_unused_local_port_and_unknown_removals_do_not_disrupt_delivery(host, protocol):
    async with service(protocol, host) as (pre, accept, stack):
        pool = await open_pool(pre, stack)
        peers = await identify(pool, accept, b"initial")
        unused = pool.local_endpoint.clone().with_port(1)
        pool.add_local([unused])
        pool.remove_local([unused, taps.LocalEndpoint()])
        pool.remove_local([unused])
        with pytest.raises(TypeError):
            pool.add_local([unused, pool.remote_endpoint])
        assert all(ep.port != 1 for ep in pool.local_endpoints)
        await pool.send(b"live")
        assert (await peers[0].receive(timeout=2)).data == b"live"
        assert pool.get_property("poolSize") == 2


@HOSTS
@PROTOCOLS
@pytest.mark.usefixtures("loopback")
async def test_withdraw_auto_discovered_secondary_without_prior_add(host, protocol):
    async with service(protocol, host) as (pre, _, stack):
        configure(pre)
        update(pre, (host, host))
        pool = await open_pool(pre, stack)
        assert paths(pool) == {"alpha", "beta"}
        pool.remove_local([local(host, "beta")])
        assert paths(pool) == {"alpha"}
        await _wait_until(lambda: pool.get_property("poolSize") == 2)
        assert paths(pool) == {"alpha"}
        pool.add_local([local(host, "beta")])
        await _wait_until(lambda: paths(pool) == {"alpha", "beta"})


@HOSTS
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp", "quic"])
async def test_assigned_send_is_not_replayed_on_remote_switch(host, protocol):
    attempts, events = [], []
    started = asyncio.Event()

    class Gate(LengthPrefixFramer):
        async def new_sent_message(self, connection, data, context, end_of_message):
            attempts.append(data)
            if data == b"assigned":
                started.set()
                await asyncio.Event().wait()
            return await super().new_sent_message(connection, data, context, end_of_message)

    async def failed(context, reason, connection):
        events.append(("failed", context.message_id))

    async def sent(context, connection):
        events.append(("sent", context.message_id))

    async with (service(protocol, host) as (pre, _, stack),
                service(protocol, host) as (other, accept, _)):
        pre.set_property("multipath", "Active")
        pre.framers = [Gate()]
        pool = await open_pool(pre, stack)
        pool.on_sent(sent)
        pool.on_send_error(failed)
        pool.add_remote([other.remote_endpoint])
        first = await pool.send(b"assigned")
        await asyncio.wait_for(started.wait(), 2)
        pool.remove_remote([pool.remote_endpoint])
        second = await pool.send(b"next")
        peer = await accept()
        assert (await peer.receive(timeout=2)).data == b"next"
        await _wait_until(lambda: len(events) >= 2)
        assert sorted(events) == [("failed", first), ("sent", second)]
        assert attempts == [b"assigned", b"next"]
