"""Clone the public Message Connection, not its private sockets or streams."""

import asyncio

import pytest
from test_listener_views import HOSTS, PROTOCOLS, V4
from test_pool import LengthPrefixFramer, service
from test_pool_handover import configure, policy
from test_quic_integration import _wait_until

from pytaps.pool import PooledTransport

pytestmark = pytest.mark.asyncio


async def open_pool(pre, stack):
    pool = await pre.initiate(pool_size=2, timeout=4)
    stack.push_async_callback(pool.close)
    return pool


async def clone_pool(parent, stack, **kwargs):
    clone = await parent.clone(**kwargs)
    stack.push_async_callback(clone.close)
    await clone.wait_ready(timeout=4)
    return clone


async def identify(pool, accept, tag):
    peers = []
    for suffix in (b"1", b"2"):
        await pool.send(tag + suffix)
        peer = await accept()
        assert (await peer.receive(timeout=2)).data == tag + suffix
        peers.append(peer)
    return peers


@HOSTS
@PROTOCOLS
async def test_public_group_and_independent_delivery(host, protocol):
    async with service(protocol, host) as (pre, accept, stack):
        pre.set_property("isolateSession", True)
        parent = await open_pool(pre, stack)
        a = await identify(parent, accept, b"a")
        parent.set_property("msgPriority", 13)
        parent.set_property("connPriority", 7)
        child = await clone_pool(parent, stack, connection_properties={"connPriority": 2, "maxSendRate": 8000})
        b = await identify(child, accept, b"b")
        assert parent.grouped_connections() == child.grouped_connections() == [child, parent]
        assert parent.connection_context is child.connection_context is not pre.connection_context
        assert parent.connection_context.connection_counts["active"] == 2
        assert parent.get_property("maxSendRate") == 8000
        assert child.get_property("msgPriority") == 13
        child.set_property("msgPriority", 5)
        child.set_property("connPriority", 3)
        child.set_property("connCapacityProfile", "Low Latency/Interactive")
        assert parent.get_property("msgPriority") == 13
        all_members = parent._pool._members + child._pool._members
        assert len(set(all_members)) == 4
        for pool, priority in ((parent, 7), (child, 3)):
            assert pool.get_property("connPriority") == priority
            assert all(m.get_property("connPriority") == priority for m in pool._pool._members)
            assert all(m.get_property("connCapacityProfile") == "Low Latency/Interactive"
                       for m in pool._pool._members)
        if protocol == "quic":
            association = all_members[0].quic_association
            assert all(m.quic_association is association for m in all_members)
            assert all(peer.quic_association is a[0].quic_association for peer in a + b)
        else:
            assert len({peer.remote_endpoint.port for peer in a + b}) == 4
        waiting = asyncio.create_task(parent.receive(timeout=3))
        for i in (1, 0):
            payload = bytes([i])
            await b[i].send(payload)
            reply = await child.receive(timeout=2)
            assert reply.connection is child and reply.data == payload
            assert not waiting.done()
        await a[1].send(b"parent")
        assert (await waiting).data == b"parent"
        await parent.close()
        assert child.grouped_connections() == [child]
        await child.send(b"still open")
        assert (await b[0].receive(timeout=2)).data == b"still open"
        await child.close()
        assert not child.connection_context.connection_groups
        assert all(m._is_terminal() for m in all_members)
        if protocol == "quic":
            assert not association._client_transports and not association._opening_clones


@HOSTS
@PROTOCOLS
async def test_shared_rate_debt_and_live_wakeup(host, protocol):
    async with service(protocol, host) as (pre, accept, stack):
        parent = await open_pool(pre, stack)
        a = await identify(parent, accept, b"a")
        parent.set_property("maxSendRate", 32)
        now = asyncio.get_running_loop().time
        start = now()
        await parent.send(b"full")
        assert (await a[0].receive(timeout=2)).data == b"full"
        child = await clone_pool(parent, stack)
        await child.send(b"next")
        b = await accept()
        assert (await b.receive(timeout=2)).data == b"next"
        assert now() - start >= .99
        await parent.send(b"more")
        await _wait_until(lambda: bool(parent._send_calls))
        child.default_property("maxSendRate")
        assert (await a[1].receive(timeout=.6)).data == b"more"
        child.set_property("maxRecvRate", 32)
        start = now()
        await a[0].send(b"aaaa")
        assert (await parent.receive(timeout=2)).data == b"aaaa"
        await b.send(b"bbbb")
        assert (await child.receive(timeout=2)).data == b"bbbb"
        assert now() - start >= .99
        await b.send(b"wake")
        blocked = asyncio.create_task(child.receive(timeout=.7))
        await _wait_until(lambda: bool(child._pool.framer_buffer))
        assert not blocked.done()
        parent.default_property("maxRecvRate")
        assert (await blocked).data == b"wake"


@HOSTS
@PROTOCOLS
async def test_sibling_loss_and_group_shutdown(host, protocol):
    async with service(protocol, host) as (pre, accept, stack):
        parent = await open_pool(pre, stack)
        a = await identify(parent, accept, b"a")
        child = await clone_pool(parent, stack)
        b = await identify(child, accept, b"b")
        original = list(parent._pool._members)
        dead = child._pool._members[0]
        dead.abort("local failure")
        await _wait_until(lambda: dead not in child._pool._members)
        await child.send(b"surviving")
        assert (await b[1].receive(timeout=2)).data == b"surviving"
        await parent.send(b"unaffected")
        assert (await a[0].receive(timeout=2)).data == b"unaffected"
        await _wait_until(lambda: child.get_property("poolSize") == 2)
        assert parent._pool._members == original
        grandchild = await clone_pool(child, stack)
        assert grandchild.get_property("groupSize") == 3
        await child.close()
        assert grandchild.grouped_connections() == [parent, grandchild]
        if host == V4:
            await asyncio.wait_for(grandchild.close_group(), 3)
        else:
            await asyncio.wait_for(parent.abort_group(), 3)
        for conn in (parent, child, grandchild):
            assert not conn.connection_group and not conn._send_calls
            assert not conn._pool._members and not conn._pool._readers and not conn._pool._repair
            assert not conn._pool._reapers and not conn._pool._held
        assert not parent.connection_context.connection_groups


@HOSTS
@PROTOCOLS
async def test_handover_of_cloned_pools(host, protocol):
    async with service(protocol, host) as (pre, accept, stack):
        configure(pre, host)
        parent = await open_pool(pre, stack)
        a = await identify(parent, accept, b"a")
        child = await clone_pool(parent, stack)
        b = await identify(child, accept, b"b")
        policy(pre, host, available=False)
        await _wait_until(lambda: all(p._pool._handover for p in (parent, child)))
        await parent.send(b"parent")
        await child.send(b"child")
        policy(pre, host)
        await _wait_until(lambda: not any(p._pool._handover for p in (parent, child)))
        if protocol == "quic":
            association = parent._pool._members[0].quic_association
            assert association is child._pool._members[0].quic_association
            assert association.path_validation_successes == 1
            assert parent.get_property("currentPath") == child.get_property("currentPath")
            assert (await a[0].receive(timeout=2)).data == b"parent"
            assert (await b[0].receive(timeout=2)).data == b"child"
        else:
            replies = [(await (await accept()).receive(timeout=2)).data for _ in range(2)]
            assert sorted(replies) == [b"child", b"parent"]
        await _wait_until(lambda: all(p.get_property("poolSize") == 2 for p in (parent, child)))
        await parent.abort_group()
        assert not pre.connection_context._policy_dependents


@PROTOCOLS
@pytest.mark.parametrize("stop", ["reject", "close_group", "abort_group", "cancel"])
async def test_second_private_open_cannot_leak_or_commit(protocol, stop):
    entered = asyncio.Event()
    opened = []

    class Gate(LengthPrefixFramer):
        async def start(self, connection):
            opened.append(connection)
            if len(opened) == 2:
                entered.set()
                if stop == "reject":
                    raise ConnectionError("second member rejected")
                await asyncio.Event().wait()

    async with service(protocol) as (pre, accept, stack):
        parent = await open_pool(pre, stack)
        peers = await identify(parent, accept, b"a")
        original = list(parent._pool._members)

        async def establish():
            return await clone_pool(parent, stack, framer=Gate(), connection_properties={"maxSendRate": 8})

        pending = asyncio.create_task(establish())
        await asyncio.wait_for(entered.wait(), 3)
        assert parent.get_property("maxSendRate") == "Unlimited"
        if stop in ("close_group", "abort_group"):
            await asyncio.wait_for(getattr(parent, stop)(), 3)
        elif stop == "cancel":
            if protocol == "quic":
                pending.cancel()
            else:
                child = next(c for c in parent.grouped_connections() if c is not parent)
                child.abort()
                await child.wait_closed(timeout=3)
        with pytest.raises((asyncio.CancelledError, ConnectionError, RuntimeError)):
            await asyncio.wait_for(pending, 3)
        assert all(m._is_terminal() and m.connection_group is None for m in opened)
        if stop in ("reject", "cancel"):
            assert parent.grouped_connections() == [parent]
            assert set(original[0].grouped_connections()) == set(original)
            assert parent.get_property("maxSendRate") == "Unlimited"
            await parent.send(b"usable")
            assert (await peers[0].receive(timeout=2)).data == b"usable"
        else:
            assert not parent.connection_context.connection_groups
            assert not parent._pool._members and not parent._pool._readers
        if protocol == "quic":
            assert not original[0].quic_association._opening_clones


@PROTOCOLS
async def test_rejected_clone_overrides_restore_both_budgets(protocol, monkeypatch):
    async with service(protocol) as (pre, accept, stack):
        parent = await open_pool(pre, stack)
        peers = await identify(parent, accept, b"a")
        parent.set_property("maxSendRate", 8000)
        apply = PooledTransport.apply_connection_properties

        def reject(pool, *, strict_property=None):
            if pool is not parent._pool and strict_property == "maxSendRate":
                raise RuntimeError("clone rate rejected")
            apply(pool, strict_property=strict_property)

        with monkeypatch.context() as patch:
            patch.setattr(PooledTransport, "apply_connection_properties", reject)
            with pytest.raises(RuntimeError, match="clone rate rejected"):
                await clone_pool(parent, stack, connection_properties={"maxRecvRate": 8, "maxSendRate": 8})
        assert parent.grouped_connections() == [parent]
        assert parent.get_property("maxRecvRate") == "Unlimited"
        assert parent.get_property("maxSendRate") == 8000
        assert parent._pool._recv_window.byte_limit is None and parent._pool._send_window.byte_limit == 1000
        assert all(m.get_property("maxSendRate") == 8000 for m in parent._pool._members)
        await parent.send(b"restored")
        assert (await peers[0].receive(timeout=2)).data == b"restored"


async def test_pooled_quic_rejects_non_stream_clone_before_allocating():
    async with service("quic") as (pre, _, stack):
        parent = await open_pool(pre, stack)
        for prop, value in (("_pytaps.quicTransportMode", "Datagram"),
                            ("_pytaps.quicStreamType", "Unidirectional")):
            with pytest.raises(ValueError, match="bidirectional"):
                await parent.clone(connection_properties={prop: value})
        assert parent.grouped_connections() == [parent]
        assert len(parent._pool._members[0].connection_group) == 2
