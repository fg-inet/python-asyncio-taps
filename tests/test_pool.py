"""RFC 9623 section 7.1: one public Connection over private Message paths."""
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager

import pytest
from test_listener_views import HOSTS, LO, PROTOCOLS, V4, attach, template
from test_quic_integration import _wait_until

import pytaps as taps
from examples.framer_example.lengthPrefixFramer import LengthPrefixFramer


pytestmark = pytest.mark.asyncio


@asynccontextmanager
async def service(protocol, host=V4):
    server = template(protocol)
    server.local_endpoint.with_address(host)
    if protocol != "udp":
        server.add_framer(LengthPrefixFramer())
    async with AsyncExitStack() as stack:
        listener = await server.listen(timeout=3)
        stack.push_async_callback(listener.stop)
        endpoint, = listener.get_property("boundLocalEndpoints")
        pre = template(protocol, server=False, host=host, port=endpoint.port)
        pre.transport_properties.ignore("preserveOrder")
        if protocol != "udp":
            pre.add_framer(LengthPrefixFramer())

        async def accept():
            peer = await listener.accept(timeout=3)
            stack.push_async_callback(peer.close)
            return peer

        yield pre, accept, stack


@PROTOCOLS
@HOSTS
async def test_unordered_pool_delivery(protocol, host):
    async with service(protocol, host) as (pre, accept, stack):
        ready, sent, received = [], [], []

        async def on_ready(conn):
            ready.append(conn)

        async def on_sent(context, conn):
            sent.append((context.message_id, conn))

        async def on_receive(data, context, conn):
            received.append((data, context.receive_sequence, conn))

        pre.on_ready(on_ready)
        pool = await pre.initiate(pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        assert isinstance(pool, taps.Connection)
        assert pool.get_property("poolSize") == 2 and pool.get_property("groupSize") == 1
        assert pool.get_property("preserveOrder") is False
        assert pool.get_property("preserveMsgBoundaries") is True
        assert pool.connection_context.connection_counts["active"] == 1
        pool.on_sent(on_sent)
        pool.on_received(on_receive)
        first = await pool.send(b"slow")
        slow = await accept()
        assert (await slow.receive(timeout=3)).data == b"slow"
        second = await pool.send(b"fast")
        fast = await accept()
        assert (await fast.receive(timeout=3)).data == b"fast"
        if protocol == "quic":
            assert slow.quic_association is fast.quic_association
        else:
            assert slow.remote_endpoint.port != fast.remote_endpoint.port
        await fast.send(b"second")
        reply = await pool.receive(timeout=3)
        assert reply.data == b"second" and reply.connection is pool
        assert reply.context.ordered is False
        await slow.send(b"first")
        assert (await pool.receive(timeout=3)).data == b"first"
        await asyncio.sleep(0)
        assert ready == [pool]
        assert sent == [(first, pool), (second, pool)]
        assert received == [(b"second", 1, pool), (b"first", 2, pool)]
        await pool.close_group()
        assert pool.get_property("poolSize") == 0
        assert not pool._pool._readers and not pool._pool._members
        assert pool.connection_context.connection_counts["active"] == 0
        assert not pool.connection_context.connection_groups


@PROTOCOLS
async def test_member_loss_preserves_pending_receive_and_does_not_replay(protocol):
    async with service(protocol) as (pre, accept, stack):
        pool = await pre.initiate_with_send(b"non-idempotent", pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        lost = await accept()
        assert (await lost.receive(timeout=3)).data == b"non-idempotent"
        await pool.send(b"before")
        survivor = await accept()
        assert (await survivor.receive(timeout=3)).data == b"before"
        waiting = asyncio.create_task(pool.receive(timeout=3))
        await asyncio.sleep(0)
        if protocol == "udp":
            # A silent UDP peer has no FIN. Report a detected local socket loss.
            pool._pool._members[0].abort("device lost")
        else:
            lost.abort("reset")
        await _wait_until(lambda: pool.get_property("poolSize") == 1)
        assert pool.state is taps.ConnectionState.ESTABLISHED
        await pool.send(b"after")
        assert (await survivor.receive(timeout=3)).data == b"after"
        await survivor.send(b"alive")
        assert (await waiting).data == b"alive"
        assert not pool._send_calls
        assert sum(e["name"] == "pool_member_lost" for e in pool.get_event_history()) == 1
        waiting = asyncio.create_task(pool.receive(timeout=3))
        await asyncio.sleep(0)
        if protocol == "udp":
            pool._pool._members[1].abort("device lost")
        else:
            survivor.abort("reset")
        with pytest.raises(ConnectionError):
            await waiting
        await pool.wait_closed(timeout=3)
        assert not pool._pool._members and not pool._pool._readers
        assert sum(e["name"] == "connection_error" for e in pool.get_event_history()) == 1


@PROTOCOLS
async def test_receive_cancellation_and_partial_reads_do_not_steal_a_reply(protocol):
    async with service(protocol) as (pre, accept, stack):
        pool = await pre.initiate_with_send(b"one", pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        first = await accept()
        await pool.send(b"two")
        second = await accept()
        with pytest.raises(asyncio.TimeoutError):
            await pool.receive(timeout=.02)
        await second.send(b"abcdef")
        head = await pool.receive(max_length=3, timeout=3)
        assert head.data == b"abc" and not head.end_of_message
        await first.send(b"other")
        tail = await pool.receive(timeout=3)
        assert tail.data == b"def" and tail.end_of_message
        assert (await pool.receive(timeout=3)).data == b"other"
        pending = asyncio.create_task(pool.receive(timeout=3))
        await _wait_until(lambda: bool(pool._receive_waiters))
        members = list(pool._pool._members)
        await pool.abort_group()
        with pytest.raises(ConnectionError):
            await pending
        assert not pool._pool._credits and not pool._pool._readers
        assert not pool._receive_waiters and not pool.connection_context.connection_groups
        assert all(m._is_terminal() and not m.connection_group for m in members)
        assert members[0].connection_context.connection_counts["active"] == 0


@PROTOCOLS
async def test_pool_is_pinned_to_one_pvd_and_rejects_replaced_network(protocol):
    async with service(protocol) as (pre, accept, stack):
        attach(pre, V4, work={"pvdId": "vpn", "networkId": "old"}, public={"pvdId": "isp"})
        pre.transport_properties.add_pvd_preference("vpn", "require")
        pool = await pre.initiate_with_send(b"work", pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        peer = await accept()
        assert (await peer.receive(timeout=3)).data == b"work"
        assert pool.local_endpoint.interface == LO and pool.local_endpoint.network_view == "work"
        assert all(m.local_endpoint._attachment == pool.local_endpoint._attachment
                   and m.remote_endpoint._attachment == pool.local_endpoint._attachment for m in pool._pool._members)
        attach(pre, V4, work={"pvdId": "vpn", "networkId": "old"}, public={"pvdId": "isp", "available": False})
        await pool.send(b"still-private")
        other = await accept()
        assert (await other.receive(timeout=3)).data == b"still-private"
        attach(pre, V4, work={"pvdId": "vpn", "networkId": "replacement"}, public={"pvdId": "isp"})
        await pool.wait_closed(timeout=3)
        assert pool.get_property("poolSize") == 0
        with pytest.raises(RuntimeError, match="closed"):
            await pool.send(b"never public")


@pytest.mark.parametrize("protocol", ["tls-tcp", "quic"])
@pytest.mark.parametrize("change", ["identity", "trust"])
async def test_pool_security_policy_is_not_reused_by_another_initiate(protocol, change):
    async with service(protocol) as (pre, accept, stack):
        pool = await pre.initiate_with_send(b"authenticated", pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        first = await accept()
        assert (await first.receive(timeout=3)).data == b"authenticated"
        assert pool.get_property("securityAvailable")
        if change == "identity":
            pre.security_parameters.with_server_name("different.invalid")
        else:
            pre.security_parameters.trustedCA.clear()
        with pytest.raises((ConnectionError, OSError, RuntimeError)):
            await pre.initiate_with_send(b"never", pool_size=2, timeout=4)
        assert pre.connection_context.connection_counts["active"] == 1
        await pool.send(b"original")
        second = await accept()
        assert (await second.receive(timeout=3)).data == b"original"
        assert not pool._send_calls


@PROTOCOLS
async def test_network_replaced_during_setup_prevents_clones_and_initial_send(protocol):
    entered, release = asyncio.Event(), asyncio.Event()
    opened, writes = [], []

    class Gate(LengthPrefixFramer):
        async def start(self, connection):
            opened.append(connection)
            entered.set()
            await release.wait()

        async def new_sent_message(self, connection, data, context, end_of_message):
            writes.append(data)
            return await super().new_sent_message(connection, data, context, end_of_message)

    async with service(protocol) as (pre, _, stack):
        attach(pre, V4, work={"pvdId": "vpn", "networkId": "old"}, public={"pvdId": "isp"})
        pre.transport_properties.add_pvd_preference("vpn", "require")
        pre.framers = [Gate()]
        pool = await pre.initiate_with_send(b"not-public", pool_size=3)
        stack.push_async_callback(pool.close)
        await asyncio.wait_for(entered.wait(), 3)
        attach(pre, V4, work={"pvdId": "vpn", "networkId": "new"}, public={"pvdId": "isp"})
        release.set()
        with pytest.raises(OSError):
            await pool.wait_ready(timeout=3)
        await pool.wait_closed(timeout=3)
        assert len(opened) == 1 and opened[0]._is_terminal()
        assert not writes and not pool._send_calls
        assert not pool._pool._members and not pool.connection_context.connection_groups


@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp", "quic"])
@pytest.mark.parametrize("cancel", [True, False])
async def test_partial_pool_setup_releases_all_members(protocol, cancel):
    opened = []
    blocked = asyncio.Event()

    class Gate(LengthPrefixFramer):
        async def start(self, connection):
            opened.append(connection)
            if len(opened) == 2:
                blocked.set()
                if cancel:
                    await asyncio.Event().wait()
                raise ConnectionError("second member failed")

    async with service(protocol) as (pre, _, _stack):
        pre.framers = [Gate()]
        establish = asyncio.create_task(pre.initiate_with_send(b"not-yet", pool_size=2, timeout=5))
        await asyncio.wait_for(blocked.wait(), 3)
        if cancel:
            establish.cancel()
        with pytest.raises(asyncio.CancelledError if cancel else (OSError, RuntimeError)):
            await establish
        assert len(opened) == 2
        assert all(m._is_terminal() and not m._send_calls for m in opened)
        assert not pre.connection_context.connection_groups
        assert not opened[0].connection_context.connection_groups
        if protocol == "quic":
            assert not opened[0].quic_association._client_transports


async def test_pooling_is_explicit_and_never_relaxes_order_or_framing():
    pre = template("tcp", server=False, host=V4, port=9)
    for size in (0, -1, True, 2.5, 17):
        with pytest.raises(ValueError, match="pool_size"):
            await pre.initiate(pool_size=size)
    with pytest.raises(ValueError, match="preserveOrder"):
        await pre.initiate(pool_size=2)
    pre.transport_properties.ignore("preserveOrder")
    with pytest.raises(ValueError, match="Framer"):
        await pre.initiate(pool_size=2)
    assert not pre.connection_context.connection_groups


async def test_ordered_send_is_rejected_without_affecting_next_send():
    async with service("tcp") as (pre, accept, stack):
        pool = await pre.initiate(pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        await pool.send(b"ordered", pool.new_message_context(msgOrdered=True))
        assert "msgOrdered" in str(pool.last_error)
        with pytest.raises(ValueError, match="complete Messages"):
            await pool.send(b"prefix", taps.MessageContext(), False)
        await pool.send(b"good")
        assert (await (await accept()).receive(timeout=3)).data == b"good"


@PROTOCOLS
async def test_two_pools_at_same_address_cannot_share_a_view_or_session(protocol):
    async with service(protocol) as (pre, accept, stack):
        attach(pre, V4, work={"pvdId": "vpn"}, public={"pvdId": "isp"})
        pre.set_property("isolateSession", True)
        pools = []
        for name in ("work", "public"):
            pre.local_endpoint = taps.LocalEndpoint().with_interface(LO).with_network_view(name)
            pool = await pre.initiate_with_send(name.encode(), pool_size=2, timeout=4)
            stack.push_async_callback(pool.close)
            first = await accept()
            assert (await first.receive(timeout=3)).data == name.encode()
            await pool.send(b"second-" + name.encode())
            second = await accept()
            assert (await second.receive(timeout=3)).data == b"second-" + name.encode()
            assert pool.local_endpoint.network_view == name
            assert not first.quic_association or not first.quic_association.session_resumed
            pools.append(pool)
        private, public = pools
        assert private.connection_context is not public.connection_context
        assert private._pool._members[0].connection_context is not public._pool._members[0].connection_context
        await private.abort_group()
        await public.send(b"independent")
        assert (await first.receive(timeout=3)).data == b"independent"


@PROTOCOLS
async def test_live_pool_settings_and_limits(protocol):
    async with service(protocol) as (pre, _, stack):
        pool = await pre.initiate(pool_size=3, timeout=4)
        stack.push_async_callback(pool.close)
        pool.set_property("connCapacityProfile", "Low Latency/Interactive")
        assert all(m.get_property("connCapacityProfile") == "Low Latency/Interactive"
                   for m in pool._pool._members)
        pool.default_property("connCapacityProfile")
        assert all(m.get_property("connCapacityProfile") == "Default" for m in pool._pool._members)
        for name in ("maxSendRate", "maxRecvRate"):
            with pytest.raises(NotImplementedError, match="Aggregate"):
                pool.set_property(name, 1000)
            assert pool.get_property(name) == "Unlimited"
        with pytest.raises(NotImplementedError, match="Clone"):
            await pool.clone()


@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp", "quic"])
async def test_interrupted_send_is_settled_once_and_not_retried(protocol):
    entered = asyncio.Event()
    release = asyncio.Event()
    attempts, completions = [], []

    class Interrupted(LengthPrefixFramer):
        async def new_sent_message(self, connection, data, context, end_of_message):
            attempts.append(data)
            if data == b"interrupted":
                entered.set()
                await release.wait()
            return await super().new_sent_message(connection, data, context, end_of_message)

    async def on_error(context, reason, connection):
        completions.append(("failed", context.message_id, connection))

    async def on_sent(context, connection):
        completions.append(("sent", context.message_id, connection))

    async with service(protocol) as (pre, accept, stack):
        pre.framers = [Interrupted()]
        pool = await pre.initiate(pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        pool.on_sent(on_sent)
        pool.on_send_error(on_error)
        if protocol != "quic":
            # TCP accepts both sockets at establishment. QUIC makes each
            # stream visible to the listener only after its first bytes.
            await accept()
            peer = await accept()
        failed = await pool.send(b"interrupted")
        await asyncio.wait_for(entered.wait(), 2)
        pool._pool._members[0].abort("write interrupted")
        release.set()
        sent = await pool.send(b"survived")
        if protocol == "quic":
            peer = await accept()
        assert (await peer.receive(timeout=3)).data == b"survived"
        await pool.close()
        assert attempts == [b"interrupted", b"survived"]
        assert completions == [("failed", failed, pool), ("sent", sent, pool)]
        assert not pool._send_calls and not pool._pool._readers


@PROTOCOLS
async def test_failed_framer_stop_still_releases_every_pool_member(protocol):
    stopped = []

    class FailStop(LengthPrefixFramer):
        async def stop(self, connection):
            stopped.append(connection)
            raise RuntimeError("Framer teardown failed")

    async with service(protocol) as (pre, _, _stack):
        pre.framers = [FailStop()]
        pool = await pre.initiate(pool_size=2, timeout=4)
        members = list(pool._pool._members)
        await asyncio.wait_for(pool.close(), 3)
        assert set(stopped) == set(members)
        assert not pool._pool._readers and not pool._pool._members
        assert not members[0].connection_context.connection_groups
        if protocol == "quic":
            assert not members[0].quic_association._client_transports
        else:
            assert all(member.transports[0]._raw_close_waiter.done() for member in members)
