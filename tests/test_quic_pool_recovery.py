"""Association replacement for established, framed QUIC pools."""

import asyncio

import pytest
import test_quic_reuse as reuse
from test_listener_views import HOSTS, LO
from test_pool import LengthPrefixFramer, service
from test_pool_clone import clone_pool, identify, open_pool
from test_pool_handover import configure, policy
from test_quic_integration import _wait_until

import pytaps as taps


pytestmark = pytest.mark.asyncio
handshakes = reuse.handshakes


def association(pool):
    return pool._pool._members[0].quic_association


def restored(pool, lost):
    return pool.get_property("poolSize") == 2 and association(pool) is not lost


def assert_clean(pool):
    transport = pool._pool
    assert not transport._members and not transport._live and not transport._readers
    assert not transport._reapers and not transport._joining and not transport._recovering
    assert not transport._handover and not transport._repair and not transport._held
    assert not pool._send_calls and not pool.connection_group


@HOSTS
@pytest.mark.parametrize("isolated", [False, True])
async def test_cloned_pools_recover_together(host, isolated, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        if isolated:
            configure(pre, host)
        first = await open_pool(pre, stack)
        child = await clone_pool(first, stack, connection_properties={"connPriority": 8})
        peers = await identify(first, accept, b"a")
        await identify(child, accept, b"b")
        lost = association(first)
        pending = asyncio.create_task(first.receive(timeout=4))
        await _wait_until(lambda: first._receive_waiters)
        await peers[0].quic_association.abort_association("network loss")
        await _wait_until(lambda: all(restored(c, lost) for c in (first, child)))
        new = association(first)
        assert new is association(child) and len(new.stream_transports) == 4
        assert len(handshakes) == 2 and handshakes[1].session_resumed and new.session_resumed
        assert not new.early_data_attempted
        assert not lost._client_transports and not lost.stream_transports
        assert child.get_property("connPriority") == 8
        if isolated:
            assert not pre.connection_context.get_quic_session_cache_snapshot()["clientTickets"]
            assert all(c.local_endpoint.network_view == "work" for c in (first, child))
            policy(pre, host, available=False)
            await _wait_until(lambda: all(c._pool._handover for c in (first, child)))
            policy(pre, host)
            await _wait_until(lambda: all(not c._pool._handover for c in (first, child)))
            assert new.path_validation_successes == 1
        replies = await identify(child, accept, b"child")
        await replies[0].send(b"independent")
        await reuse.expect(child, b"independent")
        assert not pending.done()
        await first.send(b"parent")
        parent_peer = await accept()
        await reuse.expect(parent_peer, b"parent")
        await parent_peer.send(b"pending")
        assert (await pending).data == b"pending"
        for pool in (first, child):
            events = [e["name"] for e in pool.get_event_history()]
            assert events.count("ready") == events.count("pool_recovered") == 1
        await first.close_group()
        assert_clean(first)
        assert_clean(child)
        assert not new._client_transports and not pre.connection_context._policy_dependents


@HOSTS
async def test_opted_in_groups_recover_independently(host, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        pre.set_property(reuse.REUSE, True)
        first = await open_pool(pre, stack)
        second = await open_pool(pre, stack)
        lost = association(first)
        assert association(second) is lost
        peers = await identify(first, accept, b"one")
        await identify(second, accept, b"two")
        assert len(handshakes) == 1
        await peers[0].quic_association.abort_association("shared loss")
        await _wait_until(lambda: all(restored(c, lost) for c in (first, second)))
        assert association(first) is not association(second)
        await _wait_until(lambda: len(handshakes) == 3)
        first.set_property("keepAliveTimeout", 2)
        assert second.get_property("keepAliveTimeout") == "Disabled"
        await first.abort_group()
        await identify(second, accept, b"survived")
        await second.close_group()
        assert not pre.connection_context._quic_associations
        assert_clean(first)
        assert_clean(second)


@HOSTS
async def test_isolation_enabled_after_initiate_does_not_resume_public_ticket(host, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        pool = await open_pool(pre, stack)
        lost = association(pool)
        peers = await identify(pool, accept, b"one")
        await _wait_until(lambda: pre.connection_context.get_quic_session_cache_snapshot()["clientTickets"])
        pool.set_property("isolateSession", True)
        await peers[0].quic_association.abort_association("lost")
        await _wait_until(lambda: restored(pool, lost))
        assert len(handshakes) == 2 and not handshakes[1].session_resumed
        assert not association(pool).session_ticket_available


@HOSTS
async def test_resumption_stays_on_same_network_even_without_named_views(host, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        pre.local_endpoint = taps.LocalEndpoint().with_interface(LO)
        for network in ("corp", "corp", "different"):
            pre.connection_context.apply_system_policy({
                "interfaces": {LO: {"addresses": [host], "networkId": network, "pvdId": "vpn"}},
            })
            pool = await open_pool(pre, stack)
            await pool.send(b"hello")
            await reuse.expect(await accept(), b"hello")
            await pool.close()
        assert [peer.session_resumed for peer in handshakes] == [False, True, False]


@HOSTS
@pytest.mark.parametrize("replayable", [False, True])
async def test_interrupted_prefix_is_never_replayed(host, replayable):
    entered, release = asyncio.Event(), asyncio.Event()
    writes, completions = [], []
    starts = []

    class Gate(LengthPrefixFramer):
        async def start(self, connection):
            starts.append(connection)
            if len(starts) == 3:
                entered.set()
                await release.wait()

        async def new_sent_message(self, connection, data, context, end_of_message):
            writes.append(data)
            return await super().new_sent_message(connection, data, context, end_of_message)

    async def failed(context, error, connection):
        completions.append((context.message_id, error))

    async def sent(context, connection):
        completions.append((context.message_id, "sent"))

    async def expired(context, connection):
        completions.append((context.message_id, "expired"))

    async with service("quic", host) as (pre, accept, stack):
        pre.framers = [Gate()]
        pool = await open_pool(pre, stack)
        peers = await identify(pool, accept, b"old")
        pool.on_sent(sent)
        pool.on_send_error(failed)
        pool.on_expired(expired)
        old = association(pool)
        # Allow eight bytes onto the wire and another sixteen into aioquic.
        sid = pool._pool._live[0].transports[0].stream_id
        stream = old.protocol._quic._streams[sid]
        offset = stream.sender._buffer_stop
        old.stream_write_buffer_high_water = 16
        stream.max_stream_data_remote = offset + 8
        interrupted = await pool.send(b"x" * 100, taps.MessageContext(safely_replayable=replayable))
        await _wait_until(lambda: stream.sender._buffer_start == offset + 8
                          and stream.sender._buffer_stop == offset + 24)
        await peers[0].quic_association.abort_association("interrupted")
        await asyncio.wait_for(entered.wait(), 3)
        assert pool.get_property("poolSize") == 0
        late = await pool.send(b"expired", taps.MessageContext(lifetime=.04))
        fresh = await pool.send(b"next")
        await _wait_until(lambda: len(completions) == 2)
        assert completions[0][0] == interrupted and completions[0][1].bytes_sent == 24
        assert completions[1] == (late, "expired")
        release.set()
        await reuse.expect(await accept(), b"next")
        await _wait_until(lambda: restored(pool, old))
        assert writes == [b"old1", b"old2", b"x" * 100, b"next"]
        assert len(completions) == 3 and completions[2] == (fresh, "sent")
        await pool.close()
        assert_clean(pool)


@HOSTS
async def test_group_budget_and_live_limits_survive_recovery(host):
    async with service("quic", host) as (pre, accept, stack):
        pool = await open_pool(pre, stack)
        child = await clone_pool(pool, stack)
        lost = association(pool)
        for prop in ("maxSendRate", "maxRecvRate"):
            pool.set_property(prop, 32)
        await pool.send(b"debt")
        peer = await accept()
        await reuse.expect(peer, b"debt")
        await peer.send(b"debt")
        await reuse.expect(pool, b"debt")
        await peer.quic_association.abort_association("lost")
        await _wait_until(lambda: all(restored(c, lost) for c in (pool, child)))
        assert child._pool._send_window is pool._pool._send_window
        assert child._pool._recv_window is pool._pool._recv_window
        assert all(m.transports[0]._send_window is pool._pool._send_window
                   for c in (pool, child) for m in c._pool._live)
        assert pool._pool._recv_window._used == pool._pool._send_window._used == 4
        await child.send(b"more")
        await asyncio.sleep(.04)
        assert child._send_calls
        pool.set_property("maxSendRate", 64)
        new_peer = await accept()
        await reuse.expect(new_peer, b"more")
        await new_peer.send(b"more")
        with pytest.raises(asyncio.TimeoutError):
            await child.receive(timeout=.04)
        pool.set_property("maxRecvRate", 64)
        await reuse.expect(child, b"more")
        await pool.abort_group()
        assert_clean(child)


@HOSTS
async def test_reauthentication_rejected_without_fallback(host):
    decisions = []

    def authorize(chain):
        decisions.append(bool(chain))
        return len(decisions) == 1

    async with (service("quic", host) as (pre, accept, stack),
                service("quic", host) as (other, _, _)):
        pre.security_parameters.set_trust_verification_callback(authorize)
        pool = await open_pool(pre, stack)
        pool.add_remote([other.remote_endpoint])
        peers = await identify(pool, accept, b"trusted")
        lost = association(pool)
        await peers[0].quic_association.abort_association("gone")
        await pool.wait_closed(timeout=3)
        assert decisions == [True, True]
        assert "recovery failed" in str(pool.last_error)
        assert pool.remote_endpoint.port == pre.remote_endpoint.port
        assert not lost._client_transports
        assert_clean(pool)


@HOSTS
@pytest.mark.parametrize("action", ["replace-vpn", "close", "abort", "timeout"])
async def test_abandon_replacement_during_setup(host, action):
    entered, cancelled = asyncio.Event(), asyncio.Event()
    opened = []

    class Stall(LengthPrefixFramer):
        async def start(self, connection):
            opened.append(connection)
            if len(opened) == 3:
                entered.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()

    async with service("quic", host) as (pre, accept, stack):
        configure(pre, host)
        pre.framers = [Stall()]
        pool = await open_pool(pre, stack)
        if action == "timeout":
            pool._pool.REPAIR_TIMEOUT = .8
        peers = await identify(pool, accept, b"vpn")
        await peers[0].quic_association.abort_association("lost")
        await asyncio.wait_for(entered.wait(), 3)
        await pool.send(b"never")
        pending = pool._pool._joining[1]
        provider = pending.transports[0].association
        if action == "replace-vpn":
            policy(pre, host, network="new")
        elif action == "close":
            await asyncio.wait_for(pool.close_group(), 2)
        elif action == "abort":
            await asyncio.wait_for(pool.abort_group(), 2)
        await pool.wait_closed(timeout=3)
        assert cancelled.is_set()
        assert len(opened) == 3 and all(c._is_terminal() for c in opened)
        assert not provider._client_transports and not provider.stream_transports
        assert not pre.connection_context._policy_dependents
        assert [e["name"] for e in pool.get_event_history()].count("send_error") == 1
        assert_clean(pool)
