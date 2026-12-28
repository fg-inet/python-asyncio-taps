"""Independent Initiates on a live authenticated QUIC association."""

import asyncio
import shutil
from contextlib import asynccontextmanager

import pytest
from test_listener_views import HOSTS, KEYS, LO, attach
from test_pool import LengthPrefixFramer, service as standard_service
from test_pool_clone import clone_pool, identify, open_pool
from test_quic_integration import _wait_until

import pytaps as taps
from pytaps.transports import QuicAssociationManager


pytestmark = pytest.mark.asyncio

REUSE = "_pytaps.quicReuseAssociation"


@asynccontextmanager
async def service(protocol, host):
    async with standard_service(protocol, host) as (pre, accept, stack):
        pre.set_property(REUSE, True)
        yield pre, accept, stack


@pytest.fixture
def handshakes(monkeypatch):
    completed = []
    original = QuicAssociationManager.handshake_completed

    def observe(manager, event):
        if manager.listener is not None:
            completed.append(manager)
        original(manager, event)

    monkeypatch.setattr(QuicAssociationManager, "handshake_completed", observe)
    return completed


async def connect(pre, stack, payload=None):
    if payload is None:
        client = await pre.initiate(timeout=3)
    else:
        client = await pre.initiate_with_send(payload, timeout=3)
    stack.push_async_callback(client.close)
    return client


async def expect(peer, payload):
    assert (await peer.receive(timeout=2)).data == payload


@HOSTS
@pytest.mark.parametrize("pooled", [False, True])
async def test_default_resumes_without_multiplexing_independent_groups(host, handshakes, pooled):
    async with standard_service("quic", host) as (pre, accept, stack):
        assert pre.transport_properties.get(REUSE) is False
        open_client = open_pool if pooled else connect
        first = await open_client(pre, stack)
        await first.send(b"first")
        one = await accept()
        await expect(one, b"first")
        await _wait_until(lambda: pre.connection_context.get_quic_session_cache_snapshot()["clientTickets"])
        second = await open_client(pre, stack)
        await second.send(b"second")
        two = await accept()
        await expect(two, b"second")
        assert handshakes == [one.quic_association, two.quic_association]
        assert not handshakes[0].session_resumed and handshakes[1].session_resumed
        assert one.connection_group is not two.connection_group
        assert first.connection_group is not second.connection_group
        assert not pre.connection_context._quic_associations
        clone = await clone_pool(first, stack)
        await clone.send(b"clone")
        three = await accept()
        await expect(three, b"clone")
        assert first.connection_group is clone.connection_group
        assert one.connection_group is three.connection_group
        assert len(handshakes) == 2
        first.set_property("keepAliveTimeout", 2)
        assert clone.get_property("keepAliveTimeout") == 2
        assert second.get_property("keepAliveTimeout") == "Disabled"


@HOSTS
async def test_live_reuse_requires_opt_in_from_both_initiates(host, handshakes):
    async with standard_service("quic", host) as (pre, accept, stack):
        associations = []
        for enabled in (False, True, False, True):
            pre.set_property(REUSE, enabled)
            client = await connect(pre, stack, b"hello")
            await expect(await accept(), b"hello")
            associations.append(client.quic_association)
        assert len(set(associations)) == len(handshakes) == 3
        assert associations[1] is associations[3]


@HOSTS
async def test_independent_stream_groups_share_one_handshake(host, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        first = await connect(pre, stack, b"one")
        one = await accept()
        await expect(one, b"one")
        second = await connect(pre, stack, b"two")
        two = await accept()
        await expect(two, b"two")
        assert handshakes == [one.quic_association] == [two.quic_association]
        association = first.quic_association
        assert second.quic_association is association
        assert first.connection_group is not second.connection_group
        assert first.connection_group.current_path == second.connection_group.current_path == association.current_path
        assert first.get_property("groupSize") == second.get_property("groupSize") == 1
        assert first.transports[0].stream_id != second.transports[0].stream_id
        clone = await clone_pool(first, stack)
        clone.set_property("groupConnLimit", 3)
        clone.set_property("connTimeout", 5)
        assert first.get_property("groupConnLimit") == 3
        assert first.get_property("connTimeout") == 5
        assert second.get_property("groupConnLimit") == "Unlimited"
        assert second.get_property("connTimeout") == "Disabled"
        await two.send(b"second")
        await one.send(b"first")
        await expect(first, b"first")
        await expect(second, b"second")
        await first.close_group()
        assert association.anchor_connection is second
        await second.send(b"survived")
        await expect(two, b"survived")
        await second.close()
        assert not association._client_transports and not association.stream_transports
        assert not pre.connection_context._quic_associations
        assert not pre.connection_context.connection_groups


@HOSTS
async def test_concurrent_warm_joins_and_datagram_ownership(host, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        first = await connect(pre, stack, b"first")
        await expect(await accept(), b"first")
        association = first.quic_association
        others = await asyncio.gather(*(connect(pre, stack) for _ in range(4)))
        assert all(c.quic_association is association for c in others)
        assert len({c.connection_group for c in [first, *others]}) == 5
        assert len(association.streams_by_id) == 5 and len(handshakes) == 1
        datagram = {"_pytaps.quicTransportMode": "Datagram"}
        with pytest.raises(ValueError, match="shared QUIC"):
            await first.clone(connection_properties=datagram)
        assert first.grouped_connections() == [first]
        assert association.datagram_transport is None
        await asyncio.gather(*(c.close() for c in others))
        channel = await clone_pool(first, stack, connection_properties=datagram)
        assert channel.quic_association is association
        separate = await connect(pre, stack)
        assert separate.quic_association is not association
        await _wait_until(lambda: len(handshakes) == 2)


@HOSTS
@pytest.mark.parametrize("reason", ["migration", "no-cache", "callback"])
async def test_private_association_required(host, reason, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        decisions = []
        if reason == "migration":
            pre.set_property("multipath", "Active")
        elif reason == "no-cache":
            pre.security_parameters.set_session_cache_capacity(0)
        else:
            def authorize(chain):
                decisions.append(bool(chain))
                return True

            pre.security_parameters.set_trust_verification_callback(authorize)
        first = await connect(pre, stack, b"first")
        await expect(await accept(), b"first")
        second = await connect(pre, stack, b"second")
        await expect(await accept(), b"second")
        assert first.quic_association is not second.quic_association
        assert len(handshakes) == 2 and not pre.connection_context._quic_associations
        if reason == "callback":
            assert decisions == [True, True]


@HOSTS
async def test_reservation_failure_before_send_can_retry(host, handshakes, monkeypatch):
    async with service("quic", host) as (pre, accept, stack):
        first = await connect(pre, stack, b"one")
        peer = await accept()
        await expect(peer, b"one")
        attempts = []

        async def refuse(*, is_unidirectional):
            attempts.append(is_unidirectional)
            raise ConnectionError("provider refused stream")

        monkeypatch.setattr(first.quic_association.protocol, "create_stream", refuse)
        next_client = await connect(pre, stack, b"sent once")
        next_peer = await accept()
        await expect(next_peer, b"sent once")
        assert attempts == [False] and len(handshakes) == 2
        assert next_client.quic_association is not first.quic_association
        await next_client.send(b"next")
        await expect(next_peer, b"next")
        await first.send(b"survived")
        await expect(peer, b"survived")


@HOSTS
@pytest.mark.parametrize("peer_loss", [False, True])
async def test_shared_stream_loses_race_without_closing_winner(host, handshakes, peer_loss):
    entered = asyncio.Event()

    async with (service("quic", host) as (pre, accept, stack),
                service("quic", host) as (other, backup, _)):
        original = await connect(pre, stack, b"original")
        peer = await accept()
        await expect(peer, b"original")
        association = original.quic_association

        class Gate(LengthPrefixFramer):
            async def start(self, connection):
                if connection.remote_endpoint.port == pre.remote_endpoint.port:
                    entered.set()
                    await asyncio.Event().wait()
                else:
                    await entered.wait()
                    if peer_loss:
                        await original.wait_closed(timeout=3)

        racing = pre.clone()
        racing.remote_endpoints.append(other.remote_endpoint)
        racing.framers = [Gate()]
        pending = asyncio.create_task(connect(racing, stack, b"winner"))
        try:
            await asyncio.wait_for(entered.wait(), 3)
            if peer_loss:
                await peer.quic_association.abort_association("peer shutdown during Framer Start")
            winner = await pending
        finally:
            if not pending.done():
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
        await expect(await backup(), b"winner")
        assert entered.is_set() and len(handshakes) == 2
        assert winner.quic_association is not association
        if peer_loss:
            assert association._terminated and not association._client_transports
            assert association not in pre.connection_context._quic_associations
        else:
            await _wait_until(lambda: len(association.streams_by_id) == 1)
            await original.send(b"untouched")
            await expect(peer, b"untouched")


@HOSTS
async def test_private_pool_groups_and_rate_budgets(host, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        a = await open_pool(pre, stack)
        b = await open_pool(pre, stack)
        c = await clone_pool(a, stack)
        left = await identify(a, accept, b"a")
        right = await identify(b, accept, b"b")
        cloned = await identify(c, accept, b"c")
        assert handshakes == [left[0].quic_association]
        assert all(p.quic_association is handshakes[0] for p in left + right + cloned)
        assert a._pool._members[0].connection_group is not b._pool._members[0].connection_group
        assert a._pool._send_window is c._pool._send_window is not b._pool._send_window
        assert a._pool._recv_window is c._pool._recv_window is not b._pool._recv_window
        for prop in ("maxSendRate", "maxRecvRate"):
            c.set_property(prop, 8000)
            assert a.get_property(prop) == 8000
            assert b.get_property(prop) == "Unlimited"
        await a.abort_group()
        await b.send(b"independent")
        await expect(right[0], b"independent")
        await b.close_group()
        assert not pre.connection_context._quic_associations
        assert not pre.connection_context.connection_groups


@HOSTS
async def test_isolate_session_excludes_both_directions(host, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        original = await connect(pre, stack)
        pre.set_property("isolateSession", True)
        isolated = await connect(pre, stack)
        pool = await open_pool(pre, stack)
        clone = await clone_pool(isolated, stack)
        assert clone.quic_association is isolated.quic_association
        private = pool._pool._members[0].quic_association
        assert all(m.quic_association is private for m in pool._pool._members)
        assert len({private, isolated.quic_association, original.quic_association}) == 3
        assert not private.session_resumed and not isolated.quic_association.session_resumed
        pre.set_property("isolateSession", False)
        again = await connect(pre, stack, b"again")
        await expect(await accept(), b"again")
        assert again.quic_association is original.quic_association
        assert len(handshakes) == 3


@HOSTS
async def test_overlapping_vpn_and_public_paths(host, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        attach(pre, host, work={"pvdId": "vpn"}, public={"pvdId": "isp"})
        paths = {}
        for name in ("work", "public", "work", "public"):
            pre.local_endpoint = taps.LocalEndpoint().with_interface(LO).with_network_view(name)
            client = await connect(pre, stack, name.encode())
            peer = await accept()
            await expect(peer, name.encode())
            pair = client.quic_association, peer.quic_association
            assert paths.setdefault(name, pair) == pair
        assert paths["work"][0] is not paths["public"][0]
        assert len(handshakes) == 2
        attach(pre, host, work={"pvdId": "vpn", "networkId": "replacement"}, public={"pvdId": "isp"})
        pre.local_endpoint = taps.LocalEndpoint().with_interface(LO).with_network_view("work")
        replacement = await connect(pre, stack, b"new network")
        await expect(await accept(), b"new network")
        assert replacement.quic_association not in {pair[0] for pair in paths.values()}
        assert len(handshakes) == 3


@HOSTS
@pytest.mark.parametrize("change", ["name", "alpn", "anchors"])
async def test_failed_authentication_never_borrows_a_stream(host, change, tmp_path):
    async with service("quic", host) as (pre, accept, stack):
        anchors = tmp_path / "roots.pem"
        shutil.copyfile(KEYS / "MyRootCA.pem", anchors)
        pre.security_parameters.trustedCA = [str(anchors)]
        client = await connect(pre, stack, b"original")
        peer = await accept()
        await expect(peer, b"original")
        if change == "name":
            pre.security_parameters.with_server_name("different.invalid")
        elif change == "alpn":
            pre.security_parameters.set_alpn_protocols(["incompatible"])
        else:
            # A trust bundle can change without its filename changing.
            shutil.copyfile(KEYS / "localhost.pem", anchors)
        with pytest.raises((ConnectionError, OSError, RuntimeError)):
            await pre.initiate_with_send(b"never", timeout=3)
        await client.send(b"still authenticated")
        await expect(peer, b"still authenticated")
        assert len(client.quic_association.streams_by_id) == 1


@HOSTS
async def test_packet_policy_and_context_boundaries(host, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        first = await connect(pre, stack)
        second = await connect(pre, stack)
        for prop, value in (("connCapacityProfile", "Low Latency/Interactive"),
                            ("keepAliveTimeout", 2), ("isolateSession", True)):
            before = first.get_property(prop)
            with pytest.raises(ValueError, match="shared QUIC"):
                first.set_property(prop, value)
            assert first.get_property(prop) == second.get_property(prop) == before
        pre.set_property("keepAliveTimeout", 2)
        pinging = await connect(pre, stack)
        assert pinging.quic_association is not first.quic_association
        pre.connection_context = taps.ConnectionContext()
        separate = await connect(pre, stack, b"separate")
        await expect(await accept(), b"separate")
        assert separate.quic_association is not pinging.quic_association
        assert len(handshakes) == 3
        await second.close()
        first.set_property("keepAliveTimeout", 2)
        assert first.quic_association._keep_alive_interval == 2


@HOSTS
async def test_blocked_stream_does_not_spend_another_groups_credit(host):
    async with service("quic", host) as (pre, accept, stack):
        slow = await connect(pre, stack)
        fast = await connect(pre, stack)
        assert slow.quic_association is fast.quic_association
        for prop in ("maxSendRate", "maxRecvRate"):
            slow.set_property(prop, 32)
            assert fast.get_property(prop) == "Unlimited"
        await slow.send(b"1234")
        slow_peer = await accept()
        await expect(slow_peer, b"1234")
        await slow_peer.send(b"abcd")
        await expect(slow, b"abcd")
        await slow.send(b"5678")
        await slow_peer.send(b"efgh")
        with pytest.raises(asyncio.TimeoutError):
            await slow.receive(timeout=.05)
        await fast.send(b"unrestricted")
        fast_peer = await accept()
        await expect(fast_peer, b"unrestricted")
        await fast_peer.send(b"independent")
        await expect(fast, b"independent")
        assert slow._send_calls
        slow.set_property("maxSendRate", "Unlimited")
        slow.set_property("maxRecvRate", "Unlimited")
        await expect(slow_peer, b"5678")
        await expect(slow, b"efgh")


@HOSTS
async def test_no_credit_and_association_loss_fall_back_to_fresh_handshake(host, handshakes):
    async with service("quic", host) as (pre, accept, stack):
        first = await connect(pre, stack, b"original")
        peer = await accept()
        await expect(peer, b"original")
        second = await connect(pre, stack)
        assoc = first.quic_association
        assert second.quic_association is assoc
        quic = assoc.protocol._quic
        quic._remote_max_streams_bidi = quic.get_next_available_stream_id() // 4
        spare = await connect(pre, stack, b"fresh")
        await expect(await accept(), b"fresh")
        assert spare.quic_association is not assoc and len(handshakes) == 2
        await spare.close()
        await first.send(b"existing")
        await expect(peer, b"existing")
        await peer.quic_association.abort_association("peer shutdown")
        await _wait_until(lambda: first._is_terminal() and second._is_terminal())
        await asyncio.wait_for(assoc.wait_idle(), timeout=3)
        assert not pre.connection_context._quic_associations and not assoc._client_transports
        new = await connect(pre, stack, b"recovered")
        await expect(await accept(), b"recovered")
        assert new.quic_association is not assoc and len(handshakes) == 3


@HOSTS
@pytest.mark.parametrize("pooled", [False, True])
async def test_cancel_during_framer_start_only_discards_new_stream(host, pooled, handshakes):
    entered = asyncio.Event()

    class Gate(LengthPrefixFramer):
        async def start(self, connection):
            entered.set()
            await asyncio.Event().wait()

    async with service("quic", host) as (pre, accept, stack):
        original = await connect(pre, stack, b"open")
        peer = await accept()
        await expect(peer, b"open")
        association = original.quic_association
        next_pre = pre.clone()
        next_pre.framers = [Gate()]
        task = asyncio.create_task(next_pre.initiate_with_send(b"never", pool_size=2 if pooled else 1, timeout=5))
        try:
            await asyncio.wait_for(entered.wait(), 3)
            assert len(association.streams_by_id) == 2
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        assert task.cancelled()
        await _wait_until(lambda: len(association.streams_by_id) == 1)
        assert pre.connection_context.connection_counts["active"] == 1
        assert not pre.connection_context._policy_dependents
        assert len(handshakes) == 1
        await original.send(b"survived")
        await expect(peer, b"survived")
        await original.close()
        assert not association._client_transports and not pre.connection_context._quic_associations
