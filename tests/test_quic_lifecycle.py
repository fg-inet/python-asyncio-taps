"""Live QUIC member, clone and association lifetimes."""

import asyncio
import socket
from contextlib import asynccontextmanager

import pytest
from test_quic_integration import (
    _connect_quic_stream,
    _quic_properties,
    _start_quic_listener,
    _wait_until,
)

import pytaps as taps


pytest.importorskip("aioquic")
pytestmark = pytest.mark.asyncio
DATAGRAM = {"_pytaps.quicTransportMode": "Datagram"}
STREAM = {"_pytaps.quicTransportMode": "Stream"}


@asynccontextmanager
async def connected(*, isolated=False, multipath=None):
    props = _quic_properties()
    props.set_property("isolateSession", isolated)
    listener = await _start_quic_listener(transport_properties=props)
    root = listener.quic_association
    try:
        client = await _connect_quic_stream(listener, transport_properties=_quic_properties(multipath=multipath))
        association = client.quic_association
        try:
            await client.send(b"open")
            server = await listener.accept(timeout=3)
            assert (await server.receive(4, 4, timeout=3)).data == b"open"
            yield listener, client, server
        finally:
            if not association._terminated:
                await association.close_association()
            await association.wait_idle()
    finally:
        await listener.stop()
        await root.stop_listener(close_associations=True)


def assert_members(group, *members):
    assert set(group) == set(members)
    for member in members:
        assert set(member.grouped_connections()) == set(members)
        assert member.get_property("groupSize") == len(members)


async def assert_released(association, group, context):
    await _wait_until(lambda: association._terminated)
    await asyncio.wait_for(association.wait_idle(), 3)
    assert not group and not group._peer_connections
    assert association.anchor_connection is None
    assert association.protocol is None and association.context_manager is None
    assert not association.stream_transports and not association.streams_by_id
    assert not association.datagram_transport and not association.pending_datagrams
    assert not association._transport_state_waiters and not association._timed_streams
    assert not association._opening_clones and association._handshake_owner is None
    assert not association._recv_capped_members and not association._client_transports
    assert association._keep_alive_timer is None
    snapshot = context.get_snapshot()
    assert snapshot["connectionCounts"]["active"] == snapshot["connectionGroups"] == 0


@pytest.mark.parametrize("role", ["client", "migrated-datagram", "draining-listener"])
async def test_peer_termination_releases_udp_before_background_cleanup(monkeypatch, role):
    passive = role == "draining-listener"
    async with connected(multipath="Active") as (listener, client, server):
        root = listener.quic_association
        member, peer = (server, client) if passive else (client, server)
        if role == "migrated-datagram":
            member = await client.clone(connection_properties=DATAGRAM)
            await client.migrate_path(taps.LocalEndpoint().with_address("127.0.0.1").with_port(0), timeout=3)
            await member.send(b"moved")
            peer = await listener.accept(timeout=3)
            assert (await peer.receive(timeout=3)).data == b"moved"
            await server.close()
            await client.wait_closed(timeout=3)
            assert client.connection_group is None and member.connection_group is not None
        association = member.quic_association
        udp = association.protocol._initial_transport if passive else association._active_client_transport
        address = udp.get_extra_info("sockname")
        if passive:
            await listener.stop()
            assert root.server is not None and not udp.is_closing()

        # A caller may shut down the loop as soon as the last member closes.
        # Hold back the coroutine that would otherwise hide this race.
        cleanup = association.close_association
        resume = asyncio.Event()

        async def delayed_cleanup(*args, **kwargs):
            await resume.wait()
            await cleanup(*args, **kwargs)

        monkeypatch.setattr(association, "close_association", delayed_cleanup)
        try:
            peer.quic_association.protocol.close(error_code=91)
            await member.wait_closed(timeout=3)
            assert udp.is_closing()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind(address)
            if passive:
                assert root.server is None and not root.child_associations
        finally:
            resume.set()
            await asyncio.wait_for(association.wait_idle(), 3)


@pytest.mark.parametrize("datagram_last", [False, True])
@pytest.mark.parametrize("abort", [False, True])
async def test_last_member_owns_association(datagram_last, abort):
    async with connected() as (listener, client, server):
        root = listener.quic_association
        tx, rx = client.quic_association, server.quic_association
        cg, sg = client.connection_group, server.connection_group
        channel = await client.clone(connection_properties=DATAGRAM)
        await channel.send(b"packet")
        inbound = await listener.accept(timeout=3)
        assert (await inbound.receive(timeout=3)).data == b"packet"
        assert_members(cg, client, channel)
        assert_members(sg, server, inbound)
        first, peer, last, survivor = ((client, server, channel, inbound) if datagram_last
                                       else (channel, inbound, client, server))
        await first.close()
        if datagram_last:
            await peer.wait_closed(timeout=3)
        else:
            # DATAGRAM channels have no stream FIN. Close each end locally.
            await peer.close()
        assert first.connection_group is peer.connection_group is None
        assert_members(cg, last)
        assert_members(sg, survivor)
        assert tx.anchor_connection is last and rx.anchor_connection is survivor
        with pytest.raises(ConnectionError):
            await first.clone()
        await last.send(b"alive")
        assert (await survivor.receive(5, 5, timeout=3)).data == b"alive"
        if abort:
            await last.abort_group()
        else:
            await last.close_group()
        await assert_released(tx, cg, client.connection_context)
        await assert_released(rx, sg, server.connection_context)
        assert rx not in root.child_associations


async def test_idle_listener_keeps_group_but_not_closed_peers():
    async with connected(isolated=True) as (listener, client, server):
        assoc, group, ctx = server.quic_association, server.connection_group, server.connection_context
        # An unused local stream keeps the client association alive without
        # notifying the Listener until the client actually sends.
        standby = await client.clone()
        server.set_property("groupConnLimit", 1)
        server.set_property("maxRecvRate", 8000)
        await server.close()
        assert not group and not group._peer_connections
        assert assoc.anchor_connection is None and not assoc._terminated
        assert ctx.get_snapshot()["connectionCounts"]["active"] == 0
        for mode in (DATAGRAM, STREAM):
            child = await standby.clone(connection_properties=mode)
            await child.send(b"again")
            accepted = await listener.accept(timeout=3)
            assert accepted.connection_group is group and accepted.connection_context is ctx
            assert accepted.get_property("maxRecvRate") == 8000
            assert accepted.get_property("groupConnLimit") == 1
            assert_members(group, accepted)
            assert (await accepted.receive(5, 5, timeout=3)).data == b"again"
            await accepted.close()
            assert not group and not group._peer_connections
        await listener.stop()
        await assert_released(assoc, group, ctx)


@pytest.mark.parametrize("datagram", [False, True], ids=["stream", "datagram"])
async def test_cancelling_last_close_wait_does_not_cancel_teardown(datagram):
    async with connected() as (_, client, server):
        tx, rx = client.quic_association, server.quic_association
        cg, sg = client.connection_group, server.connection_group
        last = client
        if datagram:
            last = await client.clone(connection_properties=DATAGRAM)
            await client.close()
            await server.wait_closed(timeout=3)
        closing = last.close()
        closing.cancel()
        with pytest.raises(asyncio.CancelledError):
            await closing
        await last.wait_closed(timeout=3)
        assert [event["name"] for event in last.get_event_history()].count("closed") == 1
        await assert_released(tx, cg, client.connection_context)
        await assert_released(rx, sg, server.connection_context)


async def test_last_stream_closes_while_clone_waits_for_credit():
    async with connected() as (_, client, server):
        assoc, group = client.quic_association, client.connection_group
        quic = assoc.protocol._quic
        quic._remote_max_streams_bidi = quic.get_next_available_stream_id() // 4
        pending = asyncio.create_task(client.clone())
        try:
            await _wait_until(lambda: assoc._transport_state_waiters)
            await client.close()
            assert not assoc.stream_transports and not assoc._terminated
            assert not pending.done() and client.connection_group is None
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
        assert pending.cancelled()
        await assert_released(assoc, group, client.connection_context)
        await server.wait_closed(timeout=3)


@pytest.mark.parametrize("mode", [STREAM, DATAGRAM], ids=["stream", "datagram"])
@pytest.mark.parametrize("action", ["reject", "cancel", "close_group", "abort_group"])
async def test_clone_interrupted_during_start(mode, action):
    started, stopped = asyncio.Event(), []

    class Gate(taps.Framer):
        async def start(self, connection):
            started.set()
            if action == "reject":
                raise RuntimeError("Framer rejected clone")
            await asyncio.Event().wait()

        async def stop(self, connection):
            await asyncio.sleep(0)
            stopped.append(connection)

    async with connected() as (_, client, server):
        assoc, group = client.quic_association, client.connection_group
        opening = asyncio.create_task(client.clone(framer=Gate(), connection_properties={**mode, "maxRecvRate": 8}))
        try:
            await asyncio.wait_for(started.wait(), 3)
            if action == "cancel":
                opening.cancel()
            elif action == "close_group":
                await asyncio.wait_for(client.close_group(), 3)
            elif action == "abort_group":
                await asyncio.wait_for(client.abort_group(), 3)
            if action == "reject":
                with pytest.raises(RuntimeError, match="Framer rejected clone"):
                    await opening
            else:
                with pytest.raises((asyncio.CancelledError, ConnectionError)):
                    await asyncio.wait_for(asyncio.shield(opening), 3)
        finally:
            if not opening.done():
                opening.cancel()
                await asyncio.gather(opening, return_exceptions=True)
        assert len(stopped) == 1 and stopped[0].connection_group is None
        assert client.get_property("maxRecvRate") == "Unlimited"
        if action.endswith("_group"):
            await assert_released(assoc, group, client.connection_context)
        else:
            assert_members(group, client)
            assert set(assoc.streams_by_id) == {client.transports[0].stream_id}
            assert assoc.datagram_transport is None
            await client.send(b"still here")
            assert (await server.receive(10, 10, timeout=3)).data == b"still here"
            replacement = await client.clone(connection_properties=mode)
            assert_members(group, client, replacement)
            await replacement.close()


@pytest.mark.parametrize("action", ["cancel", "close_group", "abort_group"])
async def test_shutdown_while_waiting_for_credit(action):
    async with connected() as (_, client, server):
        assoc, group = client.quic_association, client.connection_group
        channel = await client.clone(connection_properties=DATAGRAM)
        quic = assoc.protocol._quic
        quic._remote_max_streams_bidi = quic.get_next_available_stream_id() // 4
        opening = asyncio.create_task(channel.clone(connection_properties=STREAM))
        try:
            await _wait_until(lambda: assoc._transport_state_waiters)
            if action == "cancel":
                opening.cancel()
            elif action == "close_group":
                await asyncio.wait_for(channel.close_group(), 3)
            else:
                await asyncio.wait_for(channel.abort_group(), 3)
            with pytest.raises((asyncio.CancelledError, ConnectionError)):
                await asyncio.wait_for(asyncio.shield(opening), 3)
        finally:
            if not opening.done():
                opening.cancel()
                await asyncio.gather(opening, return_exceptions=True)
        assert not assoc._transport_state_waiters
        if action == "cancel":
            assert_members(group, client, channel)
            await client.send(b"ok")
            assert (await server.receive(2, 2, timeout=3)).data == b"ok"
        else:
            await assert_released(assoc, group, client.connection_context)


@pytest.mark.parametrize("stream_type", ["Bidirectional", "Unidirectional"])
async def test_rejected_clone_does_not_deliver_an_empty_stream(stream_type):
    class Reject(taps.Framer):
        async def start(self, connection):
            raise RuntimeError("no stream")

    async with connected() as (listener, client, server):
        options = {"_pytaps.quicStreamType": stream_type}
        with pytest.raises(RuntimeError, match="no stream"):
            await client.clone(framer=Reject(), connection_properties=options)
        # A round trip ensures the peer has processed the failed open.
        await asyncio.wait_for(client.quic_association.protocol.ping(), 3)
        await server.quic_association.wait_idle()
        assert not listener._accepted_connections
        assert_members(server.connection_group, server)
        retry = await client.clone(connection_properties=options)
        await retry.send(b"retry")
        accepted = await listener.accept(timeout=3)
        assert accepted.transports[0].stream_id == retry.transports[0].stream_id
        assert (await accepted.receive(5, 5, timeout=3)).data == b"retry"


@pytest.mark.parametrize("stream_type", ["Bidirectional", "Unidirectional"])
@pytest.mark.parametrize("stage", ["create", "materialize"])
async def test_failed_stream_allocation_releases_only_the_clone(stream_type, stage, monkeypatch):
    async with connected() as (_, client, server):
        assoc, group = client.quic_association, client.connection_group
        channel = await client.clone(connection_properties=DATAGRAM)
        protocol = assoc.protocol
        registered = dict(assoc.streams_by_id)
        options = {**STREAM, "_pytaps.quicStreamType": stream_type, "maxRecvRate": 8}

        async def fail_create(**kwargs):
            raise RuntimeError("no stream")

        def fail_materialize(*args, **kwargs):
            raise RuntimeError("no stream")

        with monkeypatch.context() as patch:
            if stage == "create":
                patch.setattr(protocol, "create_stream", fail_create)
            else:
                patch.setattr(protocol._quic, "send_stream_data", fail_materialize)
            with pytest.raises(RuntimeError, match="no stream"):
                await channel.clone(connection_properties=options)
        assert_members(group, client, channel)
        assert client.get_property("maxRecvRate") == "Unlimited"
        assert assoc.streams_by_id == registered and not assoc._opening_clones
        assert client.connection_context.get_snapshot()["connectionCounts"]["active"] == 2
        assert [e["name"] for e in channel.get_event_history()].count("clone_error") == 1
        await client.send(b"ok")
        assert (await server.receive(2, 2, timeout=3)).data == b"ok"
        retry = await channel.clone(connection_properties=options)
        assert retry.get_property("maxRecvRate") == channel.get_property("maxRecvRate") == 8
        assert_members(group, client, channel, retry)
        await retry.close()


@pytest.mark.parametrize("mode", [STREAM, DATAGRAM], ids=["stream", "datagram"])
async def test_association_termination_interrupts_pending_clone(mode):
    started, stopped = asyncio.Event(), []

    class Gate(taps.Framer):
        async def start(self, connection):
            started.set()
            await asyncio.Event().wait()

        async def stop(self, connection):
            stopped.append(connection)

    async with connected() as (_, client, server):
        assoc, group = client.quic_association, client.connection_group
        opening = asyncio.create_task(client.clone(framer=Gate(), connection_properties=mode))
        await asyncio.wait_for(started.wait(), 3)
        await server.quic_association.abort_association("peer failure")
        with pytest.raises((asyncio.CancelledError, ConnectionError)):
            await asyncio.wait_for(opening, 3)
        assert len(stopped) == 1 and stopped[0].connection_group is None
        await assert_released(assoc, group, client.connection_context)


@pytest.mark.parametrize("mode", [STREAM, DATAGRAM], ids=["stream", "datagram"])
async def test_listener_framer_failure_releases_peer_slot(mode, monkeypatch):
    stopped = []
    aborting, release = asyncio.Event(), asyncio.Event()

    class RejectFirst(taps.Framer):
        async def start(self, connection):
            if not stopped:
                raise RuntimeError("inbound setup rejected")

        async def stop(self, connection):
            transport = connection.transports[0]
            abort = transport.abort

            async def gated_abort(reason):
                aborting.set()
                await release.wait()
                await abort(reason)

            monkeypatch.setattr(transport, "abort", gated_abort)
            stopped.append(connection)

    props = _quic_properties()
    props.set_property("groupConnLimit", 1)
    listener = await _start_quic_listener(transport_properties=props, framer=RejectFirst())
    root = listener.quic_association
    try:
        client = await _connect_quic_stream(listener)
        survivor = await client.clone()
        failed = client if mode == STREAM else await client.clone(connection_properties=mode)
        await failed.send(b"reject")
        try:
            await asyncio.wait_for(aborting.wait(), 3)
            server = stopped[0]
            assert not server._closed_waiter.done()
        finally:
            release.set()
        await server.wait_closed(timeout=3)
        assoc = server.quic_association
        assert str(server.last_error) == "inbound setup rejected"
        assert server.connection_group is None and not listener._accepted_connections
        assert assoc.datagram_transport is None and not assoc.stream_transports
        assert not assoc._terminated and assoc.anchor_connection is None
        assert server.connection_context.get_snapshot()["connectionCounts"]["active"] == 0
        await survivor.send(b"next")
        accepted = await listener.accept(timeout=3)
        assert accepted.quic_association is assoc and accepted.get_property("groupSize") == 1
        await client.quic_association.close_association()
        await accepted.wait_closed(timeout=3)
    finally:
        await listener.stop()
        await root.stop_listener(close_associations=True)
