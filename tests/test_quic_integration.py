import asyncio
import os
import socket
import ssl
from collections import defaultdict
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

import pytaps as taps
import pytaps.connection_context as connection_context_module
from pytaps.transports import (
    QUIC_DATAGRAM_QUEUE_LIMIT,
    QuicAssociationError,
    QuicAssociationManager,
    QuicDatagramTransport,
    QuicStreamError,
    QuicTransport,
)
from pytaps.utility import rank_protocol_candidates


KEYS = Path(__file__).parent / "keys"
SERVER_CERTIFICATE = KEYS / "localhost.pem"
ROOT_CERTIFICATE = KEYS / "MyRootCA.pem"


def _quic_security(*, server, pin=SERVER_CERTIFICATE):
    security = taps.SecurityParameters()
    security.set_alpn_protocols(["taps-quic-test"])
    if server:
        security.add_identity(str(SERVER_CERTIFICATE))
    else:
        security.add_trust_ca(str(ROOT_CERTIFICATE))
        if pin is not None:
            security.add_pinned_server_certificate(str(pin))
        security.with_server_name("localhost")
    return security


def _quic_properties(*, multipath=None):
    properties = taps.TransportProperties()
    properties.require("multistreaming")
    if multipath is not None:
        properties.set_property("multipath", multipath)
    return properties


async def _start_quic_listener(*, connection_context=None, transport_properties=None, framer=None, port=0):
    preconnection = taps.Preconnection(
        local_endpoint=(
            taps.LocalEndpoint()
            .with_address("127.0.0.1")
            .with_port(port)
        ),
        transport_properties=transport_properties or _quic_properties(),
        security_parameters=_quic_security(server=True),
        connection_context=connection_context,
    )
    if framer is not None:
        preconnection.add_framer(framer)
    return await preconnection.listen(timeout=3)


async def _connect_quic_stream(
    listener,
    *,
    connection_context=None,
    message_context=None,
    initiate_with_send=None,
    transport_properties=None,
    security_parameters=None,
    framer=None,
):
    port = listener.quic_association.bound_port()
    preconnection = taps.Preconnection(
        remote_endpoint=(
            taps.RemoteEndpoint()
            .with_hostname("localhost")
            .with_address("127.0.0.1")
            .with_port(port)
        ),
        transport_properties=(
            transport_properties or _quic_properties()
        ),
        security_parameters=security_parameters or _quic_security(server=False),
        connection_context=connection_context,
    )
    if framer is not None:
        preconnection.add_framer(framer)
    if initiate_with_send is not None:
        return await preconnection.initiate_with_send(
            initiate_with_send,
            message_context,
            timeout=3,
        )
    return await preconnection.initiate(timeout=3)


async def _wait_for_client_ticket(connection_context, timeout=3):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        snapshot = (
            connection_context.get_quic_session_cache_snapshot()
        )
        if snapshot["clientTickets"]:
            return
        await asyncio.sleep(0.01)
    raise AssertionError("QUIC client session ticket was not cached")


async def _wait_for_quic_performance(connection, timeout=3):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        association = connection.quic_association
        performance = association.performance_snapshot()
        cached = connection.connection_context.get_performance_metrics(
            protocol="quic",
            network_id="default",
        )
        if (
            performance["rttAvailable"]
            and cached is not None
            and cached["rttSamples"]
            and cached["establishmentSamples"]
        ):
            return performance, cached
        association.protocol._quic.send_ping(id(connection))
        association.protocol.transmit()
        await asyncio.sleep(0.01)
    raise AssertionError("QUIC performance metrics were not cached")


async def _bootstrap_quic_ticket(listener, connection_context):
    connection = await _connect_quic_stream(
        listener,
        connection_context=connection_context,
    )
    await connection.send(b"ticket-bootstrap")
    server_connection = await listener.accept(timeout=3)
    await server_connection.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    await _wait_for_client_ticket(connection_context)
    await _close_connections(connection, server_connection)
    await asyncio.sleep(0)


async def _close_connections(*connections):
    tasks = []
    for connection in connections:
        task = connection.close()
        if task is not None:
            tasks.append(task)
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


@asynccontextmanager
async def _delivery_peer(transport_properties=None, *, datagrams=False, framer=None, quic_logger=None,
                         idle_timeout=60, packet_size=None):
    """Observe STREAM and optional DATAGRAM frames at a stock QUIC peer."""
    pytest.importorskip("aioquic")
    from aioquic.asyncio import serve
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import DatagramFrameReceived, HandshakeCompleted, StreamDataReceived

    peers = asyncio.get_running_loop().create_future()
    received, fins, first_read = defaultdict(bytearray), set(), defaultdict(asyncio.Event)

    class Peer(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.datagrams = asyncio.Queue()

        def quic_event_received(self, event):
            if isinstance(event, DatagramFrameReceived):
                self.datagrams.put_nowait((asyncio.get_running_loop().time(), event.data))
                return
            if isinstance(event, StreamDataReceived):
                received[event.stream_id].extend(event.data)
                if event.end_stream:
                    fins.add(event.stream_id)
                first_read[event.stream_id].set()
                return
            if isinstance(event, HandshakeCompleted):
                peers.set_result(self)
            super().quic_event_received(event)

    config = QuicConfiguration(is_client=False, alpn_protocols=["taps-quic-test"],
                               quic_logger=quic_logger, idle_timeout=idle_timeout)
    if datagrams:
        config.max_datagram_frame_size = 65536
    if packet_size is not None:
        config.max_datagram_size = packet_size
    config.load_cert_chain(SERVER_CERTIFICATE, SERVER_CERTIFICATE)
    server = await serve("127.0.0.1", 0, configuration=config, create_protocol=Peer)
    client = None
    try:
        remote = (taps.RemoteEndpoint().with_address("127.0.0.1").with_protocol("quic")
                  .with_port(server._transport.get_extra_info("sockname")[1]))
        pre = taps.Preconnection(remote_endpoint=remote, security_parameters=_quic_security(server=False),
                                 transport_properties=transport_properties)
        if framer is not None:
            pre.add_framer(framer)
        client = await pre.initiate(timeout=3)
        yield client, await asyncio.wait_for(peers, 3), received, fins, first_read
    finally:
        try:
            if client is not None:
                await client.quic_association.abort_association("delivery test cleanup")
        finally:
            server.close()


async def _wait_until(predicate):
    async def poll():
        while not predicate():
            await asyncio.sleep(0.005)
    await asyncio.wait_for(poll(), 3)


async def _stop_and_drain_listener(listener):
    manager = listener.quic_association
    await listener.stop()
    # Stop can return while established associations still own the UDP socket.
    await _wait_until(lambda: not manager.child_associations and manager.server is None)


def _wire(payload):
    return len(payload).to_bytes(2, "big") + payload


class _Envelope(taps.Framer):
    async def new_sent_message(self, connection, data, context, end_of_message):
        return _wire(data)

    async def handle_received_data(self, connection):
        wire, ctx, _ = self.parse(connection)
        if len(wire) < 2:
            return
        size = int.from_bytes(wire[:2], "big")
        if len(wire) < 2 + size:
            return
        self.advance_receive_cursor(connection, 2 + size)
        self.deliver(connection, ctx, wire[2:2 + size])


@pytest.mark.asyncio
async def test_quic_framed_send_charges_original_payload_once_per_stream():
    props = _quic_properties().set_property("maxSendRate", 32)
    async with _delivery_peer(props, framer=_Envelope()) as (client, _, received, fins, _first):
        clone = await client.clone()
        sid, cid = [c.transports[0].stream_id for c in (client, clone)]
        await client.send(b"oversized")
        await _wait_until(lambda: any(e["name"] == "send_error" for e in client.get_event_history()))
        start = asyncio.get_running_loop().time()
        await client.send_batch([b"ab", b"cd", b"ef"])
        await clone.send(b"1234")
        first = _wire(b"ab") + _wire(b"cd")
        await asyncio.wait_for(_wait_until(lambda: received[sid] == first and received[cid] == _wire(b"1234")), 0.5)
        await _wait_until(lambda: received[sid] == first + _wire(b"ef"))
        assert asyncio.get_running_loop().time() - start >= 0.99
        await client.send(b"zzz", taps.MessageContext(lifetime=0.05))
        await _wait_until(lambda: client.get_event_history()[-1]["name"] == "expired")
        await client.send(b"end", taps.MessageContext(final=True))
        clone.set_property("maxSendRate", 40)
        await asyncio.wait_for(_wait_until(lambda: sid in fins), 0.5)
        assert bytes(received[sid]) == first + _wire(b"ef") + _wire(b"end")


@pytest.mark.asyncio
async def test_quic_framed_send_rechecks_budget_after_encoding_and_provider_stall(monkeypatch):
    entered, resume = asyncio.Event(), asyncio.Event()

    class Shrink(_Envelope):
        async def new_sent_message(self, connection, data, context, end_of_message):
            if data == b"wait":
                entered.set()
                await resume.wait()
            return b"X"

    async with _delivery_peer(framer=Shrink()) as (client, _, received, _, _first):
        transport = client.transports[0]
        association = client.quic_association
        sid = transport.stream_id
        await client.send(b"wait")
        await asyncio.wait_for(entered.wait(), 1)
        client.set_property("maxSendRate", 24)
        resume.set()
        await _wait_until(lambda: client.get_event_history()[-1]["name"] == "send_error")
        with monkeypatch.context() as patch:
            patch.setattr(association, "_stream_write_limit", lambda _: 0)
            await client.send(b"123")
            await _wait_until(lambda: association._transport_state_waiters)
            client.set_property("maxSendRate", 16)
            await _wait_until(lambda: sum(e["name"] == "send_error" for e in client.get_event_history()) == 2)
            await client.send(b"12", taps.MessageContext(lifetime=0.05))
            await _wait_until(lambda: client.get_event_history()[-1]["name"] == "expired")
        assert not received[sid]
        await client.send(b"ok")
        await asyncio.wait_for(_wait_until(lambda: received[sid] == b"X"), 0.5)


@pytest.mark.asyncio
async def test_quic_framed_empty_encoding_and_abort_while_waiting_for_credit():
    encoded = []

    class Buffer(_Envelope):
        async def new_sent_message(self, connection, data, context, end_of_message):
            encoded.append(data)
            return b"" if data == b"x" else _wire(data)

    props = _quic_properties().set_property("maxSendRate", 8)
    async with _delivery_peer(props, framer=Buffer()) as (client, _, received, _, _first):
        clone = await client.clone()
        sid, cid = [c.transports[0].stream_id for c in (client, clone)]
        await client.send(b"x")
        await _wait_until(lambda: client.get_event_history()[-1]["name"] == "sent")
        await client.send(b"y")
        await clone.send(b"z")
        await asyncio.wait_for(_wait_until(lambda: received[cid] == _wire(b"z")), 0.5)
        assert client.transports[0]._send_tasks and not received[sid]
        clone.default_property("maxSendRate")  # Wake the writer, then abort before it resumes.
        client.abort()
        await client.wait_closed(timeout=1)
        await asyncio.wait_for(client._close_task, 1)
        assert encoded == [b"x", b"z"] and not client.transports[0]._send_tasks
        assert [e["name"] for e in client.get_event_history()].count("send_error") == 1
        await clone.send(b"alive")
        await _wait_until(lambda: received[cid] == _wire(b"z") + _wire(b"alive"))
        assert not received[sid]


@pytest.mark.asyncio
async def test_quic_framed_listener_bounds_decoding_and_cancellation_per_clone():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener(framer=_Envelope(),
                                          transport_properties=_quic_properties().set_property("maxRecvRate", 32))
    client = None
    try:
        client = await _connect_quic_stream(listener)
        clone = await client.clone()
        await client.send(_wire(b"ab") + _wire(b"cd") + _wire(b"abcdef"))
        a = await listener.accept(timeout=2)
        t = a.transports[0]
        await _wait_until(lambda: not t._read_allowed.is_set())
        assert t._decoded_bytes == 2
        await clone.send(_wire(b"1234"))
        b = await listener.accept(timeout=1)
        assert (await b.receive(timeout=0.5)).data == b"1234"
        assert [(await a.receive(timeout=0.5)).data for _ in range(2)] == [b"ab", b"cd"]
        with pytest.raises(ValueError, match="maxRecvRate"):
            await a.receive(timeout=0.5)
        pending = asyncio.create_task(a.receive(1, 2))
        await _wait_until(lambda: t.waiters and t._decoded_bytes == 6)
        b.set_property("maxRecvRate", 48)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        part = await a.receive(1, 2, timeout=0.5)
        assert part.data == b"ab" and not part.end_of_message
        with pytest.raises(asyncio.TimeoutError):
            await a.receive(timeout=0.05)
        a.default_property("maxRecvRate")
        rest = await a.receive(timeout=0.5)
        assert rest.data == b"cdef" and rest.end_of_message and rest.context is part.context
    finally:
        if client is not None:
            await client.quic_association.abort_association("framed listener cleanup")
        await _stop_and_drain_listener(listener)


@pytest.mark.asyncio
async def test_quic_framed_committed_frame_finishes_after_expiry_without_interleaved_control(monkeypatch):
    framer = _Envelope()
    props = _quic_properties().set_property("maxSendRate", 8)
    async with _delivery_peer(props, framer=framer) as (client, _, received, _, _first):
        transport = client.transports[0]
        sid = transport.stream_id
        # Admit just the first header byte, then hold stream credit until the deadline has passed.
        with monkeypatch.context() as patch:
            patch.setattr(client.quic_association, "_stream_write_limit",
                          lambda _: 0 if transport._sender._buffer_stop else 1)
            ctx = taps.MessageContext(lifetime=0.1)
            await client.send(b"x", ctx)
            await _wait_until(lambda: received[sid] == _wire(b"x")[:1])
            control = asyncio.create_task(framer.send(client, b"control"))
            await _wait_until(ctx.is_expired)
            client.set_property("maxSendRate", 1)
            assert received[sid] == _wire(b"x")[:1]
        client.quic_association._wake_transport_waiters()
        await asyncio.wait_for(control, 1)
        await _wait_until(lambda: received[sid] == _wire(b"x") + b"control")
        assert [e["name"] for e in client.get_event_history()].count("sent") == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["reset", "close", "overflow"])
async def test_quic_framed_decoder_shutdown_is_stream_local(how):
    entered, exited = asyncio.Event(), asyncio.Event()

    class Stall(_Envelope):
        async def handle_received_data(self, connection):
            wire, _, _ = self.parse(connection)
            if wire == _wire(b"stall"):
                entered.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    exited.set()
            await super().handle_received_data(connection)

    props = _quic_properties().set_property("maxRecvRate", 32)
    async with _delivery_peer(props, framer=Stall()) as (client, peer, _, _, first):
        clone = await client.clone()
        transport = client.transports[0]
        sid, cid = transport.stream_id, clone.transports[0].stream_id
        for conn in (client, clone):
            await conn.send(b"open")
        for i in (sid, cid):
            await asyncio.wait_for(first[i].wait(), 1)
        transport.FRAMED_QUEUE_BYTES = 4
        pending = asyncio.create_task(client.receive())
        peer._quic.send_stream_data(sid, _wire(b"stall" if how != "overflow" else b"12345"))
        peer._quic.send_stream_data(cid, _wire(b"okay"))
        peer.transmit()
        assert (await clone.receive(timeout=0.5)).data == b"okay"
        if how != "overflow":
            await asyncio.wait_for(entered.wait(), 1)
            if how == "close":
                await asyncio.wait_for(client.close(), 1)
            else:
                peer._quic.reset_stream(sid, 12)
                peer.transmit()
            await asyncio.wait_for(exited.wait(), 1)
        with pytest.raises(ConnectionError):
            await asyncio.wait_for(pending, 1)
        await client.wait_closed(timeout=1)
        if how == "overflow":
            assert "decoded queue limit" in str(client.last_error)
        assert transport._reader_task.done() and not transport.framer_buffer
        clone.default_property("maxRecvRate")
        peer._quic.send_stream_data(cid, _wire(b"alive"))
        peer.transmit()
        assert (await clone.receive(timeout=0.5)).data == b"alive"


@pytest.mark.asyncio
async def test_quic_framed_pending_receive_drains_after_peer_fin_and_close():
    props = _quic_properties().set_property("maxRecvRate", 8)
    async with _delivery_peer(props, framer=_Envelope()) as (client, peer, _, _, first):
        sid = client.transports[0].stream_id
        await client.send(b"open")
        await asyncio.wait_for(first[sid].wait(), 1)
        # A close with unacknowledged sends is a different (error) case.
        await _wait_until(lambda: not client.transports[0]._delivery_pending())
        # Retain more than the maximum three-second termination wait at one
        # byte/s. A single buffered byte can legitimately drain before then.
        frames = [bytes([v]) for v in b"abcde"]
        peer._quic.send_stream_data(sid, b"".join(map(_wire, frames)), end_stream=True)
        peer.transmit()
        assert (await client.receive(timeout=1)).data == frames[0]
        async with asyncio.TaskGroup() as group:
            pending = [group.create_task(client.receive()) for _ in frames[1:]]
            await _wait_until(lambda: len(client._receive_waiters) == len(pending) and client.transports[0]._decoded_bytes)
            peer.close()
            await _wait_until(lambda: client.quic_association._terminated)
            assert not pending[-1].done()
            client.default_property("maxRecvRate")
            messages = await asyncio.wait_for(asyncio.gather(*pending), 1)
            assert [message.data for message in messages] == frames[1:]
        await client.wait_closed(timeout=1)
        assert client.last_error is None


@pytest.mark.asyncio
async def test_quic_stream_send_rate_clones_and_live_changes():
    properties = _quic_properties().set_property("maxSendRate", 32)
    async with _delivery_peer(properties) as (client, _, received, fins, _first):
        clone = await client.clone()
        streams = [client, clone]
        ids = [c.transports[0].stream_id for c in streams]
        payloads = [b"abcdefghij", b"0123456789"]
        start = asyncio.get_running_loop().time()
        for conn, payload in zip(streams, payloads):
            assert conn.get_property("maxSendRate") == 32
            assert conn.get_property("propertySupport")["connection"]["maxSendRate"] == "enforced"
            await conn.send(payload, taps.MessageContext(final=True, lifetime=0.5))
        await _wait_until(lambda: all(len(received[i]) >= 4 for i in ids))
        assert [bytes(received[i]) for i in ids] == [p[:4] for p in payloads]
        clone.set_property("maxSendRate", 8)
        await _wait_until(lambda: all(len(received[i]) >= 5 for i in ids))
        assert asyncio.get_running_loop().time() - start >= 1
        assert [bytes(received[i]) for i in ids] == [p[:5] for p in payloads]
        assert not fins
        # Raising the finite ceiling releases only the additional credit;
        # removing it wakes both still-blocked writers immediately.
        client.set_property("maxSendRate", 24)
        await asyncio.wait_for(_wait_until(lambda: all(len(received[i]) >= 7 for i in ids)), 0.5)
        assert [bytes(received[i]) for i in ids] == [p[:7] for p in payloads]
        clone.set_property("maxSendRate", "Unlimited")
        await asyncio.wait_for(_wait_until(lambda: set(ids) <= fins), 0.5)
        assert [bytes(received[i]) for i in ids] == payloads
        assert all([e["name"] for e in c.get_event_history()].count("sent") == 1 for c in streams)


@pytest.mark.asyncio
async def test_quic_stream_receive_rate_clones_cancel_and_resume():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener(transport_properties=_quic_properties().set_property("maxRecvRate", 32))
    client = None
    try:
        client = await _connect_quic_stream(listener)
        clone = await client.clone()
        await client.send(b"abcdefghij", taps.MessageContext(final=True))
        first = await listener.accept(timeout=3)
        await clone.send(b"1234567890", taps.MessageContext(final=True))
        second = await listener.accept(timeout=3)
        assert first.connection_group is second.connection_group
        assert second.get_property("maxRecvRate") == 32
        pending = asyncio.create_task(first.receive(8, 8))
        await _wait_until(lambda: first.transports[0]._recv_admitted == 4)
        assert (await second.receive(4, 4, timeout=0.5)).data == b"1234"
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        second.set_property("maxRecvRate", 8)
        assert (await first.receive(4, 4, timeout=0.5)).data == b"abcd"
        with pytest.raises(asyncio.TimeoutError):
            await first.receive(1, 1, timeout=0.05)
        # The reverse direction and the other stream remain usable.
        await first.send(b"reply")
        assert (await client.receive(5, 5, timeout=0.5)).data == b"reply"
        reads = [asyncio.create_task(c.receive(1, 8)) for c in (first, second)]
        assert [r.data for r in await asyncio.wait_for(asyncio.gather(*reads), 2)] == [b"e", b"5"]
        second.set_property("maxRecvRate", 1)
        reads = [asyncio.create_task(c.receive()) for c in (first, second)]
        assert not (await asyncio.wait(reads, timeout=0.05))[0]
        first.set_property("maxRecvRate", "Unlimited")
        results = await asyncio.wait_for(asyncio.gather(*reads), 0.5)
        assert [r.data for r in results] == [b"fghij", b"67890"]
        assert all(r.context.final for r in results)
    finally:
        if client is not None:
            await client.quic_association.abort_association("rate test cleanup")
        await _stop_and_drain_listener(listener)


@pytest.mark.asyncio
async def test_quic_stream_rate_wait_expiry_abort_and_sibling_survival():
    async with _delivery_peer() as (client, _, received, _, _first):
        clone = await client.clone()
        sid, cid = [c.transports[0].stream_id for c in (client, clone)]
        client.set_property("maxSendRate", 1)
        await client.send(b"expire", taps.MessageContext(lifetime=0.05))
        await _wait_until(lambda: any(e["name"] == "expired" for e in client.get_event_history()))
        await client.send(b"abort")
        await client.send(b"expires in queue", taps.MessageContext(lifetime=0.05))
        await clone.send(b"sibling")
        await _wait_until(lambda: bool(client._pending_send_events))
        client.abort("cancel rate-limited writes")
        await client.wait_closed(timeout=3)
        clone.set_property("maxSendRate", "Unlimited")
        await _wait_until(lambda: received[cid] == b"sibling")
        names = [e["name"] for e in client.get_event_history()]
        assert names.count("expired") == 2 and names.count("send_error") == 1
        assert "sent" not in names and not received[sid]
        assert not client.transports[0]._send_tasks


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True])
async def test_quic_capped_receive_survives_peer_close_after_fin(cancel):
    async with _delivery_peer() as (client, peer, _received, _, first_read):
        client.set_property("maxRecvRate", 8)
        sid = client.transports[0].stream_id
        await client.send(b"open")
        await asyncio.wait_for(first_read[sid].wait(), 1)
        read = asyncio.create_task(client.receive())
        peer._quic.send_stream_data(sid, b"end", end_stream=True)
        peer.transmit()
        await _wait_until(lambda: client.transports[0]._recv_admitted == 1)
        peer.close()
        await _wait_until(lambda: client.quic_association._terminated)
        assert not read.done()
        if cancel:
            read.cancel()
            with pytest.raises(asyncio.CancelledError):
                await read
        else:
            client.set_property("maxRecvRate", "Unlimited")
            result = await asyncio.wait_for(read, 1)
            assert result.data == b"end" and result.context.final
        await client.wait_closed(timeout=1)
        assert client.last_error is None


@pytest.mark.asyncio
@pytest.mark.parametrize("framed", [False, True])
async def test_quic_capped_initiate_with_send_resumes_without_bypassing_stream_budget(framed):
    pytest.importorskip("aioquic")
    context = taps.ConnectionContext()
    listener = await _start_quic_listener()
    connections = []
    try:
        await _bootstrap_quic_ticket(listener, context)
        client = await _connect_quic_stream(
            listener, connection_context=context, transport_properties=_quic_properties().set_property("maxSendRate", 16),
            initiate_with_send=b"ab" if framed else b"abcdef",
            message_context=taps.MessageContext(safely_replayable=True, final=not framed),
            framer=_Envelope() if framed else None,
        )
        connections.append(client)
        server = await listener.accept(timeout=3)
        connections.append(server)
        expected = _wire(b"ab") if framed else b"ab"
        prefix = await server.receive(len(expected), len(expected), timeout=1)
        assert prefix.data == expected and not prefix.get("isEarlyData")
        if framed:
            await client.send(b"cd", taps.MessageContext(final=True))
        with pytest.raises(asyncio.TimeoutError):
            await server.receive(1, 1, timeout=0.05)
        assert client.quic_association.session_resumed and not client.quic_association.early_data_attempted
        client.set_property("maxSendRate", "Unlimited")
        tail = await server.receive(timeout=1)
        assert tail.data == (_wire(b"cd") if framed else b"cdef") and tail.context.final
        assert [e["name"] for e in client.get_event_history()].count("sent") == (2 if framed else 1)
    finally:
        await _close_connections(*connections)
        await _stop_and_drain_listener(listener)


@pytest.mark.asyncio
async def test_quic_datagram_send_rate_on_wire_and_independent_stream_budget():
    async with _delivery_peer(datagrams=True) as (stream, peer, received, _, first_read):
        stream.set_property("maxSendRate", 8000)
        channel = await stream.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        assert channel.get_property("maxSendRate") == 8000
        assert channel.get_property("propertySupport")["connection"]["maxSendRate"] == "enforced"
        await channel.send(b"x" * 1001)
        await _wait_until(lambda: any(e["name"] == "send_error" for e in channel.get_event_history()))
        start = asyncio.get_running_loop().time()
        await channel.send(b"a" * 600)
        first, data = await asyncio.wait_for(peer.datagrams.get(), 0.5)
        assert data == b"a" * 600
        parts = taps.MessageContext()
        await channel.send(b"b" * 300, parts, False)
        await channel.send(b"c" * 300, parts)
        await stream.send(b"s" * 1000)
        sid = stream.transports[0].stream_id
        await asyncio.wait_for(first_read[sid].wait(), 0.5)
        assert received[sid] == b"s" * 1000 and peer.datagrams.empty()
        second, data = await asyncio.wait_for(peer.datagrams.get(), 2)
        assert second - start >= 1 and second - first >= 0.9
        assert data == b"b" * 300 + b"c" * 300 and peer.datagrams.empty()


@pytest.mark.asyncio
async def test_quic_framed_datagrams_charge_payload_and_leave_sibling_stream_credit():
    async with _delivery_peer(datagrams=True) as (stream, peer, received, _, _first):
        stream.set_property("maxSendRate", 8000)
        channel = await stream.clone(framer=_Envelope(), connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        a, b, c = [ch * 500 for ch in (b"a", b"b", b"c")]
        ctx = taps.MessageContext()
        start = asyncio.get_running_loop().time()
        await channel.send_batch([a, (b[:100], ctx, False), (b[100:], ctx), c])
        assert [(await asyncio.wait_for(peer.datagrams.get(), 0.5))[1] for _ in range(2)] == [_wire(a), _wire(b)]
        await stream.send(b"s" * 1000)
        await asyncio.wait_for(_wait_until(lambda: received[stream.transports[0].stream_id] == b"s" * 1000), 0.5)
        assert peer.datagrams.empty()
        when, data = await asyncio.wait_for(peer.datagrams.get(), 2)
        assert when - start >= 1 and data == _wire(c)


@pytest.mark.asyncio
async def test_quic_framed_datagram_checks_encoded_limit_without_charging_failed_send():
    class Resize(_Envelope):
        async def new_sent_message(self, connection, data, context, end_of_message):
            return bytes(connection.get_property("sendMsgMaxLen") + 1) if data == b"expand" else b"compressed"

    async with _delivery_peer(datagrams=True) as (stream, peer, _, _, _first):
        framer = Resize()
        channel = await stream.clone(framer=framer, connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        size = channel.get_property("sendMsgMaxLen") + 1
        channel.set_property("maxSendRate", 8 * size)
        errors = asyncio.Queue()

        async def failed(ctx, error, _):
            errors.put_nowait(str(error))

        channel.on_send_error(failed)
        await channel.send(b"expand")
        assert "negotiated QUIC DATAGRAM" in await asyncio.wait_for(errors.get(), 0.5)
        await channel.send(bytes(size + 1))
        assert "maxSendRate" in await asyncio.wait_for(errors.get(), 0.5)
        await channel.send(bytes(size))
        assert (await asyncio.wait_for(peer.datagrams.get(), 0.5))[1] == b"compressed"
        await framer.send(channel, b"control")
        assert (await asyncio.wait_for(peer.datagrams.get(), 0.5))[1] == b"control"
        assert peer.datagrams.empty()


@pytest.mark.asyncio
@pytest.mark.parametrize("framed", [False, True])
async def test_quic_datagram_provider_backlog_does_not_burst_after_a_stall(monkeypatch, framed):
    async with _delivery_peer(datagrams=True) as (stream, peer, _, _, _first):
        from aioquic.quic.packet_builder import QuicPacketBuilderStop

        channel = await stream.clone(framer=_Envelope() if framed else None,
                                     connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        channel.set_property("maxSendRate", 8000)
        protocol = stream.quic_association.protocol

        def no_packet_space(**_):
            raise QuicPacketBuilderStop

        with monkeypatch.context() as patch:
            patch.setattr(protocol._quic, "_write_datagram_frame", no_packet_space)
            await channel.send(b"a" * 600)
            await channel.send(b"b" * 600)
            await _wait_until(lambda: bool(protocol._quic._datagrams_pending))
            await asyncio.sleep(1.05)
            first = _wire(b"a" * 600) if framed else b"a" * 600
            assert list(protocol._quic._datagrams_pending) == [first]
            assert peer.datagrams.empty()
        released = asyncio.get_running_loop().time()
        protocol.transmit()
        assert (await asyncio.wait_for(peer.datagrams.get(), 1))[1] == first
        when, data = await asyncio.wait_for(peer.datagrams.get(), 2)
        assert when - released >= 1 and data == (_wire(b"b" * 600) if framed else b"b" * 600)


@pytest.mark.asyncio
@pytest.mark.parametrize("framed", [False, True])
async def test_quic_datagram_live_send_cap_and_expiry_do_not_leak_credit(monkeypatch, framed):
    async with _delivery_peer(datagrams=True) as (stream, peer, _, _, _first):
        wire = _wire if framed else bytes
        channel = await stream.clone(framer=_Envelope() if framed else None,
                                     connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        channel.set_property("maxSendRate", 32)
        await channel.send(b"used")
        assert (await asyncio.wait_for(peer.datagrams.get(), 1))[1] == wire(b"used")
        parts = taps.MessageContext(lifetime=0.05)
        await channel.send(b"n", parts, False)
        await channel.send(b"o", parts)
        await _wait_until(lambda: [e["name"] for e in channel.get_event_history()].count("expired") == 2)
        await channel.send(b"next")
        stream.set_property("maxSendRate", 64)
        assert (await asyncio.wait_for(peer.datagrams.get(), 0.5))[1] == wire(b"next")

        # A writer sleeping on QUIC capacity must recheck the cap before
        # enqueueing, including when a live reduction makes it impossible.
        with monkeypatch.context() as patch:
            patch.setattr("pytaps.transports.QUIC_DATAGRAM_QUEUE_LIMIT", 0)
            stream.set_property("maxSendRate", "Unlimited")
            await channel.send(b"large")
            await _wait_until(lambda: channel.quic_association.resource_snapshot()["transportStateWaiters"] > 0)
            channel.set_property("maxSendRate", 24)
            await _wait_until(lambda: any(e["name"] == "send_error" for e in channel.get_event_history()))
            assert not channel.quic_association.resource_snapshot()["transportStateWaiters"]
        await channel.send(b"yes")
        assert (await asyncio.wait_for(peer.datagrams.get(), 0.5))[1] == wire(b"yes")
        assert peer.datagrams.empty()


@pytest.mark.asyncio
async def test_quic_framed_datagram_rechecks_after_encoding_and_abort_wins_rate_wakeup():
    entered, resume = asyncio.Event(), asyncio.Event()
    encoded = []

    class Buffer(_Envelope):
        async def new_sent_message(self, connection, data, context, end_of_message):
            encoded.append(data)
            if data == b"wait":
                entered.set()
                await resume.wait()
            return b""

    async with _delivery_peer(datagrams=True) as (stream, peer, received, _, _first):
        channel = await stream.clone(framer=Buffer(), connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        await channel.send(b"wait")
        await asyncio.wait_for(entered.wait(), 1)
        stream.set_property("maxSendRate", 8)
        resume.set()
        await _wait_until(lambda: any(e["name"] == "send_error" for e in channel.get_event_history()))
        assert peer.datagrams.empty()
        await channel.send(b"x")
        assert (await asyncio.wait_for(peer.datagrams.get(), 0.5))[1] == b""
        await channel.send(b"y")
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(peer.datagrams.get(), 0.05)
        stream.default_property("maxSendRate")
        channel.abort()
        await asyncio.wait_for(channel._close_task, 1)
        assert encoded == [b"wait", b"x"] and not channel.transports[0]._send_tasks
        await stream.send(b"alive")
        await _wait_until(lambda: received[stream.transports[0].stream_id] == b"alive")
        assert peer.datagrams.empty()


@pytest.mark.asyncio
async def test_quic_datagram_receive_rate_cancellation_partial_delivery_and_overflow(monkeypatch):
    async with _delivery_peer(datagrams=True) as (stream, peer, _, _, _first):
        channel = await stream.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        transport = channel.transports[0]
        stream.set_property("maxRecvRate", 32)
        assert channel.get_property("propertySupport")["connection"]["maxRecvRate"] == "enforced"
        for data in (b"1234", b"abcd"):
            peer._quic.send_datagram_frame(data)
        peer.transmit()
        assert (await channel.receive(timeout=1)).data == b"1234"
        read = asyncio.create_task(channel.receive())
        await _wait_until(lambda: bool(transport.waiters) and transport._queued_receive_bytes == 4)
        read.cancel()
        with pytest.raises(asyncio.CancelledError):
            await read
        retry = asyncio.create_task(channel.receive())
        await _wait_until(lambda: bool(transport.waiters))
        stream.set_property("maxRecvRate", 64)
        assert (await asyncio.wait_for(retry, 0.5)).data == b"abcd"
        with pytest.raises(asyncio.TimeoutError):
            await channel.receive(timeout=0.05)

        # Exercise each queue bound with real frames without filling a MiB.
        monkeypatch.setattr(transport, "RECEIVE_QUEUE_BYTES", 6)
        monkeypatch.setattr(transport, "RECEIVE_QUEUE_DATAGRAMS", 2)
        for data in (b"ABCDE", b"xx", b"Z", b""):
            peer._quic.send_datagram_frame(data)
        peer.transmit()
        await _wait_until(lambda: channel.get_property("quicDatagramReceiveQueueDrops") == 2)
        assert channel.get_property("udpReceiveQueueDrops") is None
        channel.set_property("maxRecvRate", "Unlimited")
        part = await channel.receive(1, 2, timeout=1)
        assert part.data == b"AB" and not part.context.end_of_message
        tail = await channel.receive(timeout=1)
        assert tail.data == b"CDE" and tail.context.end_of_message and tail.context is part.context
        assert (await channel.receive(timeout=1)).data == b"Z"
        assert transport._queued_receive_bytes == 0


@pytest.mark.asyncio
async def test_quic_framed_datagram_stalled_decoder_is_bounded_and_receive_is_cancellable(monkeypatch):
    entered, resume, stopped = asyncio.Event(), asyncio.Event(), asyncio.Event()

    class Stall(_Envelope):
        async def handle_received_data(self, connection):
            wire, _, _ = self.parse(connection)
            if wire == _wire(b"a"):
                entered.set()
                try:
                    await resume.wait()
                finally:
                    stopped.set()
            await super().handle_received_data(connection)

    async with _delivery_peer(datagrams=True) as (stream, peer, received, _, _first):
        channel = await stream.clone(framer=Stall(), connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        stream.set_property("maxRecvRate", 8)
        t = channel.transports[0]
        monkeypatch.setattr(t, "RECEIVE_QUEUE_DATAGRAMS", 2)

        def publish(*payloads):
            for payload in payloads:
                peer._quic.send_datagram_frame(_wire(payload))
            peer.transmit()

        publish(b"a")
        await asyncio.wait_for(entered.wait(), 1)
        publish(b"b", b"c")
        await _wait_until(lambda: channel.get_property("quicDatagramReceiveQueueDrops") == 1)
        sid = stream.transports[0].stream_id
        await stream.send(b"open")
        await _wait_until(lambda: received[sid] == b"open")
        peer._quic.send_stream_data(sid, b"s")
        peer.transmit()
        assert (await stream.receive(1, 1, timeout=0.5)).data == b"s"
        resume.set()
        await _wait_until(lambda: t._decoded_bytes == 2)
        publish(b"d")
        await _wait_until(lambda: channel.get_property("quicDatagramReceiveQueueDrops") == 2)
        assert (await channel.receive(timeout=0.5)).data == b"a"
        pending = asyncio.create_task(channel.receive())
        await _wait_until(lambda: bool(t.waiters))
        stream.set_property("maxRecvRate", 16)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        assert (await channel.receive(timeout=0.5)).data == b"b"
        entered.clear()
        resume.clear()
        stopped.clear()
        publish(b"a")
        await asyncio.wait_for(entered.wait(), 1)
        await asyncio.wait_for(channel.close(), 1)
        assert stopped.is_set() and not t._wire_queue and not t._decoded_bytes
        await stream.send(b"alive")
        await _wait_until(lambda: received[sid] == b"openalive")


@pytest.mark.asyncio
@pytest.mark.parametrize("framed", [False, True])
async def test_quic_listener_datagram_receive_budget_and_impossible_message(framed):
    pytest.importorskip("aioquic")
    props = _quic_properties().set_property("maxRecvRate", 32)
    listener = await _start_quic_listener(transport_properties=props, framer=_Envelope() if framed else None)
    connections = []
    try:
        stream = await _connect_quic_stream(listener)
        connections.append(stream)
        channel = await stream.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        connections.append(channel)
        for data in (b"large", b"1234", b"abcd"):
            await channel.send(_wire(data) if framed else data)
        server = await listener.accept(timeout=3)
        connections.append(server)
        assert server.get_property("maxRecvRate") == 32
        with pytest.raises(ValueError, match="maxRecvRate"):
            await server.receive(timeout=1)
        if framed:
            # Unlike an unframed oversized datagram, retain the decoded frame for partial Receive.
            part = await server.receive(1, 2, timeout=0.5)
            assert part.data == b"la" and not part.end_of_message
            server.set_property("maxRecvRate", 40)
            rest = await server.receive(timeout=0.5)
            assert rest.data == b"rge" and rest.end_of_message and rest.context is part.context
            server.set_property("maxRecvRate", 32)
        start = asyncio.get_running_loop().time()
        assert (await server.receive(timeout=2)).data == b"1234"
        assert (await server.receive(timeout=2)).data == b"abcd"
        assert asyncio.get_running_loop().time() - start >= 1
        assert server.get_property("quicDatagramReceiveQueueDrops") == 0
    finally:
        await _close_connections(*connections)
        await _stop_and_drain_listener(listener)


def _wire_pings(log, packet_numbers=None):
    # aioquic's qlog event namespace changed from transport to quic.
    return [
        event["time"]
        for trace in log.to_dict()["traces"]
        for event in trace["events"] if event["name"] in {"transport:packet_received", "quic:packet_received"}
        if packet_numbers is None or event["data"]["header"]["packet_number"] in packet_numbers
        if any(frame["frame_type"] == "ping" for frame in event["data"].get("frames", ()))
    ]


def _watch_keep_alives(monkeypatch, client, log):
    # PING has no UID on the wire. Match the association's UID at packetization
    # to the peer's qlog so MTU, recovery and application PINGs don't count.
    association = client.quic_association
    quic = association.protocol._quic
    write_ping = quic._write_ping_frame
    keep_alive_packets = set()

    def observe(builder, uids=(), comment=""):
        write_ping(builder, uids=uids, comment=comment)
        if id(association) in uids:
            keep_alive_packets.add(builder.packet_number)

    monkeypatch.setattr(quic, "_write_ping_frame", observe)
    return lambda: _wire_pings(log, keep_alive_packets)


@pytest.mark.asyncio
async def test_quic_keep_alive_default_preserves_short_idle_association(monkeypatch):
    pytest.importorskip("aioquic")
    from aioquic.quic.logger import QuicLogger

    log = QuicLogger()
    props = _quic_properties().require("keepAlive")
    async with _delivery_peer(props, quic_logger=log, idle_timeout=0.8) as (client, _, received, _, _first):
        keep_alives = _watch_keep_alives(monkeypatch, client, log)
        await asyncio.sleep(1.1)
        assert len(keep_alives()) >= 2
        await client.send(b"still live")
        await _wait_until(lambda: received[client.transports[0].stream_id] == b"still live")


@pytest.mark.asyncio
async def test_quic_keep_alive_one_wire_ping_per_idle_association(monkeypatch):
    pytest.importorskip("aioquic")
    from aioquic.quic.logger import QuicLogger

    log = QuicLogger()
    props = _quic_properties().require("keepAlive")
    async with _delivery_peer(props, datagrams=True, quic_logger=log) as (first, peer, received, _, _first):
        assoc = first.quic_association
        keep_alives = _watch_keep_alives(monkeypatch, first, log)
        timer = assoc._keep_alive_timer
        assert timer is not None
        second = await first.clone()
        channel = await first.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        assert second.quic_association is channel.quic_association is assoc
        assert assoc._keep_alive_timer is timer and not timer.cancelled()
        assert first.get_property("propertySupport")["connection"]["keepAliveTimeout"] == "enforced"
        channel.set_property("keepAliveTimeout", 0.2)
        assert timer.cancelled() and first.get_property("keepAliveTimeout") == 0.2
        # A non-keep-alive PING arriving after setup used to fail this test.
        before = len(_wire_pings(log))
        await asyncio.wait_for(assoc.protocol.ping(), 2)
        assert len(_wire_pings(log)) > before
        assert not keep_alives()
        # Alternate real packets across members for more than two intervals.
        for member in (first, second, channel) * 2:
            await member.send(b"busy")
            await asyncio.sleep(0.08)
        assert not keep_alives()
        assert peer.datagrams.qsize() == 2
        assert all(received[c.transports[0].stream_id] == b"busybusy" for c in (first, second))
        await _wait_until(lambda: len(keep_alives()) >= 2)
        pings = keep_alives()
        assert len(pings) == 2 and pings[1] - pings[0] >= 175  # qlog milliseconds
        second.set_property("keepAliveTimeout", 1)
        await asyncio.sleep(0.3)
        assert len(keep_alives()) == 2
        first.set_property("keepAliveTimeout", 0.2)
        await _wait_until(lambda: len(keep_alives()) >= 3)
        channel.set_property("connTimeout", 0.1)
        assert assoc._keep_alive_timer is None
        await asyncio.sleep(0.3)
        assert len(keep_alives()) == 3
        second.set_property("connTimeout", 0.2)
        await _wait_until(lambda: len(keep_alives()) >= 4)
        first.set_property("keepAliveTimeout", "Disabled")
        await asyncio.sleep(0.3)
        assert assoc._keep_alive_timer is None and len(keep_alives()) == 4
        first.default_property("keepAliveTimeout")
        assert assoc._keep_alive_timer is None  # Default interval still exceeds connTimeout.
        first.default_property("connTimeout")
        timer = assoc._keep_alive_timer
        assert timer is not None and not timer.cancelled()
        await first.close()
        await second.close()
        assert assoc._keep_alive_timer is timer and not timer.cancelled()
        await channel.close()
        assert timer.cancelled() and assoc._keep_alive_timer is None


@pytest.mark.asyncio
async def test_quic_listener_keep_alive_policy_survives_new_streams_and_handover():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener(transport_properties=_quic_properties().require("keepAlive"))
    client = None
    try:
        client = await _connect_quic_stream(listener, transport_properties=_quic_properties(multipath="Active"))
        await client.send(b"first")
        first = await listener.accept(timeout=3)
        assoc = first.quic_association
        assert assoc._keep_alive_timer is not None
        first.set_property("keepAliveTimeout", "Disabled")
        clone = await client.clone()
        await clone.send(b"second")
        second = await listener.accept(timeout=3)
        assert second.quic_association is assoc and assoc._keep_alive_timer is None
        assert second.get_property("propertyEffects")["keepAliveTimeout"] == "disabled"

        second.set_property("keepAliveTimeout", 10)
        timer = assoc._keep_alive_timer
        assert timer is not None
        migrated = await client.migrate_path(taps.LocalEndpoint().with_address("127.0.0.1").with_port(0), timeout=3)
        await _wait_for_path(first, remote_port=migrated["local"][1])
        assert assoc._keep_alive_timer is timer and not timer.cancelled()
        assert client.quic_association._keep_alive_timer is None
        await second.close()
        await first.close()
        assert timer.cancelled() and assoc._keep_alive_timer is None
    finally:
        if client is not None:
            await client.quic_association.abort_association("keep-alive test cleanup")
        await _stop_and_drain_listener(listener)


@pytest.mark.asyncio
async def test_quic_keep_alive_ping_acks_do_not_rescue_stalled_stream(monkeypatch):
    pytest.importorskip("aioquic")
    from aioquic.quic.logger import QuicLogger

    log = QuicLogger()
    props = _quic_properties().set_property("keepAliveTimeout", 0.1).set_property("connTimeout", 0.55)
    async with _delivery_peer(props, quic_logger=log) as (client, _, received, _, _first):
        sibling = await client.clone()
        tx = client.transports[0]
        assoc = client.quic_association
        keep_alives = _watch_keep_alives(monkeypatch, client, log)
        assoc.protocol._quic._streams[tx.stream_id].max_stream_data_remote = 4
        await client.send(b"partly blocked")
        await _wait_until(lambda: received[tx.stream_id] == b"part")
        baseline = len(keep_alives())
        await client.wait_closed(timeout=2)
        assert isinstance(client.last_error, TimeoutError)
        assert len(keep_alives()) >= baseline + 2
        assert assoc._keep_alive_timer is not None
        await sibling.send(b"still live")
        await _wait_until(lambda: received[sibling.transports[0].stream_id] == b"still live")
    assert assoc._keep_alive_timer is None


@pytest.mark.asyncio
async def test_quic_conn_timeout_missing_acks_fail_pending_receive_once(monkeypatch):
    props = _quic_properties().set_property("connTimeout", 0.3)
    async with _delivery_peer(props) as (client, peer, received, _, first_read):
        tx = client.transports[0]
        assert client.get_property("propertySupport")["connection"]["connTimeout"] == "enforced"
        assert client.get_property("propertyEffects")["connTimeout"] == "applied:stream-ack"
        dropped = []
        with monkeypatch.context() as loss:
            loss.setattr(peer._transport, "sendto", lambda packet, addr: dropped.append(len(packet)))
            start = asyncio.get_running_loop().time()
            await client.send(b"missing ack")
            await asyncio.wait_for(first_read[tx.stream_id].wait(), 1)
            with pytest.raises(TimeoutError, match="connTimeout") as failure:
                await client.receive(timeout=2)
            assert asyncio.get_running_loop().time() - start >= 0.3
            assert client.last_error is failure.value
            assert dropped and received[tx.stream_id] == b"missing ack"
        await asyncio.wait_for(client.close(), 3)
        events = [e["name"] for e in client.get_event_history()]
        assert events.count("connection_error") == 1 and "closed" not in events
        assert tx.raw_closed and not client.quic_association._timed_streams


@pytest.mark.asyncio
async def test_quic_conn_timeout_close_waiting_only_for_fin_ack(monkeypatch):
    async with _delivery_peer() as (client, peer, received, fins, _first):
        tx = client.transports[0]
        client.set_property("connTimeout", 0.3)
        await client.send(b"delivered")
        await _wait_until(lambda: received[tx.stream_id] == b"delivered" and not tx._delivery_pending())
        assert tx._delivery_timer is None
        with monkeypatch.context() as loss:
            loss.setattr(peer._transport, "sendto", lambda packet, addr: None)
            closing = client.close()
            await _wait_until(lambda: tx.stream_id in fins)
            await client.wait_closed(timeout=2)
        await asyncio.wait_for(closing, 3)
        assert isinstance(client.last_error, TimeoutError)
        assert not any(e["name"] == "closed" for e in client.get_event_history())


@pytest.mark.asyncio
async def test_quic_conn_timeout_ack_recovery_and_idle_datagrams(monkeypatch):
    async with _delivery_peer(datagrams=True) as (client, peer, received, _, _first):
        tx = client.transports[0]
        channel = await client.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        channel.set_property("connTimeout", 0.5)
        assert client.get_property("connTimeout") == 0.5
        assert channel.get_property("propertySupport")["connection"]["connTimeout"] == "not-applicable"
        udp = client.quic_association.protocol._transport
        sendto = udp.sendto
        dropped = []

        def drop_one_payload(packet, addr):
            if not dropped and len(packet) >= 1000:
                dropped.append(len(packet))
                return
            sendto(packet, addr)

        monkeypatch.setattr(udp, "sendto", drop_one_payload)
        await channel.send(b"d" * 1000)
        await _wait_until(lambda: dropped)
        await asyncio.sleep(0.6)
        assert peer.datagrams.empty() and not client.quic_association._timed_streams
        dropped.clear()
        payload = b"s" * 16384
        await client.send(payload)
        # Let QUIC recover the lost STREAM frame without another application write.
        await _wait_until(lambda: received[tx.stream_id] == payload and not tx._delivery_pending())
        assert dropped and not client.quic_association._timed_streams
        await asyncio.sleep(0.6)
        await channel.send(b"still live")
        assert (await asyncio.wait_for(peer.datagrams.get(), 1))[1] == b"still live"
        await client.send(b" again")
        await _wait_until(lambda: received[tx.stream_id] == payload + b" again")
        assert client.last_error is channel.last_error is None


@pytest.mark.asyncio
async def test_quic_conn_timeout_partial_ack_restarts_delivery_clock():
    props = _quic_properties().set_property("connTimeout", 0.6)
    async with _delivery_peer(props) as (client, _, received, _, _first):
        tx = client.transports[0]
        protocol = client.quic_association.protocol
        stream = protocol._quic._streams[tx.stream_id]
        credit = stream.max_stream_data_remote
        stream.max_stream_data_remote = 0
        await client.send(b"partial progress")
        await _wait_until(lambda: tx._delivery_timer is not None)
        original_deadline = tx._delivery_timer.when()
        await asyncio.sleep(0.35)
        stream.max_stream_data_remote = 4
        protocol.transmit()
        await _wait_until(lambda: tx._sender._buffer_start == 4)
        await asyncio.sleep(0.35)
        assert asyncio.get_running_loop().time() > original_deadline
        assert client.state is taps.ConnectionState.ESTABLISHED
        stream.max_stream_data_remote = credit
        protocol.transmit()
        await _wait_until(lambda: received[tx.stream_id] == b"partial progress" and not tx._delivery_pending())
        assert tx._delivery_timer is None


@pytest.mark.asyncio
async def test_quic_listener_conn_timeout_ignores_rate_wait_but_bounds_partial_send():
    pytest.importorskip("aioquic")
    props = _quic_properties().set_property("connTimeout", 0.25).set_property("maxSendRate", 32)
    listener = await _start_quic_listener(transport_properties=props)
    client = None
    try:
        client = await _connect_quic_stream(listener)
        await client.send(b"request")
        server = await listener.accept(timeout=3)
        tx = server.transports[0]
        await server.send(b"abcdefgh")
        assert (await client.receive(4, 4, timeout=1)).data == b"abcd"
        await _wait_until(lambda: not tx._delivery_pending())
        await asyncio.sleep(0.35)
        assert tx._delivery_timer is None and server.state is taps.ConnectionState.ESTABLISHED
        server.set_property("maxSendRate", "Unlimited")
        assert (await client.receive(4, 4, timeout=1)).data == b"efgh"
        await _wait_until(lambda: not tx._delivery_pending())
        # Only the first chunk will fit in aioquic. The blocked Send must
        # fail even though it has not yet emitted Sent.
        association = server.quic_association
        association.stream_write_buffer_high_water = 4
        association.protocol._quic._streams[tx.stream_id].max_stream_data_remote = 8
        await server.send(b"ijklmnop")
        await server.wait_closed(timeout=2)
        assert isinstance(server.last_error, TimeoutError)
        await client.wait_closed(timeout=2)
        assert isinstance(client.last_error, QuicStreamError)
        events = [e["name"] for e in server.get_event_history()]
        assert events.count("sent") == events.count("send_error") == events.count("connection_error") == 1
        assert not association._timed_streams and not association._transport_state_waiters
    finally:
        if client is not None:
            await client.quic_association.abort_association("timeout test cleanup")
        await _stop_and_drain_listener(listener)


@pytest.mark.asyncio
async def test_quic_conn_timeout_live_changes_and_stalled_close_are_stream_local():
    async with _delivery_peer(datagrams=True) as (client, peer, received, _, _first):
        sibling = await client.clone()
        channel = await client.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        tx, other = client.transports[0], sibling.transports[0]
        association = client.quic_association
        association.protocol._quic._streams[tx.stream_id].max_stream_data_remote = 4
        await client.send(b"partly blocked")
        await _wait_until(lambda: tx._sender is not None and tx._sender._buffer_start == 4)
        assert not association._timed_streams
        sibling.set_property("connTimeout", 0.2)
        assert association._timed_streams == {tx}
        client.set_property("connTimeout", 10)
        await asyncio.sleep(0.3)
        assert client.state is taps.ConnectionState.ESTABLISHED
        sibling.default_property("connTimeout")
        assert not association._timed_streams and tx._delivery_timer is None
        assert client.get_property("propertyEffects")["connTimeout"] == "disabled"

        client.set_property("connTimeout", 10)
        stalled_since = tx._delivery_progress_at
        await asyncio.sleep(0.15)
        await client.send(b"more")
        closing = client.close()
        await sibling.send(b"sibling")
        await _wait_until(lambda: received[other.stream_id] == b"sibling" and not other._delivery_pending())
        assert not closing.done() and tx._delivery_progress_at == stalled_since
        # Already overdue: apply the new limit to the stall, not to the Set call.
        channel.set_property("connTimeout", 0.1)
        assert tx._delivery_timer.when() == stalled_since + 0.1
        await asyncio.wait_for(closing, 2)
        assert isinstance(client.last_error, TimeoutError)
        assert received[tx.stream_id] == b"part"
        assert tx.raw_closed and not association._timed_streams
        await sibling.send(b" survives")
        await _wait_until(lambda: received[other.stream_id] == b"sibling survives")
        await channel.send(b"also survives")
        assert (await asyncio.wait_for(peer.datagrams.get(), 1))[1] == b"also survives"


@pytest.mark.asyncio
@pytest.mark.parametrize("drop_packet", [False, True])
async def test_quic_last_stream_close_delivers_all_data_and_fin(drop_packet, monkeypatch):
    async with _delivery_peer() as (client, _, received, fins, _first_read):
        data = bytes(range(256)) * 512
        sid = client.transports[0].stream_id
        dropped = False
        if drop_packet:
            udp = client.quic_association.protocol._transport
            sendto = udp.sendto

            def drop_once(packet, addr):
                nonlocal dropped
                if not dropped and len(packet) > 1000:
                    dropped = True
                    return
                sendto(packet, addr)

            monkeypatch.setattr(udp, "sendto", drop_once)
        await client.send(data)
        await asyncio.wait_for(client.close(), 3)
        assert dropped == drop_packet
        assert received[sid] == data
        assert sid in fins
        assert client.last_error is None
        assert [e["name"] for e in client.get_event_history()].count("closed") == 1


@pytest.mark.asyncio
async def test_quic_closing_flow_blocked_stream_leaves_sibling_usable():
    async with _delivery_peer() as (client, _, received, fins, first_read):
        sibling = await client.clone()
        protocol = client.quic_association.protocol
        sid, sibling_id = (c.transports[0].stream_id for c in (client, sibling))
        stream = protocol._quic._streams[sid]
        credit = stream.max_stream_data_remote
        stream.max_stream_data_remote = 1024
        data = bytes(range(256)) * 512
        await client.send(data)
        closing = client.close()
        await asyncio.wait_for(first_read[sid].wait(), 3)
        await sibling.send(b"still usable")
        await asyncio.wait_for(first_read[sibling_id].wait(), 3)
        assert received[sibling_id] == b"still usable"
        assert received[sid] == data[:1024]
        assert not closing.done()
        stream.max_stream_data_remote = credit
        protocol.transmit()
        await asyncio.wait_for(closing, 3)
        assert received[sid] == data and sid in fins
        first_read[sibling_id].clear()
        await sibling.send(b" after close")
        await asyncio.wait_for(first_read[sibling_id].wait(), 3)
        assert received[sibling_id] == b"still usable after close"


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["association-error", "association-no-error", "stop-no-error", "local-abort"])
async def test_quic_shutdown_before_delivery_never_reports_closed(failure):
    async with _delivery_peer() as (client, peer, received, _, first_read):
        client.set_property("connTimeout", 10)
        sid = client.transports[0].stream_id
        client.quic_association.protocol._quic._streams[sid].max_stream_data_remote = 512
        await client.send(b"x" * 32768)
        closing = client.close()
        await asyncio.wait_for(first_read[sid].wait(), 3)
        if failure == "local-abort":
            client.abort("stop waiting")
        elif failure == "stop-no-error":
            peer._quic.stop_stream(sid, error_code=0)
            peer.transmit()
        else:
            peer.close(error_code=91 if failure == "association-error" else 0)
        await asyncio.wait_for(closing, 3)
        await client.wait_closed(timeout=3)
        assert len(received[sid]) == 512
        events = [e["name"] for e in client.get_event_history()]
        assert events.count("connection_error") == 1 and "closed" not in events
        assert isinstance(client.last_error, ConnectionError)
        assert not client.quic_association._transport_state_waiters
        assert not client.quic_association._timed_streams


def test_quic_session_ticket_caches_are_bounded_expiring_and_isolated(
    monkeypatch,
):
    now = [100.0]
    monkeypatch.setattr(
        connection_context_module.time,
        "time",
        lambda: now[0],
    )
    context = taps.ConnectionContext()
    tickets = [
        SimpleNamespace(ticket=bytes([index]), is_valid=True)
        for index in range(4)
    ]

    assert context.cache_quic_client_session_ticket(
        "first",
        tickets[0],
        capacity=2,
        lifetime=10,
    )
    assert context.cache_quic_client_session_ticket(
        "second",
        tickets[1],
        capacity=2,
        lifetime=10,
    )
    assert context.cache_quic_client_session_ticket(
        "third",
        tickets[2],
        capacity=2,
        lifetime=10,
    )
    assert context.get_quic_client_session_ticket("first") is None
    assert context.take_quic_client_session_ticket("second") is tickets[1]
    assert context.take_quic_client_session_ticket("second") is None

    assert context.cache_quic_server_session_ticket(
        tickets[3],
        capacity=1,
        lifetime=10,
    )
    assert context.take_quic_server_session_ticket(b"\x03") is tickets[3]
    assert context.take_quic_server_session_ticket(b"\x03") is None

    isolated = context.clone()
    assert isolated.get_quic_session_cache_snapshot() == {
        "clientTickets": 0,
        "serverTickets": 0,
    }

    now[0] = 111.0
    assert context.get_quic_client_session_ticket("third") is None
    assert context.get_quic_session_cache_snapshot() == {
        "clientTickets": 0,
        "serverTickets": 0,
    }


def test_quic_session_cache_configuration_is_validated():
    security = taps.SecurityParameters()

    security.set_session_cache_capacity(0)
    security.set_session_cache_lifetime(0.5)
    assert security.session_cache_capacity == 0
    assert security.session_cache_lifetime == 0.5

    with pytest.raises(ValueError, match="capacity"):
        security.set_session_cache_capacity(True)
    with pytest.raises(ValueError, match="capacity"):
        security.set_session_cache_capacity(-1)
    with pytest.raises(ValueError, match="lifetime"):
        security.set_session_cache_lifetime(-0.1)


@pytest.mark.asyncio
async def test_quic_performance_metrics_feed_future_candidate_state():
    pytest.importorskip("aioquic")
    client_context = taps.ConnectionContext()
    listener = await _start_quic_listener()
    client = await _connect_quic_stream(
        listener,
        connection_context=client_context,
    )
    await client.send(b"measure-rtt")
    server = await listener.accept(timeout=3)
    message = await server.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert message.data == b"measure-rtt"

    performance, cached = await _wait_for_quic_performance(client)

    assert performance["latestRtt"] > 0
    assert performance["smoothedRtt"] > 0
    assert performance["minimumRtt"] > 0
    assert performance["congestionWindow"] > 0
    assert performance["bytesInFlight"] >= 0
    assert cached["latestRtt"] > 0
    assert cached["establishmentLatency"] > 0
    assert cached["successRate"] == 1
    assert (
        client.get_properties()["readOnly"]["quicAssociation"][
            "performance"
        ]
        == performance
    )

    clone = await client.clone()
    await clone.send(b"association-reuse")
    server_clone = await listener.accept(timeout=3)
    await server_clone.receive(min_incomplete_length=1, timeout=3)
    after_clone = client_context.get_performance_metrics(
        protocol="quic",
        network_id="default",
    )
    assert after_clone["establishmentSamples"] == 1
    assert after_clone["successes"] == 1
    assert client_context.protocol_cache["quic"]["successes"] == 1

    await _close_connections(
        clone,
        client,
        server_clone,
        server,
    )
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_listener_stop_does_not_close_accepted_connection():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    parent_association = listener.quic_association
    client = await _connect_quic_stream(listener)
    await client.send(b"before-listener-stop")
    server = await listener.accept(timeout=3)
    before = await server.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert before.data == b"before-listener-stop"
    server_association = server.quic_association

    await listener.stop()

    assert listener.state is taps.ConnectionState.CLOSED
    assert parent_association.server is not None
    assert parent_association._listener_draining is True
    assert server_association in parent_association.child_associations
    assert client.state is taps.ConnectionState.ESTABLISHED
    assert server.state is taps.ConnectionState.ESTABLISHED

    await client.send(b"after-listener-stop")
    after = await server.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert after.data == b"after-listener-stop"

    await _close_connections(client, server)
    for _ in range(10):
        if parent_association.server is None:
            break
        await asyncio.sleep(0)
    assert parent_association.server is None


@pytest.mark.asyncio
async def test_quic_listener_rebinds_same_port_and_drains_old_path():
    pytest.importorskip("aioquic")
    context = taps.ConnectionContext()
    context.apply_system_policy(
        taps.SystemPolicySnapshot(
            interfaces={
                "loopback": {
                    "available": True,
                    "addresses": [{"address": "127.0.0.1"}],
                },
            },
        )
    )
    listener = taps.Listener(
        taps.Preconnection(
            local_endpoint=(
                taps.LocalEndpoint()
                .with_interface("loopback")
                .with_port(0)
            ),
            transport_properties=_quic_properties(),
            security_parameters=_quic_security(server=True),
            connection_context=context,
        )
    )
    listener._protocol_candidates = ["quic"]
    old_endpoint = (
        listener.local_endpoints[0].clone()
        .with_address("127.0.0.1")
    )
    assert await listener._start_candidate(
        "quic",
        old_endpoint,
        template_index=0,
    )
    listener._refresh_system_policy_paths(record=False)
    listener._mark_listening()
    old_parent = listener.quic_association
    port = old_parent.bound_port()

    old_client = await _connect_quic_stream(listener)
    await old_client.send(b"before-rebind")
    old_server = await listener.accept(timeout=3)
    before = await old_server.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert before.data == b"before-rebind"

    context.apply_system_policy(
        taps.SystemPolicySnapshot(
            interfaces={
                "loopback": {
                    "available": True,
                    "addresses": [{"address": "::1"}],
                },
            },
        )
    )
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 3
    rebound = False
    while loop.time() < deadline:
        rebound = (
            listener.quic_association is not old_parent
            and listener.get_property("boundLocalEndpoints")[0].address
            == "::1"
        )
        if rebound:
            break
        await asyncio.sleep(0.01)
    if not rebound:
        error = listener.get_property("pathReconciliationError")
        await _close_connections(old_client, old_server)
        await listener.stop()
        pytest.fail(
            "QUIC Listener did not rebind to ::1 within 3 seconds "
            f"(last reconciliation error: {error})"
        )
    if listener._policy_reconcile_task is not None:
        await listener._policy_reconcile_task

    new_parent = listener.quic_association
    assert new_parent is not old_parent
    assert new_parent.bound_port() == port
    assert old_parent._listener_draining is True
    assert old_parent.server is not None
    assert [
        endpoint.address
        for endpoint in listener.get_property("boundLocalEndpoints")
    ] == ["::1"]
    assert [
        endpoint.address
        for endpoint in listener.get_property("drainingLocalEndpoints")
    ] == ["127.0.0.1"]

    rejected_client = await taps.Preconnection(
        remote_endpoint=(
            taps.RemoteEndpoint()
            .with_hostname("localhost")
            .with_address("127.0.0.1")
            .with_port(port)
        ),
        transport_properties=_quic_properties(),
        security_parameters=_quic_security(server=False),
    ).initiate()
    with pytest.raises(TimeoutError):
        await rejected_client.wait_ready(timeout=0.2)
    rejected_client.race_task.cancel()
    await asyncio.gather(
        rejected_client.race_task,
        return_exceptions=True,
    )
    rejected_client.abort("retired Listener path rejected association")
    if rejected_client._close_task is not None:
        await rejected_client._close_task
    await rejected_client.wait_closed(timeout=1)

    await old_client.send(b"existing-after-rebind")
    existing = await old_server.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert existing.data == b"existing-after-rebind"

    new_client = await taps.Preconnection(
        remote_endpoint=(
            taps.RemoteEndpoint()
            .with_hostname("localhost")
            .with_address("::1")
            .with_port(port)
        ),
        transport_properties=_quic_properties(),
        security_parameters=_quic_security(server=False),
    ).initiate(timeout=3)
    await new_client.send(b"new-path")
    new_server = await listener.accept(timeout=3)
    received = await new_server.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert received.data == b"new-path"

    await _close_connections(
        old_client,
        old_server,
        new_client,
        new_server,
    )
    for _ in range(10):
        if old_parent.server is None:
            break
        await asyncio.sleep(0)
    assert old_parent.server is None
    assert listener.get_property("drainingLocalEndpoints") == []
    await listener.stop()


def test_quic_protocol_properties_configure_quic_without_forcing_selection():
    properties = taps.TransportProperties()

    properties.set_property("_pytaps.quicStreamType", "unidirectional")
    properties.set_property("_pytaps.quicTransportMode", "datagram")

    assert properties.get("_pytaps.quicStreamType") == "Unidirectional"
    assert properties.get("_pytaps.quicTransportMode") == "Datagram"
    assert properties.get_properties()["protocolSpecific"] == {
        "_pytaps.quicStreamType": "Unidirectional",
        "_pytaps.quicTransportMode": "Datagram",
        "_pytaps.quicReuseAssociation": False,
    }
    with pytest.raises(ValueError, match="Boolean"):
        properties.set_property("_pytaps.quicReuseAssociation", "yes")
    assert [
        candidate[0]["name"]
        for candidate in rank_protocol_candidates(properties)
    ] == ["quic", "tcp", "tls-tcp"]
    with pytest.raises(ValueError, match="quicStreamType"):
        properties.set_property("_pytaps.quicStreamType", "sideways")

    properties.require("reliability")
    assert [
        candidate[0]["name"]
        for candidate in rank_protocol_candidates(properties)
    ] == ["tcp", "tls-tcp"]

    properties.require("multistreaming")
    assert rank_protocol_candidates(properties) == []


@pytest.mark.asyncio
async def test_unused_association_closes_when_peer_has_no_datagram_support():
    class FakeContextManager:
        def __init__(self):
            self.closed = False

        async def __aexit__(self, exc_type, exc, traceback):
            self.closed = True

    preconnection = taps.Preconnection(
        remote_endpoint=(
            taps.RemoteEndpoint()
            .with_address("127.0.0.1")
            .with_port(4433)
        ),
        transport_properties=_quic_properties(),
    )
    connection = taps.Connection(preconnection)
    association = QuicAssociationManager(
        loop=asyncio.get_running_loop(),
    )
    context_manager = FakeContextManager()
    association.protocol = object()
    association.context_manager = context_manager

    with pytest.raises(RuntimeError, match="did not negotiate"):
        await association.open_datagram_connection(connection)

    assert context_manager.closed is True
    assert association.protocol is None
    assert association.context_manager is None
    connection._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.asyncio
async def test_quic_invalid_write_watermarks_fail_without_waiting():
    association = QuicAssociationManager(
        loop=asyncio.get_running_loop(),
    )
    association.stream_write_buffer_high_water = 0

    with pytest.raises(ValueError, match="high-water marks"):
        await association.write_stream_data(object(), b"blocked")

    assert association.resource_snapshot()["transportStateWaiters"] == 0


@pytest.mark.asyncio
async def test_partial_quic_datagram_expires_while_waiting_for_send_capacity(monkeypatch):
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    connections = []
    try:
        stream = await _connect_quic_stream(listener)
        connections.append(stream)
        datagrams = await stream.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        connections.append(datagrams)
        expired = asyncio.Queue()
        async def on_expired(context, _):
            expired.put_nowait(context.message_id)
        datagrams.on_expired(on_expired)
        ctx = taps.MessageContext(lifetime=0.2)
        with monkeypatch.context() as patch:
            patch.setattr("pytaps.transports.QUIC_DATAGRAM_QUEUE_LIMIT", 0)
            await datagrams.send(b"no", ctx, False)
            await datagrams.send(b"room", ctx)
            for _ in range(10):
                await asyncio.sleep(0)
                if datagrams.quic_association.resource_snapshot()["transportStateWaiters"]:
                    break
            assert datagrams.quic_association.resource_snapshot()["transportStateWaiters"] == 1
            for _ in range(2):
                assert await asyncio.wait_for(expired.get(), 2) == ctx.message_id
            assert not datagrams.quic_association.resource_snapshot()["transportStateWaiters"]
        await datagrams.send(b"fresh")
        server = await listener.accept(timeout=3)
        connections.append(server)
        assert (await server.receive(timeout=3)).data == b"fresh"
        assert expired.empty()
    finally:
        await _close_connections(*reversed(connections))
        await listener.stop()


@pytest.mark.asyncio
async def test_real_quic_association_mixes_bidi_uni_and_datagrams():
    pytest.importorskip("aioquic")

    listener_preconnection = taps.Preconnection(
        local_endpoint=(
            taps.LocalEndpoint()
            .with_address("127.0.0.1")
            .with_port(0)
        ),
        transport_properties=_quic_properties(),
        security_parameters=_quic_security(server=True),
    )
    listener = await listener_preconnection.listen(timeout=3)
    port = listener.quic_association.bound_port()

    client_preconnection = taps.Preconnection(
        remote_endpoint=(
            taps.RemoteEndpoint()
            .with_hostname("localhost")
            .with_address("127.0.0.1")
            .with_port(port)
        ),
        transport_properties=_quic_properties(),
        security_parameters=_quic_security(server=False),
    )

    client_bidi = await client_preconnection.initiate(timeout=3)
    await client_bidi.send(b"bidi")
    server_bidi = await listener.accept(timeout=3)

    assert isinstance(client_bidi.transports[0], QuicTransport)
    assert isinstance(server_bidi.transports[0], QuicTransport)
    assert client_bidi.get_property("direction") == "Bidirectional"
    assert server_bidi.get_property("direction") == "Bidirectional"

    bidi_message = await server_bidi.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert bidi_message.data == b"bidi"

    client_uni = await client_bidi.clone(
        connection_properties={
            "_pytaps.quicStreamType": "Unidirectional",
        }
    )
    await client_uni.send(b"uni")
    server_uni = await listener.accept(timeout=3)

    assert client_uni.get_property("direction") == "Unidirectional Send"
    assert server_uni.get_property("direction") == "Unidirectional Receive"
    assert client_uni.transports[0].stream_id & 0x02
    assert server_uni.transports[0].stream_id == client_uni.transports[0].stream_id
    assert client_uni.get_properties()["readOnly"]["canReceive"] is False
    assert server_uni.get_properties()["readOnly"]["canSend"] is False

    uni_message = await server_uni.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert uni_message.data == b"uni"

    client_datagrams = await client_bidi.clone(
        connection_properties={
            "_pytaps.quicTransportMode": "Datagram",
        }
    )
    partial = taps.MessageContext()
    await client_datagrams.send(b"prefix", partial, end_of_message=False)
    with pytest.raises(asyncio.TimeoutError):
        await listener.accept(timeout=0.05)
    await client_datagrams.send(b"suffix", partial)
    server_datagrams = await listener.accept(timeout=3)
    datagram_message = await server_datagrams.receive(timeout=3)

    assert isinstance(
        client_datagrams.transports[0],
        QuicDatagramTransport,
    )
    assert isinstance(
        server_datagrams.transports[0],
        QuicDatagramTransport,
    )
    assert datagram_message.data == b"prefixsuffix"
    assert datagram_message.get("msgReliable") is False
    assert client_datagrams.quic_association is client_bidi.quic_association
    assert server_datagrams.quic_association is server_bidi.quic_association

    sent = [e for e in client_datagrams.get_event_history() if e["name"] == "sent"]
    assert [e["details"]["message_id"] for e in sent] == [partial.message_id] * 2
    too_big = taps.MessageContext()
    await client_datagrams.send(bytes(client_datagrams.get_property("sendMsgMaxLen")), too_big, False)
    await client_datagrams.send(b"!", too_big)
    errors = [e for e in client_datagrams.get_event_history() if e["name"] == "send_error"]
    assert [e["details"]["message_id"] for e in errors] == [too_big.message_id] * 2
    await client_datagrams.send(b"next")
    assert (await server_datagrams.receive(timeout=3)).data == b"next"
    reply_ctx = taps.MessageContext()
    await server_datagrams.send(b"datagram-", reply_ctx, end_of_message=False)
    await server_datagrams.send(b"reply", reply_ctx)
    reply = await client_datagrams.receive(timeout=3)
    assert reply.data == b"datagram-reply"

    group_size = len(client_datagrams.connection_group)
    active_connections = client_datagrams.get_monitoring_snapshot()[
        "connectionContext"
    ]["connectionCounts"]["active"]
    with pytest.raises(
        RuntimeError,
        match="one association-wide datagram channel",
    ):
        await client_datagrams.clone(
            connection_properties={
                "_pytaps.quicTransportMode": "Datagram",
            }
        )
    assert len(client_datagrams.connection_group) == group_size
    assert (
        client_datagrams.get_monitoring_snapshot()["connectionContext"][
            "connectionCounts"
        ]["active"]
        == active_connections
    )

    client_bidi_again = await client_datagrams.clone(
        connection_properties={
            "_pytaps.quicTransportMode": "Stream",
            "_pytaps.quicStreamType": "Bidirectional",
        }
    )
    await client_bidi_again.send(b"bidi-again")
    server_bidi_again = await listener.accept(timeout=3)
    bidi_again_message = await server_bidi_again.receive(
        min_incomplete_length=1,
        timeout=3,
    )

    assert bidi_again_message.data == b"bidi-again"
    assert client_bidi_again.quic_association is client_bidi.quic_association
    assert server_bidi_again.quic_association is server_bidi.quic_association
    assert client_bidi_again.connection_group is client_bidi.connection_group
    assert server_bidi_again.connection_group is server_bidi.connection_group

    for connection in (
        client_bidi_again,
        client_datagrams,
        client_uni,
        client_bidi,
        server_bidi_again,
        server_datagrams,
        server_uni,
        server_bidi,
    ):
        close_task = connection.close()
        if close_task is not None:
            await close_task

    bad_pin_preconnection = taps.Preconnection(
        remote_endpoint=(
            taps.RemoteEndpoint()
            .with_hostname("localhost")
            .with_address("127.0.0.1")
            .with_port(port)
        ),
        transport_properties=_quic_properties(),
        security_parameters=_quic_security(
            server=False,
            pin=ROOT_CERTIFICATE,
        ),
    )
    with pytest.raises(
        ssl.SSLCertVerificationError,
        match="pinned",
    ):
        await bad_pin_preconnection.initiate(timeout=3)

    await listener.stop()


@pytest.mark.asyncio
async def test_real_quic_can_start_with_datagrams_then_clone_stream():
    pytest.importorskip("aioquic")

    listener_preconnection = taps.Preconnection(
        local_endpoint=(
            taps.LocalEndpoint()
            .with_address("127.0.0.1")
            .with_port(0)
        ),
        transport_properties=_quic_properties(),
        security_parameters=_quic_security(server=True),
    )
    listener = await listener_preconnection.listen(timeout=3)
    port = listener.quic_association.bound_port()

    properties = _quic_properties()
    properties.apply_profile("unreliable-datagram")
    properties.set_property("_pytaps.quicTransportMode", "Datagram")
    client_preconnection = taps.Preconnection(
        remote_endpoint=(
            taps.RemoteEndpoint()
            .with_hostname("localhost")
            .with_address("127.0.0.1")
            .with_port(port)
        ),
        transport_properties=properties,
        security_parameters=_quic_security(server=False),
    )

    client_datagrams = await client_preconnection.initiate(timeout=3)
    assert isinstance(
        client_datagrams.transports[0],
        QuicDatagramTransport,
    )
    assert client_datagrams.get_property("reliability") is False
    assert client_datagrams.get_property("preserveMsgBoundaries") is True
    assert (
        client_datagrams.get_properties()["readOnly"]["sendMsgMaxLen"]
        > 0
    )

    await client_datagrams.send(b"datagram-first")
    server_datagrams = await listener.accept(timeout=3)
    received = await server_datagrams.receive(timeout=3)
    assert received.data == b"datagram-first"

    client_stream = await client_datagrams.clone(
        connection_properties={
            "_pytaps.quicTransportMode": "Stream",
            "_pytaps.quicStreamType": "Bidirectional",
        }
    )
    await client_stream.send(b"stream-second")
    server_stream = await listener.accept(timeout=3)
    stream_received = await server_stream.receive(
        min_incomplete_length=1,
        timeout=3,
    )

    assert stream_received.data == b"stream-second"
    assert client_stream.quic_association is client_datagrams.quic_association
    assert server_stream.quic_association is server_datagrams.quic_association
    assert client_stream.connection_group is client_datagrams.connection_group
    assert server_stream.connection_group is server_datagrams.connection_group

    for connection in (
        client_stream,
        client_datagrams,
        server_stream,
        server_datagrams,
    ):
        close_task = connection.close()
        if close_task is not None:
            await close_task
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_bidirectional_half_close_allows_peer_reply():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    client = await _connect_quic_stream(listener)

    final = client.new_message_context(final=True)
    await client.send(b"req", final, end_of_message=False)
    await client.send(b"uest", final)
    server = await listener.accept(timeout=3)
    request = await server.receive(
        min_incomplete_length=float("inf"),
        timeout=3,
    )
    assert request.data == b"request"
    assert request.is_complete is True
    assert not client.get_property("canSend") and client.get_property("sendMsgMaxLen") == 0
    assert server.get_property("canSend") and server.get_property("recvMsgMaxLen") == 0
    assert client.get_property("canReceive") and client.get_property("recvMsgMaxLen") > 0
    assert not server.get_property("canReceive") and server.get_property("sendMsgMaxLen") > 0

    await server.send(
        b"response",
        server.new_message_context(final=True),
    )
    await asyncio.wait_for(
        asyncio.shield(server._send_drain_waiter),
        timeout=3,
    )
    response_chunks = []
    while True:
        response = await client.receive(
            min_incomplete_length=1,
            timeout=3,
        )
        response_chunks.append(response.data)
        if response.is_complete:
            break

    assert b"".join(response_chunks) == b"response"
    for member in client, server:
        assert not member.get_property("canSend") and not member.get_property("canReceive")
        assert member.get_property("sendMsgMaxLen") == member.get_property("recvMsgMaxLen") == 0

    await _close_connections(client, server)
    await listener.stop()


@pytest.mark.asyncio
async def test_server_quic_group_survives_an_idle_association():
    pytest.importorskip("aioquic")

    listener_preconnection = taps.Preconnection(
        local_endpoint=(
            taps.LocalEndpoint()
            .with_address("127.0.0.1")
            .with_port(0)
        ),
        transport_properties=_quic_properties(),
        security_parameters=_quic_security(server=True),
    )
    listener = await listener_preconnection.listen(timeout=3)
    port = listener.quic_association.bound_port()

    client_preconnection = taps.Preconnection(
        remote_endpoint=(
            taps.RemoteEndpoint()
            .with_hostname("localhost")
            .with_address("127.0.0.1")
            .with_port(port)
        ),
        transport_properties=_quic_properties(),
        security_parameters=_quic_security(server=False),
    )
    first_client = await client_preconnection.initiate(timeout=3)
    await first_client.send(b"first")
    first_server = await listener.accept(timeout=3)
    await first_server.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    server_group = first_server.connection_group

    # Reserve a second stream before the peer stops the first. Otherwise
    # the client correctly closes its last-member association and whether
    # Clone succeeds depends on when the STOP_SENDING reaches the client.
    second_client = await first_client.clone(
        connection_properties={
            "_pytaps.quicStreamType": "Bidirectional",
        }
    )
    await first_server.close()
    await first_client.wait_closed(timeout=3)
    assert not server_group
    assert first_server.quic_association.anchor_connection is None
    assert not first_server.quic_association._terminated
    assert second_client.grouped_connections() == [second_client]
    await second_client.send(b"second")
    second_server = await listener.accept(timeout=3)
    received = await second_server.receive(
        min_incomplete_length=1,
        timeout=3,
    )

    assert received.data == b"second"
    assert second_server.connection_group is server_group

    for connection in (
        second_client,
        first_client,
        second_server,
    ):
        close_task = connection.close()
        if close_task is not None:
            await close_task
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_concurrent_peers_and_clones_use_unique_streams():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()

    async def connect_and_send(index):
        connection = await _connect_quic_stream(listener)
        await connection.send(f"peer-{index}".encode())
        return connection

    clients = await asyncio.gather(
        *(connect_and_send(index) for index in range(4))
    )
    servers = await asyncio.gather(
        *(listener.accept(timeout=3) for _ in clients)
    )
    peer_messages = await asyncio.gather(
        *(
            connection.receive(min_incomplete_length=6, timeout=3)
            for connection in servers
        )
    )

    assert {message.data for message in peer_messages} == {
        f"peer-{index}".encode() for index in range(4)
    }
    assert len({id(connection.quic_association) for connection in clients}) == 4
    assert len({id(connection.quic_association) for connection in servers}) == 4

    anchor = clients[0]
    clones = await asyncio.gather(
        *(
            anchor.clone(
                connection_properties={
                    "_pytaps.quicStreamType": (
                        "Unidirectional"
                        if index % 2
                        else "Bidirectional"
                    ),
                }
            )
            for index in range(12)
        )
    )
    stream_ids = [
        connection.transports[0].stream_id
        for connection in clones
    ]
    assert len(stream_ids) == len(set(stream_ids))

    await asyncio.gather(
        *(
            connection.send(f"clone-{index}".encode())
            for index, connection in enumerate(clones)
        )
    )
    server_clones = await asyncio.gather(
        *(listener.accept(timeout=3) for _ in clones)
    )
    clone_messages = await asyncio.gather(
        *(
            connection.receive(min_incomplete_length=7, timeout=3)
            for connection in server_clones
        )
    )
    assert {message.data for message in clone_messages} == {
        f"clone-{index}".encode() for index in range(12)
    }

    await _close_connections(
        *clones,
        *clients,
        *server_clones,
        *servers,
    )
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_member_close_and_abort_do_not_kill_siblings():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    first_client = await _connect_quic_stream(listener)
    await first_client.send(b"first")
    first_server = await listener.accept(timeout=3)
    await first_server.receive(min_incomplete_length=5, timeout=3)

    second_client, survivor_client = await asyncio.gather(
        first_client.clone(),
        first_client.clone(),
    )
    await asyncio.gather(
        second_client.send(b"second"),
        survivor_client.send(b"survivor"),
    )
    accepted = await asyncio.gather(
        listener.accept(timeout=3),
        listener.accept(timeout=3),
    )
    received = await asyncio.gather(
        *(
            connection.receive(min_incomplete_length=6, timeout=3)
            for connection in accepted
        )
    )
    server_by_payload = {
        message.data: connection
        for message, connection in zip(received, accepted, strict=True)
    }
    second_server = server_by_payload[b"second"]
    survivor_server = server_by_payload[b"survivor"]

    await first_client.close()
    await first_server.wait_closed(timeout=3)
    assert first_server.last_error is None
    assert [
        event["name"] for event in first_server._event_history
    ].count("closed") == 1

    second_client.abort("forced member abort")
    if second_client._close_task is not None:
        await second_client._close_task
    await second_server.wait_closed(timeout=3)
    assert isinstance(second_server.last_error, QuicStreamError)
    assert [
        event["name"] for event in second_server._event_history
    ].count("connection_error") == 1

    await survivor_client.send(b"still-alive")
    still_alive = await survivor_server.receive(
        min_incomplete_length=len(b"still-alive"),
        timeout=3,
    )
    assert still_alive.data == b"still-alive"
    assert survivor_client.state.name == "ESTABLISHED"
    assert survivor_server.state.name == "ESTABLISHED"

    await _close_connections(
        survivor_client,
        survivor_server,
        second_server,
        first_server,
    )
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_reset_and_stop_sending_are_member_local():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    anchor_client = await _connect_quic_stream(listener)
    await anchor_client.send(b"anchor")
    anchor_server = await listener.accept(timeout=3)
    await anchor_server.receive(min_incomplete_length=6, timeout=3)

    reset_client, stop_client, survivor_client = await asyncio.gather(
        anchor_client.clone(),
        anchor_client.clone(),
        anchor_client.clone(),
    )
    await asyncio.gather(
        reset_client.send(b"reset"),
        stop_client.send(b"stop"),
        survivor_client.send(b"survivor"),
    )
    accepted = await asyncio.gather(
        listener.accept(timeout=3),
        listener.accept(timeout=3),
        listener.accept(timeout=3),
    )
    received = await asyncio.gather(
        *(
            connection.receive(min_incomplete_length=4, timeout=3)
            for connection in accepted
        )
    )
    server_by_payload = {
        message.data: connection
        for message, connection in zip(received, accepted, strict=True)
    }
    reset_server = server_by_payload[b"reset"]
    stop_server = server_by_payload[b"stop"]
    survivor_server = server_by_payload[b"survivor"]

    protocol = anchor_client.quic_association.protocol
    protocol._quic.reset_stream(
        reset_client.transports[0].stream_id,
        error_code=0x51,
    )
    protocol._quic.stop_stream(
        stop_client.transports[0].stream_id,
        error_code=0x52,
    )
    protocol.transmit()

    await asyncio.gather(
        reset_server.wait_closed(timeout=3),
        stop_server.wait_closed(timeout=3),
    )
    assert isinstance(reset_server.last_error, QuicStreamError)
    assert reset_server.last_error.operation == "reset"
    assert reset_server.last_error.error_code == 0x51
    assert isinstance(stop_server.last_error, QuicStreamError)
    assert stop_server.last_error.operation == "stop-sending"
    assert stop_server.last_error.error_code == 0x52

    await survivor_client.send(b"survived-wire-errors")
    survived = await survivor_server.receive(
        min_incomplete_length=len(b"survived-wire-errors"),
        timeout=3,
    )
    assert survived.data == b"survived-wire-errors"

    await _close_connections(
        reset_client,
        stop_client,
        survivor_client,
        anchor_client,
        reset_server,
        stop_server,
        survivor_server,
        anchor_server,
    )
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_association_error_fans_out_once_and_releases_resources():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    client_stream = await _connect_quic_stream(listener)
    await client_stream.send(b"stream")
    server_stream = await listener.accept(timeout=3)
    await server_stream.receive(min_incomplete_length=6, timeout=3)

    client_clone = await client_stream.clone()
    await client_clone.send(b"clone")
    server_clone = await listener.accept(timeout=3)
    await server_clone.receive(min_incomplete_length=5, timeout=3)

    client_datagram = await client_stream.clone(
        connection_properties={
            "_pytaps.quicTransportMode": "Datagram",
        }
    )
    await client_datagram.send(b"datagram")
    server_datagram = await listener.accept(timeout=3)
    await server_datagram.receive(timeout=3)

    client_association = client_stream.quic_association
    server_association = server_stream.quic_association
    pending_receive = asyncio.create_task(server_clone.receive())
    await asyncio.sleep(0)
    await client_association.abort_association("forced association failure")
    with pytest.raises(QuicAssociationError):
        await pending_receive

    all_connections = (
        client_stream,
        client_clone,
        client_datagram,
        server_stream,
        server_clone,
        server_datagram,
    )
    await asyncio.gather(
        *(connection.wait_closed(timeout=3) for connection in all_connections)
    )
    await client_association.wait_idle()
    await server_association.wait_idle()

    for connection in all_connections:
        assert isinstance(connection.last_error, QuicAssociationError)
        assert [
            event["name"] for event in connection._event_history
        ].count("connection_error") == 1

    server_clone_events = [
        event["name"] for event in server_clone._event_history
    ]
    assert server_clone_events.index("receive_error") < (
        server_clone_events.index("connection_error")
    )

    for association in (client_association, server_association):
        snapshot = association.resource_snapshot()
        assert snapshot["streamTransports"] == 0
        assert snapshot["streamIds"] == []
        assert snapshot["hasDatagramTransport"] is False
        assert snapshot["pendingInboundDatagrams"] == 0
        assert snapshot["pendingOutboundDatagrams"] == 0
        assert snapshot["backgroundTasks"] == 0
        assert snapshot["transportStateWaiters"] == 0
        assert snapshot["terminated"] is True

    assert server_association not in (
        listener.quic_association.child_associations
    )
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_stream_credit_blocks_unblocks_and_cancels_cleanly():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    client = await _connect_quic_stream(listener)
    await client.send(b"anchor")
    server = await listener.accept(timeout=3)
    await server.receive(min_incomplete_length=6, timeout=3)

    association = client.quic_association
    quic = association.protocol._quic
    original_limit = quic._remote_max_streams_bidi
    baseline_ids = set(association.streams_by_id)

    next_stream_id = quic.get_next_available_stream_id(
        is_unidirectional=False
    )
    quic._remote_max_streams_bidi = next_stream_id // 4
    blocked_clone = asyncio.create_task(client.clone())
    await asyncio.sleep(0.05)
    assert blocked_clone.done() is False

    quic._remote_max_streams_bidi += 1
    association.transport_state_changed()
    unblocked_clone = await asyncio.wait_for(blocked_clone, timeout=3)
    assert unblocked_clone.transports[0].stream_id not in baseline_ids

    await unblocked_clone.send(b"unblocked")
    unblocked_server = await listener.accept(timeout=3)
    message = await unblocked_server.receive(
        min_incomplete_length=len(b"unblocked"),
        timeout=3,
    )
    assert message.data == b"unblocked"

    next_stream_id = quic.get_next_available_stream_id(
        is_unidirectional=False
    )
    quic._remote_max_streams_bidi = next_stream_id // 4
    group_size = len(client.connection_group)
    registered_ids = set(association.streams_by_id)
    cancelled_clone = asyncio.create_task(client.clone())
    await asyncio.sleep(0.05)
    assert cancelled_clone.done() is False
    cancelled_clone.cancel()
    with pytest.raises(asyncio.CancelledError):
        await cancelled_clone

    assert len(client.connection_group) == group_size
    assert set(association.streams_by_id) == registered_ids
    assert association.resource_snapshot()["transportStateWaiters"] == 0

    quic._remote_max_streams_bidi = max(
        original_limit,
        next_stream_id // 4 + 1,
    )
    association.transport_state_changed()
    await _close_connections(
        unblocked_clone,
        client,
        unblocked_server,
        server,
    )
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_stream_flow_control_applies_bounded_backpressure():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    client = await _connect_quic_stream(listener)
    await client.send(b"anchor")
    server = await listener.accept(timeout=3)
    await server.receive(min_incomplete_length=6, timeout=3)
    await client.quic_association.protocol.ping()

    association = client.quic_association
    association.stream_write_buffer_high_water = 8 * 1024
    association.association_write_buffer_high_water = 16 * 1024
    payload = b"x" * (256 * 1024)
    receive_task = asyncio.create_task(
        server.receive(
            min_incomplete_length=len(payload),
            max_length=len(payload),
            timeout=5,
        )
    )

    await client.send(payload)
    await asyncio.wait_for(
        asyncio.shield(client._send_drain_waiter),
        timeout=5,
    )
    received = await receive_task

    assert received.data == payload
    assert (
        association.max_observed_stream_buffered_bytes
        <= association.stream_write_buffer_high_water
    )
    assert (
        association.max_observed_association_buffered_bytes
        <= association.association_write_buffer_high_water
    )

    await _close_connections(client, server)
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_parallel_backpressured_streams_wake_every_sender():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    anchor = await _connect_quic_stream(listener)
    await anchor.send(b"anchor")
    server_anchor = await listener.accept(timeout=3)
    await server_anchor.receive(min_incomplete_length=6, timeout=3)

    association = anchor.quic_association
    association.stream_write_buffer_high_water = 4 * 1024
    association.association_write_buffer_high_water = 8 * 1024
    clients = await asyncio.gather(*(anchor.clone() for _ in range(4)))
    accept_tasks = [listener.accept(timeout=5) for _ in clients]
    payloads = [
        bytes([ord("a") + index]) * (128 * 1024)
        for index in range(len(clients))
    ]

    await asyncio.gather(
        *(
            connection.send(payload)
            for connection, payload in zip(clients, payloads)
        )
    )
    servers = await asyncio.gather(*accept_tasks)
    receive_tasks = [
        asyncio.create_task(
            connection.receive(
                min_incomplete_length=len(payloads[0]),
                max_length=len(payloads[0]),
                timeout=10,
            )
        )
        for connection in servers
    ]
    await asyncio.wait_for(
        asyncio.gather(
            *(
                asyncio.shield(connection._send_drain_waiter)
                for connection in clients
            )
        ),
        timeout=10,
    )
    messages = await asyncio.gather(*receive_tasks)

    assert {message.data for message in messages} == set(payloads)
    assert association.resource_snapshot()["transportStateWaiters"] == 0

    await _close_connections(
        *clients,
        anchor,
        *servers,
        server_anchor,
    )
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_datagram_snapshot_with_unset_configured_packet_size(monkeypatch):
    async with _delivery_peer(datagrams=True) as (stream, peer, _, _, _first):
        channel = await stream.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        limit = channel.get_property("sendMsgMaxLen")
        quic = channel.quic_association.protocol._quic
        # A live connection already has its packet budget. Reading the
        # group snapshot must not depend on a populated configuration hint.
        with monkeypatch.context() as patch:
            patch.setattr(quic._configuration, "max_datagram_size", None)
            assert channel.get_properties()["readOnly"]["sendMsgMaxLen"] == limit
            await channel.send(b"d" * limit)
            assert (await asyncio.wait_for(peer.datagrams.get(), 1))[1] == b"d" * limit
            # A probe ACK may have increased the budget during the exchange.
            limit = channel.get_property("sendMsgMaxLen")
            patch.setattr(quic, "_max_datagram_size", quic._max_datagram_size + 64)
            assert channel.get_property("sendMsgMaxLen") == limit + 64
            patch.setattr(quic, "_remote_max_datagram_frame_size", 100)
            # Type (1) and the length of a 97-byte payload (2) also count.
            assert channel.get_property("sendMsgMaxLen") == 97


@pytest.mark.asyncio
async def test_quic_datagram_limits_and_pending_queue_are_bounded():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    client_stream = await _connect_quic_stream(listener)
    await client_stream.send(b"anchor")
    server_stream = await listener.accept(timeout=3)
    await server_stream.receive(min_incomplete_length=6, timeout=3)

    client_datagram = await client_stream.clone(
        connection_properties={
            "_pytaps.quicTransportMode": "Datagram",
        }
    )
    limit = client_datagram.get_property("sendMsgMaxLen")
    await client_datagram.send(b"d" * limit)
    server_datagram = await listener.accept(timeout=3)
    received = await server_datagram.receive(timeout=3)
    assert received.data == b"d" * limit

    send_error = asyncio.get_running_loop().create_future()

    async def handle_send_error(message_context, reason, connection):
        if not send_error.done():
            send_error.set_result((message_context, reason, connection))

    client_datagram.send_error = handle_send_error
    pending_before = client_datagram.quic_association.resource_snapshot()[
        "pendingOutboundDatagrams"
    ]
    limit = client_datagram.get_property("sendMsgMaxLen")
    await client_datagram.send(b"x" * (limit + 1))
    _, reason, failed_connection = await asyncio.wait_for(
        send_error,
        timeout=3,
    )
    assert failed_connection is client_datagram
    assert "sendMsgMaxLen" in str(reason)
    assert client_datagram.quic_association.resource_snapshot()[
        "pendingOutboundDatagrams"
    ] == pending_before

    pending_association = QuicAssociationManager(
        loop=asyncio.get_running_loop()
    )
    for index in range(QUIC_DATAGRAM_QUEUE_LIMIT + 20):
        pending_association.datagram_received(bytes([index % 256]))
    assert len(pending_association.pending_datagrams) == (
        QUIC_DATAGRAM_QUEUE_LIMIT
    )

    await _close_connections(
        client_datagram,
        client_stream,
        server_datagram,
        server_stream,
    )
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_application_trust_callback_gets_a_fresh_chain():
    pytest.importorskip("aioquic")
    context = taps.ConnectionContext()
    listener = await _start_quic_listener()
    try:
        await _bootstrap_quic_ticket(listener, context)
        chains = []
        security = _quic_security(server=False)

        def verify(chain):
            chains.append(chain)
            return bool(chain)

        security.set_trust_verification_callback(verify)
        client = await _connect_quic_stream(
            listener, connection_context=context, security_parameters=security
        )
        try:
            assert chains and chains[0]
            assert all(isinstance(cert, bytes) for cert in chains[0])
            assert not client.quic_association.session_resumed
        finally:
            await _close_connections(client)
    finally:
        await listener.stop()


@pytest.mark.asyncio
async def test_quic_initiate_with_send_uses_accepted_zero_rtt():
    pytest.importorskip("aioquic")
    client_context = taps.ConnectionContext()
    listener = await _start_quic_listener()
    await _bootstrap_quic_ticket(listener, client_context)

    connection = await _connect_quic_stream(
        listener,
        connection_context=client_context,
        initiate_with_send=b"accepted-early-data",
        message_context=taps.MessageContext(
            safely_replayable=True,
        ),
    )
    server_connection = await listener.accept(timeout=3)
    received = await server_connection.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    association = connection.quic_association

    assert received.data == b"accepted-early-data"
    assert received.get("isEarlyData") is True
    assert association.session_resumed is True
    assert association.early_data_attempted is True
    assert association.early_data_accepted is True
    assert association.early_data_rejected is False
    assert [
        event["name"]
        for event in connection.get_event_history()
    ].count("sent") == 1

    await _close_connections(connection, server_connection)
    await listener.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("datagram", [False, True], ids=["stream", "datagram"])
async def test_resumed_quic_rejects_incompatible_reliability_before_zero_rtt(datagram):
    pytest.importorskip("aioquic")
    context = taps.ConnectionContext()
    listener = await _start_quic_listener()
    connections = []
    try:
        await _bootstrap_quic_ticket(listener, context)
        properties = _quic_properties()
        if datagram:
            properties.apply_profile("unreliable-datagram")
            properties.set_property("_pytaps.quicTransportMode", "Datagram")
        client = await _connect_quic_stream(
            listener,
            connection_context=context,
            transport_properties=properties,
            initiate_with_send=b"invalid",
            message_context=taps.MessageContext(safely_replayable=True, reliable=datagram),
        )
        connections.append(client)
        assert client.quic_association.session_resumed
        assert not client.quic_association.early_data_attempted
        await client.send(b"valid")
        server = await listener.accept(timeout=3)
        connections.append(server)
        received = await server.receive(min_incomplete_length=5, timeout=3)
        assert received.data == b"valid"
        assert [
            event["name"] for event in client.get_event_history()
            if event["name"] in {"send_error", "sent", "expired"}
        ] == ["send_error", "sent"]
    finally:
        await _close_connections(*connections)
        await listener.stop()


@pytest.mark.asyncio
async def test_quic_unsafe_initiate_with_send_resumes_without_zero_rtt():
    pytest.importorskip("aioquic")
    client_context = taps.ConnectionContext()
    listener = await _start_quic_listener()
    await _bootstrap_quic_ticket(listener, client_context)

    connection = await _connect_quic_stream(
        listener,
        connection_context=client_context,
        initiate_with_send=b"send-after-handshake",
        message_context=taps.MessageContext(
            safely_replayable=False,
        ),
    )
    server_connection = await listener.accept(timeout=3)
    received = await server_connection.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    association = connection.quic_association

    assert received.data == b"send-after-handshake"
    assert received.get("isEarlyData") is False
    assert association.session_resumed is True
    assert association.early_data_attempted is False
    assert association.early_data_accepted is False

    await _close_connections(connection, server_connection)
    await listener.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("requeue", [None, "complete", "partial"])
async def test_quic_rejected_zero_rtt_reconnects_and_sends_once(monkeypatch, requeue):
    pytest.importorskip("aioquic")
    from aioquic.quic.packet_builder import QuicDeliveryState

    client_context = taps.ConnectionContext()
    listener = await _start_quic_listener()
    await _bootstrap_quic_ticket(listener, client_context)
    listener.connection_context.clear_quic_session_tickets(
        client=False,
        server=True,
    )

    payload = b"replayed-after-rejection"
    requeued = []
    if requeue:
        completed = QuicAssociationManager.handshake_completed
        if requeue == "partial":
            limit = QuicAssociationManager._stream_write_limit

            def early_limit(association, transport):
                return 4 if association._current_early_data_attempted else limit(association, transport)

            monkeypatch.setattr(QuicAssociationManager, "_stream_write_limit", early_limit)

        def requeue_before_transmit(association, event):
            # Model a loss notification in the receive turn that rejects
            # early data. aioquic transmits before the opener can resume.
            if association._current_early_data_attempted and not event.early_data_accepted:
                [tx] = association.stream_transports
                size = tx._sender._buffer_stop
                tx._sender.on_data_delivery(QuicDeliveryState.LOST, 0, size, False)
                requeued.append((tx, size))
            completed(association, event)

        monkeypatch.setattr(QuicAssociationManager, "handshake_completed", requeue_before_transmit)

    connections = []
    try:
        connection = await _connect_quic_stream(
            listener,
            connection_context=client_context,
            initiate_with_send=payload,
            message_context=taps.MessageContext(safely_replayable=True),
            transport_properties=_quic_properties().set_property("connTimeout", 2) if requeue else None,
        )
        connections.append(connection)
        server_connection = await listener.accept(timeout=3)
        connections.append(server_connection)
        received = await server_connection.receive(min_incomplete_length=len(payload), timeout=3)
        association = connection.quic_association

        assert received.data == payload
        assert received.get("isEarlyData") is False
        assert association.session_resumed is False
        assert association.early_data_attempted is True
        assert association.early_data_accepted is False
        assert association.early_data_rejected is True
        if requeue:
            [(discarded, size)] = requeued
            assert size == (4 if requeue == "partial" else len(payload))
            assert discarded.raw_closed and discarded._delivery_timer is None
        assert listener._accepted_connections == []
        assert [event["name"] for event in connection.get_event_history()].count("sent") == 1
    finally:
        await _close_connections(*connections)
        await _stop_and_drain_listener(listener)


@pytest.mark.asyncio
@pytest.mark.parametrize("late_cap", [False, True], ids=["configured", "during-establishment"])
@pytest.mark.parametrize("framed", [False, True])
async def test_quic_capped_datagram_initiate_with_send_resumes_once_and_spends_credit(late_cap, framed, monkeypatch):
    pytest.importorskip("aioquic")
    context = taps.ConnectionContext()
    listener = await _start_quic_listener()
    connections = []
    try:
        await _bootstrap_quic_ticket(listener, context)
        props = _quic_properties().apply_profile("unreliable-datagram")
        props.set_property("_pytaps.quicTransportMode", "Datagram")
        if late_cap:
            original = QuicAssociationManager._send_replayable_early_message

            async def change_cap(association, connection, transport, entry):
                connection.set_property("maxSendRate", 32)
                return await original(association, connection, transport, entry)

            monkeypatch.setattr(QuicAssociationManager, "_send_replayable_early_message", change_cap)
        else:
            props.set_property("maxSendRate", 32)
        client = await _connect_quic_stream(
            listener, connection_context=context, transport_properties=props,
            initiate_with_send=b"init", message_context=taps.MessageContext(safely_replayable=True),
            framer=_Envelope() if framed else None,
        )
        connections.append(client)
        server = await listener.accept(timeout=3)
        connections.append(server)
        initial = await server.receive(timeout=1)
        assert client.get_property("maxSendRate") == 32
        assert initial.data == (_wire(b"init") if framed else b"init") and not initial.get("isEarlyData")
        assert client.quic_association.session_resumed and not client.quic_association.early_data_attempted
        await client.send(b"next")
        with pytest.raises(asyncio.TimeoutError):
            await server.receive(timeout=0.1)
        client.set_property("maxSendRate", "Unlimited")
        assert (await server.receive(timeout=0.5)).data == (_wire(b"next") if framed else b"next")
        with pytest.raises(asyncio.TimeoutError):
            await server.receive(timeout=0.05)
        assert [e["name"] for e in client.get_event_history()].count("sent") == 2
    finally:
        await _close_connections(*connections)
        await listener.stop()


@pytest.mark.asyncio
async def test_quic_datagram_initiate_with_send_uses_zero_rtt():
    pytest.importorskip("aioquic")
    client_context = taps.ConnectionContext()
    listener = await _start_quic_listener()
    await _bootstrap_quic_ticket(listener, client_context)
    properties = _quic_properties()
    properties.apply_profile("unreliable-datagram")
    properties.set_property(
        "_pytaps.quicTransportMode",
        "Datagram",
    )

    connection = await _connect_quic_stream(
        listener,
        connection_context=client_context,
        transport_properties=properties,
        initiate_with_send=b"early-datagram",
        message_context=taps.MessageContext(
            safely_replayable=True,
        ),
    )
    server_connection = await listener.accept(timeout=3)
    received = await server_connection.receive(timeout=3)
    association = connection.quic_association

    assert received.data == b"early-datagram"
    assert received.get("isEarlyData") is True
    assert association.session_resumed is True
    assert association.early_data_attempted is True
    assert association.early_data_accepted is True

    await _close_connections(connection, server_connection)
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_rejected_zero_rtt_datagram_reconnects_and_sends_once():
    pytest.importorskip("aioquic")
    client_context = taps.ConnectionContext()
    listener = await _start_quic_listener()
    connections = []
    try:
        await _bootstrap_quic_ticket(listener, client_context)
        listener.connection_context.clear_quic_session_tickets(
            client=False,
            server=True,
        )
        properties = _quic_properties()
        properties.apply_profile("unreliable-datagram")
        properties.set_property(
            "_pytaps.quicTransportMode",
            "Datagram",
        )

        connection = await _connect_quic_stream(
            listener,
            connection_context=client_context,
            transport_properties=properties,
            initiate_with_send=b"datagram-after-rejection",
            message_context=taps.MessageContext(
                safely_replayable=True,
            ),
        )
        connections.append(connection)
        server_connection = await listener.accept(timeout=3)
        connections.append(server_connection)
        received = await server_connection.receive(timeout=3)
        association = connection.quic_association

        assert received.data == b"datagram-after-rejection"
        assert received.get("isEarlyData") is False
        assert association.session_resumed is False
        assert association.early_data_attempted is True
        assert association.early_data_accepted is False
        assert association.early_data_rejected is True
        assert listener._accepted_connections == []
        assert [
            event["name"]
            for event in connection.get_event_history()
        ].count("sent") == 1
    finally:
        await _close_connections(*connections)
        await _stop_and_drain_listener(listener)


async def _wait_for_path(connection, *, remote_port, timeout=3):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        path = connection.get_properties()["readOnly"]["currentPath"]
        if path["remote"] is not None and path["remote"][1] == remote_port:
            return path
        await asyncio.sleep(0.01)
    raise AssertionError(
        f"Connection did not adopt remote port {remote_port}"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("index", [0, 1], ids=["4mbit", "12mbit"])
async def test_quic_ingress_controls_on_handover(index):
    pytest.importorskip("aioquic")
    ports = os.getenv("PYTAPS_QUIC_RECV_PORTS")
    loop = asyncio.get_running_loop()
    async with AsyncExitStack() as stack, asyncio.timeout(25):
        listener = await _start_quic_listener(port=int(ports.split(",")[index]) if ports else 0)
        stack.push_async_callback(_stop_and_drain_listener, listener)
        tx = await _connect_quic_stream(listener, transport_properties=_quic_properties(multipath="Active"))
        # Peer FIN can detach the stream before its DATAGRAM sibling closes.
        # Keep the group itself, not a lookup through a former member.
        stack.push_async_callback(tx.connection_group.close)
        await tx.send(b"S")
        rx = await listener.accept(timeout=3)
        stack.push_async_callback(rx.connection_group.close)
        assert (await rx.receive(min_incomplete_length=1)).data == b"S"
        mode = {"_pytaps.quicTransportMode": "Datagram"}
        dg = await tx.clone(connection_properties=mode)
        channel = await rx.clone(connection_properties=mode)
        assoc = rx.quic_association
        assert channel.quic_association is assoc

        def samples():
            return assoc.resource_snapshot()["recvThroughputSamplesRecorded"]

        for _ in range(8):
            await dg.send(b"sparse")
            await asyncio.sleep(0.16)
        assert samples() == 0

        # Force the cap to bind. More than a second of network arrivals must
        # not generate an estimate, even though the TAPS reader is throttled.
        rx.set_property("maxRecvRate", 8192)
        start = assoc.resource_snapshot()["receivedPayload"]["streamBytes"]
        queued = b"q" * 2048
        await tx.send(queued)
        head = (await rx.receive(min_incomplete_length=1)).data
        assert 0 < len(head) <= 1024
        for _ in range(48):
            await tx.send(b"q" * 1024)
            await asyncio.sleep(0.025)
        total = len(queued) + 48 * 1024
        while assoc.resource_snapshot()["receivedPayload"]["streamBytes"] < start + total:
            await asyncio.sleep(0.005)
        assert samples() == 0
        rx.default_property("maxRecvRate")
        buffered = bytearray(head)
        while len(buffered) < total:
            buffered.extend((await rx.receive(min_incomplete_length=1, max_length=512)).data)
            await asyncio.sleep(0.012)
        assert buffered == b"q" * total and samples() == 0

        async def feed_for(seconds):
            stop = loop.time() + seconds
            while loop.time() < stop:
                await tx.send(b"s" * 512)
                await dg.send(b"d" * 256)
                await asyncio.sleep(0.015)

        def path_samples(port):
            return sum(e["recvThroughputSamples"] for e in rx.connection_context.get_performance_cache_snapshot()
                       if e["remotePort"] == port)

        await feed_for(1.65)
        old_port = assoc.current_path["remote"][1]
        old_count = path_samples(old_port)
        assert old_count == samples() and old_count > 0
        migrated = await tx.migrate_path(taps.LocalEndpoint().with_address("127.0.0.1").with_port(0), timeout=4)
        new_port = migrated["local"][1]
        await _wait_for_path(rx, remote_port=new_port)
        assert new_port != old_port
        await feed_for(0.55)
        assert path_samples(new_port) == 0 and samples() == old_count
        await feed_for(0.85)
        assert path_samples(new_port) > 0 and path_samples(old_port) == old_count
        migrated_transport = tx.quic_association._active_client_transport
    assert migrated_transport.is_closing()
    assert not tx.quic_association._client_transports


@pytest.mark.asyncio
async def test_quic_validated_handover_updates_the_mixed_connection_group():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    client_stream = await _connect_quic_stream(
        listener,
        transport_properties=_quic_properties(multipath="Active"),
    )
    await client_stream.send(b"stream-before-migration")
    server_stream = await listener.accept(timeout=3)
    stream_before = await server_stream.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert stream_before.data == b"stream-before-migration"

    client_datagram = await client_stream.clone(
        connection_properties={
            "_pytaps.quicTransportMode": "Datagram",
        }
    )
    await client_datagram.send(b"before-migration")
    server_datagram = await listener.accept(timeout=3)
    before = await server_datagram.receive(timeout=3)
    assert before.data == b"before-migration"

    client_changes = []
    server_changes = []

    async def client_path_change(previous, current, connection):
        client_changes.append((previous, current, connection))

    async def server_path_change(previous, current, connection):
        server_changes.append((previous, current, connection))

    client_stream.on_path_change(client_path_change)
    client_datagram.on_path_change(client_path_change)
    server_stream.on_path_change(server_path_change)
    server_datagram.on_path_change(server_path_change)

    _live_performance, cached_before_migration = (
        await _wait_for_quic_performance(client_stream)
    )
    assert cached_before_migration["rttSamples"] >= 1
    old_path = client_stream.get_properties()["readOnly"][
        "currentPath"
    ]
    migrated_path = await client_stream.migrate_path(
        (
            taps.LocalEndpoint()
            .with_address("127.0.0.1")
            .with_interface("loopback-migration")
            .with_port(0)
        ),
        timeout=3,
    )
    new_port = migrated_path["local"][1]
    assert migrated_path["local"][0] == "127.0.0.1"
    assert new_port != old_path["local"][1]
    assert client_stream.local_endpoint.interface == "loopback-migration"
    assert client_datagram.local_endpoint.interface == "loopback-migration"

    server_path = await _wait_for_path(
        server_stream,
        remote_port=new_port,
    )
    await asyncio.sleep(0)

    assert server_path["remote"] == migrated_path["local"]
    assert len(client_changes) == 2
    assert len(server_changes) == 2
    assert {
        change[2] for change in client_changes
    } == {client_stream, client_datagram}
    assert {
        change[2] for change in server_changes
    } == {server_stream, server_datagram}
    assert (
        client_stream.connection_group.get_properties()[
            "currentPath"
        ]
        == migrated_path
    )
    assert (
        server_stream.connection_group.get_properties()[
            "currentPath"
        ]
        == server_path
    )
    assert client_stream.connection_group.path_change_count == 1
    assert server_stream.connection_group.path_change_count == 1

    client_snapshot = client_stream.quic_association.resource_snapshot()
    server_snapshot = server_stream.quic_association.resource_snapshot()
    read_only = client_stream.get_properties()["readOnly"]
    assert (
        read_only["propertySupport"]["connection"][
            "multipathPolicy"
        ]
        == "handover-only"
    )
    assert (
        read_only["propertyEffects"]["multipathPolicy"]
        == "enforced-handover"
    )
    assert client_snapshot["migrationInProgress"] is False
    assert client_snapshot["pathValidationSuccesses"] == 1
    assert server_snapshot["pathValidationSuccesses"] >= 1
    assert client_snapshot["currentPath"] == migrated_path
    assert client_snapshot["performance"]["rttAvailable"] is True
    cached_after_migration = (
        client_stream.connection_context.get_performance_metrics(
            migrated_path["local"],
            migrated_path["remote"],
            "quic",
            network_id="loopback-migration",
        )
    )
    assert cached_after_migration["rttSamples"] >= 1
    assert any(
        path["active"] and path["validated"]
        for path in client_snapshot["networkPaths"]
    )

    await client_stream.send(b"stream-after-migration")
    stream_message = await server_stream.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert stream_message.data == b"stream-after-migration"

    await client_datagram.send(b"datagram-after-migration")
    datagram_message = await server_datagram.receive(timeout=3)
    assert datagram_message.data == b"datagram-after-migration"

    await _close_connections(
        client_datagram,
        client_stream,
        server_datagram,
        server_stream,
    )
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_repeated_validated_migrations_keep_stream_usable():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    client = await _connect_quic_stream(
        listener,
        transport_properties=_quic_properties(multipath="Active"),
    )
    await client.send(b"before-repeated-migration")
    server = await listener.accept(timeout=3)
    await server.receive(min_incomplete_length=1, timeout=3)

    for index in range(3):
        old_port = client.quic_association.current_path["local"][1]
        path = await client.migrate_path(
            (
                taps.LocalEndpoint()
                .with_address("127.0.0.1")
                .with_port(0)
            ),
            timeout=3,
        )
        assert path["local"][1] != old_port
        await _wait_for_path(
            server,
            remote_port=path["local"][1],
        )

        payload = f"after-migration-{index}".encode()
        await client.send(payload)
        message = await server.receive(
            min_incomplete_length=1,
            timeout=3,
        )
        assert message.data == payload

    snapshot = client.quic_association.resource_snapshot()
    assert snapshot["pathValidationSuccesses"] == 3
    assert snapshot["pathValidationFailures"] == 0
    assert snapshot["pathChangeCount"] == 3
    assert len(client.quic_association._client_transports) == 1

    await _close_connections(client, server)
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_migration_requires_active_multipath():
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    client = await _connect_quic_stream(listener)
    await client.send(b"before-policy-check")
    server = await listener.accept(timeout=3)
    await server.receive(min_incomplete_length=1, timeout=3)

    with pytest.raises(RuntimeError, match="multipath=Active"):
        await client.migrate_path(
            taps.LocalEndpoint().with_address("127.0.0.1"),
        )

    await client.send(b"still-connected")
    message = await server.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert message.data == b"still-connected"

    await _close_connections(client, server)
    await listener.stop()


@pytest.mark.parametrize("policy", ["Interactive", "Aggregate"])
@pytest.mark.asyncio
async def test_quic_rejects_unsupported_concurrent_multipath_policy_mutation(
    policy,
):
    pytest.importorskip("aioquic")
    properties = _quic_properties(multipath="Active")
    listener = await _start_quic_listener()
    client = await _connect_quic_stream(
        listener,
        transport_properties=properties,
    )
    await client.send(b"before-policy-check")
    server = await listener.accept(timeout=3)
    await server.receive(min_incomplete_length=1, timeout=3)

    with pytest.raises(NotImplementedError, match="Handover"):
        client.set_property("multipathPolicy", policy)
    assert client.get_property("multipathPolicy") == "Handover"
    assert (
        client.get_properties()["readOnly"]["propertyEffects"][
            "multipathPolicy"
        ]
        == "enforced-handover"
    )
    await client.send(b"still-connected")
    message = await server.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert message.data == b"still-connected"

    await _close_connections(client, server)
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_failed_migration_path_validation_rolls_back(
    monkeypatch,
):
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    client = await _connect_quic_stream(
        listener,
        transport_properties=_quic_properties(multipath="Active"),
    )
    await client.send(b"before-rollback")
    server = await listener.accept(timeout=3)
    await server.receive(min_incomplete_length=1, timeout=3)
    association = client.quic_association
    old_path = association.current_path.copy()

    async def fail_validation(_timeout):
        raise TimeoutError("forced validation timeout")

    monkeypatch.setattr(
        association,
        "_await_migration_validation",
        fail_validation,
    )

    with pytest.raises(TimeoutError, match="forced validation timeout"):
        await client.migrate_path(
            (
                taps.LocalEndpoint()
                .with_address("127.0.0.1")
                .with_port(0)
            ),
            timeout=0.1,
        )

    assert association.current_path == old_path
    assert association.path_validation_successes == 0
    assert association.path_validation_failures == 1
    assert association.migration_in_progress is False

    await client.send(b"after-rollback")
    message = await server.receive(
        min_incomplete_length=1,
        timeout=3,
    )
    assert message.data == b"after-rollback"

    await _close_connections(client, server)
    await listener.stop()


@pytest.mark.asyncio
async def test_quic_client_socket_matches_the_remote_address_family():
    """A QUIC client must not bind the dual-stack wildcard.

    aioquic binds its client socket to the IPv6 wildcard as a dual-stack
    socket. Such a binding can share a port number with a socket bound to a
    specific IPv4 address, and the host then delivers datagrams to the more
    specific binding, so a local Listener silently receives the client's
    packets and the handshake never completes.
    """
    pytest.importorskip("aioquic")
    manager = QuicAssociationManager

    sock, family = manager._client_socket(None, "127.0.0.1")
    try:
        assert family is socket.AF_INET
        assert sock.getsockname()[0] == "0.0.0.0"
    finally:
        sock.close()

    sock, family = manager._client_socket(None, "::1")
    try:
        assert family is socket.AF_INET6
        assert sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 1
    finally:
        sock.close()


@pytest.mark.asyncio
async def test_quic_client_port_cannot_collide_with_a_local_listener():
    """The client binding must conflict with a Listener on the same port.

    This is the property that was violated: a dual-stack wildcard client could
    be assigned a port already bound by an IPv4 Listener, and the Listener then
    stole the server's replies.
    """
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    try:
        taken = listener.quic_association.bound_port()
        local = taps.LocalEndpoint().with_address("127.0.0.1").with_port(taken)

        with pytest.raises(OSError):
            sock, _family = (
                QuicAssociationManager._client_socket(
                    local,
                    "127.0.0.1",
                )
            )
            sock.close()
    finally:
        await listener.stop()


def test_quic_client_socket_honors_a_local_address_constraint():
    """RFC 9622 Section 6.1.2 constraints must reach the QUIC client socket.

    aioquic's own client only accepts a local port, so an address or interface
    constraint used to be dropped for QUIC alone.
    """
    pytest.importorskip("aioquic")
    local = taps.LocalEndpoint().with_address("127.0.0.1")

    sock, family = QuicAssociationManager._client_socket(local, "127.0.0.1")
    try:
        assert family is socket.AF_INET
        assert sock.getsockname()[0] == "127.0.0.1"
    finally:
        sock.close()

    with pytest.raises(ValueError, match="interface constraint"):
        QuicAssociationManager._client_socket(
            taps.LocalEndpoint().with_interface("lo0"),
            "127.0.0.1",
        )


@pytest.mark.asyncio
async def test_quic_client_establishes_with_a_local_address_constraint():
    """The constrained socket still completes a real handshake."""
    pytest.importorskip("aioquic")
    listener = await _start_quic_listener()
    try:
        port = listener.quic_association.bound_port()
        preconnection = taps.Preconnection(
            local_endpoint=taps.LocalEndpoint().with_address("127.0.0.1"),
            remote_endpoint=(
                taps.RemoteEndpoint()
                .with_hostname("localhost")
                .with_address("127.0.0.1")
                .with_port(port)
            ),
            transport_properties=_quic_properties(),
            security_parameters=_quic_security(server=False),
        )
        connection = await preconnection.initiate(timeout=3)
        await connection.send(b"constrained")
        server_connection = await listener.accept(timeout=3)
        message = await server_connection.receive(
            min_incomplete_length=1,
            timeout=3,
        )

        assert message.data == b"constrained"
        path = connection.get_properties()["readOnly"]["currentPath"]
        assert path["local"][0] == "127.0.0.1"

        await _close_connections(connection, server_connection)
    finally:
        await listener.stop()
