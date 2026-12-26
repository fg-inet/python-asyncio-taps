"""Interrupt real stream writes after a peer has observed a strict prefix."""
import asyncio
import socket
import struct

import pytest
from tcp_stream_peer import stream_peer
from test_quic_integration import _delivery_peer, _wait_until
from test_tcp_send_rate import LengthFramer, frame

import pytaps as taps
from pytaps.transports import QuicStreamError


def observe(conn):
    results = []

    async def sent(ctx, _):
        results.append(("sent", ctx, None))

    async def failed(ctx, reason, _):
        results.append(("send_error", ctx, reason))

    async def expired(ctx, _):
        results.append(("expired", ctx, None))

    conn.on_sent(sent)
    conn.on_send_error(failed)
    conn.on_expired(expired)
    return results


async def check_outcomes(conn, results, expected, *, after_setup=False):
    await _wait_until(lambda: not conn.transports[0]._send_tasks and len(results) >= len(expected))
    assert not conn._send_calls and conn._send_drain_waiter.done()
    assert not conn._pending_send_events
    assert [(kind, ctx.message_id) for kind, ctx, _ in results] == expected
    events = [event for event in conn.get_event_history() if event["name"] in {"sent", "expired", "send_error"}]
    if after_setup:
        # Setup Sends can have rolled off the bounded history during the test.
        ids = {mid for _, mid in expected}
        events = [event for event in events if event["details"]["message_id"] in ids]
    assert [(event["name"], event["details"]["message_id"]) for event in events] == expected
    return [event["details"] for event in events]


async def check_interruption(conn, results, part, queued, accepted, total, framed):
    await conn.wait_closed(timeout=3)
    details = await check_outcomes(conn, results, [
        ("sent", part.message_id), ("send_error", part.message_id), ("send_error", queued),
    ])
    assert not results[0][1].end_of_message and results[1][1].end_of_message
    error = results[1][2]
    assert isinstance(error, taps.PartialSendError)
    assert 0 < accepted < total
    assert (error.bytes_sent, error.total_bytes) == (accepted, total)
    assert error.byte_domain == ("encoded" if framed else "payload")
    assert error.__cause__ is conn.last_error
    assert details[1]["bytesSent"] == accepted and details[1]["totalBytes"] == total
    assert details[1]["byteDomain"] == error.byte_domain
    assert "bytesSent" not in details[2] and results[2][2] is conn.last_error
    with pytest.raises(RuntimeError, match="closed Connection"):
        await conn.send(b"retry")
    with pytest.raises(RuntimeError, match="closed Connection"):
        await conn.send_batch([b"retry"])
    assert not conn._send_calls and conn._send_drain_waiter.done() and not conn._batch_depth


@pytest.mark.asyncio
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
@pytest.mark.parametrize("framed", [False, True], ids=["raw", "framed"])
@pytest.mark.parametrize("interrupt", ["peer-reset", "cancel", "abort", "drain"])
async def test_tcp_backpressure_interruption(monkeypatch, tls, framed, interrupt):
    encode = frame if framed else bytes
    framer = LengthFramer() if framed else None
    async with stream_peer("Unlimited", tls, framer=framer, duplex=True) as (members, peers):
        conn = members[0]
        reader, writer = await asyncio.wait_for(peers.get(), 3)
        sibling = await conn.clone()
        members.append(sibling)
        await sibling.wait_ready(timeout=3)
        recovery, _ = await asyncio.wait_for(peers.get(), 3)
        results = observe(conn)
        part = taps.MessageContext()
        await conn.send(b"first", part, False)
        first = encode(b"first")
        assert await asyncio.wait_for(reader.readexactly(len(first)), 3) == first
        await _wait_until(lambda: not conn.transports[0]._send_tasks)

        # Bound actual socket buffers. The peer stops consuming, so asyncio
        # pauses the sender. Observe real provider writes, never fake a result.
        tx = conn.transports[0]
        sink = tx.transport
        sink.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
        sink.set_write_buffer_limits(high=16384)
        accepted = bytearray()
        write = type(sink).write

        def count(provider, chunk):
            write(provider, chunk)
            if provider is sink and not provider.is_closing():
                accepted.extend(chunk)

        monkeypatch.setattr(type(sink), "write", count)
        payload = b"x" * (4 * 1024 * 1024)
        wire = encode(payload)
        assert await conn.send(payload, part) == part.message_id
        assert await asyncio.wait_for(reader.readexactly(32), 3) == wire[:32]
        await _wait_until(lambda: tx._write_paused)
        active, = tx._send_tasks
        control = None
        if interrupt == "drain" and framed:
            control = asyncio.create_task(framer.send(conn, b"control"))
        queued = await conn.send(b"next")
        assert 32 <= len(accepted) < len(wire)
        if interrupt == "drain":
            closing = conn.close()
            suffix = (b"control" if framed else b"") + encode(b"next")
            remaining = wire[32:] + suffix
            assert await asyncio.wait_for(reader.readexactly(len(remaining)), 10) == remaining
            if control is not None:
                await asyncio.wait_for(control, 3)
            await asyncio.wait_for(closing, 3)
            await check_outcomes(conn, results, [("sent", part.message_id), ("sent", part.message_id), ("sent", queued)])
            assert accepted == wire + suffix
            return
        if interrupt == "peer-reset":
            writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            writer.transport.abort()
        elif interrupt == "cancel":
            active.cancel()
        else:
            conn.abort("local interruption")
        await conn.wait_closed(timeout=3)
        # A paused peer with unread data cannot finish a TLS close_notify
        # exchange with an aborted sender. Do not wait for one in teardown.
        writer.transport.abort()
        await check_interruption(conn, results, part, queued, len(accepted), len(wire), framed)
        assert accepted == wire[:len(accepted)]
        assert not tx._write_waiters
        await sibling.send(b"recovered")
        expected = encode(b"recovered")
        assert await asyncio.wait_for(recovery.readexactly(len(expected)), 3) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
async def test_tcp_rate_wait_counts_only_the_accepted_utf8_bytes(tls):
    async with stream_peer(32, tls) as ([conn], peers):
        reader = await asyncio.wait_for(peers.get(), 3)
        results = observe(conn)
        text = "\u00e9" * 5
        mid = await conn.send(text)
        assert await asyncio.wait_for(reader.readexactly(4), 2) == text.encode()[:4]
        conn.abort()
        details, = await check_outcomes(conn, results, [("send_error", mid)])
        assert details["bytesSent"] == 4 and details["totalBytes"] == len(text.encode()) == 10
        assert isinstance(results[0][2], taps.PartialSendError)


@pytest.mark.asyncio
@pytest.mark.parametrize("framed", [False, True], ids=["raw", "framed"])
@pytest.mark.parametrize("interrupt", ["peer-stop", "timeout", "cancel", "abort", "drain"])
async def test_quic_credit_interruption(framed, interrupt):
    encode = frame if framed else bytes
    async with _delivery_peer(datagrams=True, framer=LengthFramer() if framed else None) as (
        conn, peer, received, fins, _first,
    ):
        sibling = await conn.clone()
        datagrams = await conn.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        results = observe(conn)
        part = taps.MessageContext()
        tx = conn.transports[0]
        sid = tx.stream_id
        await conn.send(b"first", part, False)
        first = encode(b"first")
        await _wait_until(lambda: received[sid] == first and not tx._delivery_pending() and not tx._send_tasks)

        # Let the peer ACK eight more bytes. The next 16 can enter aioquic
        # but cannot leave it. Distinguish provider consumption from delivery.
        assoc = conn.quic_association
        assoc.stream_write_buffer_high_water = 16
        stream = assoc.protocol._quic._streams[sid]
        credit = stream.max_stream_data_remote
        stream.max_stream_data_remote = len(first) + 8
        payload = b"x" * 100
        wire = encode(payload)
        assert await conn.send(payload, part) == part.message_id
        await _wait_until(lambda: received[sid] == first + wire[:8] and stream.sender._buffer_stop == len(first) + 24)
        active, = tx._send_tasks
        queued = await conn.send(b"next")
        if interrupt == "drain":
            closing = conn.close()
            stream.max_stream_data_remote = credit
            assoc.protocol.transmit()
            await asyncio.wait_for(closing, 3)
            assert received[sid] == first + wire + encode(b"next") and sid in fins
            await check_outcomes(conn, results, [("sent", part.message_id), ("sent", part.message_id), ("sent", queued)])
            return
        if interrupt == "peer-stop":
            peer._quic.stop_stream(sid, error_code=71)
            peer.transmit()
        elif interrupt == "timeout":
            conn.set_property("connTimeout", 0.2)
        elif interrupt == "cancel":
            active.cancel()
        else:
            conn.abort("local interruption")
        await check_interruption(conn, results, part, queued, 24, len(wire), framed)
        if interrupt == "timeout":
            assert isinstance(conn.last_error, TimeoutError)
        elif interrupt == "peer-stop":
            assert isinstance(conn.last_error, QuicStreamError) and conn.last_error.error_code == 71
        await _wait_until(lambda: tx not in assoc.stream_transports)
        assert not tx._write_turns and not assoc._transport_state_waiters
        await sibling.send(b"recovered")
        await datagrams.send(b"ok")
        await _wait_until(lambda: received[sibling.transports[0].stream_id] == encode(b"recovered"))
        assert (await asyncio.wait_for(peer.datagrams.get(), 3))[1] == encode(b"ok")
        assert received[sid] == first + wire[:8] and sid not in fins


async def recover_before_first_byte(conn):
    results = observe(conn)
    conn.set_property("maxSendRate", 32)
    fill = await conn.send(b"fill")
    await check_outcomes(conn, results, [("sent", fill)])
    cancelled = []
    for started in (False, True):
        cancelled.append(await conn.send(b"skip"))
        if started:
            await asyncio.sleep(0)  # Inside the rate wait instead of before scheduling.
        task, = conn.transports[0]._send_tasks
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await _wait_until(lambda: not conn.transports[0]._send_tasks)
    expired = await conn.send(b"late", taps.MessageContext(lifetime=0.03))
    await _wait_until(lambda: len(results) >= 4)
    conn.default_property("maxSendRate")
    recovered = await conn.send(b"next")
    details = await check_outcomes(conn, results, [
        ("sent", fill), ("send_error", cancelled[0]), ("send_error", cancelled[1]),
        ("expired", expired), ("sent", recovered),
    ])
    assert all("bytesSent" not in d for d in details)
    assert all(isinstance(results[i][2], InterruptedError) for i in (1, 2))
    await asyncio.wait_for(conn.close(), 3)


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp", "quic"])
@pytest.mark.parametrize("framed", [False, True], ids=["raw", "framed"])
async def test_cancel_before_first_byte_then_recover_on_same_stream(protocol, framed):
    framer = LengthFramer() if framed else None
    encode = frame if framed else bytes
    expected = encode(b"fill") + encode(b"next")
    if protocol == "quic":
        async with _delivery_peer(framer=framer) as (conn, _, received, fins, _first):
            sid = conn.transports[0].stream_id
            await recover_before_first_byte(conn)
            assert received[sid] == expected and sid in fins
    else:
        async with stream_peer("Unlimited", tls=protocol == "tls-tcp", framer=framer) as ([conn], peers):
            reader = await asyncio.wait_for(peers.get(), 3)
            await recover_before_first_byte(conn)
            assert await asyncio.wait_for(reader.read(), 3) == expected
