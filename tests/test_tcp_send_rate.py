"""RFC 9622 section 8.1.8: payload bits in rolling one-second intervals."""
import asyncio
import ssl
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

import pytaps as taps
from pytaps.rate_limit import PayloadRateWindow


def test_rolling_window_and_live_changes_with_controlled_clock():
    window = PayloadRateWindow()
    window.configure(80.5)  # at most ten complete octets
    writes = []

    def write(now, wanted):
        size, _ = window.allowance(now, wanted)
        window.record(now, size)
        writes.append((now, size))
        return size

    assert write(0.95, 6) == 6
    assert write(1.04, 10) == 4  # crossing a wall-clock second gives no new budget
    assert write(1.94, 10) == 0
    assert write(1.96, 10) == 6
    assert write(2.05, 10) == 4
    for end, _ in writes:
        assert sum(n for t, n in writes if end - 1 < t <= end) <= 10

    window.configure(16)
    assert write(2.06, 2) == 0  # lowering must not erase outstanding history
    assert write(2.98, 2) == 0
    assert write(3.07, 4) == 2
    window.configure(7)
    assert window.allowance(5, 1) == (0, None)  # not even one byte fits
    window.configure("Unlimited")
    assert write(5, 100) == 100
    window.configure(16)
    assert write(5, 3) == 2  # new measurement starts when the cap is chosen


@asynccontextmanager
async def stream_peer(rate, tls=False, *, receive=False, framer=None):
    peers = asyncio.Queue()
    writers = []
    connections = []

    def accepted(reader, writer):
        writers.append(writer)
        peers.put_nowait(writer if receive else reader)

    ctx = None
    security = taps.SecurityParameters.disabled()
    if tls:
        keys = Path(__file__).parent / "keys"
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(keys / "localhost.pem")
        security = taps.SecurityParameters()
        security.add_trust_ca(str(keys / "MyRootCA.pem"))
    async with await asyncio.start_server(accepted, "127.0.0.1", 0, ssl=ctx) as server:
        port = server.sockets[0].getsockname()[1]
        remote = taps.RemoteEndpoint().with_address("127.0.0.1").with_port(port)
        remote.with_protocol("tls-tcp" if tls else "tcp")
        if tls:
            remote.with_hostname("localhost")
        pre = taps.Preconnection(remote_endpoint=remote, security_parameters=security)
        if framer is not None:
            pre.add_framer(framer)
        pre.set_property("maxRecvRate" if receive else "maxSendRate", rate)
        try:
            connections.append(await pre.initiate(timeout=3))
            yield connections, peers
        finally:
            for conn in connections:
                conn.abort()
            for writer in writers:
                writer.close()
            await asyncio.gather(*(w.wait_closed() for w in writers), return_exceptions=True)


class LengthFramer(taps.Framer):
    async def new_sent_message(self, connection, data, context, end_of_message):
        return len(data).to_bytes(4, "big") + data

    async def handle_received_data(self, connection):
        prefix, _, _ = self.parse(connection, 4, 4)
        if prefix is None:
            return
        self.advance_receive_cursor(connection, 4)
        self.deliver_and_advance_receive_cursor(connection, taps.MessageContext(), int.from_bytes(prefix, "big"))


def frame(payload):
    return len(payload).to_bytes(4, "big") + payload


@pytest.mark.asyncio
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
async def test_framed_receive_charges_decoded_bytes_not_headers(tls):
    async with stream_peer(8000, tls, receive=True, framer=LengthFramer()) as ([conn], peers):
        writer = await peers.get()
        assert conn.get_property("propertySupport")["connection"]["maxRecvRate"] == "enforced"
        assert conn.get_property("propertyEffects")["maxRecvRate"] == "applied:delivery-window"
        writer.write(b"".join(frame(letter * 500) for letter in (b"a", b"b", b"c")))
        await writer.drain()
        clock = asyncio.get_running_loop().time
        start = clock()
        for expected in (b"a", b"b"):
            message = await conn.receive(timeout=0.5)
            assert message.data == expected * 500 and message.end_of_message
        with pytest.raises(asyncio.TimeoutError):
            await conn.receive(timeout=0.05)
        assert (await conn.receive(timeout=2)).data == b"c" * 500
        assert clock() - start >= 0.99


@pytest.mark.asyncio
async def test_framed_receive_retains_oversized_head_and_cancelled_partial():
    async with stream_peer(32, receive=True, framer=LengthFramer()) as ([conn], peers):
        writer = await peers.get()
        packet = frame(b"abcdefg")
        # A partial wire header must not pause the socket awaiting a decoded Receive.
        writer.write(packet[:2])
        await writer.drain()
        with pytest.raises(asyncio.TimeoutError):
            await conn.receive(timeout=0.04)
        writer.write(packet[2:] + frame(b"!"))
        with pytest.raises(ValueError, match="maxRecvRate"):
            await conn.receive(timeout=0.5)
        first = await conn.receive(1, timeout=0.5)
        assert first.data == b"abcd" and not first.end_of_message
        with pytest.raises(asyncio.TimeoutError):
            await conn.receive(1, timeout=0.05)
        # Reconfiguration makes a waiting reader runnable, but cancellation
        # before it runs must neither charge nor consume any of the suffix.
        pending = asyncio.create_task(conn.receive(1))
        await asyncio.sleep(0)
        conn.set_property("maxRecvRate", 56)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        last = await conn.receive(1, timeout=0.5)
        assert last.data == b"efg" and last.end_of_message and last.context is first.context
        with pytest.raises(asyncio.TimeoutError):
            await conn.receive(timeout=0.05)
        waiting = asyncio.create_task(conn.receive())
        await asyncio.sleep(0)
        conn.default_property("maxRecvRate")
        assert (await asyncio.wait_for(waiting, 0.5)).data == b"!"


@pytest.mark.asyncio
async def test_framed_listener_backpressure_preserves_coalesced_burst(monkeypatch):
    from pytaps.transports import TcpTransport

    monkeypatch.setattr(TcpTransport, "FRAMED_QUEUE_MESSAGES", 2)
    local = taps.LocalEndpoint().with_address("127.0.0.1").with_port(0).with_protocol("tcp")
    pre = taps.Preconnection(local_endpoint=local, security_parameters=taps.SecurityParameters.disabled())
    pre.add_framer(LengthFramer())
    pre.set_property("maxRecvRate", 8000)
    listener = await pre.listen(timeout=2)
    try:
        _, writer = await asyncio.open_connection("127.0.0.1", listener.local_endpoint.port)
        try:
            conn = await listener.accept(timeout=2)
            transport = conn.transports[0]
            payloads = [bytes([i]) for i in range(40)]
            writer.write(b"".join(map(frame, payloads)))

            async def paused():
                while not transport.framer_stack.delivery_deferred:
                    await asyncio.sleep(0.001)

            await asyncio.wait_for(paused(), 1)
            assert not transport.transport.is_reading() and len(transport.framer_buffer) == 1
            assert [(await conn.receive(timeout=1)).data for _ in payloads] == payloads
            assert transport.transport.is_reading()
            writer.write(frame(b"new"))
            assert (await conn.receive(timeout=1)).data == b"new"
            await conn.close()
        finally:
            writer.close()
            await writer.wait_closed()
    finally:
        await listener.stop()


@pytest.mark.asyncio
async def test_framed_tls_drains_pending_receives_across_peer_close():
    async with stream_peer(32, tls=True, receive=True, framer=LengthFramer()) as ([conn], peers):
        writer = await peers.get()
        pending = [asyncio.create_task(conn.receive(timeout=3)) for _ in range(2)]
        writer.write(frame(b"abcd") + frame(b"efgh"))
        await writer.drain()
        writer.close()
        assert [msg.data for msg in await asyncio.gather(*pending)] == [b"abcd", b"efgh"]
        await conn.wait_closed(timeout=2)


@pytest.mark.asyncio
@pytest.mark.parametrize("overflow", ["bytes", "messages"])
async def test_capped_decoder_overflow_fails_connection_not_silent_loss(monkeypatch, overflow):
    from pytaps.transports import TcpTransport

    class BurstFramer(taps.Framer):
        async def handle_received_data(self, connection):
            self.advance_receive_cursor(connection, 1)
            for payload in (b"abc", b"d", b""):
                self.deliver(connection, taps.MessageContext(), payload)

    monkeypatch.setattr(TcpTransport, "FRAMED_QUEUE_BYTES" if overflow == "bytes" else "FRAMED_QUEUE_MESSAGES", 2)
    async with stream_peer(32, receive=True, framer=BurstFramer()) as ([conn], peers):
        writer = await peers.get()
        writer.write(b"!")
        await conn.wait_closed(timeout=1)
        assert "decoded queue limit" in str(conn.last_error)
        assert conn.transports[0]._decoded_bytes == 0 and not conn.transports[0].framer_buffer


async def read_frame(peer, timeout=0.5):
    async def read():
        length = int.from_bytes(await peer.readexactly(4), "big")
        return await peer.readexactly(length)

    return await asyncio.wait_for(read(), timeout)


@pytest.mark.asyncio
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
async def test_framed_send_charges_payload_not_length_headers(tls):
    async with stream_peer(8000, tls, framer=LengthFramer()) as ([conn], peers):
        peer = await peers.get()
        assert conn.get_property("propertySupport")["connection"]["maxSendRate"] == "enforced"
        assert conn.get_property("propertyEffects")["maxSendRate"] == "applied:payload-window"
        clock = asyncio.get_running_loop().time
        start = clock()
        await conn.send_batch([b"a" * 500, b"b" * 500, b"c" * 500])
        closing = conn.close()
        # 1008 wire bytes fit because only 1000 of them came from the application.
        assert await read_frame(peer) == b"a" * 500
        assert await read_frame(peer) == b"b" * 500
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(peer.readexactly(1), 0.05)
        assert await read_frame(peer, 2) == b"c" * 500
        assert clock() - start >= 0.99
        await asyncio.wait_for(closing, 2)
        assert await peer.read() == b""


@pytest.mark.asyncio
async def test_expired_framed_send_never_enters_framer_or_emits_header():
    framed = []

    class ObservedFramer(LengthFramer):
        async def new_sent_message(self, connection, data, context, end_of_message):
            framed.append(data)
            return await super().new_sent_message(connection, data, context, end_of_message)

    framer = ObservedFramer()
    async with stream_peer(32, framer=framer) as ([conn], peers):
        peer = await peers.get()
        expired = asyncio.Event()

        async def on_expired(*_):
            expired.set()

        conn.on_expired(on_expired)
        await conn.send(b"fill")
        assert await read_frame(peer) == b"fill"
        await conn.send(b"late", taps.MessageContext(lifetime=0.08))
        await conn.send(b"next")
        await asyncio.wait_for(expired.wait(), 0.5)
        # Out-of-band Framer control traffic is not an application Send.
        await asyncio.wait_for(framer.send(conn, b"control"), 0.5)
        assert await asyncio.wait_for(peer.readexactly(7), 0.5) == b"control"
        assert framed == [b"fill"]
        conn.set_property("maxSendRate", 64)
        assert await read_frame(peer) == b"next"
        assert framed == [b"fill", b"next"]
        await conn.send(b"stop")
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(peer.readexactly(1), 0.05)
        conn.abort()
        assert await asyncio.wait_for(peer.read(), 0.5) == b""
        assert framed == [b"fill", b"next"]


@pytest.mark.asyncio
async def test_shrinking_framer_cannot_bypass_cap_or_spend_budget_on_failure():
    framed = []

    class ShrinkingFramer(taps.Framer):
        async def new_sent_message(self, connection, data, context, end_of_message):
            framed.append(data)
            if data == b"fail":
                raise ValueError("encoding failed")
            return data[:1]

    async with stream_peer(32, framer=ShrinkingFramer()) as ([conn], peers):
        peer = await peers.get()
        errors = asyncio.Queue()

        async def on_error(ctx, error, _):
            errors.put_nowait(str(error))

        conn.on_send_error(on_error)
        await conn.send(b"oversize")
        await conn.send(b"fail")
        assert "maxSendRate" in await asyncio.wait_for(errors.get(), 0.5)
        assert await asyncio.wait_for(errors.get(), 0.5) == "encoding failed"
        # Two multi-byte elements, but four application octets and only one wire byte.
        await conn.send(memoryview(b"aaaa").cast("H"))
        await conn.send(b"bbbb")
        assert await asyncio.wait_for(peer.readexactly(1), 0.5) == b"a"
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(peer.readexactly(1), 0.05)
        assert framed == [b"fail", b"aaaa"]
        conn.default_property("maxSendRate")
        assert await asyncio.wait_for(peer.readexactly(1), 0.5) == b"b"


@pytest.mark.asyncio
async def test_framed_listener_rechecks_cap_after_callback_before_writing():
    framing, resume = asyncio.Event(), asyncio.Event()

    class SlowFramer(LengthFramer):
        async def new_sent_message(self, connection, data, context, end_of_message):
            framing.set()
            await resume.wait()
            return await super().new_sent_message(connection, data, context, end_of_message)

    local = taps.LocalEndpoint().with_address("127.0.0.1").with_port(0).with_protocol("tcp")
    pre = taps.Preconnection(local_endpoint=local, security_parameters=taps.SecurityParameters.disabled())
    pre.add_framer(SlowFramer())
    pre.set_property("maxSendRate", 80)
    listener = await pre.listen(timeout=2)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", listener.local_endpoint.port)
        try:
            conn = await listener.accept(timeout=2)
            errors = asyncio.Queue()

            async def on_error(ctx, error, _):
                errors.put_nowait(str(error))

            conn.on_send_error(on_error)
            await conn.send(b"too large")
            await asyncio.wait_for(framing.wait(), 0.5)
            conn.set_property("maxSendRate", 32)
            resume.set()
            assert "maxSendRate" in await asyncio.wait_for(errors.get(), 0.5)
            await conn.send(b"okay")
            assert await read_frame(reader) == b"okay"
            await conn.close()
            assert await reader.read() == b""
        finally:
            resume.set()
            writer.close()
            await writer.wait_closed()
    finally:
        await listener.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
async def test_peer_receives_rate_limited_direct_and_batched_writes_in_order(tls):
    async with stream_peer(8192, tls) as ([conn], peers):
        peer = await asyncio.wait_for(peers.get(), 3)
        assert conn.get_property("propertySupport")["connection"]["maxSendRate"] == "enforced"
        start = asyncio.get_running_loop().time()
        await conn.send(b"a" * 1536)
        conn.start_batch()
        await conn.send(b"b" * 512)
        await conn.send(b"c" * 1024)
        await conn.end_batch()
        closing = conn.close()
        for n, expected in enumerate((b"a" * 1024, b"a" * 512 + b"b" * 512, b"c" * 1024)):
            assert await asyncio.wait_for(peer.readexactly(1024), 3) == expected
            assert asyncio.get_running_loop().time() - start >= n - 0.01
        await asyncio.wait_for(closing, 3)
        assert await peer.read() == b""
        assert sum(e["name"] == "sent" for e in conn.get_event_history()) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
async def test_receive_cap_on_plaintext_payload_and_cancelled_receive(tls):
    async with stream_peer(32, tls, receive=True) as ([conn], peers):
        writer = await asyncio.wait_for(peers.get(), 3)
        assert conn.get_property("propertySupport")["connection"]["maxRecvRate"] == "enforced"
        writer.write(b"abcdefghij")
        await writer.drain()
        clock = asyncio.get_running_loop().time
        start = clock()
        # This Receive accumulates a prefix but cannot deliver six bytes yet.
        with pytest.raises(asyncio.TimeoutError):
            await conn.receive(6, 6, timeout=0.1)
        assert (await conn.receive(1, 4, timeout=0.5)).data == b"abcd"
        assert (await conn.receive(1, 4, timeout=2)).data == b"efgh"
        assert clock() - start >= 0.99
        assert (await conn.receive(1, 4, timeout=2)).data == b"ij"
        assert clock() - start >= 1.99


@pytest.mark.asyncio
async def test_tls_receive_cap_drains_payload_before_peer_close():
    async with stream_peer(32, tls=True, receive=True) as ([conn], peers):
        writer = await asyncio.wait_for(peers.get(), 3)
        receive = asyncio.create_task(conn.receive(timeout=4))
        writer.write(b"finish")
        writer.close()
        final = await receive
        assert final.data == b"finish" and final.context.final
        await asyncio.wait_for(writer.wait_closed(), 3)
        await conn.wait_closed(timeout=2)


@pytest.mark.asyncio
async def test_receive_windows_are_per_clone_and_unlimited_wakes_both():
    async with stream_peer(8, receive=True) as (members, peers):
        first = members[0]
        clone = await first.clone()
        members.append(clone)
        await clone.wait_ready(timeout=3)
        for data in (b"ab", b"cd"):
            peer = await asyncio.wait_for(peers.get(), 2)
            peer.write(data)
        initial = await asyncio.gather(*(c.receive(1, timeout=0.5) for c in members))
        assert [message.data for message in initial] == [b"a", b"c"]
        pending = [asyncio.create_task(c.receive(1, timeout=2)) for c in members]
        clone.set_property("maxRecvRate", 1)
        await asyncio.sleep(0.05)
        assert not any(f.done() for f in pending)
        first.set_property("maxRecvRate", "Unlimited")
        assert [message.data for message in await asyncio.gather(*pending)] == [b"b", b"d"]


@pytest.mark.asyncio
async def test_receive_cap_listener_large_minimum_eof_and_reconfiguration():
    security = taps.SecurityParameters.disabled()
    local = taps.LocalEndpoint().with_address("127.0.0.1").with_port(0).with_protocol("tcp")
    pre = taps.Preconnection(local_endpoint=local, security_parameters=security)
    pre.set_property("maxRecvRate", 1)
    listener = await pre.listen(timeout=3)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", listener.local_endpoint.port)
        try:
            conn = await listener.accept(timeout=3)
            writer.write(b"abcdef")
            writer.write_eof()
            receipt = asyncio.create_task(conn.receive(timeout=4))
            await asyncio.sleep(0.05)
            assert not receipt.done()
            conn.set_property("maxRecvRate", 32)
            start = asyncio.get_running_loop().time()
            final = await receipt
            assert asyncio.get_running_loop().time() - start >= 0.99
            assert final.data == b"abcdef" and final.context.final
            await conn.send(b"reply")
            assert await asyncio.wait_for(reader.readexactly(5), 1) == b"reply"
            await conn.close()
        finally:
            writer.close()
            await writer.wait_closed()
    finally:
        await listener.stop()


@pytest.mark.asyncio
async def test_clone_updates_each_members_own_budget_while_backlogged():
    async with stream_peer(32) as (members, peers):
        first = members[0]
        first_peer = await asyncio.wait_for(peers.get(), 3)
        clone = await first.clone()
        members.append(clone)
        await clone.wait_ready(timeout=3)
        other_peer = await asyncio.wait_for(peers.get(), 3)
        await first.send(b"abcdefgh")
        await clone.send(b"12345678")
        assert await asyncio.wait_for(first_peer.readexactly(4), 1) == b"abcd"
        assert await asyncio.wait_for(other_peer.readexactly(4), 1) == b"1234"
        clone.set_property("maxSendRate", 8)
        assert first.get_property("maxSendRate") == 8
        # After the old admissions age out, each member gets ONE byte, not
        # the old four-byte allowance and not a shared one-byte group budget.
        for peer, expected in ((first_peer, b"e"), (other_peer, b"5")):
            assert await asyncio.wait_for(peer.readexactly(1), 2) == expected
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(peer.read(1), 0.05)
        clone.set_property("maxSendRate", "Unlimited")
        assert await asyncio.wait_for(first_peer.readexactly(3), 0.5) == b"fgh"
        assert await asyncio.wait_for(other_peer.readexactly(3), 0.5) == b"678"


@pytest.mark.asyncio
async def test_rate_wait_honors_unsent_message_expiry_and_abort():
    async with stream_peer(1) as ([conn], peers):
        peer = await asyncio.wait_for(peers.get(), 3)
        expired = asyncio.Event()

        async def on_expired(*_):
            expired.set()

        conn.on_expired(on_expired)
        await conn.send(b"stale", taps.MessageContext(lifetime=0.05))
        await conn.send(b"queued")
        await asyncio.wait_for(expired.wait(), 1)
        tasks = list(conn.transports[0]._send_tasks)
        conn.abort()
        await asyncio.wait_for(asyncio.gather(*tasks), 1)
        assert await asyncio.wait_for(peer.read(), 1) == b""
        assert [e["name"] for e in conn.get_event_history()
                if e["name"] in {"expired", "send_error", "sent"}] == ["expired", "send_error"]
