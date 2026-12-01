"""Use ordinary UDP peers to distinguish application payload from Framer overhead."""
import asyncio
import socket
from contextlib import AsyncExitStack, asynccontextmanager

import pytest

import pytaps as taps
from pytaps.transports import UdpTransport


def wire(data):
    return len(data).to_bytes(4, "big") + data


class Envelope(taps.Framer):
    async def new_sent_message(self, connection, data, context, end_of_message):
        return wire(data)

    async def handle_received_data(self, connection):
        packet, context, eom = self.parse(connection)
        assert eom and len(packet) >= 4
        self.advance_receive_cursor(connection, len(packet))
        assert int.from_bytes(packet[:4], "big") == len(packet) - 4
        self.deliver(connection, context, packet[4:])


def peer_socket(stack, host):
    sock = stack.enter_context(socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM))
    sock.bind((host, 0))
    sock.setblocking(False)
    return sock


async def packet(peer, timeout=0.5):
    data, _ = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(peer, 65535), timeout)
    return data


async def until(check):
    async def poll():
        while not check():
            await asyncio.sleep(0.001)
    await asyncio.wait_for(poll(), 2)


@asynccontextmanager
async def setup(*, listen=False, rate=8000, framer=None):
    host = "::1" if listen else "127.0.0.1"
    props = taps.TransportProperties().unreliable_datagram()
    props.set_property("maxSendRate", rate).set_property("maxRecvRate", rate)
    if ":" not in host:
        props.allow_unchecked_receive()
    config = dict(transport_properties=props, security_parameters=taps.SecurityParameters.disabled())
    async with AsyncExitStack() as stack:
        peer = peer_socket(stack, host)
        listener = None
        if listen:
            ep = taps.LocalEndpoint().with_address(host).with_port(0).with_protocol("udp")
            pre = taps.Preconnection(local_endpoint=ep, **config).add_framer(framer or Envelope())
            listener = await pre.listen(timeout=2)
            stack.push_async_callback(listener.stop)
            addr = (host, listener.local_endpoint.port)
            peer.sendto(wire(b""), addr)
            conn = await listener.accept(timeout=2)
            assert (await conn.receive(timeout=1)).data == b""
        else:
            ep = taps.RemoteEndpoint().with_address(host).with_port(peer.getsockname()[1]).with_protocol("udp")
            pre = taps.Preconnection(remote_endpoint=ep, **config).add_framer(framer or Envelope())
            conn = await pre.initiate(timeout=2)
            addr = (host, conn.local_endpoint.port)
        stack.callback(conn.abort)
        yield conn, peer, addr, listener, stack


@pytest.mark.asyncio
@pytest.mark.parametrize("listen", [False, True], ids=["ipv4-initiator", "ipv6-listener"])
async def test_rate_counts_payload_on_both_sides_of_the_framer(listen):
    async with setup(listen=listen) as (conn, peer, addr, _, _stack):
        support = conn.get_property("propertySupport")["connection"]
        assert support["maxSendRate"] == support["maxRecvRate"] == "enforced"
        data = [c * 500 for c in (b"a", b"b", b"c")]
        ctx = taps.MessageContext()
        clock = asyncio.get_running_loop().time
        start = clock()
        await conn.send_batch([data[0], (data[1][:10], ctx, False), (data[1][10:], ctx), data[2]])
        assert [await packet(peer), await packet(peer)] == list(map(wire, data[:2]))
        with pytest.raises(asyncio.TimeoutError):
            await packet(peer, 0.05)
        assert await packet(peer, 2) == wire(data[2])
        assert clock() - start >= 0.99

        for payload in data:
            peer.sendto(wire(payload), addr)
        start = clock()
        assert [(await conn.receive(timeout=0.5)).data for _ in range(2)] == data[:2]
        with pytest.raises(asyncio.TimeoutError):
            await conn.receive(timeout=0.05)
        msg = await conn.receive(timeout=2)
        assert msg.data == data[2] and msg.end_of_message
        assert clock() - start >= 0.99


@pytest.mark.asyncio
async def test_encoded_limit_and_application_budget_are_independent():
    class Resize(Envelope):
        async def new_sent_message(self, connection, data, context, end_of_message):
            if data == b"expand":
                return bytes(65508)
            if len(data) > 65507:
                return b"compressed"
            return wire(data)

    async with setup(framer=Resize()) as (conn, peer, _, _listener, _stack):
        errors = asyncio.Queue()

        async def on_error(ctx, error, _):
            errors.put_nowait(str(error))

        conn.on_send_error(on_error)
        await conn.send(b"expand")
        assert "sendMsgMaxLen" in await asyncio.wait_for(errors.get(), 0.5)
        await conn.send(b"z" * 1000)
        assert await packet(peer) == wire(b"z" * 1000)
        await conn.send(bytes(70000))
        assert "maxSendRate" in await asyncio.wait_for(errors.get(), 0.5)
        conn.set_property("maxSendRate", 8 * 71000)
        await conn.send(bytes(70000))
        assert await packet(peer) == b"compressed"
        with pytest.raises(asyncio.TimeoutError):
            await packet(peer, 0.05)


@pytest.mark.asyncio
async def test_listener_bounds_stalled_decoder_and_decoded_queue_per_peer(monkeypatch):
    entered, resume = asyncio.Event(), asyncio.Event()

    class Stall(Envelope):
        async def handle_received_data(self, connection):
            if self.parse(connection)[0] == wire(b"a"):
                entered.set()
                await resume.wait()
            await super().handle_received_data(connection)

    monkeypatch.setattr(UdpTransport, "RECEIVE_QUEUE_DATAGRAMS", 2)
    async with setup(listen=True, rate=8, framer=Stall()) as (slow_conn, slow, addr, listener, stack):
        slow.sendto(wire(b"a"), addr)
        await asyncio.wait_for(entered.wait(), 1)
        slow.sendto(wire(b"b"), addr)
        slow.sendto(wire(b"c"), addr)
        await until(lambda: slow_conn.get_property("udpReceiveQueueDrops") == 1)
        fast = peer_socket(stack, addr[0])
        fast.sendto(wire(b"f"), addr)
        fast_conn = await listener.accept(timeout=0.5)
        stack.callback(fast_conn.abort)
        assert (await fast_conn.receive(timeout=0.5)).data == b"f"
        resume.set()
        transport = slow_conn.transports[0]
        await until(lambda: transport._decoded_bytes == 2)
        slow.sendto(wire(b"d"), addr)
        await until(lambda: slow_conn.get_property("udpReceiveQueueDrops") == 2)
        assert (await slow_conn.receive(timeout=0.5)).data == b"a"
        pending = asyncio.create_task(slow_conn.receive())
        await until(lambda: transport.waiters)
        slow_conn.set_property("maxRecvRate", 16)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        assert (await slow_conn.receive(timeout=0.5)).data == b"b"
        slow.sendto(wire(b"e"), addr)
        with pytest.raises(asyncio.TimeoutError):
            await slow_conn.receive(timeout=0.05)
        slow_conn.default_property("maxRecvRate")
        assert (await slow_conn.receive(timeout=0.5)).data == b"e"
        assert fast_conn.get_property("udpReceiveQueueDrops") == 0


@pytest.mark.asyncio
async def test_live_send_cap_and_expiry_rechecked_after_framing():
    entered, resume = asyncio.Event(), asyncio.Event()

    class SlowEncode(Envelope):
        async def new_sent_message(self, connection, data, context, end_of_message):
            entered.set()
            await resume.wait()
            return wire(data)

    async with setup(rate="Unlimited", framer=SlowEncode()) as (conn, peer, _, _listener, _stack):
        await conn.send(b"four")
        await asyncio.wait_for(entered.wait(), 0.5)
        conn.set_property("maxSendRate", 16)
        resume.set()
        await asyncio.wait_for(asyncio.shield(conn._send_drain_waiter), 0.5)
        assert conn.get_event_history()[-1]["name"] == "send_error"
        await conn.send(b"ok")
        assert await packet(peer) == wire(b"ok")
        await conn.send(b"xx", taps.MessageContext(lifetime=0.05))
        await asyncio.wait_for(asyncio.shield(conn._send_drain_waiter), 0.5)
        assert conn.get_event_history()[-1]["name"] == "expired"
        conn.default_property("maxSendRate")
        await conn.send(b"next")
        assert await packet(peer) == wire(b"next")


@pytest.mark.asyncio
async def test_decoded_expansion_bounds_and_partial_delivery():
    class Expand(Envelope):
        async def handle_received_data(self, connection):
            packet, ctx, _ = self.parse(connection)
            self.advance_receive_cursor(connection, len(packet))
            self.deliver(connection, ctx, b"x" * packet[0])

    async with setup(rate=32, framer=Expand()) as (conn, peer, addr, _, _stack):
        transport = conn.transports[0]
        transport.RECEIVE_QUEUE_BYTES = 8
        peer.sendto(b"\x09", addr)
        peer.sendto(b"\x06", addr)
        await until(lambda: conn.get_property("udpReceiveQueueDrops") == 1)
        with pytest.raises(ValueError, match="maxRecvRate"):
            await conn.receive(timeout=1)
        first = await conn.receive(1, timeout=1)
        assert first.data == b"xxxx" and not first.end_of_message
        with pytest.raises(asyncio.TimeoutError):
            await conn.receive(1, timeout=0.05)
        conn.set_property("maxRecvRate", 48)
        rest = await conn.receive(timeout=0.5)
        assert rest.data == b"xx" and rest.end_of_message and rest.context is first.context


@pytest.mark.asyncio
async def test_cursor_retention_cannot_grow_without_a_bound():
    decoded = asyncio.Event()

    class Retain(Envelope):
        async def handle_received_data(self, connection):
            decoded.set()

    async with setup(framer=Retain()) as (conn, peer, addr, _, _stack):
        transport = conn.transports[0]
        transport.RECEIVE_QUEUE_BYTES = 6
        for data in (b"abc", b"def"):
            decoded.clear()
            peer.sendto(data, addr)
            await asyncio.wait_for(decoded.wait(), 1)
        assert transport.framer_stack.input_exceeds_limits(5, 2)
        peer.sendto(b"g", addr)
        await until(lambda: conn.get_property("udpReceiveQueueDrops") == 1)
        assert not transport.framer_stack.input_exceeds_limits(6, 2)
        conn.abort()
        assert not transport.framer_stack.input_exceeds_limits(0, 0)


@pytest.mark.asyncio
@pytest.mark.parametrize("abort", [False, True])
async def test_shutdown_reaps_suspended_decoder_and_pending_receive(abort):
    entered, exited = asyncio.Event(), asyncio.Event()

    class Suspend(Envelope):
        async def handle_received_data(self, connection):
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                exited.set()

    async with setup(framer=Suspend()) as (conn, peer, addr, _, _stack):
        waiting = asyncio.create_task(conn.receive())
        peer.sendto(wire(b"x"), addr)
        await asyncio.wait_for(entered.wait(), 1)
        if abort:
            conn.abort()
        else:
            await asyncio.wait_for(conn.close(), 0.5)
        await asyncio.wait_for(exited.wait(), 0.5)
        with pytest.raises(ConnectionError):
            await asyncio.wait_for(waiting, 0.5)
        transport = conn.transports[0]
        assert not transport._wire_queue and not transport._decoded_bytes and not transport.waiters
