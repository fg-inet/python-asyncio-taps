"""RFC 9622 sections 8.1.8 and 9.3: shape UDP delivery, not peer traffic."""
import asyncio
import errno
import socket
from contextlib import AsyncExitStack, asynccontextmanager
from math import inf

import pytest

import pytaps as taps
from pytaps.rate_limit import PayloadRateWindow
from pytaps.transports import UdpTransport


def test_delivery_window_waits_for_a_complete_datagram_or_requested_minimum():
    window = PayloadRateWindow()
    window.configure(8000)
    assert window.message_delivery(0.75, 600, inf, inf) == (600, 0)
    window.record(0.75, 600)
    assert window.message_delivery(1.74, 600, inf, inf) == pytest.approx((0, 0.01))
    assert window.message_delivery(1.74, 600, 401, inf) == pytest.approx((0, 0.01))
    assert window.message_delivery(1.74, 600, 1, inf) == (400, 0)
    assert window.message_delivery(1.75, 600, inf, inf) == (600, 0)
    assert window.message_delivery(1.75, 2000, inf, 1200) == (1000, 0)
    assert window.message_delivery(1.75, 2, 500, inf) == (2, 0)
    window.configure(7)
    assert window.message_delivery(2, 0, inf, inf) == (0, 0)
    with pytest.raises(ValueError, match="maxRecvRate"):
        window.message_delivery(2, 1, 0, inf)


async def until(predicate):
    async def poll():
        while not predicate():
            await asyncio.sleep(0.001)
    await asyncio.wait_for(poll(), 2)


def properties(rate, host):
    props = taps.TransportProperties().unreliable_datagram().set_property("maxRecvRate", rate)
    if host == "127.0.0.1":
        props.allow_unchecked_receive()
    return props


@asynccontextmanager
async def receiver(rate, *, host="::1", listen=False):
    async with AsyncExitStack() as stack:
        peer = stack.enter_context(socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM))
        peer.bind((host, 0))
        config = dict(transport_properties=properties(rate, host), security_parameters=taps.SecurityParameters.disabled())
        if listen:
            ep = taps.LocalEndpoint().with_address(host).with_port(0).with_protocol("udp")
            listener = await taps.Preconnection(local_endpoint=ep, **config).listen(timeout=2)
            stack.push_async_callback(listener.stop)
            addr = (host, listener.local_endpoint.port)
            peer.sendto(b"", addr)
            conn = await listener.accept(timeout=2)
            assert (await conn.receive(timeout=2)).data == b""
        else:
            ep = taps.RemoteEndpoint().with_address(host).with_port(peer.getsockname()[1]).with_protocol("udp")
            conn = await taps.Preconnection(remote_endpoint=ep, **config).initiate(timeout=2)
            addr = (host, conn.local_endpoint.port)
        stack.callback(conn.abort)
        yield conn, lambda data: peer.sendto(data, addr)


@pytest.mark.asyncio
@pytest.mark.parametrize("host, listen", [("127.0.0.1", False), ("::1", True)])
async def test_back_to_back_packets_arrive_before_two_paced_complete_receives(host, listen):
    async with receiver(8000, host=host, listen=listen) as (conn, send):
        transport = conn.transports[0]
        assert conn.get_property("propertySupport")["connection"]["maxRecvRate"] == "enforced"
        assert conn.get_property("propertyEffects")["maxRecvRate"] == "applied:delivery-window"
        send(b"a" * 600)
        send(b"b" * 600)
        await until(lambda: transport._queued_receive_bytes == 1200)
        clock = asyncio.get_running_loop().time
        start = clock()
        assert (await conn.receive(timeout=2)).data == b"a" * 600
        with pytest.raises(asyncio.TimeoutError):
            await conn.receive(timeout=0.04)
        assert transport._queued_receive_bytes == 600
        assert (await conn.receive(timeout=2)).data == b"b" * 600
        assert clock() - start >= 0.99
        assert conn.get_property("udpReceiveQueueDrops") == 0


@pytest.mark.asyncio
async def test_oversize_errors_only_its_receive_and_partial_receives_preserve_context():
    async with receiver(8000) as (conn, send):
        errors = asyncio.Queue()

        async def on_error(ctx, exc, _):
            errors.put_nowait((ctx, exc))

        conn.on_receive_error(on_error)
        send(b"x" * 1001)
        send(b"next")
        await until(lambda: conn.transports[0]._queued_receive_bytes == 1005)
        bad, good = await asyncio.gather(conn.receive(timeout=2), conn.receive(timeout=2), return_exceptions=True)
        assert isinstance(bad, ValueError) and "maxRecvRate" in str(bad)
        assert good.data == b"next" and good.end_of_message
        ctx, exc = await asyncio.wait_for(errors.get(), 1)
        assert exc is bad and ctx.addr[0] == "::1" and errors.empty()
        assert conn.get_property("udpReceiveQueueDrops") == 0  # oversized Receive is not queue overflow
        send(b"y" * 1001)
        first = await conn.receive(1, 800, timeout=1)
        assert first.data == b"y" * 800 and not first.end_of_message
        # Only 196 bytes fit now; the requested minimum is 200. Cancellation
        # must neither spend those bytes nor remove them from the datagram.
        with pytest.raises(asyncio.TimeoutError):
            await conn.receive(200, timeout=0.04)
        middle = await conn.receive(1, timeout=0.4)
        assert middle.data == b"y" * 196 and not middle.end_of_message
        last = await conn.receive(timeout=2)
        assert last.data == b"y" * 5 and last.end_of_message
        assert first.context is middle.context is last.context


@pytest.mark.asyncio
@pytest.mark.parametrize("limit, value, payloads, kept", [
    ("RECEIVE_QUEUE_DATAGRAMS", 2, [b"", b"", b""], [b"", b""]),
    ("RECEIVE_QUEUE_BYTES", 4, [b"ab", b"cd", b"e"], [b"ab", b"cd"]),
])
async def test_queue_drops_newest_counts_and_recovers(monkeypatch, limit, value, payloads, kept):
    monkeypatch.setattr(UdpTransport, limit, value)
    async with receiver("Unlimited") as (conn, send):
        for data in payloads:
            send(data)
        await until(lambda: conn.get_property("udpReceiveQueueDrops") == 1)
        assert [(await conn.receive(timeout=1)).data for _ in kept] == kept
        send(b"ok")
        assert (await conn.receive(timeout=1)).data == b"ok"
        assert conn.get_property("udpReceiveQueueDrops") == 1


@pytest.mark.asyncio
async def test_cancellation_on_rate_wakeup_does_not_consume_the_head():
    async with receiver(8) as (conn, send):
        send(b"a")
        assert (await conn.receive(timeout=1)).data == b"a"
        send(b"b")
        transport = conn.transports[0]
        pending = asyncio.create_task(conn.receive())
        await until(lambda: transport._queued_receive_bytes == 1 and transport.waiters)
        # Make the blocked reader runnable, then cancel before it runs.
        conn.set_property("maxRecvRate", 16)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        assert (await conn.receive(timeout=0.4)).data == b"b"
        assert not transport.waiters and not conn._receive_waiters


@pytest.mark.asyncio
async def test_lowering_cap_wakes_impossible_receive_without_spending_budget():
    async with receiver(80) as (conn, send):
        send(b"a" * 10)
        send(b"waiting")
        assert (await conn.receive(timeout=1)).data == b"a" * 10
        transport = conn.transports[0]
        pending = asyncio.create_task(conn.receive())
        await until(lambda: transport._queued_receive_bytes == 7 and transport.waiters)
        conn.set_property("maxRecvRate", 8)
        with pytest.raises(ValueError, match="maxRecvRate"):
            await asyncio.wait_for(pending, 0.4)
        send(b"b")
        with pytest.raises(asyncio.TimeoutError):
            await conn.receive(timeout=0.04)
        conn.default_property("maxRecvRate")
        assert (await conn.receive(timeout=0.4)).data == b"b"


@pytest.mark.asyncio
@pytest.mark.parametrize("abort", [False, True])
async def test_shutdown_reaps_pending_receives_and_releases_backlog(abort):
    async with receiver(8, listen=True) as (conn, send):
        send(b"a")
        send(b"b")
        assert (await conn.receive(timeout=1)).data == b"a"
        transport = conn.transports[0]
        reads = [asyncio.create_task(conn.receive()) for _ in range(2)]
        await until(lambda: len(conn._receive_waiters) == 2 and transport._queued_receive_bytes == 1)
        if abort:
            conn.abort()
        else:
            await asyncio.wait_for(conn.close(), 1)
        results = await asyncio.wait_for(asyncio.gather(*reads, return_exceptions=True), 0.5)
        assert all(isinstance(result, Exception) for result in results)
        assert len([e for e in conn.get_event_history() if e["name"] == "receive_error"]) == 2
        assert not transport.waiters and not conn._receive_waiters
        assert not transport.recv_buffer and not transport._queued_receive_bytes


@pytest.mark.asyncio
async def test_shared_listener_slow_peer_does_not_spend_another_peers_budget(monkeypatch):
    monkeypatch.setattr(UdpTransport, "RECEIVE_QUEUE_DATAGRAMS", 2)
    host = "::1"
    async with AsyncExitStack() as stack:
        ep = taps.LocalEndpoint().with_address(host).with_port(0).with_protocol("udp")
        pre = taps.Preconnection(local_endpoint=ep, transport_properties=properties(8, host),
                                 security_parameters=taps.SecurityParameters.disabled())
        listener = await pre.listen(timeout=2)
        stack.push_async_callback(listener.stop)
        addr = (host, listener.local_endpoint.port)
        slow, fast = [stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)) for _ in range(2)]
        slow.sendto(b"a", addr)
        c1 = await listener.accept(timeout=2)
        stack.callback(c1.abort)
        assert (await c1.receive(timeout=2)).data == b"a"
        for data in (b"b", b"c", b"d"):
            slow.sendto(data, addr)
        await until(lambda: c1.get_property("udpReceiveQueueDrops") == 1)
        waiting = asyncio.create_task(c1.receive(timeout=2))
        fast.sendto(b"f", addr)
        c2 = await listener.accept(timeout=0.5)
        stack.callback(c2.abort)
        assert (await c2.receive(timeout=0.5)).data == b"f"
        assert not waiting.done() and c2.get_property("udpReceiveQueueDrops") == 0
        c1.set_property("maxRecvRate", "Unlimited")
        assert (await asyncio.wait_for(waiting, 0.4)).data == b"b"
        assert (await c1.receive(timeout=0.4)).data == b"c"


@asynccontextmanager
async def multicast_receiver(rate, framer=None, *, family=socket.AF_INET, ssm=False):
    pytest.importorskip("mcrx_core")
    ipv6 = family == socket.AF_INET6
    group, host = ("ff02::114", "::1") if ipv6 else ("239.255.42.17", "127.0.0.1")
    if ssm:
        group = "ff32::8000:1234" if ipv6 else "232.1.2.3"
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        probe.bind(("", 0))
        addr = group, probe.getsockname()[1]
        if ipv6:
            index = next(i for i, name in socket.if_nameindex() if name in {"lo0", "lo"})
            addr = (*addr, 0, index)
            probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 0)
            try:
                probe.sendto(b"probe", addr)
            except OSError as error:
                if error.errno == errno.ENETUNREACH:
                    pytest.skip("No IPv6 multicast route on loopback")
                raise
    async with AsyncExitStack() as stack:
        ep = taps.LocalEndpoint().with_port(addr[1]).with_protocol("udp")
        if ssm:
            ep.with_single_source_multicast_group_ip(group, host)
        else:
            ep.with_any_source_multicast_group_ip(group)
        props = properties(rate, host).set_property("direction", "Unidirectional Receive")
        pre = taps.Preconnection(local_endpoint=ep, transport_properties=props,
                                 security_parameters=taps.SecurityParameters.disabled())
        pre.multicast_interface_address = host
        if framer is not None:
            pre.add_framer(framer)
        listener = await pre.listen(timeout=2)
        stack.push_async_callback(listener.stop)
        slow, fast = [stack.enter_context(socket.socket(family, socket.SOCK_DGRAM)) for _ in range(2)]
        for peer in (slow, fast):
            peer.bind((host, 0))
            if ipv6:
                peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
                peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
                peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 0)
            else:
                peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(host))
                peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
                peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 0)
        yield listener, slow, fast, addr, stack


@pytest.mark.asyncio
async def test_native_multicast_delivery_cap_is_per_source_and_preserves_a_burst(monkeypatch):
    monkeypatch.setattr(UdpTransport, "RECEIVE_QUEUE_DATAGRAMS", 2)
    async with multicast_receiver(8) as (listener, slow, fast, addr, stack):
        for payload in (b"a", b"b", b"c"):
            slow.sendto(payload, addr)
        c1 = await listener.accept(timeout=2)
        stack.callback(c1.abort)
        await until(lambda: c1.get_property("udpReceiveQueueDrops") == 1)
        assert c1.get_property("propertySupport")["connection"]["maxRecvRate"] == "enforced"
        assert c1.get_property("propertyEffects")["maxRecvRate"] == "applied:delivery-window"
        clock = asyncio.get_running_loop().time
        start = clock()
        assert (await c1.receive(timeout=1)).data == b"a"
        with pytest.raises(asyncio.TimeoutError):
            await c1.receive(timeout=0.04)

        fast.sendto(b"f", addr)
        c2 = await listener.accept(timeout=0.5)
        stack.callback(c2.abort)
        assert (await c2.receive(timeout=0.5)).data == b"f"
        assert c2.get_property("udpReceiveQueueDrops") == 0
        assert c2.remote_endpoint.port == fast.getsockname()[1] != c1.remote_endpoint.port
        assert (await c1.receive(timeout=2)).data == b"b"
        assert clock() - start >= 0.99

        slow.sendto(b"d", addr)
        pending = asyncio.create_task(c1.receive(timeout=2))
        await until(lambda: c1.transports[0].waiters and c1.transports[0]._queued_receive_bytes == 1)
        c1.default_property("maxRecvRate")
        assert (await asyncio.wait_for(pending, 0.4)).data == b"d"
        assert c1.connection_group is c2.connection_group
        assert c2.get_property("maxRecvRate") == "Unlimited"


@pytest.mark.asyncio
async def test_framed_multicast_source_order_pacing_cancellation_and_isolation(monkeypatch):
    entered, resume = asyncio.Event(), asyncio.Event()

    class Envelope(taps.Framer):
        async def handle_received_data(self, connection):
            wire, ctx, eom = self.parse(connection)
            assert len(wire) == 2 and wire.startswith(b":") and eom
            if wire == b":a":
                entered.set()
                await resume.wait()
            self.advance_receive_cursor(connection, len(wire))
            self.deliver(connection, ctx, wire[1:])

    monkeypatch.setattr(UdpTransport, "RECEIVE_QUEUE_DATAGRAMS", 2)
    async with multicast_receiver(16, Envelope()) as (listener, slow, fast, addr, stack):
        for data in (b":a", b":b", b":c"):
            slow.sendto(data, addr)
        c1 = await listener.accept(timeout=1)
        stack.callback(c1.abort)
        await asyncio.wait_for(entered.wait(), 1)
        await until(lambda: c1.get_property("udpReceiveQueueDrops") == 1)
        fast.sendto(b":f", addr)
        c2 = await listener.accept(timeout=0.5)
        stack.callback(c2.abort)
        assert c2.remote_endpoint.port == fast.getsockname()[1] != c1.remote_endpoint.port
        assert (await c2.receive(timeout=0.5)).data == b"f"
        assert c2.get_property("udpReceiveQueueDrops") == 0
        support = c1.get_property("propertySupport")["connection"]
        assert support["maxRecvRate"] == "enforced" and support["maxSendRate"] == "unsupported-multicast"
        with pytest.raises(NotImplementedError, match="multicast UDP"):
            c1.set_property("maxSendRate", 8)

        resume.set()
        clock = asyncio.get_running_loop().time
        start = clock()
        assert [(await c1.receive(timeout=0.5)).data for _ in range(2)] == [b"a", b"b"]
        slow.sendto(b":d", addr)
        pending = asyncio.create_task(c1.receive())
        await until(lambda: c1.transports[0].waiters and c1.transports[0]._decoded_bytes == 1)
        c1.set_property("maxRecvRate", 24)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        assert (await c1.receive(timeout=0.5)).data == b"d"
        assert c1.connection_group is c2.connection_group
        assert c2.get_property("maxRecvRate") == 24
        slow.sendto(b":e", addr)
        with pytest.raises(asyncio.TimeoutError):
            await c1.receive(timeout=0.05)
        assert (await c1.receive(timeout=2)).data == b"e"
        assert clock() - start >= 0.99


@pytest.mark.asyncio
async def test_framed_multicast_listener_stop_reaps_unaccepted_source():
    entered, stopped = asyncio.Event(), asyncio.Event()

    class Pending(taps.Framer):
        async def start(self, connection):
            entered.set()
            await asyncio.Event().wait()

        async def stop(self, connection):
            stopped.set()

    async with multicast_receiver(8, Pending()) as (listener, slow, _, addr, _stack):
        slow.sendto(b"pending", addr)
        await asyncio.wait_for(entered.wait(), 1)
        with pytest.raises(asyncio.TimeoutError):
            await listener.accept(timeout=0.05)
        await asyncio.wait_for(listener.stop(), 0.5)
        assert stopped.is_set()
        await until(lambda: not listener.active_ports and not listener._multicast_source_opens)
