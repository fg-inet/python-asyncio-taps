"""RFC 9622 section 8.1.8: whole UDP payloads in rolling one-second windows."""
import asyncio
import errno
import socket
from contextlib import AsyncExitStack, asynccontextmanager
from unittest.mock import Mock

import pytest

import pytaps as taps
from pytaps.rate_limit import PayloadRateWindow


def test_datagram_admission_uses_whole_payload_and_rolling_time():
    window = PayloadRateWindow()
    window.configure(8000)
    assert window.whole_payload_delay(0.75, 600) == 0
    window.record(0.75, 600)
    assert window.whole_payload_delay(0.875, 400) == 0
    window.record(0.875, 400)
    assert window.whole_payload_delay(1.74, 600) == pytest.approx(0.01)
    assert window.whole_payload_delay(1.75, 600) == 0
    # Releasing only the first bin isn't enough for this payload.
    assert window.whole_payload_delay(1.75, 900) == pytest.approx(0.13)
    assert window.whole_payload_delay(1.88, 900) == 0
    with pytest.raises(ValueError, match="maxSendRate"):
        window.whole_payload_delay(2, 1001)
    window.configure(7)
    assert window.whole_payload_delay(2, 0) == 0
    with pytest.raises(ValueError, match="maxSendRate"):
        window.whole_payload_delay(2, 1)


class Peer(asyncio.DatagramProtocol):
    def __init__(self):
        self.packets = asyncio.Queue()

    def datagram_received(self, data, addr):
        self.packets.put_nowait((asyncio.get_running_loop().time(), data))

    async def receive(self, timeout=3):
        return await asyncio.wait_for(self.packets.get(), timeout)


@asynccontextmanager
async def paced(rate, *, listen=False, host="::1", multicast=False, framer=None):
    loop = asyncio.get_running_loop()
    async with AsyncExitStack() as stack:
        if multicast:
            pytest.importorskip("mctx_core")
            host, group = "127.0.0.1", "239.255.42.18"
            rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                rx.bind(("", 0))
                rx.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                              socket.inet_aton(group) + socket.inet_aton(host))
                sock, peer = await loop.create_datagram_endpoint(Peer, sock=rx)
            except BaseException:
                rx.close()
                raise
        else:
            sock, peer = await loop.create_datagram_endpoint(Peer, local_addr=(host, 0))
        stack.callback(sock.close)
        props = taps.TransportProperties().unreliable_datagram()
        if host == "127.0.0.1":
            props.allow_unchecked_receive()
        props.set_property("maxSendRate", rate)
        config = dict(transport_properties=props, security_parameters=taps.SecurityParameters.disabled())
        if multicast:
            props.set_property("direction", "Unidirectional Send")
            ep = taps.RemoteEndpoint().with_multicast_group_ip(group).with_port(sock.get_extra_info("sockname")[1])
            pre = taps.Preconnection(remote_endpoint=ep.with_protocol("udp").with_hop_limit(0),
                                     local_endpoint=taps.LocalEndpoint().with_address(host), **config)
            pre.multicast_interface_address = host
            if framer is not None:
                pre.add_framer(framer)
            conn = await pre.initiate(timeout=3)
        elif listen:
            ep = taps.LocalEndpoint().with_address(host).with_port(0).with_protocol("udp")
            listener = await taps.Preconnection(local_endpoint=ep, **config).listen(timeout=3)
            stack.push_async_callback(listener.stop)
            sock.sendto(b"open", (host, listener.local_endpoint.port))
            conn = await listener.accept(timeout=2)
        else:
            ep = taps.RemoteEndpoint().with_address(host).with_port(sock.get_extra_info("sockname")[1])
            conn = await taps.Preconnection(remote_endpoint=ep.with_protocol("udp"), **config).initiate(timeout=3)
        stack.callback(conn.abort)
        yield conn, peer


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", [{}, {"listen": True, "host": "127.0.0.1"}, {"multicast": True}],
                         ids=["initiator", "listener-peer", "multicast"])
async def test_two_600_byte_datagrams_are_paced_at_peer(endpoint):
    async with paced(8000, **endpoint) as (conn, peer):
        assert conn.get_property("propertySupport")["connection"]["maxSendRate"] == "enforced"
        assert conn.get_property("propertyEffects")["maxSendRate"] == "applied:datagram-window"
        await conn.send(b"a" * 600)
        ctx = taps.MessageContext()
        await conn.send_batch([(b"b" * 200, ctx, False), (b"c" * 400, ctx, True)])
        closing = conn.close()
        first, a = await peer.receive()
        second, bc = await peer.receive()
        assert a == b"a" * 600 and bc == b"b" * 200 + b"c" * 400
        assert second - first >= 0.97  # allow event-loop delivery jitter; exact boundary tested above
        await asyncio.wait_for(closing, 2)
        assert sum(e["name"] == "sent" for e in conn.get_event_history()) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("multicast", [False, True])
async def test_oversized_or_failed_datagram_leaves_budget_for_the_next_send(monkeypatch, multicast):
    async with paced(8000, multicast=multicast) as (conn, peer):
        errors = asyncio.Queue()

        async def failed(ctx, error, _):
            errors.put_nowait((ctx.message_id, error))

        conn.on_send_error(failed)
        ctx = taps.MessageContext()
        await conn.send(b"x" * 600, ctx, False)
        await conn.send(b"y" * 401, ctx)
        for _ in range(2):
            msg_id, error = await asyncio.wait_for(errors.get(), 0.5)
            assert msg_id == ctx.message_id and "maxSendRate" in str(error)
        with monkeypatch.context() as patch:
            def rejected(*args, **kwargs):
                raise OSError(errno.EMSGSIZE, "too large for path")
            if multicast:
                patch.setattr(conn.transports[0], "publication", Mock(send=rejected))
            else:
                patch.setattr("pytaps.transports.send_with_controls", rejected)
            await conn.send(bytes(1000))
            assert (await asyncio.wait_for(errors.get(), 0.5))[1].errno == errno.EMSGSIZE
        await conn.send(b"z" * 1000)
        assert (await peer.receive(0.5))[1] == b"z" * 1000


@pytest.mark.asyncio
@pytest.mark.parametrize("partial", [False, True])
@pytest.mark.parametrize("multicast", [False, True])
async def test_expiry_drops_the_entire_waiting_datagram(partial, multicast):
    async with paced(8000, multicast=multicast) as (conn, peer):
        expired = asyncio.Queue()

        async def on_expired(ctx, _):
            expired.put_nowait(ctx.message_id)

        conn.on_expired(on_expired)
        await conn.send(b"x" * 600)
        assert (await peer.receive())[1] == b"x" * 600
        ctx = taps.MessageContext(lifetime=0.1)
        if partial:
            await conn.send(b"y" * 300, ctx, False)
        await conn.send(b"z" * (300 if partial else 600), ctx)
        await conn.send(b"still fits")
        assert (await peer.receive(0.5))[1] == b"still fits"
        for _ in range(2 if partial else 1):
            assert await asyncio.wait_for(expired.get(), 0.5) == ctx.message_id
        await conn.send(b"f" * 1000)
        assert (await peer.receive())[1] == b"f" * 1000
        assert expired.empty() and peer.packets.empty()


@pytest.mark.asyncio
async def test_sub_octet_rate_admits_only_empty_datagrams_until_rate_changes():
    async with paced(7) as (conn, peer):
        await conn.send(b"x")
        await conn.send(b"")
        assert (await peer.receive(0.5))[1] == b""
        assert [e["name"] for e in conn.get_event_history() if e["name"] in {"sent", "send_error"}] == [
            "send_error", "sent",
        ]
        conn.set_property("maxSendRate", 8)
        await conn.send(b"y")
        assert (await peer.receive(0.5))[1] == b"y"


@pytest.mark.asyncio
@pytest.mark.parametrize("multicast", [False, True])
async def test_live_rate_changes_wake_waiters_without_resetting_history(multicast):
    async with paced(80, multicast=multicast) as (conn, peer):
        await conn.send(b"0123456789")
        assert (await peer.receive())[1] == b"0123456789"
        await conn.send(b"waiting")
        with pytest.raises(asyncio.TimeoutError):
            await peer.receive(0.04)
        conn.set_property("maxSendRate", 8)
        await asyncio.wait_for(asyncio.shield(conn._send_drain_waiter), 0.5)
        assert conn.get_event_history()[-1]["name"] == "send_error"
        await conn.send(b"1")
        with pytest.raises(asyncio.TimeoutError):
            await peer.receive(0.04)
        conn.set_property("maxSendRate", "Unlimited")
        assert (await peer.receive(0.5))[1] == b"1"


@pytest.mark.asyncio
async def test_peers_on_one_listener_do_not_share_a_rate_budget():
    loop = asyncio.get_running_loop()
    props = taps.TransportProperties().unreliable_datagram().set_property("maxSendRate", 8)
    local = taps.LocalEndpoint().with_address("::1").with_port(0).with_protocol("udp")
    pre = taps.Preconnection(local_endpoint=local, transport_properties=props,
                             security_parameters=taps.SecurityParameters.disabled())
    async with AsyncExitStack() as stack:
        listener = await pre.listen(timeout=2)
        stack.push_async_callback(listener.stop)
        conns, peers = [], []
        for _ in range(2):
            sock, peer = await loop.create_datagram_endpoint(Peer, local_addr=("::1", 0))
            stack.callback(sock.close)
            sock.sendto(b"open", ("::1", listener.local_endpoint.port))
            conn = await listener.accept(timeout=2)
            stack.callback(conn.abort)
            conns.append(conn)
            peers.append(peer)
        # Entangle the setting, but neither the group nor the shared socket owns the window.
        conns[0].connection_group.add_connection(conns[1])
        for conn in conns:
            await conn.send(b"a")
            await conn.send(b"b")
        for peer in peers:
            assert (await peer.receive(0.4))[1] == b"a"
        conns[1].set_property("maxSendRate", 16)
        for peer in peers:
            assert (await peer.receive(0.4))[1] == b"b"


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", [{}, {"listen": True}, {"multicast": True}],
                         ids=["initiator", "listener-peer", "multicast"])
async def test_abort_reaps_rate_wait_before_socket_can_send_again(endpoint):
    async with paced(8, **endpoint) as (conn, peer):
        await conn.send(b"a")
        assert (await peer.receive())[1] == b"a"
        await conn.send(b"b")
        with pytest.raises(asyncio.TimeoutError):
            await peer.receive(0.04)
        tasks = list(conn.transports[0]._send_tasks)
        assert tasks
        conn.abort()
        await asyncio.wait_for(asyncio.gather(*tasks), 0.5)
        assert [e["name"] for e in conn.get_event_history() if e["name"] in {"sent", "send_error"}] == [
            "sent", "send_error",
        ]
        assert peer.packets.empty()
        if endpoint.get("multicast"):
            # Keep the independent receiver open past the original budget wakeup.
            with pytest.raises(asyncio.TimeoutError):
                await peer.receive(1.05)


class MulticastEnvelope(taps.Framer):
    async def new_sent_message(self, connection, data, context, end_of_message):
        return b"header:" + data


@pytest.mark.asyncio
async def test_framed_multicast_publisher_counts_payload_and_checks_wire_size():
    class Resize(MulticastEnvelope):
        async def new_sent_message(self, connection, data, context, end_of_message):
            if data == b"expand":
                return bytes(65508)
            if len(data) == 70000:
                return b"compressed"
            return await super().new_sent_message(connection, data, context, end_of_message)

    async with paced(8000, multicast=True, framer=Resize()) as (conn, peer):
        support = conn.get_property("propertySupport")["connection"]
        assert support["maxSendRate"] == "enforced"
        assert support["maxRecvRate"] == "unsupported-multicast"
        with pytest.raises(NotImplementedError, match="multicast UDP"):
            conn.set_property("maxRecvRate", 8)
        errors = asyncio.Queue()

        async def failed(ctx, error, _):
            errors.put_nowait(str(error))

        conn.on_send_error(failed)
        await conn.send(b"expand")
        assert "sendMsgMaxLen" in await asyncio.wait_for(errors.get(), 0.5)
        a, b, c = [ch * 500 for ch in (b"a", b"b", b"c")]
        ctx = taps.MessageContext()
        await conn.send_batch([a, (b[:100], ctx, False), (b[100:], ctx), c])
        first, payload = await peer.receive(0.5)
        assert payload == b"header:" + a
        assert (await peer.receive(0.5))[1] == b"header:" + b
        last, payload = await peer.receive(2)
        assert payload == b"header:" + c and last - first >= 0.97
        await conn.send(bytes(70000))
        assert "maxSendRate" in await asyncio.wait_for(errors.get(), 0.5)
        conn.set_property("maxSendRate", 8 * 71000)
        await conn.send(bytes(70000))
        assert (await peer.receive(0.5))[1] == b"compressed"


@pytest.mark.asyncio
@pytest.mark.parametrize("framed", [False, True])
async def test_stalled_multicast_publication_rechecks_live_cap_and_expiry(monkeypatch, framed):
    prefix = b"header:" if framed else b""
    async with paced("Unlimited", multicast=True, framer=MulticastEnvelope() if framed else None) as (conn, peer):
        publication = conn.transports[0].publication
        blocked = set()
        all_blocked = asyncio.Event()
        writable = False

        def send(data):
            if not writable:
                blocked.add(data[len(prefix):len(prefix) + 1])
                if {b"a", b"b", b"x"} <= blocked:
                    all_blocked.set()
                raise BlockingIOError(errno.EWOULDBLOCK, "publication busy")
            return publication.send(data)

        monkeypatch.setattr(conn.transports[0], "publication", Mock(wraps=publication, send=send))
        await conn.send(b"expire", taps.MessageContext(lifetime=0.1))
        await asyncio.wait_for(asyncio.shield(conn._send_drain_waiter), 0.5)
        assert b"e" in blocked and conn.get_event_history()[-1]["name"] == "expired"
        for data in (b"a" * 600, b"b" * 600, b"x" * 1001):
            await conn.send(data)
        await asyncio.wait_for(all_blocked.wait(), 0.5)
        conn.set_property("maxSendRate", 8000)
        writable = True
        first, a = await peer.receive(0.5)
        second, b = await peer.receive(2)
        assert {a, b} == {prefix + b"a" * 600, prefix + b"b" * 600}
        assert second - first >= 0.97
        await asyncio.wait_for(asyncio.shield(conn._send_drain_waiter), 0.5)
        assert [e["name"] for e in conn.get_event_history() if e["name"] in {"sent", "expired", "send_error"}] == [
            "expired", "sent", "sent", "send_error",
        ]
        assert peer.packets.empty()
