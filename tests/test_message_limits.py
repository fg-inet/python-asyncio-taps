"""Directional message size limits (RFC 9622 Sections 8.1.11.4-6)."""
import asyncio
import socket
from contextlib import AsyncExitStack, asynccontextmanager

import pytest

import pytaps as taps
import pytaps.transports as transports
from pytaps.udp import udp_payload_limit
from test_framed_udp_rates import packet, setup as framed_udp_pair, wire
from test_quic_integration import (
    _connect_quic_stream, _delivery_peer, _quic_properties, _start_quic_listener,
    _stop_and_drain_listener, _wait_for_path, _wait_until,
)
from test_udp_fragmentation import submit, udp_pair


DATAGRAM = {"_pytaps.quicTransportMode": "Datagram"}


def assert_limits(connection, send, receive, singular=None):
    props = connection.get_properties()["readOnly"]
    assert props["canSend"] is (send > 0)
    assert props["canReceive"] is (receive > 0)
    assert props["sendMsgMaxLen"] == send
    assert props["recvMsgMaxLen"] == receive
    assert props["singularTransmissionMsgMaxLen"] == (send if singular is None else singular)


async def rejected(connection, payload):
    errors = asyncio.Queue()

    async def failed(context, reason, member):
        errors.put_nowait((context.message_id, reason, member))

    connection.on_send_error(failed)
    message_id = await connection.send(payload)
    failed_id, error, member = await asyncio.wait_for(errors.get(), 3)
    assert (failed_id, member) == (message_id, connection)
    return str(error)


@asynccontextmanager
async def asymmetric_peers(monkeypatch, *, client_limit, server_limit):
    pytest.importorskip("aioquic")
    async with AsyncExitStack() as stack:
        # Configure each endpoint before its handshake, not the negotiated state.
        monkeypatch.setattr(transports, "QUIC_DATAGRAM_FRAME_SIZE", server_limit)
        listener = await _start_quic_listener()
        stack.push_async_callback(_stop_and_drain_listener, listener)
        monkeypatch.setattr(transports, "QUIC_DATAGRAM_FRAME_SIZE", client_limit)
        client = await _connect_quic_stream(listener, transport_properties=_quic_properties(multipath="Active"))
        stack.push_async_callback(client.quic_association.abort_association, "limit test cleanup")
        await client.send(b"anchor")
        server = await listener.accept(timeout=3)
        assert (await server.receive(min_incomplete_length=6, timeout=3)).data == b"anchor"
        yield listener, client, server


@pytest.mark.asyncio
async def test_quic_asymmetric_limits_survive_handover_and_final(monkeypatch):
    async with asymmetric_peers(monkeypatch, client_limit=700, server_limit=100) as (listener, first, peer):
        client = await first.clone(connection_properties=DATAGRAM)
        await client.send(b"open")
        server = await listener.accept(timeout=3)
        assert (await server.receive(timeout=3)).data == b"open"
        for migrate in False, True:
            if migrate:
                previous = first.get_property("currentPath")
                path = await first.migrate_path(taps.LocalEndpoint().with_address("127.0.0.1").with_port(0), timeout=3)
                assert path["local"] != previous["local"]
                await _wait_for_path(peer, remote_port=path["local"][1])
                assert client.get_property("currentPath") == path
                assert server.get_property("currentPath") == peer.get_property("currentPath")
            # aioquic writes a type and two-byte length. An incoming frame
            # at the end of a packet may omit the length (RFC 9221 Section 4).
            assert_limits(client, 97, 699)
            assert_limits(server, 697, 99)
            for sender, receiver, limit in [(client, server, 97), (server, client, 697)]:
                assert "sendMsgMaxLen" in await rejected(sender, bytes(limit + 1))
                await sender.send(b"d" * limit)
                assert (await receiver.receive(timeout=3)).data == b"d" * limit

        await client.send(b"last", taps.MessageContext(final=True))
        assert (await server.receive(timeout=3)).data == b"last"
        assert_limits(client, 0, 699)
        assert_limits(server, 697, 99)  # DATAGRAM carries no FIN.
        await server.send(b"reply" * 100)
        assert (await client.receive(timeout=3)).data == b"reply" * 100
        await client.close()
        assert_limits(client, 0, 0)
        await first.send(b"stream")
        assert (await peer.receive(min_incomplete_length=6, timeout=3)).data == b"stream"


@pytest.mark.asyncio
@pytest.mark.parametrize("disabled", [0, None], ids=["zero", "absent"])
async def test_quic_one_way_datagram_negotiation(monkeypatch, disabled):
    async with asymmetric_peers(monkeypatch, client_limit=disabled, server_limit=65) as (listener, first, peer):
        with pytest.raises(RuntimeError, match="did not negotiate"):
            await peer.clone(connection_properties=DATAGRAM)
        assert peer.get_property("groupSize") == 1
        outgoing = await first.clone(connection_properties=DATAGRAM)
        assert_limits(outgoing, 63, 0)
        await outgoing.send(b"x" * 63)
        incoming = await listener.accept(timeout=3)
        assert_limits(incoming, 0, 64)
        assert (await incoming.receive(timeout=3)).data == b"x" * 63
        assert "does not support sending" in await rejected(incoming, b"wrong way")
        with pytest.raises(RuntimeError, match="cannot receive"):
            await outgoing.receive(timeout=1)
        await outgoing.send(b"next")
        assert (await incoming.receive(timeout=3)).data == b"next"
        await peer.send(b"still open")
        assert (await first.receive(min_incomplete_length=10, timeout=3)).data == b"still open"


@pytest.mark.asyncio
async def test_quic_receive_is_not_capped_by_our_outgoing_packet_size(monkeypatch):
    # Keep only our sender at the base size while the peer uses larger packets.
    pytest.importorskip("aioquic")
    monkeypatch.setattr(transports, "supports_mtu_discovery", lambda quic: False)
    async with _delivery_peer(datagrams=True, packet_size=1400) as (first, peer, *_):
        channel = await first.clone(connection_properties=DATAGRAM)
        payload = b"x" * 1300
        assert channel.get_property("sendMsgMaxLen") < len(payload) < channel.get_property("recvMsgMaxLen")
        # Newer aioquic probes the path before using the configured budget.
        await _wait_until(lambda: peer._quic._max_datagram_size >= 1350)
        peer._quic.send_datagram_frame(payload)
        peer.transmit()
        assert (await channel.receive(timeout=3)).data == payload
        assert "sendMsgMaxLen" in await rejected(channel, payload)


@pytest.mark.asyncio
async def test_quic_receive_limit_allows_a_lengthless_frame(monkeypatch):
    pytest.importorskip("aioquic")
    from aioquic.quic.packet import QuicFrameType

    # A stock aioquic peer always includes LEN. Exercise the other RFC 9221
    # encoding by writing one final frame directly into its packet builder.
    def without_length(builder, data, frame_type):
        buf = builder.start_frame(QuicFrameType.DATAGRAM, capacity=1 + len(data))
        buf.push_bytes(data)
        return True

    monkeypatch.setattr(transports, "QUIC_DATAGRAM_FRAME_SIZE", 512)
    async with _delivery_peer(datagrams=True) as (first, peer, *_):
        channel = await first.clone(connection_properties=DATAGRAM)
        assert channel.get_property("recvMsgMaxLen") == 511
        assert channel.get_property("sendMsgMaxLen") > 511
        monkeypatch.setattr(peer._quic, "_write_datagram_frame", without_length)
        # The public send helper budgets for WITH_LENGTH before calling the
        # encoder. Feed our lengthless encoder through the peer's frame queue.
        peer._quic._datagrams_pending.append(b"r" * 511)
        peer.transmit()
        assert (await channel.receive(timeout=3)).data == b"r" * 511
        await channel.send(b"s" * 800)
        assert (await asyncio.wait_for(peer.datagrams.get(), 3))[1] == b"s" * 800


@pytest.mark.asyncio
async def test_quic_receive_only_initiate_does_not_require_peer_receive_support():
    props = _quic_properties().unreliable_datagram()
    props.set_property("_pytaps.quicTransportMode", "Datagram")
    props.set_property("direction", "Unidirectional Receive")
    async with _delivery_peer(props, datagrams=False) as (channel, peer, *_):
        # IPv4 UDP maximum less flags, eight-byte CID, minimum packet number,
        # authentication tag and frame type.
        assert_limits(channel, 0, 65507 - (1 + 8 + 1 + 16 + 1))
        peer._quic.send_datagram_frame(b"incoming")
        peer.transmit()
        assert (await channel.receive(timeout=3)).data == b"incoming"


@pytest.mark.asyncio
@pytest.mark.parametrize("listen", [False, True], ids=["initiator", "listener"])
@pytest.mark.parametrize("family, maximum", [(socket.AF_INET, 65507), (socket.AF_INET6, 65527)])
async def test_udp_family_limits_and_final(listen, family, maximum):
    async with udp_pair(listen, family) as (conn, peer, sock, events):
        if listen:
            assert (await conn.receive(timeout=3)).data == b"open"
        singular = conn.get_property("singularTransmissionMsgMaxLen")
        assert 0 <= singular <= maximum
        assert_limits(conn, maximum, maximum, singular)
        kind, reason = await submit(conn, events, bytes(maximum + 1), 1)
        assert kind == "error" and "sendMsgMaxLen" in str(reason)
        # Let both sockets hold a full-size datagram even on Darwin.
        for endpoint in (peer, sock):
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * maximum)
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * maximum)
        payload = b"u" * maximum
        assert await submit(conn, events, payload, 2, final=True) == ("sent", None)
        data, address = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(peer, 65535), 3)
        assert data == payload
        assert_limits(conn, 0, maximum)
        peer.sendto(payload, address)
        assert (await conn.receive(timeout=3)).data == payload
        await conn.close()
        assert_limits(conn, 0, 0)


@pytest.mark.asyncio
async def test_ipv6_listener_checks_size_after_framing():
    async with framed_udp_pair(listen=True, rate=8 * 131072) as (conn, peer, _, listener, _stack):
        sock = listener.handler.transport.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 131072)
        limit = conn.get_property("sendMsgMaxLen")
        assert limit == 65527
        # The four-byte Framer header counts even though the input fits.
        assert "sendMsgMaxLen" in await rejected(conn, bytes(limit - 3))
        payload = bytes(limit - 4)
        await conn.send(payload)
        assert await packet(peer, timeout=3) == wire(payload)


@pytest.mark.asyncio
async def test_udp_ipv6_partial_send_above_ipv4_limit():
    async with udp_pair(family=socket.AF_INET6) as (conn, peer, sock, events):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 131072)
        ctx = taps.MessageContext()
        await conn.send(bytes(65507), ctx, end_of_message=False)
        await conn.send(bytes(20), ctx)
        for _ in range(2):
            assert await asyncio.wait_for(events.get(), 3) == ("sent", ctx.message_id, None)
        data = await asyncio.wait_for(asyncio.get_running_loop().sock_recv(peer, 65535), 3)
        assert len(data) == 65527


def test_mapped_ipv4_uses_ipv4_payload_ceiling():
    assert udp_payload_limit("::ffff:192.0.2.1", socket.AF_INET6) == 65507
