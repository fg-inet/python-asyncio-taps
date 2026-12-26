import asyncio
import errno
import os
import socket
import struct
import sys
from contextlib import AsyncExitStack

import pytest

import pytaps as taps
import pytaps.udp as udp
from loopback_capture import capture_loopback
from test_quic_integration import (
    _bootstrap_quic_ticket, _connect_quic_stream, _delivery_peer, _quic_properties,
    _quic_security, _start_quic_listener, _stop_and_drain_listener, _wait_for_path, _wait_until,
)


class PacketHeaders:
    """Check actual IP headers, including QUIC control packets and ACKs."""

    def __init__(self, capture, host):
        self.reader = capture.stdout
        self.version = 6 if ":" in host else 4
        self.link_size = None

    async def until_payload(self, source, destination, minimum, maximum):
        # tcpdump writes native-endian pcap. Only the first 96 bytes of
        # each packet are needed, independent of encrypted frame contents.
        if self.link_size is None:
            magic, link = struct.unpack("=I16xI", await self.reader.readexactly(24))
            assert magic in (0xA1B2C3D4, 0xA1B23C4D)
            self.link_size = {0: 4, 1: 14}[link]  # Darwin NULL / Linux Ethernet
        while True:
            size, = struct.unpack("=8xI4x", await self.reader.readexactly(16))
            assert size <= 96
            ip = (await self.reader.readexactly(size))[self.link_size:]
            assert ip[0] >> 4 == self.version
            if self.version == 4:
                total, flags = struct.unpack_from("!H2xH", ip, 2)
                assert flags == 0x4000, "expected DF, no more fragments and offset zero"
                offset = (ip[0] & 15) * 4
            else:
                assert ip[6] == socket.IPPROTO_UDP, "unexpected IPv6 extension or Fragment header"
                offset = 40
                total = offset + int.from_bytes(ip[4:6], "big")
            src, dst, length = struct.unpack_from("!HHH", ip, offset)
            assert total == offset + length
            assert length - 8 <= maximum
            if (src, dst) == (source, destination) and length - 8 >= minimum:
                return length - 8


async def mixed_group(stack, host, *, bind=False):
    pytest.importorskip("aioquic")
    listener = await taps.Preconnection(
        local_endpoint=taps.LocalEndpoint().with_address(host).with_port(0).with_protocol("quic"),
        transport_properties=_quic_properties().set_property("connCapacityProfile", "Capacity-Seeking"),
        security_parameters=_quic_security(server=True),
    ).listen(timeout=3)
    stack.push_async_callback(_stop_and_drain_listener, listener)
    port = listener.quic_association.bound_port()
    first = await taps.Preconnection(
        local_endpoint=taps.LocalEndpoint().with_address(host) if bind else None,
        remote_endpoint=taps.RemoteEndpoint().with_address(host).with_port(port).with_protocol("quic"),
        transport_properties=_quic_properties(multipath="Active"),
        security_parameters=_quic_security(server=False),
    ).initiate(timeout=3)
    stack.push_async_callback(first.quic_association.abort_association, "fragmentation test cleanup")
    clients = [first, await first.clone(), await first.clone(connection_properties={
        "_pytaps.quicTransportMode": "Datagram",
    })]
    servers = []
    for member in clients:
        await member.send(b"open")
        accepted = await listener.accept(timeout=3)
        assert (await accepted.receive(min_incomplete_length=4, timeout=3)).data == b"open"
        servers.append(accepted)
    for group in clients, servers:
        assert all(m.quic_association is group[0].quic_association for m in group)
    return clients, servers, port


async def failed_send(conn, data, **options):
    errors = asyncio.Queue()

    async def failed(context, reason, connection):
        errors.put_nowait((context.message_id, reason, connection))

    conn.on_send_error(failed)
    message_id = await conn.send(data, taps.MessageContext(**options))
    failed_id, reason, connection = await asyncio.wait_for(errors.get(), 3)
    assert failed_id == message_id and connection is conn
    assert conn.get_property("canSend") and errors.empty()
    return reason


async def transfer(sender, receiver, data, **options):
    await sender.send(data, taps.MessageContext(**options))
    received = await receiver.receive(min_incomplete_length=len(data), timeout=3)
    assert received.data == data


async def check_budget(group, expected):
    await _wait_until(lambda: group[0].quic_association.max_udp_payload == expected)
    for member in group:
        assert member.get_property("quicAssociation")["maxUdpPayloadSize"] == expected
    channel = group[2]
    limit = channel.get_property("singularTransmissionMsgMaxLen")
    assert 0 < limit == channel.get_property("sendMsgMaxLen") < expected
    if expected > 1200:
        assert limit > 1200
    return limit


@pytest.mark.asyncio
@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
@pytest.mark.parametrize("wire", [False, True], ids=["socket", "capture"])
async def test_quic_fragmentation_and_handover(host, wire):
    async with AsyncExitStack() as stack:
        clients, servers, port = await mixed_group(stack, host)
        headers = None
        mtu = None
        if wire:
            capture = await stack.enter_async_context(capture_loopback(
                "udp", port, "--immediate-mode", "-s", "96", "-U", "-w", "-", host=host, bidirectional=True,
            ))
            headers = PacketHeaders(capture, host)
            if os.environ.get("PYTAPS_QUIC_TEST_MTU"):
                import fcntl
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    request = fcntl.ioctl(probe, 0x8921, struct.pack("16s24x", b"lo"))
                mtu = struct.unpack_from("i", request, 16)[0]
                assert mtu == int(os.environ["PYTAPS_QUIC_TEST_MTU"])

        association = clients[0].quic_association
        original = association.current_path["local"][1]
        for migrated in False, True:
            if migrated:
                path = await clients[1].migrate_path(taps.LocalEndpoint().with_address(host).with_port(0), timeout=3)
                assert path["local"][1] != original
                await _wait_for_path(servers[0], remote_port=path["local"][1])
            local = association.current_path["local"][1]
            for senders, peers, src, dst in [(clients, servers, local, port), (servers, clients, port, local)]:
                first, clone, channel = senders
                sock = first.quic_association.protocol._transport.get_extra_info("socket")
                if host == "::1":
                    assert sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_DONTFRAG) == 1
                    if sys.platform == "linux":
                        assert sock.getsockopt(socket.IPPROTO_IPV6, 23) == 2  # IPV6_PMTUDISC_DO
                elif sys.platform == "linux":
                    assert sock.getsockopt(socket.IPPROTO_IP, 10) == 2  # IP_PMTUDISC_DO
                elif sys.platform == "darwin":
                    assert sock.getsockopt(socket.IPPROTO_IP, 28) == 1  # IP_DONTFRAG
                if mtu is not None:
                    # Check the kernel independently of PyTAPS' smaller application
                    # limit. A duplicate shares the live socket and its DF policy.
                    overhead = 48 if host == "::1" else 28
                    with sock.dup() as probe, pytest.raises(OSError) as exc:
                        probe.sendto(bytes(mtu - overhead + 1), (host, dst))
                    assert exc.value.errno == errno.EMSGSIZE
                for member in senders:
                    assert member.get_property("currentPath")["local"][1] == src
                    assert member.get_property("propertySupport")["message"]["noFragmentation"] == "enforced"
                assert clone.get_property("propertySupport")["message"]["noSegmentation"] == "unsupported-for-stream"
                assert channel.get_property("propertySupport")["message"]["noSegmentation"] == "enforced"
                budget = 1452 if association.path_mtu_discovery and mtu != 1280 else 1200
                limit = await check_budget(senders, budget)
                for option in "no_fragmentation", "no_segmentation":
                    reason = await failed_send(channel, bytes(limit + 1), **{option: True})
                    assert "sendMsgMaxLen" in str(reason)
                    await transfer(channel, peers[2], b"d" * limit, **{option: True})
                    if headers:
                        await asyncio.wait_for(headers.until_payload(src, dst, limit, budget), 4)
                assert isinstance(await failed_send(clone, b"cannot split", no_segmentation=True), NotImplementedError)
                for stream, peer in zip((first, clone), peers):
                    await transfer(stream, peer, b"s" * 4096, no_fragmentation=True)
                    if headers:
                        for _ in range(3):
                            await asyncio.wait_for(headers.until_payload(src, dst, 1000, budget), 4)


@pytest.mark.asyncio
async def test_quic_unsupported_fragmentation_is_message_local(monkeypatch):
    def unsupported(family):
        raise NotImplementedError

    monkeypatch.setattr(udp, "_df_option", unsupported)
    async with AsyncExitStack() as stack:
        clients, servers, _ = await mixed_group(stack, "127.0.0.1")
        for group in clients, servers:
            await check_budget(group, 1200)
            assert not group[0].get_property("quicAssociation")["pathMtuDiscovery"]
        for sender, peer in zip(clients, servers):
            assert sender.get_property("propertySupport")["message"]["noFragmentation"] == "unsupported"
            error = await failed_send(sender, b"protected", no_fragmentation=True)
            assert isinstance(error, NotImplementedError)
            await transfer(sender, peer, b"ordinary")
        assert isinstance(await failed_send(clients[2], b"one", no_segmentation=True), NotImplementedError)
        await transfer(clients[2], servers[2], b"recovered")


@pytest.mark.asyncio
async def test_quic_migration_cannot_drop_df(monkeypatch):
    async with AsyncExitStack() as stack:
        clients, servers, _ = await mixed_group(stack, "127.0.0.1")
        before = clients[0].get_property("currentPath")
        monkeypatch.setattr("pytaps.transports.prevent_fragmentation", lambda sock: "unsupported")
        with pytest.raises(NotImplementedError, match="fragmentation protection"):
            await clients[0].migrate_path(taps.LocalEndpoint().with_address("127.0.0.1").with_port(0), timeout=3)
        for sender, peer in zip(clients, servers):
            assert sender.get_property("currentPath") == before
            await transfer(sender, peer, b"original", no_fragmentation=True)


@pytest.mark.asyncio
async def test_quic_unsegmentable_stream_is_not_sent_as_early_data():
    pytest.importorskip("aioquic")
    async with AsyncExitStack() as stack:
        listener = await _start_quic_listener()
        stack.push_async_callback(_stop_and_drain_listener, listener)
        context = taps.ConnectionContext()
        await _bootstrap_quic_ticket(listener, context)
        client = await _connect_quic_stream(
            listener, connection_context=context, initiate_with_send=b"invalid",
            message_context=taps.MessageContext(no_segmentation=True, safely_replayable=True),
        )
        stack.push_async_callback(client.quic_association.abort_association, "fragmentation test cleanup")
        assert client.quic_association.session_resumed and not client.quic_association.early_data_attempted
        await client.send(b"valid")
        peer = await listener.accept(timeout=3)
        assert (await peer.receive(min_incomplete_length=5, timeout=3)).data == b"valid"
        assert [event["name"] for event in client.get_event_history()].count("send_error") == 1


@pytest.mark.asyncio
async def test_quic_datagram_rechecks_limit_after_rate_wait(monkeypatch):
    async with _delivery_peer(datagrams=True) as (first, peer, _, _, _):
        channel = await first.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        channel.set_property("maxSendRate", 8000)
        await channel.send(bytes(800))
        await asyncio.wait_for(peer.datagrams.get(), 2)
        waiting = asyncio.Event()
        transport = channel.transports[0]
        original_delay = transport._datagram_send_delay

        def observe_delay(size):
            delay = original_delay(size)
            if delay:
                waiting.set()
            return delay

        monkeypatch.setattr(transport, "_datagram_send_delay", observe_delay)
        pending = asyncio.create_task(failed_send(channel, bytes(500), no_segmentation=True))
        await asyncio.wait_for(waiting.wait(), 2)
        assert not pending.done()
        quic = first.quic_association.protocol._quic
        monkeypatch.setattr(quic, "_remote_max_datagram_frame_size", 400)
        channel.default_property("maxSendRate")
        assert "negotiated QUIC DATAGRAM" in str(await pending)
        await channel.send(b"next", taps.MessageContext(no_segmentation=True))
        assert (await asyncio.wait_for(peer.datagrams.get(), 2))[1] == b"next"
