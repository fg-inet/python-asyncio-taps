"""RFC 9622 sections 9.1.3.9-10: TCP segmentation is not IP fragmentation."""
import asyncio
import os
import socket
import struct
import sys
from contextlib import AsyncExitStack

import pytest
from loopback_capture import capture_loopback
from test_tcp_metrics import tcp_pair
from test_tcp_send_rate import LengthFramer

import pytaps as taps
from pytaps.transports import _tcp_pmtu_option


async def exercise(sender, receiver, payload, *, protected):
    results = asyncio.Queue()
    expected = []

    async def sent(ctx, _):
        results.put_nowait((ctx.message_id, None))

    async def failed(ctx, error, _):
        results.put_nowait((ctx.message_id, error))

    sender.on_sent(sent)
    sender.on_send_error(failed)

    async def send(data, reject=None, **options):
        mid = await sender.send(data, taps.MessageContext(**options))
        observed, error = await asyncio.wait_for(results.get(), 3)
        assert observed == mid
        if reject:
            assert isinstance(error, NotImplementedError) and reject in str(error)
        else:
            assert error is None
            message = await receiver.receive(len(data), len(data), timeout=3)
            assert message.data == data
        expected.append(("send_error" if reject else "sent", mid))
        assert sender.get_property("canSend")

    # Even a short TCP write can be split. A rejected Final must not send FIN
    # or reserve the final Message ID. No rejected bytes may precede recovery.
    await send(b"x", "noSegmentation", no_segmentation=True, final=True)
    await send(payload, "noSegmentation", no_fragmentation=True, no_segmentation=True)
    await send(payload, None if protected else "noFragmentation", no_fragmentation=True, final=not protected)
    await send(b"recovered")

    support = sender.get_property("propertySupport")["message"]
    assert support["noSegmentation"] == "unsupported-for-stream"
    assert support["noFragmentation"] == ("enforced" if protected else "unsupported")
    assert results.empty()
    assert [(e["name"], e["details"]["message_id"]) for e in sender.get_event_history()
            if e["name"] in {"sent", "send_error", "expired"}] == expected


async def check_packets(reader, ports, version, mtu, minimum):
    # tcpdump's native-endian pcap, with GSO/TSO/GRO disabled in the namespace.
    magic, link = struct.unpack("=I16xI", await reader.readexactly(24))
    assert magic in (0xA1B2C3D4, 0xA1B23C4D) and link == 1
    lengths = {port: [] for port in ports}
    finished = set()
    while len(finished) != 2:
        size, = struct.unpack("=8xI4x", await reader.readexactly(16))
        assert 0 < size <= 128
        ip = (await reader.readexactly(size))[14:]
        assert ip[0] >> 4 == version
        if version == 4:
            total, flags = struct.unpack_from("!H2xH", ip, 2)
            assert flags == 0x4000, "missing IPv4 DF, MF set, or nonzero fragment offset"
            offset = (ip[0] & 15) * 4
        else:
            assert ip[6] == socket.IPPROTO_TCP, "IPv6 fragment or unexpected extension header"
            offset = 40
            total = offset + int.from_bytes(ip[4:6], "big")
        src, dst = struct.unpack_from("!HH", ip, offset)
        assert {src, dst} == set(ports)
        tcp_size = (ip[offset + 12] >> 4) * 4
        payload = total - offset - tcp_size
        assert 0 <= payload and total <= mtu
        if payload:
            lengths[src].append(payload)
        if ip[offset + 13] & 1:
            finished.add(src)

    for sizes in lengths.values():
        assert len(sizes) > 1 and sum(sizes) >= minimum
    return [len(sizes) for sizes in lengths.values()]


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp"])
@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
@pytest.mark.parametrize("framed", [False, True], ids=["raw", "framed"])
@pytest.mark.parametrize("wire", [False, True], ids=["socket", "capture"])
async def test_tcp_fragmentation_controls(protocol, host, framed, wire):
    mtu = int(os.environ.get("PYTAPS_TCP_TEST_MTU", "0"))
    if wire and not mtu:
        pytest.skip("requires a Linux namespace with known MTU and offloads disabled")
    version = 6 if ":" in host else 4
    protected = sys.platform == "linux"
    encoded = []

    class ObservedFramer(LengthFramer):
        async def new_sent_message(self, connection, data, context, end_of_message):
            encoded.append(data)
            return await super().new_sent_message(connection, data, context, end_of_message)

    async with AsyncExitStack() as stack:
        client, server = await stack.enter_async_context(tcp_pair(
            protocol, host=host, framer_factory=ObservedFramer if framed else None,
        ))
        ports = [conn.transports[0]._transport_socket().getsockname()[1] for conn in (client, server)]
        if wire:
            import fcntl
            with socket.socket() as probe:
                status = fcntl.ioctl(probe, 0x8921, struct.pack("16s24x", b"lo"))
            assert struct.unpack_from("i", status, 16)[0] == mtu
            capture = await stack.enter_async_context(capture_loopback(
                "tcp", ports[1], "--immediate-mode", "-s", "128", "-U", "-w", "-", host=host, bidirectional=True,
            ))
        payload = bytes(range(256)) * 32
        for sender, receiver in ((client, server), (server, client)):
            sock = sender.transports[0]._transport_socket()
            if protected:
                # Start with discovery explicitly disabled, not the kernel default.
                level, option = (socket.IPPROTO_IP, 10) if version == 4 else (socket.IPPROTO_IPV6, 23)
                sock.setsockopt(level, option, 0)
            await exercise(sender, receiver, payload, protected=protected)
            effect = sender.get_property("propertyEffects")["noFragmentation"]
            if protected:
                assert sock.getsockopt(level, option) == 2
                assert effect == ("applied:IP_MTU_DISCOVER" if version == 4 else "applied:IPV6_MTU_DISCOVER")
            else:
                assert effect == "unsupported"
        assert encoded == (([payload, b"recovered"] if protected else [b"recovered"]) * 2 if framed else [])
        if wire:
            await asyncio.wait_for(asyncio.gather(client.close(), server.close()), 5)
            counts = await asyncio.wait_for(check_packets(capture.stdout, ports, version, mtu, len(payload)), 5)
            print(f"TCP MTU: {protocol} IPv{version} mtu={mtu} framed={framed} data_segments={counts}")


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp"])
@pytest.mark.parametrize("failure", ["refused", "ignored"])
async def test_unavailable_tcp_option_does_not_send_or_close(monkeypatch, protocol, failure):
    async with tcp_pair(protocol) as (client, server):
        tx = client.transports[0]

        class OptionSocket:
            def getsockopt(self, level, option):
                return 0

            def setsockopt(self, level, option, value):
                if failure == "refused":
                    raise OSError("unavailable")

        tx._pmtu_option = (socket.IPPROTO_IP, 10, 2, "applied:IP_MTU_DISCOVER")
        with monkeypatch.context() as patch:
            patch.setattr(tx, "_transport_socket", OptionSocket)
            await exercise(client, server, b"blocked", protected=False)
        assert client.get_property("propertyEffects")["noFragmentation"] == "unsupported"


def test_mapped_ipv4_tcp_uses_ipv4_pmtu(monkeypatch):
    class Mapped:
        family = socket.AF_INET6

        def getpeername(self):
            return ("::ffff:127.0.0.1", 443, 0, 0)

    monkeypatch.setattr(sys, "platform", "linux")
    assert _tcp_pmtu_option(Mapped())[:3] == (socket.IPPROTO_IP, 10, 2)
