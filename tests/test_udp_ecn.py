"""RFC 9622 section 9.3.3.1: compare TAPS metadata with a raw UDP sender."""
import errno
import socket
import struct
from contextlib import AsyncExitStack

import pytest

import pytaps as taps
from pytaps import udp


@pytest.mark.asyncio
@pytest.mark.parametrize("host", ["127.0.0.1", "::1"], ids=["ipv4", "ipv6"])
@pytest.mark.parametrize("listen", [False, True], ids=["initiator", "listener"])
@pytest.mark.parametrize("fallback", [False, True], ids=["ancillary", "unavailable"])
async def test_udp_receive_ecn(monkeypatch, host, listen, fallback):
    ipv4 = host == "127.0.0.1"
    family = socket.AF_INET if ipv4 else socket.AF_INET6
    level = socket.IPPROTO_IP if ipv4 else socket.IPPROTO_IPV6
    send_opt = socket.IP_TOS if ipv4 else getattr(socket, "IPV6_TCLASS", None)
    recv_opt = getattr(socket, "IP_RECVTOS" if ipv4 else "IPV6_RECVTCLASS", None)
    if send_opt is None or (not fallback and (
        recv_opt is None or not hasattr(socket.socket, "recvmsg")
    )):
        pytest.skip("OS does not expose the required socket API")
    if fallback:
        def unavailable(sock):
            raise OSError(errno.ENOPROTOOPT, "receive traffic class unavailable")

        monkeypatch.setattr(udp, "_enable_receive_ecn", unavailable)

    config = dict(transport_properties=taps.TransportProperties().unreliable_datagram().allow_unchecked_receive(),
                  security_parameters=taps.SecurityParameters.disabled())
    async with AsyncExitStack() as stack:
        peer = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        peer.bind((host, 0))

        def send(destination, payload, ecn):
            peer.setsockopt(level, send_opt, 0x28 | ecn)  # nonzero DSCP
            peer.sendto(payload, destination)

        if listen:
            local = taps.LocalEndpoint().with_address(host).with_port(0).with_protocol("udp")
            listener = await taps.Preconnection(local_endpoint=local, **config).listen(timeout=3)
            stack.push_async_callback(listener.stop)
            sock = listener.handler.transport.get_extra_info("socket")
            destination = sock.getsockname()
            send(destination, b"first", 3)
            conn = await listener.accept(timeout=3)
        else:
            remote = taps.RemoteEndpoint().with_address(host).with_port(peer.getsockname()[1])
            remote.with_protocol("udp")
            conn = await taps.Preconnection(remote_endpoint=remote, **config).initiate(timeout=3)
            sock = conn.transports[0].transport.get_extra_info("socket")
            destination = sock.getsockname()
            send(destination, b"first", 3)
        stack.push_async_callback(conn.close)

        async def expect(payload, ecn):
            message = await conn.receive(timeout=3)
            assert message.data == payload
            assert message.get("ecn") == ecn
            assert message.get_read_only_properties()["ecn"] == ecn

        # Queue all four marks before consuming them, including the datagram
        # that created the passive Connection. No state may leak between them.
        for mark in (1, 2, 0):
            send(destination, bytes([mark]), mark)
        await expect(b"first", None if fallback else 3)
        for mark in (1, 2, 0):
            await expect(bytes([mark]), None if fallback else mark)

        if not fallback:
            # Same connection and recvmsg reader, but this packet has no cmsg.
            sock.setsockopt(level, recv_opt, 0)
            send(destination, b"no metadata", 3)
            await expect(b"no metadata", None)
            sock.setsockopt(level, recv_opt, 1)
            send(destination, b"explicit Not-ECT", 0)
            await expect(b"explicit Not-ECT", 0)


def test_missing_or_truncated_control_is_not_not_ect():
    if not hasattr(socket, "MSG_CTRUNC"):
        pytest.skip("no ancillary data support")
    tos = (socket.IPPROTO_IP, socket.IP_TOS, b"\x00")
    assert udp._received_ecn([tos], 0) == 0
    assert udp._received_ecn([tos], socket.MSG_CTRUNC) is None
    assert udp._received_ecn([], 0) is None
    assert udp._received_ecn([(socket.IPPROTO_IP, socket.IP_TOS, b"")], 0) is None
    assert udp._received_ecn([(socket.SOL_SOCKET, socket.SO_TYPE, struct.pack("i", 3))], 0) is None
    if hasattr(socket, "IPV6_TCLASS"):
        assert udp._received_ecn([(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, b"\x00")], 0) is None
