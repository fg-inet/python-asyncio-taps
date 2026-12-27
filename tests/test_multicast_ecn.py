"""RFC 9622 Section 9.3.3.1: multicast receive metadata vs. captured IP headers."""
import errno
import socket
import struct
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from loopback_capture import capture_loopback, ip_packets
from test_udp_dscp import check_packets, options
from test_udp_recv_rate import multicast_receiver

from pytaps import multicast, udp


@pytest.mark.asyncio
@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6], ids=["ipv4", "ipv6"])
@pytest.mark.parametrize("mode,ssm", [
    pytest.param("receiver", False, id="receiver"),
    pytest.param("capture", False, id="capture-asm"),
    pytest.param("capture", True, id="capture-ssm"),
    pytest.param("unavailable", False, id="unavailable"),
])
async def test_multicast_receive_ecn(family, mode, ssm, monkeypatch):
    level, name, recv_opt = options(family)
    if mode == "unavailable":
        def unavailable(sock):
            raise OSError(errno.ENOPROTOOPT, "receive traffic class unavailable")

        monkeypatch.setattr(udp, "_enable_receive_ecn", unavailable)
    elif recv_opt is None or not hasattr(socket.socket, "recvmsg"):
        pytest.skip("No traffic-class reception on this platform")

    async with multicast_receiver("Unlimited", family=family, ssm=ssm) as (listener, peer, other, addr, stack):
        group, port = addr[:2]
        if mode == "capture":
            capture = await stack.enter_async_context(capture_loopback(
                "udp", port, "--immediate-mode", "-s", "128", "-U", "-w", "-", host=group,
            ))
            packets = ip_packets(capture.stdout, 6 if family == socket.AF_INET6 else 4, socket.IPPROTO_UDP)

        def send(sender, data, mark):
            sender.setsockopt(level, getattr(socket, name), 0x88 | mark)
            sender.sendto(data, addr)

        async def expect(conn, data, mark, expected):
            message = await conn.receive(timeout=2)
            assert message.data == data
            assert message.get("ecn") == expected
            assert message.get_read_only_properties()["ecn"] == expected
            if mode == "capture":
                await check_packets(packets, conn.remote_endpoint.port, {(port, data): 0x88 | mark})

        # Queue several marks before accepting the source, including Not-ECT.
        if mode != "unavailable":
            # The subscription binds a wildcard socket, not just the group.
            peer.sendto(b"not multicast", (peer.getsockname()[0], port))
        for mark in (0, 3, 1, 2):
            send(peer, bytes([mark]), mark)
        first = await listener.accept(timeout=2)
        stack.callback(first.abort)
        for mark in (0, 3, 1, 2):
            await expect(first, bytes([mark]), mark, None if mode == "unavailable" else mark)

        send(other, b"other", 3)
        second = await listener.accept(timeout=2)
        stack.callback(second.abort)
        assert second.remote_endpoint.port != first.remote_endpoint.port
        await expect(second, b"other", 3, None if mode == "unavailable" else 3)

        if mode != "unavailable":
            sub = listener._join_ctx["subscription"]
            with socket.fromfd(sub.fileno(), family, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(level, recv_opt, 0)
                send(peer, b"missing", 3)
                await expect(first, b"missing", 3, None)
                sock.setsockopt(level, recv_opt, 1)
                send(peer, b"not-ect", 0)
                await expect(first, b"not-ect", 0, 0)
        print(f"{group} {mode}: two sources, ECN=0..3, unavailable=None")


@pytest.mark.parametrize("ipv6", [False, True], ids=["ipv4", "ipv6"])
def test_multicast_reader_filters_and_closes_without_native_binding(ipv6, monkeypatch):
    if not hasattr(socket, "MSG_DONTWAIT"):
        pytest.skip("No recvmsg reader")
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    group, source = ("ff3e::1234", "::1") if ipv6 else ("232.1.2.3", "127.0.0.1")
    sub = SimpleNamespace(group=group, source=source, interface_index=7)
    sock = Mock(family=family)
    sock.fileno.return_value = 22
    listener = Mock()
    listener.loop.is_closed.return_value = False
    level = socket.IPPROTO_IPV6 if ipv6 else socket.IPPROTO_IP
    layout = udp._IN6_PKTINFO if ipv6 else udp._IN_PKTINFO
    path = (level, 99, layout)
    timestamp = (64, struct.Struct("=qq"), 10**9)
    monkeypatch.setattr(socket, "if_indextoname", lambda index: "rx7" if index == 7 else None)

    def packet(payload, *, destination=group, index=7, address=source, flags=0, mark=None):
        target = socket.inet_pton(family, destination)
        info = layout.pack(target, index) if ipv6 else layout.pack(index, bytes(4), target)
        controls = [(level, 99, info), (socket.SOL_SOCKET, 64, timestamp[1].pack(123, 500_000_000))]
        if mark is not None:
            if ipv6:
                controls.append((level, socket.IPV6_TCLASS, struct.pack("i", 0x28 | mark)))
            else:
                controls.append((level, socket.IP_TOS, bytes([0x28 | mark])))
        return payload, controls, flags, (address, 5678)

    sock.recvmsg.side_effect = [
        packet(b"unicast", destination=source),
        packet(b"wrong source", address="::2" if ipv6 else "127.0.0.2"),
        packet(b"wrong interface", index=8),
        (b"no destination", [], 0, (source, 5678)),
        packet(b"partial payload", flags=socket.MSG_TRUNC),
        *(packet(bytes([mark]), mark=mark) for mark in range(4)),
        packet(b"missing ECN"),
        packet(b"truncated ECN", flags=socket.MSG_CTRUNC, mark=0),
        BlockingIOError(),
    ]
    reader = multicast._MulticastReader(listener, sub, sock, path, timestamp)
    callback = listener.loop.add_reader.call_args.args[1]
    callback()
    reader.close()
    reader.close()
    callback()
    metadata = dict(source_address=source, arrival=123.5, ingress_path=(group, "rx7"))
    assert listener.preconnection.got_mc.call_args_list == [
        *(call(listener, bytes([mark]), 5678, ecn=mark, **metadata) for mark in range(4)),
        call(listener, b"missing ECN", 5678, ecn=None, **metadata),
        call(listener, b"truncated ECN", 5678, source_address=source, ecn=None, arrival=None, ingress_path=None),
    ]
    listener.loop.remove_reader.assert_called_once_with(22)
    sock.close.assert_called_once()
