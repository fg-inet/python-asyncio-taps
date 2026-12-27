"""RFC 9622 Sections 9.1.3.9-10 on multicast UDP publications."""
import asyncio
import errno
import os
import socket
import struct
from itertools import count
from unittest.mock import Mock

import pytest
from loopback_capture import capture_loopback, ip_packets
from test_multicast_dscp import multicast_pair
from test_udp_dscp import options
from test_udp_fragmentation import force_ipv4_df_off, loopback_mtu, submit
from test_udp_send_rate import MulticastEnvelope

import pytaps as taps
from pytaps import udp
from pytaps.transports import MulticastSendTransport


pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6], ids=["ipv4", "ipv6"]),
]


def disable_df(sock):
    if sock.family == socket.AF_INET:
        return socket.IPPROTO_IP, force_ipv4_df_off(sock)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_DONTFRAG, 0)
    return socket.IPPROTO_IPV6, socket.IPV6_DONTFRAG


@pytest.mark.parametrize("framed", [False, True], ids=["plain", "framed"])
async def test_multicast_fragmentation_on_wire(family, framed):
    ipv6 = family == socket.AF_INET6
    mtu = loopback_mtu()
    if mtu >= 65535:
        if os.getenv("PYTAPS_REQUIRE_UDP_CAPTURE") == "1":
            pytest.fail("set a reduced loopback MTU in a private network namespace")
        pytest.skip("loopback MTU fits every legal UDP datagram")
    limit = mtu - (48 if ipv6 else 28)
    prefix = b"header:" if framed else b""
    framer = MulticastEnvelope() if framed else None
    async with multicast_pair(family, framer=framer) as (conn, peer, sock, events):
        assert conn.get_property("singularTransmissionMsgMaxLen") == limit
        assert conn.get_property("sendMsgMaxLen") > limit
        group = conn.remote_endpoint.multicast_group
        port = peer.getsockname()[1]
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * mtu)
        df = disable_df(sock)
        level, name, _ = options(family)
        opt = getattr(socket, name)
        peer.settimeout(2)
        async with capture_loopback("udp", port, "--immediate-mode", "-s", "128", "-U", "-w", "-",
                                    host=group, bidirectional=True) as capture:
            packets = ip_packets(capture.stdout, 6 if ipv6 else 4, socket.IPPROTO_UDP)

            async def check_packet(data, traffic, protected):
                # Check the whole payload independently of the truncated pcap.
                assert await asyncio.to_thread(peer.recv, 65535) == prefix + data
                ip, offset, total, observed, flags = await asyncio.wait_for(anext(packets), 3)
                assert observed == traffic and total == offset + 8 + len(prefix) + len(data)
                assert struct.unpack_from("!HHH", ip, offset) == (
                    sock.getsockname()[1], port, total - offset,
                )
                assert ip[offset + 8:] == (prefix + data)[:len(ip) - offset - 8]
                if ipv6:
                    assert ip[6] == socket.IPPROTO_UDP  # No Fragment header.
                else:
                    assert flags == (0x4000 if protected else 0)

            ids = count(1)
            cases = [
                ({"no_fragmentation": True, "capacity_profile": "Low Latency/Interactive"}, 34),
                ({"no_segmentation": True, "capacity_profile": "Default"}, 0),
                ({"no_fragmentation": True, "no_segmentation": True, "capacity_profile": "Capacity-Seeking"}, 10),
                ({"no_segmentation": True}, 1),
            ]
            for ecn, (props, dscp) in enumerate(cases):
                baseline = (1 << 2) | ecn  # Scavenger
                sock.setsockopt(level, opt, baseline)
                data = bytes([ecn]) * (limit - len(prefix))
                assert await submit(conn, events, data, next(ids), **props) == ("sent", None)
                await check_packet(data, (dscp << 2) | ecn, True)
                assert sock.getsockopt(*df) == 0 and sock.getsockopt(level, opt) == baseline

                kind, error = await submit(conn, events, data + b"x", next(ids), **props)
                assert kind == "error" and ("singularTransmissionMsgMaxLen" in str(error)
                                             or getattr(error, "errno", None) == errno.EMSGSIZE)
                assert sock.getsockopt(*df) == 0 and sock.getsockopt(level, opt) == baseline
                assert await submit(conn, events, b"next", next(ids)) == ("sent", None)
                await check_packet(b"next", baseline, False)
                assert conn.get_property("canSend") and events.empty()
        support = conn.get_property("propertySupport")["message"]
        assert support["noFragmentation"] == support["noSegmentation"] == "enforced"
        print(f"{group} MTU={mtu} framed={framed} exact={limit} rejected={limit + 1} recovery=ok")


async def test_publication_options_scope_and_unsupported_control(family, monkeypatch):
    # This contract check also runs in CI without the optional binding.
    group = "ff02::114" if family == socket.AF_INET6 else "239.255.42.21"
    remote = taps.RemoteEndpoint().with_multicast_group_ip(group).with_port(5000)
    conn = taps.Connection(taps.Preconnection(remote_endpoint=remote))
    conn.protocol = "udp"
    tx = MulticastSendTransport(conn, remote_endpoint=remote)
    level, name, _ = options(family)
    opt = getattr(socket, name)
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        df = disable_df(sock)
        sock.setsockopt(level, opt, 3)
        tx.publication = Mock(fileno=sock.fileno)
        attempts = []

        def publish(data):
            attempts.append((data, sock.getsockopt(*df), sock.getsockopt(level, opt)))
            if len(attempts) == 1:
                raise BlockingIOError(errno.EWOULDBLOCK, "busy")
            if data == b"reject":
                raise OSError(errno.EMSGSIZE, "too large")
            return Mock(local_addr=None, source_addr=None)

        async def retry(delay, context):
            assert sock.getsockopt(*df) == 0 and sock.getsockopt(level, opt) == 3

        tx.publication.send.side_effect = publish
        monkeypatch.setattr(tx, "_wait_for_send_change", retry)
        context = taps.MessageContext(no_segmentation=True, capacity_profile="Scavenger")
        with pytest.raises(OSError) as exc:
            await tx.write(b"reject", context, True)
        assert exc.value.errno == errno.EMSGSIZE
        assert len(attempts) == 2 and all(df_on and tc == 7 for _, df_on, tc in attempts)
        assert sock.getsockopt(*df) == 0 and sock.getsockopt(level, opt) == 3

        def unavailable(family):
            raise NotImplementedError("no DF control")

        monkeypatch.setattr(udp, "_df_option", unavailable)
        with pytest.raises(NotImplementedError):
            await tx.write(b"unprotected", taps.MessageContext(no_fragmentation=True), True)
        support = conn.get_property("propertySupport")["message"]
        assert support["noFragmentation"] == support["noSegmentation"] == "unsupported"
        await tx.write(b"ordinary", taps.MessageContext(), True)
        assert len(attempts) == 3 and attempts[-1] == (b"ordinary", 0, 3)
