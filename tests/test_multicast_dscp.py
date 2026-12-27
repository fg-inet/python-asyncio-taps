"""RFC 9622 Sections 8.1.6 and 9.1.3.8 on native multicast publications."""
import asyncio
import errno
import socket
import struct
from contextlib import AsyncExitStack, asynccontextmanager
from unittest.mock import Mock

import pytest
from loopback_capture import capture_loopback, ip_packets
from test_udp_dscp import PROFILES, check_packets, enable_class, options, received_class
from test_udp_fragmentation import submit

import pytaps as taps
from pytaps.transports import MulticastSendTransport


pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6], ids=["ipv4", "ipv6"]),
]


@asynccontextmanager
async def multicast_pair(family, *, framer=None, source_port=None):
    pytest.importorskip("mctx_core")
    ipv6 = family == socket.AF_INET6
    host, group = ("::1", "ff02::114") if ipv6 else ("127.0.0.1", "239.255.42.21")
    async with AsyncExitStack() as stack:
        peer = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        peer.bind(("", 0))
        port = peer.getsockname()[1]
        if ipv6:
            index = next(i for i, name in socket.if_nameindex() if name in {"lo0", "lo"})
            with socket.socket(family, socket.SOCK_DGRAM) as probe:
                probe.bind((host, 0))
                probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 0)
                try:
                    probe.sendto(b"probe", (group, port, 0, index))
                except OSError as error:
                    if error.errno == errno.ENETUNREACH:
                        pytest.skip("No IPv6 multicast route on loopback")
                    raise
            peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
                            socket.inet_pton(family, group) + struct.pack("=I", index))
        else:
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            socket.inet_aton(group) + socket.inet_aton(host))
        enable_class(peer)
        props = taps.TransportProperties().unreliable_datagram()
        props.set_property("direction", "Unidirectional Send").set_property("connCapacityProfile", "Scavenger")
        remote = taps.RemoteEndpoint().with_multicast_group_ip(group).with_port(port).with_hop_limit(0)
        local = taps.LocalEndpoint().with_address(host)
        if source_port is not None:
            local.with_port(source_port)
        pre = taps.Preconnection(local_endpoint=local,
                                 remote_endpoint=remote.with_protocol("udp"), transport_properties=props,
                                 security_parameters=taps.SecurityParameters.disabled())
        if framer is not None:
            pre.add_framer(framer)
        conn = await pre.initiate(timeout=3)
        stack.push_async_callback(conn.close)
        publication = conn.transports[0].publication
        sock = stack.enter_context(socket.fromfd(publication.fileno(), family, socket.SOCK_DGRAM))
        events = asyncio.Queue()

        async def sent(message, connection):
            events.put_nowait(("sent", message.message_id, None))

        async def failed(message, error, connection):
            events.put_nowait(("error", message.message_id, error))

        conn.on_sent(sent)
        conn.on_send_error(failed)
        yield conn, peer, sock, events


@pytest.mark.parametrize("wire", [False, True], ids=["receiver", "capture"])
async def test_multicast_capacity_profiles(family, wire):
    level, name, _ = options(family)
    opt = getattr(socket, name)
    async with AsyncExitStack() as stack:
        conn, peer, sock, events = await stack.enter_async_context(multicast_pair(family))
        group, port = conn.remote_endpoint.multicast_group, peer.getsockname()[1]
        if wire:
            capture = await stack.enter_async_context(capture_loopback(
                "udp", port, "--immediate-mode", "-s", "128", "-U", "-w", "-", host=group,
            ))
            packets = ip_packets(capture.stdout, 6 if family == socket.AF_INET6 else 4, socket.IPPROTO_UDP)
        assert sock.getsockopt(level, opt) >> 2 == PROFILES["Scavenger"]
        support = conn.get_property("propertySupport")
        assert support["connection"]["connCapacityProfile"] == "advisory:dscp"
        assert support["message"]["msgCapacityProfile"] == "platform-dependent:dscp"
        profiles = list(PROFILES)
        msg_id = 0
        for ecn in range(4):
            for i, profile in enumerate(profiles):
                sock.setsockopt(level, opt, (sock.getsockopt(level, opt) & ~3) | ecn)
                if profile == "Default":
                    conn.default_property("connCapacityProfile")
                else:
                    conn.set_property("connCapacityProfile", profile)
                assert conn.get_property("propertyEffects")["connCapacityProfile"] == (
                    f"applied:{name}:DSCP={PROFILES[profile]}"
                )
                baseline = (PROFILES[profile] << 2) | ecn
                for override in (None, profiles[i - 1], None):
                    msg_id += 1
                    payload = bytes([msg_id])
                    props = {"capacity_profile": override} if override else {}
                    assert await submit(conn, events, payload, msg_id, **props) == ("sent", None)
                    expected = (PROFILES[override or profile] << 2) | ecn
                    assert await received_class(peer, payload) == expected
                    if wire:
                        await check_packets(packets, sock.getsockname()[1], {(port, payload): expected})
                    assert sock.getsockopt(level, opt) == baseline
        print(f"Multicast DSCP: {group}, {msg_id} datagrams, profiles={sorted(PROFILES.values())}, ECN=0..3")


@pytest.mark.parametrize("override", [None, "Default"], ids=["inherited", "explicit"])
async def test_multicast_profile_during_retry_and_after_error(family, monkeypatch, override):
    level, name, _ = options(family)
    opt = getattr(socket, name)
    async with multicast_pair(family) as (conn, peer, sock, events):
        tx = conn.transports[0]
        publication = tx.publication
        sock.setsockopt(level, opt, (PROFILES["Scavenger"] << 2) | 2)
        attempts = []

        def publish(data):
            attempts.append(sock.getsockopt(level, opt))
            if len(attempts) == 1:
                raise BlockingIOError(errno.EWOULDBLOCK, "busy")
            if data == b"fail":
                raise OSError(errno.EMSGSIZE, "rejected")
            return publication.send(data)

        async def change_profile(delay, context):
            assert sock.getsockopt(level, opt) == (PROFILES["Scavenger"] << 2) | 2
            conn.set_property("connCapacityProfile", "Capacity-Seeking")

        monkeypatch.setattr(tx, "publication", Mock(wraps=publication, send=publish))
        monkeypatch.setattr(tx, "_wait_for_send_change", change_profile)
        props = {"capacity_profile": override} if override else {}
        expected = (PROFILES[override or "Scavenger"] << 2) | 2
        assert await submit(conn, events, b"retry", 1, **props) == ("sent", None)
        assert await received_class(peer, b"retry") == expected
        result, error = await submit(conn, events, b"fail", 2, capacity_profile="Low Latency/Interactive")
        assert result == "error" and error.errno == errno.EMSGSIZE
        assert sock.getsockopt(level, opt) == (10 << 2) | 2
        assert await submit(conn, events, b"next", 3) == ("sent", None)
        assert await received_class(peer, b"next") == (10 << 2) | 2
        assert attempts == [expected, expected, (34 << 2) | 2, (10 << 2) | 2]


async def test_restore_failure_does_not_repeat_publication(family, monkeypatch):
    # Exercise the descriptor contract even in CI without the native binding.
    group = "ff02::114" if family == socket.AF_INET6 else "239.255.42.21"
    remote = taps.RemoteEndpoint().with_multicast_group_ip(group).with_port(5000)
    props = taps.TransportProperties().unreliable_datagram().set_property("connCapacityProfile", "Scavenger")
    conn = taps.Connection(taps.Preconnection(remote_endpoint=remote, transport_properties=props))
    tx = MulticastSendTransport(conn, remote_endpoint=remote)
    level, name, _ = options(family)
    opt = getattr(socket, name)
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(level, opt, 3)
        tx.publication = Mock(fileno=sock.fileno)
        tx.apply_connection_properties()
        baseline = (PROFILES["Scavenger"] << 2) | 3
        assert sock.getsockopt(level, opt) == baseline
        original = socket.socket.setsockopt
        restores = []

        def fail_first_restore(sender, layer, option, value):
            if (layer, option, value) == (level, opt, baseline):
                restores.append(value)
                if len(restores) == 1:
                    raise BlockingIOError(errno.EWOULDBLOCK, "restore failed")
            return original(sender, layer, option, value)

        def publish(data):
            assert sock.getsockopt(level, opt) == 3
            return len(data)

        tx.publication.send.side_effect = publish
        with monkeypatch.context() as patch:
            patch.setattr(socket.socket, "setsockopt", fail_first_restore)
            assert tx._publish(b"once", "Default") == 4
        tx.publication.send.assert_called_once_with(b"once")
        assert len(restores) == 2
        assert sock.getsockopt(level, opt) == baseline
