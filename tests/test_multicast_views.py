"""PvD multicast membership, receiver handover and ingress isolation."""
import asyncio
import errno
import os
import socket
import sys
from contextlib import AsyncExitStack
from types import SimpleNamespace

import pytest
from test_scoped_dns import HOST, authority

import pytaps as taps
from pytaps import multicast, transports


pytestmark = [pytest.mark.asyncio, pytest.mark.skipif(sys.platform not in ("darwin", "linux"),
                                                      reason="requires device-bound sockets")]
LO = "lo0" if sys.platform == "darwin" else "lo"
FAMILIES = pytest.mark.parametrize("ipv6", [False, True], ids=["ipv4", "ipv6"])
MODES = pytest.mark.parametrize("ssm", [False, True], ids=["asm", "ssm"])


@pytest.fixture
def group_port(ipv6):
    with socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("", 0))
        return probe.getsockname()[1]


def local_link(ipv6):
    if ipv6 and os.getenv("PYTAPS_MDNS6_FDS"):
        return "rx1", "2001:db8:1::1"
    if ipv6:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 0)
            try:
                probe.sendto(b"probe", ("ff02::114", 12345, 0, socket.if_nametoindex(LO)))
            except OSError as error:
                if error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
                    pytest.skip("No loopback IPv6 multicast route")
                raise
    return LO, "::1" if ipv6 else "127.0.0.1"


def receiver(ipv6, ssm, port, source, *, paired=True):
    props = taps.TransportProperties().unreliable_datagram().set_property("direction", "Unidirectional Receive")
    if not ipv6:
        props.allow_unchecked_receive()
    pre = taps.Preconnection(transport_properties=props, security_parameters=taps.SecurityParameters.disabled())
    prefix = ("ff32::8000:" if ssm else "ff02::") if ipv6 else ("232.1.2." if ssm else "239.255.42.")
    for i, name in enumerate(("office", "guest") if paired else ("office",)):
        local = taps.LocalEndpoint().with_protocol("udp").with_port(port).with_network_view(name)
        group = prefix + str(114 + i)
        if ssm:
            local.with_single_source_multicast_group_ip(group, source)
        else:
            local.with_any_source_multicast_group_ip(group)
        pre.local_endpoints.append(local)
    return pre


def apply(pre, **links):
    pre.connection_context.apply_system_policy({"interfaces": {
        interface: {"views": {name: {"networkId": network, "addresses": [host]}
                              for name, network in views.items()}}
        for interface, (host, views) in links.items()
    }})


async def settled(listener):
    await asyncio.sleep(0)
    if listener._policy_reconcile_task:
        await asyncio.wait_for(listener._policy_reconcile_task, 3)


@FAMILIES
@MODES
async def test_independent_memberships_and_rejoin(ipv6, ssm, group_port):
    pytest.importorskip("mcrx_core")
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    device, host = local_link(ipv6)
    pre = receiver(ipv6, ssm, group_port, host)
    apply(pre, **{device: (host, {"office": "one", "guest": "two"})})
    async with AsyncExitStack() as stack:
        peer = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        peer.bind((host, 0))
        if ipv6:
            index = socket.if_nametoindex(device)
            peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
            peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 0)
        else:
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(host))
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 0)
        destinations = [(ep.multicast_group, ep.port, 0, index) if ipv6 else (ep.multicast_group, ep.port)
                        for ep in pre.local_endpoints]
        listener = await pre.listen(timeout=2)
        stack.push_async_callback(listener.stop)
        assert {item["networkView"] for item in listener.get_property("multicastSubscriptions")} == {"office", "guest"}
        connections = []
        for name, addr in zip(("office", "guest"), destinations):
            peer.sendto(name.encode(), addr)
            conn = await listener.accept(timeout=2)
            stack.push_async_callback(conn.close)
            assert (await conn.receive(timeout=1)).data == name.encode()
            assert conn.local_endpoint.network_view == conn.remote_endpoint.network_view == name
            assert conn.local_endpoint.multicast_group == addr[0]
            connections.append(conn)
        office, guest = connections
        assert office.connection_group is not guest.connection_group
        assert len(listener.active_ports) == 2
        clone = await office.clone()
        stack.push_async_callback(clone.close)
        old, other = listener._binding_records
        pending = asyncio.create_task(office.receive(timeout=3))
        apply(pre, **{device: (host, {"office": "new", "guest": "two"})})
        await settled(listener)
        assert old["resource"]["closed"] and not other["resource"]["closed"]
        assert office._performance_network_id().network == clone._performance_network_id().network == "new"
        assert guest._performance_network_id().network == "two"
        peer_key = peer.getsockname()[:2]
        assert listener._multicast_source(peer_key, old["endpoint"]) is None
        peer.sendto(b"new", destinations[0])
        assert (await pending).data == (await clone.receive(timeout=1)).data == b"new"
        assert not guest.transports[0].recv_buffer and not listener._accepted_connections
        await listener.stop()
        await office.close_group()
        assert len(listener._draining_multicast) == 1
        peer.sendto(b"live", destinations[1])
        assert (await guest.receive(timeout=1)).data == b"live"
        await guest.close()
        assert not listener._draining_multicast and other["resource"]["closed"]


async def test_ambiguous_group_cannot_join_sibling_views(unused_udp_port):
    pre = receiver(False, False, unused_udp_port, "127.0.0.1", paired=False)
    pre.local_endpoint.network_view = None
    apply(pre, **{LO: ("127.0.0.1", {"office": "one", "guest": "two"})})
    with pytest.raises(OSError, match="Ambiguous multicast"):
        await pre.listen(timeout=1)


async def test_absent_remote_view_cannot_fall_back_to_default_membership(unused_udp_port, monkeypatch):
    pre = receiver(False, False, unused_udp_port, "127.0.0.1", paired=False)
    pre.local_endpoint.network_view = None
    pre.remote_endpoint = taps.RemoteEndpoint().with_network_view("withdrawn").with_address("127.0.0.1")

    def forbidden(*args, **kwargs):
        pytest.fail("unscoped multicast join")

    monkeypatch.setattr("pytaps.listener.join_subscription", forbidden)
    with pytest.raises(OSError, match="No eligible"):
        await pre.listen(timeout=1)


@pytest.mark.parametrize("withdraw", [False, True])
async def test_scoped_dns_publisher_becomes_ssm(unused_udp_port, monkeypatch, withdraw):
    if not withdraw:
        pytest.importorskip("mcrx_core")
    async with authority() as public, authority() as vpn, AsyncExitStack() as stack:
        host = "127.0.0.1"
        pre = receiver(False, False, unused_udp_port, host, paired=False)
        pre.local_endpoint.with_any_source_multicast_group_ip("232.1.2.114")
        pre.remote_endpoint = taps.RemoteEndpoint().with_hostname(HOST).with_protocol("udp")
        vpn.ipv4 = host
        vpn.hold = withdraw

        async def forbidden(*args, **kwargs):
            pytest.fail("unscoped publisher lookup")

        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        views = {"office": {"addresses": [host], "dnsServers": [vpn.server]},
                 "guest": {"addresses": [host], "dnsServers": [public.server]}}
        pre.connection_context.apply_system_policy({"interfaces": {LO: {"views": views}}})
        listener = await pre.listen()
        stack.push_async_callback(listener.stop)
        await asyncio.wait_for(vpn.arrived.wait(), 2)
        if withdraw:
            pre.connection_context.apply_system_policy({"interfaces": {LO: {"views": {"guest": views["guest"]}}}})
            with pytest.raises(OSError):
                await listener.wait_listening(timeout=1)
            vpn.transport.sendto(*vpn.pending)
            await asyncio.sleep(0)
            assert not listener._views.queries and not listener._binding_records
        else:
            await listener.wait_listening(timeout=2)
            record, = listener._binding_records
            assert record["resource"]["subscription"].source == host
            assert record["endpoint"].network_view == "office"
            assert listener._multicast_source(("192.0.2.99", 3000), record["endpoint"]) is None
            peer = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            peer.bind((host, 0))
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(host))
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 0)
            peer.sendto(b"private", ("232.1.2.114", unused_udp_port))
            conn = await listener.accept(timeout=2)
            stack.push_async_callback(conn.close)
            assert (await conn.receive(timeout=1)).data == b"private"
        assert not public.queries
        assert vpn.queries == [("udp", HOST + ".", "A")]


@FAMILIES
async def test_scoped_publication_and_failed_subscription_retry(ipv6, group_port, monkeypatch):
    pytest.importorskip("mctx_core")
    pytest.importorskip("mcrx_core")
    device, host = local_link(ipv6)
    pre = receiver(ipv6, True, group_port, host, paired=False)
    apply(pre, **{device: (host, {"office": "one", "guest": "two"})})
    remote = (taps.RemoteEndpoint().with_protocol("udp").with_network_view("office")
              .with_multicast_group_ip(pre.local_endpoint.multicast_group).with_port(group_port)
              .with_hop_limit(0))
    props = taps.TransportProperties().unreliable_datagram().set_property("direction", "Unidirectional Send")
    publisher = taps.Preconnection(remote_endpoint=remote, connection_context=pre.connection_context,
                                   transport_properties=props, security_parameters=taps.SecurityParameters.disabled())
    async with AsyncExitStack() as stack:
        listener = await pre.listen(timeout=2)
        stack.push_async_callback(listener.stop)
        sender = await publisher.initiate(timeout=2)
        stack.push_async_callback(sender.close)
        assert sender.local_endpoint.network_view == "office"
        await sender.send(b"before")
        conn = await listener.accept(timeout=2)
        stack.push_async_callback(conn.close)
        assert (await conn.receive(timeout=1)).data == b"before"
        old, = listener._binding_records
        start = multicast._start_metadata_reader
        failures = []

        def fail_once(owner, sub, local):
            if not failures:
                failures.append(sub)
                raise OSError("test cannot verify ingress")
            return start(owner, sub, local)

        monkeypatch.setattr(multicast, "_start_metadata_reader", fail_once)
        apply(pre, **{device: (host, {"office": "changed", "guest": "two"})})
        await settled(listener)
        assert old["resource"]["closed"] and not listener._binding_records
        assert failures and listener._policy_reconcile_retry_handle
        errors = asyncio.Queue()

        async def failed(message, error, connection):
            errors.put_nowait(error)

        sender.on_send_error(failed)
        await sender.send(b"stale")
        error = await asyncio.wait_for(errors.get(), 1)
        assert isinstance(error, OSError) and "attachment changed" in str(error)
        async with asyncio.timeout(3):
            while not listener._binding_records:
                await asyncio.sleep(0.01)
        assert conn.local_endpoint._attachment.network == "changed"
        apply(pre, **{device: (host, {"guest": "two"})})
        await settled(listener)
        assert not listener._binding_records and not listener._policy_reconcile_retry_handle


async def test_ingress_measurements_follow_membership_not_clone_or_parent(unused_udp_port, monkeypatch):
    pytest.importorskip("mcrx_core")
    host = "127.0.0.1"
    pre = receiver(False, False, unused_udp_port, host)
    apply(pre, **{LO: (host, {"office": "one", "guest": "two"})})
    async with AsyncExitStack() as stack:
        listener = await pre.listen(timeout=2)
        stack.push_async_callback(listener.stop)
        now = transports.time.time()
        monkeypatch.setattr(transports, "time", SimpleNamespace(time=lambda: now))

        def feed(count):
            nonlocal now
            for _ in range(count):
                now += 0.05
                for record in listener._binding_records:
                    local = record["endpoint"]
                    size = 100 if local.network_view == "office" else 200
                    pre.got_mc(listener, bytes(size), 5001, source_address=host, subscription=local,
                               arrival=now, ingress_path=(local.multicast_group, LO))

        def peaks():
            return {r["network"].network: r["maxRecvThroughputBps"]
                    for r in pre.connection_context.get_performance_cache_snapshot() if r["recvThroughputSamples"]}

        feed(1)
        first = await listener.accept(timeout=1)
        stack.push_async_callback(first.close_group)
        second = await listener.accept(timeout=1)
        stack.push_async_callback(second.close)
        await first.clone()
        feed(26)
        assert peaks() == pytest.approx({"one": 16000, "two": 32000}, rel=0.001)
        apply(pre, **{LO: (host, {"office": "new", "guest": "two"})})
        await settled(listener)
        feed(14)
        assert "new" not in peaks()
        feed(14)
        assert peaks() == pytest.approx({"one": 16000, "two": 32000, "new": 16000}, rel=0.001)


@pytest.mark.skipif(not os.getenv("PYTAPS_MDNS4_FDS"), reason="requires two isolated Linux multicast links")
@FAMILIES
@MODES
async def test_same_publisher_on_two_links_then_migrate(ipv6, ssm, unused_udp_port):
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    version = 6 if ipv6 else 4
    first, second = ("2001:db8:1::1", "2001:db8:2::1") if ipv6 else ("192.0.2.1", "198.51.100.1")
    async with AsyncExitStack() as stack:
        fd = os.environ[f"PYTAPS_WILDCARD{version}_FDS"].split(",")[0]
        peer = stack.enter_context(socket.fromfd(int(fd), family, socket.SOCK_DGRAM))
        pre = receiver(ipv6, ssm, unused_udp_port, peer.getsockname()[0], paired=False)
        pre.local_endpoint.network_view = None
        group = pre.local_endpoint.multicast_group
        apply(pre, rx1=(first, {"office": "one"}), rx2=(second, {"guest": "two"}))
        listener = await pre.listen(timeout=3)
        stack.push_async_callback(listener.stop)
        assert len(listener.get_property("multicastSubscriptions")) == 2
        fds = os.environ["PYTAPS_MDNS6_FDS"].split(",")
        indexes = [stack.enter_context(socket.fromfd(int(fd), socket.AF_INET6, socket.SOCK_DGRAM))
                   .getsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF) for fd in fds]

        def send(link, payload):
            if ipv6:
                peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, indexes[link])
                peer.sendto(payload, (group, unused_udp_port, 0, indexes[link]))
            else:
                address = ("192.0.2.2", "198.51.100.2")[link]
                peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address))
                peer.sendto(payload, (group, unused_udp_port))

        send(0, b"one")
        office = await listener.accept(timeout=2)
        stack.push_async_callback(office.close)
        assert (await office.receive(timeout=1)).data == b"one"
        assert office.local_endpoint.network_view == "office"
        clone = await office.clone()
        stack.push_async_callback(clone.close)
        send(1, b"two")
        guest = await listener.accept(timeout=2)
        stack.push_async_callback(guest.close)
        assert (await guest.receive(timeout=1)).data == b"two"
        assert guest.local_endpoint.network_view == "guest"
        assert guest.connection_group is not office.connection_group
        assert guest.remote_endpoint.port == office.remote_endpoint.port == peer.getsockname()[1]
        assert guest.remote_endpoint.address == office.remote_endpoint.address == peer.getsockname()[0]
        previous = list(listener._binding_records)
        apply(pre, rx1=(first, {}), rx2=(second, {"office": "three"}))
        await settled(listener)
        assert all(record["resource"]["closed"] for record in previous)
        assert len(listener.get_property("multicastSubscriptions")) == 1
        send(0, b"stale")
        send(1, b"moved")
        for conn in (office, clone):
            assert (await conn.receive(timeout=1)).data == b"moved"
            assert conn.local_endpoint.interface == conn.remote_endpoint.interface == "rx2"
            assert conn._performance_network_id().network == "three"
        assert not guest.transports[0].recv_buffer and not listener._accepted_connections
