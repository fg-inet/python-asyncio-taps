"""RFC 8801 host behavior. Synthetic packets never go on a production link."""
import asyncio
import ipaddress
import os
import socket
import struct
import sys
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace

import dns.name
import pytest
from test_scoped_dns import LO, Authority, authority, leaves, template

import pytaps as taps
from pytaps import pvd as native, router_advertisement as ra


SRC = "fe80::1"
DST = "ff02::1"
IFACE = "test0"
WORK = "work.example"
HOME = "home.example"


def ip(value):
    return ipaddress.IPv6Address(value).packed


def opt(kind, payload):
    size = (len(payload) + 9) // 8
    return bytes([kind, size]) + payload.ljust(size * 8 - 2, b"\0")


def header(lifetime, flags=0):
    return struct.pack("!BBHBBHII", 134, 0, 0, 64, flags, lifetime, 0, 0)


def packet(*options, lifetime=600, source=SRC, destination=DST, ra_flags=0):
    data = header(lifetime, ra_flags) + b"".join(options)
    pseudo = ip(source) + ip(destination) + struct.pack("!II", len(data), 58)
    total = sum(struct.unpack(f"!{(len(pseudo) + len(data)) // 2}H", pseudo + data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return data[:2] + struct.pack("!H", total ^ 65535) + data[4:]


def pvd(name=WORK, *options, flags=0, seq=0, delay=0, inner=b""):
    value = struct.pack("!BBH", flags, delay, seq) + dns.name.from_text(name).to_wire()
    value += bytes(-(len(value) + 2) % 8)
    return opt(21, value + inner + b"".join(options))


def prefix(n, life=3600):
    return opt(3, struct.pack("!BBIII", 64, 0xc0, life, life, 0) + ip(f"fd00:{n}::"))


def server(n, life=300):
    return opt(25, struct.pack("!HI", 0, life) + ip(f"fd00:{n}::53"))


def search(suffix, life=300):
    return opt(31, struct.pack("!HI", 0, life) + dns.name.from_text(suffix).to_wire())


def feed(provider, data, *, source=SRC, interface=IFACE, hops=255, destination=DST):
    return provider.process_advertisement(data, interface=interface, source=source,
                                          destination=destination, hop_limit=hops)


@pytest.fixture
def inventory(monkeypatch):
    policy = {"index": 4, "available": True, "addresses": ["fd00:1::1", "fd00:2::1", "fd00:3::1", "192.0.2.1"]}
    monkeypatch.setattr(taps.NativeSystemPolicyProvider, "snapshot",
                        lambda self: taps.SystemPolicySnapshot(interfaces={IFACE: policy}))
    return policy


async def views(provider):
    return (await provider.snapshot()).interfaces[IFACE]["views"]


@pytest.mark.asyncio
async def test_first_option_owns_outer_and_inner_and_ignores_reserved_fields(inventory):
    provider = taps.RouterAdvertisementPolicyProvider(IFACE)
    inner = b"\xff\x01\xaa\xbb" + header(10, 0xc0)[4:]
    first = pvd("WoRk.Example.", server(1), search("Internal.Test."), flags=0xff, delay=0xf5, seq=65535,
                inner=inner)
    before = time.monotonic()
    assert feed(provider, packet(prefix(1), first, opt(251, b""), pvd(HOME, server(2)), lifetime=0))
    view, = (await views(provider)).values()
    assert view["pvdId"] == WORK and view["addresses"] == ["fd00:1::1"]
    assert view["dnsServers"] == [{"address": "fd00:1::53", "port": 53}]
    meta = view["ra"]
    assert meta["searchDomains"] == ["internal.test"]
    assert meta["routes"] == [("::/0", SRC, 0)]
    assert before + 10 <= meta["expiresAt"] <= time.monotonic() + 10
    assert meta["routers"][SRC] == {"explicit": True, "legacy": True, "managed": True,
                                    "other": True, "delay": 5, "sequence": 65535}
    assert feed(provider, packet(pvd(WORK, seq=25, delay=9)))
    view, = (await views(provider)).values()
    assert view["ra"]["routers"][SRC]["sequence"] is None
    assert view["ra"]["routers"][SRC]["delay"] is None
    assert view["addresses"] and view["dnsServers"]  # omitted, not withdrawn


@pytest.mark.asyncio
async def test_several_pvds_one_router_and_several_routers_one_pvd(inventory):
    provider = taps.RouterAdvertisementPolicyProvider(IFACE)
    for name, n in ((WORK, 1), (HOME, 2)):
        assert feed(provider, packet(prefix(n), pvd(name, server(n))))
    assert feed(provider, packet(prefix(3), server(3)))
    other = "fe80::2"
    assert feed(provider, packet(pvd(WORK), server(1), source=other), source=other)
    assert feed(provider, packet(source=other), source=other)
    result = await views(provider)
    assert len(result) == 4
    assert result[WORK]["addresses"] == ["fd00:1::1"]
    assert result[HOME]["addresses"] == ["fd00:2::1"]
    assert result["implicit:test0:fe80::1"]["addresses"] == ["fd00:3::1"]
    assert set(result[WORK]["ra"]["routers"]) == {SRC, other}
    assert feed(provider, packet(pvd(WORK), server(1, 0), lifetime=0))
    assert (await views(provider))[WORK]["dnsServers"]  # other router still supplies it
    assert feed(provider, packet(pvd(HOME), prefix(1)))
    result = await views(provider)
    assert not result[WORK]["addresses"] and not result[WORK]["available"]
    assert result[HOME]["addresses"] == ["fd00:1::1", "fd00:2::1"]
    inventory["index"] += 1
    assert not await views(provider)


@pytest.mark.asyncio
async def test_independent_expiry_infinite_lifetime_and_withdrawal(inventory, monkeypatch):
    now = time.monotonic()
    monkeypatch.setattr(ra, "time", SimpleNamespace(monotonic=lambda: now))
    provider = taps.RouterAdvertisementPolicyProvider(IFACE)
    route = opt(24, struct.pack("!BBI", 64, 8, 8) + ip("fd00:8::")[:8])
    assert feed(provider, packet(pvd(WORK, route), prefix(1, 0xffffffff), server(1, 6), search("s.test", 4),
                                 lifetime=2))
    now += 3
    view = (await views(provider))[WORK]
    assert view["ra"]["routes"] == [("fd00:8::/64", SRC, 1)]
    assert view["dnsServers"] and view["ra"]["searchDomains"] == ["s.test"]
    now += 2
    view = (await views(provider))[WORK]
    assert view["dnsServers"] and not view["ra"]["searchDomains"]
    now += 2
    view = (await views(provider))[WORK]
    assert not view["dnsServers"] and view["available"]
    now += 10000000000
    view = (await views(provider))[WORK]
    assert not view["ra"]["routes"] and view["ra"]["expiresAt"] is None
    assert feed(provider, packet(pvd(WORK), prefix(1, 0), lifetime=0))
    assert not await views(provider)


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [
    bytes(8), b"\x15\x02" + bytes(6), opt(21, bytes(6)),
    opt(21, bytes(4) + b"\xc0\x10"), opt(21, bytes(4) + b"\x03abc\x04no"),
    pvd(flags=0x20), pvd(WORK, bytes(8)), pvd(WORK, b"\x19\x03" + bytes(6)),
    opt(25, bytes(14)), opt(25, bytes(6) + ip("ff02::1")), opt(31, bytes(6) + b"\xc0\x01"),
    opt(3, bytes(6)), opt(24, b"\x40" + bytes(5)),
])
async def test_malformed_options_do_not_partially_update_or_create_implicit_pvd(inventory, bad):
    provider = taps.RouterAdvertisementPolicyProvider(IFACE)
    assert feed(provider, packet(pvd(WORK), prefix(1), server(1)))
    before = await views(provider)
    assert not feed(provider, packet(prefix(1, 0), server(1, 0), bad, lifetime=0))
    assert await views(provider) == before


@pytest.mark.asyncio
async def test_invalid_envelope_and_unselected_interface(inventory):
    provider = taps.RouterAdvertisementPolicyProvider(IFACE)
    data = packet(pvd())
    assert not feed(provider, data, hops=254)
    assert not feed(provider, data, interface="other")
    assert not feed(provider, data[:-1] + bytes([data[-1] ^ 1]))
    assert not feed(provider, data[:8])
    assert not feed(provider, packet(pvd(), source="fd00::1"), source="fd00::1")
    assert not feed(provider, packet(pvd(), destination="ff02::2"), destination="ff02::2")
    assert not await views(provider)


@pytest.mark.asyncio
async def test_stopped_monitor_does_not_authorize_expired_dns_or_paths(inventory, monkeypatch):
    now = time.monotonic()
    clock = SimpleNamespace(monotonic=lambda: now)
    monkeypatch.setattr(ra, "time", clock)
    monkeypatch.setattr(ra.network_views, "time", clock)
    provider = taps.RouterAdvertisementPolicyProvider(IFACE, dns_routes={WORK: ["."]})
    pre = template()
    ctx = pre.connection_context
    data = packet(pvd(), prefix(1), server(1, 5))
    assert feed(provider, data)
    ctx.apply_system_policy(await provider.snapshot())
    old, = ctx.get_system_local_endpoints()
    now += 5
    assert not ctx.get_system_local_endpoints()
    assert not await leaves(pre)
    assert feed(provider, data)
    ctx.apply_system_policy(await provider.snapshot())
    fresh, = ctx.get_system_local_endpoints()
    assert fresh._attachment != old._attachment


@pytest.mark.asyncio
async def test_monitor_automatic_expiry_and_off_link_route_loss(inventory):
    provider = taps.RouterAdvertisementPolicyProvider(IFACE, listen=False)
    ctx = taps.ConnectionContext()
    monitor = taps.SystemPolicyMonitor(ctx, provider, interval=60, debounce_interval=0)
    monitor.start()
    try:
        async with asyncio.timeout(3):
            while not monitor.refresh_count:
                await asyncio.sleep(.01)
            assert feed(provider, packet(pvd(), prefix(1), server(1), lifetime=1))
            while not ctx.get_system_local_endpoints():
                await asyncio.sleep(.01)
            path, = ctx.get_system_local_endpoints()
            while monitor.last_event != "expiry":
                await asyncio.sleep(.01)
        with pytest.raises(OSError):
            ra.network_views.current(ctx, path)
        pre = taps.Preconnection(connection_context=ctx, security_parameters=taps.SecurityParameters.disabled(),
                                 remote_endpoint=taps.RemoteEndpoint().with_protocol("tcp").with_port(1234)
                                 .with_address("fd00:2::7"))
        assert not await leaves(pre)
        pre.remote_endpoint.with_address("fd00:1::7")
        assert await leaves(pre)
    finally:
        await monitor.stop()
    assert provider._events is None


class DNSPeer(Authority):
    def __init__(self):
        super().__init__()
        self.sources = []

    def datagram_received(self, data, addr):
        self.sources.append(addr[0])
        super().datagram_received(data, addr)


@asynccontextmanager
async def dns_peer(fd=None):
    if fd is None:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sock.bind(("::1", 0))
    else:
        sock = socket.socket(fileno=fd)
    async with authority(sock, factory=DNSPeer) as peer:
        yield peer


@pytest.mark.asyncio
async def test_dns_selection_late_reply_and_no_unscoped_fallback(monkeypatch):
    # Keep the actual DNS exchange on IPv6 loopback. Map only the server
    # endpoint and use a test PIO that contains the loopback source.
    async def forbidden(*args, **kwargs):
        pytest.fail("unscoped lookup")

    provider = taps.RouterAdvertisementPolicyProvider(LO, listen=False)
    pre = template()
    ctx = pre.connection_context
    monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
    pio = opt(3, struct.pack("!BBIII", 64, 0xc0, 3600, 300, 0) + bytes(16))
    async with dns_peer() as ns:
        monkeypatch.setattr(native, "_server", lambda entry: ns.server)
        assert feed(provider, packet(pvd(), pio, server(1), search("split.test")), interface=LO)
        ctx.apply_system_policy(await provider.snapshot())
        assert not await leaves(pre) and not ns.queries  # DNSSL alone is not authorization
        pre.transport_properties.add_pvd_preference("WoRK.Example.", taps.PreferenceLevel.REQUIRE)
        candidate, = await leaves(pre)
        assert candidate.local_endpoint.network_view == WORK
        assert candidate.remote_address == "2001:db8::1"
        assert feed(provider, packet(pvd("WORK.EXAMPLE"), server(1, 120)), interface=LO)
        assert ctx.apply_system_policy(await provider.snapshot())
        cached, = await leaves(pre)
        assert cached.resolution_source == "cache" and candidate.dns_view == cached.dns_view
        assert ns.sources == ["::1"]
        ns.hold = True
        ns.arrived.clear()
        pre.remote_endpoint.with_hostname("late.split.test")
        pending = asyncio.create_task(pre.resolve())
        try:
            await asyncio.wait_for(ns.arrived.wait(), 2)
            assert feed(provider, packet(pvd(), server(1, 0)), interface=LO)
            ctx.apply_system_policy(await provider.snapshot())
            ns.transport.sendto(*ns.pending)
            with pytest.raises(OSError):
                await asyncio.wait_for(pending, 2)
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
        assert not ctx.resolution_cache and not await leaves(pre)
        assert len(ns.queries) == 2


@pytest.mark.asyncio
async def test_receive_requires_pktinfo_hop_limit_and_complete_message():
    provider = taps.RouterAdvertisementPolicyProvider(LO, listen=False)
    events = provider.create_event_source()
    data = packet(pvd())
    info = [(socket.IPPROTO_IPV6, socket.IPV6_PKTINFO, struct.pack("=16sI", ip(DST), socket.if_nametoindex(LO))),
            (socket.IPPROTO_IPV6, socket.IPV6_HOPLIMIT, struct.pack("=i", 255))]
    try:
        for ancillary, flags in ((info[:1], 0), (info[1:], 0), (info, socket.MSG_TRUNC),
                                 (info, socket.MSG_CTRUNC), (info, 0)):
            events.sock = SimpleNamespace(recvmsg=lambda *_: (data, ancillary, flags, (SRC, 0, 0, 1)))
            events._receive()
            assert events.changed.is_set() == (not flags and ancillary == info)
    finally:
        events.sock = None
        events.close()


def test_inherited_darwin_icmpv6_receiver(monkeypatch):
    def offset(level, option):
        assert (level, option) == (socket.IPPROTO_IPV6, socket.IPV6_CHECKSUM)
        return 2

    sock = SimpleNamespace(family=socket.AF_INET6, type=socket.SOCK_RAW, proto=0, getsockopt=offset)
    monkeypatch.setattr(ra, "sys", SimpleNamespace(platform="darwin"))
    assert ra._icmpv6_receiver(sock)
    for key, value in (("proto", socket.IPPROTO_UDP), ("family", socket.AF_INET), ("type", socket.SOCK_DGRAM),
                       ("getsockopt", lambda *_: -1)):
        assert not ra._icmpv6_receiver(SimpleNamespace(**{**vars(sock), key: value}))
    monkeypatch.setattr(ra, "sys", SimpleNamespace(platform="linux"))
    assert not ra._icmpv6_receiver(sock)


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform != "darwin" or not os.getenv("PYTAPS_RA_TUN"),
                    reason="requires disposable Darwin utun and raw receiver")
async def test_darwin_on_wire(request):
    interface = os.environ["PYTAPS_RA_TUN"]
    tunnel = int(os.environ["PYTAPS_RA_INJECT"])
    request.addfinalizer(lambda: os.close(tunnel))
    receiver = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6,
                             fileno=int(os.environ["PYTAPS_RA_RECEIVE"]))
    request.addfinalizer(receiver.close)
    provider = taps.RouterAdvertisementPolicyProvider(interface, receive_socket=receiver)
    ctx = taps.ConnectionContext()
    monitor = taps.SystemPolicyMonitor(ctx, provider, interval=60, debounce_interval=0)

    def inject(name, n, lifetime):
        destination = "fd00:1::1"
        # Only the isolated utun receives this packet. No outer default
        # route, address or DNS options are published to the host.
        data = packet(pvd(name, prefix(n, lifetime), server(n, lifetime)), lifetime=0, destination=destination)
        frame = struct.pack("!IIHBB16s16s", socket.AF_INET6, 6 << 28, len(data), 58, 255, ip(SRC), ip(destination))
        os.write(tunnel, frame + data)

    async def until(names):
        async with asyncio.timeout(6):
            while not monitor.refresh_count or set(ctx.interface_policy[interface]["views"]) != names:
                assert monitor.last_error is None and monitor.last_event_source_error is None
                await asyncio.sleep(.02)

    monitor.start()
    try:
        await until(set())
        inject(WORK, 1, 60)
        inject(HOME, 2, 2)
        await until({HOME, WORK})
        assert {ep.network_view for ep in ctx.get_system_local_endpoints()} == {HOME, WORK}
        await until({WORK})
        inject(WORK, 1, 0)
        await until(set())
    finally:
        await monitor.stop()


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_RA_FDS"), reason="requires disposable Linux RA network")
@pytest.mark.parametrize("preopened", [False, True])
async def test_linux_on_wire(preopened):
    sender_fd, work_fd, home_fd, link_fd = [os.dup(int(fd)) for fd in os.environ["PYTAPS_RA_FDS"].split(",")]
    receiver = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) if preopened else None
    provider = taps.RouterAdvertisementPolicyProvider("client0", receive_socket=receiver,
                                                       dns_routes={WORK: ["split.test"], HOME: ["."]})
    pre = template()
    ctx = pre.connection_context
    monitor = taps.SystemPolicyMonitor(ctx, provider, interval=60, debounce_interval=0)

    async def until(predicate):
        async with asyncio.timeout(5):
            while not predicate():
                assert monitor.last_error is None, monitor.last_error
                assert monitor.last_event_source_error is None, monitor.last_event_source_error
                await asyncio.sleep(.01)

    def domains():
        return ctx.interface_policy["client0"]["views"]

    async with dns_peer(work_fd) as work, dns_peer(home_fd) as home, dns_peer(link_fd) as link:
        with socket.socket(fileno=sender_fd) as sender:
            monitor.start()
            try:
                await until(lambda: monitor.refresh_count)
                assert monitor.event_source_name == "icmpv6-router-advertisements"
                sender.send(packet(pvd(HOME, prefix(2), server(2))))
                await until(lambda: HOME in domains())
                assert not await leaves(pre) and not home.queries
                sender.send(packet(pvd(WORK, prefix(1), server(1, 2))))
                await until(lambda: WORK in domains())
                first, = await leaves(pre)
                assert first.local_endpoint.address == "fd00:1::1"
                assert work.sources == ["fd00:1::1"] and not home.queries
                pre.remote_endpoint.with_hostname("outside.example")
                second, = await leaves(pre)
                assert second.remote_address == first.remote_address and second.dns_view != first.dns_view
                assert home.sources == ["fd00:2::1"]
                await until(lambda: not domains()[WORK]["dnsServers"])
                assert (await leaves(pre))[0].resolution_source == "cache"
                pre.remote_endpoint.with_hostname("private.split.test")
                assert not await leaves(pre)
                sender.send(packet(pvd(WORK, server(1))))
                await until(lambda: domains()[WORK]["dnsServers"])
                assert await leaves(pre)
                local_dns = opt(25, struct.pack("!HI", 0, 60) + ip(SRC))
                sender.send(packet(pvd(WORK, server(1, 0), local_dns)))
                await until(lambda: domains()[WORK]["dnsServers"][0]["address"] == SRC + "%client0")
                assert await leaves(pre)
                assert link.sources == ["fd00:1::1"]
                withdraw = opt(25, struct.pack("!HI", 0, 0) + ip(SRC))
                sender.send(packet(pvd(WORK, prefix(1, 0), withdraw), lifetime=0))
                await until(lambda: WORK not in domains())
                assert not await leaves(pre)
                assert work.sources == ["fd00:1::1"] * 2 and home.sources == ["fd00:2::1"]
            finally:
                await monitor.stop()
                if receiver:
                    receiver.close()
            assert provider._events is None
