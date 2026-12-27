"""RFC 8801 section 3.4: associate accepted leases, never configure a host."""
import asyncio
import ipaddress
import os
import socket
import struct
import sys
import time
import warnings
from types import SimpleNamespace

import dns.name
import pytest
from test_router_advertisement import HOME, IFACE, SRC, WORK, dns_peer, feed, header, ip, opt, packet, prefix, pvd, views
from test_scoped_dns import LO, template

import pytaps as taps
from pytaps import dhcp, router_advertisement as ra
from pytaps.resolver import lookup


V4 = "192.0.2.1"
DNS4 = "192.0.2.53"
V6 = "fd00:2::1"
DNS6 = "fd00:2::53"
SECOND = "fe80::2"
LEASE = dict(address=V4 + "/24", routers=[DNS4], dns_servers=[DNS4], search_domains=["Corp.Test."])


@pytest.fixture
def link(monkeypatch):
    info = {"index": 4, "available": True, "addresses": [V4, "fd00:1::1", V6, "fd00:3::1"]}
    monkeypatch.setattr(taps.NativeSystemPolicyProvider, "snapshot", lambda self: taps.SystemPolicySnapshot(
        interfaces={IFACE: info, "other": {**info, "index": 5}}))
    return info


@pytest.fixture
def clock(monkeypatch):
    value = SimpleNamespace(now=time.monotonic())
    fake = SimpleNamespace(monotonic=lambda: value.now)
    monkeypatch.setattr(ra, "time", fake)
    monkeypatch.setattr(ra.network_views, "time", fake)
    return value


@pytest.mark.asyncio
async def test_ipv4_claimants_per_link_and_implicit_fallback(link, clock):
    provider = taps.RouterAdvertisementPolicyProvider([IFACE, "other"], listen=False)
    provider.update_dhcpv4(IFACE, lifetime=60, **LEASE)
    assert feed(provider, packet(pvd(WORK, flags=0x40)), interface="other")
    assert feed(provider, packet(pvd(HOME)))
    assert feed(provider, packet())
    assert feed(provider, packet(source=SECOND), source=SECOND)
    implicit = {f"implicit:{IFACE}:{src}" for src in (SRC, SECOND)}

    async def check(owners):
        snapshot = await provider.snapshot()
        assert not snapshot.interfaces["other"]["views"][WORK]["addresses"]
        rows = snapshot.interfaces[IFACE]["views"]
        assert {k for k, v in rows.items() if V4 in v["addresses"]} == owners
        for key, row in rows.items():
            meta = row["ra"]
            if key in owners:
                assert meta["dhcp"]["ipv4"] == {"address": V4, "routers": [DNS4]}
                assert ("0.0.0.0/0", DNS4, 0) in meta["routes"]
                assert "192.0.2.0/24" in meta["onLink"]
                assert row["dnsServers"] == [{"address": DNS4, "port": 53}]
                assert meta["searchDomains"] == ["corp.test"]
            else:
                assert not row["dnsServers"] and not meta["dhcp"] and not meta["searchDomains"]
                assert not meta["onLink"] and all(route == "::/0" for route, _, _ in meta["routes"])

    await check(implicit)
    assert feed(provider, packet(pvd(WORK, flags=0x40)))
    assert feed(provider, packet(pvd(WORK.upper(), flags=0x40), source=SECOND), source=SECOND)
    await check({WORK})
    assert feed(provider, packet(pvd(HOME, flags=0x40), lifetime=3))
    await check(implicit)
    ctx = taps.ConnectionContext()
    ctx.apply_system_policy(await provider.snapshot())
    assert {ep.network_view for ep in ctx.get_system_local_endpoints()} == implicit
    clock.now += 3
    assert not ctx.get_system_local_endpoints()  # stale implicit owners, even without polling
    await check({WORK})
    assert feed(provider, packet(pvd(WORK)))
    await check({WORK})
    assert feed(provider, packet(pvd(WORK), source=SECOND), source=SECOND)
    await check(implicit)
    link["index"] += 1
    assert not await views(provider)
    assert feed(provider, packet(pvd(WORK, flags=0x40)))
    await check(set())


@pytest.mark.asyncio
async def test_dhcpv6_matching_requires_managed_pio_but_dns_requires_other(link, clock):
    provider = taps.RouterAdvertisementPolicyProvider([IFACE, "other"], listen=False)
    provider.update_dhcpv6(IFACE, addresses={V6: 70, "fd00:1::1": 60, "fd00:8::1": 100},
                           dns_servers=[DNS6], search_domains=["split.test"], information_lifetime=25)
    # Neither autonomous nor on-link, and not a /64. The inner M overrides outer O.
    pio = opt(3, struct.pack("!BBIII", 80, 0, 10, 5, 0) + ip("fd00:2::"))
    assert feed(provider, packet(pvd(HOME, pio, flags=0x20, inner=header(600, 0x80)), ra_flags=0x40))
    assert feed(provider, packet(pvd(WORK), prefix(1), prefix(3), ra_flags=0x40))
    assert feed(provider, packet(pvd(WORK), source=SECOND, ra_flags=0x80), source=SECOND)
    assert feed(provider, packet(prefix(2), ra_flags=0x40))
    assert feed(provider, packet(pvd(WORK), prefix(3), ra_flags=0xc0), interface="other")
    snapshot = await provider.snapshot()
    assert not snapshot.interfaces["other"]["views"][WORK]["dnsServers"]
    result = snapshot.interfaces[IFACE]["views"]
    assert result[HOME]["addresses"] == [V6] and not result[HOME]["dnsServers"]
    assert result[HOME]["ra"]["dhcp"]["ipv6"] == [V6]
    assert result[WORK]["addresses"] == ["fd00:3::1"]
    assert result[WORK]["dnsServers"] == [{"address": DNS6, "port": 53}]
    implicit = f"implicit:{IFACE}:{SRC}"
    assert not result[implicit]["addresses"]  # DHCP address cannot masquerade as SLAAC
    assert result[implicit]["ra"]["searchDomains"] == ["split.test"]
    assert result[implicit]["ra"]["dhcp"]["ipv6Information"]["dnsServers"] == [DNS6]
    assert not result[implicit]["dnsServers"]  # associated but not usable yet
    assert feed(provider, packet(prefix(2), ra_flags=0xc0))
    assert (await views(provider))[implicit]["dnsServers"] == result[WORK]["dnsServers"]
    clock.now += 10
    assert not (await views(provider))[HOME]["addresses"]
    assert feed(provider, packet(pvd(WORK), ra_flags=0x80))
    assert not (await views(provider))[WORK]["dnsServers"]
    clock.now += 15
    row = (await views(provider))[implicit]
    assert row["addresses"] == [V6] and not row["dnsServers"] and not row["ra"]["searchDomains"]
    clock.now += 45
    assert not (await views(provider))[implicit]["addresses"]


@pytest.mark.asyncio
async def test_release_before_first_poll_does_not_turn_dhcp_into_slaac(link):
    provider = taps.RouterAdvertisementPolicyProvider(IFACE, listen=False)
    assert feed(provider, packet(pvd(WORK), prefix(2)))
    provider.update_dhcpv6(IFACE, addresses={V6: 90})
    provider.clear_dhcp(IFACE, 6)
    assert not (await views(provider))[WORK]["addresses"]
    link["addresses"].remove(V6)
    assert not (await views(provider))[WORK]["addresses"]
    link["addresses"].append(V6)
    assert (await views(provider))[WORK]["addresses"] == [V6]


@pytest.mark.asyncio
@pytest.mark.parametrize("version", [4, 6])
async def test_expiry_renewal_release_and_stale_endpoints(link, clock, version):
    provider = taps.RouterAdvertisementPolicyProvider(IFACE, listen=False)
    assert feed(provider, packet(pvd(WORK, flags=0x40), prefix(2), ra_flags=0xc0))
    ctx = taps.ConnectionContext()

    def renew(lifetime):
        if version == 4:
            provider.update_dhcpv4(IFACE, lifetime=lifetime, **LEASE)
        else:
            provider.update_dhcpv6(IFACE, addresses={V6: lifetime}, dns_servers=[DNS6],
                                   information_lifetime=lifetime)

    async def refresh():
        snapshot = await provider.snapshot()
        ctx.apply_system_policy(snapshot)
        return snapshot.interfaces[IFACE]["views"][WORK]

    renew(10)
    assert (await refresh())["ra"]["expiresAt"] == clock.now + 10
    path = next(ep for ep in ctx.get_system_local_endpoints() if ep.address == (V4 if version == 4 else V6))
    clock.now += 5
    renew(20)
    with pytest.raises(ValueError):
        renew(-1)
    assert (await refresh())["ra"]["expiresAt"] == clock.now + 20
    clock.now += 6
    assert ra.network_views.current(ctx, path)["dnsServers"]
    clock.now += 14
    with pytest.raises(OSError):
        ra.network_views.current(ctx, path)
    row = await refresh()
    assert not row["dnsServers"] and path.address not in row["addresses"]
    renew(60)
    assert (await refresh())["dnsServers"]
    with pytest.raises(OSError):
        ra.network_views.current(ctx, path)
    provider.clear_dhcp(IFACE, version)
    assert path.address not in (await refresh())["addresses"]
    renew(0)
    assert not (await refresh())["dnsServers"]


@pytest.mark.asyncio
async def test_lease_events_wake_monitor_without_ra_refresh(link):
    provider = taps.RouterAdvertisementPolicyProvider(IFACE, listen=False)
    assert feed(provider, packet(pvd(WORK, flags=0x40)))
    ctx = taps.ConnectionContext()
    monitor = taps.SystemPolicyMonitor(ctx, provider, interval=60, debounce_interval=0)
    monitor.start()
    try:
        async with asyncio.timeout(4):
            while not monitor.refresh_count:
                await asyncio.sleep(.01)
            provider.update_dhcpv4(IFACE, lifetime=.5, **LEASE)
            while not ctx.get_system_local_endpoints():
                await asyncio.sleep(.01)
            while monitor.last_event != "expiry":
                await asyncio.sleep(.01)
            assert not ctx.interface_policy[IFACE]["views"][WORK]["addresses"]
    finally:
        await monitor.stop()


def darwin_records(end):
    base = "State:/Network/Service/abc/"

    def pack(addr):
        return ipaddress.IPv4Address(addr).packed

    return {
        base + "IPv4": {"InterfaceName": IFACE, "Addresses": [V4]},
        base + "IPv6": {"InterfaceName": IFACE, "Addresses": [V6]},
        base + "DHCP": {"LeaseExpirationTime": end, "Option_1": pack("255.255.255.0"),
                        "Option_3": pack(DNS4), "Option_6": pack(DNS4),
                        "Option_119": dns.name.from_text("corp.test.").to_wire()},
        base + "DHCPv6": {"LeaseStartTime": end - 60, "LeaseExpirationTime": end,
                          "Option_3": [bytes(12) + struct.pack("!HH16sII", 5, 24, ip(V6), 30, 60)],
                          "Option_23": [ip(DNS6)], "Option_24": [dns.name.from_text("v6.test.").to_wire()]},
        base + "DNS": {"ServerAddresses": ["203.0.113.53"]},
    }


def linux_records(end):
    nm = "org.freedesktop.NetworkManager"

    def field(signature, data):
        return {"type": signature, "data": data}

    def options(**kwargs):
        values = {k: field("s", v) for k, v in kwargs.items()}
        values["expiry"] = field("s", str(end))
        return {"Options": field("a{sv}", values)}

    return {
        "/device": {nm + ".Device": {"IpInterface": field("s", IFACE),
                                     "Dhcp4Config": field("o", "/v4"), "Dhcp6Config": field("o", "/v6")}},
        "/v4": {nm + ".DHCP4Config": options(ip_address=V4, subnet_mask="255.255.255.0", routers=DNS4,
                                             domain_name_servers=DNS4, domain_search="corp.test")},
        "/v6": {nm + ".DHCP6Config": options(ip6_address=V6, dhcp6_name_servers=DNS6,
                                             dhcp6_domain_search="v6.test")},
        "/unrelated": {nm + ".DHCP4Config": options(domain_name_servers="203.0.113.53")},
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("platform", ["linux", "darwin"])
async def test_native_service_binding_expiry_and_renewal(platform, monkeypatch, link, clock):
    end = 1060
    start = clock.now
    monkeypatch.setattr(dhcp, "sys", SimpleNamespace(platform=platform))
    monkeypatch.setattr(dhcp, "time", SimpleNamespace(monotonic=lambda: clock.now, time=lambda: 1000 + (clock.now - start)))

    async def objects(path, interface, method, *, bus):
        assert bus == "org.freedesktop.NetworkManager" and method == "GetManagedObjects"
        return linux_records(end) if end else {}

    monkeypatch.setattr(dhcp.resolved, "_call", objects)
    monkeypatch.setattr(dhcp, "_darwin_records", lambda: darwin_records(end) if end else {})
    provider = taps.RouterAdvertisementPolicyProvider(IFACE, native_dhcp=True, listen=False)
    with pytest.raises(ValueError):
        provider.update_dhcpv4(IFACE, lifetime=30, **LEASE)
    assert feed(provider, packet(pvd(WORK, flags=0x40)))
    assert feed(provider, packet(pvd(HOME), prefix(2), ra_flags=0xc0))
    for now, expiration in [(0, 60), (25, 60), (40, 100), (100, 100), (101, 161), (102, None)]:
        clock.now = start + now
        end = 1000 + expiration if expiration else None
        result = await views(provider)
        assert provider.last_discovery_error is None
        for key, address, dns_server, search in [(WORK, V4, DNS4, "corp.test"), (HOME, V6, DNS6, "v6.test")]:
            row = result[key]
            if not end or now >= expiration:
                assert not row["addresses"] and not row["dnsServers"] and not row["ra"]["searchDomains"]
                continue
            assert row["addresses"] == [address]
            assert row["dnsServers"] == [{"address": dns_server, "port": 53}]
            assert row["ra"]["searchDomains"] == [search]
            assert row["ra"]["expiresAt"] == pytest.approx(start + expiration, abs=.001)


def test_invalid_or_unrelated_native_options_are_not_borrowed():
    records = darwin_records(1060)
    assert not dhcp.darwin_leases(records, {"other"}, 0, 1000)
    assert not dhcp.linux_leases(linux_records(1060), {"other"}, 0, 1000)
    opts = records["State:/Network/Service/abc/DHCPv6"]
    for field, malformed in [("Option_3", [bytes(14)]), ("Option_23", [bytes(15)]), ("Option_24", [b"\x05a"])]:
        with pytest.raises(ValueError):
            dhcp.darwin_leases({**records, "State:/Network/Service/abc/DHCPv6": {**opts, field: malformed}},
                               {IFACE}, 0, 1000)


def test_darwin_relative_lease_lifetimes_and_temporary_assignments():
    records = darwin_records(1060)
    opts = records["State:/Network/Service/abc/DHCP"]
    del opts["LeaseExpirationTime"]
    opts.update(LeaseStartTime=1000, Option_51=struct.pack("!I", 40))
    opts6 = records["State:/Network/Service/abc/DHCPv6"]
    opts6["Option_4"] = [bytes(4) + struct.pack("!HH16sII", 5, 24, ip("fd00:2::2"), 15, 25)]
    for now in (5, 10, 30, 50):
        leases = dhcp.darwin_leases(records, {IFACE}, now, 1000 + now)
        assert leases[IFACE, 4].deadline == max(now, 40)
        assert [(str(addr), end) for addr, end in leases[IFACE, 6].addresses] == [
            (V6, 60), ("fd00:2::2", max(now, 25))]


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform != "darwin", reason="requires SystemConfiguration")
async def test_darwin_reads_native_store_without_modifying_network():
    pytest.importorskip("SystemConfiguration")
    interfaces = {name for _, name in socket.if_nameindex()}
    for (name, family), lease in (await dhcp.discover(interfaces)).items():
        assert name in interfaces
        assert all(addr.version == family for addr, _ in lease.addresses)
        assert all(server.version == family for server in lease.servers)


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_PVD_BUS"), reason="requires disposable NetworkManager bus")
async def test_linux_bus_lease_replacement(link):
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", r"DynamicImporter.exec_module\(\) not found", ImportWarning)
        from dbus_next import Variant
    from dbus_next.aio import MessageBus
    from dbus_next.constants import PropertyAccess
    from dbus_next.service import ServiceInterface, dbus_property

    nm = "org.freedesktop.NetworkManager"
    base = "/org/freedesktop/NetworkManager"
    expiry = int(time.time()) + 600

    class Device(ServiceInterface):
        @dbus_property(access=PropertyAccess.READ)
        def IpInterface(self) -> "s":  # noqa: F821
            return IFACE

        @dbus_property(access=PropertyAccess.READ)
        def Dhcp4Config(self) -> "o":  # noqa: F821
            return base + "/v4"

        @dbus_property(access=PropertyAccess.READ)
        def Dhcp6Config(self) -> "o":  # noqa: F821
            return base + "/v6"

    class Config(ServiceInterface):
        @dbus_property(access=PropertyAccess.READ)
        def Options(self) -> "a{sv}":  # noqa: F722
            path = "/v4" if self.name.endswith("DHCP4Config") else "/v6"
            options = linux_records(expiry)[path][self.name]["Options"]["data"]
            return {k: Variant(v["type"], v["data"]) for k, v in options.items()}

    provider = taps.RouterAdvertisementPolicyProvider(IFACE, native_dhcp=True, listen=False)
    assert feed(provider, packet(pvd(WORK, flags=0x40)))
    assert feed(provider, packet(pvd(HOME), prefix(2), ra_flags=0xc0))
    bus = await MessageBus().connect()
    try:
        bus.export(base + "/device", Device(nm + ".Device"))
        for n in (4, 6):
            bus.export(base + f"/v{n}", Config(nm + f".DHCP{n}Config"))
        await bus.request_name(nm)
        for remaining in (600, -1, 1200):
            expiry = int(time.time()) + remaining
            result = await views(provider)
            assert provider.last_discovery_error is None, provider.last_discovery_error
            assert result[WORK]["addresses"] == ([V4] if remaining > 0 else [])
            assert result[HOME]["addresses"] == ([V6] if remaining > 0 else [])
        await bus.release_name(nm)
        assert not await views(provider) and provider.last_discovery_error
    finally:
        bus.disconnect()
        await bus.wait_for_disconnect()
        bus._sock.close()


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform not in ("darwin", "linux"), reason="requires interface binding")
async def test_dns_uses_lease_sources_and_drops_late_answers(monkeypatch, clock):
    private = os.getenv("PYTAPS_DHCP4_FD")
    interface = "client0" if private else LO
    sources = {V4: V4, "fd00:1::1": "fd00:1::1", V6: V6}
    if private:
        fd4 = os.dup(int(private))
        fd6 = os.dup(int(os.environ["PYTAPS_RA_FDS"].split(",")[2]))
    else:
        # Replay the same policy with the sockets mapped to local test peers.
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        fd4, fd6 = sock.detach(), None
        info = {"index": socket.if_nametoindex(LO), "available": True, "addresses": list(sources)}
        monkeypatch.setattr(taps.NativeSystemPolicyProvider, "snapshot", lambda self: taps.SystemPolicySnapshot(
            interfaces={LO: info}))
        sources = {V4: "127.0.0.1", "fd00:1::1": "::1", V6: "::1"}

    async def forbidden(*args, **kwargs):
        pytest.fail("unscoped DNS lookup")

    pre = template()
    ctx = pre.connection_context
    monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
    provider = taps.RouterAdvertisementPolicyProvider(interface, listen=False,
                                                       dns_routes={WORK: ["split.test"], HOME: ["."]})
    assert feed(provider, packet(pvd(WORK, flags=0x40), prefix(1)), interface=interface)
    assert feed(provider, packet(pvd(HOME), prefix(2), ra_flags=0xc0), interface=interface)
    provider.update_dhcpv4(interface, lifetime=30, **LEASE)
    provider.update_dhcpv6(interface, addresses={V6: 100}, dns_servers=[DNS6], information_lifetime=90)

    async def refresh():
        snapshot = await provider.snapshot()
        if not private:
            servers = {DNS4: work.server, DNS6: home.server}
            for row in snapshot.interfaces[interface]["views"].values():
                row["addresses"] = [sources[value] for value in row["addresses"]]
                row["dnsServers"] = [servers[s["address"]] for s in row["dnsServers"]]
        ctx.apply_system_policy(snapshot)
        return {ep.network_view: ep for ep in ctx.get_system_local_endpoints() if ":" in ep.address}

    async def query(path, host):
        return await lookup(pre, path, host, 443, "tcp", socket.AF_INET6)

    async with dns_peer(fd4) as work, dns_peer(fd6) as home:
        paths = await refresh()
        # AAAA on an IPv6 application path, but only a DHCPv4 resolver.
        assert (await query(paths[WORK], "a.split.test"))[1] == "dns"
        assert (await query(paths[HOME], "outside.example"))[1] == "dns"
        assert work.sources == [sources[V4]] and home.sources == [sources[V6]]
        provider.update_dhcpv4(interface, lifetime=60, **LEASE)
        await refresh()
        assert (await query(paths[WORK], "a.split.test"))[1] == "cache"
        work.hold = True
        work.arrived.clear()
        pending = asyncio.create_task(query(paths[WORK], "late.split.test"))
        try:
            await asyncio.wait_for(work.arrived.wait(), 2)
            assert feed(provider, packet(pvd(HOME, flags=0x40), ra_flags=0xc0), interface=interface)
            paths = await refresh()
            work.transport.sendto(*work.pending)
            with pytest.raises(OSError):
                await asyncio.wait_for(pending, 2)
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
        for path in paths.values():
            with pytest.raises(OSError):
                await query(path, "a.split.test")
        # An expired stateless lease cannot use its cached answer or another DNS server.
        assert (await query(paths[HOME], "outside.example"))[1] == "dns"
        clock.now += 90
        paths = await refresh()
        with pytest.raises(OSError):
            await query(paths[HOME], "outside.example")
        assert work.sources == [sources[V4]] * 2
        assert home.queries and all(name == "outside.example." for _, name, _ in home.queries)
