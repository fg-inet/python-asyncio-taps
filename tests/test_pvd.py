"""Native provisioning domain discovery with independent DNS counters."""
import asyncio
import os
import socket
import sys
import warnings

import pytest
from test_scoped_dns import LO, authority, leaves, template

import pytaps as taps
from pytaps import pvd, resolved
from pytaps.dns_tls import TLSResolver


def variant(signature, data):
    return {"type": signature, "data": data}


def nm_row(server, suffix, *, priority=100, vpn=False):
    return {"interface": variant("s", LO), "vpn": variant("b", vpn),
            "priority": variant("i", priority), "domains": variant("as", ["~" + suffix]),
            "nameservers": variant("as", [server])}


def nm(rows, mode="default"):
    return {"Mode": variant("s", mode), "Configuration": variant("aa{sv}", rows)}


def services(public, private, *, signature="office"):
    store = {"State:/Network/Global/IPv4": {"PrimaryService": "home"}}
    for service, server in (("home", public), ("work", private)):
        if not server:
            continue
        prefix = "State:/Network/Service/" + service
        store[prefix + "/IPv4"] = {"InterfaceName": LO, "Addresses": ["127.0.0.1"],
                                    "NetworkSignature": signature if service == "work" else "home"}
        store[prefix + "/IPv6"] = {"InterfaceName": LO, "Addresses": ["::1"]}
        store[prefix + "/DNS"] = {"ServerAddresses": [server], "InterfaceName": LO}
        if service == "work":
            store[prefix + "/DNS"]["SupplementalMatchDomains"] = ["split.test"]
    return store


def test_native_policy_never_invents_dns_provenance():
    rows = [nm_row("192.0.2.53", "."), nm_row("192.0.2.54", "split.test", vpn=True)]
    servers = (TLSResolver("192.0.2.54", 853, "vpn.example"), TLSResolver("192.0.2.53", 853, "isp.example"))
    link = resolved.LinkDNS(1, servers, ("split.test",), True)
    home, work = pvd.nm_domains(nm(rows), {LO: link})
    assert home.servers == servers[1:] and work.servers == servers[:1]
    assert all(not d.servers for d in pvd.nm_domains(nm(rows), {}))
    with pytest.raises(ValueError, match="Ambiguous"):
        pvd.nm_domains(nm(rows + [rows[-1]]))
    rows[1]["priority"]["data"] = -50
    home, work = pvd.nm_domains(nm(rows))
    assert not home.servers and work.servers
    store = services("192.0.2.53", "192.0.2.54")
    store["State:/Network/Service/work/DNS"]["InterfaceName"] = "wrong"
    assert not pvd.darwin_domains(store)[1].servers
    del store["State:/Network/Service/work/IPv4"]
    del store["State:/Network/Service/work/IPv6"]
    with pytest.raises(ValueError, match="no attached interface"):
        pvd.darwin_domains(store)


@pytest.mark.asyncio
async def test_conflicting_routes_stay_reserved_and_recover(monkeypatch):
    pre = template()
    ctx = pre.connection_context
    provider = taps.ProvisioningDomainPolicyProvider(platform_policy_resolver=False)
    rows = [nm_row("192.0.2.53", "."), nm_row("192.0.2.54", "split.test", vpn=True),
            nm_row("192.0.2.55", "split.test")]

    async def discover(interfaces):
        return pvd.nm_domains(nm(rows))

    monkeypatch.setattr(provider, "_discover", discover)
    ctx.apply_system_policy(await provider.snapshot())
    paths = ctx.get_system_local_endpoints()
    assert paths and not any(pvd.network_views.accepts(ctx, path, "api.split.test") for path in paths)
    assert not any(pvd.network_views.accepts(ctx, path, "printer.local") for path in paths)
    rows[1]["priority"]["data"] = 50
    ctx.apply_system_policy(await provider.snapshot())
    owners = {ep.network_view for ep in ctx.get_system_local_endpoints()
              if pvd.network_views.accepts(ctx, ep, "api.split.test")}
    assert owners == {"nm:" + LO + ":vpn:split.test"}


@pytest.mark.asyncio
async def test_new_private_route_invalidates_previously_resolved_default_endpoint(monkeypatch):
    pre = template()
    pre.local_endpoint = taps.LocalEndpoint().with_address("127.0.0.1")
    provider = taps.ProvisioningDomainPolicyProvider(platform_policy_resolver=False)
    monitor = taps.SystemPolicyMonitor(pre.connection_context, provider)
    rows = [nm_row("192.0.2.53", ".")]

    async def discover(interfaces):
        return pvd.nm_domains(nm(rows))

    monkeypatch.setattr(provider, "_discover", discover)
    async with authority() as public, authority() as private:
        peers = {"192.0.2.53": public, "192.0.2.54": private}
        monkeypatch.setattr(pvd, "_server", lambda server: peers[server[0]].server)
        await monitor.refresh()
        _, (old,) = await pre.resolve()
        rows.append(nm_row("192.0.2.54", "split.test", vpn=True))
        assert await monitor.refresh()
        _, (fresh,) = await pre.resolve()
        assert fresh.network_view != old.network_view
        pre.remote_endpoint = old
        assert not await leaves(pre)
        assert len(public.queries) == len(private.queries) == 1


@pytest.mark.asyncio
async def test_resolved_only_is_one_link_not_one_pvd_per_server(monkeypatch):
    async def names(*args, **kwargs):
        return [resolved.BUS]

    async def discover(interface, *, reserve_unsupported):
        assert reserve_unsupported
        if interface == "tunnel":
            raise OSError("Unidentified DNS policy")
        return resolved.LinkDNS(1, (("192.0.2.53", 53), ("192.0.2.54", 53)), ("a.test", "b.test"), False)

    monkeypatch.setattr(resolved, "_call", names)
    monkeypatch.setattr(resolved, "discover", discover)
    domain, = await pvd.linux_domains({LO: {"available": True}})
    assert len(domain.servers) == 2 and domain.routes == ("a.test", "b.test")
    with pytest.raises(OSError, match="Unidentified"):
        await pvd.linux_domains({LO: {"available": True}, "tunnel": {"available": True}})


@pytest.mark.asyncio
@pytest.mark.parametrize("platform", ["darwin", "linux"])
@pytest.mark.parametrize("family", ["127.0.0.1", "::1"])
async def test_native_service_lifecycle(platform, family, monkeypatch):
    provider = taps.ProvisioningDomainPolicyProvider(platform_policy_resolver=False)
    pre = template()
    ctx = pre.connection_context
    monitor = taps.SystemPolicyMonitor(ctx, provider)
    pre.local_endpoint = taps.LocalEndpoint().with_interface(LO).with_address(family)
    private = "192.0.2.54"
    signature = "office"
    failure = False

    async def discover(interfaces):
        if failure:
            raise OSError("Temporary service failure")
        if platform == "darwin":
            records = services("192.0.2.53", private, signature=signature)
            records["Setup:/Network/Service/work/Interface"] = {"Type": "VPN"}
            return pvd.darwin_domains(records)
        rows = [nm_row("192.0.2.53", ".")]
        if private:
            rows.append(nm_row(private, "split.test", vpn=True))
        ns = "org.freedesktop.NetworkManager"
        objects = {
            "/device": {ns + ".Device": {"IpInterface": variant("s", LO)}},
            "/active/" + signature: {ns + ".Connection.Active": {
                "State": variant("u", 2), "Devices": variant("ao", ["/device"]),
                "Uuid": variant("s", "work"), "Vpn": variant("b", True),
            }},
        }
        return pvd.nm_domains(nm(rows), profiles=pvd._active_profiles(objects))

    async def forbidden(*args, **kwargs):
        pytest.fail("unscoped DNS query")

    monkeypatch.setattr(provider, "_discover", discover)
    monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
    async with authority() as public, authority() as vpn, authority() as replacement:
        # Replay the native server addresses through separate local DNS sockets.
        peers = {"192.0.2.53": public, "192.0.2.54": vpn, "192.0.2.55": replacement}
        monkeypatch.setattr(pvd, "_server", lambda server: peers[server[0]].server)
        assert await monitor.refresh()
        assert not await monitor.refresh()
        first, = await leaves(pre)
        work = first.local_endpoint.network_view
        assert work.startswith("darwin:work" if platform == "darwin" else "nm:" + LO + ":vpn:")
        assert len(vpn.queries) == 1 and not public.queries
        pre.transport_properties.add_pvd_type_preference("vpn", "require")
        assert (await leaves(pre))[0].local_endpoint.network_view == work
        pre.remote_endpoint.with_hostname("outside.example")
        assert not await leaves(pre) and not public.queries
        pre.transport_properties.default("pvd")
        outside, = await leaves(pre)
        assert first.remote_address == outside.remote_address
        assert first.local_endpoint.address == outside.local_endpoint.address == family
        assert outside.dns_view != first.dns_view
        assert len(ctx.resolution_cache) == 2
        pre.remote_endpoint.with_hostname("new.split.test")
        vpn.hold = True
        vpn.arrived.clear()
        task = asyncio.create_task(pre.resolve())
        try:
            await asyncio.wait_for(vpn.arrived.wait(), 2)
            private = "192.0.2.55"
            assert await monitor.refresh()
            vpn.transport.sendto(*vpn.pending)
            with pytest.raises(OSError):
                await asyncio.wait_for(task, 2)
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        assert {k[0] for k in ctx.resolution_cache} == {outside.dns_view}
        fresh, = await leaves(pre)
        assert fresh.local_endpoint.network_view == work and fresh.dns_view != first.dns_view
        signature = "replacement"
        assert await monitor.refresh()
        assert (await leaves(pre))[0].dns_view != fresh.dns_view
        assert outside.dns_view in {k[0] for k in ctx.resolution_cache}
        pre.transport_properties.add_pvd_preference(work, taps.PreferenceLevel.REQUIRE)
        pre.remote_endpoint.with_hostname("outside.example")
        assert not await leaves(pre)
        pre.remote_endpoint.with_hostname("new.split.test")
        private = None
        assert await monitor.refresh()
        assert not await leaves(pre)
        # Even an unconstrained caller must not leak a withdrawn service's name.
        other = taps.Preconnection(remote_endpoint=pre.remote_endpoint, local_endpoint=pre.local_endpoint,
                                   connection_context=ctx, security_parameters=taps.SecurityParameters.disabled())
        assert not await leaves(other)
        other.remote_endpoint.with_hostname("outside.example")
        assert (await leaves(other))[0].resolution_source == "cache"
        failure = True
        assert await monitor.refresh() and provider.last_discovery_error
        assert not await leaves(other) and not ctx.resolution_cache
        failure = False
        private = "192.0.2.54"
        assert await monitor.refresh() and not provider.last_discovery_error
        assert len(public.queries) == 1


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform != "darwin", reason="requires configd")
async def test_live_darwin_snapshot_is_read_only():
    pytest.importorskip("SystemConfiguration")
    provider = taps.ProvisioningDomainPolicyProvider()
    policy = await provider.snapshot()
    assert provider.last_discovery_error is None
    assert policy.interfaces and all("views" in parent for parent in policy.interfaces.values())
    assert taps.ConnectionContext().apply_system_policy(policy)


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_PVD_BUS"), reason="requires disposable Linux bus and network")
async def test_linux_bus_dns_switch_and_withdrawal():
    with warnings.catch_warnings():
        # Debian's optional GLib loader still implements load_module on 3.11.
        warnings.filterwarnings("ignore", r"DynamicImporter.exec_module\(\) not found", ImportWarning)
        from dbus_next import Variant
    from dbus_next.aio import MessageBus
    from dbus_next.constants import PropertyAccess
    from dbus_next.service import ServiceInterface, dbus_property

    servers = ["192.0.2.53", "192.0.2.54"]

    class Manager(ServiceInterface):
        @dbus_property(access=PropertyAccess.READ)
        def Mode(self) -> "s":  # noqa: F821
            return "default"

        @dbus_property(access=PropertyAccess.READ)
        def Configuration(self) -> "aa{sv}":  # noqa: F722
            return [{k: Variant(v["type"], v["data"]) for k, v in
                     nm_row(address, "split.test" if n else ".", vpn=bool(n)).items()}
                    for n, address in enumerate(servers)]

    def peer(address):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((address, 53))
        return authority(sock)

    bus = await MessageBus().connect()
    try:
        bus.export("/org/freedesktop/NetworkManager/DnsManager",
                   Manager("org.freedesktop.NetworkManager.DnsManager"))
        await bus.request_name("org.freedesktop.NetworkManager")
        async with peer(servers[0]) as public, peer(servers[1]) as private, peer("192.0.2.55") as new:
            pre = template()
            pre.local_endpoint = taps.LocalEndpoint().with_address("192.0.2.1")
            provider = taps.ProvisioningDomainPolicyProvider(platform_policy_resolver=False)
            monitor = taps.SystemPolicyMonitor(pre.connection_context, provider)
            assert await monitor.refresh()
            assert not provider.last_discovery_error, provider.last_discovery_error
            pre.transport_properties.add_pvd_type_preference("vpn", "require")
            first, = await leaves(pre)
            assert private.queries and not public.queries
            servers[1] = "192.0.2.55"
            assert await monitor.refresh()
            second, = await leaves(pre)
            assert second.dns_view != first.dns_view and first.remote_address == second.remote_address
            assert new.queries
            servers.pop()
            assert await monitor.refresh()
            assert not await leaves(pre) and not public.queries
            pre.remote_endpoint.with_hostname("outside.example")
            assert not await leaves(pre) and not public.queries
            pre.transport_properties.default("pvd")
            assert await leaves(pre) and len(public.queries) == 1
    finally:
        bus.disconnect()
        await bus.wait_for_disconnect()
        bus._sock.close()
