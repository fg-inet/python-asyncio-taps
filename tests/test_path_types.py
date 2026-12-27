"""RFC 9622 sections 6.2.11-12: instance and category selection."""
import asyncio
import os
import socket
import sys

import pytest
from test_happy_eyeballs import ORIGIN, PROTOCOLS, V4, V6, check_winner, client, server
from test_network_views import networks
from test_pvd import nm, nm_row, services
from test_scoped_dns import LO, leaves

import pytaps as taps
from pytaps import pvd, racing
from pytaps.utility import rank_path_candidates


def inventory():
    ctx = taps.ConnectionContext()
    ctx.apply_system_policy({
        "interfaces": {
            # Literal names are intentionally the opposite of their types.
            "wifi": {"interfaceType": "gsm", "addresses": ["192.0.2.1"], "pvdId": "vpn"},
            "cellular": {"interfaceType": "802-11-wireless", "addresses": ["192.0.2.2"], "pvdId": "office"},
        },
        "pvds": {"vpn": {"pvdType": "link"}, "office": {"pvdTypes": ["corporate", "vpn"]}},
    })
    return ctx


def ranked(ctx, props):
    return [label for label, _ in rank_path_candidates(ctx.get_system_local_endpoints(), props, ctx)]


@pytest.mark.parametrize("kind,value", [("interface", "Wi-Fi"), ("pvd", "VPN")])
@pytest.mark.parametrize("level,expected", [
    ("require", ["cellular"]), ("prohibit", ["wifi"]),
    ("prefer", ["cellular", "wifi"]), ("avoid", ["wifi", "cellular"]),
])
def test_type_preferences_do_not_match_literal_ids(kind, value, level, expected):
    ctx = inventory()
    props = taps.TransportProperties()
    getattr(props, f"add_{kind}_type_preference")(value, level)
    assert ranked(ctx, props) == expected
    clone = props.clone()
    props.default(kind)
    assert ranked(ctx, clone) == expected
    getattr(props, f"add_{kind}_preference")("wifi" if kind == "interface" else "vpn", "require")
    assert ranked(ctx, props) == ["wifi"]


def test_selector_round_trip_and_invalid_types():
    props = taps.TransportProperties()
    props.set_property("interface", [("require", taps.InterfaceType("wired ethernet"))])
    props.set_property("pvd", [("prefer", taps.PvDType("VoIP"))])
    assert props.get("interface") == {(taps.PreferenceLevel.REQUIRE, taps.InterfaceType("ethernet"))}
    assert props.get("pvd") == {(taps.PreferenceLevel.PREFER, taps.PvDType("voip"))}
    for bad in (None, "", " ", "unknown", 12):
        with pytest.raises(ValueError):
            props.add_interface_type_preference(bad, "require")
        with pytest.raises(ValueError):
            props.add_pvd_type_preference(bad, "require")
    with pytest.raises(ValueError):
        props.add_interface_preference(taps.PvDType("vpn"), "require")
    with pytest.raises(ValueError):
        props.set_property("pvd", [("avoid", taps.InterfaceType("wifi"))])


@pytest.mark.parametrize("prop,value", [("interface", "wifi"), ("pvd", "vpn")])
def test_conflicting_requirements_and_prohibition_override(prop, value):
    ctx = inventory()
    props = taps.TransportProperties()
    choose = getattr(props, f"add_{prop}_type_preference")
    choose(value, "require")
    getattr(props, f"add_{prop}_preference")(value, "require")
    assert not ranked(ctx, props)
    props.default(prop)
    choose(value, "require")
    choose(value, "prohibit")
    choose(value, "prefer")
    assert not ranked(ctx, props)
    props.default(prop)
    choose(value, "prefer")
    choose(value, "avoid")
    assert ranked(ctx, props) == ranked(ctx, taps.TransportProperties())


def test_instance_and_type_requirements_are_independent():
    ctx = inventory()
    props = taps.TransportProperties().add_interface_type_preference("cellular", "require")
    props.add_pvd_type_preference("corporate", "require")
    assert not ranked(ctx, props)
    props.add_interface_type_preference("wifi", "require")
    assert ranked(ctx, props) == ["cellular"]
    props.add_pvd_type_preference("vpn", "prohibit")
    assert not ranked(ctx, props)


@pytest.mark.parametrize("kind,value", [("interface", "wifi"), ("pvd", "vpn"), ("pvd", "metered")])
@pytest.mark.parametrize("mode", ["require", "prohibit", "prefer", "avoid"])
def test_missing_metadata_is_not_evidence(kind, value, mode):
    ctx = taps.ConnectionContext()
    ctx.apply_system_policy({"interfaces": {"wifi": {"addresses": [V4], "interfaceType": "unknown",
                                                       "metered": "no", "pvdId": "vpn"}}})
    props = taps.TransportProperties()
    getattr(props, f"add_{kind}_type_preference")(value, mode)
    assert ranked(ctx, props) == ([] if mode in ("require", "prohibit") else ["wifi"])


def test_metering_is_not_inferred_from_technology_and_is_independent_of_vpn():
    ctx = inventory()
    props = taps.TransportProperties().add_pvd_type_preference("metered", "prohibit")
    assert not ranked(ctx, props)
    ctx.set_pvd_policy("vpn", pvd_type="link", metered=False)
    ctx.set_pvd_policy("office", pvd_types=["vpn"], metered=True)
    assert ranked(ctx, props) == ["wifi"]  # the unmetered GSM path
    props.add_pvd_type_preference("vpn", "require")
    assert not ranked(ctx, props)
    ctx.set_pvd_policy("office", pvd_type="vpn", metered=False)
    assert ranked(ctx, props) == ["cellular"]


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_native_types_and_multiple_services_on_one_interface(platform):
    if platform == "linux":
        rows = [nm_row("192.0.2.53", "."), nm_row("192.0.2.54", "split.test", vpn=True)]
        domains = pvd.nm_domains(nm(rows))
        link = taps.NetworkManagerPolicyResolver.parse(
            f"GENERAL.DEVICE:{LO}\nGENERAL.TYPE:ethernet\nGENERAL.METERED:no"
        )[LO]
    else:
        records = services("192.0.2.53", "192.0.2.54")
        records["Setup:/Network/Service/home/Interface"] = {"Type": "Ethernet"}
        records["Setup:/Network/Service/work/Interface"] = {"Type": "VPN"}
        domains = pvd.darwin_domains(records)
        link = {"interfaceType": "wired"}
    assert [domain.pvd_type for domain in domains] == ["link", "vpn"]
    interfaces = {LO: {**link, "addresses": [V4, V6], "available": True, "views": {}}}
    taps.ProvisioningDomainPolicyProvider()._populate(interfaces, domains)
    ctx = taps.ConnectionContext()
    ctx.apply_system_policy({"interfaces": interfaces})
    props = taps.TransportProperties().add_interface_type_preference("Wired Ethernet", "require")
    props.add_pvd_type_preference("vpn", "require")
    assert set(ranked(ctx, props)) == {f"{LO}@{domains[1].name}"}


def test_missing_platform_metering_does_not_create_an_unmetered_path():
    linux = taps.NetworkManagerPolicyResolver.parse("GENERAL.DEVICE:eth0\nGENERAL.METERED:--")
    assert "metered" not in linux["eth0"]
    source = object.__new__(taps.DarwinNetworkPathEventSource)
    source._path_flags = {}
    source._enumerate_interfaces = lambda path, add: add("en0")
    source._get_interface_name = lambda interface: interface
    source._get_interface_type = lambda interface: 123
    source._interface_types = {}
    source._path_statuses = {}
    source._get_path_status = lambda path: 0
    row = source._policies_for_path(None, "default")["en0"]
    assert "metered" not in row and row["interfaceType"] == "unknown"


def attach(pre, public, vpn, hosts=(V4,), *, outside="link", work="vpn", medium="wifi"):
    pre.connection_context.apply_system_policy({
        "interfaces": {LO: {
            "addresses": list(hosts), "interfaceType": medium,
            "pvdType": "vpn", "dnsServers": [public.server],  # must not bleed into child views
            "views": {
                "outside": {"pvdId": "isp", "dnsServers": [public.server],
                            **({"pvdType": outside} if outside else {})},
                "work": {"pvdId": "office", "dnsServers": [vpn.server], "pvdType": work},
            },
        }},
    })


SCOPED = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="requires scoped DNS")


@SCOPED
@pytest.mark.asyncio
@PROTOCOLS
@pytest.mark.parametrize("host", [V4, V6])
async def test_required_types_resolve_and_initiate_without_fallback(protocol, host, monkeypatch):
    async def forbidden(*args, **kwargs):
        pytest.fail("unscoped DNS query")

    async with networks() as (public, vpn), server(host, protocol) as (port, received):
        pre = client(protocol, port)
        pre.transport_properties.add_interface_type_preference("Wi-Fi", "require")
        pre.transport_properties.add_pvd_type_preference("vpn", "require")
        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        attach(pre, public, vpn, (host,), outside=None, medium="gsm")
        with pytest.raises(OSError):
            await pre.resolve()
        assert not await leaves(pre)
        assert not public.queries and not vpn.queries
        attach(pre, public, vpn, (host,), outside=None)
        vpn.refuse.add(ORIGIN)
        assert not await leaves(pre) and vpn.queries and not public.queries
        vpn.refuse.clear()
        _, (answer,) = await pre.resolve()
        assert answer.network_view == "work"
        conn = await pre.initiate_with_send(b"winner", timeout=4)
        try:
            await check_winner(conn, host, received)
            assert conn.local_endpoint.network_view == "work"
            assert not public.queries
        finally:
            await conn.close()


@SCOPED
@pytest.mark.asyncio
@PROTOCOLS
@pytest.mark.parametrize("level,expected", [("prefer", "work"), ("avoid", "outside")])
async def test_soft_type_orders_race_and_retains_backup(protocol, level, expected):
    async with networks() as (public, vpn), server(V4, protocol) as (port, received):
        pre = client(protocol, port)
        pre.transport_properties.add_pvd_type_preference("vpn", level)
        attach(pre, public, vpn)
        candidates = await leaves(pre)
        assert [c.local_endpoint.network_view for c in candidates] == [expected, "outside" if expected == "work" else "work"]
        conn = await pre.initiate_with_send(b"winner", timeout=4)
        try:
            await check_winner(conn, V4, received)
            assert conn.local_endpoint.network_view == expected
        finally:
            await conn.close()


@SCOPED
@pytest.mark.asyncio
@PROTOCOLS
@pytest.mark.parametrize("level", ["prefer", "avoid"])
async def test_soft_type_preserves_fallback_after_dns_failure(protocol, level):
    async with networks() as (public, vpn), server(V4, protocol) as (port, received):
        pre = client(protocol, port)
        pre.transport_properties.add_pvd_type_preference("vpn", level)
        attach(pre, public, vpn)
        first = vpn if level == "prefer" else public
        first.refuse.add(ORIGIN)
        conn = await pre.initiate_with_send(b"winner", timeout=4)
        try:
            await check_winner(conn, V4, received)
            assert public.queries and vpn.queries
            assert conn.local_endpoint.network_view == ("outside" if level == "prefer" else "work")
        finally:
            await conn.close()


@SCOPED
@pytest.mark.asyncio
@PROTOCOLS
async def test_live_type_change_while_dns_pending(protocol):
    async with networks() as (public, vpn), server(V4, protocol) as (port, received):
        pre = client(protocol, port)
        pre.transport_properties.add_pvd_type_preference("vpn", "require")
        attach(pre, public, vpn, outside="vpn")
        for ns in (public, vpn):
            ns.block.add(ORIGIN)
        conn = await pre.initiate_with_send(b"winner")
        try:
            await asyncio.wait_for(asyncio.gather(public.blocked.wait(), vpn.blocked.wait()), 2)
            attach(pre, public, vpn, outside="link")
            public.transport.sendto(*public.pending)
            vpn.transport.sendto(*vpn.pending)
            await conn.wait_ready(timeout=4)
            await check_winner(conn, V4, received)
            assert conn.local_endpoint.network_view == "work"
            assert {key[0].name for key in pre.connection_context.resolution_cache} == {"work"}
        finally:
            await conn.close()


@SCOPED
@pytest.mark.asyncio
@PROTOCOLS
async def test_live_type_change_while_handshakes_overlap(protocol, monkeypatch):
    entered, cancelled, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    starts = set()

    class Hold(taps.Framer):
        async def start(self, connection):
            name = connection.local_endpoint.network_view
            starts.add(name)
            if len(starts) == 2:
                entered.set()
            if name == "outside":
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()
            else:
                await release.wait()

    async with networks() as (public, vpn), server(V4, protocol) as (port, received):
        pre = client(protocol, port)
        pre.transport_properties.add_pvd_type_preference("link", "prohibit")
        attach(pre, public, vpn, outside="vpn")
        pre.add_framer(Hold())
        monkeypatch.setattr(racing, "MAX_ATTEMPTS", 2)
        conn = await pre.initiate_with_send(b"winner")
        try:
            await asyncio.wait_for(entered.wait(), 3)
            attach(pre, public, vpn, outside=None)
            await asyncio.wait_for(cancelled.wait(), 2)
            release.set()
            await conn.wait_ready(timeout=4)
            assert conn.local_endpoint.network_view == "work"
            assert not conn.pending and not conn._resolution_tasks
            while True:
                item = await asyncio.wait_for(received.get(), 2)
                data = item if protocol == "tcp" else item[-1]
                if data:
                    assert data == b"winner"
                    break
        finally:
            await conn.close()


@SCOPED
@pytest.mark.asyncio
@PROTOCOLS
async def test_interface_type_revoked_during_dns_without_named_views(protocol):
    async with networks() as (public, vpn):
        pre = client(protocol, 443)
        pre.transport_properties.add_interface_type_preference("cellular", "prohibit")

        def update(medium, ns):
            pre.connection_context.apply_system_policy({
                "interfaces": {LO: {"addresses": [V4], "interfaceType": medium, "dnsServers": [ns.server]}},
            })

        update("wifi", vpn)
        vpn.block.add(ORIGIN)
        conn = await pre.initiate_with_send(b"never")
        try:
            await asyncio.wait_for(vpn.blocked.wait(), 2)
            update("gsm", public)
            with pytest.raises(OSError, match="System Policy"):
                await conn.wait_ready(timeout=1)
            vpn.transport.sendto(*vpn.pending)
            await asyncio.sleep(0)
            assert not pre.connection_context.resolution_cache and not conn._resolution_tasks
            assert not await leaves(pre)
            assert not public.queries
            update("wired", vpn)
            vpn.block.clear()
            assert await leaves(pre)
        finally:
            await conn.close()


@pytest.mark.skipif(not os.getenv("PYTAPS_VIEW_MARKS"), reason="requires private Linux routing controls")
@pytest.mark.asyncio
@PROTOCOLS
async def test_type_selected_kernel_mark(protocol):
    async with networks() as (public, vpn), server(V4, protocol) as (port, received):
        pre = client(protocol, port)
        pre.connection_context.apply_system_policy({"interfaces": {LO: {
            "addresses": [V4], "interfaceType": "ethernet", "views": {
                "outside": {"dnsServers": [public.server], "pvdType": "link", "routingMark": 42},
                "work": {"dnsServers": [vpn.server], "pvdType": "vpn", "routingMark": 77},
            },
        }}})
        pre.transport_properties.add_interface_type_preference("wired", "require")
        pre.transport_properties.add_pvd_type_preference("vpn", "require")
        conn = await pre.initiate(timeout=4)
        try:
            transport = (conn.quic_association.protocol._transport if protocol == "quic"
                         else conn.transports[0].transport)
            assert transport.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == 77
            await conn.send(b"winner")
            await check_winner(conn, V4, received)
            assert vpn.queries == [(ORIGIN, "A")] and not public.queries
        finally:
            await conn.close()
