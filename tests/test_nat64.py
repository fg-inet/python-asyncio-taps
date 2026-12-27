"""RFC 8305 Section 7: scoped local synthesis and real NAT64 delivery."""
import asyncio
import ipaddress
import os
import re
import socket
import subprocess
from contextlib import asynccontextmanager

import pytest
from test_dns_srv import ServiceDNS
from test_happy_eyeballs import ORIGIN, PROTOCOLS, V6, check_winner, client, server
from test_scoped_dns import LO, authority, leaves

import pytaps as taps
from pytaps import nat64, racing, resolver


pytestmark = pytest.mark.asyncio
WIRE = pytest.mark.skipif(not os.getenv("PYTAPS_NAT64"), reason="requires isolated Linux TAYGA namespace")
PREFIX = nat64.DISCOVERY_NAME, "AAAA"
V4_PEER = "198.51.100.2"
V6_PEER = "2001:db8:64:2::c633:6402"
SOURCE = "2001:db8:64:1::1"
STALL = "2001:db8:64:9::9"
MARKER = "2001:db8:64:2::c000:aa"


@asynccontextmanager
async def dns64():
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.bind((V6, 0))
    async with authority(sock, factory=ServiceDNS) as ns:
        ns.bindings[PREFIX] = 60, [MARKER, "2001:db8:64:2::c000:ab"]
        ns.addresses[ORIGIN] = {"A": V4_PEER}
        yield ns


def attach(pre, ns, *, source=V6, network="office", public=None):
    interfaces = {LO: {"addresses": [source], "networkId": network, "pvdId": "vpn"}}
    if source == V6:
        interfaces[LO]["nat64"] = True  # Simulate IPv6-only inventory on loopback.
    if public:
        interfaces["public"] = {"addresses": ["2001:db8:ff::1"], "dnsServers": [public.server]}
    pre.connection_context.apply_system_policy({
        "interfaces": interfaces, "pvds": {"vpn": {"dnsServers": [ns.server]}},
    })


def template(ns, protocol="tcp", port=443, *, literal=False, source=V6):
    pre = client(protocol, port)
    if literal:
        pre.remote_endpoint = taps.RemoteEndpoint().with_protocol(protocol).with_address(V4_PEER).with_port(port)
        if protocol != "tcp":
            pre.security_parameters.set_server_name("localhost")
    pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
    attach(pre, ns, source=source)
    return pre


@pytest.mark.parametrize("prefix,expected", [
    ("2001:db8::/32", "2001:db8:c633:6402::"),
    ("2001:db8:ab00::/40", "2001:db8:abc6:3364:2::"),
    ("2001:db8:abcd::/48", "2001:db8:abcd:c633:64:200::"),
    ("2001:db8:abcd:ef00::/56", "2001:db8:abcd:efc6:33:6402::"),
    ("2001:db8:abcd:ef01::/64", "2001:db8:abcd:ef01:c6:3364:200:0"),
    ("2001:db8:64:2::/96", V6_PEER),
])
async def test_prefix_formats(prefix, expected):
    network = ipaddress.IPv6Network(prefix)
    first, second = [str(nat64.embed(network, ipaddress.IPv4Address(ip))) for ip in nat64.MARKERS]
    answers = [(socket.AF_INET6, address) for address in (first, second, MARKER)]
    networks = nat64.prefixes(answers)
    assert networks == list(dict.fromkeys([network, ipaddress.IPv6Network("2001:db8:64:2::/96")]))
    assert str(nat64.embed(network, ipaddress.IPv4Address(V4_PEER))) == expected


async def test_reject_invalid_prefixes_and_non_global_well_known_destinations():
    invalid = ["::ffff:192.0.0.170", "2001:db8::c000:ac", "2001:db8::1:c000:aa:1",
               "fe80::c000:ab", "ff02::c000:aa", "2001:c000:aa::c000:aa"]
    assert not nat64.prefixes([(socket.AF_INET6, ip) for ip in invalid])
    assert nat64.prefixes([(socket.AF_INET6, "64:ff9b::c000:aa")]) == [nat64.WELL_KNOWN]
    rows = [(socket.AF_INET, ip) for ip in ("10.0.0.2", "127.0.0.1", "224.1.1.1", "8.8.8.8")]
    assert list(nat64.synthesize([nat64.WELL_KNOWN], rows)) == [(socket.AF_INET6, "64:ff9b::808:808")]


@PROTOCOLS
@pytest.mark.parametrize("ttl", [0, 1])
async def test_literal_discovery_and_expiry(protocol, ttl):
    async with dns64() as ns:
        ns.bindings[PREFIX] = ttl, [MARKER]
        pre = template(ns, protocol, literal=True)
        _, (endpoint,) = await pre.resolve()
        assert endpoint.address == V6_PEER and endpoint.interface == LO and endpoint.host_name == V4_PEER
        first, = await leaves(pre)
        assert first.remote_address == V6_PEER and first.resolution_source == "nat64"
        assert ns.queries == [PREFIX] * (1 if ttl else 2)
        if ttl:
            await asyncio.sleep(1.05)
            with pytest.raises(OSError, match="expired"):
                await resolver.check_translation(pre, first.local_endpoint, endpoint)
        ns.bindings[PREFIX] = 60, ["2001:db8:64:3::c000:ab"]
        fresh, = await leaves(pre)
        assert fresh.remote_address == "2001:db8:64:3::c633:6402"
        assert ns.queries == [PREFIX] * (2 if ttl else 3)


@PROTOCOLS
async def test_native_first_never_starts_synthesis(protocol):
    async with dns64() as ns, server(V6, protocol) as (port, received):
        ns.addresses[ORIGIN]["AAAA"] = V6
        conn = await template(ns, protocol, port).initiate_with_send(b"winner", timeout=4)
        try:
            await check_winner(conn, V6, received)
            assert ns.queries == [(ORIGIN, "AAAA")]
        finally:
            await conn.close()


async def test_multiple_prefixes_keep_dns_order_and_interface_only_source():
    async with dns64() as ns:
        pre = template(ns, literal=True)
        pre.transport_properties = taps.TransportProperties()
        pre.local_endpoint = taps.LocalEndpoint().with_interface(LO)
        ns.bindings[PREFIX] = 60, ["2001:db8:64:5::c000:aa", MARKER]
        _, endpoints = await pre.resolve()
        assert {e.address for e in endpoints} == {V6_PEER, "2001:db8:64:5::c633:6402"}
        # Use precisely the order observed on the wire (RRsets can shuffle).
        view = endpoints[0]._nat64[0]
        answers = pre.connection_context.get_cached_resolution((view, nat64.DISCOVERY_NAME, None, socket.AF_INET6))
        assert [e.address for e in endpoints] == [ip for _, ip in nat64.synthesize(
            nat64.prefixes(answers), [(socket.AF_INET, V4_PEER)])]
        assert [c.remote_address for c in await leaves(pre)] == [e.address for e in endpoints]


async def test_dual_stack_and_disabled_paths_do_not_discover_prefix():
    async with dns64() as ns:
        pre = template(ns, literal=True)
        for policy in ({"addresses": [V6, "127.0.0.1"], "nat64": True},
                       {"addresses": [SOURCE], "nat64": False}):
            pre.connection_context.apply_system_policy({
                "interfaces": {LO: {**policy, "pvdId": "vpn"}},
            })
            _, (endpoint,) = await pre.resolve()
            assert endpoint.address == V4_PEER
            assert all(c.remote_address == V4_PEER for c in await leaves(pre))
            assert not ns.queries


@PROTOCOLS
async def test_required_vpn_never_borrows_a_prefix_or_uses_system_dns(monkeypatch, protocol):
    async def forbidden(*args, **kwargs):
        pytest.fail("unexpected system resolver")

    async with dns64() as public, dns64() as vpn:
        pre = template(vpn, protocol)
        attach(pre, vpn, public=public)
        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        vpn.bindings.pop(PREFIX)
        assert not await leaves(pre)
        assert vpn.queries == [(ORIGIN, "AAAA"), (ORIGIN, "A"), PREFIX]
        assert not public.queries
        assert all(key[0].interface == LO for key in pre.connection_context.resolution_cache)


@PROTOCOLS
async def test_changed_network_discard_inflight_and_queued_synthesis(protocol):
    async with dns64() as ns:
        pre = template(ns, protocol, literal=True)
        old, = await leaves(pre)
        attach(pre, ns, network="new")
        ns.block.add(nat64.DISCOVERY_NAME)
        pending = asyncio.create_task(leaves(pre))
        await asyncio.wait_for(ns.blocked.wait(), 1)
        attach(pre, ns, network="another")
        ns.transport.sendto(*ns.pending)
        assert not await pending
        ns.block.clear()
        ns.bindings[PREFIX] = 60, ["2001:db8:64:4::c000:aa"]
        new, = await leaves(pre)
        assert new.remote_address == "2001:db8:64:4::c633:6402"
        assert ns.queries == [PREFIX] * 3
        conn = taps.Connection(pre)
        try:
            with pytest.raises(OSError, match="changed"):
                await conn._open_candidate(old)
        finally:
            conn._fail_initiate(RuntimeError("test cleanup"))


@PROTOCOLS
async def test_cancel_prefix_lookup(protocol):
    async with dns64() as ns:
        ns.block.add(nat64.DISCOVERY_NAME)
        pre = template(ns, protocol, literal=True)
        conn = await pre.initiate()
        await asyncio.wait_for(ns.blocked.wait(), 1)
        workers = list(conn._resolution_tasks)
        conn.abort()
        await conn.wait_closed(timeout=2)
        ns.transport.sendto(*ns.pending)
        await asyncio.sleep(0)
        assert workers and all(task.done() for task in workers)
        assert not conn._resolution_tasks and not conn.pending and not conn._race_gates
        assert not pre.connection_context.resolution_cache


def counters():
    def packets(direction):
        stats = subprocess.check_output(
            ["tc", "-s", "filter", "show", "dev", "nat64", direction], text=True, timeout=2,
        )
        counts = re.findall(r"Sent \d+ bytes (\d+) pkt", stats)
        assert len(counts) == 1, stats
        return int(counts[0])

    return packets("egress"), packets("ingress")


@WIRE
@PROTOCOLS
async def test_cancel_stalled_fallback_before_translation(protocol):
    async with dns64() as ns, server(V4_PEER, protocol) as (port, received):
        ns.addresses[ORIGIN]["AAAA"] = STALL
        ns.block.add(nat64.DISCOVERY_NAME)
        pre = template(ns, protocol, port, source=SOURCE)
        start = counters()
        conn = await pre.initiate_with_send(b"never")
        try:
            await asyncio.wait_for(ns.blocked.wait(), 5)
            assert conn.pending and conn._resolution_tasks
        finally:
            conn.abort()
            await conn.wait_closed(timeout=3)
        ns.transport.sendto(*ns.pending)
        await asyncio.sleep(.05)
        assert counters() == start and received.empty()
        assert not conn._resolution_tasks and not conn.pending and not conn._race_gates


@WIRE
@PROTOCOLS
@pytest.mark.parametrize("change", ["ttl", "network"])
async def test_wire_rotate_vpn_prefix(protocol, change):
    async with dns64() as public, dns64() as vpn, server(V4_PEER, protocol) as (port, received):
        pre = template(vpn, protocol, port, literal=True, source=SOURCE)
        attach(pre, vpn, source=SOURCE, public=public)
        vpn.bindings[PREFIX] = 1 if change == "ttl" else 60, ["2001:db8:64:3::c000:aa"]
        _, (old,) = await pre.resolve()
        assert old.address == "2001:db8:64:3::c633:6402"
        vpn.bindings[PREFIX] = 60, [MARKER]
        if change == "ttl":
            await asyncio.sleep(1.05)
        else:
            attach(pre, vpn, network="new", source=SOURCE, public=public)
        initial = counters()
        conn = await pre.initiate_with_send(b"winner", timeout=4)
        try:
            await check_winner(conn, V6_PEER, received)
            assert all(after > before for after, before in zip(counters(), initial))
            assert vpn.queries == [PREFIX, PREFIX] and not public.queries
        finally:
            await conn.close()


@WIRE
@PROTOCOLS
@pytest.mark.parametrize("case", ["literal", "dns64", "nodata", "broken", "stall"])
async def test_translation_on_wire(protocol, case):
    async with dns64() as ns, server(V4_PEER, protocol) as (port, received):
        if case in ("dns64", "broken", "stall"):
            ns.addresses[ORIGIN]["AAAA"] = {
                "dns64": V6_PEER, "broken": "2001:db8:64:8::1", "stall": STALL,
            }[case]
        pre = template(ns, protocol, port, literal=case == "literal", source=SOURCE)
        initial = counters()
        start = pre.loop.time()
        conn = await pre.initiate_with_send(b"winner", timeout=7)
        try:
            await check_winner(conn, V6_PEER, received)
            assert conn.local_endpoint.address == SOURCE
            assert all(after > before for after, before in zip(counters(), initial))
            if case == "literal":
                assert ns.queries == [PREFIX]
            elif case == "dns64":
                assert ns.queries == [(ORIGIN, "AAAA")]
            else:
                assert ns.queries == [(ORIGIN, "AAAA"), (ORIGIN, "A"), PREFIX]
            if case == "stall":
                assert pre.loop.time() - start >= racing.LOCAL_SYNTHESIS_DELAY
            assert received.empty()
            print(f"NAT64: {protocol} {case} {SOURCE} -> {V6_PEER} -> {V4_PEER}; queries={ns.queries}")
        finally:
            await conn.close()
