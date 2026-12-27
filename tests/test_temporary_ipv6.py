"""RFC 9622 Section 6.2.13: address selection, not just interface capability."""
import asyncio
import ipaddress
import os
import ssl
import time
from contextlib import asynccontextmanager, suppress
from types import SimpleNamespace

import pytest
from test_happy_eyeballs import KEYS, PROTOCOLS, V6, alpn, client
from test_network_views import networks
from test_scoped_dns import LO, leaves

import pytaps as taps
from pytaps import ipv6_sources


TEMP = {"address": "2001:db8::2", "temporary": True}
STABLE = {"address": "2001:db8::1", "temporary": False}
UNKNOWN = {"address": "2001:db8::3"}
LEVELS = pytest.mark.parametrize("level", ["require", "prohibit", "prefer", "avoid"])


def configure(pre, interface, sources):
    pre.connection_context.apply_system_policy({
        "interfaces": {interface: {"addresses": sources}},
    })


def choices(pre):
    return [b.local_endpoint.address for b in taps.Connection(pre)._candidate_branches_for_racing()]


@pytest.mark.asyncio
@LEVELS
async def test_per_address_ranking_and_unknown_metadata(level):
    pre = client("tcp", 443)
    pre.remote_endpoint.with_address(V6)
    pre.transport_properties.set_property("useTemporaryLocalAddress", level)
    pre.local_endpoint = taps.LocalEndpoint().with_interface(LO)
    configure(pre, LO, [STABLE, UNKNOWN, TEMP] if level == "prefer" else [TEMP, STABLE, UNKNOWN])
    expected = {"require": [TEMP], "prohibit": [STABLE], "prefer": [TEMP, STABLE, UNKNOWN],
                "avoid": [STABLE, UNKNOWN, TEMP]}[level]
    assert choices(pre) == [s["address"] for s in expected]
    assert [c.local_address for c in await leaves(pre)] == choices(pre)
    configure(pre, LO, [UNKNOWN])
    assert bool(choices(pre)) == (level in ("prefer", "avoid"))


@pytest.mark.asyncio
async def test_rotation_deprecation_and_expiry(monkeypatch):
    now = time.monotonic()
    pre = client("tcp", 443)
    pre.remote_endpoint.with_address(V6)
    old = dict(TEMP, preferredUntil=now + 10, validUntil=now + 20)
    new = dict(TEMP, address="2001:db8::4")
    configure(pre, LO, [STABLE, old, dict(new, tentative=True), dict(UNKNOWN, dadFailed=True)])
    assert choices(pre) == [old["address"], STABLE["address"]]
    configure(pre, LO, [old, new, STABLE])
    monkeypatch.setattr(ipv6_sources, "time", SimpleNamespace(monotonic=lambda: now))
    now += 11
    assert choices(pre) == [new["address"], STABLE["address"], old["address"]]
    pre.transport_properties.require("useTemporaryLocalAddress")
    assert choices(pre) == [new["address"], old["address"]]
    now += 10
    assert choices(pre) == [new["address"]]
    configure(pre, LO, [old])
    assert not choices(pre)
    pre.transport_properties.prefer("useTemporaryLocalAddress")
    assert not choices(pre)


def test_native_address_flags_and_lifetimes():
    darwin = """en0: flags=8049
    inet6 2001:db8::1 prefixlen 64 autoconf secured
    inet6 2001:db8::2 prefixlen 64 autoconf temporary pltime 10 vltime 20
    inet6 2001:db8::3 prefixlen 64 tentative duplicated
"""
    linux = """[{"ifname":"en0","addr_info":[
        {"family":"inet6","local":"2001:db8::1","mngtmpaddr":true,"valid_life_time":4294967295},
        {"family":"inet6","local":"2001:db8::2","temporary":true,"preferred_life_time":10,"valid_life_time":20},
        {"family":"inet6","local":"2001:db8::3","tentative":true,"dadfailed":true}]}]"""
    assert dict(ipv6_sources._linux(linux, 2)) == dict(ipv6_sources._darwin(darwin, 1)) == {
        ("en0", STABLE["address"]): {"temporary": False},
        ("en0", TEMP["address"]): {"temporary": True, "preferredUntil": 11, "validUntil": 21},
        ("en0", UNKNOWN["address"]): {"temporary": False, "tentative": True, "dadFailed": True},
    }
    proc = "20010db8000000000000000000000002 02 40 00 21 eth0"
    assert dict(ipv6_sources._proc_linux(proc))[("eth0", TEMP["address"])] == {
        "temporary": True, "deprecated": True}


def test_linux_fractional_age_cannot_extend_cached_source_lifetime(monkeypatch):
    output = """[{"ifname":"eth0","addr_info":[
        {"family":"inet6","local":"2001:db8::2","temporary":true,"preferred_life_time":1,"valid_life_time":2}
    ]}]"""
    entry = dict(ipv6_sources._linux(output, 5.9))[("eth0", TEMP["address"])]
    monkeypatch.setattr(ipv6_sources, "time", SimpleNamespace(monotonic=lambda: 5.9))
    assert ipv6_sources.deprecated(entry) and ipv6_sources.usable(entry)
    monkeypatch.setattr(ipv6_sources, "time", SimpleNamespace(monotonic=lambda: 7.0))
    assert not ipv6_sources.usable(entry)


def test_native_metadata_is_scoped_and_read_failure_is_unknown(monkeypatch):
    def failed():
        raise OSError("address flags unavailable")

    def inventory():
        return {interface: {"addresses": [{"address": TEMP["address"]}]} for interface in ("a", "b")}

    first = inventory()
    monkeypatch.setattr(ipv6_sources, "_read", lambda: {("a", TEMP["address"]): {"temporary": True}})
    previous = ipv6_sources.enrich(first)
    assert first["a"]["addresses"] == [TEMP]
    assert "temporary" not in first["b"]["addresses"][0]
    second = inventory()
    monkeypatch.setattr(ipv6_sources, "_read", failed)
    assert not ipv6_sources.enrich(second, previous)
    assert second == inventory()


@pytest.mark.skipif(not os.getenv("PYTAPS_TEMP_INTERFACE"), reason="requires the private Linux link")
@pytest.mark.asyncio
async def test_kernel_deprecates_and_removes_temporary_address():
    interface = os.environ["PYTAPS_TEMP_INTERFACE"]
    provider = taps.NativeSystemPolicyProvider(platform_policy_resolver=False)

    def short_lived():
        return [s for s in provider.snapshot().interfaces[interface]["addresses"]
                if s["address"].startswith("2001:db8:501:") and s.get("temporary")]

    sources = short_lived()
    assert sources and not ipv6_sources.deprecated(sources[0])
    pre = client("tcp", 443)
    pre.remote_endpoint.with_address(V6)
    pre.transport_properties.require("useTemporaryLocalAddress")
    configure(pre, interface, sources)
    assert choices(pre)

    async def wait_for_change():
        while not any(ipv6_sources.deprecated(s) for s in short_lived()):
            await asyncio.sleep(0.1)
        while short_lived():
            await asyncio.sleep(0.1)

    await asyncio.wait_for(wait_for_change(), 20)
    # Even the original snapshot must no longer authorize the expired source.
    assert not choices(pre)


@pytest.mark.asyncio
@PROTOCOLS
async def test_expired_pvd_source_cannot_be_retried_unscoped(protocol):
    async with networks() as (public, vpn):
        pre = client(protocol, 443)
        pre.local_endpoint = taps.LocalEndpoint().with_address(TEMP["address"])
        pre.connection_context.apply_system_policy({"interfaces": {LO: {
            "addresses": [STABLE], "dnsServers": [public.server],
            "views": {"vpn": {"addresses": [dict(TEMP, validUntil=time.monotonic() - 1)],
                               "dnsServers": [vpn.server]}},
        }}})
        assert not await leaves(pre)
        with pytest.raises(OSError):
            await pre.resolve()
        assert not public.queries and not vpn.queries


@pytest.mark.asyncio
@PROTOCOLS
async def test_vpn_requires_its_own_temporary_source(protocol):
    async with networks() as (public, vpn):
        pre = client(protocol, 443)
        pre.transport_properties.add_pvd_preference("vpn", "require")
        pre.transport_properties.require("useTemporaryLocalAddress")
        pre.connection_context.apply_system_policy({"interfaces": {LO: {
            "addresses": [TEMP],
            "views": {
                "public": {"addresses": [TEMP], "dnsServers": [public.server]},
                "vpn": {"addresses": [STABLE, dict(UNKNOWN, address=TEMP["address"])],
                        "dnsServers": [vpn.server]},
            }
        }}})
        assert not await leaves(pre)
        with pytest.raises(OSError):
            await pre.resolve()
        assert not public.queries and not vpn.queries
        # A usable source belongs to this view only, not the public one.
        pre.connection_context.apply_system_policy({"interfaces": {LO: {
            "addresses": [STABLE],
            "views": {
                "public": {"addresses": [STABLE], "dnsServers": [public.server]},
                "vpn": {"addresses": [TEMP], "dnsServers": [vpn.server]},
            }
        }}})
        result = await leaves(pre)
        assert [(c.local_address, c.local_endpoint.network_view) for c in result] == [(TEMP["address"], "vpn")]
        assert vpn.queries and not public.queries


@pytest.mark.asyncio
@PROTOCOLS
async def test_dns_withdrawal_cancels_only_affected_source(monkeypatch, protocol):
    started, cancelled, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    sources = set()
    resolve = taps.Connection._resolve_candidate_branch

    async def hold(self, branch, *args, **kwargs):
        sources.add(branch.local_address)
        if len(sources) == 2:
            started.set()
        if branch.local_address == TEMP["address"]:
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()
        await release.wait()
        return await resolve(self, branch, *args, **kwargs)

    monkeypatch.setattr(taps.Connection, "_resolve_candidate_branch", hold)
    async with networks() as (public, vpn):
        pre = client(protocol, 443)

        def update(addresses):
            pre.connection_context.apply_system_policy({
                "interfaces": {LO: {"addresses": addresses, "dnsServers": [vpn.server]}}})

        update([TEMP, STABLE])
        task = asyncio.create_task(leaves(pre))
        try:
            await asyncio.wait_for(started.wait(), 2)
            update([STABLE])
            await asyncio.wait_for(cancelled.wait(), 2)
            release.set()
            result = await asyncio.wait_for(task, 2)
            assert [c.local_address for c in result] == [STABLE["address"]]
            assert vpn.queries and not public.queries
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.fixture(scope="module")
def native_pair():
    required = os.getenv("PYTAPS_TEMP_INTERFACE")
    snapshot = taps.NativeSystemPolicyProvider(platform_policy_resolver=False).snapshot()
    for interface, policy in snapshot.interfaces.items():
        if required and interface != required:
            continue
        sources = [entry for entry in policy["addresses"] if entry["family"] == "ipv6"
                   and not entry["isLinkLocal"] and ipv6_sources.usable(entry)
                   and not ipv6_sources.deprecated(entry)]
        for temp in sources:
            if not temp.get("temporary"):
                continue
            prefix = ipaddress.ip_network(temp["address"] + "/64", strict=False)
            for stable in sources:
                if stable.get("temporary") is False and ipaddress.ip_address(stable["address"]) in prefix:
                    return interface, stable, temp
    if required:
        pytest.fail("No live temporary/stable IPv6 source pair on the test interface")
    pytest.skip("No stable/temporary IPv6 pair on this host")


@pytest.mark.asyncio
@LEVELS
async def test_explicit_native_selection_without_installed_policy(native_pair, level):
    interface, _, temp = native_pair
    pre = client("tcp", 443)
    pre.remote_endpoint.with_address(V6)
    pre.local_endpoint = taps.LocalEndpoint().with_interface(interface)
    pre.transport_properties.set_property("useTemporaryLocalAddress", level)
    result = await leaves(pre)
    assert result
    assert (result[0].local_address == temp["address"]) is (level in ("prefer", "require"))
    assert not pre.connection_context.interface_policy


@asynccontextmanager
async def observing_peer(protocol):
    """Only communicate with the loopback peer, even on a multihomed host."""
    observed = asyncio.Queue()
    if protocol != "quic":
        tls = None
        if protocol == "tls-tcp":
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(KEYS / "localhost.pem")
            tls.set_alpn_protocols([alpn(protocol)])

        async def accept(reader, writer):
            try:
                data = await reader.read(1024)
                if data:
                    observed.put_nowait((writer.get_extra_info("peername")[0], data))
            except ConnectionResetError:
                pass
            finally:
                writer.close()
                with suppress(ConnectionResetError):
                    await writer.wait_closed()

        async with await asyncio.start_server(accept, V6, 0, ssl=tls) as server:
            yield server.sockets[0].getsockname()[1], observed
        return

    quic = pytest.importorskip("aioquic.asyncio")
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import StreamDataReceived

    class Peer(quic.QuicConnectionProtocol):
        def datagram_received(self, data, addr):
            self.source = addr[0]
            super().datagram_received(data, addr)

        def quic_event_received(self, event):
            if isinstance(event, StreamDataReceived) and event.data:
                observed.put_nowait((self.source, event.data))

    config = QuicConfiguration(is_client=False, alpn_protocols=[alpn(protocol)])
    config.load_cert_chain(KEYS / "localhost.pem", KEYS / "localhost.pem")
    server = await quic.serve(V6, 0, configuration=config, create_protocol=Peer)
    try:
        yield server._transport.get_extra_info("sockname")[1], observed
    finally:
        server.close()


@pytest.mark.asyncio
@PROTOCOLS
@LEVELS
async def test_peer_observes_selected_source(native_pair, protocol, level):
    interface, stable, temp = native_pair
    wanted = level in ("require", "prefer")
    async with observing_peer(protocol) as (port, observed):
        pre = client(protocol, port)
        pre.remote_endpoint.with_address(V6)
        pre.transport_properties.set_property("useTemporaryLocalAddress", level)
        configure(pre, interface, [stable, temp] if wanted else [temp, stable])
        conn = await pre.initiate_with_send(b"winner", timeout=4)
        try:
            expected = (temp if wanted else stable)["address"]
            assert await asyncio.wait_for(observed.get(), 2) == (expected, b"winner")
            assert conn.local_endpoint.address == expected
            assert conn.get_properties()["selection"]["useTemporaryLocalAddress"] is wanted
            configure(pre, interface, [stable])
            assert conn.get_properties()["selection"]["useTemporaryLocalAddress"] is wanted
        finally:
            await conn.close()


@pytest.mark.asyncio
@PROTOCOLS
@pytest.mark.parametrize("change", ["withdraw", "expire"])
async def test_rotation_during_race(native_pair, protocol, change):
    interface, stable, temp = native_pair
    stalled = asyncio.Event()
    cancelled = asyncio.Event()

    class HoldPreferred(taps.Framer):
        async def start(self, connection):
            if connection.local_endpoint.address == temp["address"]:
                stalled.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()
            else:
                await cancelled.wait()

    async with observing_peer(protocol) as (port, observed):
        pre = client(protocol, port)
        pre.remote_endpoint.with_address(V6)
        pre.add_framer(HoldPreferred())
        if change == "expire":
            temp = dict(temp, validUntil=time.monotonic() + 0.6)
        configure(pre, interface, [stable, temp])
        conn = await pre.initiate_with_send(b"winner")
        try:
            await asyncio.wait_for(stalled.wait(), 2)
            if change == "withdraw":
                configure(pre, interface, [stable])
            await asyncio.wait_for(cancelled.wait(), 2)
            await conn.wait_ready(timeout=3)
            assert await asyncio.wait_for(observed.get(), 2) == (stable["address"], b"winner")
            assert not conn.pending and not conn._resolution_tasks and not conn._race_gates
            assert not conn.get_properties()["selection"]["useTemporaryLocalAddress"]
        finally:
            await conn.close()
