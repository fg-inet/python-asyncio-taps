"""Concurrent provisioning domains on one interface (RFC 9623 Section 4.1.1.2)."""
import asyncio
import os
import socket
import ssl
import sys
from contextlib import asynccontextmanager

import pytest
from test_dns_srv import ServiceDNS, TARGET
from test_happy_eyeballs import ORIGIN, PROTOCOLS, V4, V6, check_winner, client, server
from test_scoped_dns import LO, authority, leaves

import pytaps as taps
from pytaps import racing, resolver


pytestmark = [pytest.mark.asyncio, pytest.mark.skipif(sys.platform not in ("darwin", "linux"),
                                                      reason="requires interface-bound sockets")]


@asynccontextmanager
async def networks():
    async with authority(factory=ServiceDNS) as public, authority(factory=ServiceDNS) as vpn:
        for ns in (public, vpn):
            ns.addresses[ORIGIN] = {"A": V4, "AAAA": V6}
        yield public, vpn


def attach(pre, public, vpn, *, hosts=(V4,), first=None, second=None):
    pre.connection_context.apply_system_policy({
        "interfaces": {LO: {
            "addresses": list(hosts),
            "dnsServers": [public.server],  # must never be inherited by a view
            "views": {
                "outside": {"dnsServers": [public.server], "pvdId": "isp", **(first or {})},
                "work": {"dnsServers": [vpn.server], "pvdId": "vpn", **(second or {})},
            },
        }},
    })


def require_vpn(pre):
    pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)


@PROTOCOLS
@pytest.mark.parametrize("host", [V4, V6])
async def test_same_address_split_horizon_and_resolved_endpoint_pinning(protocol, host):
    async with networks() as (public, vpn), server(host, protocol) as (port, received):
        pre = client(protocol, port)
        attach(pre, public, vpn, hosts=[host])
        _, endpoints = await pre.resolve()
        assert {(e.network_view, e.address, e.interface) for e in endpoints} == {
            ("work", host, LO), ("outside", host, LO),
        }
        pre.remote_endpoint = next(e for e in endpoints if e.network_view == "work")
        before = (list(public.queries), list(vpn.queries))
        conn = await pre.initiate_with_send(b"winner", timeout=4)
        try:
            await check_winner(conn, host, received)
            assert conn.local_endpoint.network_view == conn.remote_endpoint.network_view == "work"
            assert conn.local_endpoint.interface == LO
            assert (public.queries, vpn.queries) == before
        finally:
            await conn.close()


@PROTOCOLS
async def test_longest_suffix_never_leaks_to_default_on_failure_or_withdrawal(protocol):
    async with networks() as (public, vpn):
        pre = client(protocol, 443)
        first = {"dnsDomains": ["."]}
        second = {"dnsDomains": ["internal.example"]}
        attach(pre, public, vpn, first=first, second=second)
        pre.remote_endpoint.with_hostname("chat.internal.example")
        vpn.addresses["chat.internal.example."] = {"A": "192.0.2.7"}
        _, (answer,) = await pre.resolve()
        assert (answer.network_view, answer.address) == ("work", "192.0.2.7")
        assert not public.queries
        for changes in ({"dnsServers": []}, {"available": False}):
            attach(pre, public, vpn, first=first, second={**second, **changes})
            with pytest.raises(OSError):
                await pre.resolve()
            assert not await leaves(pre)
            assert not public.queries
        pre.remote_endpoint.with_hostname("notinternal.example")
        public.addresses["notinternal.example."] = {"A": V4}
        _, (answer,) = await pre.resolve()
        assert answer.network_view == "outside"
        assert public.queries == [("notinternal.example.", "A")]
        assert all(q[0] == "chat.internal.example." for q in vpn.queries)


@PROTOCOLS
async def test_required_view_rejection_and_no_default_fallback(monkeypatch, protocol):
    async def forbidden(*args, **kwargs):
        pytest.fail("unscoped lookup")

    async with networks() as (public, vpn):
        pre = client(protocol, 443)
        require_vpn(pre)
        pre.local_endpoint = taps.LocalEndpoint().with_address(V4)
        attach(pre, public, vpn)
        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        vpn.refuse.add(ORIGIN)
        assert not await leaves(pre)
        assert vpn.queries and not public.queries
        pre.local_endpoint.with_network_view("outside")
        assert not await leaves(pre)
        assert not public.queries
        pre.local_endpoint = taps.LocalEndpoint().with_interface(LO)
        pre.connection_context.apply_system_policy({"interfaces": {LO: {
            "addresses": [V4], "dnsServers": [public.server], "views": {"work": {"pvdId": "vpn"}},
        }}})
        assert not await leaves(pre)
        assert not public.queries


@PROTOCOLS
async def test_withdrawn_view_only_source_cannot_use_unscoped_dns(monkeypatch, protocol):
    async def forbidden(*args, **kwargs):
        pytest.fail("unscoped lookup")

    async with networks() as (public, vpn):
        pre = client(protocol, 443)
        pre.local_endpoint = taps.LocalEndpoint().with_address(V4)
        attach(pre, public, vpn, hosts=[V6], second={"addresses": [V4], "available": False})
        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        with pytest.raises(OSError):
            await pre.resolve()
        assert not await leaves(pre)
        assert not public.queries and not vpn.queries


@PROTOCOLS
async def test_resolve_drops_earlier_answer_when_only_its_pvd_changes(protocol):
    async with networks() as (public, vpn):
        pre = client(protocol, 443)
        attach(pre, public, vpn)
        vpn.block.add(ORIGIN)
        task = asyncio.create_task(pre.resolve())
        try:
            await asyncio.wait_for(vpn.blocked.wait(), 2)
            assert public.queries
            pre.connection_context.apply_system_policy({"pvds": {"isp": {"available": False}}})
            vpn.transport.sendto(*vpn.pending)
            _, (answer,) = await asyncio.wait_for(task, 2)
            assert answer.network_view == "work"
            assert {key[0].name for key in pre.connection_context.resolution_cache} == {"work"}
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@PROTOCOLS
async def test_view_name_alone_partitions_identical_resolver_and_network(protocol):
    async with networks() as (public, vpn):
        pre = client(protocol, 443)
        opts = {"networkId": "shared", "pvdId": "same", "dnsServers": [vpn.server]}
        attach(pre, public, vpn, first=opts, second=opts)
        for name, address, source in (
            ("work", "192.0.2.1", "dns"), ("outside", "192.0.2.2", "dns"),
            ("work", "192.0.2.1", "cache"), ("outside", "192.0.2.2", "cache"),
        ):
            vpn.addresses[ORIGIN]["A"] = address if source == "dns" else "192.0.2.3"
            pre.local_endpoint = taps.LocalEndpoint().with_network_view(name)
            candidate, = await leaves(pre)
            assert (candidate.remote_address, candidate.resolution_source) == (address, source)
        assert vpn.queries == [(ORIGIN, "A")] * 2
        assert not public.queries


@PROTOCOLS
async def test_same_network_and_address_independent_ttl_and_rotation(protocol):
    async with networks() as (public, vpn):
        pre = client(protocol, 443)
        opts = {"networkId": "shared"}
        attach(pre, public, vpn, first=opts, second=opts)
        vpn.addresses[ORIGIN]["A"] = "127.0.0.2"
        original = {c.local_endpoint.network_view: c for c in await leaves(pre)}
        assert original["work"].remote_address == "127.0.0.2"
        assert original["outside"].remote_address == V4
        assert len({c.dns_view for c in original.values()}) == 2
        assert {c.resolution_source for c in await leaves(pre)} == {"cache"}
        vpn.addresses[ORIGIN]["A"] = "127.0.0.3"
        vpn.address_ttl = 0
        attach(pre, public, vpn, first=opts, second={"networkId": "new-office"})
        for _ in range(2):
            fresh = {c.local_endpoint.network_view: c for c in await leaves(pre)}
            assert fresh["outside"].dns_view == original["outside"].dns_view
            assert fresh["outside"].resolution_source == "cache"
            assert fresh["work"].remote_address == "127.0.0.3"
        assert len(public.queries) == 1 and len(vpn.queries) == 3
        assert [r["view"] for r in pre.connection_context.get_snapshot()["resolutionCache"]] == ["outside"]
        conn = taps.Connection(pre)
        try:
            with pytest.raises(OSError, match="changed"):
                await conn._open_candidate(original["work"])
        finally:
            conn._fail_initiate(RuntimeError("test cleanup"))


@PROTOCOLS
async def test_dual_stack_overlapping_races_and_cancel_losing_dns(monkeypatch, protocol):
    async with networks() as (public, vpn), server(V4, protocol) as (port, received):
        pre = client(protocol, port)
        attach(pre, public, vpn, hosts=[V4, V6])
        vpn.addresses[ORIGIN].pop("AAAA")
        public.block.add(ORIGIN)
        monkeypatch.setattr(resolver, "MAX_LOOKUPS", 2)
        monkeypatch.setattr(taps.Connection, "_candidate_racing_delay", lambda *_: 0.02)
        conn = await pre.initiate_with_send(b"winner", timeout=4)
        try:
            await check_winner(conn, V4, received)
            assert conn.local_endpoint.network_view == "work"
            assert public.blocked.is_set()
            assert (ORIGIN, "A") in vpn.queries
            assert conn.get_monitoring_snapshot()["candidateRace"]["peakLookups"] == 2
            public.transport.sendto(*public.pending)
            await asyncio.sleep(0)
            assert all(key[0].name == "work" for key in pre.connection_context.resolution_cache)
        finally:
            await conn.close()


@PROTOCOLS
async def test_service_branches_are_per_view_with_identical_targets(protocol):
    async with networks() as (public, vpn):
        pre = client(protocol, 0, kind="SRV")
        public.records = [f"0 1 8001 {TARGET}"]
        vpn.records = [f"0 1 8002 {TARGET}"]
        attach(pre, public, vpn, hosts=[V4, V6])
        candidates = await leaves(pre)
        assert {(c.local_endpoint.network_view, c.remote_endpoint.port, c.remote_address)
                for c in candidates} == {
            (name, port, address) for name, port in (("outside", 8001), ("work", 8002)) for address in (V4, V6)
        }
        assert len({c.path for c in candidates}) == 2
        for ns in (public, vpn):
            assert sum(kind == "SRV" for _, kind in ns.queries) == 1


@PROTOCOLS
async def test_withdraw_inflight_view_preserves_other_race(protocol):
    async with networks() as (public, vpn), server(V4, protocol) as (port, received):
        pre = client(protocol, port)
        attach(pre, public, vpn)
        for ns in (public, vpn):
            ns.block.add(ORIGIN)
        conn = await pre.initiate_with_send(b"winner")
        try:
            await asyncio.wait_for(asyncio.gather(public.blocked.wait(), vpn.blocked.wait()), 2)
            attach(pre, public, vpn, second={"networkId": "replacement"})
            vpn.transport.sendto(*vpn.pending)
            public.transport.sendto(*public.pending)
            await conn.wait_ready(timeout=4)
            await check_winner(conn, V4, received)
            assert conn.local_endpoint.network_view == "outside"
            assert {key[0].name for key in pre.connection_context.resolution_cache} == {"outside"}
        finally:
            await conn.close()


@PROTOCOLS
async def test_abort_reaps_both_dns_views_and_discards_late_replies(protocol):
    async with networks() as (public, vpn):
        pre = client(protocol, 443)
        attach(pre, public, vpn)
        before = list(pre.connection_context.subscribers)
        for ns in (public, vpn):
            ns.block.add(ORIGIN)
        conn = await pre.initiate()
        try:
            await asyncio.wait_for(asyncio.gather(public.blocked.wait(), vpn.blocked.wait()), 2)
            workers = list(conn._resolution_tasks)
        finally:
            conn.abort()
            await conn.wait_closed(timeout=2)
        for ns in (public, vpn):
            ns.transport.sendto(*ns.pending)
        await asyncio.sleep(.01)
        assert len(workers) == 2 and all(t.done() for t in workers)
        assert not conn._resolution_tasks and not conn.pending and not conn._race_gates
        assert pre.connection_context.subscribers == before
        assert not pre.connection_context.resolution_cache


async def test_tls_sessions_and_metrics_do_not_cross_views_with_identical_tuples():
    from test_tls_sessions import exchange, server as tls_server, template, trust

    async with networks() as (public, vpn), tls_server(ssl.TLSVersion.TLSv1_3) as (port, peers):
        ctx = taps.ConnectionContext()
        pre = template(port, trust(), ctx)
        opts = {"networkId": "shared", "pvdId": "same"}
        attach(pre, public, vpn, first=opts, second=opts)
        for name, resumed in [("work", False), ("outside", False), ("work", True)]:
            pre.local_endpoint = taps.LocalEndpoint().with_network_view(name).with_interface(LO)
            assert await exchange(pre, peers) is resumed
        routes = {p.network_view: p._attachment for p in ctx.get_system_local_endpoints()}
        assert routes["outside"] != routes["work"]
        for name, expected in (("outside", 1), ("work", 2)):
            metrics = ctx.get_performance_metrics(protocol="tls-tcp", network_id=routes[name])
            assert metrics["establishmentSamples"] == expected
        local, remote = (V4, 4444), (V4, port)
        ctx.degrade_path(local, remote, network_id=routes["work"], penalty=4)
        assert not ctx.get_path_advisory(local, remote, network_id=routes["outside"])
        assert ctx.get_path_advisory(local, remote, network_id=routes["work"])["penalty"] == 4
        attach(pre, public, vpn, first=opts, second={"networkId": "replacement"})
        assert not await exchange(pre, peers)
        pre.local_endpoint = taps.LocalEndpoint().with_network_view("outside").with_interface(LO)
        assert await exchange(pre, peers)


@pytest.mark.parametrize("host", [V4, V6])
async def test_quic_handover_rechecks_split_dns_ownership(host):
    pytest.importorskip("aioquic")
    async with networks() as (public, vpn), server(host, "quic") as (port, received):
        pre = client("quic", port)
        require_vpn(pre)
        pre.transport_properties.set_property("multipath", "Active")
        attach(pre, public, vpn, hosts=[host], first={"dnsDomains": ["."]}, second={"dnsDomains": [ORIGIN]})
        conn = await pre.initiate_with_send(b"winner", timeout=4)
        try:
            await check_winner(conn, host, received)
            assert vpn.queries and not public.queries
            previous = conn.quic_association.current_path.copy()
            attach(pre, public, vpn, hosts=[host], first={"dnsDomains": [ORIGIN]}, second={"dnsDomains": ["."]})
            candidate = taps.LocalEndpoint().with_network_view("work").with_interface(LO).with_address(host)
            with pytest.raises(ValueError, match="DNS routing"):
                await conn.migrate_path(candidate)
            assert not public.queries and conn.quic_association.current_path == previous
            assert conn._system_policy_migration_candidate(allow_current_path=True) is None
        finally:
            await conn.close()


async def test_quic_session_ticket_reuse_stays_in_originating_view():
    pytest.importorskip("aioquic")
    from test_quic_integration import _close_connections, _quic_properties, _quic_security, _start_quic_listener

    listener = await _start_quic_listener()
    try:
        remote = taps.RemoteEndpoint().with_address(V4).with_hostname("localhost")
        remote.with_port(listener.quic_association.bound_port())
        pre = taps.Preconnection(remote_endpoint=remote, transport_properties=_quic_properties(),
                                 security_parameters=_quic_security(server=False))
        pre.connection_context.apply_system_policy({
            "interfaces": {LO: {"addresses": [V4], "views": {"work": {}, "outside": {}}}},
        })
        for name, resumed in [("work", False), ("outside", False), ("work", True)]:
            pre.local_endpoint = taps.LocalEndpoint().with_interface(LO).with_network_view(name)
            conn = await pre.initiate_with_send(b"hello", timeout=4)
            peer = await listener.accept(timeout=3)
            try:
                assert (await peer.receive(min_incomplete_length=1, timeout=3)).data == b"hello"
                assert conn.quic_association.session_resumed is resumed
                assert conn.local_endpoint.network_view == name
                sibling = next(ep for ep in pre.connection_context.get_system_local_endpoints()
                               if ep.network_view != name)
                with pytest.raises(ValueError, match="network views"):
                    await conn.migrate_path(sibling)
                assert conn._system_policy_migration_candidate(allow_current_path=True).network_view == name
            finally:
                await _close_connections(conn, peer)
    finally:
        await listener.stop()


@PROTOCOLS
async def test_overlapping_handshakes_withdraw_only_the_stalled_view(monkeypatch, protocol):
    entered = asyncio.Event()
    cancelled = asyncio.Event()
    release = asyncio.Event()
    starts = []

    class Hold(taps.Framer):
        async def start(self, connection):
            name = connection.local_endpoint.network_view
            starts.append(name)
            if len(starts) == 2:
                entered.set()
            if name == "work":
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()
            else:
                await release.wait()

    async with networks() as (public, vpn), server(V4, protocol) as (port, received):
        pre = client(protocol, port)
        attach(pre, public, vpn)
        pre.add_framer(Hold())
        monkeypatch.setattr(racing, "MAX_ATTEMPTS", 2)
        conn = await pre.initiate_with_send(b"winner")
        try:
            await asyncio.wait_for(entered.wait(), 3)
            assert sorted(starts) == ["outside", "work"]
            attach(pre, public, vpn, second={"available": False})
            await asyncio.wait_for(cancelled.wait(), 2)
            release.set()
            await conn.wait_ready(timeout=4)
            assert conn.local_endpoint.network_view == "outside"
            assert conn.get_monitoring_snapshot()["candidateRace"]["peakAttempts"] == 2
            assert not conn.pending and not conn._resolution_tasks and not conn._race_gates
            # A losing stream may report EOF, but never application bytes.
            while True:
                item = await asyncio.wait_for(received.get(), 2)
                data = item if protocol == "tcp" else item[-1]
                if data:
                    assert data == b"winner"
                    break
        finally:
            release.set()
            await conn.close()


@pytest.mark.skipif(not os.getenv("PYTAPS_VIEW_MARKS"), reason="requires isolated Linux routing rules")
@PROTOCOLS
async def test_kernel_routing_mark_for_dns_and_data(protocol):
    async with networks() as (public, vpn), server(V4, protocol) as (port, received):
        pre = client(protocol, port)
        attach(pre, public, vpn, first={"routingMark": 42, "dnsServers": [vpn.server]},
               second={"routingMark": 77})
        pre.local_endpoint = taps.LocalEndpoint().with_interface(LO).with_network_view("outside")
        # The namespace prohibits traffic with mark 42, even to loopback.
        with pytest.raises(socket.gaierror):
            await asyncio.wait_for(pre.resolve(), 5)
        assert not public.queries and not vpn.queries
        # A literal bypasses DNS, but must still use the same routing mark.
        pre.remote_endpoint.with_address(V4)
        with pytest.raises(asyncio.TimeoutError):
            await pre.initiate_with_send(b"never", timeout=0.4)
        assert received.empty()
        pre.remote_endpoint.without_address()
        pre.local_endpoint = taps.LocalEndpoint().with_interface(LO).with_network_view("work")
        conn = await pre.initiate(timeout=4)
        try:
            transport = (conn.quic_association.protocol._transport if protocol == "quic"
                         else conn.transports[0].transport)
            sock = transport.get_extra_info("socket")
            assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == 77
            await conn.send(b"winner")
            await check_winner(conn, V4, received)
            assert vpn.queries == [(ORIGIN, "A")] and not public.queries
        finally:
            await conn.close()
