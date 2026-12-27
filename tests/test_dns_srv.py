"""RFC 9622 Section 6.1 and RFC 9623 Section 4.1.1.1: derived service endpoints."""
import asyncio
import socket
import ssl
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import dns.message
import dns.rcode
import dns.rrset
import pytest
from test_scoped_dns import Authority, LO, attachment, authority, leaves

import pytaps as taps
from pytaps import resolver


pytestmark = [pytest.mark.asyncio, pytest.mark.skipif(sys.platform not in {"darwin", "linux"},
                                                      reason="requires interface-bound DNS sockets")]
KEYS = Path(__file__).parent / "keys"
DOMAIN = "service.split.test"
TARGET = "node.split.test."
OWNER = "_chat._tcp." + DOMAIN + "."


class ServiceDNS(Authority):
    def __init__(self):
        super().__init__()
        self.records = [f"0 1 5555 {TARGET}"]
        self.addresses = {TARGET: {"A": "127.0.0.1", "AAAA": "::1"}}
        self.address_ttl = 60
        self.bindings = {}
        self.refuse = set()
        self.block = set()
        self.blocked = asyncio.Event()

    def datagram_received(self, data, addr):
        query = dns.message.from_wire(data)
        question, = query.question
        name, kind = str(question.name), question.rdtype.name
        self.queries.append((name, kind))
        answer = dns.message.make_response(query)
        if name in self.refuse:
            answer.set_rcode(dns.rcode.REFUSED)
        elif (name, kind) in self.bindings:
            ttl, records = self.bindings[name, kind]
            answer.answer.append(dns.rrset.from_text(name, ttl, "IN", kind, *records))
        elif kind == "SRV" and self.records:
            answer.answer.append(dns.rrset.from_text(name, self.ttl, "IN", "SRV", *self.records))
        elif ip := self.addresses.get(name, {}).get(kind):
            answer.answer.append(dns.rrset.from_text(name, self.address_ttl, "IN", kind, ip))
        if name in self.block:
            self.pending = answer.to_wire(), addr
            self.blocked.set()
        else:
            self.transport.sendto(answer.to_wire(), addr)


def template(ns, *, protocol="tcp", host=DOMAIN, local="127.0.0.1", security=None):
    label = "_udp" if protocol in ("udp", "quic") else "_tcp"
    remote = taps.RemoteEndpoint().with_hostname(host).with_service("_chat." + label).with_protocol(protocol)
    props = taps.TransportProperties().unreliable_datagram().allow_unchecked_receive() if protocol == "udp" else None
    pre = taps.Preconnection(remote_endpoint=remote, transport_properties=props,
                             security_parameters=security or taps.SecurityParameters.disabled())
    pre.connection_context.apply_system_policy({
        "interfaces": {LO: {"addresses": [local], "networkId": "tunnel", "pvdId": "vpn"}},
        "pvds": {"vpn": {"dnsServers": [ns.server]}},
    })
    return pre


@asynccontextmanager
async def tcp_peer(host="127.0.0.1", tls=None, *, port=0):
    received = asyncio.Queue()

    async def accept(reader, writer):
        try:
            received.put_nowait(await reader.read(1024))
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(accept, host, port, ssl=tls) as server:
        yield server.sockets[0].getsockname()[1], received


async def test_default_resolver_and_explicit_port_precedence(monkeypatch):
    async with authority(factory=ServiceDNS) as ns, tcp_peer() as (port, received):
        ns.records = [f"0 1 {port} localhost."]
        default = resolver.dns.asyncresolver.Resolver(configure=False)
        default.nameservers = [resolver.dns.nameserver.Do53Nameserver(**ns.server)]

        def resolver_factory(*, configure):
            assert configure
            return default

        monkeypatch.setattr(resolver.dns.asyncresolver, "Resolver", resolver_factory)
        endpoint = taps.RemoteEndpoint().with_service(OWNER).with_protocol("tcp")
        pre = taps.Preconnection(remote_endpoint=endpoint, security_parameters=taps.SecurityParameters.disabled())
        conn = await pre.initiate_with_send(b"default", timeout=3)
        try:
            assert await asyncio.wait_for(received.get(), 2) == b"default"
            assert conn.remote_endpoint.host_name == DOMAIN
        finally:
            await conn.close()
        pre.remote_endpoint.with_address("127.0.0.1").with_port(1234)
        _, (resolved,) = await pre.resolve()
        assert resolved.port == 1234
        assert ns.queries == [(OWNER, "SRV")]


async def test_mismatched_transport_fails_before_dns():
    async with authority(factory=ServiceDNS) as ns:
        pre = template(ns)
        pre.remote_endpoint.with_service("_chat._udp")
        with pytest.raises(ValueError, match="does not match"):
            await pre.resolve()
        with pytest.raises(ValueError, match="does not match"):
            await pre.initiate(timeout=2)
        assert not ns.queries


@pytest.mark.parametrize("host,kind", [("127.0.0.1", "A"), ("::1", "AAAA")])
async def test_resolve_and_connect_to_discovered_port(host, kind):
    async with authority(factory=ServiceDNS) as ns, tcp_peer(host) as (port, received):
        ns.records = [f"0 1 {port} {TARGET}"]
        pre = template(ns, local=host)
        _, remotes = await pre.resolve()
        assert (TARGET, kind) in ns.queries
        assert {(r.host_name, r.address, r.port) for r in remotes} == {
            (DOMAIN, "127.0.0.1", port), (DOMAIN, "::1", port),
        }
        assert pre.remote_endpoint.port is None
        assert ns.queries[0] == (OWNER, "SRV")
        ns.queries.clear()
        conn = await pre.initiate_with_send(b"hello", timeout=2)
        try:
            assert (conn.remote_endpoint.address, conn.remote_endpoint.port) == (host, port)
            assert await asyncio.wait_for(received.get(), 2) == b"hello"
            assert not ns.queries
        finally:
            await conn.close()
        attachment(pre, "changed", [ns.server])
        leaf, = await leaves(pre)
        assert leaf.remote_address == "127.0.0.1"
        assert ns.queries == [(OWNER, "SRV"), (TARGET, "A")]


@pytest.mark.parametrize("host,family,kind", [
    ("127.0.0.1", socket.AF_INET, "A"), ("::1", socket.AF_INET6, "AAAA"),
])
async def test_datagrams_to_discovered_service(host, family, kind):
    async with authority(factory=ServiceDNS) as ns:
        with socket.socket(family, socket.SOCK_DGRAM) as peer:
            peer.bind((host, 0))
            peer.settimeout(2)
            port = peer.getsockname()[1]
            ns.records = [f"0 1 {port} {TARGET}"]
            conn = await template(ns, protocol="udp", local=host).initiate(timeout=2)
            try:
                assert ns.queries == [(f"_chat._udp.{DOMAIN}.", "SRV"), (TARGET, kind)]
                assert conn.remote_endpoint.port == port
                await conn.send(b"request")
                data, source = await asyncio.to_thread(peer.recvfrom, 16)
                assert data == b"request" and source[:2] == (host, conn.local_endpoint.port)
                peer.sendto(b"response", source)
                assert (await conn.receive(timeout=2)).data == b"response"
            finally:
                await conn.close()


async def test_cache_redraws_weighted_order_without_replacement(monkeypatch):
    async with authority(factory=ServiceDNS) as ns:
        ns.records = [f"10 {w} {port} {TARGET}" for w, port in [(0, 1000), (1, 1001), (9, 1002)]]
        ns.records.append(f"20 100 2000 {TARGET}")
        pre = template(ns)
        monkeypatch.setattr(resolver.random, "shuffle", lambda rows: None)
        draws = iter([0, 1, 9, 100, 10, 0, 1, 0])

        def draw(low, high):
            result = next(draws)
            assert low == 0 and result <= high
            return result

        monkeypatch.setattr(resolver.random, "randint", draw)
        assert [c.remote_endpoint.port for c in await leaves(pre)] == [1000, 1001, 1002, 2000]
        assert [c.remote_endpoint.port for c in await leaves(pre)] == [1002, 1000, 1001, 2000]
        assert ns.queries.count((OWNER, "SRV")) == 1


@pytest.mark.parametrize("broken", ["refused", "missing"])
async def test_backup_only_after_preferred_tier_fails(broken):
    async with authority(factory=ServiceDNS) as ns, tcp_peer() as (port, received):
        # A bound but non-listening socket can silently drop SYNs on Darwin.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            refused = sock.getsockname()[1]
        primary = "primary.split.test."
        ns.records = [f"1 0 {refused} {primary}", f"2 99 {port} {TARGET}"]
        if broken == "refused":
            ns.addresses[primary] = ns.addresses[TARGET]
        pre = template(ns)
        conn = await pre.initiate_with_send(b"fallback", timeout=3)
        try:
            assert conn.remote_endpoint.port == port
            assert await asyncio.wait_for(received.get(), 2) == b"fallback"
            assert ns.queries == [(OWNER, "SRV"), (primary, "A"), (TARGET, "A")]
        finally:
            await conn.close()


async def test_stalled_open_blocks_backup_until_failure(monkeypatch):
    async with authority(factory=ServiceDNS) as ns, tcp_peer() as (port, received):
        primary = "primary.split.test."
        ns.addresses[primary] = ns.addresses[TARGET]
        ns.records = [f"0 0 1234 {primary}", f"1 1 {port} {TARGET}"]
        started, release = asyncio.Event(), asyncio.Event()
        attempt = taps.Connection._open_candidate

        async def hold(conn, candidate):
            if candidate.remote_endpoint.port == 1234:
                started.set()
                await release.wait()
                raise ConnectionRefusedError()
            return await attempt(conn, candidate)

        monkeypatch.setattr(taps.Connection, "_open_candidate", hold)
        monkeypatch.setattr(taps.Connection, "_candidate_racing_delay", lambda *args: 0)
        conn = await template(ns).initiate()
        try:
            await asyncio.wait_for(started.wait(), 2)
            await asyncio.sleep(0.03)
            assert (TARGET, "A") not in ns.queries
            release.set()
            await conn.wait_ready(timeout=2)
            await conn.send(b"after failure")
            assert await asyncio.wait_for(received.get(), 2) == b"after failure"
        finally:
            await conn.close()


async def test_one_srv_priority_boundary_across_both_address_families(monkeypatch):
    async with authority(factory=ServiceDNS) as ns, tcp_peer() as (port, received):
        primary = "only-v4.split.test."
        ns.addresses[primary] = {"A": "127.0.0.1"}
        ns.records = [f"0 1 {port} {primary}", f"1 1 5555 {TARGET}"]
        pre = template(ns)
        pre.connection_context.apply_system_policy({
            "interfaces": {LO: {"addresses": ["127.0.0.1", "::1"], "dnsServers": [ns.server]}},
        })
        attempt = taps.Connection._open_candidate

        async def hold(conn, candidate):
            if candidate.remote_address == "127.0.0.1":
                await asyncio.sleep(0.05)
            return await attempt(conn, candidate)

        monkeypatch.setattr(taps.Connection, "_open_candidate", hold)
        conn = await pre.initiate_with_send(b"primary", timeout=2)
        try:
            assert await asyncio.wait_for(received.get(), 2) == b"primary"
            assert ns.queries.count((OWNER, "SRV")) == 1
            assert sorted(ns.queries[1:]) == [(primary, "A"), (primary, "AAAA")]
        finally:
            await conn.close()


async def test_weighted_target_wins_live_race_even_with_a_warm_cache(monkeypatch):
    async with authority(factory=ServiceDNS) as ns, tcp_peer() as a, tcp_peer() as b:
        ns.records = [f"1 0 {a[0]} {TARGET}", f"1 10 {b[0]} {TARGET}"]
        pre = template(ns)
        for winner in (b, a):
            monkeypatch.setattr(resolver.random, "randint", lambda low, high: high if winner is b else low)
            conn = await pre.initiate_with_send(b"weighted", timeout=2)
            try:
                assert conn.remote_endpoint.port == winner[0]
                assert await asyncio.wait_for(winner[1].get(), 2) == b"weighted"
            finally:
                await conn.close()
        assert ns.queries.count((OWNER, "SRV")) == 1


@pytest.mark.parametrize("ttl", [0, 1])
@pytest.mark.parametrize("expire", ["service", "address"])
async def test_independent_expiry(expire, ttl):
    async with authority(factory=ServiceDNS) as ns:
        if expire == "service":
            ns.ttl = ttl
        else:
            ns.address_ttl = ttl
        pre = template(ns)
        first, = await leaves(pre)
        assert first.remote_endpoint.port == 5555
        ns.records = [f"0 1 6666 {TARGET}"]
        ns.addresses[TARGET]["A"] = "127.0.0.2"
        if ttl:
            cached, = await leaves(pre)
            assert cached.resolution_source == "cache" and len(ns.queries) == 2
            await asyncio.sleep(1.05)
        fresh, = await leaves(pre)
        assert fresh.resolution_source == "dns"
        if expire == "service":
            assert (fresh.remote_address, fresh.remote_endpoint.port) == ("127.0.0.1", 6666)
            assert ns.queries[2:] == [(OWNER, "SRV")]
        else:
            assert (fresh.remote_address, fresh.remote_endpoint.port) == ("127.0.0.2", 5555)
            assert ns.queries[2:] == [(TARGET, "A")]


@pytest.mark.parametrize("failure", [OWNER, TARGET])
async def test_required_vpn_never_falls_back_on_srv_or_target_failure(monkeypatch, failure):
    async with authority(factory=ServiceDNS) as public, authority(factory=ServiceDNS) as vpn:
        pre = template(public)
        attachment(pre, "outside", [public.server], pvd="public")
        assert await leaves(pre)
        public.queries.clear()
        pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
        attachment(pre, "tunnel", [vpn.server])
        vpn.refuse.add(failure)
        calls = []

        def forbidden(*args, **kwargs):
            calls.append(args)
            raise AssertionError("Unexpected system DNS fallback")

        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        monkeypatch.setattr(resolver.dns.asyncresolver.Resolver, "read_resolv_conf", forbidden)
        with pytest.raises(OSError):
            await pre.resolve()
        with pytest.raises(OSError):
            await pre.initiate(timeout=3)
        assert not calls and not public.queries
        assert any(name == failure for name, _ in vpn.queries)


@pytest.mark.parametrize("stage", [OWNER, TARGET])
async def test_cancel_during_resolution(stage):
    async with authority(factory=ServiceDNS) as ns:
        ns.block.add(stage)
        pre = template(ns)
        conn = await pre.initiate()
        await asyncio.wait_for(ns.blocked.wait(), 2)
        conn.abort()
        await conn.wait_closed(timeout=2)
        assert conn.race_task.cancelled()
        assert not conn._resolution_tasks and not conn.pending and not conn.transports
        ns.transport.sendto(*ns.pending)
        ns.block.clear()
        assert await leaves(pre)
        assert sum(name == stage for name, _ in ns.queries) == 2


@pytest.mark.parametrize("stage", [OWNER, TARGET])
async def test_network_switch_discards_in_flight_service_or_address(stage):
    async with authority(factory=ServiceDNS) as a, authority(factory=ServiceDNS) as b:
        pre = template(a)
        a.block.add(stage)
        gather = asyncio.create_task(leaves(pre))
        await asyncio.wait_for(a.blocked.wait(), 2)
        b.records = [f"1 0 7890 {TARGET}"]
        attachment(pre, "other-vpn", [b.server])
        a.transport.sendto(*a.pending)
        assert not await asyncio.wait_for(gather, 2)
        assert not b.queries
        fresh, = await leaves(pre)
        assert fresh.remote_endpoint.port == 7890
        assert b.queries == [(OWNER, "SRV"), (TARGET, "A")]
        attachment(pre, "changed-again", [a.server])
        conn = taps.Connection(pre)
        try:
            with pytest.raises(OSError, match="changed"):
                await conn._open_candidate(fresh)
        finally:
            conn._fail_initiate(RuntimeError("test cleanup"))


async def test_cancel_initiation_reaps_resolvers(monkeypatch):
    async with authority(factory=ServiceDNS) as ns:
        ns.block.add(TARGET)
        closed = asyncio.Event()
        close = resolver._Socket.close

        async def observe_close(sock):
            await close(sock)
            if ns.blocked.is_set():
                closed.set()

        monkeypatch.setattr(resolver._Socket, "close", observe_close)
        pre = template(ns)
        opening = asyncio.create_task(pre.initiate(timeout=10))
        await asyncio.wait_for(ns.blocked.wait(), 2)
        opening.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opening
        assert closed.is_set()
        assert pre.connection_context.get_snapshot()["connectionCounts"]["active"] == 0


async def test_equal_priority_cancels_open_sibling_before_ready_returns(monkeypatch):
    async with authority(factory=ServiceDNS) as ns, tcp_peer() as slow, tcp_peer() as fast:
        ns.records = [f"0 0 {slow[0]} {TARGET}", f"0 10 {fast[0]} {TARGET}"]
        monkeypatch.setattr(resolver.random, "randint", lambda low, high: low)
        stopped = asyncio.Event()

        class Gate(taps.Framer):
            async def start(self, connection):
                if connection.remote_endpoint.port == slow[0]:
                    await asyncio.Event().wait()

            async def stop(self, connection):
                if connection.remote_endpoint.port == slow[0]:
                    stopped.set()

        pre = template(ns)
        pre.add_framer(Gate())
        conn = await pre.initiate_with_send(b"winner", timeout=3)
        try:
            assert stopped.is_set()
            assert await asyncio.wait_for(slow[1].get(), 2) == b""
            assert await asyncio.wait_for(fast[1].get(), 2) == b"winner"
            assert len(conn.transports) == 1 and not conn.pending
        finally:
            await conn.close()


async def test_equal_priority_winner_cancels_stalled_lookup_and_skips_backup():
    async with authority(factory=ServiceDNS) as ns, tcp_peer() as (port, received):
        slow = "slow.split.test."
        ns.block.add(slow)
        ns.records = [f"0 1 1234 {slow}", f"0 1 {port} {TARGET}", "1 1 2345 backup.split.test."]
        conn = await template(ns).initiate_with_send(b"winner", timeout=2)
        try:
            assert await asyncio.wait_for(received.get(), 2) == b"winner"
            assert ns.blocked.is_set()
            assert not conn.pending and not conn._resolution_tasks and not conn._race_gates
            assert ("backup.split.test.", "A") not in ns.queries
        finally:
            await conn.close()


@pytest.mark.parametrize("records", [[], ["0 0 0 ."]])
async def test_missing_or_unavailable_service_has_no_direct_fallback(records):
    async with authority(factory=ServiceDNS) as ns:
        ns.records = records
        pre = template(ns)
        with pytest.raises(OSError):
            await pre.initiate(timeout=2)
        assert ns.queries == [(OWNER, "SRV")]


@asynccontextmanager
async def secure_peer(protocol):
    if protocol == "tls-tcp":
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(KEYS / "localhost.pem")
        async with tcp_peer(tls=tls) as peer:
            yield peer
        return
    quic = pytest.importorskip("aioquic.asyncio")
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import StreamDataReceived

    received = asyncio.Queue()

    class Peer(QuicConnectionProtocol):
        def quic_event_received(self, event):
            if isinstance(event, StreamDataReceived) and event.data:
                received.put_nowait(event.data)

    config = QuicConfiguration(is_client=False, alpn_protocols=["taps"])
    config.load_cert_chain(KEYS / "localhost.pem", KEYS / "localhost.pem")
    server = await quic.serve("127.0.0.1", 0, configuration=config, create_protocol=Peer)
    try:
        yield server._transport.get_extra_info("sockname")[1], received
    finally:
        server.close()


@pytest.mark.parametrize("protocol", ["tls-tcp", "quic"])
async def test_service_identity_not_target_name(protocol):
    async with authority(factory=ServiceDNS) as ns, secure_peer(protocol) as (port, received):
        security = taps.SecurityParameters()
        security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
        ns.addresses["localhost."] = ns.addresses[TARGET]
        ns.records = [f"0 1 {port} localhost."]
        wrong = template(ns, protocol=protocol, security=security)
        with pytest.raises((ConnectionError, ssl.SSLError)):
            await wrong.initiate_with_send(b"wrong", timeout=3)
        assert received.empty()
        ns.records = [f"0 1 {port} {TARGET}"]
        good = template(ns, protocol=protocol, host="localhost", security=security)
        conn = await good.initiate_with_send(b"verified", timeout=3)
        try:
            assert conn.remote_endpoint.host_name == "localhost"
            assert await asyncio.wait_for(received.get(), 2) == b"verified"
        finally:
            await conn.close()
