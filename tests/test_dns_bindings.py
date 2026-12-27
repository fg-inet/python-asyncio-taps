"""RFC 9460 discovery with private DNS authorities and independent TLS and QUIC peers."""
import asyncio
import socket
import ssl
import sys
from contextlib import asynccontextmanager, suppress

import dns.asyncresolver
import pytest
from test_dns_srv import KEYS, TARGET, ServiceDNS
from test_scoped_dns import LO, attachment, authority, leaves

import pytaps as taps


pytestmark = [pytest.mark.asyncio, pytest.mark.skipif(sys.platform not in {"darwin", "linux"},
                                                      reason="requires interface-bound DNS sockets")]
KINDS = pytest.mark.parametrize("kind", ["HTTPS", "SVCB"])
HOSTS = pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
ALIAS = "alias.split.test."


def owner(kind, origin="localhost", port=None):
    if kind == "HTTPS":
        prefix = f"_{port}._https." if port and port != 443 else ""
    else:
        prefix = "_chat." if not port or port == 7443 else f"_{port}._chat."
    return prefix + origin + "."


def client(ns, kind, *, host="127.0.0.1", origin="localhost", port=None, protocol=None, alpns=None):
    remote = taps.RemoteEndpoint().with_hostname(origin)
    if kind == "HTTPS":
        remote.with_service("https")
    else:
        remote.with_svcb("chat", default_port=7443, alpn_transports={"chat": "tls-tcp", "chat3": "quic"},
                         default_alpns=["chat"])
    if port:
        remote.with_port(port)
    if protocol:
        remote.with_protocol(protocol)
    security = taps.SecurityParameters()
    security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
    if alpns is not None:
        security.set_alpn_protocols(alpns)
    pre = taps.Preconnection(remote_endpoint=remote, security_parameters=security)
    pre.connection_context.apply_system_policy({
        "interfaces": {LO: {"addresses": [host], "networkId": "inside", "pvdId": "vpn"}},
        "pvds": {"vpn": {"dnsServers": [ns.server]}},
    })
    return pre


@asynccontextmanager
async def peer(host, protocol, alpns, *, port=0):
    received = asyncio.Queue()
    if protocol == "tls-tcp":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(KEYS / "localhost.pem")
        context.set_alpn_protocols(alpns)
        context.set_servername_callback(lambda sock, name, ctx: setattr(sock, "observed_sni", name))

        async def accept(reader, writer):
            try:
                tls = writer.get_extra_info("ssl_object")
                try:
                    data = await reader.read(1024)
                except ConnectionResetError:
                    data = b""  # An aborted candidate can reset rather than send close_notify.
                received.put_nowait((tls.selected_alpn_protocol(), tls.observed_sni, data))
            finally:
                writer.close()
                with suppress(ConnectionResetError):
                    await writer.wait_closed()

        async with await asyncio.start_server(accept, host, port, ssl=context) as server:
            yield server.sockets[0].getsockname()[1], received
        return

    quic = pytest.importorskip("aioquic.asyncio")
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import StreamDataReceived

    class Peer(QuicConnectionProtocol):
        def quic_event_received(self, event):
            if isinstance(event, StreamDataReceived) and event.data:
                received.put_nowait((self._quic.tls.alpn_negotiated, None, event.data))

    config = QuicConfiguration(is_client=False, alpn_protocols=alpns)
    config.load_cert_chain(KEYS / "localhost.pem", KEYS / "localhost.pem")
    server = await quic.serve(host, port, configuration=config, create_protocol=Peer)
    try:
        yield server._transport.get_extra_info("sockname")[1], received
    finally:
        server.close()


@KINDS
@HOSTS
@pytest.mark.parametrize("protocol", ["tls-tcp", "quic"])
async def test_live_transport_selection_and_origin(kind, host, protocol):
    tls, quic = ("h2", "h3") if kind == "HTTPS" else ("chat", "chat3")
    selected, wrong = (tls, quic) if protocol == "tls-tcp" else (quic, tls)
    async with authority(factory=ServiceDNS) as ns, peer(host, protocol, [wrong, selected]) as (port, observed):
        ns.bindings[owner(kind), kind] = 60, [
            f"1 {TARGET} mandatory=alpn,port alpn={selected} no-default-alpn port={port}",
            f"2 unused.test. alpn={wrong} no-default-alpn port=4444",
        ]
        pre = client(ns, kind, host=host, alpns=[wrong, selected])
        conn = await pre.initiate_with_send(b"application", timeout=4)
        try:
            assert conn.protocol == protocol
            assert (conn.remote_endpoint.address, conn.remote_endpoint.port) == (host, port)
            assert conn.remote_endpoint.host_name == "localhost"
            assert await asyncio.wait_for(observed.get(), 2) == (
                selected, "localhost" if protocol == "tls-tcp" else None, b"application",
            )
            assert pre.security_parameters.alpn_protocols == [wrong, selected]
            assert ns.queries == [(owner(kind), kind), (TARGET, "AAAA" if ":" in host else "A")]
        finally:
            await conn.close()


async def test_https_uses_all_application_alpns_on_selected_transport():
    async with authority(factory=ServiceDNS) as ns, peer("127.0.0.1", "tls-tcp", ["h3", "h2", "http/1.1"]) as (port, q):
        # RFC 9460 Section 7.1.2: an implicit HTTP/1.1 match enables TLS;
        # the peer can then negotiate h2, but it must never see h3 on TCP.
        ns.bindings[owner("HTTPS"), "HTTPS"] = 60, [f"1 {TARGET} alpn=h3 port={port}"]
        pre = client(ns, "HTTPS", protocol="tls-tcp", alpns=["h3", "h2", "http/1.1"])
        conn = await pre.initiate_with_send(b"all", timeout=3)
        try:
            assert await asyncio.wait_for(q.get(), 2) == ("h2", "localhost", b"all")
        finally:
            await conn.close()


async def test_no_negotiated_alpn_cannot_receive_h2_only_payload():
    async with authority(factory=ServiceDNS) as ns, peer("127.0.0.1", "tls-tcp", ["different"]) as (port, q):
        ns.bindings[owner("HTTPS"), "HTTPS"] = 60, [f"1 {TARGET} alpn=h2 no-default-alpn port={port}"]
        pre = client(ns, "HTTPS", alpns=["h2"])
        with pytest.raises(OSError):
            await pre.initiate_with_send(b"never", timeout=3)
        assert (await asyncio.wait_for(q.get(), 2))[2] == b""


@KINDS
async def test_failed_tls_port_advances_to_quic_without_alpn_leakage(kind):
    tls, quic = ("h2", "h3") if kind == "HTTPS" else ("chat", "chat3")
    async with authority(factory=ServiceDNS) as ns, peer("127.0.0.1", "quic", [tls, quic]) as (port, q):
        primary = "primary.split.test."
        ns.addresses[primary] = ns.addresses[TARGET]
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            refused = sock.getsockname()[1]
        ns.bindings[owner(kind), kind] = 60, [
            f"10 {primary} alpn={tls} no-default-alpn port={refused}",
            f"20 {TARGET} alpn={quic} no-default-alpn port={port}",
        ]
        pre = client(ns, kind, alpns=[tls, quic])
        conn = await pre.initiate_with_send(b"backup", timeout=4)
        try:
            assert conn.protocol == "quic"
            assert ns.queries == [(owner(kind), kind), (primary, "A"), (TARGET, "A")]
            assert await asyncio.wait_for(q.get(), 2) == (quic, None, b"backup")
        finally:
            await conn.close()


@KINDS
async def test_cached_records_are_refiltered_for_new_alpn_and_port(kind):
    tls, quic = ("h2", "h3") if kind == "HTTPS" else ("chat", "chat3")
    async with authority(factory=ServiceDNS) as ns:
        ns.bindings[owner(kind), kind] = 60, [
            f"1 {TARGET} port=8443 alpn={tls} no-default-alpn",
            f"2 {TARGET} port=9443 alpn={quic} no-default-alpn",
        ]
        pre = client(ns, kind, alpns=[tls])
        _, tls_results = await pre.resolve()
        assert {(r.port, r.protocol) for r in tls_results} == {(8443, "tls-tcp")}
        pre.security_parameters.set_alpn_protocols([quic])
        _, quic_results = await pre.resolve()
        assert {(r.port, r.protocol) for r in quic_results} == {(9443, "quic")}
        assert ns.queries.count((owner(kind), kind)) == 1


@KINDS
async def test_equal_priority_winner_reaps_handshake_and_pending_dns(kind):
    alpn = "http/1.1" if kind == "HTTPS" else "chat"
    async with (authority(factory=ServiceDNS) as ns, peer("127.0.0.1", "tls-tcp", [alpn]) as first,
                peer("127.0.0.1", "tls-tcp", [alpn]) as second):
        ns.bindings[owner(kind), kind] = 60, [
            f"1 {TARGET} port={first[0]}", f"1 {TARGET} port={second[0]}", "1 slow.test.", "2 backup.test.",
        ]
        ns.block.add("slow.test.")
        blocked = []
        stopped = asyncio.Event()

        class Gate(taps.Framer):
            async def start(self, connection):
                if not blocked:
                    blocked.append(connection.remote_endpoint.port)
                    await asyncio.Event().wait()

            async def stop(self, connection):
                if connection.remote_endpoint.port in blocked:
                    stopped.set()

        pre = client(ns, kind)
        pre.add_framer(Gate())
        conn = await pre.initiate_with_send(b"winner", timeout=3)
        try:
            assert stopped.is_set() and ns.blocked.is_set()
            for port, q in (first, second):
                assert (await asyncio.wait_for(q.get(), 2))[2] == (b"" if port in blocked else b"winner")
            assert ("backup.test.", "A") not in ns.queries
            assert len(conn.transports) == 1 and not conn.pending and not conn._resolution_tasks
        finally:
            await conn.close()


@KINDS
@HOSTS
async def test_hints_do_not_replace_address_records_or_hide_dns_errors(kind, host):
    async with authority(factory=ServiceDNS) as ns:
        ns.bindings[owner(kind), kind] = 60, [f"1 {TARGET} ipv4hint=192.0.2.1 ipv6hint=2001:db8::1"]
        ns.address_ttl = 0
        pre = client(ns, kind, host=host, protocol="tls-tcp")
        actual, = await leaves(pre)
        assert actual.remote_address == host
        ns.addresses.clear()
        hinted, = await leaves(pre)
        assert hinted.remote_address == ("2001:db8::1" if host == "::1" else "192.0.2.1")
        ns.refuse.add(TARGET)
        assert not await leaves(pre)


@KINDS
async def test_alias_reply_from_previous_network_cannot_launch_target_query(kind):
    async with authority(factory=ServiceDNS) as a, authority(factory=ServiceDNS) as b:
        a.bindings[owner(kind), kind] = 60, [f"0 {ALIAS}"]
        a.bindings[ALIAS, kind] = 60, [f"1 {TARGET} port=8443"]
        b.bindings[owner(kind), kind] = 60, [f"1 {TARGET} port=9443"]
        a.block.add(ALIAS)
        pre = client(a, kind, protocol="tls-tcp")
        pending = asyncio.create_task(pre.resolve())
        await asyncio.wait_for(a.blocked.wait(), 2)
        attachment(pre, "second", [b.server])
        a.transport.sendto(*a.pending)
        with pytest.raises(OSError, match="changed"):
            await asyncio.wait_for(pending, 2)
        assert not b.queries and (TARGET, "A") not in a.queries
        candidate, = await leaves(pre)
        assert candidate.remote_endpoint.port == 9443
        attachment(pre, "first", [a.server])
        conn = taps.Connection(pre)
        try:
            with pytest.raises(OSError, match="changed"):
                await conn._open_candidate(candidate)
        finally:
            conn._fail_initiate(RuntimeError("test cleanup"))


@KINDS
async def test_no_plaintext_or_replaced_origin(kind):
    async with authority(factory=ServiceDNS) as ns:
        pre = client(ns, kind)
        pre.security_parameters.with_server_name("different.test")
        with pytest.raises(ValueError, match="origin"):
            await pre.resolve()
        plain = taps.Preconnection(remote_endpoint=pre.remote_endpoint, security_parameters=taps.SecurityParameters.disabled())
        with pytest.raises(ValueError, match="authenticated"):
            await plain.initiate(timeout=2)
        assert not ns.queries


@KINDS
@pytest.mark.parametrize("protocol", ["tls-tcp", "quic"])
async def test_target_certificate_does_not_authenticate_origin(kind, protocol):
    alpn = {"HTTPS": {"tls-tcp": "h2", "quic": "h3"}, "SVCB": {"tls-tcp": "chat", "quic": "chat3"}}[kind][protocol]
    async with authority(factory=ServiceDNS) as ns, peer("127.0.0.1", protocol, [alpn]) as (port, observed):
        origin = "wrong.split.test"
        ns.bindings[owner(kind, origin), kind] = 60, [f"1 localhost. alpn={alpn} port={port}"]
        ns.addresses["localhost."] = ns.addresses[TARGET]
        pre = client(ns, kind, origin=origin, protocol=protocol, alpns=[alpn])
        with pytest.raises(OSError):
            await pre.initiate_with_send(b"never", timeout=4)
        assert ("localhost.", "A") in ns.queries and observed.empty()


@KINDS
async def test_resolve_alias_priority_and_mandatory_keys(kind):
    async with authority(factory=ServiceDNS) as ns:
        ns.bindings[owner(kind), kind] = 60, [f"0 {ALIAS}", "1 unused.test. port=42"]
        ns.bindings[ALIAS, kind] = 60, [
            "1 unsupported.test. mandatory=key65400 key65400=test",
            "1 another.test. no-default-alpn alpn=unknown",
            "2 . port=8443 key65401=ignored",
            f"3 {TARGET}",
        ]
        ns.addresses[ALIAS] = ns.addresses[TARGET]
        pre = client(ns, kind)
        _, remotes = await pre.resolve()
        assert [(r.address, r.port) for r in remotes] == [
            (ip, port) for port in (8443, 443 if kind == "HTTPS" else 7443) for ip in ("::1", "127.0.0.1")
        ]
        assert all(r.host_name == "localhost" and r.protocol == "tls-tcp" for r in remotes)
        assert ns.queries[:2] == [(owner(kind), kind), (ALIAS, kind)]
        assert {host for host, _ in ns.queries[2:]} == {ALIAS, TARGET}


@KINDS
@pytest.mark.parametrize("mode", ["absent", "incompatible", "alias", "loop", "refused-port"])
async def test_authenticated_fallback_and_nondefault_authority_port(kind, mode):
    alpn = "http/1.1" if kind == "HTTPS" else "chat"
    async with authority(factory=ServiceDNS) as ns, peer("127.0.0.1", "tls-tcp", [alpn]) as (port, q):
        name = owner(kind, port=port)
        final = ALIAS if mode == "alias" else "localhost."
        ns.addresses[final] = ns.addresses[TARGET]
        if mode == "incompatible":
            ns.bindings[name, kind] = 60, ["1 ignored.test. alpn=unknown no-default-alpn"]
        elif mode in ("alias", "loop"):
            ns.bindings[name, kind] = 60, [f"0 {ALIAS}"]
            if mode == "loop":
                ns.bindings[ALIAS, kind] = 60, [f"0 {name}"]
        elif mode == "refused-port":
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                refused = sock.getsockname()[1]
            ns.bindings[name, kind] = 60, [f"1 {TARGET} port={refused}"]
        pre = client(ns, kind, port=port)
        conn = await pre.initiate_with_send(b"fallback", timeout=3)
        try:
            assert await asyncio.wait_for(q.get(), 2) == (alpn, "localhost", b"fallback")
            assert conn.protocol == "tls-tcp" and conn.remote_endpoint.port == port
            assert ns.queries[0] == (name, kind) and ns.queries[-1] == (final, "A")
            assert ("ignored.test.", "A") not in ns.queries
        finally:
            await conn.close()


@KINDS
@pytest.mark.parametrize("expire", ["alias", "service", "address"])
@pytest.mark.parametrize("ttl", [0, 1])
async def test_independent_ttls(kind, expire, ttl):
    async with authority(factory=ServiceDNS) as ns:
        name = owner(kind)
        ns.bindings[name, kind] = ttl if expire == "alias" else 60, [f"0 {ALIAS}"]
        ns.bindings[ALIAS, kind] = ttl if expire == "service" else 60, [f"1 {TARGET} port=8443"]
        ns.address_ttl = ttl if expire == "address" else 60
        pre = client(ns, kind, protocol="tls-tcp")
        first, = await leaves(pre)
        assert first.remote_endpoint.port == 8443
        ns.bindings[ALIAS, kind] = 60, [f"1 {TARGET} port=9443"]
        ns.addresses[TARGET]["A"] = "127.0.0.2"
        ns.queries.clear()
        if ttl:
            cached, = await leaves(pre)
            assert cached.resolution_source == "cache" and not ns.queries
            await asyncio.sleep(1.05)
        fresh, = await leaves(pre)
        assert ns.queries == [{"alias": (name, kind), "service": (ALIAS, kind), "address": (TARGET, "A")}[expire]]
        assert fresh.remote_endpoint.port == (9443 if expire == "service" else 8443)
        assert fresh.remote_address == ("127.0.0.2" if expire == "address" else "127.0.0.1")


@KINDS
@pytest.mark.parametrize("stage", ["authority", "alias", "address"])
async def test_vpn_isolation_and_cancellation(kind, stage, monkeypatch):
    async with authority(factory=ServiceDNS) as public, authority(factory=ServiceDNS) as vpn:
        name = owner(kind)
        for ns in (public, vpn):
            ns.bindings[name, kind] = 60, [f"0 {ALIAS}"]
            ns.bindings[ALIAS, kind] = 60, [f"1 {TARGET} port=8443"]
        pre = client(public, kind)
        attachment(pre, "outside", [public.server], pvd="public")
        assert await leaves(pre)
        public.queries.clear()
        attachment(pre, "inside", [vpn.server])
        pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
        calls = []

        def forbidden(*args, **kwargs):
            calls.append(args)
            raise AssertionError("Unexpected system DNS fallback")

        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        monkeypatch.setattr(dns.asyncresolver.Resolver, "read_resolv_conf", forbidden)
        blocked = {"authority": name, "alias": ALIAS, "address": TARGET}[stage]
        vpn.block.add(blocked)
        conn = await pre.initiate()
        await asyncio.wait_for(vpn.blocked.wait(), 2)
        conn.abort()
        await conn.wait_closed(timeout=2)
        assert conn.race_task.cancelled() and not conn.pending and not conn._resolution_tasks
        vpn.block.clear()
        vpn.transport.sendto(*vpn.pending)
        vpn.refuse.add(blocked)
        with pytest.raises(OSError):
            await pre.resolve()
        with pytest.raises(OSError):
            await pre.initiate(timeout=3)
        assert not calls and not public.queries
        assert sum(host == blocked for host, _ in vpn.queries) >= 3
