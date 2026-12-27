"""HTTP-specific policy, freshness and resource limits for strict DoH."""
import asyncio
import os
import socket
import sys

import dns.message
import dns.nameserver
import pytest
from test_dns_tls import NAME, ORIGIN, V4, V6, encrypted_authority, vpn
from test_happy_eyeballs import PROTOCOLS, check_winner, client, server
from test_scoped_dns import HOST, LO, attachment, authority, leaves, local, template

import pytaps as taps
from pytaps import racing, resolver
from pytaps.dns_https import HTTPSResolver


pytestmark = pytest.mark.skipif(sys.platform not in {"darwin", "linux"}, reason="interface-bound DNS")
HTTP = pytest.mark.parametrize("alpn", ["http/1.1", "h2"])


def test_strict_https_policy():
    entry = dict(transport="https", address="2001:db8::53", serverName="DNS.VPN.Test.")
    endpoint, = resolver._servers([entry])
    assert endpoint == HTTPSResolver("2001:db8::53", 443, "dns.vpn.test")
    assert endpoint.url == "https://dns.vpn.test/dns-query"
    for settings in [
        dict(address="dns.vpn.test"), dict(serverName=None), dict(serverName="127.0.0.1"),
        dict(serverName="*.example"), dict(port=53), dict(port=853), dict(verify=False),
        dict(caFile=""), dict(url="http://public.test"), dict(path=None), dict(path="dns-query"),
        dict(path="//public.test"), dict(path="https://public.test/"), dict(path="/dns#fragment"),
        dict(path="/dns%zz"), dict(path="/dns\r\nX-Test: value"), dict(path="/dns\\other"),
    ]:
        with pytest.raises(ValueError):
            resolver._servers([dict(entry, **settings)])
    for other in ["192.0.2.53", dict(entry, transport="tls")]:
        for servers in ([entry, other], [other, entry]):
            with pytest.raises(ValueError):
                resolver._servers(servers)


async def lookup(pre):
    return await resolver.lookup(pre, local(), HOST, 80, "tcp", socket.AF_INET)


@pytest.mark.asyncio
@HTTP
async def test_resolver_path_and_attachment_are_part_of_the_cache_key(monkeypatch, alpn):
    async with encrypted_authority(V6, alpn=alpn) as ns:
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("NO_PROXY", "")
        pre = vpn(ns)
        assert (await lookup(pre))[1] == "dns"
        assert (await lookup(pre))[1] == "cache"
        changed = dict(ns.server, path="/office/dns-query?view=staff")
        for network, address in [("home", "192.0.2.3"), ("hotel", "192.0.2.4")]:
            ns.records[NAME, "A"] = 60, address
            attachment(pre, network, [changed])
            rows, source, _ = await lookup(pre)
            assert source == "dns" and rows == [(socket.AF_INET, address)]
        assert [p[":path"] for p in ns.posts] == ["/dns-query", changed["path"], changed["path"]]
        assert ns.handshakes == ["localhost"] * 3


@pytest.mark.asyncio
@HTTP
async def test_interface_cannot_substitute_dot_for_doh(alpn):
    async with encrypted_authority(alpn=alpn) as ns, encrypted_authority() as other:
        pre = vpn(ns)
        pre.connection_context.apply_system_policy({
            "interfaces": {LO: {"addresses": [V4], "pvdId": "vpn", "dnsServers": [other.server]}},
        })
        with pytest.raises(OSError, match="downgrade"):
            await pre.resolve()
        assert not ns.handshakes and not other.handshakes


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_DOT_FD"), reason="requires two isolated Linux interfaces")
@HTTP
async def test_explicit_doh_vpn_on_wire(alpn):
    public, vpn_dns = [socket.fromfd(int(fd), socket.AF_INET, socket.SOCK_DGRAM)
                       for fd in os.environ["PYTAPS_DNS_FDS"].split(",")]
    tls = socket.fromfd(int(os.environ["PYTAPS_DOT_FD"]), socket.AF_INET, socket.SOCK_STREAM)
    async with (authority(public) as outside, authority(vpn_dns) as inside,
                encrypted_authority("198.51.100.2", sock=tls, alpn=alpn) as ns):
        pre = template()
        pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
        ns.records[NAME, "A"] = 60, "203.0.113.44"
        pre.connection_context.apply_system_policy({
            "interfaces": {
                "rx1": {"addresses": ["192.0.2.1"], "dnsServers": [outside.server]},
                "rx2": {"addresses": ["198.51.100.1"], "pvdId": "vpn"},
            },
            "pvds": {"vpn": {"dnsServers": [dict(ns.server, serverName="wrong.split.test")]}},
        })
        assert not await leaves(pre)
        assert ns.handshakes == ["wrong.split.test"] and not ns.posts
        pre.connection_context.apply_system_policy({"pvds": {"vpn": {"dnsServers": [ns.server]}}})
        leaf, = await leaves(pre)
        assert leaf.remote_address == "203.0.113.44" and leaf.path == "rx2"
        assert ns.queries == [(NAME, "A")] and not outside.queries and not inside.queries
        print(f"Resolved DNS: DoH {alpn} on rx2, resolver identity verified, plaintext and public queries=0")


@pytest.mark.asyncio
@HTTP
@pytest.mark.parametrize("age,control,ttl", [
    ("10", "max-age=15", 5), ("12", "max-age=180", 48), ("60", "private", 0),
    ("70", "private", 0), ("0", "no-store", 0), ("0", "private, no-cache", 0),
])
async def test_http_age_and_cache_directives_only_shorten_dns_lifetime(alpn, age, control, ttl):
    async with encrypted_authority(alpn=alpn) as ns:
        ns.headers.extend([("age", age), ("cache-control", control)])
        pre = vpn(ns)
        await lookup(pre)
        if ttl:
            entry, = pre.connection_context.resolution_cache.values()
            assert entry["ttl"] == ttl
        else:
            assert not pre.connection_context.resolution_cache
        assert (await lookup(pre))[1] == ("cache" if ttl else "dns")
        assert len(ns.posts) == (1 if ttl else 2)


@pytest.mark.asyncio
@HTTP
@pytest.mark.parametrize("failure", [
    "redirect", "error", "media", "encoding", "age", "malformed", "wrong-id", "wrong-question", "trailing",
])
async def test_invalid_http_or_dns_response_never_retargets_or_caches(monkeypatch, alpn, failure):
    async with encrypted_authority(alpn=alpn) as ns, encrypted_authority(alpn=alpn) as other:
        pre = vpn(ns)
        unexpected = []

        def forbidden(*args, **kwargs):
            unexpected.append(args)
            raise AssertionError("Unexpected DNS fallback")

        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        monkeypatch.setattr(dns.nameserver.Do53Nameserver, "async_query", forbidden)
        monkeypatch.setattr(resolver.BoundDoT, "async_query", forbidden)
        if failure == "redirect":
            ns.status = 307
            ns.headers.append(("location", f"https://localhost:{other.server['port']}/dns-query"))
        elif failure == "error":
            ns.status = 503
        elif failure == "media":
            ns.headers = [("content-type", "text/html")]
        elif failure == "encoding":
            ns.headers.append(("content-encoding", "gzip"))
        elif failure == "age":
            ns.headers.append(("age", "-42"))
        elif failure == "malformed":
            ns.encode = lambda reply: b"bad"
        elif failure == "wrong-id":
            ns.encode = lambda reply: b"\x00\x01" + reply.to_wire()[2:]
        elif failure == "wrong-question":
            ns.encode = lambda reply: dns.message.make_response(dns.message.make_query("other.test", "A", id=0)).to_wire()
        else:
            ns.encode = lambda reply: reply.to_wire() + b"extra"
        with pytest.raises(OSError):
            await lookup(pre)
        assert len(ns.posts) == 1 and not unexpected and not other.handshakes
        assert not pre.connection_context.resolution_cache


@pytest.mark.asyncio
async def test_http_body_length_is_bounded():
    async with encrypted_authority(alpn="http/1.1") as ns:
        ns.encode = lambda reply: reply.to_wire() + bytes(65536)
        pre = vpn(ns)
        with pytest.raises(OSError):
            await lookup(pre)
        assert len(ns.posts) == 1 and not pre.connection_context.resolution_cache


@pytest.mark.asyncio
@HTTP
@PROTOCOLS
async def test_cancel_saturated_https_queue(monkeypatch, protocol, alpn):
    if protocol == "quic":
        pytest.importorskip("aioquic")
    monkeypatch.setattr(resolver, "MAX_LOOKUPS", 2)
    async with encrypted_authority(V6, alpn=alpn) as ns:
        ns.hold_all = True
        pre = client(protocol, 443, ns)
        for i in range(12):
            pre.add_remote_endpoint(taps.RemoteEndpoint().with_hostname(f"host{i}.test")
                                    .with_port(443).with_protocol(protocol))
        conn = await pre.initiate()
        try:
            async def saturated():
                while len(ns.posts) < 2:
                    await asyncio.sleep(0.005)

            await asyncio.wait_for(saturated(), 2)
            assert len(ns.tasks) == len(conn._resolution_tasks) == 2
        finally:
            conn.abort()
            await conn.wait_closed(timeout=3)
        await asyncio.wait_for(ns.disconnected.wait(), 1)
        await asyncio.wait_for(asyncio.gather(*ns.tasks), 1)
        assert not ns.tasks and len(ns.posts) == len(ns.handshakes) == 2
        assert not conn.pending and not conn._resolution_tasks and not conn._race_gates
        assert not pre.connection_context.resolution_cache
        assert conn.get_monitoring_snapshot()["candidateRace"]["peakLookups"] == 2


@pytest.mark.asyncio
@HTTP
@PROTOCOLS
async def test_large_answer_and_late_family_share_one_attempt_slot(monkeypatch, protocol, alpn):
    monkeypatch.setattr(racing, "MAX_ATTEMPTS", 1)
    monkeypatch.setattr(resolver, "MAX_LOOKUPS", 2)
    started, reject = asyncio.Event(), asyncio.Event()
    opened = []

    class HoldFirst(taps.Framer):
        async def start(self, connection):
            opened.append(connection.remote_endpoint.address)
            if opened[-1] == V6:
                started.set()
                await reject.wait()
                raise ConnectionRefusedError("release the IPv6 slot")

    async with (encrypted_authority(alpn=alpn) as ns, server(V6, protocol) as (port, _),
                server(V4, protocol, port) as (_, received)):
        ns.records[ORIGIN, "AAAA"] = 60, [f"::{i+1:x}" for i in range(100)]
        ns.hold = ORIGIN, "A"
        ns.release = asyncio.Event()
        pre = client(protocol, port, ns)
        pre.add_framer(HoldFirst())
        conn = await pre.initiate_with_send(b"winner")
        try:
            await asyncio.wait_for(started.wait(), 2)
            await asyncio.wait_for(ns.blocked.wait(), 1)
            ns.release.set()

            async def resolved():
                while conn._resolution_tasks:
                    await asyncio.sleep(0.005)

            await asyncio.wait_for(resolved(), 2)
            assert opened == [V6] and len(conn.pending) == 1
            reject.set()
            await conn.wait_ready(timeout=3)
            await check_winner(conn, V4, received)
            assert opened == [V6, V4]
            stats = conn.get_monitoring_snapshot()["candidateRace"]
            assert stats["peakLookups"] == 2 and stats["peakAttempts"] == 1
            assert stats["addressesDiscarded"] == 100 - racing.MAX_ADDRESSES
        finally:
            reject.set()
            await conn.close()
