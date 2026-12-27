"""Strict DoT and DoH: local TLS authorities, plain DNS observers and live peers."""
import asyncio
import errno
import os
import socket
import ssl
import sys
from contextlib import asynccontextmanager, suppress
from functools import partial

import dns.asyncresolver
import dns.message
import dns.rcode
import dns.rrset
import pytest
from doh_peer import read_post
from test_dns_srv import KEYS, TARGET
from test_happy_eyeballs import ORIGIN, V4, V6, alpn, check_winner, client, owner, server
from test_scoped_dns import HOST, LO, attachment, authority, change_vpn, leaves, local, template

import pytaps as taps
from pytaps import resolver


pytestmark = [pytest.mark.asyncio, pytest.mark.skipif(sys.platform not in {"darwin", "linux"},
                                                      reason="requires interface-bound DNS sockets")]
FAMILIES = pytest.mark.parametrize("host", [V4, V6])
NAME = HOST + "."


class Authority(asyncio.DatagramProtocol):
    """TLS on TCP, plaintext sentinel on UDP at the same address and port."""

    def __init__(self):
        self.queries = []
        self.posts = []
        self.status = 200
        self.headers = [("content-type", "application/dns-message")]
        self.encode = lambda response: response.to_wire()
        self.handshakes = []
        self.plain = []
        self.tasks = set()
        self.errors = []
        self.records = {}
        self.rcode = dns.rcode.NOERROR
        self.hold = None
        self.hold_all = False
        self.blocked = asyncio.Event()
        self.disconnected = asyncio.Event()
        self.release = None
        self.wait_for_sibling = False
        for name in (NAME, ORIGIN, TARGET):
            self.records[name, "A"] = 60, V4
            self.records[name, "AAAA"] = 60, V6

    def datagram_received(self, data, addr):
        self.plain.append(data)

    async def accept(self, reader, writer):
        self.tasks.add(asyncio.current_task())
        try:
            alpn = writer.get_extra_info("ssl_object").selected_alpn_protocol()
            assert alpn == self.alpn
            if alpn == "dot":
                length = int.from_bytes(await reader.readexactly(2), "big")
                request = dns.message.from_wire(await reader.readexactly(length))
            else:
                headers, body, respond = await read_post(reader, writer, alpn)
                self.posts.append(headers)
                request = dns.message.from_wire(body)
                assert request.id == 0
                assert headers[":method"] == "POST"
                assert headers[":authority"] == f"localhost:{self.server['port']}"
                assert headers["accept"] == headers["content-type"] == "application/dns-message"
            question, = request.question
            key = str(question.name), question.rdtype.name
            self.queries.append(key)
            if self.hold_all or self.hold == key:
                self.blocked.set()
                if self.release is None:
                    await reader.read()
                    self.disconnected.set()
                    return
                await self.release.wait()
            elif self.wait_for_sibling:
                # Exercise a genuinely outstanding query even on a busy CI runner.
                await asyncio.wait_for(self.blocked.wait(), 1)
            response = dns.message.make_response(request)
            response.set_rcode(self.rcode)
            if key in self.records and self.rcode == dns.rcode.NOERROR:
                ttl, data = self.records[key]
                records = data if isinstance(data, list) else [data]
                response.answer.append(dns.rrset.from_text(key[0], ttl, "IN", key[1], *records))
            wire = self.encode(response)
            if alpn == "dot":
                writer.write(len(wire).to_bytes(2, "big") + wire)
            else:
                respond(self.status, [*self.headers, ("content-length", str(len(wire)))], wire)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionResetError):
            self.disconnected.set()
        except Exception as error:
            self.errors.append(error)
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()
            self.tasks.discard(asyncio.current_task())


@asynccontextmanager
async def observed_server(host, ns, accept, *, sock=None, context=None):
    # A port chosen by the TCP allocator may be occupied on UDP. Reserve
    # both before starting the test. The Linux namespace supplies its own UDP observers.
    bind = {"sock": sock} if sock else {"host": host, "port": 0}
    for attempt in range(8):
        async with await asyncio.start_server(accept, ssl=context, **bind) as listener:
            port = listener.sockets[0].getsockname()[1]
            udp = None
            if not sock:
                try:
                    udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                        lambda: ns, local_addr=(host, port))
                except OSError as error:
                    if error.errno == errno.EADDRINUSE and attempt < 7:
                        continue
                    raise
            try:
                yield port
            finally:
                if udp:
                    udp.close()
                assert not ns.plain
            return


@asynccontextmanager
async def encrypted_authority(host=V4, *, sock=None, alpn="dot"):
    ns = Authority()
    ns.alpn = alpn
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(KEYS / "localhost.pem")
    ctx.set_alpn_protocols([alpn])
    ctx.set_servername_callback(lambda sock, name, ctx: ns.handshakes.append(name))
    async with observed_server(host, ns, ns.accept, sock=sock, context=ctx) as port:
        ns.server = dict(address=host, transport="tls" if alpn == "dot" else "https", port=port, serverName="localhost",
                         caFile=str(KEYS / "MyRootCA.pem"))
        try:
            yield ns
        finally:
            if ns.release:
                ns.release.set()
            if ns.tasks:
                await asyncio.wait_for(asyncio.gather(*ns.tasks), 2)
            assert not ns.errors


@pytest.fixture(params=["dot", "h2", "http/1.1"])
def encrypted(request):
    return partial(encrypted_authority, alpn=request.param)


def vpn(ns):
    pre = template()
    pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
    attachment(pre, "home", [ns.server])
    return pre


@FAMILIES
@pytest.mark.parametrize("scope", ["pvd", "interface"])
async def test_real_tls_identity_and_bound_socket(monkeypatch, host, scope, encrypted):
    async with encrypted(host) as ns:
        pre = vpn(ns)
        if scope == "interface":
            pre.connection_context.apply_system_policy({
                "interfaces": {LO: {"addresses": [V4], "pvdId": "vpn", "dnsServers": [ns.server]}},
                "pvds": {"vpn": {}},
            })
        observed = []
        connect = pre.loop.sock_connect

        async def check_binding(sock, destination):
            if sys.platform == "linux":
                interface = sock.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b"\0").decode()
            else:
                level, opt = (socket.IPPROTO_IPV6, 125) if host == V6 else (socket.IPPROTO_IP, 25)
                interface = socket.if_indextoname(sock.getsockopt(level, opt))
            observed.append((interface, destination[:2]))
            await connect(sock, destination)

        monkeypatch.setattr(pre.loop, "sock_connect", check_binding)
        _, remotes = await pre.resolve()
        assert {remote.address for remote in remotes} == {V4, V6}
        assert sorted(ns.queries) == [(NAME, "A"), (NAME, "AAAA")]
        assert ns.handshakes == ["localhost", "localhost"]
        if ns.alpn != "dot":
            assert [post[":path"] for post in ns.posts] == ["/dns-query"] * 2
        assert observed == [(LO, (host, ns.server["port"]))] * 2


@FAMILIES
@pytest.mark.parametrize("failure", ["wrong-name", "untrusted", "refused"])
async def test_fail_closed_without_public_or_plain_dns(monkeypatch, host, failure, encrypted):
    async with encrypted(host) as ns, authority() as public:
        pre = template()
        attachment(pre, "public", [public.server], pvd="public")
        await pre.resolve()  # A warm public result must not satisfy the VPN lookup.
        public.queries.clear()
        pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
        if failure == "wrong-name":
            ns.server["serverName"] = "wrong.split.test"
        elif failure == "untrusted":
            del ns.server["caFile"]
        else:
            ns.rcode = dns.rcode.REFUSED
        attachment(pre, "private", [ns.server])
        fallbacks = []

        def unexpected(*args, **kwargs):
            fallbacks.append(args)
            raise AssertionError("Unexpected fallback outside strict DNS")

        monkeypatch.setattr(pre.loop, "getaddrinfo", unexpected)
        monkeypatch.setattr(dns.asyncresolver.Resolver, "read_resolv_conf", unexpected)
        monkeypatch.setattr(dns.nameserver.Do53Nameserver, "async_query", unexpected)
        with pytest.raises(OSError):
            await pre.resolve()
        with pytest.raises(OSError):
            await pre.initiate(timeout=3)
        assert not fallbacks and not public.queries and not ns.plain
        assert ns.handshakes and set(ns.handshakes) == {ns.server["serverName"]}
        assert bool(ns.queries) == (failure == "refused")
        assert not pre.connection_context.get_snapshot()["resolutionCache"]


async def test_tls_only_failover(encrypted):
    async with encrypted() as bad, encrypted(V6) as good:
        pre = vpn(bad)
        attachment(pre, "home", [dict(bad.server, serverName="wrong.split.test"), good.server])
        rows, _, _ = await resolver.lookup(pre, local(), HOST, 80, "tcp", socket.AF_INET)
        assert rows == [(socket.AF_INET, V4)]
        assert bad.handshakes and not bad.queries
        assert good.queries == [(NAME, "A")]


async def test_plain_interface_cannot_override_strict_vpn(encrypted):
    async with encrypted() as ns, authority() as public:
        pre = vpn(ns)
        pre.connection_context.apply_system_policy({
            "interfaces": {LO: {"addresses": [V4], "pvdId": "vpn", "dnsServers": [public.server]}},
        })
        with pytest.raises(OSError, match="downgrade"):
            await pre.resolve()
        with pytest.raises(OSError, match="downgrade"):
            await pre.initiate(timeout=2)
        assert not public.queries and not ns.handshakes


@FAMILIES
@pytest.mark.parametrize("action", ["cancel", "timeout", "plaintext-reply"])
@pytest.mark.parametrize("transport", ["tls", "https"])
async def test_no_plaintext_retry_after_failed_or_interrupted_handshake(host, action, transport):
    hello = asyncio.Event()
    closed = asyncio.Event()
    packets = []

    async def accept(reader, writer):
        try:
            data = await reader.read(4096)
            packets.append(data)
            hello.set()
            if action == "plaintext-reply":
                writer.write(b"not TLS")
                await writer.drain()
            with suppress(ConnectionResetError):
                await reader.read()
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()
            closed.set()

    async with observed_server(host, Authority(), accept) as port:
        pre = template()
        attachment(pre, "vpn", [dict(address=host, transport=transport, port=port, serverName="localhost",
                                      caFile=str(KEYS / "MyRootCA.pem"))])
        task = asyncio.create_task(pre.initiate(timeout=0.5 if action == "timeout" else 3))
        await asyncio.wait_for(hello.wait(), 2)
        if action == "cancel":
            task.cancel()
        expected = {"cancel": asyncio.CancelledError, "timeout": asyncio.TimeoutError, "plaintext-reply": OSError}
        with pytest.raises(expected[action]):
            await task
        await asyncio.wait_for(closed.wait(), 1)
        assert len(packets) == 1 and packets[0].startswith(b"\x16\x03")
        assert b"\x07service\x05split\x04test" not in packets[0]
        assert not pre.connection_context.get_snapshot()["resolutionCache"]


@FAMILIES
async def test_zero_and_expiring_ttls_are_independent(host, encrypted):
    async with encrypted(host) as ns:
        pre = vpn(ns)
        ns.records[NAME, "A"] = 0, V4
        ns.records[NAME, "AAAA"] = 1, V6
        await pre.resolve()
        ns.records[NAME, "A"] = 0, "192.0.2.3"
        ns.records[NAME, "AAAA"] = 60, "2001:db8::3"
        _, warm = await pre.resolve()
        assert {ep.address for ep in warm} == {"192.0.2.3", V6}
        await asyncio.sleep(1.05)
        _, fresh = await pre.resolve()
        assert {ep.address for ep in fresh} == {"192.0.2.3", "2001:db8::3"}
        assert ns.queries.count((NAME, "AAAA")) == 2 and ns.queries.count((NAME, "A")) == 3


@pytest.mark.parametrize("stage", ["cached", "handshake", "reply"])
async def test_network_switch_on_same_interface(monkeypatch, stage, encrypted):
    async with encrypted() as first, encrypted(V6) as second:
        pre = vpn(first)
        second.records[NAME, "A"] = 60, "192.0.2.10"

        async def query():
            return await resolver.lookup(pre, local(), HOST, 80, "tcp", socket.AF_INET)

        if stage == "cached":
            await query()
            attachment(pre, "hotel", [second.server])
        elif stage == "handshake":
            open_connection = asyncio.open_connection

            async def change_after_tls(**kwargs):
                result = await open_connection(**kwargs)
                attachment(pre, "hotel", [second.server])
                return result

            with monkeypatch.context() as patch:
                patch.setattr(asyncio, "open_connection", change_after_tls)
                with pytest.raises(OSError, match="changed"):
                    await query()
            assert first.handshakes and not first.queries
        else:
            first.hold = NAME, "A"
            first.release = asyncio.Event()
            pending = asyncio.create_task(query())
            await asyncio.wait_for(first.blocked.wait(), 2)
            attachment(pre, "hotel", [second.server])
            first.release.set()
            with pytest.raises(OSError, match="changed"):
                await pending
        assert not second.queries and not pre.connection_context.get_snapshot()["resolutionCache"]
        rows, source, _ = await query()
        assert source == "dns" and rows == [(socket.AF_INET, "192.0.2.10")]
        assert second.queries == [(NAME, "A")]


@pytest.mark.parametrize("field,value", [("serverName", "other.test"), ("caFile", None)])
async def test_changed_authentication_policy_cannot_use_warm_cache(field, value, encrypted):
    async with encrypted() as ns:
        pre = vpn(ns)
        await pre.resolve()
        attachment(pre, "home", [dict(ns.server, **{field: value})])
        with pytest.raises(OSError):
            await pre.resolve()
        assert len(ns.handshakes) == 4 and len(ns.queries) == 2


@FAMILIES
@pytest.mark.parametrize("action", ["resolve", "initiate"])
async def test_cancel_pending_reply_closes_tls_and_allows_retry(host, action, encrypted):
    async with encrypted(host) as ns:
        pre = vpn(ns)
        ns.hold = NAME, "A"
        task = asyncio.create_task(pre.resolve() if action == "resolve" else pre.initiate(timeout=10))
        await asyncio.wait_for(ns.blocked.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.wait_for(ns.disconnected.wait(), 1)
        assert pre.connection_context.get_snapshot()["connectionCounts"]["active"] == 0
        ns.hold = None
        _, remotes = await pre.resolve()
        assert {r.address for r in remotes} == {V4, V6}
        assert ns.queries.count((NAME, "A")) == 2


@FAMILIES
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp", "quic"])
@pytest.mark.parametrize("winner,missing", [(V6, "A"), (V4, "AAAA")])
async def test_incremental_race_does_not_wait_for_other_tls_query(host, protocol, winner, missing, encrypted):
    async with encrypted(host) as ns, server(winner, protocol) as (port, received):
        ns.hold = ORIGIN, missing
        ns.wait_for_sibling = True
        pre = client(protocol, port, ns)
        conn = await pre.initiate_with_send(b"winner", timeout=2)
        try:
            await check_winner(conn, winner, received)
            assert ns.blocked.is_set() and sorted(ns.queries) == [(ORIGIN, "A"), (ORIGIN, "AAAA")]
            await asyncio.wait_for(ns.disconnected.wait(), 1)
        finally:
            await conn.close()


@pytest.mark.parametrize("kind,protocol", [("SRV", "tcp"), ("SVCB", "tls-tcp"), ("HTTPS", "quic")])
async def test_records_and_derived_addresses_use_tls(kind, protocol, encrypted):
    async with encrypted(V6) as ns, server(V4, protocol, kind=kind) as (port, received):
        if kind == "SRV":
            name = "_chat._tcp." + ORIGIN
            ns.records[name, kind] = 60, f"0 1 {port} {TARGET}"
        else:
            name = owner(kind)
            ns.records[name, kind] = 60, f"1 {TARGET} alpn={alpn(protocol, kind)} no-default-alpn port={port}"
        del ns.records[TARGET, "AAAA"]
        pre = client(protocol, 0, ns, kind)
        conn = await pre.initiate_with_send(b"winner", timeout=3)
        try:
            await check_winner(conn, V4, received, kind)
            assert ns.queries[0] == (name, kind)
            assert sorted(ns.queries[1:]) == [(TARGET, "A"), (TARGET, "AAAA")]
        finally:
            await conn.close()


@pytest.mark.skipif(not os.getenv("PYTAPS_DOT_FD"), reason="requires private Linux systemd-resolved and two veths")
async def test_resolved_dot_on_wire(monkeypatch):
    public, vpn_dns = [socket.fromfd(int(fd), socket.AF_INET, socket.SOCK_DGRAM)
                       for fd in os.environ["PYTAPS_DNS_FDS"].split(",")]
    tls = socket.fromfd(int(os.environ["PYTAPS_DOT_FD"]), socket.AF_INET, socket.SOCK_STREAM)
    async with (authority(public) as outside, authority(vpn_dns) as inside,
                encrypted_authority("198.51.100.2", sock=tls) as ns):
        await asyncio.to_thread(change_vpn, "dot")
        pre = template()
        pre.connection_context.apply_system_policy({"interfaces": {
            "rx1": {"addresses": ["192.0.2.1"], "pvdId": "public"},
            "rx2": {"addresses": ["198.51.100.1"], "pvdId": "vpn"},
        }})
        pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
        ns.records[NAME, "A"] = 60, "203.0.113.43"
        # No PyTAPS resolver override. Only trust the test CA after the first rejection.
        assert not await leaves(pre)
        assert ns.handshakes and not ns.queries
        monkeypatch.setenv("SSL_CERT_FILE", str(KEYS / "MyRootCA.pem"))
        leaf, = await leaves(pre)
        assert leaf.remote_address == "203.0.113.43" and leaf.path == "rx2"
        assert set(ns.handshakes) == {"localhost"} and ns.queries == [(NAME, "A")]
        assert not outside.queries and not inside.queries
        print("Resolved DNS: strict TLS on rx2, resolver identity verified, plaintext and public queries=0")
