"""Incremental RFC 8305 resolution with live TCP, TLS and QUIC peers."""
import asyncio
import errno
import socket
import sys
from contextlib import AsyncExitStack, asynccontextmanager

import dns.asyncresolver
import dns.message
import pytest
from test_dns_bindings import owner, peer
from test_dns_srv import KEYS, TARGET, ServiceDNS, tcp_peer
from test_scoped_dns import LO, authority

import pytaps as taps
from pytaps import racing
from pytaps.transports import TcpTransport


pytestmark = pytest.mark.asyncio
SCOPED = pytest.mark.skipif(sys.platform not in {"darwin", "linux"}, reason="interface-bound DNS")
PROTOCOLS = pytest.mark.parametrize("protocol", ["tcp", "tls-tcp", "quic"])
V4, V6 = "127.0.0.1", "::1"
ORIGIN = "localhost."
BACKUP = "backup.split.test."


class DelayedDNS(ServiceDNS):
    """Answer one family normally and hold the other on the actual DNS socket."""

    def __init__(self):
        super().__init__()
        self.addresses[ORIGIN] = self.addresses[TARGET]
        self.delay = None
        self.sent = {}

    def datagram_received(self, data, addr):
        question, = dns.message.from_wire(data).question
        key = str(question.name), question.rdtype.name
        if key == self.delay:
            self.block.add(key[0])
        else:
            self.sent[key] = asyncio.get_running_loop().time()
        super().datagram_received(data, addr)
        self.block.clear()

    def release(self):
        self.delay = None
        self.transport.sendto(*self.pending)


def alpn(protocol, kind=None):
    if kind == "HTTPS":
        return "h3" if protocol == "quic" else "h2"
    return "chat3" if protocol == "quic" else "chat"


def server(host, protocol, port=0, kind=None):
    if protocol == "tcp":
        return tcp_peer(host, port=port)
    return peer(host, protocol, [alpn(protocol, kind)], port=port)


@asynccontextmanager
async def paired_servers(protocol, first=V6, second=V4):
    # Port zero only selects a free port for one address family. Release
    # both listeners before retrying; never retry the test body itself.
    for attempt in range(8):
        async with AsyncExitStack() as stack:
            port, left = await stack.enter_async_context(server(first, protocol))
            try:
                _, right = await stack.enter_async_context(server(second, protocol, port))
            except OSError as error:
                if error.errno == errno.EADDRINUSE and attempt < 7:
                    continue
                raise
            yield port, left, right
            return


async def test_paired_servers_release_first_listener_on_ipv4_collision(monkeypatch):
    original = server
    attempts, closed = [], []

    @asynccontextmanager
    async def collide_once(host, protocol, port=0):
        if host == V4 and len(attempts) == 1:
            with socket.socket() as busy:
                busy.bind((V4, port))
                busy.listen()
                async with original(host, protocol, port) as endpoint:
                    yield endpoint
            return
        async with original(host, protocol, port) as endpoint:
            if host == V6:
                assert closed == attempts
                attempts.append(endpoint[0])
            yield endpoint
        if host == V6:
            closed.append(endpoint[0])

    monkeypatch.setattr(sys.modules[__name__], "server", collide_once)
    async with paired_servers("tls-tcp") as (port, _, _):
        assert len(attempts) >= 2 and port == attempts[-1]
    assert closed == attempts


def attach(pre, ns, network="tunnel"):
    pre.connection_context.apply_system_policy({
        "interfaces": {LO: {"addresses": [V4, V6], "networkId": network, "pvdId": "vpn"}},
        "pvds": {"vpn": {"dnsServers": [ns.server]}},
    })


def client(protocol, port, ns=None, kind=None):
    remote = taps.RemoteEndpoint().with_hostname("localhost").with_protocol(protocol)
    if kind == "SRV":
        remote.with_service("_chat._udp" if protocol == "quic" else "_chat._tcp")
    elif kind == "HTTPS":
        remote.with_service("https")
    elif kind == "SVCB":
        remote.with_svcb("chat", default_port=7443, alpn_transports={alpn(protocol): protocol})
    else:
        remote.with_port(port)
    security = taps.SecurityParameters.disabled()
    if protocol != "tcp":
        security = taps.SecurityParameters()
        security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
        security.set_alpn_protocols([alpn(protocol, kind)])
    pre = taps.Preconnection(remote_endpoint=remote, security_parameters=security)
    if ns:
        attach(pre, ns)
        pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
    return pre


async def check_winner(conn, host, received, kind=None):
    assert conn.remote_endpoint.address == host
    assert conn.last_error is None
    assert not conn._resolution_tasks and not conn.pending and not conn._race_gates
    assert len(conn.transports) == 1
    data = await asyncio.wait_for(received.get(), 2)
    if conn.protocol == "tls-tcp":
        assert data[:2] == (alpn("tls-tcp", kind), "localhost")
    assert (data if conn.protocol == "tcp" else data[-1]) == b"winner"


@SCOPED
@pytest.mark.parametrize("kind,protocol", [
    ("SRV", "tcp"), ("SRV", "tls-tcp"), ("SRV", "quic"),
    ("SVCB", "tls-tcp"), ("SVCB", "quic"), ("HTTPS", "tls-tcp"), ("HTTPS", "quic"),
])
@pytest.mark.parametrize("usable", [True, False])
async def test_service_priority_waits_for_last_family(protocol, kind, usable):
    async with authority(factory=DelayedDNS) as ns, server(V4, protocol, kind=kind) as (port, received):
        ns.delay = TARGET, "A"
        ns.addresses[TARGET] = {"A": V4} if usable else {}
        ns.addresses[BACKUP] = {"A": V4}
        records = [(1, TARGET), (2, BACKUP)]
        if kind == "SRV":
            ns.records = [f"{priority} 1 {port} {name}" for priority, name in records]
        else:
            ns.bindings[owner(kind), kind] = 60, [
                f"{priority} {name} alpn={alpn(protocol, kind)} no-default-alpn port={port}"
                for priority, name in records
            ]
        conn = await client(protocol, port, ns, kind).initiate_with_send(b"winner")
        try:
            await asyncio.wait_for(ns.blocked.wait(), 1)
            await asyncio.sleep(0.03)
            assert (TARGET, "AAAA") in ns.sent
            assert not any(name == BACKUP for name, _ in ns.queries)
            ns.release()
            await conn.wait_ready(timeout=3)
            await check_winner(conn, V4, received, kind)
            assert sum(qtype == kind for _, qtype in ns.queries) == 1
            assert (BACKUP in {name for name, _ in ns.queries}) is not usable
        finally:
            await conn.close()


@SCOPED
@PROTOCOLS
async def test_live_rejection_releases_waiting_sibling(monkeypatch, protocol):
    attempts = []

    class RejectFirst(taps.Framer):
        async def start(self, connection):
            attempts.append(connection.remote_endpoint.address)
            if connection.remote_endpoint.address == V6:
                raise ConnectionRefusedError("rejected IPv6 peer during setup")

    async with authority(factory=DelayedDNS) as ns, paired_servers(protocol) as (port, _, received):
        monkeypatch.setattr(taps.Connection, "_candidate_racing_delay", lambda *_: 30)
        pre = client(protocol, port, ns)
        pre.add_framer(RejectFirst())
        conn = await pre.initiate_with_send(b"winner", timeout=3)
        try:
            assert attempts == [V6, V4]
            await check_winner(conn, V4, received)
        finally:
            await conn.close()


@SCOPED
@PROTOCOLS
async def test_vpn_change_while_waiting_does_not_use_stale_or_public_answer(monkeypatch, protocol):
    async with (authority(factory=DelayedDNS) as vpn, authority(factory=DelayedDNS) as other,
                server(V4, protocol) as (port, received)):
        pre = client(protocol, port, vpn)
        system = []

        def unexpected(*args, **kwargs):
            system.append(args)
            raise AssertionError("Unexpected system lookup")

        getaddrinfo = socket.getaddrinfo

        def numeric_only(host, *args, **kwargs):
            if host not in {V4, V6} or not kwargs.get("flags", 0) & socket.AI_NUMERICHOST:
                unexpected(host)
            return getaddrinfo(host, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", numeric_only)
        monkeypatch.setattr(pre.loop, "getaddrinfo", unexpected)
        monkeypatch.setattr(dns.asyncresolver.Resolver, "read_resolv_conf", unexpected)
        vpn.delay = ORIGIN, "A"
        del vpn.addresses[ORIGIN]["AAAA"]
        conn = await pre.initiate()
        await asyncio.wait_for(vpn.blocked.wait(), 1)
        attach(pre, other, "second-tunnel")
        vpn.release()
        with pytest.raises(OSError):
            await conn.wait_ready(timeout=2)
        await conn.race_task
        assert not other.queries and not system and received.empty()
        assert not conn.pending and not conn._resolution_tasks and not conn.transports
        assert not pre.connection_context.get_snapshot()["resolutionCache"]
        other.addresses[ORIGIN] = {"A": V4}
        retry = await pre.initiate_with_send(b"winner", timeout=3)
        try:
            await check_winner(retry, V4, received)
            assert sorted(other.queries) == [(ORIGIN, "A"), (ORIGIN, "AAAA")]
            assert not system
        finally:
            await retry.close()


@PROTOCOLS
@pytest.mark.parametrize("interrupt", ["cancel", "timeout"])
async def test_interrupt_in_resolution_delay_reaps_system_query(monkeypatch, protocol, interrupt):
    if protocol == "quic":
        pytest.importorskip("aioquic")
    pre = client(protocol, 443)
    offered = asyncio.Event()
    reaped = asyncio.Event()
    attempts = []

    async def resolve(name, port, *, family, type):
        if family == socket.AF_INET:
            offered.set()
            return [(family, type, 0, "", (V4, port))]
        try:
            await asyncio.Event().wait()
        finally:
            reaped.set()

    async def observe(conn, candidate):
        attempts.append(candidate)

    monkeypatch.setattr(racing, "RESOLUTION_DELAY", 10)
    monkeypatch.setattr(pre.loop, "getaddrinfo", resolve)
    monkeypatch.setattr(taps.Connection, "_open_candidate", observe)
    opening = asyncio.create_task(pre.initiate(timeout=0.2 if interrupt == "timeout" else 10))
    await asyncio.wait_for(offered.wait(), 1)
    if interrupt == "cancel":
        await asyncio.sleep(0.02)
        opening.cancel()
    with pytest.raises(asyncio.CancelledError if interrupt == "cancel" else asyncio.TimeoutError):
        await opening
    assert reaped.is_set() and not attempts
    assert pre.connection_context.get_snapshot()["connectionCounts"]["active"] == 0


@SCOPED
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp"])
async def test_dns_completion_during_ready_callback_cannot_cancel_winner(monkeypatch, protocol):
    async with authority(factory=DelayedDNS) as ns, server(V6, protocol) as (port, received):
        ns.delay = ORIGIN, "A"
        waited = asyncio.Event()
        wait_open = TcpTransport.wait_open

        async def hold_return(transport):
            result = await wait_open(transport)
            assert transport.connection.state is taps.ConnectionState.ESTABLISHED
            ns.release()
            await asyncio.sleep(0.05)
            waited.set()
            return result

        monkeypatch.setattr(TcpTransport, "wait_open", hold_return)
        conn = await client(protocol, port, ns).initiate(timeout=2)
        try:
            assert waited.is_set()
            await conn.send(b"winner")
            await check_winner(conn, V6, received)
        finally:
            await conn.close()


async def test_late_missing_family_cannot_mask_connection_failure(monkeypatch):
    pre = client("tcp", 443)
    failed = asyncio.Event()

    async def resolve(name, port, *, family, type):
        if family == socket.AF_INET6:
            return [(family, type, 0, "", (V6, port))]
        await failed.wait()
        raise socket.gaierror("No IPv4 answer")

    async def refuse(conn, candidate):
        failed.set()
        raise ConnectionRefusedError("IPv6 connection refused")

    monkeypatch.setattr(pre.loop, "getaddrinfo", resolve)
    monkeypatch.setattr(taps.Connection, "_open_candidate", refuse)
    with pytest.raises(ConnectionRefusedError, match="IPv6 connection refused"):
        await pre.initiate(timeout=2)


@SCOPED
@PROTOCOLS
@pytest.mark.parametrize("host,missing", [(V6, "A"), (V4, "AAAA")])
async def test_one_missing_family_cannot_block_ready(protocol, host, missing):
    async with authority(factory=DelayedDNS) as ns, server(host, protocol) as (port, received):
        ns.delay = ORIGIN, missing
        pre = client(protocol, port, ns)
        conn = await pre.initiate_with_send(b"winner", timeout=2)
        try:
            assert ns.blocked.is_set()
            assert sorted(ns.queries) == [(ORIGIN, "A"), (ORIGIN, "AAAA")]
            if host == V4:
                assert pre.loop.time() - ns.sent[ORIGIN, "A"] >= 0.045
            await check_winner(conn, host, received)
            ns.release()
            await asyncio.sleep(0)
            assert not conn.pending and len(conn.transports) == 1
        finally:
            await conn.close()


@SCOPED
@PROTOCOLS
@pytest.mark.parametrize("case", ["negative", "preferred", "policy", "arrives-in-window"])
async def test_resolution_window_is_not_a_blanket_delay(monkeypatch, protocol, case):
    host = V4 if case in {"negative", "policy"} else V6
    async with authority(factory=DelayedDNS) as ns, server(host, protocol) as (port, received):
        # A long window makes the release conditions testable without tight timing assertions.
        monkeypatch.setattr(racing, "RESOLUTION_DELAY", 10)
        pre = client(protocol, port, ns)
        if case == "negative":
            del ns.addresses[ORIGIN]["AAAA"]
        elif case == "preferred":
            ns.delay = ORIGIN, "A"
        elif case == "policy":
            pre.set_address_family_policy("ipv4", preference_adjustment=10)
            ns.delay = ORIGIN, "AAAA"
        else:
            ns.delay = ORIGIN, "AAAA"
        conn = await pre.initiate_with_send(b"winner")
        try:
            if case == "arrives-in-window":
                await asyncio.wait_for(ns.blocked.wait(), 1)
                await asyncio.sleep(0.02)
                assert (ORIGIN, "A") in ns.sent and not conn.pending
                ns.release()
            await conn.wait_ready(timeout=2)
            await check_winner(conn, host, received)
            assert not conn.connection_context.get_snapshot()["protocolCache"][protocol]["failures"]
        finally:
            await conn.close()


@SCOPED
@PROTOCOLS
@pytest.mark.parametrize("first,second", [(V6, V4), (V4, V6)])
async def test_late_family_joins_live_attempt_and_reaps_loser(protocol, first, second):
    started, stopped = asyncio.Event(), asyncio.Event()

    class Gate(taps.Framer):
        async def start(self, connection):
            if connection.remote_endpoint.address == first:
                started.set()
                await asyncio.Event().wait()

        async def stop(self, connection):
            if connection.remote_endpoint.address == first:
                stopped.set()

    async with (authority(factory=DelayedDNS) as ns,
                paired_servers(protocol, first, second) as (port, loser, received)):
        ns.delay = ORIGIN, "A" if second == V4 else "AAAA"
        pre = client(protocol, port, ns)
        pre.add_framer(Gate())
        conn = await pre.initiate_with_send(b"winner")
        try:
            await asyncio.wait_for(started.wait(), 2)
            assert ns.blocked.is_set() and not stopped.is_set()
            ns.release()
            await conn.wait_ready(timeout=3)
            await check_winner(conn, second, received)
            assert stopped.is_set()
            if protocol == "quic":
                assert loser.empty()
            else:
                data = await asyncio.wait_for(loser.get(), 2)
                assert (data if protocol == "tcp" else data[-1]) == b""
        finally:
            await conn.close()


@SCOPED
@PROTOCOLS
async def test_abort_reaps_inflight_handshake_and_missing_dns(protocol):
    started, stopped = asyncio.Event(), asyncio.Event()

    class Gate(taps.Framer):
        async def start(self, connection):
            started.set()
            await asyncio.Event().wait()

        async def stop(self, connection):
            stopped.set()

    async with authority(factory=DelayedDNS) as ns, server(V6, protocol) as (port, received):
        ns.delay = ORIGIN, "A"
        pre = client(protocol, port, ns)
        pre.add_framer(Gate())
        conn = await pre.initiate_with_send(b"unsent")
        try:
            await asyncio.wait_for(started.wait(), 2)
            assert ns.blocked.is_set()
            live = [*conn._resolution_tasks, *conn.pending]
            assert len(live) == 2
        finally:
            conn.abort()
            await conn.wait_closed(timeout=3)
        assert conn.race_task.cancelled() and all(task.done() for task in live)
        assert stopped.is_set() and not conn.pending and not conn.transports
        assert not conn._resolution_tasks and not conn._race_gates
        ns.release()
        await asyncio.sleep(0)
        assert pre.connection_context.get_snapshot()["connectionCounts"]["active"] == 0


@PROTOCOLS
@pytest.mark.parametrize("first", [socket.AF_INET, socket.AF_INET6])
async def test_system_lookup_late_family_precedes_second_same_family_address(monkeypatch, protocol, first):
    host = V4 if first == socket.AF_INET6 else V6
    async with server(host, protocol) as (port, received):
        pre = client(protocol, port)
        loop = pre.loop
        started = asyncio.Event()
        cancelled = asyncio.Event()
        queries, attempts = [], []
        resolve = loop.getaddrinfo
        open_candidate = taps.Connection._open_candidate

        async def addresses(name, service, **kwargs):
            if name != "localhost":
                return await resolve(name, service, **kwargs)
            family = kwargs["family"]
            queries.append(family)
            if family == first:
                rows = ["::1", "::2"] if family == socket.AF_INET6 else [V4, "127.0.0.2"]
            else:
                await started.wait()
                rows = [host]
            return [(family, kwargs["type"], 0, "", (ip, service)) for ip in rows]

        async def attempt(conn, candidate):
            attempts.append((candidate.address_family, loop.time()))
            if candidate.address_family == first:
                started.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()
            return await open_candidate(conn, candidate)

        monkeypatch.setattr(loop, "getaddrinfo", addresses)
        monkeypatch.setattr(taps.Connection, "_open_candidate", attempt)
        conn = await pre.initiate_with_send(b"winner", timeout=3)
        try:
            await check_winner(conn, host, received)
            assert queries == [socket.AF_INET6, socket.AF_INET]
            assert len(attempts) == 2 and attempts[0][0] != attempts[1][0]
            assert attempts[1][1] - attempts[0][1] >= 0.20
            assert cancelled.is_set()
        finally:
            await conn.close()
