"""RFC 9623 Section 12.2: bounded DNS-derived work and live failover."""
import asyncio
import os
import socket
from collections import Counter
from contextlib import asynccontextmanager, suppress

import pytest
from test_happy_eyeballs import (
    ORIGIN, PROTOCOLS, SCOPED, TARGET, V4, V6, DelayedDNS, alpn, authority,
    check_winner, client, owner, server,
)
from test_scoped_dns import attachment

import pytaps as taps
from pytaps import racing, resolver


pytestmark = pytest.mark.asyncio


def stats(conn):
    return conn.get_monitoring_snapshot()["candidateRace"]


@SCOPED
@PROTOCOLS
async def test_large_dual_stack_answer_limits_leaves_not_resolve(protocol):
    if protocol == "quic":
        pytest.importorskip("aioquic")
    async with authority(factory=DelayedDNS) as ns:
        size = 100
        ns.bindings[ORIGIN, "A"] = 60, [f"127.0.0.{i+1}" for i in range(size)]
        ns.bindings[ORIGIN, "AAAA"] = 60, [f"::{i+1:x}" for i in range(size)]
        pre = client(protocol, 443, ns)
        _, addresses = await pre.resolve()
        assert len(addresses) == 2 * size
        assert not pre.connection_context.resolution_cache
        conn = taps.Connection(pre)
        try:
            leaves = await conn._gather_candidate_leaves()
            assert Counter(c.address_family for c in leaves) == {
                socket.AF_INET6: racing.MAX_ADDRESSES, socket.AF_INET: racing.MAX_ADDRESSES,
            }
            assert stats(conn)["addressesDiscarded"] == 2 * (size - racing.MAX_ADDRESSES)
            assert stats(conn)["candidates"] == len(leaves)
            assert stats(conn)["peakAttempts"] == 0
            assert not conn.connection_context.alternate_remotes
            assert not conn._resolution_tasks and not conn._race_gates
        finally:
            conn._fail_initiate(RuntimeError("test cleanup"))


@SCOPED
@pytest.mark.parametrize("kind,protocol", [
    ("SRV", "tcp"), ("SRV", "tls-tcp"), ("SRV", "quic"), ("SVCB", "tls-tcp"), ("HTTPS", "quic"),
])
async def test_large_service_tier_preserves_backup_and_dns_bound(monkeypatch, kind, protocol):
    monkeypatch.setattr(resolver, "MAX_LOOKUPS", 2)
    async with authority(factory=DelayedDNS) as ns, server(V4, protocol, kind=kind) as (port, received):
        names = [f"empty{i}.split.test." for i in range(40)]
        records = [(1, name) for name in names] + [(2, TARGET)]
        if kind == "SRV":
            ns.records = [f"{p} 1 {port} {name}" for p, name in records]
        else:
            ns.bindings[owner(kind), kind] = 60, [
                f"{p} {name} alpn={alpn(protocol, kind)} no-default-alpn port={port}"
                for p, name in records
            ]
        pre = client(protocol, port, ns, kind)
        attachment(pre, "vpn", [ns.server])
        conn = await pre.initiate_with_send(b"winner", timeout=4)
        try:
            await check_winner(conn, V4, received, kind)
            fallback = int(kind != "SRV")
            assert stats(conn)["targetsDiscarded"] == len(records) + fallback - racing.MAX_TARGETS
            assert stats(conn)["peakLookups"] == 2
            assert len(ns.queries) == 1 + racing.MAX_TARGETS - fallback
            assert ns.queries[-1] == (TARGET, "A")
            assert all(name in names for name, _ in ns.queries[1:-1])
        finally:
            await conn.close()


@SCOPED
async def test_resolve_enumerates_large_service_in_bounded_batches(monkeypatch):
    monkeypatch.setattr(resolver, "MAX_LOOKUPS", 4)
    active = peak = 0
    query = resolver._query

    async def observe(*args, **kwargs):
        nonlocal active, peak
        active += 1
        peak = max(active, peak)
        try:
            await asyncio.sleep(0)
            return await query(*args, **kwargs)
        finally:
            active -= 1

    monkeypatch.setattr(resolver, "_query", observe)
    async with authority(factory=DelayedDNS) as ns:
        names = [f"node{i}.split.test." for i in range(25)]
        ns.records = [f"1 0 {5000+i} {name}" for i, name in enumerate(names)]
        for name in names:
            ns.addresses[name] = {"A": V4, "AAAA": V6}
        pre = client("tcp", 0, ns, "SRV")
        _, addresses = await pre.resolve()
        assert {(r.address, r.port) for r in addresses} == {
            (host, 5000+i) for i in range(len(names)) for host in (V4, V6)
        }
        assert peak == resolver.MAX_LOOKUPS and not active


@pytest.mark.skipif(not os.getenv("PYTAPS_DNS_FDS"), reason="requires two isolated Linux interfaces")
@PROTOCOLS
async def test_bounded_gather_on_two_interfaces(monkeypatch, protocol):
    if protocol == "quic":
        pytest.importorskip("aioquic")
    monkeypatch.setattr(resolver, "MAX_LOOKUPS", 2)
    a, b = [socket.fromfd(int(fd), socket.AF_INET, socket.SOCK_DGRAM) for fd in os.environ["PYTAPS_DNS_FDS"].split(",")]
    async with authority(a) as public, authority(b) as vpn:
        public.hold = vpn.hold = True
        vpn.ipv4 = "203.0.113.42"
        pre = client(protocol, 443)
        for i in range(19):
            pre.add_remote_endpoint(taps.RemoteEndpoint().with_hostname(f"host{i}.test")
                                    .with_port(443).with_protocol(protocol))
        pre.connection_context.apply_system_policy({"interfaces": {
            "rx1": {"addresses": ["192.0.2.1"], "dnsServers": [public.server]},
            "rx2": {"addresses": ["198.51.100.1"], "dnsServers": [vpn.server]},
        }})
        conn = taps.Connection(pre)
        gathering = asyncio.create_task(conn._gather_candidate_leaves())
        try:
            await asyncio.wait_for(asyncio.gather(public.arrived.wait(), vpn.arrived.wait()), 2)
            assert len(public.queries) == len(vpn.queries) == 1
            for ns in (public, vpn):
                ns.hold = False
                ns.transport.sendto(*ns.pending)
            leaves = await asyncio.wait_for(gathering, 5)
            assert Counter((c.path, c.remote_address) for c in leaves) == {
                ("rx1", public.ipv4): racing.MAX_BRANCHES // 2, ("rx2", vpn.ipv4): racing.MAX_BRANCHES // 2,
            }
            assert stats(conn)["branchesDiscarded"] == 40 - racing.MAX_BRANCHES
            assert stats(conn)["peakLookups"] == 2
            print(f"Resolved DNS: {protocol} balanced across rx1/rx2; {stats(conn)}")
        finally:
            gathering.cancel()
            await asyncio.gather(gathering, return_exceptions=True)
            conn._fail_initiate(RuntimeError("test cleanup"))


@asynccontextmanager
async def stalled_peer(protocol):
    """Observe a TCP open, TLS ClientHello, or QUIC Initial without replying."""
    arrived = asyncio.Event()
    closed = asyncio.Event()
    if protocol == "quic":
        class Sink(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                arrived.set()

        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(Sink, local_addr=(V4, 0))
        try:
            yield transport.get_extra_info("sockname")[1], arrived
        finally:
            transport.close()
        return

    async def accept(reader, writer):
        try:
            if protocol == "tls-tcp":
                assert await reader.readexactly(2) == b"\x16\x03"
            arrived.set()
            with suppress(ConnectionResetError):
                await reader.read()
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()
            closed.set()

    async with await asyncio.start_server(accept, V4, 0) as listener:
        try:
            yield listener.sockets[0].getsockname()[1], arrived
        finally:
            if arrived.is_set():
                await asyncio.wait_for(closed.wait(), 2)


def many_paths(protocol=None, count=20):
    if protocol in (None, "quic"):
        pytest.importorskip("aioquic")
    remotes = [taps.RemoteEndpoint().with_hostname(f"host{i}.test").with_port(443) for i in range(count)]
    if protocol:
        for endpoint in remotes:
            endpoint.with_protocol(protocol)
    pre = taps.Preconnection(remote_endpoints=remotes,
                             security_parameters=taps.SecurityParameters.disabled() if protocol == "tcp" else None)
    pre.connection_context.apply_system_policy({"interfaces": {
        "wifi": {"addresses": ["192.0.2.1"]}, "vpn": {"addresses": ["198.51.100.1"]},
    }})
    return pre


async def large_answer(host, port, *, family, type):
    return [(family, type, 0, "", (f"203.0.113.{i+1}", port)) for i in range(100)]


async def test_global_budget_splits_branches_and_leaves_between_paths_and_protocols(monkeypatch):
    pre = many_paths()
    monkeypatch.setattr(pre.loop, "getaddrinfo", large_answer)
    conn = taps.Connection(pre)
    try:
        leaves = await conn._gather_candidate_leaves()
        assert len(leaves) == racing.MAX_CANDIDATES
        assert Counter((c.path, c.protocol) for c in leaves) == {
            (path, proto): racing.MAX_CANDIDATES // 4
            for path in ("wifi", "vpn") for proto in ("tls-tcp", "quic")
        }
        assert stats(conn)["branchesDiscarded"] == 2 * 2 * 20 - racing.MAX_BRANCHES
        assert stats(conn)["peakLookups"] == resolver.MAX_LOOKUPS
        assert stats(conn)["addressesDiscarded"] == 100 * racing.MAX_BRANCHES - racing.MAX_CANDIDATES
    finally:
        conn._fail_initiate(RuntimeError("test cleanup"))


async def test_saturated_slots_rotate_across_interfaces_and_protocols(monkeypatch):
    pre = many_paths(count=3)
    monkeypatch.setattr(resolver, "MAX_LOOKUPS", 2)
    monkeypatch.setattr(racing, "MAX_ATTEMPTS", 1)
    monkeypatch.setattr(pre.loop, "getaddrinfo", large_answer)
    monkeypatch.setattr(taps.Connection, "_candidate_racing_delay", lambda *_: 0)
    resolved = []
    attempted = []
    all_ready = asyncio.Event()
    resolve = taps.Connection._resolve_candidate_branch

    async def observe(conn, branch, *args, **kwargs):
        resolved.append((branch.path, branch.protocol))
        if len(resolved) == 12:
            all_ready.set()
        return await resolve(conn, branch, *args, **kwargs)

    async def attempt(conn, candidate):
        attempted.append((candidate.path, candidate.protocol))
        await all_ready.wait()
        if len(attempted) < 8:
            raise ConnectionRefusedError()
        conn.protocol = candidate.protocol
        conn._mark_ready()

    monkeypatch.setattr(taps.Connection, "_resolve_candidate_branch", observe)
    monkeypatch.setattr(taps.Connection, "_open_candidate", attempt)
    conn = await pre.initiate(timeout=3)
    try:
        pairs = {(path, proto) for path in ("wifi", "vpn") for proto in ("tls-tcp", "quic")}
        for turns in (resolved, attempted):
            assert set(turns[:4]) == set(turns[4:8]) == pairs
            assert turns[0][0] != turns[1][0]
        assert stats(conn)["peakLookups"] == 2 and stats(conn)["peakAttempts"] == 1
    finally:
        conn._mark_closed()


@PROTOCOLS
async def test_abort_reaps_full_queues_without_starting_deferred_work(monkeypatch, protocol):
    pre = many_paths(protocol)
    monkeypatch.setattr(resolver, "MAX_LOOKUPS", 2)
    monkeypatch.setattr(racing, "MAX_ATTEMPTS", 2)
    monkeypatch.setattr(taps.Connection, "_candidate_racing_delay", lambda *_: 0)
    workers = []
    attempts = []
    saturated = asyncio.Event()

    async def resolve(*args, **kwargs):
        workers.append(asyncio.current_task())
        if len(workers) <= 2:
            return await large_answer(*args, **kwargs)
        await asyncio.Event().wait()

    async def block(conn, candidate):
        attempts.append(asyncio.current_task())
        if len(attempts) == 2:
            saturated.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(pre.loop, "getaddrinfo", resolve)
    monkeypatch.setattr(taps.Connection, "_open_candidate", block)
    conn = await pre.initiate()
    try:
        await asyncio.wait_for(saturated.wait(), 2)
        assert len(conn.pending) == len(conn._resolution_tasks) == 2
        assert any(gate.queue for gate in conn._race_gates)
    finally:
        conn.abort()
        await conn.wait_closed(timeout=2)
    assert len(workers) == 4 and len(attempts) == 2
    assert all(t.done() for t in workers + attempts)
    assert not conn.pending and not conn._resolution_tasks and not conn._race_gates
    assert stats(conn)["attemptTimeouts"] == stats(conn)["lookupTimeouts"] == 0


@PROTOCOLS
async def test_stalled_dns_slot_serves_other_interface_after_timeout(monkeypatch, protocol):
    pre = many_paths(protocol, count=1)
    monkeypatch.setattr(resolver, "MAX_LOOKUPS", 1)
    monkeypatch.setattr(resolver, "LOOKUP_TIMEOUT", 0.1)
    monkeypatch.setattr(taps.Connection, "_candidate_racing_delay", lambda *_: 0)
    paths = []
    resolve = taps.Connection._resolve_candidate_branch

    async def stall(conn, branch, *args, **kwargs):
        paths.append(branch.path)
        if len(paths) == 1:
            await asyncio.Event().wait()
        return await resolve(conn, branch, *args, **kwargs)

    async def open_peer(conn, candidate):
        assert candidate.path == paths[1]
        conn.protocol = candidate.protocol
        conn._mark_ready()

    monkeypatch.setattr(pre.loop, "getaddrinfo", large_answer)
    monkeypatch.setattr(taps.Connection, "_resolve_candidate_branch", stall)
    monkeypatch.setattr(taps.Connection, "_open_candidate", open_peer)
    conn = await pre.initiate(timeout=2)
    try:
        assert set(paths) == {"wifi", "vpn"}
        assert stats(conn)["lookupTimeouts"] == 1 and stats(conn)["peakLookups"] == 1
        assert not conn.pending and not conn._resolution_tasks
    finally:
        conn._mark_closed()


@SCOPED
@PROTOCOLS
@pytest.mark.parametrize("cancel", [True, False])
async def test_stalled_open_releases_single_slot_or_cancels(monkeypatch, protocol, cancel):
    monkeypatch.setattr(racing, "MAX_ATTEMPTS", 1)
    monkeypatch.setattr(racing, "ATTEMPT_TIMEOUT", 10 if cancel else 0.6)
    loop_errors = []
    monkeypatch.setattr(asyncio.get_running_loop(), "call_exception_handler", loop_errors.append)
    started = asyncio.Event()
    stopped = asyncio.Event()

    class HoldTCP(taps.Framer):
        async def start(self, connection):
            if connection.remote_endpoint.port == slow:
                started.set()
                await asyncio.Event().wait()

        async def stop(self, connection):
            if connection.remote_endpoint.port == slow:
                stopped.set()

    async with (authority(factory=DelayedDNS) as ns, stalled_peer(protocol) as (slow, arrived),
                server(V4, protocol) as (port, received)):
        primary = "slow.split.test."
        ns.records = [f"1 1 {slow} {primary}", f"2 1 {port} {TARGET}"]
        ns.addresses[primary] = {"A": V4}
        pre = client(protocol, 0, ns, "SRV")
        attachment(pre, "vpn", [ns.server])
        if protocol == "tcp":
            pre.add_framer(HoldTCP())
        conn = await pre.initiate_with_send(b"winner")
        try:
            await asyncio.wait_for(arrived.wait(), 2)
            if protocol == "tcp":
                await asyncio.wait_for(started.wait(), 2)
            assert not any(name == TARGET for name, _ in ns.queries)
            if cancel:
                conn.abort()
                await conn.wait_closed(timeout=3)
                assert received.empty() and stats(conn)["attemptTimeouts"] == 0
                assert not any(name == TARGET for name, _ in ns.queries)
                assert not conn.transports and not conn._race_gates and not conn.pending
            else:
                await conn.wait_ready(timeout=4)
                await check_winner(conn, V4, received)
                assert stats(conn)["attemptTimeouts"] == 1
                assert ns.queries[-1] == (TARGET, "A")
            assert stats(conn)["peakAttempts"] == 1
            if protocol == "tcp":
                assert stopped.is_set()
        finally:
            if not cancel:
                await conn.close()
    await asyncio.sleep(0)
    assert not loop_errors
