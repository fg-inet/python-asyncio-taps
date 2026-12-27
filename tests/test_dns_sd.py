"""Local DNS-SD discovery, network boundaries and bounded candidate racing."""
import asyncio
import errno
import os
import socket
from contextlib import aclosing

import dns.flags
import dns.message
import dns.rrset
import pytest
from test_happy_eyeballs import PROTOCOLS, SCOPED, V4, V6, check_winner, client, server
from test_scoped_dns import LO

import pytaps as taps
from pytaps import dns_sd, mdns, racing, resolver


pytestmark = pytest.mark.asyncio
TYPE = "_chat._tcp.local."
INSTANCE = "Kitchen." + TYPE


def response(*rows):
    message = dns.message.Message(id=0)
    message.flags = dns.flags.QR | dns.flags.AA
    for i, (name, ttl, kind, value) in enumerate(rows):
        section = message.additional if i else message.answer
        section.append(dns.rrset.from_text(name, ttl, "IN", kind, value))
    return message.to_wire()


def records(host=V4, port=9090, *, service=TYPE, label="Kitchen", ttl=60, target="node.local."):
    name = f"{label}.{service}"
    return [(service, ttl, "PTR", name), (name, ttl, "SRV", f"0 0 {port} {target}"),
            (name, ttl, "TXT", '"v=1"'), (target, ttl, "AAAA" if ":" in host else "A", host)]


def setup(protocol="tcp", hosts=(V4,)):
    pre = client(protocol, 0)
    endpoint = taps.RemoteEndpoint().with_hostname("localhost").with_protocol(protocol)
    pre.remote_endpoint = endpoint.with_dns_sd("_chat._udp" if protocol == "quic" else "_chat._tcp")
    pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
    pre.connection_context.apply_system_policy({
        "interfaces": {LO: {"addresses": list(hosts), "pvdId": "vpn", "networkId": "alpha"}},
    })
    return pre


def queries(packet):
    msg = dns.message.from_wire(packet)
    return [] if msg.flags & dns.flags.QR else [(str(q.name), q.rdtype.name) for q in msg.question]


@pytest.fixture
def mdns_port(monkeypatch, host):
    # An unused IPv4 port need not be free on an IPv6-only socket.
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("", 0))
        monkeypatch.setattr(mdns, "PORT", probe.getsockname()[1])


@SCOPED
@PROTOCOLS
@pytest.mark.parametrize("named", [False, True], ids=["interface", "view"])
@pytest.mark.parametrize("host", [V4, V6])
async def test_wire_discovery_and_initiate(mdns_port, protocol, host, named):
    pre = setup(protocol, [host])
    if named:
        pre.connection_context.apply_system_policy({"interfaces": {LO: {"views": {
            "office": {"addresses": [host], "pvdId": "vpn", "networkId": "alpha", "mdns": True},
            "other": {"addresses": [host], "mdns": True},
        }}}})
    service = pre.remote_endpoint.dns_sd.name
    seen = []
    async with server(host, protocol) as (port, received):
        rows = records(host, port, service=service)

        def respond(packet):
            questions = queries(packet)
            seen.extend(questions)
            for row in rows:
                if (row[0], row[2]) in questions:
                    publisher.send(response(row))

        publisher = mdns.Channel(LO, host, respond)
        try:
            try:
                publisher.send(response())
            except OSError as exc:
                if host == V6 and exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
                    pytest.skip("No loopback IPv6 multicast route")
                raise
            conn = await pre.initiate_with_send(b"winner", timeout=4)
            try:
                await check_winner(conn, host, received)
                item = conn.remote_endpoint.discovered_service
                assert (item.instance, item.port, item.interface, item.txt) == ("Kitchen", port, LO, (b"v=1",))
                assert item.network_id == "alpha"
                if named:
                    assert item.network_view == conn.remote_endpoint.network_view == "office"
                    assert item._attachment == conn.local_endpoint._attachment
                assert set(seen) == {(row[0], row[2]) for row in rows}
            finally:
                await conn.close()
        finally:
            publisher.close()


@pytest.fixture
def links(monkeypatch):
    """Control packet ordering without involving the system's mDNS service."""
    opened = []
    sent = asyncio.Queue()

    class Link:
        closed = False

        def __init__(self, interface, address, receive, *, attachment=None):
            self.interface, self.address, self.receive = interface, address, receive
            self.attachment = attachment
            opened.append(self)

        def send(self, packet):
            assert not self.closed
            sent.put_nowait((self, queries(packet)))

        def close(self):
            assert not self.closed
            self.closed = True

    async def forbidden(*args, **kwargs):
        pytest.fail("unexpected unicast DNS lookup")

    monkeypatch.setattr(mdns, "Channel", Link)
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", forbidden)
    monkeypatch.setattr(resolver, "_query", forbidden)
    monkeypatch.setattr(resolver, "resolver_view", forbidden)
    monkeypatch.setattr(dns_sd, "COLLECT_TIME", 0.03)
    yield opened, sent
    assert all(link.closed for link in opened)


async def next_link(sent):
    link, questions = await asyncio.wait_for(sent.get(), 1)
    assert questions == [(TYPE, "PTR")]
    return link


async def event(stream, kind):
    item = await asyncio.wait_for(anext(stream), 2)
    assert item.kind == kind
    return item.service


@pytest.mark.parametrize("goodbye", [False, True])
async def test_live_events_update_expire_and_remove(links, goodbye):
    _, sent = links
    pre = setup()
    before = list(pre.connection_context.subscribers)
    async with aclosing(pre.browse()) as stream:
        added = asyncio.create_task(event(stream, "added"))
        link = await next_link(sent)
        link.receive(response(*records(ttl=60 if goodbye else 1)))
        item = await added
        assert item.instance == "Kitchen" and item.txt == (b"v=1",)
        link.receive(response((INSTANCE, 60, "TXT", '"version=2"')))
        updated = await event(stream, "updated")
        assert updated.txt == (b"version=2",)
        if goodbye:
            link.receive(response((TYPE, 0, "PTR", INSTANCE)))
        assert await event(stream, "removed") == updated
        link.receive(response(*records()))
        assert await event(stream, "added") == item
    assert link.closed and pre.connection_context.subscribers == before


async def test_goodbye_rescue_cache_flush_and_incomplete_records():
    cache = mdns.Records(mdns.ServiceType(TYPE, "Kitchen"), LO, "alpha", (1, 0))
    rows = records()
    assert not cache.apply(b"not DNS", 0)
    assert not cache.apply(response(*records(label="Other")), 0)
    assert not cache.apply(response(*records(ttl=0)), 0)
    assert not cache.services([mdns.A])
    assert cache.apply(response(*reversed(rows)), 1)
    cache.apply(response((TYPE, 0, "PTR", INSTANCE)), 2)
    cache.apply(response(rows[0]), 2.5)
    cache.expire(3.1)
    assert len(cache.services([mdns.A])) == 1
    # CLASS IN with the mDNS cache-flush bit set.
    change = response(("node.local.", 60, "A", "127.0.0.2"))
    cache.apply(change.replace(b"\x00\x01\x00\x01\x00\x00\x00\x3c",
                               b"\x00\x01\x80\x01\x00\x00\x00\x3c"), 4)
    cache.expire(5.1)
    item, = cache.services([mdns.A]).values()
    assert item.addresses == ("127.0.0.2",)
    cache.expire(61.1)
    assert not cache.services([mdns.A])


async def test_same_interface_reattaches_and_rejects_late_answers(links):
    opened, sent = links
    pre = setup()
    ctx = pre.connection_context
    async with aclosing(pre.browse()) as stream:
        pending = asyncio.create_task(event(stream, "added"))
        old = await next_link(sent)
        old.receive(response(*records()))
        # A second event is queued from the same snapshot when the user
        # pauses browsing and attaches to another network.
        old.receive(response(*records(label="Pantry")))
        first = await pending
        ctx.apply_system_policy({"interfaces": {
            LO: {"addresses": [V4], "networkId": "beta", "pvdId": "vpn"},
        }})
        assert await event(stream, "removed") == first
        assert old.closed
        new = await next_link(sent)
        old.receive(response(*records(port=7777)))
        new.receive(response(*records(port=8888)))
        current = await event(stream, "added")
        assert current.network_id == "beta" and current.port == 8888
        assert current.epoch != first.epoch
        ctx.apply_system_policy({"interfaces": {LO: {"addresses": [V4], "pvdId": "public"}}})
        assert await event(stream, "removed") == current
        assert new.closed and len(opened) == 2


@SCOPED
@pytest.mark.parametrize("host", [V4, V6])
async def test_wire_goodbye_and_browser_cleanup(mdns_port, host):
    pre = setup(hosts=[host])
    advertised = False

    def respond(packet):
        nonlocal advertised
        if not advertised and (TYPE, "PTR") in queries(packet):
            advertised = True
            publisher.send(response(*records(host)))

    publisher = mdns.Channel(LO, host, respond)
    try:
        try:
            publisher.send(response())
        except OSError as exc:
            if host == V6 and exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
                pytest.skip("No loopback IPv6 multicast route")
            raise
        async with aclosing(pre.browse()) as stream:
            first = await event(stream, "added")
            assert first.addresses == (host,)
            publisher.send(response((TYPE, 0, "PTR", INSTANCE)))
            assert await event(stream, "removed") == first
    finally:
        publisher.close()


async def test_resolved_link_local_scope_and_unauthenticated_target(links):
    _, sent = links
    pre = setup(hosts=[V6])
    pre.remote_endpoint = taps.RemoteEndpoint().with_dns_sd(TYPE, instance="Kitchen")
    task = asyncio.create_task(pre.resolve())
    channel = await next_link(sent)
    channel.receive(response(*records("fe80::abcd")))
    _, (remote,) = await task
    assert remote.socket_address() == f"fe80::abcd%{LO}"
    assert remote.host_name is None and remote.discovered_service.target == "node.local"
    secure = setup("tls-tcp", [V6])
    secure.remote_endpoint = remote.with_protocol("tls-tcp")
    conn = taps.Connection(secure)
    try:
        assert not conn._candidate_branches_for_racing()
    finally:
        conn._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.parametrize("cancel", [True, False])
async def test_snapshot_cancellation_or_network_change(links, cancel):
    _, sent = links
    pre = setup()
    ctx = pre.connection_context
    before = list(ctx.subscribers)
    task = asyncio.create_task(pre.resolve())
    channel = await next_link(sent)
    if cancel:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        ctx.apply_system_policy({"interfaces": {
            LO: {"addresses": [V4], "networkId": "beta", "pvdId": "vpn"},
        }})
        channel.receive(response(*records()))
        with pytest.raises(OSError, match="attachment changed"):
            await task
    assert channel.closed and before == ctx.subscribers


async def test_multilink_same_instance_dual_stack_and_resolved_endpoint_guards(links):
    _, sent = links
    pre = setup(hosts=[V4, V6])
    interfaces = {
        LO: {"addresses": [V4, V6], "pvdId": "vpn"},
        "tun2": {"addresses": ["192.0.2.1"], "pvdId": "vpn"},
        "public": {"addresses": ["198.51.100.1"]},
    }
    pre.connection_context.apply_system_policy({"interfaces": interfaces})
    task = asyncio.create_task(pre.resolve())
    members = [await next_link(sent) for _ in range(3)]
    assert {m.address for m in members} == {V4, V6, "192.0.2.1"}
    for channel in members:
        if channel.address == V4:
            channel.receive(response(*records(), ("node.local.", 60, "AAAA", V6)))
        if channel.interface == "tun2":
            channel.receive(response(*records("192.0.2.2", 8888)))
    _, endpoints = await task
    assert {(ep.interface, ep.address, ep.port) for ep in endpoints} == {
        (LO, V4, 9090), (LO, V6, 9090), ("tun2", "192.0.2.2", 8888),
    }
    assert all(ep.host_name == "localhost" and not ep.needs_discovery for ep in endpoints)
    concrete = next(ep for ep in endpoints if ep.address == V4)
    pre.remote_endpoint = concrete
    local = taps.LocalEndpoint().with_interface(LO).with_address(V4)
    dns_sd.validate(pre, local, concrete, concrete.discovered_service)
    interfaces[LO]["networkId"] = "beta"
    pre.connection_context.apply_system_policy({"interfaces": interfaces})
    with pytest.raises(OSError, match="attachment changed"):
        dns_sd.validate(pre, local, concrete, concrete.discovered_service)


@pytest.mark.parametrize("policy", [
    {"available": False}, {"mdns": False}, {"dnsServers": []},
    {"dnsServers": [{"transport": "https", "address": "192.0.2.53", "serverName": "dns.example"}]},
    {"dnsServers": [{"transport": "tls", "address": "192.0.2.53", "serverName": "dns.example"}]},
])
async def test_no_vpn_downgrade_or_public_fallback(links, policy):
    opened, _ = links
    pre = setup()
    pre.connection_context.apply_system_policy({
        "interfaces": {LO: {"addresses": [V4], "pvdId": "vpn"},
                       "public": {"addresses": ["192.0.2.1"], "mdns": True}},
        "pvds": {"vpn": policy},
    })
    with pytest.raises(OSError, match="No eligible"):
        await pre.resolve()
    assert not opened


async def test_named_view_discovery_requires_unambiguous_consent(links):
    opened, _ = links
    pre = taps.Preconnection(remote_endpoint=taps.RemoteEndpoint().with_dns_sd(TYPE))
    views = {"vpn": {"addresses": [V4]}, "public": {"addresses": [V4], "mdns": True}}
    pre.connection_context.apply_system_policy({"interfaces": {LO: {"mdns": True, "views": views}}})
    pre.remote_endpoint.with_network_view("vpn")
    with pytest.raises(OSError, match="No eligible"):
        await pre.resolve()
    views["vpn"]["mdns"] = True
    pre.connection_context.apply_system_policy({"interfaces": {LO: {"views": views}}})
    pre.remote_endpoint = taps.RemoteEndpoint().with_dns_sd(TYPE)
    with pytest.raises(OSError, match="No eligible"):
        await pre.resolve()
    assert not opened


async def test_browse_named_view_replaces_cache_and_drops_stale_answers(links):
    opened, sent = links
    pre = setup()

    def update(network):
        private = {"addresses": [V4], "mdns": True, "networkId": network, "available": network != "down"}
        pre.connection_context.apply_system_policy({"interfaces": {LO: {"views": {
            "vpn": private, "public": {"addresses": [V4], "mdns": True},
        }}}})

    update("one")
    async with aclosing(pre.browse()) as stream:
        added = asyncio.create_task(event(stream, "added"))
        first = await next_link(sent)
        first.receive(response(*records()))
        old = await added
        assert old.network_view == "vpn" and old.network_id == "one"
        update("two")
        assert await event(stream, "removed") == old
        assert first.closed
        second = await next_link(sent)
        first.receive(response(*records(port=9999)))
        second.receive(response(*records(port=8888)))
        current = await event(stream, "added")
        assert current.network_id == "two" and current.port == 8888
        assert current._attachment != old._attachment
        update("down")
        assert await event(stream, "removed") == current
        assert second.closed
    assert [link.attachment.name for link in opened] == ["vpn", "vpn"]


async def test_malformed_and_unscoped_queries_never_multicast(links):
    opened, _ = links
    for invalid in ("_chat", "_chat._tcp.example.", "chat._tcp", "_chat._quic.local."):
        with pytest.raises(ValueError):
            taps.RemoteEndpoint().with_dns_sd(invalid)
    with pytest.raises(ValueError):
        taps.RemoteEndpoint().with_dns_sd(TYPE, instance="a" * 64)
    pre = taps.Preconnection(remote_endpoint=taps.RemoteEndpoint().with_dns_sd(TYPE))
    pre.connection_context.apply_system_policy({"interfaces": {LO: {"addresses": [V4]}}})
    with pytest.raises(OSError, match="No eligible"):
        await pre.resolve()
    for endpoint in (taps.RemoteEndpoint().with_port(1234), taps.RemoteEndpoint().with_address(V4),
                     taps.RemoteEndpoint().with_protocol("quic")):
        pre.remote_endpoint = endpoint.with_interface(LO).with_dns_sd(TYPE)
        with pytest.raises(ValueError):
            await pre.resolve()
    assert not opened


async def test_no_answer_times_out_without_fallback(links, monkeypatch):
    opened, _ = links
    pre = setup()
    monkeypatch.setattr(dns_sd, "DISCOVERY_TIMEOUT", 0.05)
    with pytest.raises(socket.gaierror):
        await pre.resolve()
    assert [member.interface for member in opened] == [LO]


@pytest.mark.skipif(not os.getenv("PYTAPS_MDNS4_FDS"), reason="requires two isolated Linux interfaces")
@pytest.mark.parametrize("version", [4, 6])
@pytest.mark.parametrize("named", [False, True], ids=["interface", "view"])
async def test_two_link_wire_isolation(version, named):
    family = socket.AF_INET if version == 4 else socket.AF_INET6
    local = ["192.0.2.1", "198.51.100.1"] if version == 4 else ["2001:db8:1::1", "2001:db8:2::1"]
    remote = ["192.0.2.2", "198.51.100.2"] if version == 4 else ["2001:db8:1::2", "2001:db8:2::2"]
    pre = taps.Preconnection(remote_endpoint=taps.RemoteEndpoint().with_dns_sd(TYPE))
    interfaces = {
        "rx1": {"addresses": [local[0]], "mdns": True},
        "rx2": {"addresses": [local[1]], "pvdId": "vpn", "mdns": True},
    }
    if named:
        interfaces = {nic: {"views": {nic + "-view": policy, "disabled": {"addresses": policy["addresses"]}}}
                      for nic, policy in interfaces.items()}
    pre.connection_context.apply_system_policy({"interfaces": interfaces})
    seen = []

    def respond(sock, index):
        packet = sock.recv(9000)
        if (TYPE, "PTR") not in queries(packet):
            return
        seen.append(index)
        if version == 4:
            group = (mdns.GROUP4, mdns.PORT)
        else:
            scope = sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF)
            group = (mdns.GROUP6, mdns.PORT, 0, scope)
        sock.sendto(response(*records(remote[index])), group)

    sockets = []
    try:
        for i, fd in enumerate(os.environ[f"PYTAPS_MDNS{version}_FDS"].split(",")):
            sock = socket.fromfd(int(fd), family, socket.SOCK_DGRAM)
            sockets.append(sock)
            sock.setblocking(False)
            pre.loop.add_reader(sock.fileno(), respond, sock, i)
        _, endpoints = await pre.resolve()
        assert {(e.interface, e.address) for e in endpoints} == {("rx1", remote[0]), ("rx2", remote[1])}
        assert set(seen) == {0, 1}
        seen.clear()
        pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
        _, (only,) = await pre.resolve()
        assert (only.interface, only.address) == ("rx2", remote[1])
        if named:
            assert only.network_view == only.discovered_service.network_view == "rx2-view"
        assert seen == [1]
    finally:
        for sock in sockets:
            pre.loop.remove_reader(sock.fileno())
            sock.close()


@PROTOCOLS
async def test_large_advertisement_bounds_and_failover(monkeypatch, links, protocol):
    if protocol == "quic":
        pytest.importorskip("aioquic")
    _, sent = links
    pre = setup(protocol, (V4, V6))
    service = pre.remote_endpoint.dns_sd.name
    monkeypatch.setattr(taps.Connection, "_candidate_racing_delay", lambda *_: 0)
    monkeypatch.setattr(resolver, "MAX_LOOKUPS", 2)
    monkeypatch.setattr(racing, "MAX_ATTEMPTS", 2)
    attempts = []
    blocked = asyncio.Event()

    async def open_peer(conn, candidate):
        attempts.append(candidate)
        if len(attempts) == 1:
            try:
                await asyncio.Event().wait()
            finally:
                blocked.set()
        if len(attempts) <= 3:
            raise ConnectionRefusedError()
        conn.protocol = candidate.protocol
        conn._mark_ready()

    monkeypatch.setattr(taps.Connection, "_open_candidate", open_peer)
    conn = await pre.initiate()
    try:
        a, b = [await asyncio.wait_for(sent.get(), 1) for _ in range(2)]
        assert a[1] == b[1] == [(service, "PTR")]
        for i in range(40):
            a[0].receive(response(*records(port=9000 + i, label=f"svc{i}", service=service),
                                  ("node.local.", 60, "AAAA", V6)))
        await conn.wait_ready(timeout=3)
        await asyncio.wait_for(blocked.wait(), 1)
        stats = conn.get_monitoring_snapshot()["candidateRace"]
        assert stats["targetsDiscarded"] == 40 - racing.MAX_TARGETS
        assert stats["peakLookups"] <= 2 and stats["peakAttempts"] == 2
        assert 4 <= stats["candidates"] <= 2 * racing.MAX_TARGETS
        assert len(attempts) == 4 and len({c.remote_endpoint.port for c in attempts}) > 1
        assert all(c.resolution_source == "mdns" and c.remote_endpoint.host_name == "localhost" for c in attempts)
        assert not conn._resolution_tasks and not conn._race_gates
    finally:
        conn._mark_closed()


@pytest.mark.parametrize("mode", ["browse", "initiate"])
async def test_cancel_active_discovery_closes_all_memberships(monkeypatch, links, mode):
    opened, sent = links
    pre = setup(hosts=[V4, V6])
    ctx = pre.connection_context
    before = list(ctx.subscribers)
    monkeypatch.setattr(resolver, "MAX_LOOKUPS", 2)
    if mode == "browse":
        task = asyncio.create_task(anext(pre.browse()))
    else:
        for i in range(10):
            pre.add_remote_endpoint(taps.RemoteEndpoint().with_dns_sd(f"_svc{i}._tcp").with_protocol("tcp"))
        conn = await pre.initiate()
    await next_link(sent)
    await next_link(sent)
    assert len(opened) == 2
    if mode == "browse":
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        conn.abort()
        await conn.wait_closed(timeout=2)
        assert not conn._resolution_tasks and not conn._race_gates and not conn.pending
    assert ctx.subscribers == before
    assert len(opened) == 2 and all(link.closed for link in opened)
