import asyncio
import os
import socket
import sys
from contextlib import asynccontextmanager

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest

import pytaps as taps
from pytaps.resolver import lookup


pytestmark = [pytest.mark.asyncio, pytest.mark.skipif(sys.platform not in {"darwin", "linux"},
                                                      reason="requires interface-bound DNS sockets")]
LO = "lo0" if sys.platform == "darwin" else "lo"
HOST = "service.split.test"


class Authority(asyncio.DatagramProtocol):
    def __init__(self):
        self.queries = []
        self.ttl = 60
        self.alias_ttl = None
        self.ipv4 = "192.0.2.1"
        self.rcode = dns.rcode.NOERROR
        self.hold = False
        self.truncate = False
        self.arrived = asyncio.Event()

    def connection_made(self, transport):
        self.transport = transport
        address, port = transport.get_extra_info("sockname")[:2]
        self.server = {"address": address, "port": port}

    def reply(self, wire, kind):
        query = dns.message.from_wire(wire)
        question, = query.question
        self.queries.append((kind, str(question.name), question.rdtype.name))
        answer = dns.message.make_response(query)
        answer.set_rcode(self.rcode)
        if self.truncate and kind == "udp":
            answer.flags |= dns.flags.TC
        elif self.rcode == dns.rcode.NOERROR:
            target = question.name
            if self.alias_ttl is not None:
                target = "alias.split.test."
                answer.answer.append(dns.rrset.from_text(question.name, self.alias_ttl, "IN", "CNAME", target))
            address = self.ipv4 if question.rdtype.name == "A" else "2001:db8::1"
            answer.answer.append(dns.rrset.from_text(target, self.ttl, "IN", question.rdtype, address))
        return answer.to_wire()

    def datagram_received(self, data, addr):
        wire = self.reply(data, "udp")
        self.arrived.set()
        if self.hold:
            self.pending = wire, addr
        else:
            self.transport.sendto(wire, addr)


@asynccontextmanager
async def authority(sock=None, *, factory=Authority):
    transport, server = await asyncio.get_running_loop().create_datagram_endpoint(
        factory, local_addr=None if sock else ("127.0.0.1", 0), sock=sock)
    try:
        yield server
    finally:
        transport.close()
        await asyncio.sleep(0)


def template():
    return taps.Preconnection(security_parameters=taps.SecurityParameters.disabled(),
                              remote_endpoint=taps.RemoteEndpoint().with_hostname(HOST).with_port(1234).with_protocol("tcp"))


def attachment(pre, network, servers, *, pvd="vpn"):
    policy = {"addresses": ["127.0.0.1"], "networkId": network, "pvdId": pvd}
    domain = {} if servers is None else {"dnsServers": servers}
    pre.connection_context.apply_system_policy({
        "interfaces": {LO: policy}, "pvds": {pvd: domain},
    })


def local():
    return taps.LocalEndpoint().with_address("127.0.0.1").with_interface(LO)


async def leaves(pre):
    conn = taps.Connection(pre)
    try:
        return await conn._gather_candidate_leaves()
    finally:
        conn._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.parametrize("af", [socket.AF_INET, socket.AF_INET6])
async def test_zero_dns_ttl_is_only_usable_for_current_lookup(af):
    async with authority() as ns:
        pre = template()
        attachment(pre, "home", [ns.server])
        ns.ttl = 0
        for _ in range(2):
            rows, origin, _ = await lookup(pre, local(), HOST, 80, "tcp", af)
            assert rows == [(af, ns.ipv4 if af == socket.AF_INET else "2001:db8::1")]
            assert origin == "dns"
            assert not pre.connection_context.get_snapshot()["resolutionCache"]
        assert len(ns.queries) == 2


async def test_alias_ttl_bounds_cache_and_expired_answer_is_replaced():
    async with authority() as ns:
        pre = template()
        attachment(pre, "home", [ns.server])
        ns.alias_ttl = 1  # final A record has TTL 60
        first, = await leaves(pre)
        ns.ipv4 = "192.0.2.2"
        cached, = await leaves(pre)
        assert first.remote_address == cached.remote_address == "192.0.2.1"
        assert cached.resolution_source == "cache" and len(ns.queries) == 1
        await asyncio.sleep(1.05)
        fresh, = await leaves(pre)
        assert fresh.resolution_source == "dns" and fresh.remote_address == ns.ipv4
        assert len(ns.queries) == 2


async def test_network_switch_on_same_interface_including_in_flight_answer():
    async with authority() as a, authority() as b:
        pre = template()
        attachment(pre, "office", [a.server])
        first, = await leaves(pre)
        # Same interface, source address, and resolver IP/port, different network.
        a.ipv4 = "192.0.2.2"
        attachment(pre, "hotel", [a.server])
        second, = await leaves(pre)
        assert first.remote_address != second.remote_address and len(a.queries) == 2
        # Also rotate just the resolver settings, without renaming the network.
        attachment(pre, "hotel", [b.server])
        b.hold = True
        pending = asyncio.create_task(lookup(pre, local(), HOST, 80, "tcp", socket.AF_INET))
        await asyncio.wait_for(b.arrived.wait(), 2)
        attachment(pre, "mobile", [a.server])
        b.transport.sendto(*b.pending)
        with pytest.raises(OSError, match="changed"):
            await pending
        conn = taps.Connection(pre)
        try:
            with pytest.raises(OSError, match="changed"):
                await conn._open_candidate(second)
        finally:
            conn._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.parametrize("required", ["pvd", "interface"])
async def test_required_vpn_never_queries_public_dns(monkeypatch, required):
    async with authority() as public, authority() as vpn:
        pre = template()
        attachment(pre, "wifi", [public.server], pvd="public")
        assert (await leaves(pre))[0].remote_address == public.ipv4  # warm the other view
        public.queries.clear()
        props = pre.transport_properties
        if required == "pvd":
            props.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
        else:
            props.add_interface_preference(LO, taps.PreferenceLevel.REQUIRE)
        calls = []

        async def forbidden(host, *args, **kwargs):
            calls.append(host)
            raise AssertionError("Queried system DNS")

        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        vpn.rcode = dns.rcode.REFUSED
        for servers in ([vpn.server], None, []):
            attachment(pre, "tunnel", servers)
            assert not await leaves(pre)
            with pytest.raises(OSError):
                await pre.resolve()
        assert vpn.queries and not calls and not public.queries
        attachment(pre, "tunnel", [vpn.server])
        vpn.rcode = dns.rcode.NOERROR
        vpn.ipv4 = "192.0.2.55"
        leaf, = await leaves(pre)
        assert leaf.remote_address == vpn.ipv4
        assert not calls and not public.queries


async def test_truncated_reply_retries_tcp_in_same_view():
    async with authority() as ns:
        ns.truncate = True
        async def stream(reader, writer):
            try:
                size = int.from_bytes(await reader.readexactly(2), "big")
                wire = ns.reply(await reader.readexactly(size), "tcp")
                writer.write(len(wire).to_bytes(2, "big") + wire)
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
        async with await asyncio.start_server(stream, "127.0.0.1", ns.server["port"]):
            pre = template()
            attachment(pre, "office", [ns.server])
            assert (await leaves(pre))[0].remote_address == ns.ipv4
            assert [kind for kind, _, _ in ns.queries] == ["udp", "tcp"]


@pytest.mark.skipif(not os.getenv("PYTAPS_DNS_FDS"), reason="requires isolated veth paths")
async def test_two_network_dns_views_on_wire(monkeypatch):
    a, b = [socket.fromfd(int(fd), socket.AF_INET, socket.SOCK_DGRAM) for fd in os.environ["PYTAPS_DNS_FDS"].split(",")]
    async with authority(a) as public, authority(b) as vpn:
        pre = template()
        vpn.ttl, vpn.ipv4 = 0, "203.0.113.42"
        pre.connection_context.apply_system_policy({
            "interfaces": {
                "rx1": {"addresses": ["192.0.2.1"], "networkId": "public", "dnsServers": [public.server]},
                "rx2": {"addresses": ["198.51.100.1"], "networkId": "tunnel", "pvdId": "vpn"},
            },
            "pvds": {"vpn": {"dnsServers": [vpn.server]}},
        })
        def forbidden(*args, **kwargs):
            pytest.fail("A scoped lookup invoked the system resolver")
        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        assert {(c.path, c.remote_address) for c in await leaves(pre)} == {
            ("rx1", public.ipv4), ("rx2", vpn.ipv4),
        }
        pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
        vpn.rcode = dns.rcode.REFUSED
        assert not await leaves(pre)
        assert len(public.queries) == 1 and len(vpn.queries) == 2
        # A fresh name would hit the public wire even if a bad fallback used
        # its previously cached answer for the first name.
        pre.remote_endpoint.with_hostname("another.split.test")
        assert not await leaves(pre)
        assert len(public.queries) == 1 and len(vpn.queries) == 3


def change_vpn(action):
    with open("/run/change-vpn", "w") as command:
        print(action, file=command)
    with open("/run/changed-vpn") as reply:
        assert reply.readline().strip() == "ok"


@pytest.mark.skipif(not os.getenv("PYTAPS_DNS_NEXT_FD"), reason="requires private Linux systemd-resolved and two veths")
async def test_resolved_vpn_on_wire(monkeypatch):
    fds = [*os.environ["PYTAPS_DNS_FDS"].split(","), os.environ["PYTAPS_DNS_NEXT_FD"]]
    sockets = [socket.fromfd(int(fd), socket.AF_INET, socket.SOCK_DGRAM) for fd in fds]

    async with authority(sockets[0]) as public, authority(sockets[1]) as vpn, authority(sockets[2]) as new:
        vpn.ipv4, new.ipv4 = "203.0.113.41", "203.0.113.42"
        pre = template()
        pre.connection_context.apply_system_policy({"interfaces": {
            "rx1": {"addresses": ["192.0.2.1"], "pvdId": "public"},
            "rx2": {"addresses": ["198.51.100.1"], "pvdId": "vpn", "networkId": "unchanged"},
        }})
        def forbidden(*args, **kwargs):
            pytest.fail("Required lookup invoked system DNS")
        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        pre.transport_properties.add_pvd_preference("public", taps.PreferenceLevel.REQUIRE)
        assert (await leaves(pre))[0].remote_address == public.ipv4
        pre.transport_properties = taps.TransportProperties()
        pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
        public.queries.clear()
        leaf, = await leaves(pre)
        assert leaf.remote_address == vpn.ipv4
        assert (await leaves(pre))[0].resolution_source == "cache"
        assert not public.queries and len(vpn.queries) == 1

        automatic = template()
        automatic.local_endpoint = taps.LocalEndpoint().with_address("0.0.0.0")
        monitor = taps.SystemPolicyMonitor(automatic.connection_context, taps.ProvisioningDomainPolicyProvider())
        await monitor.refresh()
        detected, = await leaves(automatic)
        assert detected.local_endpoint.network_view == "resolved:rx2"
        assert detected.remote_address == vpn.ipv4 and not public.queries

        path = taps.LocalEndpoint().with_address("198.51.100.1").with_interface("rx2")
        vpn.hold = True
        vpn.arrived.clear()
        pending = asyncio.create_task(lookup(pre, path, "late.split.test", 80, "tcp", socket.AF_INET))
        try:
            await asyncio.wait_for(vpn.arrived.wait(), 5)
            await asyncio.to_thread(change_vpn, "switch")
            assert await monitor.refresh()
            assert (await leaves(automatic))[0].remote_address == new.ipv4
            fresh, = await leaves(pre)
            assert fresh.remote_address == new.ipv4 and fresh.resolution_source == "dns"
            vpn.transport.sendto(*vpn.pending)
            with pytest.raises(OSError, match="changed"):
                await pending
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
        conn = taps.Connection(pre)
        try:
            with pytest.raises(OSError, match="changed"):
                await conn._open_candidate(leaf)
        finally:
            conn._fail_initiate(RuntimeError("test cleanup"))

        new.hold = True
        with pytest.raises(OSError):
            await lookup(pre, path, "timeout.split.test", 80, "tcp", socket.AF_INET)
        assert any(q[1] == "timeout.split.test." for q in new.queries)
        await asyncio.to_thread(change_vpn, "remove")
        await monitor.refresh()
        assert not await leaves(automatic)
        assert not await leaves(pre)  # even a still-valid cached VPN answer is forbidden
        assert not public.queries
        print("Resolved DNS: split views, same-interface change, late reply, timeout and removal; public fallback queries=0")
