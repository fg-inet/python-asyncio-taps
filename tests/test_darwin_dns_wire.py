"""Real configd changes on the hosted VM; never change a developer Mac's DNS."""
import asyncio
import os
import socket
import struct
import subprocess
import sys
from contextlib import asynccontextmanager
from types import SimpleNamespace

import dns.message
import dns.rcode
import pytest
from test_scoped_dns import HOST, Authority, authority, leaves, template

import pytaps as taps
from pytaps import darwin_dns
from pytaps.resolver import lookup


pytestmark = [pytest.mark.asyncio, pytest.mark.skipif(
    sys.platform != "darwin" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted"
    or os.getenv("GITHUB_ACTIONS") != "true" or not os.getenv("PYTAPS_DARWIN_DNS_VPN"),
    reason="requires disposable Darwin configd fixture")]


class WireAuthority(Authority):
    def datagram_received(self, data, addr):
        query = dns.message.from_wire(data)
        question = query.question[0]
        name = str(question.name).lower()
        # Publishing a resolver also triggers mDNSResponder's own DNS-SD PTR
        # and resolver.arpa SVCB discovery. Neither is an application lookup.
        if name.endswith(".split.test.") and not (question.rdtype.name == "PTR" and "._dns-sd._udp." in name):
            return super().datagram_received(data, addr)
        # Never point unrelated runner traffic at a synthetic address.
        reply = dns.message.make_response(query)
        reply.set_rcode(dns.rcode.REFUSED)
        self.transport.sendto(reply.to_wire(), addr)


@asynccontextmanager
async def tunnel_authorities():
    # Consume only IPv4 DNS from our fixed client to our two test ports.
    # Returning a reply to utun injects it on the same interface as the query.
    fd = int(os.environ["PYTAPS_DNS_TUN"])
    os.set_blocking(fd, False)
    family = struct.pack("!I", socket.AF_INET)
    client, peer = (socket.inet_aton(s) for s in ("192.0.2.249", "192.0.2.250"))
    servers = {15353: WireAuthority(), 15354: WireAuthority()}

    def sendto(wire, ports):
        src, dst = ports
        udp = struct.pack("!HHHH", dst, src, 8 + len(wire), 0) + wire
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, peer, client)
        total = sum(struct.unpack("!10H", header))
        checksum = ~((total & 0xffff) + (total >> 16)) & 0xffff
        os.write(fd, family + header[:10] + struct.pack("!H", checksum) + header[12:] + udp)

    def read():
        packet = os.read(fd, 65536)
        ip = packet[4:]
        if packet[:4] != family or len(ip) < 28 or ip[9] != 17 or ip[12:20] != client + peer:
            return
        offset = (ip[0] & 15) * 4
        src, dst, length, _ = struct.unpack_from("!4H", ip, offset)
        if dst in servers:
            servers[dst].datagram_received(ip[offset+8:offset+length], (src, dst))

    for port, server in servers.items():
        server.server = {"address": "192.0.2.250", "port": port}
        server.transport = SimpleNamespace(sendto=sendto)
    loop = asyncio.get_running_loop()
    loop.add_reader(fd, read)
    try:
        yield servers.values()
    finally:
        loop.remove_reader(fd)
        os.close(fd)


async def scutil(commands):
    await asyncio.to_thread(subprocess.run, ["sudo", "-n", "/usr/sbin/scutil"],
                            input=commands, text=True, timeout=5, check=True)


async def publish(key, server, service=None):
    commands = (f"d.init\nd.add ServerAddresses * {server['address']}\n"
                f"d.add ServerPort # {server['port']}\n")
    if service:
        commands += (f"d.add InterfaceName {os.environ['PYTAPS_DARWIN_DNS_IF']}\nd.add ConfirmedServiceID {service}\n"
                     "d.add SupplementalMatchDomains * split.test\n")
    await scutil(commands + f"set {key}\n")


async def wait_scoped(expected):
    interface = os.environ["PYTAPS_DARWIN_DNS_IF"]
    end = asyncio.get_running_loop().time() + 8
    while asyncio.get_running_loop().time() < end:
        try:
            settings = await darwin_dns.discover(interface)
            servers = settings.servers_for(HOST)
        except OSError as error:
            servers, reason = (), str(error)
        else:
            reason = str(servers)
        if servers == expected:
            return
        await asyncio.sleep(.05)
    table = subprocess.check_output(["/usr/sbin/scutil", "--dns"], text=True).partition("(for scoped queries)")[2]
    pytest.fail(f"{interface}: expected {expected}, got {reason}; scoped table: {table.splitlines()}")


async def test_native_vpn_dns_lifecycle():
    vpn_id = os.environ["PYTAPS_DARWIN_DNS_VPN"]
    vpn_key = f"State:/Network/Service/{vpn_id}/DNS"
    interface = os.environ["PYTAPS_DARWIN_DNS_IF"]
    address = "192.0.2.250"
    async with authority(factory=WireAuthority) as public, tunnel_authorities() as (vpn, new):
        vpn.ipv4, new.ipv4 = "203.0.113.41", "203.0.113.42"
        await publish(os.environ["PYTAPS_DARWIN_DNS_PRIMARY"], public.server)
        # Wait for configd publication, not an arbitrary settling delay.
        async with asyncio.timeout(8):
            while True:
                result = await asyncio.to_thread(subprocess.check_output, ["/usr/sbin/scutil", "--dns"], text=True)
                default = result.partition("resolver #1\n")[2].split("resolver #", 1)[0]
                if f": {public.server['port']}\n" in default and ": 127.0.0.1\n" in default:
                    break
                await asyncio.sleep(.05)
        # scutil can show the new table before mDNSResponder has adopted it.
        # Use a fresh control name on each attempt to avoid a cached negative
        # response. Never look up the VPN's service name on the public path.
        async with asyncio.timeout(8):
            attempt = 0
            while True:
                control = f"ready-{attempt}.split.test."
                try:
                    rows, _, _ = await lookup(template(), None, control, 80, "tcp", socket.AF_INET)
                except socket.gaierror:
                    attempt += 1
                    await asyncio.sleep(.1)
                    continue
                assert rows == [(socket.AF_INET, public.ipv4)]
                assert any(name.lower() == control for _, name, _ in public.queries)
                break
        print(f"Darwin DNS: default positive control={public.ipv4} queries={len(public.queries)}")
        public.queries.clear()
        await publish(vpn_key, vpn.server, vpn_id)
        await wait_scoped(((address, vpn.server["port"]),))
        pre = template()
        pre.connection_context.apply_system_policy({"interfaces": {
            interface: {"addresses": ["192.0.2.249"], "networkId": "same-network", "pvdId": "vpn"}}})
        pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
        path = taps.LocalEndpoint().with_address("192.0.2.249").with_interface(interface)
        rows, _, _ = await lookup(pre, path, HOST, 80, "tcp", socket.AF_INET)
        assert rows == [(socket.AF_INET, vpn.ipv4)]
        first, = await leaves(pre)
        assert first.remote_address == vpn.ipv4
        assert (await leaves(pre))[0].resolution_source == "cache" and len(vpn.queries) == 1

        automatic = template()
        automatic.local_endpoint = taps.LocalEndpoint().with_address("0.0.0.0")
        monitor = taps.SystemPolicyMonitor(automatic.connection_context, taps.ProvisioningDomainPolicyProvider())
        await monitor.refresh()
        detected, = await leaves(automatic)
        assert detected.local_endpoint.network_view == "darwin:" + vpn_id
        assert detected.remote_address == vpn.ipv4 and not public.queries

        vpn.hold = True
        vpn.arrived.clear()
        pending = asyncio.create_task(lookup(pre, path, "late.split.test", 80, "tcp", socket.AF_INET))
        try:
            await asyncio.wait_for(vpn.arrived.wait(), 5)
            await publish(vpn_key, new.server, vpn_id)
            await wait_scoped(((address, new.server["port"]),))
            assert await monitor.refresh()
            assert (await leaves(automatic))[0].remote_address == new.ipv4
            second, = await leaves(pre)
            assert second.remote_address == new.ipv4 and second.resolution_source == "dns"
            vpn.transport.sendto(*vpn.pending)
            with pytest.raises(OSError, match="changed"):
                await pending
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
        conn = taps.Connection(pre)
        try:
            with pytest.raises(OSError, match="changed"):
                await conn._open_candidate(first)
        finally:
            conn._fail_initiate(RuntimeError("test cleanup"))

        new.hold = True
        with pytest.raises(OSError):
            await lookup(pre, path, "timeout.split.test", 80, "tcp", socket.AF_INET)
        assert any(name == "timeout.split.test." for _, name, _ in new.queries)
        await scutil(f"remove {vpn_key}\n")
        await wait_scoped(())
        await monitor.refresh()
        assert not await leaves(automatic)
        assert not await leaves(pre)
        with pytest.raises(OSError):
            await lookup(pre, path, "removed.split.test", 80, "tcp", socket.AF_INET)
        assert not public.queries
        # A fresh, unconstrained query must still reach the same live counter.
        await lookup(template(), None, "control.split.test.", 80, "tcp", socket.AF_INET)
        assert {name.lower() for _, name, _ in public.queries} == {"control.split.test."}
        print("Darwin DNS: split views, same-interface switch, stale reply/candidate, timeout and removal; default fallback queries=0")
