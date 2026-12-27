"""Read a Linux systemd-resolved link's DNS policy without making a DNS query."""
import asyncio
import ipaddress
import json
import socket
from dataclasses import dataclass

from .dns_tls import TLSResolver

BUS = "org.freedesktop.resolve1"


@dataclass(frozen=True)
class LinkDNS:
    index: int
    servers: tuple
    domains: tuple
    default_route: bool

    def permits(self, host):
        name = host.rstrip(".").encode("idna").decode("ascii").lower()
        # No search expansion or implicit multicast/single-label DNS.
        if "." not in name:
            return False
        return any(not suffix or name == suffix or name.endswith("." + suffix) for suffix in self.domains) or (
            self.default_route and not name.endswith(".local"))

    def servers_for(self, host):
        if not self.permits(host):
            raise OSError("Name is outside the selected link's DNS routing domains")
        return self.servers


async def _call(path, interface, method, *args, bus=BUS):
    proc = await asyncio.create_subprocess_exec(
        "busctl", "--system", "--json=short", "--timeout=2s", "--auto-start=no",
        "call", bus, path, interface, method, *args,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), 3)
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
    if proc.returncode:
        raise OSError(f"Cannot read {bus} {method}")
    value, = json.loads(out)["data"]
    return value


def parse_link(index, props):
    def prop(key, signature):
        item = props[key]
        if item["type"] != signature:
            raise ValueError(f"Unexpected resolved {key} signature")
        return item["data"]

    mode = prop("DNSOverTLS", "s")
    if (not (prop("ScopesMask", "t") & 1) or mode not in ("yes", "no")
            or prop("DNSSEC", "s") != "no"):
        raise OSError("Unsupported DNS policy on selected link")
    servers = []
    for af, raw, port, tls_name in prop("DNSEx", "a(iayqs)"):
        if af not in (socket.AF_INET, socket.AF_INET6):
            raise OSError("Unsupported scoped DNS endpoint")
        ip = ipaddress.ip_address(socket.inet_ntop(af, bytes(raw)))
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback or not 0 <= port <= 65535:
            # In particular never forward to a local system-wide stub.
            raise OSError("Invalid scoped DNS endpoint")
        if mode == "yes":
            try:
                servers.append(TLSResolver(str(ip), port or 853, tls_name))
            except ValueError as error:
                raise OSError("Invalid strict DNS-over-TLS endpoint") from error
        elif tls_name or port == 853:
            raise OSError("Cannot use a TLS endpoint for plain DNS")
        else:
            servers.append((str(ip), port or 53))
    if not servers:
        raise OSError("No DNS servers configured on selected link")
    domains = tuple(sorted(name.rstrip(".").lower() for name, _ in prop("Domains", "a(sb)")))
    return LinkDNS(index, tuple(servers), domains, prop("DefaultRoute", "b"))


async def discover(interface, *, reserve_unsupported=False):
    try:
        index = socket.if_nametoindex(interface)
        path = await _call("/org/freedesktop/resolve1", BUS + ".Manager", "GetLink", "i", str(index))
        props = await _call(path, "org.freedesktop.DBus.Properties", "GetAll", "s", BUS + ".Link")
        if socket.if_nametoindex(interface) != index:
            raise OSError("DNS interface changed during discovery")
        try:
            return parse_link(index, props)
        except OSError:
            if not reserve_unsupported:
                raise
            # Unsupported encryption or validation must not transfer a
            # private routing domain to a default resolver on another link.
            domains = tuple(name.rstrip(".").lower() for name, _ in props["Domains"]["data"])
            return LinkDNS(index, (), domains, props["DefaultRoute"]["data"])
    except (KeyError, AttributeError, ValueError, TypeError, IndexError) as error:
        raise OSError("Invalid systemd-resolved link settings") from error
