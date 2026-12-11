"""Read a Linux systemd-resolved link's DNS policy without making a DNS query."""
import asyncio
import ipaddress
import json
import socket
from dataclasses import dataclass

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


async def _call(path, interface, method, signature, arg):
    proc = await asyncio.create_subprocess_exec(
        "busctl", "--system", "--json=short", "--timeout=2s", "--auto-start=no",
        "call", BUS, path, interface, method, signature, arg,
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
        raise OSError(f"Cannot read systemd-resolved {method}")
    value, = json.loads(out)["data"]
    return value


def parse_link(index, props):
    def prop(key, signature):
        item = props[key]
        if item["type"] != signature:
            raise ValueError(f"Unexpected resolved {key} signature")
        return item["data"]

    # PyTAPS' scoped backend speaks Do53 and does not validate DNSSEC.
    if (not (prop("ScopesMask", "t") & 1) or prop("DNSOverTLS", "s") != "no"
            or prop("DNSSEC", "s") != "no"):
        raise OSError("No usable plain DNS scope on selected link")
    servers = []
    for af, raw, port, tls_name in prop("DNSEx", "a(iayqs)"):
        if af not in (socket.AF_INET, socket.AF_INET6) or tls_name:
            raise OSError("Unsupported scoped DNS endpoint")
        ip = ipaddress.ip_address(socket.inet_ntop(af, bytes(raw)))
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback or not 0 <= port <= 65535:
            # In particular never forward to a local system-wide stub.
            raise OSError("Invalid scoped DNS endpoint")
        servers.append((str(ip), port or 53))
    if not servers:
        raise OSError("No DNS servers configured on selected link")
    domains = tuple(sorted(name.rstrip(".").lower() for name, _ in prop("Domains", "a(sb)")))
    return LinkDNS(index, tuple(servers), domains, prop("DefaultRoute", "b"))


async def discover(interface):
    try:
        index = socket.if_nametoindex(interface)
        path = await _call("/org/freedesktop/resolve1", BUS + ".Manager", "GetLink", "i", str(index))
        props = await _call(path, "org.freedesktop.DBus.Properties", "GetAll", "s", BUS + ".Link")
        if socket.if_nametoindex(interface) != index:
            raise OSError("DNS interface changed during discovery")
        return parse_link(index, props)
    except (KeyError, AttributeError, ValueError, TypeError, IndexError) as error:
        raise OSError("Invalid systemd-resolved link settings") from error
