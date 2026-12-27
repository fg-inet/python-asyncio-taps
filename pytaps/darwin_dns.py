"""Plain unicast DNS published by configd for interface-scoped queries."""
import asyncio
import ipaddress
import re
import socket
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class ScopedDNS:
    index: int
    routes: tuple

    def servers_for(self, host):
        name = host.rstrip(".").encode("idna").decode("ascii").lower()
        if "." in name and not name.endswith(".localhost"):
            for domain, servers in self.routes:  # longest matching suffix first
                if (domain and (name == domain or name.endswith("." + domain))
                        or not domain and not name.endswith(".local")):
                    return servers
        raise OSError("Name is outside the selected link's DNS routing domains")


def parse_scoped(snapshot, interface, index):
    # Resolver numbers restart in each section. An unscoped or service-specific
    # entry can carry exactly the same if_index as a genuinely scoped one.
    sections = re.split(r"^(DNS configuration[^\n]*)$", snapshot, flags=re.M)
    scoped = [body for title, body in zip(sections[1::2], sections[2::2])
              if title == "DNS configuration (for scoped queries)"]
    if len(scoped) != 1:
        raise OSError("No unambiguous scoped Darwin DNS configuration")
    routes = {}
    for block in re.split(r"^resolver #\d+\s*$", scoped[0], flags=re.M)[1:]:
        fields = {}
        for line in block.splitlines():
            if ":" in line:
                key, value = line.strip().split(":", 1)
                key = key.strip()
                if key in fields:
                    raise OSError("Duplicate field in scoped DNS configuration")
                fields[key] = value.strip()
        if fields.get("if_index") != f"{index} ({interface})":
            continue
        flags = set(fields.get("flags", "").split(", "))
        if ("Scoped" not in flags or flags - {"Scoped", "Supplemental", "Request A records", "Request AAAA records"}
                or any(key not in {"if_index", "flags", "domain", "port", "timeout", "order", "reach"}
                       and not re.fullmatch(r"(nameserver|search domain|sortaddr)\[\d+\]", key) for key in fields)):
            raise OSError("Unsupported scoped Darwin DNS resolver")
        try:
            port = int(fields.get("port", 53))
            servers = []
            for key, value in fields.items():
                if not re.fullmatch(r"nameserver\[\d+\]", key):
                    continue
                address, separator, zone = value.partition("%")
                ip = ipaddress.ip_address(address)
                if (ip.is_unspecified or ip.is_multicast or ip.is_loopback or getattr(ip, "ipv4_mapped", None)
                        or separator and not (ip.version == 6 and ip.is_link_local and zone in (interface, str(index)))):
                    raise ValueError("unusable server")
                servers.append((value if zone else str(ip), port))
            domain = fields.get("domain", "").rstrip(".").lower()
            if not servers or not 1 <= port <= 65535 or port == 853 or domain in routes:
                raise ValueError("missing or ambiguous resolver")
            routes[domain] = tuple(servers)
        except ValueError as error:
            raise OSError("Invalid scoped Darwin DNS settings") from error
    if not routes:
        raise OSError("No DNS resolver scoped to the selected Darwin interface")
    return ScopedDNS(index, tuple(sorted(routes.items(), key=lambda item: (-len(item[0]), item[0]))))


async def discover(interface):
    index = socket.if_nametoindex(interface)
    try:
        result = await asyncio.to_thread(subprocess.run, ["/usr/sbin/scutil", "--dns"],
                                         capture_output=True, check=True, text=True, timeout=2)
    except (subprocess.SubprocessError, UnicodeError) as error:
        raise OSError("Cannot read Darwin DNS configuration") from error
    if socket.if_nametoindex(interface) != index:
        raise OSError("DNS interface changed during discovery")
    return parse_scoped(result.stdout, interface, index)
