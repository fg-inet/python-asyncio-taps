"""Discover implicit provisioning domains from OS network services, not IP tuples."""
import asyncio
import hashlib
import ipaddress
import re
import sys
from dataclasses import dataclass, replace

from . import network_views, resolved
from .dns_tls import TLSResolver
from .system_policy import NativeSystemPolicyProvider


@dataclass(frozen=True)
class Domain:
    interface: str
    name: str
    routes: tuple
    servers: tuple
    priority: int = 0
    addresses: tuple | None = None
    signature: str = ""
    pvd_type: str | None = None


def _routes(names):
    if isinstance(names, str):
        raise ValueError("Expected DNS routing domains")
    routes = set()
    for name in names:
        suffix = name.removeprefix("~").removesuffix(".").encode("idna").decode("ascii").lower()
        if suffix and (len(suffix) > 253 or not all(
                re.fullmatch(r"[a-z0-9_][a-z0-9_-]{0,62}", label) for label in suffix.split("."))):
            raise ValueError("Invalid DNS routing domain")
        routes.add(suffix or ".")
    return tuple(sorted(routes))


def _plain(servers, interface, port=53):
    # Never substitute a system-wide stub, or turn an encrypted endpoint
    # into a plaintext server. A rejected service still owns its suffixes.
    if not 1 <= port <= 65535 or port == 853:
        return ()
    result = []
    for value in servers:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return ()
        if (ip.is_loopback or ip.is_unspecified or ip.is_multicast or getattr(ip, "ipv4_mapped", None)
                or getattr(ip, "scope_id", None) not in (None, interface)):
            return ()
        result.append((str(ip), port))
    return tuple(result)


def _server(server):
    if isinstance(server, TLSResolver):
        return {"address": server.address, "port": server.port, "transport": "tls",
                "serverName": server.server_name}
    return {"address": server[0], "port": server[1]}


def _darwin_store():
    try:
        import SystemConfiguration as sc
    except ImportError as exc:
        raise OSError("Install the system-policy extra for macOS PvD discovery") from exc
    store = sc.SCDynamicStoreCreate(None, "PyTAPS", None, None)
    if store is None:
        raise OSError("Cannot open the SystemConfiguration store")
    # Read the service associations and DNS policy in one transaction.
    data = sc.SCDynamicStoreCopyMultiple(store, None, [
        "State:/Network/Service/[^/]+/(IPv4|IPv6|DNS)$", "Setup:/Network/Service/[^/]+/(DNS|Interface)$",
        "State:/Network/Global/IPv[46]$",
    ])
    if data is None:
        raise OSError("Cannot read network services")
    return data


def darwin_domains(records):
    primary = {records.get(f"State:/Network/Global/IPv{version}", {}).get("PrimaryService")
               for version in (4, 6)}
    services = {}
    for key, record in records.items():
        match = re.fullmatch(r"(State|Setup):/Network/Service/([^/]+)/(DNS|IPv4|IPv6|Interface)", key)
        if match:
            origin, service, kind = match.groups()
            services.setdefault(service, {})[origin, kind] = record

    domains = []
    for service, config in sorted(services.items()):
        links = [config["State", family] for family in ("IPv4", "IPv6") if ("State", family) in config]
        dns = config.get(("State", "DNS"), {})
        if not links:
            if dns.get("SupplementalMatchDomains"):
                raise ValueError("Darwin split DNS service has no attached interface")
            continue
        interfaces = {link.get("InterfaceName") for link in links}
        if len(interfaces) != 1 or None in interfaces:
            raise ValueError("Unassociated Darwin service addresses")
        interface, = interfaces
        setup = config.get(("Setup", "DNS"), {})
        if "ServerAddresses" in setup:
            dns = {**dns, **setup}
        if not dns:
            continue
        routes = _routes(dns.get("SupplementalMatchDomains", ()))
        if not routes and service in primary:
            routes = (".",)
        addresses = tuple(sorted({str(ipaddress.ip_address(addr.split("%", 1)[0]))
                                  for link in links for addr in link.get("Addresses", ())}))
        signature = tuple((str(link.get("NetworkSignatureHash", link.get("NetworkSignature", ""))),
                           str(link.get("Router", ""))) for link in links)
        servers = ()
        if (dns.get("InterfaceName", interface) == interface
                and dns.get("ConfirmedServiceID", service) == service
                and not any(k in dns for k in ("Options", "ServerURL", "DNSProtocol", "ServiceIdentifier"))):
            servers = _plain(dns.get("ServerAddresses", ()), interface, int(dns.get("ServerPort", 53)))
        service_type = config.get(("Setup", "Interface"), {}).get("Type")
        role = {"VPN": "vpn", "IPSec": "vpn", "Ethernet": "link", "IEEE80211": "link"}.get(service_type)
        domains.append(Domain(interface, f"darwin:{service}", routes, servers,
                              int(dns.get("SearchOrder", 0)), addresses, repr(signature), role))
    return domains


def _property(record, key, signature):
    item = record[key]
    if item["type"] != signature:
        raise ValueError(f"Unexpected NetworkManager {key} signature")
    return item["data"]


def _active_profiles(objects):
    """Only join active connections to DNS rows by an explicit device and role."""
    profiles = {}
    nm = "org.freedesktop.NetworkManager"
    for path, obj in objects.items():
        active = obj.get(nm + ".Connection.Active")
        if not active or _property(active, "State", "u") != 2:
            continue
        for device in _property(active, "Devices", "ao"):
            props = objects[device][nm + ".Device"]
            interface = _property(props, "IpInterface", "s") or _property(props, "Interface", "s")
            key = interface, _property(active, "Vpn", "b")
            if key in profiles:
                raise ValueError("Ambiguous active network profiles")
            profiles[key] = _property(active, "Uuid", "s"), path
    return profiles


def _families(items):
    return {ipaddress.ip_address(s.address if isinstance(s, TLSResolver) else s[0]).version for s in items}


def nm_domains(config, links=None, *, profiles=None):
    """Keep the original DNS server-to-domain associations lost in resolve1.Link."""
    domains = {}
    for row in _property(config, "Configuration", "aa{sv}"):
        interface = _property(row, "interface", "s")
        vpn = _property(row, "vpn", "b") if "vpn" in row else False
        priority = _property(row, "priority", "i")
        routes = _routes(_property(row, "domains", "as")) if "domains" in row else ()
        if not routes and not vpn:
            routes = (".",)
        name = f"nm:{interface}:{'vpn' if vpn else 'link'}:{','.join(routes)}"
        signature = ""
        if profiles and (interface, vpn) in profiles:
            uuid, signature = profiles[interface, vpn]
            name += ":" + uuid
        servers = _plain(_property(row, "nameservers", "as"), interface)
        if links is not None:
            # Only use a server, port and encryption mode confirmed by resolved.
            link = links.get(interface)
            if not link or not set(routes).issubset({d or "." for d in link.domains}
                                                   | ({"."} if link.default_route else set())):
                servers = ()
            else:
                selected = []
                for address, _ in servers:
                    matches = [s for s in link.servers if
                               (s.address if isinstance(s, TLSResolver) else s[0]) == address]
                    if len(matches) != 1:
                        selected = []
                        break
                    selected.append(matches[0])
                servers = tuple(selected)
        role = ("vpn" if vpn else "link") if "vpn" in row else None
        domain = Domain(interface, name, routes, servers, priority, signature=signature, pvd_type=role)
        if name in domains:
            # NM publishes separate IPv4 and IPv6 records. Do not mix two
            # indistinguishable configurations for the same address family.
            previous = domains[name]

            if (previous.priority != priority or previous.pvd_type != role or not servers or not previous.servers
                    or _families(previous.servers) & _families(servers)):
                raise ValueError("Ambiguous NetworkManager DNS configuration")
            domain = replace(domain, servers=tuple(sorted(previous.servers + servers, key=str)))
        domains[name] = domain
    minimum = min((d.priority for d in domains.values()), default=0)
    return [d if minimum >= 0 or d.priority == minimum else replace(d, servers=())
            for d in domains.values()]


async def linux_domains(interfaces):
    bus = "org.freedesktop.DBus"
    names = await resolved._call("/org/freedesktop/DBus", bus, "ListNames", bus=bus)
    nm = "org.freedesktop.NetworkManager"
    config = None
    if nm in names:
        objects = await resolved._call("/org/freedesktop", "org.freedesktop.DBus.ObjectManager",
                                       "GetManagedObjects", bus=nm)
        config = objects["/org/freedesktop/NetworkManager/DnsManager"][nm + ".DnsManager"]
        profiles = _active_profiles(objects)
        mode = _property(config, "Mode", "s")
        if mode == "default" and resolved.BUS not in names:
            return nm_domains(config, profiles=profiles)
        if mode not in ("systemd-resolved", "default"):
            raise OSError("Unsupported NetworkManager DNS policy")
    if resolved.BUS not in names:
        raise OSError("No supported Linux DNS policy provider")
    links = {}
    for interface, policy in interfaces.items():
        if policy.get("isLoopback") or not policy.get("available"):
            continue
        try:
            links[interface] = await resolved.discover(interface, reserve_unsupported=True)
        except (OSError, asyncio.TimeoutError):
            # NM can still reserve this link's suffixes with no usable
            # servers. Without it, the missing link could own any name.
            if config is None:
                raise
    if config is not None:
        return nm_domains(config, links, profiles=profiles)
    # A merged link has no provenance for individual servers. Never infer
    # multiple provisioning domains by pairing list positions.
    return [Domain(interface, f"resolved:{interface}", _routes(link.domains + ((".",) if link.default_route else ())),
                   link.servers) for interface, link in links.items()]


class ProvisioningDomainPolicyProvider(NativeSystemPolicyProvider):
    """Asynchronous native provider, retaining split-DNS reservations across refreshes."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._reserved = set()
        self.last_discovery_error = None

    async def _discover(self, interfaces):
        if sys.platform == "darwin":
            return darwin_domains(await asyncio.to_thread(_darwin_store))
        if sys.platform == "linux":
            return await linux_domains(interfaces)
        raise OSError("No native provisioning domain provider on this platform")

    async def snapshot(self):
        base = super().snapshot()
        # A failed refresh must withdraw stale candidates, not leave the last
        # working VPN active or expose a bare interface to the OS resolver.
        interfaces = {key: {**policy, "nativePvDs": True, "views": {}} for key, policy in base.interfaces.items()}
        try:
            domains = await self._discover(base.interfaces)
            self._populate(interfaces, domains)
        except (OSError, asyncio.TimeoutError, ValueError, TypeError, KeyError, AttributeError) as error:
            self.last_discovery_error = error
            for policy in interfaces.values():
                policy["views"] = {}
        else:
            self.last_discovery_error = None
        return replace(base, source="native-pvds", interfaces=interfaces)

    def _populate(self, interfaces, domains):
        owners = {}
        for domain in domains:
            for suffix in domain.routes:
                previous = owners.get(suffix)
                if previous is None or domain.priority < previous[0]:
                    owners[suffix] = domain.priority, domain
                elif domain.priority == previous[0]:
                    owners[suffix] = domain.priority, None
        self._reserved.update(owners.keys() - {"."})
        for domain in domains:
            parent = interfaces.setdefault(domain.interface, {"available": False, "views": {}})
            inventory = {str(ip): entry for ip, entry in network_views.addresses(parent)
                         if not ip.is_link_local}
            sources = [inventory[ip] for ip in sorted(inventory)
                       if domain.addresses is None or ip in domain.addresses]
            routes = [suffix for suffix in domain.routes if owners[suffix][1] is domain]
            # A newly claimed child invalidates already resolved Endpoints and
            # attempts on the parent. A child resolver change alone does not.
            exclusions = sorted(
                suffix for suffix in self._reserved if suffix not in routes
                and any(root == "." or suffix.endswith("." + root) for root in routes)
            )
            identity = (domain.name, parent.get("index"), parent.get("networkId"), domain.signature)
            parent["views"][domain.name] = {
                "pvdId": domain.name, "addresses": sources,
                **({"pvdType": domain.pvd_type} if domain.pvd_type else {}),
                "networkId": hashlib.sha256(repr(identity).encode()).hexdigest(),
                "dnsServers": [_server(s) for s in domain.servers],
                "dnsDomains": routes, "dnsExclusions": exclusions,
                "available": bool(sources and domain.servers),
            }
