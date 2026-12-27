"""Network-scoped remote name resolution for candidate gathering (RFC 9623)."""
import asyncio
import ipaddress
import random
import socket
import sys
import time
from dataclasses import dataclass, replace
from itertools import groupby, islice
from typing import NamedTuple

import dns.asyncbackend
import dns.asyncresolver
import dns.exception
import dns.nameserver
import dns.resolver

from . import darwin_dns, dns_sd, mdns, nat64, network_views, resolved
from .dns_https import BoundDoH, HTTPSResolver
from .dns_tls import BoundDoT, TLSResolver, TLSStream
from .path_types import PvDType
from .svcb import BindingRecord, compatible_transports, parse_binding
from .transportProperties import PreferenceLevel
from .utility import constrained_bindings, has_path_constraints, path_satisfies_constraints


MAX_LOOKUPS = 8
MAX_CACHE_RECORDS = 64
LOOKUP_TIMEOUT = 5.0


@dataclass(frozen=True)
class View:
    interface: str | None
    network: str
    pvd: str | None
    servers: tuple | None
    epoch: tuple
    name: str | None = None


class SrvRecord(NamedTuple):
    priority: int
    weight: int
    port: int
    target: str


@dataclass(frozen=True)
class ServiceTarget:
    owner: str
    identity: str | None
    view: View
    source: str
    record: SrvRecord | BindingRecord
    rank: int
    protocols: tuple = ()
    discovered: mdns.Service | None = None

    def supports(self, protocol):
        return not self.protocols or protocol is None or protocol in self.protocols

    @property
    def fallback(self):
        return self.record.priority >= _FALLBACK


def _weighted_order(records):
    """RFC 2782: draw without replacement, including zero in each draw."""
    remaining = list(records)
    random.shuffle(remaining)
    remaining.sort(key=lambda rr: rr.weight != 0)
    total = sum(rr.weight for rr in remaining)
    while remaining:
        draw = random.randint(0, total)
        for index, rr in enumerate(remaining):
            draw -= rr.weight
            if draw <= 0:
                total -= rr.weight
                yield remaining.pop(index)
                break


def _servers(entries):
    if not isinstance(entries, (tuple, list)):
        raise ValueError("dnsServers must be a list of numeric DNS servers")
    values = []
    for entry in entries:
        if isinstance(entry, str):
            entry = {"address": entry}
        if not isinstance(entry, dict) or not isinstance(entry.get("address"), str):
            raise ValueError("Invalid DNS server endpoint")
        transport = entry.get("transport", "plain")
        allowed = {"address", "port", "transport"}
        if transport in ("tls", "https"):
            allowed.update(("serverName", "caFile"))
        if transport == "https":
            allowed.add("path")
        if transport not in ("plain", "tls", "https") or entry.keys() - allowed:
            raise ValueError("Unsupported DNS server settings")
        ip = ipaddress.ip_address(entry["address"])
        port = entry.get("port", {"plain": 53, "tls": 853, "https": 443}[transport])
        if ip.is_unspecified or ip.is_multicast or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Invalid DNS server endpoint")
        if transport == "https":
            values.append(HTTPSResolver(str(ip), port, entry.get("serverName"), entry.get("caFile"),
                                        entry.get("path", "/dns-query")))
        elif transport == "tls":
            values.append(TLSResolver(str(ip), port, entry.get("serverName"), entry.get("caFile")))
        elif port == 853:
            raise ValueError("Plain DNS is not permitted on port 853")
        else:
            values.append((str(ip), port))
    if len({type(server) for server in values}) > 1:
        raise ValueError("Cannot mix DNS transports within a resolver policy")
    return tuple(values)


def _policy_view(owner, local):
    ctx = owner.connection_context
    props = owner.transport_properties
    interface = (local.interface or ctx.get_interface_for_address(local.address)) if local else None
    policy = network_views.current(ctx, local) if local else {}
    name = local.network_view if local else None
    pvd = policy.get("pvdId")
    if policy.get("ra", {}).get("requiresSelection"):
        selected = any(network_views.pvd_key(policy, ep.network_view) == name
                       for ep in owner.local_endpoints)
        required = {network_views.pvd_key(policy, value) for level, value in props.get("pvd")
                    if level is PreferenceLevel.REQUIRE and not isinstance(value, PvDType)}
        if not selected and required != {pvd}:
            raise OSError("Select one advertised PvD or configure DNS routing policy")
    domain = ctx.pvd_policy.get(pvd, {})
    if (policy.get("available") is False or domain.get("available") is False
            or not path_satisfies_constraints(local, props, ctx)):
        raise OSError("DNS path does not satisfy the current network policy")
    strict = any(level in (PreferenceLevel.REQUIRE, PreferenceLevel.PROHIBIT)
                 for key in ("interface", "pvd") for level, _ in props.get(key))
    strict |= interface is not None and any(ep.interface == interface for ep in owner.local_endpoints)
    if "dnsServers" in policy or "dnsServers" in domain:
        servers = _servers(policy.get("dnsServers", domain.get("dnsServers")))
        if not servers or not interface:
            raise OSError("No usable scoped DNS server")
        if "dnsServers" in policy:
            inherited = _servers(domain.get("dnsServers", []))
            if (inherited and isinstance(inherited[0], TLSResolver)
                    and type(inherited[0]) is not type(servers[0])):
                raise OSError("Interface cannot downgrade the PvD's encrypted DNS policy")
    elif name is not None:
        raise OSError("A network view requires explicit scoped DNS servers")
    else:
        servers = None
    network = policy.get("networkId") or ctx.get_network_id(interface)
    return View(interface, network, pvd, servers, ctx.dns_view_epoch(interface, pvd, name), name), strict


async def resolver_view(owner, local, host):
    if host and host != nat64.DISCOVERY_NAME and not network_views.accepts(owner.connection_context, local, host):
        raise OSError("DNS name belongs to another network view")
    view, strict = _policy_view(owner, local)
    if view.servers is not None or not strict:
        return view
    provider = {"linux": resolved, "darwin": darwin_dns}.get(sys.platform)
    if provider is None or not view.interface:
        raise OSError("No scoped DNS server for required path; system DNS is not permitted")
    ctx = owner.connection_context
    try:
        link = await provider.discover(view.interface)
    except OSError:
        ctx.observe_link_dns(view.interface, None)
        raise
    if _policy_view(owner, local) != (view, strict):
        raise OSError("DNS network attachment changed during discovery")
    ctx.observe_link_dns(view.interface, link)
    return replace(view, servers=link.servers_for(host), epoch=ctx.dns_view_epoch(view.interface, view.pvd))


class _Socket(dns.asyncbackend.Socket):
    """dnspython async socket backed by a connected, interface-bound fd."""

    def __init__(self, sock, loop):
        super().__init__(sock.family, sock.type)
        self.sock, self.loop = sock, loop

    async def close(self):
        self.sock.close()

    async def getpeername(self):
        return self.sock.getpeername()

    async def recv(self, size, timeout):
        return await asyncio.wait_for(self.loop.sock_recv(self.sock, size), timeout)

    async def recvfrom(self, size, timeout):
        return await self.recv(size, timeout), self.sock.getpeername()

    async def sendall(self, data, timeout):
        await asyncio.wait_for(self.loop.sock_sendall(self.sock, data), timeout)

    async def sendto(self, data, destination, timeout):
        await self.sendall(data, timeout)
        return len(data)


class _BoundDNS(dns.asyncbackend.Backend):
    """Bind before the first packet, including TCP retries of truncated UDP."""

    def __init__(self, interface, check_view, *, tls=False, attachment=None, dns_sources=None):
        self.interface = interface
        self.attachment = attachment
        self.dns_sources = dns_sources
        self.check_view = check_view
        self.tls = tls

    sleep = staticmethod(asyncio.sleep)

    def datagram_connection_required(self):
        return True

    async def make_socket(self, af, socktype, proto=0, source=None, destination=None,
                          timeout=None, ssl_context=None, server_hostname=None):
        if self.tls and (socktype != socket.SOCK_STREAM or not ssl_context or not server_hostname):
            raise OSError("Strict DNS over TLS requires an authenticated stream")
        await self.check_view()
        loop = asyncio.get_running_loop()
        sock = socket.socket(af, socktype, proto)
        try:
            sock.setblocking(False)
            if self.attachment:
                network_views.bind_socket(sock, self.attachment)
            elif sys.platform == "linux":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.interface.encode() + b"\0")
            elif sys.platform == "darwin":
                level, opt = ((socket.IPPROTO_IP, 25) if af == socket.AF_INET else
                              (socket.IPPROTO_IPV6, 125))  # XNU IP_BOUND_IF / IPV6_BOUND_IF
                sock.setsockopt(level, opt, socket.if_nametoindex(self.interface))
            else:
                raise OSError("Interface-bound DNS is not supported on this platform")
            if self.dns_sources is not None:
                address, port = destination[:2]
                ip = ipaddress.ip_address(address)
                if ip.version not in self.dns_sources:
                    raise OSError("No address for this DNS server in the selected PvD")
                sock.bind((self.dns_sources[ip.version], 0))
                if ip.version == 6 and ip.is_link_local:
                    destination = (address.partition("%")[0], port, 0, socket.if_nametoindex(self.interface))
            elif source:
                sock.bind(source)
            await asyncio.wait_for(loop.sock_connect(sock, destination), timeout)
            await self.check_view()
            if not self.tls:
                return _Socket(sock, loop)
            reader, writer = await asyncio.open_connection(
                sock=sock, ssl=ssl_context, server_hostname=server_hostname,
                ssl_handshake_timeout=timeout,
            )
        except BaseException:
            sock.close()
            raise
        stream = TLSStream(af, reader, writer)
        try:
            await self.check_view()
            return stream
        except BaseException:
            await stream.close()
            raise


async def _check_view(owner, local, host, view):
    if view != await resolver_view(owner, local, host):
        raise OSError("DNS network attachment changed during resolution")


async def _query(owner, local, host, view, rdtype, *, protocol=None):
    ctx = owner.connection_context
    family = {"A": socket.AF_INET, "AAAA": socket.AF_INET6}.get(rdtype, rdtype)
    key = (view, host.lower(), protocol, family)
    cached = ctx.get_cached_resolution(key)
    if cached is not None:
        return cached, "cache"

    async def check_view():
        await _check_view(owner, local, host, view)

    start = owner.loop.time()
    try:
        resolver = dns.asyncresolver.Resolver(configure=view.servers is None)
        backend = None
        if view.servers is not None:
            tls = isinstance(view.servers[0], TLSResolver)
            if isinstance(view.servers[0], HTTPSResolver):
                resolver.nameservers = [BoundDoH(server) for server in view.servers]
            elif tls:
                resolver.nameservers = [BoundDoT(server) for server in view.servers]
            else:
                resolver.nameservers = [dns.nameserver.Do53Nameserver(addr, port) for addr, port in view.servers]
            policy = network_views.current(ctx, local) if view.name else {}
            sources = None
            if "ra" in policy:
                # The resolver's IP family need not match the application path.
                sources = {}
                for ip, _ in network_views.addresses(policy):
                    sources.setdefault(ip.version, str(ip))
                    if str(ip) == local.address:
                        sources[ip.version] = local.address
            backend = _BoundDNS(view.interface, check_view, tls=tls,
                                attachment=local._attachment if local else None,
                                dns_sources=sources)
        answer = await resolver.resolve(host, rdtype, search=False, lifetime=3, backend=backend)
    except (dns.exception.DNSException, OSError) as error:
        ctx.record_resolution(key, [], duration=owner.loop.time() - start, error=error)
        raise
    await check_view()
    if rdtype == "SRV":
        rows = [SrvRecord(rr.priority, rr.weight, rr.port, str(rr.target)) for rr in answer]
    elif rdtype in ("SVCB", "HTTPS"):
        rows = [parse_binding(rr, answer.canonical_name) for rr in answer]
    else:
        rows = [(family, item.address) for item in answer]
    # Never cache a truncated RRset: a later Resolve or weighted draw needs
    # the complete answer. Oversized responses are usable for this call only.
    ttl = answer.chaining_result.minimum_ttl if len(rows) <= MAX_CACHE_RECORDS else 0
    ctx.record_resolution(key, rows, ttl=ttl, duration=owner.loop.time() - start)
    return rows, "dns"


def service_scope(owner, branch):
    """Sibling addresses on one attachment share one randomized service order."""
    endpoint = branch.remote_endpoint
    if endpoint.dns_sd:
        dns_sd.check_query(endpoint)
        return endpoint.dns_sd, endpoint.host_name, branch.local_endpoint.interface, branch.local_endpoint._attachment
    if endpoint.binding:
        name, _, _ = endpoint.binding.owner(endpoint)
        if branch.protocol not in endpoint.binding.offers(owner.security_parameters, endpoint):
            raise ValueError(f"No compatible service binding for {branch.protocol}")
    else:
        name, _ = endpoint.srv_owner(branch.protocol)
    return name.lower(), endpoint.binding, endpoint.protocol, _policy_view(owner, branch.local_endpoint)


async def _derived_view(owner, local, host, initial):
    view = await resolver_view(owner, local, host)
    if (view.name != initial.name or view.network != initial.network or view.epoch != initial.epoch
            or view.interface != initial.interface or view.pvd != initial.pvd
            or (initial.servers is not None and view.servers is None)):
        raise OSError("DNS network attachment changed during service discovery")
    return view


_MAX_ALIASES = 8
_FALLBACK = 65536  # After every possible 16-bit SvcPriority.


def _tier_sizes(groups, limit, stats):
    """Reserve one slot per priority, then fill in preference order."""
    if limit is None:
        return list(map(len, groups))
    remaining = max(0, limit - len(groups))
    sizes = []
    for group in groups[:limit]:
        count = min(len(group), 1 + remaining)
        remaining -= count - 1
        sizes.append(count)
    if stats is not None:
        stats["targetsDiscarded"] += sum(map(len, groups)) - sum(sizes)
    return sizes


async def _binding_tiers(owner, local, endpoint, limit, stats):
    binding = endpoint.binding
    name, identity, port = binding.owner(endpoint)
    offers = binding.offers(owner.security_parameters, endpoint)
    initial = await resolver_view(owner, local, name)
    current, view = name, initial
    visited = set()
    source = "cache"
    records = []
    while True:
        visited.add(current.lower())
        try:
            rows, origin = await _query(owner, local, current, view, binding.rdtype)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            source = "dns"
            break
        except dns.exception.DNSException as error:
            # A refusal or timeout is not evidence that the binding is absent.
            raise socket.gaierror(f"Cannot resolve {binding.rdtype} service {current}") from error
        if origin == "dns":
            source = "dns"
        aliases = [rr.target for rr in rows if rr.priority == 0]
        if not aliases:
            records = rows
            break
        alias = random.choice(aliases)
        if alias == "." or alias.lower() in visited or len(visited) > _MAX_ALIASES:
            current = name
            break
        current = alias
        view = await _derived_view(owner, local, current, initial)

    await _check_view(owner, local, name, initial)
    groups = []
    random.shuffle(records)
    for _, group in groupby(sorted(records, key=lambda rr: rr.priority), key=lambda rr: rr.priority):
        tier = []
        for rr in group:
            protocols = compatible_transports(rr, binding, offers)
            if protocols:
                record = rr._replace(port=rr.port or port)
                tier.append((record, protocols))
        if tier:
            groups.append(tier)

    # RFC 9460 Section 3: try the last alias at the authority port, then
    # ordinary authenticated establishment at the original authority.
    fallbacks = [identity + "."]
    if current != name and current.lower() != fallbacks[0].lower():
        fallbacks.insert(0, current)
    for priority, host in enumerate(fallbacks, _FALLBACK):
        record = BindingRecord(priority, host, port)
        groups.append([(record, tuple(offers))])
    return [[ServiceTarget(name, identity, initial, source, rr, rank, protocols)
             for rank, (rr, protocols) in enumerate(group[:size])]
            for group, size in zip(groups, _tier_sizes(groups, limit, stats))]


async def service_tiers(owner, local, endpoint, protocol, *, limit=None, stats=None):
    if endpoint.dns_sd:
        services = await dns_sd.discover(owner, endpoint, local)
        # SRV priority is relative to an instance, not to the other PTRs.
        size, = _tier_sizes([services], limit, stats)
        ctx = owner.connection_context
        pvd = network_views.current(ctx, local).get("pvdId")
        return [[ServiceTarget(
            item.service_type, endpoint.host_name,
            View(item.interface, item.network_id, pvd, None, item.epoch, item.network_view), "mdns",
            SrvRecord(0, 0, item.port, item.target), rank, discovered=item,
        ) for rank, item in enumerate(services[:size])]]
    if endpoint.binding:
        return await _binding_tiers(owner, local, endpoint, limit, stats)
    name, identity = endpoint.srv_owner(protocol)
    view = await resolver_view(owner, local, name)
    try:
        records, source = await _query(owner, local, name, view, "SRV", protocol=protocol)
    except dns.exception.DNSException as error:
        raise socket.gaierror(f"Cannot resolve SRV service {name}") from error
    # Cache the RRset, never a particular client's lottery or a target IP.
    usable = [rr for rr in records if rr.target != "." and rr.port]
    if not usable:
        raise socket.gaierror(f"SRV service {name} is unavailable")
    groups = [list(group) for _, group in groupby(sorted(usable), key=lambda rr: rr.priority)]
    # Draw from the whole tier, not just its first N records.
    return [[ServiceTarget(name, identity, view, source, rr, index)
             for index, rr in enumerate(islice(_weighted_order(group), size))]
            for group, size in zip(groups, _tier_sizes(groups, limit, stats))]


async def translate(owner, local, *, literal=None, host=None, protocol=None, view=None, limit=None):
    """Use only the original attachment's DNS view, including for Pref64."""
    if not nat64.enabled(owner, local):
        raise OSError("NAT64 requires an IPv6-only path")
    name = nat64.DISCOVERY_NAME
    discovery = await resolver_view(owner, local, name)
    if not discovery.servers or (view is not None and discovery != view):
        raise OSError("No matching scoped DNS view for NAT64 discovery")
    try:
        if literal is None:
            await _check_view(owner, local, host, view)
            rows, _ = await _query(owner, local, host, view, "A", protocol=protocol)
        else:
            rows = [(socket.AF_INET, literal)]
        await _check_view(owner, local, name, discovery)
        markers, _ = await _query(owner, local, name, discovery, "AAAA")
    except dns.exception.DNSException as error:
        raise socket.gaierror("NAT64 discovery failed") from error
    await _check_view(owner, local, name, discovery)
    if host:
        await _check_view(owner, local, host, view)
    addresses = list(islice(nat64.synthesize(nat64.prefixes(markers), rows), limit))
    if not addresses:
        raise socket.gaierror("No usable NAT64 prefix or address")
    return addresses, "nat64", discovery


def mark_translation(owner, endpoint, view, lookup_name):
    # A resolved address is meaningful only on the attachment that supplied
    # this prefix. TTL zero permits the current operation, not a cache entry.
    key = (view, nat64.DISCOVERY_NAME, None, socket.AF_INET6)
    entry = owner.connection_context.resolution_cache.get(key)
    endpoint._nat64 = (view, lookup_name, entry["deadline"] if entry else None)
    endpoint.with_interface(view.interface)


async def check_translation(owner, local, endpoint):
    view, name, deadline = endpoint._nat64
    if not nat64.enabled(owner, local) or (deadline is not None and time.monotonic() >= deadline):
        raise OSError("NAT64 path or prefix expired")
    await _check_view(owner, local, nat64.DISCOVERY_NAME, view)
    if name != nat64.DISCOVERY_NAME:
        await _check_view(owner, local, name, view)


async def lookup(owner, local, host, port, protocol, family=socket.AF_UNSPEC, *, service=None):
    ctx = owner.connection_context
    if service and service.discovered:
        # Never pass a multicast target name to a unicast resolver.
        rows = [(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)
                for ip in service.discovered.addresses]
        return [(af, ip) for af, ip in rows if family in (af, socket.AF_UNSPEC)], "mdns", service.view
    if service is not None:
        await _check_view(owner, local, service.owner, service.view)
        view = await _derived_view(owner, local, host, service.view)
    else:
        view = await resolver_view(owner, local, host)

    if view.servers is None:
        key = (view, host.lower(), protocol, family)
        start = owner.loop.time()
        try:
            infos = await owner.loop.getaddrinfo(
                host, port, family=family, type=socket.SOCK_DGRAM if protocol in ("udp", "quic") else socket.SOCK_STREAM,
            )
        except OSError as error:
            ctx.record_resolution(key, [], duration=owner.loop.time() - start, error=error)
            raise
        await _check_view(owner, local, host, view)
        # getaddrinfo includes OS hosts/search policy, but exposes no TTL.
        rows = list(dict.fromkeys((f, sa[0]) for f, _, _, _, sa in infos if f in (socket.AF_INET, socket.AF_INET6)))
        ctx.record_resolution(key, rows, duration=owner.loop.time() - start)
        return rows, "dns", view

    ipv6_only = family != socket.AF_INET and nat64.enabled(owner, local)
    if ipv6_only:
        family = socket.AF_INET6
    families = (socket.AF_INET6, socket.AF_INET) if family == socket.AF_UNSPEC else (family,)
    results = await asyncio.gather(*(
        _query(owner, local, host, view, "A" if af == socket.AF_INET else "AAAA", protocol=protocol)
        for af in families
    ), return_exceptions=True)
    await _check_view(owner, local, host, view)
    addresses = []
    source = "cache"
    for af, result in zip(families, results):
        if isinstance(result, dns.resolver.NoAnswer) and service and isinstance(service.record, BindingRecord):
            # Hints are not address records. Use only on NODATA for this
            # family, never after a policy failure or as an address cache.
            addresses.extend((af, ip) for ip in service.record.hints if (":" in ip) == (af == socket.AF_INET6))
        if isinstance(result, (dns.exception.DNSException, OSError)):
            source = "dns"
            continue
        if isinstance(result, BaseException):
            raise result
        rows, origin = result
        addresses.extend(rows)
        if origin != "cache":
            source = origin
    if not addresses:
        if ipv6_only and isinstance(results[0], dns.resolver.NoAnswer):
            return await translate(owner, local, host=host, protocol=protocol, view=view, limit=MAX_CACHE_RECORDS)
        raise socket.gaierror(f"No address from DNS view on {view.interface}") from results[0]
    return addresses, source, view


def ipv6_only_bindings(owner, endpoint):
    """Keep an interface-only bind on the policy inventory used for Pref64."""
    if not endpoint or endpoint.address or not endpoint.interface:
        return None
    if endpoint.interface not in owner.connection_context.interface_policy:
        return None
    paths = constrained_bindings(endpoint, owner.transport_properties, owner.connection_context)
    if any(nat64.enabled(owner, path) for path in paths):
        return paths
    return None


def _eligible_paths(owner, locals_):
    paths = locals_ or owner.connection_context.get_system_local_endpoints() or [None]
    if network_views.active(owner.connection_context) or any(ep and ep.network_view for ep in paths):
        paths = [ep for path in locals_ or [None] for ep in constrained_bindings(
            path, owner.transport_properties, owner.connection_context)]
    elif has_path_constraints(owner.transport_properties):
        paths = [ep for path in paths for ep in constrained_bindings(
            path, owner.transport_properties, owner.connection_context)]
    elif locals_:
        paths = [ep for path in paths for ep in (ipv6_only_bindings(owner, path) or [path])]
    if not paths:
        raise OSError("No eligible path for DNS")
    return paths


async def service_addresses(owner, path, endpoint, protocol, family=socket.AF_UNSPEC):
    """Enumerate all targets for Resolve and diagnostics, tolerating a missing target."""
    tiers = await service_tiers(owner, path, endpoint, protocol)
    targets = [target for tier in tiers for target in tier if target.supports(protocol)]
    # Resolve exposes the advertised choices. Only look up the unadvertised
    # fallback addresses if there were no usable advertised endpoints.
    for _, group in groupby(targets, key=lambda t: t.record.priority if t.fallback else None):
        results = []
        # Resolve enumerates every advertised target, but an unspecified
        # family can start two simultaneous wire queries per target.
        width = MAX_LOOKUPS // 2 if family == socket.AF_UNSPEC else MAX_LOOKUPS
        while batch := list(islice(group, max(1, width))):
            answers = await asyncio.gather(*(
                asyncio.wait_for(lookup(owner, path, target.record.target, target.record.port, protocol,
                                        family, service=target), LOOKUP_TIMEOUT)
                for target in batch
            ), return_exceptions=True)
            await _check_view(owner, path, batch[0].owner, batch[0].view)
            for target, answer in zip(batch, answers):
                if isinstance(answer, (OSError, asyncio.TimeoutError)):
                    continue
                if isinstance(answer, BaseException):
                    raise answer
                if answer[0]:
                    results.append((target, answer))
        if results:
            return results
    raise socket.gaierror(f"No addresses for service {tiers[0][0].owner}")


async def service_endpoints(owner, endpoint):
    if endpoint.dns_sd:
        resolved = []
        for item in await dns_sd.discover(owner, endpoint):
            for address in item.addresses:
                concrete = endpoint.clone().with_interface(item.interface).with_address(address)
                concrete.with_port(item.port)
                concrete.network_view = item.network_view
                concrete._attachment = item._attachment
                concrete.discovered_service = item
                resolved.append(concrete)
        return resolved
    endpoints = {}
    error = None
    for path in _eligible_paths(owner, owner.local_endpoints):
        if not network_views.matches(endpoint, path):
            continue
        try:
            answers = await service_addresses(owner, path, endpoint, endpoint.protocol)
        except OSError as exc:
            if not network_views.active(owner.connection_context):
                raise
            error = exc
            continue
        for target, (rows, source, view) in answers:
            for _, address in rows:
                if path and path.network_view and (":" in address) != (":" in path.address):
                    continue
                if not network_views.permits_destination(owner.connection_context, path, address):
                    continue
                for protocol in target.protocols or (endpoint.protocol,):
                    concrete = endpoint.clone().with_hostname(target.identity).with_address(address)
                    network_views.pin(concrete, path)
                    concrete.with_port(target.record.port)
                    concrete.protocol = protocol
                    if source == "nat64":
                        mark_translation(owner, concrete, view, target.record.target)
                    endpoints.setdefault((address, concrete.port, protocol, concrete.interface, concrete.network_view),
                                         concrete)
    if not endpoints:
        raise error or socket.gaierror("No eligible path for service")
    return list(endpoints.values())


async def scoped_endpoints(owner, endpoint):
    """Keep split DNS answers and synthesized IPs on their originating attachments."""
    literal = endpoint.effective_address()
    scoped = network_views.active(owner.connection_context) or endpoint.network_view is not None
    if (endpoint.dns_sd or endpoint.has_multicast_address or endpoint._nat64
            or (not scoped and literal and ":" in literal)
            or not (literal or endpoint.host_name)):
        return None
    if not scoped and not any(nat64.enabled(owner, ep) for ep in owner.connection_context.get_system_local_endpoints()):
        return None
    paths = _eligible_paths(owner, owner.local_endpoints)
    if not scoped and not any(nat64.enabled(owner, ep) for ep in paths):
        return None
    result = {}
    error = None
    for path in paths:
        if not network_views.matches(endpoint, path):
            continue
        try:
            if not literal:
                family = socket.AF_UNSPEC
                if path and path.network_view:
                    family = socket.AF_INET6 if ":" in path.address else socket.AF_INET
                rows, source, view = await lookup(owner, path, endpoint.host_name,
                                                  endpoint.effective_port(endpoint.protocol) or 0, endpoint.protocol,
                                                  family)
            elif ":" not in literal and nat64.enabled(owner, path):
                rows, source, view = await translate(owner, path, literal=literal)
            else:
                rows, source = [(None, literal)], "configured"
        except OSError as exc:
            error = exc
            continue
        for _, address in rows:
            if path and path.network_view and (":" in address) != (":" in path.address):
                continue
            if not network_views.permits_destination(owner.connection_context, path, address):
                continue
            concrete = endpoint.clone().with_address(address)
            network_views.pin(concrete, path)
            concrete.port = endpoint.effective_port(endpoint.protocol)
            if source == "nat64":
                concrete.host_name = endpoint.host_name or literal
                mark_translation(owner, concrete, view, nat64.DISCOVERY_NAME if literal else endpoint.host_name)
            result[concrete.interface, concrete.network_view, address] = concrete
    if not result:
        raise error or socket.gaierror("No eligible scoped path")
    return list(result.values())


async def endpoint_addresses(owner, host, port, protocol, locals_, *, common=False):
    """Resolve on eligible attachments only, never add a default fallback path."""
    addresses = []
    for path in _eligible_paths(owner, locals_):
        rows, _, _ = await lookup(owner, path, host, port, protocol)
        if common and addresses and set(addresses) != {address for _, address in rows}:
            raise OSError("Listener peer constraint differs between DNS views")
        addresses.extend(address for _, address in rows)
    return list(dict.fromkeys(addresses))
