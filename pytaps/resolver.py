"""Network-scoped remote name resolution for candidate gathering (RFC 9623)."""
import asyncio
import ipaddress
import socket
import sys
from dataclasses import dataclass, replace

import dns.asyncbackend
import dns.asyncresolver
import dns.exception
import dns.nameserver
import dns.resolver

from . import resolved
from .transportProperties import PreferenceLevel
from .utility import constrained_bindings, has_path_constraints, path_satisfies_constraints


@dataclass(frozen=True)
class View:
    interface: str | None
    network: str
    pvd: str | None
    servers: tuple | None
    epoch: tuple


def _servers(entries):
    if not isinstance(entries, (tuple, list)):
        raise ValueError("dnsServers must be a list of numeric DNS servers")
    values = []
    for entry in entries:
        if isinstance(entry, str):
            address, port = entry, 53
        elif isinstance(entry, dict) and isinstance(entry.get("address"), str):
            address, port = entry["address"], entry.get("port", 53)
        else:
            raise ValueError("Invalid DNS server endpoint")
        ip = ipaddress.ip_address(address)
        if ip.is_unspecified or ip.is_multicast or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Invalid DNS server endpoint")
        values.append((str(ip), port))
    return tuple(values)


def _policy_view(owner, local):
    ctx = owner.connection_context
    props = owner.transport_properties
    interface = (local.interface or ctx.get_interface_for_address(local.address)) if local else None
    policy = ctx.interface_policy.get(interface, {})
    pvd = policy.get("pvdId")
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
    else:
        servers = None
    return View(interface, ctx.get_network_id(interface), pvd, servers, ctx.dns_view_epoch(interface, pvd)), strict


async def resolver_view(owner, local, host):
    view, strict = _policy_view(owner, local)
    if view.servers is not None or not strict:
        return view
    if sys.platform != "linux" or not view.interface:
        raise OSError("No scoped DNS server for required path; system DNS is not permitted")
    ctx = owner.connection_context
    try:
        link = await resolved.discover(view.interface)
    except OSError:
        ctx.observe_link_dns(view.interface, None)
        raise
    if _policy_view(owner, local) != (view, strict):
        raise OSError("DNS network attachment changed during discovery")
    ctx.observe_link_dns(view.interface, link)
    if not link.permits(host):
        raise OSError("Name is outside the selected link's DNS routing domains")
    return replace(view, servers=link.servers, epoch=ctx.dns_view_epoch(view.interface, view.pvd))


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

    def __init__(self, interface, check_view):
        self.interface = interface
        self.check_view = check_view

    sleep = staticmethod(asyncio.sleep)

    def datagram_connection_required(self):
        return True

    async def make_socket(self, af, socktype, proto=0, source=None, destination=None,
                          timeout=None, ssl_context=None, server_hostname=None):
        await self.check_view()
        loop = asyncio.get_running_loop()
        sock = socket.socket(af, socktype, proto)
        try:
            sock.setblocking(False)
            if sys.platform == "linux":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.interface.encode() + b"\0")
            elif sys.platform == "darwin":
                level, opt = ((socket.IPPROTO_IP, 25) if af == socket.AF_INET else
                              (socket.IPPROTO_IPV6, 125))  # XNU IP_BOUND_IF / IPV6_BOUND_IF
                sock.setsockopt(level, opt, socket.if_nametoindex(self.interface))
            else:
                raise OSError("Interface-bound DNS is not supported on this platform")
            if source:
                sock.bind(source)
            await asyncio.wait_for(loop.sock_connect(sock, destination), timeout)
            await self.check_view()
            return _Socket(sock, loop)
        except BaseException:
            sock.close()
            raise


async def lookup(owner, local, host, port, protocol, family=socket.AF_UNSPEC):
    ctx = owner.connection_context
    view = await resolver_view(owner, local, host)

    async def check_view():
        if view != await resolver_view(owner, local, host):
            raise OSError("DNS network attachment changed during resolution")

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
        await check_view()
        # getaddrinfo includes OS hosts/search policy, but exposes no TTL.
        rows = list(dict.fromkeys((f, sa[0]) for f, _, _, _, sa in infos if f in (socket.AF_INET, socket.AF_INET6)))
        ctx.record_resolution(key, rows, duration=owner.loop.time() - start)
        return rows, "dns", view

    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [dns.nameserver.Do53Nameserver(addr, portnum) for addr, portnum in view.servers]
    backend = _BoundDNS(view.interface, check_view)

    async def query(af):
        key = (view, host.lower(), protocol, af)
        cached = ctx.get_cached_resolution(key)
        if cached is not None:
            return cached, "cache"
        start = owner.loop.time()
        try:
            answer = await resolver.resolve(host, "A" if af == socket.AF_INET else "AAAA",
                                            search=False, lifetime=3, backend=backend)
        except (dns.exception.DNSException, OSError) as error:
            ctx.record_resolution(key, [], duration=owner.loop.time() - start, error=error)
            raise
        await check_view()
        addresses = [(af, item.address) for item in answer]
        ctx.record_resolution(key, addresses, ttl=answer.chaining_result.minimum_ttl, duration=owner.loop.time() - start)
        return addresses, "dns"

    families = (socket.AF_INET6, socket.AF_INET) if family == socket.AF_UNSPEC else (family,)
    results = await asyncio.gather(*(query(af) for af in families), return_exceptions=True)
    await check_view()
    addresses = []
    source = "cache"
    for result in results:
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
        raise socket.gaierror(f"No address from DNS view on {view.interface}") from results[0]
    return addresses, source, view


async def endpoint_addresses(owner, host, port, protocol, locals_, *, common=False):
    """Resolve on eligible attachments only, never add a default fallback path."""
    paths = locals_ or owner.connection_context.get_system_local_endpoints() or [None]
    if has_path_constraints(owner.transport_properties):
        paths = [ep for path in paths for ep in constrained_bindings(
            path, owner.transport_properties, owner.connection_context)]
    if not paths:
        raise OSError("No eligible path for DNS")
    addresses = []
    for path in paths:
        rows, _, _ = await lookup(owner, path, host, port, protocol)
        if common and addresses and set(addresses) != {address for _, address in rows}:
            raise OSError("Listener peer constraint differs between DNS views")
        addresses.extend(address for _, address in rows)
    return list(dict.fromkeys(addresses))
