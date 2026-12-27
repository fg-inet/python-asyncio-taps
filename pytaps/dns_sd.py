"""Local DNS-SD discovery. No system or unicast resolver fallback."""
import asyncio
import ipaddress
import socket
from contextlib import aclosing

from . import mdns, network_views
from .transportProperties import PreferenceLevel
from .utility import _path_inventory, _source_owner, constrained_bindings


DISCOVERY_TIMEOUT = 1.5
COLLECT_TIME = 0.2


def _permitted(policy):
    if policy.get("available") is False or policy.get("mdns", True) is not True:
        return False
    # Opting into encrypted DNS (or disabling DNS) is not consent to
    # disclose service names in cleartext multicast on that attachment.
    if "dnsServers" in policy and "mdns" not in policy:
        servers = policy["dnsServers"]
        return bool(servers) and all(isinstance(s, str) or
                                     isinstance(s, dict) and s.get("transport", "plain") == "plain"
                                     for s in servers)
    return True


def paths(owner, endpoint):
    """Only enumerate explicitly scoped or policy-enabled links."""
    ctx = owner.connection_context
    props = owner.transport_properties
    inventory = _path_inventory(ctx)
    required = any(level is PreferenceLevel.REQUIRE
                   for key in ("interface", "pvd") for level, _ in props.get(key))
    result = {}
    for source in owner.local_endpoints or [None]:
        for path in constrained_bindings(source, props, ctx):
            if not path.address or path.is_multicast:
                continue
            address = ipaddress.ip_address(path.address)
            if address.is_unspecified or address.is_multicast:
                continue
            if path.network_view:
                if (not network_views.matches(endpoint, path)
                        or inventory[path.interface].get("mdns") is False):
                    continue
                interface = path.interface
                policy = network_views.current(ctx, path)
            else:
                if endpoint.network_view:
                    continue
                interface, policy, _ = _source_owner(address, inventory)
            if (not interface or path.interface not in (interface, None)
                    or endpoint.interface not in (interface, None)):
                continue
            domain = ctx.pvd_policy.get(policy.get("pvdId"), {})
            if not _permitted(policy) or not _permitted(domain):
                continue
            if path.network_view and not (policy.get("mdns") or domain.get("mdns")):
                continue
            if not (required or endpoint.interface or (source and source.interface)
                    or policy.get("mdns") or domain.get("mdns")):
                continue
            result[path._identifiers()] = path.clone().with_interface(interface)
    # mDNS packets carry a device index but no PvD identifier. Do not
    # duplicate an indistinguishable answer into competing view caches.
    scopes = {}
    for path in result.values():
        scopes.setdefault(path.interface, set()).add(path._attachment)
    return [path for path in result.values() if len(scopes[path.interface]) == 1]


def _attachment(ctx, local):
    interface, scope = local.interface, local._attachment
    if scope is not None:
        return interface, scope.network, scope.epoch, scope
    pvd = ctx.interface_policy.get(interface, {}).get("pvdId")
    return interface, ctx.get_network_id(interface), ctx.dns_view_epoch(interface, pvd), None


def _current(owner, endpoint, service, local=None):
    if service.expires_at <= owner.loop.time():
        return False
    expected = service.interface, service.network_id, service.epoch, service._attachment
    return any(_attachment(owner.connection_context, path) == expected
               and (local is None or path.address == local.address)
               for path in paths(owner, endpoint))


def validate(owner, local, endpoint, service):
    if (local is None or service.interface != local.interface
            or service._attachment != local._attachment or not _current(owner, endpoint, service, local)):
        raise OSError("DNS-SD service expired or network attachment changed")
    if endpoint.discovered_service and (
        endpoint.address not in service.addresses or endpoint.port != service.port
        or endpoint.interface != service.interface or endpoint.is_multicast
    ):
        raise ValueError("Resolved DNS-SD endpoint no longer matches the service")


def check_query(endpoint):
    if (not endpoint.dns_sd or not endpoint.dns_sd.supports(endpoint.protocol)
            or endpoint.port is not None or endpoint.effective_address() is not None):
        raise ValueError("Expected DNS-SD service without fixed address, port or conflicting protocol")


class _Link:
    """One cache per attachment, shared by both multicast families."""

    def __init__(self, owner, query, key, wake):
        interface, network, epoch, scope, sources = key
        self.records = mdns.Records(query, interface, network, epoch, scope)
        self.channels = {}
        self.pending = set()
        self.repeat = 1
        self.next_query = 0
        self.last_poll = 0

        def receive(packet):
            if self.records.apply(packet, owner.loop.time()):
                wake.set()

        try:
            for address in sources:
                kind = mdns.AAAA if ":" in address else mdns.A
                try:
                    self.channels[kind] = mdns.Channel(interface, address, receive, attachment=scope)
                except OSError:
                    continue
        except BaseException:
            self.close()
            raise

    def close(self):
        for channel in self.channels.values():
            channel.close()
        self.channels.clear()

    def poll(self, now):
        self.records.expire(now)
        questions = dict.fromkeys(self.records.questions(self.channels))
        if now >= self.next_query:
            self.pending.clear()
            self.next_query = now + self.repeat
            self.repeat = min(self.repeat * 2, 60)
        due = {q: None for q in questions if q not in self.pending}
        self.pending = set(questions)
        deadline = self.next_query
        for (name, kind, _), (seen, end) in self.records.entries.items():
            refresh = seen + (end - seen) * 0.8
            if self.last_poll < refresh <= now:
                due[name, kind] = None
            deadline = min(deadline, refresh if refresh > now else end)
        self.last_poll = now
        for packet in mdns.question_packets(due):
            for kind, channel in list(self.channels.items()):
                try:
                    channel.send(packet)
                except OSError:
                    channel.close()
                    del self.channels[kind]
        return self.records.services(self.channels), deadline


async def _snapshots(owner, endpoint, *, local=None, live=False):
    from .resolver import MAX_LOOKUPS

    check_query(endpoint)
    ctx = owner.connection_context
    links = {}
    wake = asyncio.Event()

    def changed(update):
        if update["trigger"] in ("system_policy_updated", "interface_policy_updated", "pvd_policy_updated"):
            owner.loop.call_soon_threadsafe(wake.set)

    ctx.subscribe(changed)
    try:
        initial = None
        while True:
            wake.clear()
            sources = {}
            for path in paths(owner, endpoint):
                link = _attachment(ctx, path)
                if local is None or link == _attachment(ctx, local):
                    sources.setdefault(link, {}).setdefault(":" in path.address, path.address)
            keys = [(*link, tuple(families.values())) for link, families in sources.items()]
            if sum(len(key[-1]) for key in keys) > MAX_LOOKUPS:
                raise OSError("Too many mDNS memberships; narrow the interface selection")
            if not live and initial is not None and keys != initial:
                raise OSError("Network attachment changed during DNS-SD discovery")
            for key in links.keys() - set(keys):
                links.pop(key).close()
            for key in keys:
                if key not in links:
                    links[key] = _Link(owner, endpoint.dns_sd, key, wake)
            now = owner.loop.time()
            deadline = now + 60
            services = {}
            for key, link in links.items():
                results, until = link.poll(now)
                deadline = min(deadline, until)
                services.update({(key, name): service for name, service in results.items()})
            if (initial is None or not live) and not any(link.channels for link in links.values()):
                raise OSError("No eligible multicast DNS interface")
            initial = keys
            yield services
            try:
                await asyncio.wait_for(wake.wait(), deadline - owner.loop.time())
            except asyncio.TimeoutError:
                pass
    finally:
        ctx.unsubscribe(changed)
        for link in links.values():
            link.close()


async def browse(owner):
    if len(owner.remote_endpoints) != 1:
        raise ValueError("Browse one DNS-SD service type at a time")
    previous = {}
    async with aclosing(_snapshots(owner, owner.remote_endpoints[0].clone(), live=True)) as snapshots:
        async for current in snapshots:
            for key in previous.keys() - current.keys():
                yield mdns.ServiceEvent("removed", previous.pop(key))
            for key, service in current.items():
                # The consumer can pause between any two events from a
                # snapshot. Never publish stale additions after it resumes.
                if not _current(owner, owner.remote_endpoints[0], service):
                    continue
                if previous.get(key) != service:
                    kind = "updated" if key in previous else "added"
                    previous[key] = service
                    yield mdns.ServiceEvent(kind, service)


async def discover(owner, endpoint, local=None):
    """Bounded snapshot, allowing a short interval for sibling instances."""
    deadline = owner.loop.time() + DISCOVERY_TIMEOUT
    results = {}
    async with aclosing(_snapshots(owner, endpoint, local=local)) as snapshots:
        while True:
            try:
                results = await asyncio.wait_for(anext(snapshots), deadline - owner.loop.time())
            except asyncio.TimeoutError:
                break
            if results:
                deadline = min(deadline, owner.loop.time() + COLLECT_TIME)
    services = [item for item in results.values() if _current(owner, endpoint, item)]
    if not services:
        raise socket.gaierror(f"No mDNS answers for {endpoint.dns_sd.name}")
    return services
