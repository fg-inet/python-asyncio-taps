"""Passive registrations for independently resolved provisioning domains."""
import asyncio
import socket
from collections import defaultdict

from . import network_views, resolver
from .utility import constrained_bindings, path_satisfies_constraints


def _slot(index, endpoint):
    # Stable across DNS/network generations, unlike the attachment token.
    address = endpoint.multicast_source if endpoint.is_multicast else endpoint.address
    return index, endpoint.protocol, endpoint.interface, endpoint.network_view, address


def _record_slot(record):
    return _slot(record["templateIndex"], record["endpoint"])


def _wire_key(endpoint):
    # An outgoing routing mark does not identify an incoming packet.
    kind = "tcp" if endpoint.protocol in ("tcp", "tls-tcp") else "udp"
    return kind, endpoint.interface, endpoint.effective_address(), endpoint.port


def multicast_membership(index, local):
    return (index, local.network_view, local._attachment.pvd, local.multicast_group,
            local.multicast_source, local.port, local.interface)


class ListenerViews:
    def __init__(self, listener):
        self.listener = listener
        self.context = listener.connection_context
        self.enabled = False
        self.ports = {}
        self.draining = {}
        self.queries = {}
        self.update()

    def update(self):
        # Withdrawal of the final view must never create a wildcard listener.
        scoped = {name for name, policy in self.context.interface_policy.items() if "views" in policy}
        self.enabled |= any(ep.network_view for ep in self.listener.remote_endpoints) or any(
            ep.network_view or ep.interface in scoped or not ep.interface and scoped
            for ep in self.listener.local_endpoints
        )
        for task, local in self.queries.items():
            if not self.eligible(local):
                task.cancel()

    def eligible(self, local):
        return path_satisfies_constraints(local, self.listener.transport_properties, self.context)

    def routes_name(self, local, endpoint):
        return (not endpoint.host_name or endpoint.address is not None
                or network_views.accepts(self.context, local, endpoint.host_name))

    def matching_peers(self, local):
        return [remote for remote in self.listener.remote_endpoints
                if remote.protocol in (None, local.protocol) and network_views.matches(remote, local)
                and self.routes_name(local, remote)]

    def admits(self, record, connection):
        return self.admits_peer(record, connection.remote_endpoint)

    def admits_peer(self, record, remote):
        local = record["endpoint"]
        template = self.listener.local_endpoints[record["templateIndex"]]
        if not self.routes_name(local, template) or not network_views.permits_destination(
                self.context, local, remote.address):
            return False
        # A newly installed, more-specific suffix can change DNS ownership
        # even without changing the generation of this view.
        peers = [peer for peer in record["peers"] if not peer.host_name
                 or network_views.accepts(self.context, local, peer.host_name)]
        if record["peers"] and not peers:
            return False
        return self.listener._matches_remote(remote, local.protocol, constraints=peers)

    def candidates(self):
        listener = self.listener
        for index, template in enumerate(listener.local_endpoints):
            bind = template.clone()
            bind.host_name = None
            if template.is_multicast:
                selector = getattr(listener.preconnection, "multicast_interface_address", None)
                if selector and not str(selector).isdigit():
                    if bind.address and bind.address != selector:
                        continue
                    bind.with_address(selector)
            for local in constrained_bindings(bind, listener.transport_properties, self.context):
                if not local.network_view or not self.routes_name(local, template):
                    continue
                if template.is_multicast:
                    if (":" in local.address) != (":" in local.multicast_group):
                        continue
                    if selector and str(selector).isdigit() and (
                        ":" not in local.address or socket.if_nametoindex(local.interface) != int(selector)
                    ):
                        continue
                for protocol in listener._protocol_candidates:
                    if template.is_multicast and protocol != "udp":
                        continue
                    if template.protocol in (None, protocol):
                        candidate = local.clone().with_protocol(protocol)
                        if not listener.remote_endpoints or self.matching_peers(candidate):
                            yield index, candidate

    async def resolve(self, index, local):
        """A missing answer is not an unrestricted peer filter."""
        listener = self.listener
        family = socket.AF_INET6 if ":" in local.address else socket.AF_INET

        async def addresses(endpoint):
            rows, _, _ = await resolver.lookup(
                listener, local, endpoint.host_name, endpoint.effective_port(local.protocol) or 0,
                local.protocol, family,
            )
            return [address for _, address in rows]

        template = listener.local_endpoints[index]
        if template.host_name and not template.address and local.address not in await addresses(template):
            return None
        peers = []
        for remote in self.matching_peers(local):
            if remote.address or not remote.host_name:
                peer = remote.clone()
                peer.host_name = None  # Literal constraints were not learned from DNS.
                peers.append(peer)
            else:
                peers.extend(remote.clone().with_address(address) for address in await addresses(remote))
        if listener.remote_endpoints and not peers:
            return None
        return peers

    async def prepare(self, desired):
        limit = asyncio.Semaphore(resolver.MAX_LOOKUPS)

        async def run(index, local):
            async with limit:
                if self.eligible(local):
                    return await asyncio.wait_for(self.resolve(index, local), resolver.LOOKUP_TIMEOUT)

        tasks = {}
        for slot, local in desired.items():
            task = asyncio.create_task(run(slot[0], local))
            tasks[slot] = task
            self.queries[task] = local
        try:
            answers = await asyncio.gather(*tasks.values(), return_exceptions=True)
            return dict(zip(tasks, answers))
        finally:
            self.queries.clear()

    def retire(self, record):
        resource = record["resource"]
        if ((record["kind"] == "datagram" and record["handler"].remotes)
                or (record["kind"] == "quic" and resource.server is not None)):
            self.draining[resource] = record

    def released(self, resource):
        self.draining.pop(resource, None)

    def retired_binding(self, slot, local):
        for resource, record in self.draining.items():
            if _record_slot(record) != slot or record["endpoint"]._attachment.mark != local._attachment.mark:
                continue
            if record["kind"] == "datagram" and resource.is_closing():
                continue
            return record
        return None

    def reuse(self, record, local, peers, *, resume=False):
        # Datagram sockets can outlive a policy generation. Each established
        # peer holds its own clone, so update only the factory for new peers.
        listener = self.listener
        endpoint = record["endpoint"]
        endpoint._attachment = local._attachment
        record["peers"] = peers
        if resume:
            del self.draining[record["resource"]]
            listener._binding_records.append(record)
            if record["kind"] == "datagram":
                record["handler"].accepting = True
                listener._datagram_transports.append(record["resource"])
            else:
                resource = record["resource"]
                resource.resume_listener()
                listener._draining_quic_bindings.pop(resource, None)
                if listener.quic_association is None:
                    listener.quic_association = resource

    def multicast_joins(self, local, peers):
        if not local.port:
            raise ValueError("A multicast network view needs a fixed group port")
        # A resolved remote address is an SSM constraint, not just a
        # post-receive filter on an unrestricted ASM subscription.
        sources = {peer.address for peer in peers} or {None}
        if local.multicast_source:
            if None not in sources and local.multicast_source not in sources:
                return
            sources = {local.multicast_source}
        elif None in sources:
            sources = {None}
        for source in sources:
            if source and ((":" in local.address) != (":" in source)
                           or not network_views.permits_destination(self.context, local, source)):
                continue
            endpoint = local.clone()
            if source:
                endpoint.with_single_source_multicast_group_ip(local.multicast_group, source)
            yield endpoint

    async def registrations(self):
        desired = {}
        for i, ep in self.candidates():
            # One subscription per device and view, not per source address.
            ep.port = ep.effective_port(ep.protocol) or 0
            desired.setdefault(_slot(i, ep), ep)
        fixed = defaultdict(set)
        for ep in desired.values():
            if ep.port and not ep.is_multicast:
                fixed[_wire_key(ep)].add(ep.network_view)
        error = None
        for slot, ep in list(desired.items()):
            if len(fixed[_wire_key(ep)]) > 1:
                error = OSError("Ambiguous listener port across PvDs; select a view or use distinct ports")
                del desired[slot]

        ready = {}
        joins = defaultdict(list)
        for slot, peers in (await self.prepare(desired)).items():
            local = desired[slot]
            if isinstance(peers, BaseException):
                if not isinstance(peers, asyncio.CancelledError):
                    error = peers
                continue
            if peers is None or not self.eligible(local):
                continue
            if not local.is_multicast:
                ready[slot] = local, peers
                continue
            try:
                for endpoint in self.multicast_joins(local, peers):
                    joins[_wire_key(endpoint)].append((_slot(slot[0], endpoint), endpoint, peers))
            except (OSError, ValueError) as exc:
                error = exc
        for registrations in joins.values():
            sources = {ep.multicast_source for _, ep, _ in registrations}
            if len(sources) != len(registrations) or (None in sources and len(sources) > 1):
                error = OSError("Ambiguous multicast ingress across PvDs; select a view or distinct sources")
                continue
            for key, endpoint, peers in registrations:
                ready[key] = endpoint, peers
        return ready, error

    def migrate_receivers(self):
        listener = self.listener
        active = {r["membership"]: r for r in listener._binding_records if "membership" in r}
        # Reuse a publisher only within the same logical view and PvD.
        # Never merge concurrent memberships, even if the publisher matches.
        occupied = {s.membership for s in listener._multicast_sources.values() if s.membership}
        for old in occupied:
            current = old
            if old not in active:
                targets = [key for key in active if key[:-1] == old[:-1] and key not in occupied]
                if len(targets) != 1 or sum(key[:-1] == old[:-1] and key not in active for key in occupied) != 1:
                    continue
                current = targets[0]
                if old in listener._multicast_groups:
                    listener._multicast_groups[current] = listener._multicast_groups.pop(old)
            local = active[current]["endpoint"]
            for source in list(listener._multicast_sources.values()):
                if source.membership == old:
                    source.migrate(current, local)

    async def reconcile(self):
        listener = self.listener
        if listener._rendezvous_udp_bindings:
            raise OSError("A retained STUN socket cannot be assigned to a network view")
        desired, error = await self.registrations()
        existing = {_record_slot(r): r for r in listener._binding_records if "peers" in r}
        unscoped = [r for r in listener._binding_records if "peers" not in r]
        for slot, (local, peers) in desired.items():
            if not self.eligible(local):
                continue
            previous = existing.get(slot) or self.retired_binding(slot, local)
            if previous:
                old = previous["endpoint"]
                if slot in existing and old._attachment == local._attachment and old.address == local.address:
                    previous["peers"] = peers
                    del existing[slot]
                    continue
                if previous["kind"] in ("datagram", "quic") and old._attachment.mark == local._attachment.mark:
                    self.reuse(previous, local, peers, resume=slot not in existing)
                    self.ports[slot[:-1]] = old.port
                    existing.pop(slot, None)
                    listener._record_event("listener_binding_updated", **listener._endpoint_summary(old))
                    continue
                if slot in existing and not local.is_multicast:
                    await listener._close_binding(existing.pop(slot))
            if not local.port:
                # Prefer a common port, except where two views would have
                # exactly the same ingress identity on the same device.
                local.port = self.ports.get(slot[:-1], listener._binding_ports.get(slot[:2], 0))
                if any(_wire_key(r["endpoint"]) == _wire_key(local)
                       for r in (*listener._binding_records, *self.draining.values())):
                    local.port = 0
            try:
                if not await listener._start_candidate(local.protocol, local, template_index=slot[0], peers=peers):
                    continue
            except (OSError, RuntimeError, ValueError) as exc:
                error = exc
                continue
            self.ports[slot[:-1]] = local.port
            listener._record_event("listener_binding_added", **listener._endpoint_summary(local))

        for record in (*existing.values(), *unscoped):
            await listener._close_binding(record)
            listener._record_event("listener_binding_removed", **listener._endpoint_summary(record["endpoint"]))
        self.migrate_receivers()
        if listener._binding_records:
            listener.local_endpoint = listener._binding_records[0]["endpoint"].clone()
        else:
            listener.local_endpoint = listener.local_endpoints[0].clone()
        if error is not None:
            raise error
