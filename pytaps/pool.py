"""RFC 9623 section 7.1: one unordered Message Connection, private transports."""

import asyncio
import errno
import ipaddress
import time
from collections import deque
from copy import copy, deepcopy

from . import network_views
from .live_endpoints import remote_matches
from .pool_scheduler import PoolScheduler, path_key
from .transportProperties import PreferenceLevel
from .transports import FramedPayloadReceiver, StreamTransport
from .utility import ConnectionState, path_satisfies_constraints


class PooledTransport(FramedPayloadReceiver, StreamTransport):
    """A pool is owned by a single Initiate, never keyed just by destination."""

    REPAIR_DELAY = 0.1
    MAX_REPAIR_DELAY = 5
    REPAIR_TIMEOUT = 10
    HANDOVER_TIMEOUT = 5
    PATH_TIMEOUT = 2

    @staticmethod
    def validate(pre, size):
        if type(size) is not int or not 1 <= size <= 16:
            raise ValueError("pool_size must be an integer between 1 and 16")
        if size == 1:
            return
        props = pre.transport_properties
        if props.get("preserveOrder") is PreferenceLevel.REQUIRE or pre.message_properties.ordered:
            raise ValueError("Pooling requires unordered delivery; relax preserveOrder and msgOrdered")
        if (pre._rendezvous_mode or props.get("direction") != "Bidirectional"
                or any(ep.has_multicast_address for ep in pre.remote_endpoints + pre.local_endpoints)):
            raise ValueError("Pooling requires bidirectional unicast")
        if (props.get("_pytaps.quicTransportMode") == "Datagram"
                or props.get("_pytaps.quicStreamType") == "Unidirectional"):
            raise ValueError("QUIC pooling requires bidirectional streams")
        if not pre.framers and not all(ep.protocol == "udp" for ep in pre.remote_endpoints):
            raise ValueError("Stream pooling requires a Message Framer")

    def __init__(self, connection, size, policy_context):
        # The private stacks, not the multiplexer, own the Framers.
        connection.framers = ()
        super().__init__(connection)
        connection._pool = self
        self.target = size
        self._policy_context = policy_context if policy_context is not connection.connection_context else None
        self._members = []
        self._live = deque()
        self._readers = set()
        self._repair = None
        self._joining = None
        self._reapers = set()
        self._handover = None
        self._recovering = None
        self._migration_lock = asyncio.Lock()
        self._quic_alpn = None
        self._path_update = asyncio.Event()
        # Only application-supplied targets may become backups. PathChange
        # also records observed addresses in the public Endpoint collection.
        self._targets = list(connection.remote_endpoints)
        self._scheduler = PoolScheduler(connection)
        self._held = {}
        self._credits = deque()
        self._stopping = False
        self._cleanup = None

    @property
    def size(self):
        return len(self._live)

    @property
    def handover_enabled(self):
        return self.connection.transport_properties.get("multipath") == "Active"

    @property
    def concurrent(self):
        return self.handover_enabled and self.connection.transport_properties.get("multipathPolicy") != "Handover"

    def paths(self):
        return [{"interface": m.local_endpoint.interface, "address": m.local_endpoint.address,
                 "port": m.local_endpoint.port, "remoteAddress": m.remote_endpoint.address,
                 "remotePort": m.remote_endpoint.port} for m in self._members if m in self._live]

    def local_sources(self):
        return [member.local_endpoint for member in self._live]

    def remote_destinations(self):
        return [member.remote_endpoint for member in self._live]

    def _template(self):
        owner = self.connection
        template = owner._originating_preconnection.clone()
        template.transport_properties = owner.transport_properties.clone()
        # A private reader must be able to fetch a Message larger than the
        # public Receive budget. Only application delivery consumes it.
        template.transport_properties.default_property("maxRecvRate")
        template.connection_context = owner.connection_context.isolated()
        # A ticket resumes authentication on a *new* association. An owner
        # isolated at Initiate already has a private cache. If isolation was
        # enabled later, do not import tickets from its old shared context.
        isolated = owner.transport_properties.get("isolateSession")
        if not isolated or self._policy_context is not None:
            template.connection_context._quic_client_session_tickets = owner.connection_context._quic_client_session_tickets
        if owner.transport_properties.get("_pytaps.quicReuseAssociation") and not isolated:
            template.connection_context._quic_associations = owner.connection_context._quic_associations
        if self.concurrent:
            # Only the public pool schedules parallel paths. Each private
            # QUIC association still runs on one path at a time.
            template.transport_properties.default_property("multipathPolicy")
        template._reuse_isolated_context = True
        template.ready = template.initiate_error = template.establishment_error = None
        return template

    def start_clone(self, connection, framer):
        pool = PooledTransport(connection, self.target, self._policy_context or self.connection.connection_context)
        # Do not reset rolling charges or give a new pool extra bandwidth.
        pool._send_window = self._send_window
        pool._recv_window = self._recv_window
        pool._migration_lock = self._migration_lock
        pool._targets = [ep for ep in connection.remote_endpoints
                         if any(ep._identifiers() == target._identifiers() for target in self._targets)]
        connection.race_task = self.loop.create_task(pool.open(parent=self, framer=framer))

    async def _clone_primary(self, framer, priority):
        self.check_policy()
        if self._stopping or self._handover is not None or not self._live:
            raise ConnectionError("No available primary path to clone")
        primary = next(member for member in self._live if self._primary(member))
        return await primary.clone(framer=framer, connection_properties={"connPriority": priority})

    async def open(self, *, parent=None, framer=None):
        owner = self.connection
        try:
            if self._policy_context is not None:
                self._policy_context._policy_dependents.add(owner)
            if parent is None:
                first = await self._template().initiate()
            else:
                first = await parent._clone_primary(framer, owner.transport_properties.get("connPriority"))
            self._members.append(first)
            await first.wait_ready()
            owner.protocol = first.protocol
            if first.protocol == "quic":
                self._quic_alpn = first.quic_association.negotiated_alpn
            owner.active = True
            self._select_path(first)
            # Clone pins the racing winner, its security parameters and view.
            # On QUIC this opens streams on the same authenticated association.
            for _ in range(self.target - 1):
                self._validate_member(first)
                option = self._missing_path()
                if option is not None:
                    endpoint, peer = option
                    try:
                        async with asyncio.timeout(self.PATH_TIMEOUT):
                            candidate = await self._connect_path(endpoint, peer)
                    except (OSError, ValueError, RuntimeError) as error:
                        owner._record_event("pool_path_failed", error=repr(error), interface=endpoint.interface)
                    else:
                        self._members.append(candidate)
                        continue
                member = await first.clone()
                self._members.append(member)
                await member.wait_ready()
            for member in self._members:
                self._validate_member(member)

            owner._protocol_capabilities = dict(first._selected_protocol_details(),
                                               preserveOrder=False, preserveMsgBoundaries=True)
            if self.handover_enabled:
                owner._protocol_capabilities["multipath"] = True
            # A property change during establishment may have reached
            # another path group before these sockets were ready.
            for member in self._members:
                self._sync_properties(member)
            self._send_window.configure(owner.transport_properties.get("maxSendRate"))
            self._configure_receive_rate()
            for member in self._members:
                self._admit(member)
            self._commit_clone_properties()
            self._update_effects()
            owner._mark_ready()
            self._schedule_repair()
        except BaseException as error:
            await self._shutdown(abort=True)
            if not isinstance(error, Exception):
                raise
            owner._fail_initiate(error)

    def _admit(self, member):
        # All backends check and charge this same window synchronously at
        # the first write, after framing. Replacing a writer preserves debt.
        member.transports[0]._send_window = self._send_window
        member.on_sent(self._sent)
        member.on_send_error(self._error)
        member.on_expired(self._expired)
        self._live.append(member)
        task = self.loop.create_task(self._pump(member))
        self._readers.add(task)
        task.add_done_callback(self._readers.discard)

    def _validate_member(self, member):
        first = self._members[0]
        if member.state is not ConnectionState.ESTABLISHED or not member._can_send() or not member._can_receive():
            raise ConnectionError("Pool member is no longer available")
        local = member.local_endpoint
        if (member.protocol != first.protocol
                or not self._permitted_peer(member)
                or not self._same_scope(local)
                or (member.protocol == "quic" and member.quic_association.negotiated_alpn != self._quic_alpn)):
            raise ConnectionError("Pool member changed protocol, peer or network")
        self._validate_path(member, self.connection.connection_context)
        if self._policy_context is not None:
            self._validate_path(member, self._policy_context)

    def _permitted_peer(self, member):
        owner = self.connection
        peer = member.remote_endpoint
        if self._same_peer(peer, owner.remote_endpoint):
            return not owner._remote_withdrawn
        return any(
            self._same_peer(ep, peer) and ep.protocol in (None, owner.protocol)
            and network_views.matches(ep, member.local_endpoint) for ep in self._targets)

    @staticmethod
    def _same_peer(a, b):
        return (a.address, a.port, a.host_name) == (b.address, b.port, b.host_name)

    def _validate_path(self, member, ctx):
        local = member.local_endpoint
        remote = member.remote_endpoint
        if self.connection._local_changes.excludes(local):
            raise ConnectionError("Local Endpoint withdrawn")
        if (ctx.protocol_policy.get(member.protocol, {}).get("available") is False
                or not path_satisfies_constraints(local, member.transport_properties, ctx)):
            raise ConnectionError("Pool path no longer satisfies System Policy")
        if local._attachment:
            network_views.current(ctx, local)
            if not network_views.permits_destination(ctx, local, remote.address):
                raise ConnectionError("Pool peer is outside the advertised routes")
            for configured in self.connection._originating_preconnection.remote_endpoints:
                if (configured.host_name and not configured.address
                        and configured.host_name == remote.host_name
                        and not network_views.accepts(ctx, local, configured.host_name)):
                    raise ConnectionError("Pool DNS scope changed")
        elif local.interface:
            policy = ctx.interface_policy.get(local.interface, {})
            original = member.connection_context.interface_policy.get(local.interface, {})
            if (not policy.get("available", True) or "views" in policy
                    or ctx.get_network_id(local.interface) != member._performance_network_id()
                    or original.get("pvdId") != policy.get("pvdId")
                    or ("addresses" in policy and not any(self.connection._system_addresses_equal(local.address, ip)
                                                         for ip, _ in network_views.addresses(policy)))
                    or ctx.pvd_policy.get(policy.get("pvdId"), {}).get("available") is False):
                raise ConnectionError("Pool network is no longer available")

    def _select_path(self, member):
        owner = self.connection
        policy = member.connection_context.interface_policy.get(member.local_endpoint.interface, {})
        self._network = (policy.get("pvdId"), policy.get("networkId"))
        owner.local_endpoint = member.local_endpoint.clone()
        owner.remote_endpoint = member.remote_endpoint.clone()
        owner._remote_withdrawn = False
        owner.note_path_change(local_address=owner.local_endpoint.address, local_port=owner.local_endpoint.port,
                               remote_address=owner.remote_endpoint.address, remote_port=owner.remote_endpoint.port,
                               _update_group=owner._pending_clone_properties is None)

    def _same_scope(self, endpoint):
        old = self.connection.local_endpoint
        a, b = old._attachment, endpoint._attachment
        if a or b:
            return bool(a and b and (a.name, a.pvd, a.network) == (b.name, b.pvd, b.network))
        policy = self.connection.connection_context.interface_policy.get(endpoint.interface, {})
        return (policy.get("pvdId"), policy.get("networkId")) == self._network

    def _primary(self, member):
        return self._primary_target(member.local_endpoint, member.remote_endpoint)

    def _primary_target(self, local, remote):
        owner = self.connection
        return path_key(local, remote) == path_key(owner.local_endpoint, owner.remote_endpoint)

    def _primary_socket(self, member):
        return self._primary(member) and member.local_endpoint.port == self.connection.local_endpoint.port

    def _survivor(self):
        eligible = [m for m in self._live if m._can_send() and m._can_receive() and self._permitted_peer(m)
                    and not self.connection._local_changes.excludes(m.local_endpoint)]
        return next((m for m in eligible if self._primary(m)), eligible[0] if eligible else None)

    def endpoints_changed(self, *, added_remotes=()):
        """Stop scheduling withdrawn paths before returning to the application."""
        owner = self.connection
        if self._stopping or owner._close_requested:
            return
        self._targets = [ep for ep in self._targets if ep in owner.remote_endpoints]
        self._targets.extend(added_remotes)
        if self._policy_context is not None:
            owner.connection_context._copy_policy_from(self._policy_context)
        if owner._remote_withdrawn or owner._local_changes.excludes(owner.local_endpoint):
            if self._survivor() is None:
                if not self.handover_enabled or not any(self._alternatives()):
                    owner.abort(ConnectionError("No usable Endpoint after withdrawal"))
                    return
                if self._handover is None and not self._start_handover():
                    owner.abort(ConnectionError("Active Endpoint withdrawn"))
                    return
                if owner.protocol == "quic" and not owner._remote_withdrawn and not self.concurrent:
                    # A clone can now have an independent Remote Endpoint.
                    # Pause only siblings using the socket being migrated.
                    moving = {m.quic_association for m in self._live if self._primary(m)}
                    for sibling in owner.grouped_connections():
                        other = sibling._pool
                        if (other and other is not self and other._handover is None
                                and any(m.quic_association in moving for m in other._live)):
                            sibling._local_changes = deepcopy(owner._local_changes)
                            other._start_handover()
        self.policy_changed()

    def policy_changed(self):
        if self._stopping or self.connection._is_terminal():
            return
        if self._policy_context is not None:
            self.connection.connection_context._copy_policy_from(self._policy_context)
        if self._joining is not None:
            endpoint, candidate, peer = self._joining
            if self._recovering is not None and self._primary_target(endpoint, peer):
                try:
                    self._recovery_endpoint()
                except (OSError, ValueError) as error:
                    self.connection.abort(error)
                return
            if not self._available(endpoint, peer):
                candidate.abort(ConnectionError("Pool path withdrawn during establishment"))
        if self._handover is not None:
            # QUIC checks the attachment again after the validation RTT.
            if self.connection.protocol == "quic" and self._live:
                self._live[0].connection_context._copy_policy_from(self.connection.connection_context)
            self._path_update.set()
        self.check_policy()
        self._schedule_repair()

    def check_policy(self):
        if self._handover is not None or self._stopping:
            return
        for member in tuple(self._live):
            try:
                self._validate_member(member)
            except OSError as error:
                if (not self.concurrent and self._primary(member) and not member._is_terminal()
                        and self._start_handover()):
                    return
                self._retire(member, error)

    def _retire(self, member, error=None):
        if self._stopping or member not in self._live:
            return
        was_terminal = member._is_terminal()
        self._live.remove(member)
        self._members.remove(member)
        self._scheduler.remove(member)
        owner = self.connection
        if error is None:
            member.close()
            self._reap(member)
            owner._record_event("pool_member_retired", remaining=self.size)
        else:
            self._discard(member, error)
            owner._record_event("pool_member_lost", remaining=self.size, error=str(error))
        if self._handover is not None:
            if owner.protocol == "quic" and not self._live:
                if any(self._alternatives()):
                    # The next attempt must establish a new association,
                    # not validate a path on the dead one.
                    self._path_update.set()
                else:
                    owner.abort(ConnectionError(f"QUIC association lost during pool handover: {error}"))
            return
        if not self._live:
            if owner.protocol == "quic":
                if member.transports[0].association_lost and self._start_quic_recovery(member):
                    return
                if was_terminal:
                    # Individual stream resets are not permission to
                    # reconnect to a different server.
                    owner.abort(ConnectionError(f"All pool members failed: {error}"))
                    return
            if not self._start_handover():
                owner.abort(ConnectionError(f"All pool members failed: {error}"))
            return
        if self._primary_socket(member) and not any(self._primary_socket(m) for m in self._live):
            survivor = self._survivor()
            if survivor is not None:
                self._select_path(survivor)
        self._schedule_repair()

    def _schedule_repair(self):
        if (self._repair is None or self._repair.done()) and self._needs_repair():
            self._repair = self.loop.create_task(self._replenish())

    @staticmethod
    def _diversity(keys):
        # Cover distinct paths first, then spread them over both interfaces
        # and peers. Never churn a full pool for an equivalent arrangement.
        return len(set(keys)), len({k[0] for k in keys}) + len({k[3:] for k in keys})

    def _expansion(self, *, skip=(), include_busy=False):
        if not self.concurrent:
            return None
        current = {m: path_key(m.local_endpoint, m.remote_endpoint) for m in self._members}
        score = self._diversity(current.values())
        replaceable = [None]
        if len(current) >= self.target:
            # Multiple QUIC streams can share the primary socket. Keep
            # one anchor, not every stream on the association.
            anchor = next((m for m in current if self._primary_socket(m)), None)
            replaceable = [m for m in current if m is not anchor and (include_busy or not m._send_calls)]
        best = None
        for endpoint, peer in self._alternatives():
            key = path_key(endpoint, peer)
            if key in current.values() or key in skip:
                continue
            for spare in replaceable:
                candidate = self._diversity([k for m, k in current.items() if m is not spare] + [key])
                if candidate > score:
                    best = (endpoint, peer), spare
                    score = candidate
        return best

    def _missing_path(self):
        expansion = self._expansion(include_busy=True)
        return expansion[0] if expansion else None

    def _needs_repair(self):
        return (not self._stopping and self._handover is None and not self.connection._close_requested
                and self.connection.state is ConnectionState.ESTABLISHED and self.size > 0
                and (self.size < self.target or self._missing_path() is not None))

    async def _replenish(self):
        # One outstanding open per pool. Give other destinations a turn
        # before retrying a refused or stalled backup.
        delay = self.REPAIR_DELAY
        failed = set()
        while self._needs_repair():
            await asyncio.sleep(delay)
            self.check_policy()
            if not self._needs_repair():
                return
            candidate = None
            expansion = self._expansion(skip=failed)
            if expansion is None:
                failed.clear()
                if self.size == self.target:
                    continue
            try:
                async with asyncio.timeout(self.PATH_TIMEOUT if expansion else self.REPAIR_TIMEOUT):
                    if expansion:
                        option, spare = expansion
                        candidate = await self._connect_path(*option)
                    else:
                        source = next((m for m in self._live if self._primary(m)), self._live[0])
                        candidate = await source.clone()
                        await candidate.wait_ready()
                # The attachment may have changed during DNS, handshake or
                # Framer startup. A pending member never receives a Send.
                self.check_policy()
                if not self._needs_repair():
                    return
                self._validate_member(candidate)
                if expansion:
                    if not self.concurrent or any(path_key(m.local_endpoint, m.remote_endpoint) == path_key(*option)
                                                  for m in self._live):
                        continue
                if self.size >= self.target:
                    if (not expansion or spare not in self._live or spare._send_calls
                            or (self._primary_socket(spare)
                                and not any(m is not spare and self._primary_socket(m) for m in self._live))):
                        continue
                    self._retire(spare)
                self._members.append(candidate)
                self._admit(candidate)
                candidate = None
                self.connection._record_event("pool_member_added", size=self.size)
                delay = self.REPAIR_DELAY
                failed.clear()
            except Exception as error:
                if expansion:
                    failed.add(path_key(*option))
                delay = min(delay * 2, self.MAX_REPAIR_DELAY)
                self.connection._record_event("pool_repair_failed", error=str(error), retryDelay=delay)
            finally:
                if candidate is not None:
                    self._discard(candidate, "Pool replacement not admitted")

    def _discard(self, member, reason):
        if not member._is_terminal():
            member.abort(reason)
        self._reap(member)

    def _reap(self, member):
        task = self.loop.create_task(self._release(member))
        self._reapers.add(task)
        task.add_done_callback(self._reapers.discard)

    def _start_quic_recovery(self, lost):
        owner = self.connection
        if (owner.state is not ConnectionState.ESTABLISHED or owner._close_requested
                or owner._sent_final_message or owner._received_final_message
                or not owner.security_parameters.require_peer_authentication):
            return False
        # A failed association is not a migration. Keep only the public
        # queues and rate windows. Already assigned Sends finish on 'lost'.
        if self._repair is not None:
            self._repair.cancel()
        self._recovering = lost
        self._handover = self.loop.create_task(self._recover_quic())
        owner._system_policy_adaptation_task = self._handover
        owner._record_event("pool_recovery_started", previous=owner._current_path.copy())
        return True

    def _recovery_endpoint(self):
        owner = self.connection
        lost = self._recovering
        peer = owner.remote_endpoint
        endpoint = owner.local_endpoint.clone()
        constraint = owner._system_policy_endpoint_constraint(endpoint)
        if (owner._remote_withdrawn or peer.discovered_service or peer._nat64
                or not self._same_peer(peer, lost.remote_endpoint) or constraint is False
                or not self._same_scope(endpoint) or not self._permits_local_path(peer, endpoint)):
            raise ConnectionError("QUIC recovery requires the original peer and network")
        self._validate_path(lost, owner.connection_context)
        if self._policy_context is not None:
            self._validate_path(lost, self._policy_context)
        # A selected ephemeral port is not a bind constraint.
        endpoint.port = (constraint.effective_port("quic") if constraint else 0) or 0
        return endpoint

    async def _recover_quic(self):
        owner = self.connection
        member = None
        try:
            # Publish the admission barrier before an eager clone can finish.
            await asyncio.sleep(0)
            async with asyncio.timeout(self.REPAIR_TIMEOUT):
                if self._repair is not None:
                    await asyncio.gather(self._repair, return_exceptions=True)
                    self._repair = None
                if self.handover_enabled:
                    for endpoint, peer in self._alternatives():
                        try:
                            async with asyncio.timeout(self.PATH_TIMEOUT):
                                member = await self._connect_path(endpoint, peer)
                            break
                        except (OSError, ValueError, RuntimeError) as error:
                            owner._record_event("pool_path_failed", error=repr(error), interface=endpoint.interface)
                if member is None:
                    member = await self._connect_path(self._recovery_endpoint())
                self._members.append(member)
                self._admit(member)
                self._select_path(member)
                member = None
                self._update_effects()
                self._recovering = self._handover = None
                self._schedule_repair()
                owner._record_event("pool_recovered", current=owner._current_path.copy())
                self._release_held()
        except asyncio.CancelledError:
            # A second association loss can cancel a pending stream Clone
            # independently of Close/Abort on this public pool.
            if not self._stopping and not owner._close_requested and not owner._is_terminal():
                owner.abort(ConnectionError("QUIC pool recovery interrupted"))
            raise
        except Exception as error:
            owner.abort(ConnectionError(f"QUIC pool recovery failed: {error or 'timeout'}"))
        finally:
            if member is not None:
                self._discard(member, "QUIC recovery not admitted")
            self._recovering = None

    def _start_handover(self):
        owner = self.connection
        if (not self.handover_enabled or self._stopping or owner._close_requested
                or owner._sent_final_message or owner._received_final_message
                or owner.state is not ConnectionState.ESTABLISHED
                or owner.protocol == "quic" and not self._live and not any(self._alternatives())):
            return False
        self._handover = self.loop.create_task(self._switch_path())
        owner._system_policy_adaptation_task = self._handover
        owner._record_event("pool_handover_started", previous=owner._current_path.copy())
        if self._repair is not None:
            self._repair.cancel()
        # All private sockets are pinned to this attachment. Settle their
        # outstanding Sends now, not on the new sockets. QUIC instead keeps
        # the same streams and their acknowledged offsets during migration.
        if owner.protocol != "quic" or owner._remote_withdrawn or self.concurrent:
            for member in tuple(self._live):
                self._retire(member, ConnectionError("Pool path lost"))
        return True

    def _alternatives(self):
        owner = self.connection
        if not owner._remote_withdrawn:
            for path in self._paths():
                yield path, owner.remote_endpoint
        # A different peer requires a new authenticated QUIC association.
        # Discovery and address synthesis need a fresh Initiate.
        old = owner.remote_endpoint
        if (old.discovered_service or old._nat64
                or owner.protocol == "quic" and not owner.security_parameters.require_peer_authentication):
            return
        family = ipaddress.ip_address(old.address).version
        seen = set()
        for peer in self._targets:
            if (not peer.address or not peer.port or peer.protocol not in (None, owner.protocol)
                    or peer.has_multicast_address or peer.discovered_service or peer._nat64
                    or ipaddress.ip_address(peer.address).version != family
                    or ipaddress.ip_address(peer.address).is_unspecified
                    or (peer.address, peer.port) == (old.address, old.port)
                    or peer.host_name != old.host_name):
                continue
            if (owner.protocol in {"tls-tcp", "quic"} and old.address != peer.address
                    and not old.host_name and not getattr(owner.security_parameters, "server_name", None)):
                continue
            for path in self._paths(peer):
                key = path_key(path, peer)
                if key not in seen:
                    seen.add(key)
                    yield path, peer

    def _paths(self, replacement=None):
        owner = self.connection
        ctx = owner.connection_context
        old = owner.local_endpoint
        peer = replacement or owner.remote_endpoint
        remote = ipaddress.ip_address(peer.address)
        if (peer.discovered_service or peer._nat64 or
                ctx.protocol_policy.get(owner.protocol, {}).get("available") is False):
            return
        candidates = owner._local_changes.candidates(ctx)
        if replacement and not ctx.interface_policy:
            candidates = [old.clone(), *candidates]
        for endpoint in candidates:
            ip = ipaddress.ip_address(endpoint.address)
            if ip.version != remote.version or (ip.is_loopback and not remote.is_loopback):
                continue
            if (not replacement and endpoint.interface == old.interface and owner._system_addresses_equal(ip, old.address)
                    and endpoint._attachment == old._attachment):
                continue
            constraint = owner._system_policy_endpoint_constraint(endpoint)
            if constraint is False:
                continue
            endpoint.port = (constraint.effective_port(owner.protocol) if constraint else 0) or 0
            if not path_satisfies_constraints(endpoint, owner.transport_properties, ctx):
                continue
            # A different interface is permissible, never a different VPN,
            # DNS view or network identity even if both use the same address.
            if not self._same_scope(endpoint):
                continue
            if endpoint._attachment:
                if not network_views.permits_destination(ctx, endpoint, peer.address):
                    continue
                if peer.host_name and not network_views.accepts(ctx, endpoint, peer.host_name):
                    continue
            else:
                policy = ctx.interface_policy.get(endpoint.interface, {})
                if ctx.pvd_policy.get(policy.get("pvdId"), {}).get("available") is False:
                    continue
            if any(not network_views.matches(ep, endpoint) for ep in owner._originating_preconnection.remote_endpoints):
                continue
            if replacement and not network_views.matches(replacement, endpoint):
                continue
            if not replacement and not self._permits_local_path(peer, endpoint):
                continue
            yield endpoint

    def _permits_local_path(self, peer, endpoint):
        # An added peer can carry its own binding. Promotion to primary
        # must not drop it when later considering a new local interface.
        targets = [ep for ep in self._targets if remote_matches(ep, peer, self.connection.protocol)]
        return not targets or any(network_views.matches(ep, endpoint) for ep in targets)

    def _available(self, endpoint, peer):
        return any(path._identifiers() == endpoint._identifiers() and target._identifiers() == peer._identifiers()
                   for path, target in self._alternatives())

    async def _open_path(self, endpoint, peer):
        owner = self.connection
        if owner.protocol == "quic" and self._live and self._same_peer(peer, owner.remote_endpoint):
            # All cloned pools on the association receive the policy
            # notification. Only the first needs to validate a new path.
            async with self._migration_lock:
                if not self._live:
                    raise ConnectionError("Association lost before path validation")
                anchor = next((m for m in self._live if self._primary(m)), self._live[0])
                if self._primary(anchor):
                    anchor.connection_context._copy_policy_from(owner.connection_context)
                    anchor._local_changes = owner._local_changes
                    await anchor.migrate_path(endpoint, timeout=self.PATH_TIMEOUT)
                if anchor not in self._live:
                    raise ConnectionError("Association lost during path validation")
                self._validate_member(anchor)
                return anchor

        member = await self._connect_path(endpoint, peer)
        if owner.protocol == "quic":
            # A different peer cannot continue the old stream offsets.
            for old in tuple(self._live):
                self._retire(old, ConnectionError("QUIC path replaced"))
        self._members.append(member)
        self._admit(member)
        return member

    async def _connect_path(self, endpoint, target=None):
        owner = self.connection
        target = target or owner.remote_endpoint
        if owner.protocol != "quic":
            return await self._establish_path(endpoint, target)
        if not owner.security_parameters.require_peer_authentication:
            raise ConnectionError("Additional QUIC associations require peer authentication")
        # Serialize only within the public Connection Group. A sibling may
        # have just opened the desired association while we were waiting.
        async with self._migration_lock:
            self._check_quic_target(endpoint, target)
            anchor = self._sibling_stream(endpoint, target)
            if anchor is None:
                return await self._establish_path(endpoint, target)
            member = await anchor._clone(
                framers=owner._originating_preconnection.framers,
                connection_properties={"connPriority": owner.transport_properties.get("connPriority")},
            )
            try:
                self._check_quic_member(member, endpoint, target)
                self._sync_properties(member)
                return member
            except BaseException:
                self._discard(member, "QUIC path clone not admitted")
                raise

    def _sibling_stream(self, endpoint, target):
        key = path_key(endpoint, target)
        for sibling in self.connection.grouped_connections():
            if sibling is self.connection or not sibling._pool or sibling._close_requested or sibling._pool._handover:
                continue
            for member in sibling._pool._live:
                if (member._can_send() and member._can_receive()
                        and self._same_peer(member.remote_endpoint, target)
                        and path_key(member.local_endpoint, member.remote_endpoint) == key
                        and endpoint.port in (None, 0, member.local_endpoint.port)):
                    return member
        return None

    def _check_quic_target(self, endpoint, target):
        if self._recovering is not None and self._primary_target(endpoint, target):
            self._recovery_endpoint()
        elif not self._available(endpoint, target):
            raise ConnectionError("QUIC pool target no longer permitted")

    def _check_quic_member(self, member, endpoint, target):
        owner = self.connection
        self._check_quic_target(endpoint, target)
        if (self._stopping or owner._close_requested or not member._can_send() or not member._can_receive()
                or path_key(member.local_endpoint, member.remote_endpoint) != path_key(endpoint, target)
                or not self._permitted_peer(member) or member.quic_association.negotiated_alpn != self._quic_alpn):
            raise ConnectionError("QUIC replacement changed path, peer or application protocol")
        self._validate_path(member, owner.connection_context)
        if self._policy_context is not None:
            self._validate_path(member, self._policy_context)

    async def _establish_path(self, endpoint, target):
        owner = self.connection
        template = self._template()
        if owner.protocol == "quic":
            # No cross-group join or application data in a new handshake.
            template.transport_properties.default_property("_pytaps.quicReuseAssociation")
        peer = target.clone().with_protocol(owner.protocol)
        template.remote_endpoints = [network_views.pin(peer, endpoint)]
        template.local_endpoints = [endpoint]
        member = await template.initiate()
        self._joining = endpoint, member, target
        try:
            await member.wait_ready()
            if member._is_terminal() or owner._is_terminal():
                raise ConnectionError("Pool path withdrawn during establishment")
            local = member.local_endpoint
            remote = member.remote_endpoint
            if (member.protocol != owner.protocol
                    or (remote.address, remote.port, remote.host_name) != (peer.address, peer.port, peer.host_name)
                    or local.interface != endpoint.interface or local._attachment != endpoint._attachment
                    or not owner._system_addresses_equal(local.address, endpoint.address)):
                raise ConnectionError("Pool replacement changed path, protocol or peer")
            if owner.protocol == "quic":
                self._check_quic_member(member, endpoint, target)
                # Socket pinning applies to this open, not future migrations.
                association = member.quic_association
                association._migration_locals = tuple(ep.clone() for ep in owner._originating_preconnection.local_endpoints)
                association._migration_remote = next((ep.clone() for ep in self._targets
                                                       if remote_matches(ep, remote, "quic")
                                                       and network_views.matches(ep, local)), None)
                if self._recovering and self._same_peer(target, self._recovering.remote_endpoint):
                    association._migration_dns_names = self._recovering.quic_association._migration_dns_names
            else:
                self._validate_path(member, owner.connection_context)
                if self._policy_context is not None:
                    self._validate_path(member, self._policy_context)
            self._sync_properties(member)
            return member
        except BaseException:
            self._discard(member, "Pool handover interrupted")
            raise
        finally:
            self._joining = None

    def _sync_properties(self, member):
        for prop, value in self.connection.transport_properties.get_connection_properties().items():
            if prop not in {"maxRecvRate", "multipathPolicy"} and member.transport_properties.get(prop) != value:
                member.set_property(prop, value)

    async def _switch_path(self):
        owner = self.connection
        await asyncio.sleep(0)
        try:
            async with asyncio.timeout(self.HANDOVER_TIMEOUT):
                if self._repair is not None:
                    await asyncio.gather(self._repair, return_exceptions=True)
                retry_delay = self.REPAIR_DELAY
                while True:
                    self._path_update.clear()
                    retry = False
                    for endpoint, peer in self._alternatives():
                        try:
                            async with asyncio.timeout(self.PATH_TIMEOUT):
                                member = await self._open_path(endpoint, peer)
                        except (OSError, ValueError, RuntimeError) as error:
                            owner._record_event("pool_path_failed", error=repr(error), interface=endpoint.interface)
                            # A carrier-up notification may precede address,
                            # route or neighbor readiness. Retry the path,
                            # never a failed Send or a rejected security policy.
                            if isinstance(error, (TimeoutError, ConnectionRefusedError)) or getattr(error, "errno", None) in {
                                errno.EADDRNOTAVAIL, errno.ENETDOWN, errno.ENETUNREACH, errno.EHOSTUNREACH,
                            }:
                                retry = True
                            if self._path_update.is_set():
                                break
                            continue
                        self._select_path(member)
                        self._update_effects()
                        self._handover = None
                        if self._needs_repair():
                            self._repair = self.loop.create_task(self._replenish())
                        self._release_held()
                        return owner._current_path.copy()
                    # Permit a brief gap between link-down and link-up events.
                    if retry:
                        try:
                            await asyncio.wait_for(self._path_update.wait(), retry_delay)
                        except asyncio.TimeoutError:
                            retry_delay = min(1, retry_delay * 2)
                    else:
                        await self._path_update.wait()
        except Exception as error:
            owner.abort(ConnectionError(f"No usable pool handover path: {error or 'timeout'}"))

    def _expire_held(self, call_id):
        entry, _ = self._held.pop(call_id)
        self.connection._queue_send_event("expired", entry["context"], send_call_id=call_id)

    def _release_held(self, *, closing=False):
        held, self._held = self._held, {}
        for call_id, (entry, timer) in held.items():
            if timer:
                timer.cancel()
            if closing:
                self.connection._queue_send_event("send_error", entry["context"],
                                                  ConnectionError("Closed during handover"), send_call_id=call_id)
            else:
                self.connection._dispatch_send(entry)

    def cancel_handover(self):
        if self._handover is not None:
            self._handover.cancel()
        self._release_held(closing=True)

    def send(self, data, message_context, end_of_message, send_call_id):
        self.check_policy()
        if self._handover is not None:
            if self.connection._close_requested:
                # Close may flush a batch after cancelling the path change.
                raise ConnectionError("Closed during handover")
            # Only Sends not yet assigned to a transport may cross the gap.
            timer = None
            if message_context.lifetime is not None:
                delay = message_context.created_at + message_context.lifetime - time.monotonic()
                timer = self.loop.call_later(delay, self._expire_held, send_call_id)
            self._held[send_call_id] = (dict(data=data, context=message_context, end_of_message=end_of_message,
                                             send_call_id=send_call_id), timer)
            return
        if not self._live:
            raise ConnectionError("No eligible pool member")
        size = max(1, len(data)) if isinstance(data, (bytes, bytearray, memoryview)) else 1
        if self.concurrent:
            member = self._scheduler.choose(self._live, size, self.connection.transport_properties.get("multipathPolicy"))
        elif self.handover_enabled:
            member = next(m for m in self._live if self._primary(m))
        else:
            member = self._live[0]
        self._live.rotate(-self._live.index(member) - 1)
        # Once handed to a transport, a failed Send may already have reached
        # the peer. Fail over subsequent Sends, never replay the failed one.
        member.transports[0]._coerce_message_context(message_context, end_of_message=end_of_message)
        context = copy(message_context)
        context._pool_call = send_call_id
        context._pool_size = size
        member._enqueue_send_action(data, context, end_of_message)
        self._scheduler.assigned(member, size)

    def _complete(self, member, kind, context, reason=None):
        self._scheduler.completed(member, context._pool_size)
        call_id = context._pool_call
        call = self.connection._send_calls.get(call_id)
        if call is not None:
            self.connection._queue_send_event(kind, call["context"], reason, send_call_id=call_id)
        # A live switch to Handover stops assigning work to secondary
        # sockets immediately. Keep them abortable until their Sends drain.
        if (self.handover_enabled and not self.concurrent
                and member in self._live and not self._primary(member)
                and not member._send_calls and self._handover is None):
            self._retire(member)

    async def _sent(self, context, member):
        self._complete(member, "sent", context)

    async def _expired(self, context, member):
        self._complete(member, "expired", context)

    async def _error(self, context, reason, member):
        self._complete(member, "send_error", context, reason)

    async def _pump(self, member):
        try:
            while member in self._live:
                message = await member.receive()
                if not message.end_of_message:
                    raise ConnectionError("A pooled Framer must deliver complete Messages")
                if self._stopping or member not in self._live:
                    return
                # A retired member can leave a complete Message queued.
                # Replacements may not grow that queue beyond the pool size.
                while len(self._credits) >= self.target:
                    await self._wait_for_credit(member, self._credits[0])
                consumed = self.loop.create_future()
                self._credits.append(consumed)
                context = message.context
                final = context.final
                context.final = context.ordered = False
                if isinstance(message.data, (bytes, memoryview)):
                    self._decoded_bytes += len(message.data)
                self._enqueue_decoded(message.data, context, True)
                await self._wait_for_credit(member, consumed)
                if final:
                    raise EOFError("Pool member reached its final Message")
        except Exception as error:
            self._retire(member, error)

    @staticmethod
    async def _wait_for_credit(member, consumed):
        # A partial Receive or a slow application must not hide a dead
        # member from the repair loop. Only the public reader frees credit.
        await asyncio.wait((consumed, member._closed_waiter), return_when=asyncio.FIRST_COMPLETED)
        if member._is_terminal():
            raise member.last_error or ConnectionError("Pool member closed")

    async def read(self, minimum, maximum, *, waiter=None):
        def release():
            if not self._partial_frame:
                consumed = self._credits.popleft()
                if not consumed.done():
                    consumed.set_result(None)

        await self._read_decoded(minimum, maximum, waiter, on_consume=release)

    def message_size_limits(self):
        if not self._live:
            return dict.fromkeys(("singularTransmissionMsgMaxLen", "sendMsgMaxLen", "recvMsgMaxLen"), 0)
        limits = [member._send_limits() for member in self._live]
        return {key: min(item[key] for item in limits) for key in limits[0]}

    def _configure_receive_rate(self):
        self._recv_window.configure(self.connection.transport_properties.get("maxRecvRate"))
        # Sibling pools share the window but not their Receive waiters.
        self._wake_receive_waiter()

    def _update_effects(self):
        self.connection._backend_property_effects = self._live[0]._backend_property_effects.copy()
        if self.handover_enabled:
            policy = self.connection.transport_properties.get("multipathPolicy")
            self._record_property_effect("multipathPolicy", f"enforced-{policy.lower()}")
        for name, window in (("maxSendRate", self._send_window), ("maxRecvRate", self._recv_window)):
            self._record_property_effect(name, "disabled" if window.byte_limit is None else "applied:pool-window")

    def apply_connection_properties(self, *, strict_property=None):
        if strict_property is None:
            return
        # A member may have detached synchronously, before its reader wakes.
        self.check_policy()
        if not self._live:
            if strict_property == "maxRecvRate":
                self._configure_receive_rate()
            if strict_property == "maxSendRate":
                self._send_window.configure(self.connection.transport_properties.get("maxSendRate"))
            return
        properties = self.connection.transport_properties
        explicit = strict_property in properties.explicit_connection_properties
        value = properties.get(strict_property)
        if strict_property == "multipathPolicy":
            self._scheduler.reset()
            if not self.concurrent:
                if self._joining is not None and self._handover is None:
                    self._joining[1].abort(ConnectionError("Concurrent pool policy disabled"))
                for member in tuple(self._live):
                    if not self._primary(member) and not member._send_calls:
                        self._retire(member)
            self._schedule_repair()
        elif strict_property == "maxRecvRate":
            self._configure_receive_rate()
        else:
            self._set_member_property(strict_property, value, explicit)
            if strict_property == "maxSendRate":
                # Only the first configure() on a shared window sees a
                # change. Wake blocked writers on every other member too.
                for member in self._live:
                    transport = member.transports[0]
                    if member.protocol == "udp":
                        transport._wake_datagram_writers()
                    else:
                        transport._wake_next_writer()
        self._update_effects()

    def _set_member_property(self, prop, value, explicit):
        # Clones already commit atomically within one group. New paths
        # have their own groups, so roll those back together as well.
        applied = {}
        try:
            for member in self._live:
                target = member if prop == "connPriority" else member.connection_group
                if target in applied:
                    continue
                setter = member._set_local_connection_property if target is member else target.set_property
                props = member.transport_properties
                previous = props.get(prop), prop in props.explicit_connection_properties
                setter(prop, value, explicit=explicit)
                applied[target] = setter, previous
        except Exception:
            for setter, (old, was_explicit) in reversed(applied.values()):
                setter(prop, old, explicit=was_explicit)
            raise

    async def _shutdown(self, *, abort):
        # A cancelled opening race and Abort can both request teardown.
        if self._cleanup is None:
            self._cleanup = self.loop.create_task(self._finish(abort))
        await asyncio.shield(self._cleanup)

    async def _finish(self, abort):
        self._stopping = True
        self.cancel_handover()
        if self._handover is not None:
            await asyncio.gather(self._handover, return_exceptions=True)
            self._handover = None
        self._recovering = None
        if self._policy_context is not None:
            self._policy_context._policy_dependents.discard(self.connection)
            self._policy_context = None
        if self._repair is not None:
            self._repair.cancel()
            await asyncio.gather(self._repair, return_exceptions=True)
            self._repair = None
        readers = tuple(self._readers)
        for task in readers:
            task.cancel()
        if abort:
            for member in self._members:
                member.abort("Pool stopped")
        else:
            results = await asyncio.gather(*(m.close() for m in self._members), return_exceptions=True)
            for member, result in zip(self._members, results):
                if isinstance(result, BaseException):
                    member.abort(result)
        await asyncio.gather(*readers, *self._reapers, *(self._release(m) for m in self._members),
                             return_exceptions=True)
        self._live.clear()
        self._members.clear()
        self._scheduler = PoolScheduler(self.connection)
        self._credits.clear()
        self.framer_buffer.clear()
        self._decoded_bytes = 0
        self._wake_receive_waiter()

    @staticmethod
    async def _release(member):
        await member.wait_closed()
        # A TCP abort can report Closed before asyncio returns the socket or
        # stops its Framer. Do not retain callbacks into the public Connection.
        member.sent = member.expired = member.send_error = None
        for transport in member.transports:
            if member.protocol in {"tcp", "tls-tcp", "udp"}:
                await transport._cancel_send_tasks()
                await transport._wait_for_raw_close()
            await asyncio.gather(transport._stop_framers(), return_exceptions=True)

    async def abort(self, reason):
        await self._shutdown(abort=True)

    async def close(self):
        await self._shutdown(abort=False)
        self.connection._report_closed()
