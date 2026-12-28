import asyncio
import ipaddress
import socket
import ssl
from collections import deque

try:
    import netifaces
except ImportError:
    netifaces = None

from . import network_views, transports as transport_impl
from .connection import Connection
from .endpoint import RemoteEndpoint
from .listener_views import ListenerViews, multicast_membership
from .rendezvous_checks import peer_checks
from .resolver import endpoint_addresses as resolve_addresses
from .multicast import (
    do_join,
    do_leave,
    join_subscription,
    leave_subscription,
)
from .transports import QuicAssociationManager, TcpTransport, UdpTransport
from .tls_listener import TicketCache, TLSBinding
from .transportProperties import PreferenceLevel, get_protocol_capabilities
from .udp import checksum_mode, open_udp_endpoint, peer_dscp_effect, send_with_controls, set_udp_reading, start_udp_metadata_reader
from .utility import (
    EVENT_HISTORY_LIMIT,
    ConnectionState,
    build_protocol_candidates,
    constrained_bindings,
    current_task_or_none,
    has_path_constraints,
    path_satisfies_constraints,
    schedule_callback,
    setup_logger,
)

logger = setup_logger(__name__, "cyan")

POLICY_RECONCILE_RETRY_BASE_DELAY = 0.25
POLICY_RECONCILE_RETRY_MAX_DELAY = 5.0


def _require_netifaces():
    if netifaces is None:
        raise ImportError(
            "Interface-constrained listeners require the 'netifaces' package."
        )


class _MulticastSource:
    """Fan one publisher's live datagrams out to independent receive queues."""

    def __init__(self, listener, key, mode, membership):
        self.listener = listener
        self.key = key
        self.membership = membership
        self.checksum_mode = mode
        self.members = {}

    def attach(self, connection):
        transport = UdpTransport(connection, connection.local_endpoint, connection.remote_endpoint)
        transport.checksum_mode = self.checksum_mode
        self.members[connection] = transport
        connection._multicast_source = self
        return transport

    def detach(self, connection):
        primary = next(iter(self.members)) is connection
        transport = self.members.pop(connection)
        connection._multicast_source = None
        if connection in self.listener._accepted_connections:
            self.listener._accepted_connections.remove(connection)
        if not self.members:
            self.listener._forget_multicast_source(self)
        elif primary:
            # Keep the in-progress measurement across a change of receiver.
            next(iter(self.members.values()))._take_over_ingress(transport)

    def migrate(self, membership, local):
        if self.membership != membership:
            del self.listener._multicast_sources[self.key]
            self.membership = membership
            self.key = (membership, *self.key[1:])
            self.listener._multicast_sources[self.key] = self
        for connection, transport in self.members.items():
            previous = connection.local_endpoint
            if previous._attachment == local._attachment and previous.address == local.address:
                continue
            connection.local_endpoint = local.clone()
            connection.local_endpoints = [connection.local_endpoint]
            network_views.pin(connection.remote_endpoint, local)
            connection.remote_endpoints = [connection.remote_endpoint]
            transport.local_endpoint = connection.local_endpoint
            transport.remote_endpoint = connection.remote_endpoint
            transport._reset_ingress()
            connection.note_path_change(local_address=local.address, local_port=local.port)
            connection._record_event("multicast_subscription_migrated", interface=local.interface,
                                     networkView=local.network_view, networkId=local._attachment.network)

    def datagram_received(self, data, addr, *, ecn, arrival, ingress_path):
        # Observe ingress exactly once, before queue limits or Framer work.
        primary, *clones = self.members.values()
        primary.datagram_received(data, addr, ecn=ecn, arrival=arrival, ingress_path=ingress_path)
        for clone in clones:
            clone._deliver_datagram(data, addr, ecn)


class Listener:
    """The TAPS listener class.

    Attributes:
        preconnection (Preconnection, required):
                Preconnection object from which this Connection
                object was created.
    """

    def __init__(self, preconnection, *, action=None):
        # Initializations
        preconnection._framer_configuration_locked = True
        self.preconnection = preconnection._copy_configuration(
            action=action or "listen",
            security_role="listener",
        )
        self.preconnection._framer_configuration_locked = True
        self.local_endpoints = [
            endpoint.clone() for endpoint in self.preconnection.local_endpoints
        ]
        self.remote_endpoints = [
            endpoint.clone() for endpoint in self.preconnection.remote_endpoints
        ]
        self.local_endpoint = (
            self.local_endpoints[0] if self.local_endpoints else None
        )
        self.remote_endpoint = (
            self.remote_endpoints[0] if self.remote_endpoints else None
        )
        self.transport_properties = self.preconnection.transport_properties.clone()
        self.security_parameters = self.preconnection.security_parameters
        self.security_context = self.preconnection.security_context
        self.connection_context = self.preconnection.connection_context
        self.loop = self.preconnection.loop
        self._tls_tickets = TicketCache(self.security_parameters, self.loop,
                                        isolated=self.transport_properties.get("isolateSession"))
        self.framers = tuple(self.preconnection.framers)
        self._multicast_sources = {}
        self._draining_multicast = []
        self._multicast_stopping = False
        self._multicast_groups = {}
        self._multicast_source_opens = set()
        self.protocol = None
        self.quic_association = None
        self.listen_task = None
        self._rendezvous_udp_bindings = getattr(preconnection, "_rendezvous_udp_bindings", {})
        self.state = ConnectionState.ESTABLISHING
        self._listen_waiter = self.loop.create_future()
        self._connection_waiters = []
        self._accepted_connections = []
        self._new_connection_limit = float("inf")
        self._resolved_remote_constraints = [
            endpoint.clone() for endpoint in self.remote_endpoints
        ]
        self._servers = []
        self._datagram_transports = []
        self._binding_records = []
        self._join_ctx = None
        self._draining_quic_bindings = {}
        self._binding_ports = {}
        self._views = ListenerViews(self)
        self._protocol_candidates = []
        self._system_policy_paths = []
        self._policy_reconcile_requested = False
        self._policy_reconcile_task = None
        self._policy_reconcile_retry_handle = None
        self._policy_reconcile_retry_attempt = 0
        self._policy_reconcile_last_error = None
        self._multicast_refresh_interfaces = set()
        self._resources_closed = False
        self._stopped_waiter = self.loop.create_future()
        self.last_error = None
        self._event_history = deque(maxlen=EVENT_HISTORY_LIMIT)
        self._event_count = 0
        self._context_listening_recorded = False
        self._context_detached = False
        self.connection_context.attach_listener(self)

        # Callbacks
        self.stopped = self.preconnection.stopped
        self.listen_error = self.preconnection.listen_error
        self.establishment_error = self.preconnection.establishment_error
        self.connection_received = self.preconnection.connection_received
        self.initiate_error = self.preconnection.initiate_error
        self.ready = self.preconnection.ready

    async def wait_listening(self, timeout=None):
        waiter = asyncio.shield(self._listen_waiter)
        if timeout is None:
            await waiter
        else:
            await asyncio.wait_for(waiter, timeout)
        return self

    def set_new_connection_limit(self, limit):
        if (
            limit is None
            or limit == "Infinite"
            or limit == float("inf")
        ):
            self._new_connection_limit = float("inf")
            return self
        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or limit < 0
        ):
            raise ValueError(
                "New Connection Limit must be a non-negative Integer or Infinite"
            )
        self._new_connection_limit = limit
        return self

    def accept(self, timeout=None):
        """Return a cancellable Future for the next accepted Connection."""
        waiter = self.loop.create_future()
        if self.state is ConnectionState.CLOSED:
            waiter.set_exception(self.last_error or ConnectionAbortedError("Listener stopped"))
        elif self._accepted_connections:
            waiter.set_result(self._accepted_connections.pop(0))
        else:
            self._connection_waiters.append(waiter)

            def expire():
                if not waiter.done():
                    waiter.set_exception(TimeoutError())

            timer = self.loop.call_later(timeout, expire) if timeout is not None else None

            def cleanup(_):
                if timer is not None:
                    timer.cancel()
                if waiter in self._connection_waiters:
                    self._connection_waiters.remove(waiter)

            waiter.add_done_callback(cleanup)
        return waiter

    def _record_event(self, name, **details):
        event = {
            "name": name,
            "state": self.state.name.title(),
            "details": details,
        }
        self._event_history.append(event)
        self._event_count += 1
        self.connection_context.record_event(
            name,
            source="listener",
            state=event["state"],
            details=details,
        )
        return event

    def _detach_from_connection_context(self):
        if self._context_detached:
            return
        self.connection_context.detach_listener(
            self,
            was_listening=self._context_listening_recorded,
        )
        self._context_detached = True

    def _mark_listening(self):
        self.state = ConnectionState.ESTABLISHED
        if not self._context_listening_recorded:
            self.connection_context.mark_listener_listening()
            self._context_listening_recorded = True
        self._record_event(
            "listening",
            protocol=self.protocol,
            local_endpoint=self.local_endpoint,
        )
        if not self._listen_waiter.done():
            self._listen_waiter.set_result(self)

    def _mark_stopped(self):
        if self.state is ConnectionState.CLOSED and self._stopped_waiter.done():
            return
        self.state = ConnectionState.CLOSED
        if not self._listen_waiter.done():
            self._listen_waiter.set_exception(ConnectionAbortedError("Listener stopped"))
            self._listen_waiter.exception()
        self._record_event("stopped", last_error=str(self.last_error) if self.last_error else None)
        self._detach_from_connection_context()
        if not self._stopped_waiter.done():
            self._stopped_waiter.set_result(self)
        for waiter in self._connection_waiters:
            if not waiter.done():
                waiter.set_exception(ConnectionAbortedError("Listener stopped"))
        self._connection_waiters.clear()
        if self.connection_received is None:
            for unclaimed in list(self._accepted_connections):
                unclaimed.abort("Listener stopped before accept")
        self._accepted_connections.clear()

    def _fail_listen(self, error):
        if self.state is ConnectionState.CLOSED:
            return
        self.last_error = error
        self.state = ConnectionState.CLOSED
        self._record_event("establishment_error", error=str(error))
        self._detach_from_connection_context()
        if not self._listen_waiter.done():
            self._listen_waiter.set_exception(error)
            self._listen_waiter.exception()
        if not self._stopped_waiter.done():
            self._stopped_waiter.set_result(self)
        for waiter in self._connection_waiters:
            if not waiter.done():
                waiter.set_exception(error)
        self._connection_waiters.clear()
        if not self.preconnection._rendezvous_mode:
            schedule_callback(
                self.loop,
                self.establishment_error,
                (error, self),
                (self,),
                (),
            )
            schedule_callback(
                self.loop,
                self.listen_error,
                (error, self),
                (self,),
                (),
            )

    @staticmethod
    def _addresses_equal(first, second):
        if first is None or second is None:
            return first == second
        try:
            return ipaddress.ip_address(first) == ipaddress.ip_address(second)
        except ValueError:
            return str(first).casefold() == str(second).casefold()

    def _connection_matches_remote_constraints(self, connection):
        local = connection.local_endpoint
        if self._views.enabled and local:
            for record in self._binding_records:
                if ("peers" in record and self._endpoint_key(record["endpoint"]) == self._endpoint_key(local)
                        and (not local.is_multicast or
                             record.get("membership") == connection._multicast_source.membership)):
                    return self._views.admits(record, connection)
            return False
        return self._matches_remote(connection.remote_endpoint, connection.protocol)

    def _matches_remote(self, remote, protocol, *, strict_port=False, constraints=None):
        if constraints is None:
            constraints = self._resolved_remote_constraints
        if not constraints:
            return True
        if remote is None:
            return False
        for constraint in constraints:
            if (
                constraint.protocol is not None
                and constraint.protocol != protocol
            ):
                continue
            address = constraint.effective_address()
            if (
                address is not None
                and not self._addresses_equal(address, remote.effective_address())
            ):
                continue
            port = constraint.effective_port(protocol)
            if (
                port is not None
                and port != remote.port
                and (strict_port or not self.preconnection._rendezvous_mode)
            ):
                continue
            return True
        return False

    def _reject_connection(self, connection, reason):
        connection._report_connection_error(ConnectionAbortedError(reason))
        if connection._ready_waiter.done():
            connection._ready_waiter.exception()

    def _new_connection(self, *, connection_context=None, multicast_source=None, multicast_local=None):
        template = self.preconnection.clone()
        if multicast_source is not None:
            template.local_endpoint = multicast_local or self.local_endpoint
            template.remote_endpoint = multicast_source
            template._rendezvous_mode = False
        if connection_context is not None:
            template.connection_context = connection_context
        elif self.transport_properties.get("isolateSession"):
            template.connection_context = self.connection_context.isolated()
            template.connection_context.register_preconnection()
        return Connection(template)

    def _deliver_connection(self, connection):
        if self.state is not ConnectionState.ESTABLISHED or (
            self._multicast_stopping and connection._multicast_source is not None
        ):
            self._reject_connection(connection, "Listener is not accepting connections")
            return False
        if not path_satisfies_constraints(
            connection.local_endpoint, self.transport_properties, self.connection_context
        ):
            self._reject_connection(connection, "Local path no longer satisfies Listener constraints")
            return False
        if not self._connection_matches_remote_constraints(connection):
            self._reject_connection(
                connection,
                "Remote Endpoint does not satisfy Listener constraints",
            )
            return False
        if self._new_connection_limit == 0:
            self._reject_connection(
                connection,
                "Listener New Connection Limit reached",
            )
            return False

        if connection.protocol == "udp" and connection.local_endpoint and connection.local_endpoint.is_multicast:
            # Only admitted, fully initialized sources take a peer slot.
            membership = connection._multicast_source.membership
            group = self._multicast_groups.get(membership, connection.connection_group)
            try:
                group.add_connection(connection, from_peer=True)
            except (RuntimeError, ValueError) as error:
                self._reject_connection(connection, str(error))
                return False
            self._multicast_groups[membership] = group
        network_views.pin(connection.remote_endpoint, connection.local_endpoint)
        connection._mark_passive_ready()
        if self._new_connection_limit != float("inf"):
            self._new_connection_limit -= 1
        while self._connection_waiters:
            waiter = self._connection_waiters.pop(0)
            if not waiter.done():
                waiter.set_result(connection)
                break
        else:
            self._accepted_connections.append(connection)
        if not self.preconnection._rendezvous_mode:
            self._notify_connection_received(connection)
        return True

    def _notify_connection_received(self, connection):
        self._record_event("connection_received", remote_endpoint=connection.remote_endpoint)
        schedule_callback(self.loop, self.connection_received, (connection,))

    def _finish_multicast_rendezvous(self):
        self.preconnection._rendezvous_mode = False
        self.connection_received = self.preconnection.connection_received
        self.stopped = self.preconnection.stopped
        for connection in list(self._accepted_connections):
            self._notify_connection_received(connection)

    def get_properties(self):
        return {
            "localEndpoints": [endpoint.clone() for endpoint in self.local_endpoints],
            "remoteEndpoints": [endpoint.clone() for endpoint in self.remote_endpoints],
            "selection": self.transport_properties.get_selection_properties(),
            "connection": self.transport_properties.get_connection_properties(),
            "connectionContext": self.connection_context.get_snapshot(),
            "security": (
                self.security_parameters.get_configuration()
                if self.security_parameters else {}
            ),
            "readOnly": {
                "state": self.state.name,
                "connState": self.state.name.title(),
                "protocol": self.protocol,
                "localEndpoint": self.local_endpoint,
                "remoteEndpoint": self.remote_endpoint,
                "securityAvailable": self.security_context is not None,
                "tlsSessionCacheSize": len(self._tls_tickets.entries) if self._tls_tickets.managed else None,
                "tlsTicketGeneration": self._tls_tickets.generation,
                "pendingConnections": len(self._accepted_connections),
                "pendingAccepts": len(self._connection_waiters),
                "newConnectionLimit": (
                    "Infinite"
                    if self._new_connection_limit == float("inf")
                    else self._new_connection_limit
                ),
                "systemPolicyPaths": [
                    endpoint.clone()
                    for endpoint in self._system_policy_paths
                ],
                "boundLocalEndpoints": [
                    record["endpoint"].clone()
                    for record in self._binding_records
                ],
                "drainingLocalEndpoints": [
                    endpoint.clone()
                    for endpoint in self._draining_quic_bindings.values()
                ] + [
                    record["endpoint"].clone() for record in self._views.draining.values()
                    if record["kind"] == "datagram"
                ],
                "multicastSubscriptions": [
                    {
                        "group": record["endpoint"].multicast_group,
                        "source": record["endpoint"].multicast_source,
                        "port": record["endpoint"].port,
                        "interface": record.get("multicastInterface"),
                        **({"networkView": record["endpoint"].network_view,
                            "device": record["endpoint"].interface,
                            "pvdId": record["endpoint"]._attachment.pvd}
                           if record["endpoint"].network_view else {}),
                    }
                    for record in self._binding_records
                    if record["kind"] == "multicast"
                ],
                "wildcardBinding": any(
                    endpoint.effective_address() is None
                    and endpoint.host_name is None
                    and endpoint.interface is None
                    and not endpoint.is_multicast
                    for endpoint in self.local_endpoints
                ),
                "pathReconciliationInProgress": (
                    self._policy_reconcile_task is not None
                    and not self._policy_reconcile_task.done()
                ),
                "pathReconciliationRetryScheduled": (
                    self._policy_reconcile_retry_handle is not None
                    and not self._policy_reconcile_retry_handle.cancelled()
                ),
                "pathReconciliationRetryAttempt": (
                    self._policy_reconcile_retry_attempt
                ),
                "pathReconciliationError": (
                    str(self._policy_reconcile_last_error)
                    if self._policy_reconcile_last_error
                    else None
                ),
                "connectionContext": self.connection_context.get_snapshot(),
                "eventCount": self._event_count,
                "lastEvent": self._event_history[-1] if self._event_history else None,
                "lastError": str(self.last_error) if self.last_error else None,
            },
        }

    def get_property(self, prop, default=None):
        canonical = prop
        read_only = self.get_properties()["readOnly"]
        if canonical in read_only:
            return read_only.get(canonical, default)
        return self.transport_properties.get_property(prop, default)

    def get_event_history(self):
        """Return the latest 50 events in chronological order."""
        return list(self._event_history)

    def get_connection_context(self):
        return self.connection_context

    def rotate_tls_ticket_keys(self):
        """Replace admission contexts atomically; established connections keep their keys."""
        bindings = [r["tls_binding"] for r in self._binding_records if "tls_binding" in r]
        if not bindings or self.state is not ConnectionState.ESTABLISHED:
            raise RuntimeError("No active TLS/TCP listener")
        replacements = [(binding, binding.prepare()) for binding in bindings]
        for binding, context in replacements:
            binding.replace(context)
        self._tls_tickets.generation += 1
        return self._tls_tickets.generation

    def subscribe_monitoring(self, callback):
        self.connection_context.subscribe(callback, self.loop)
        return callback

    def unsubscribe_monitoring(self, callback):
        self.connection_context.unsubscribe(callback)
        return self

    def set_interface_policy(self, interface_id, **policy):
        self.connection_context.set_interface_policy(interface_id, **policy)
        return self

    def set_protocol_policy(self, protocol, **policy):
        self.connection_context.set_protocol_policy(protocol, **policy)
        return self

    def set_pvd_policy(self, pvd_id, **policy):
        self.connection_context.set_pvd_policy(pvd_id, **policy)
        return self

    def set_address_family_policy(self, family, preference_adjustment=0):
        self.connection_context.set_address_family_policy(
            family,
            preference_adjustment=preference_adjustment,
        )
        return self

    def note_alternate_remote(
        self,
        base_remote,
        alternate_remote,
        *,
        address_family=None,
        protocol=None,
        lifetime=None,
    ):
        self.connection_context.note_alternate_remote(
            base_remote,
            alternate_remote,
            address_family=address_family,
            protocol=protocol,
            lifetime=lifetime,
        )
        return self

    def get_monitoring_snapshot(self):
        return {
            "connectionContext": self.connection_context.get_snapshot(),
            "events": self.get_event_history(),
            "properties": self.get_properties(),
        }

    async def wait_stopped(self, timeout=None):
        waiter = asyncio.shield(self._stopped_waiter)
        if timeout is None:
            await waiter
        else:
            await asyncio.wait_for(waiter, timeout)
        return self

    @property
    def active_ports(self):
        """One representative Connection per multicast publisher, not per clone."""
        return {key: next(iter(source.members)) for key, source in self._multicast_sources.items()}

    def _forget_multicast_source(self, source):
        del self._multicast_sources[source.key]
        if not any(other.membership == source.membership for other in self._multicast_sources.values()):
            self._multicast_groups.pop(source.membership, None)
            for record in self._draining_multicast.copy():
                if record.get("membership") != source.membership:
                    continue
                self._draining_multicast.remove(record)
                try:
                    leave_subscription(record["resource"])
                except Exception:
                    # A binding error must not strand the last Connection in
                    # Closing or prevent cleanup of other memberships.
                    logger.exception("Could not release draining multicast subscription")

    def _multicast_source(self, remote_key, subscription=None):
        address, port = remote_key
        membership = None
        key = remote_key
        if self._views.enabled:
            # The exact endpoint is a one-join token. A delayed callback from
            # an old socket must not be attributed to its replacement.
            record = next((r for r in (*self._binding_records, *self._draining_multicast)
                           if r["endpoint"] is subscription and "membership" in r), None)
            if (not record or record["resource"].get("closed") or not self._views.eligible(subscription)
                    or subscription.multicast_source not in (None, address)
                    or not self._views.admits_peer(record, RemoteEndpoint().with_address(address).with_port(port))):
                return None
            membership = record["membership"]
            key = membership, address, port
        if key in self._multicast_sources:
            return self._multicast_sources[key]
        if self._multicast_stopping or self.state is not ConnectionState.ESTABLISHED:
            return None

        mode = checksum_mode(address, self.transport_properties, native_multicast=True, listener=True)
        remote = RemoteEndpoint().with_address(address).with_port(port)
        group = self._multicast_groups.get(membership)
        connection = self._new_connection(
            connection_context=group.connection_context if group else None,
            multicast_source=remote,
            multicast_local=subscription,
        )
        source = _MulticastSource(self, key, mode, membership)
        try:
            transport = source.attach(connection)
            self._multicast_sources[key] = source
            if transport.framer_stack is not None:
                self._start_multicast_source(transport)
            elif not transport.finish_passive_open(self):
                return None
            return source if source.members else None
        except Exception as error:
            connection._report_connection_error(error)
            raise

    def _start_multicast_source(self, transport):
        async def open_source():
            try:
                await transport.passive_open(None, self)
            except (Exception, asyncio.CancelledError) as error:
                await transport._close_raw()
                try:
                    await transport._stop_framers()
                except Exception:
                    logger.exception("Failed to stop multicast source Framer")
                if isinstance(error, asyncio.CancelledError):
                    transport.connection._report_connection_error(ConnectionAbortedError("Listener stopped"))
                    raise
                transport.connection._report_connection_error(error)

        task = self.loop.create_task(open_source())
        self._multicast_source_opens.add(task)
        task.add_done_callback(self._multicast_source_opens.discard)

    async def stop(self):
        if (
            self.state is ConnectionState.CLOSED
            and self._resources_closed
        ):
            return self

        self._multicast_stopping = True
        current_task = current_task_or_none()
        if (
            self.listen_task is not None
            and self.listen_task is not current_task
            and not self.listen_task.done()
        ):
            self.listen_task.cancel()
            await asyncio.gather(
                self.listen_task,
                return_exceptions=True,
            )
        if (
            self._policy_reconcile_task is not None
            and self._policy_reconcile_task is not current_task
            and not self._policy_reconcile_task.done()
        ):
            self._policy_reconcile_task.cancel()
            await asyncio.gather(
                self._policy_reconcile_task,
                return_exceptions=True,
            )
        self._policy_reconcile_task = None
        self._policy_reconcile_requested = False
        self._cancel_policy_reconcile_retry(reset=True)
        self._multicast_refresh_interfaces.clear()

        await self._close_owned_resources()
        if self._multicast_source_opens:
            opening = tuple(self._multicast_source_opens)
            for task in opening:
                task.cancel()
            await asyncio.gather(*opening, return_exceptions=True)
            # A task cancelled before its first turn cannot run open_source's cleanup.
            for connection in list(self.active_ports.values()):
                if not connection.active and connection.state is ConnectionState.ESTABLISHING:
                    connection.abort("Listener stopped before multicast source opened")
        was_closed = self.state is ConnectionState.CLOSED
        if not was_closed:
            self._mark_stopped()
            schedule_callback(self.loop, self.stopped, ())
        return self

    @staticmethod
    def _endpoint_key(endpoint):
        return (
            endpoint.interface,
            endpoint._attachment,
            endpoint.effective_address(),
            endpoint.port,
            endpoint.protocol,
        )

    @staticmethod
    def _endpoint_summary(endpoint):
        return {
            "interface": endpoint.interface,
            "networkView": endpoint.network_view,
            "address": endpoint.effective_address(),
            "port": endpoint.port,
            "protocol": endpoint.protocol,
        }

    def _matching_system_paths(self):
        if self._views.enabled:
            paths = []
            for index, local in self._views.candidates():
                key = (index, local.protocol, local.interface, local.network_view)
                local.port = self._views.ports.get(key, local.effective_port(local.protocol))
                paths.append(local)
            return paths
        system_endpoints = self.connection_context.get_system_local_endpoints()
        paths = []
        protocols = self._protocol_candidates or (
            [self.protocol] if self.protocol else [None]
        )
        for template_index, configured in enumerate(self.local_endpoints):
            if configured.is_multicast:
                continue
            configured_address = configured.effective_address()
            for system_endpoint in system_endpoints:
                if (
                    configured.interface is not None
                    and configured.interface
                    != system_endpoint.interface
                ):
                    continue
                if (
                    configured_address is not None
                    and not self._addresses_equal(
                        configured_address,
                        system_endpoint.effective_address(),
                    )
                ):
                    continue
                for protocol in protocols:
                    if (
                        configured.protocol is not None
                        and configured.protocol != protocol
                    ):
                        continue
                    path = system_endpoint.clone()
                    path.protocol = protocol
                    path.port = self._binding_ports.get(
                        (template_index, protocol),
                        configured.effective_port(protocol),
                    )
                    if not any(
                        self._endpoint_key(existing)
                        == self._endpoint_key(path)
                        for existing in paths
                    ):
                        paths.append(path)
        return paths

    def _refresh_system_policy_paths(self, *, record=True):
        current_paths = self._matching_system_paths()
        previous = {
            self._endpoint_key(endpoint): endpoint
            for endpoint in self._system_policy_paths
        }
        current = {
            self._endpoint_key(endpoint): endpoint
            for endpoint in current_paths
        }
        added = [
            current[key]
            for key in current.keys() - previous.keys()
        ]
        removed = [
            previous[key]
            for key in previous.keys() - current.keys()
        ]
        self._system_policy_paths = current_paths
        if record and (added or removed):
            self._record_event(
                "listener_paths_updated",
                added=[
                    self._endpoint_summary(endpoint)
                    for endpoint in added
                ],
                removed=[
                    self._endpoint_summary(endpoint)
                    for endpoint in removed
                ],
            )
        return added, removed

    def _handle_system_policy_update(self, changes):
        if self.state is ConnectionState.CLOSED:
            return
        self._views.update()
        for interface, change in changes.get("interfaces", {}).items():
            previous = change.get("previous")
            current = change.get("current") or {}
            if previous is None:
                continue
            previous_network = previous.get("networkId")
            current_network = current.get("networkId")
            if (
                previous_network != current_network
                and (
                    previous_network is not None
                    or current_network is not None
                )
                and any(
                    self._multicast_template_is_dynamic(endpoint)
                    and endpoint.interface == interface
                    for endpoint in self.local_endpoints
                )
            ):
                self._multicast_refresh_interfaces.add(interface)
        added, removed = self._refresh_system_policy_paths()
        affected_interfaces = {
            endpoint.interface
            for endpoint in (*added, *removed)
            if endpoint.interface is not None
        }
        affected_interfaces.update(
            changes.get("interfaces", {}).keys()
        )
        if affected_interfaces:
            self._record_event(
                "system_policy_changed",
                interfaces=sorted(affected_interfaces),
            )
        if self.state is not ConnectionState.ESTABLISHED:
            if self._views.enabled:
                self._policy_reconcile_requested = True
            return
        if not changes.get("interfaces") and not changes.get("pvds"):
            return
        self._cancel_policy_reconcile_retry(reset=True)
        self._policy_reconcile_requested = True
        if (
            self._policy_reconcile_task is None
            or self._policy_reconcile_task.done()
        ):
            self._policy_reconcile_task = self.loop.create_task(
                self._reconcile_system_policy_bindings()
            )

    async def _reconcile_system_policy_bindings(self):
        try:
            while self._policy_reconcile_requested:
                self._policy_reconcile_requested = False
                await self._reconcile_interface_bindings()
                await self._reconcile_multicast_bindings()
            recovered = self._policy_reconcile_retry_attempt > 0
            previous_error = self._policy_reconcile_last_error
            self._cancel_policy_reconcile_retry(reset=True)
            self._policy_reconcile_last_error = None
            if self.last_error is previous_error:
                self.last_error = None
            if recovered:
                self._record_event(
                    "listener_path_reconciliation_recovered"
                )
        except asyncio.CancelledError:
            raise
        except Exception as error:
            self.last_error = error
            self._policy_reconcile_last_error = error
            self._policy_reconcile_retry_attempt += 1
            retry_exponent = min(
                self._policy_reconcile_retry_attempt - 1,
                16,
            )
            retry_delay = min(
                POLICY_RECONCILE_RETRY_BASE_DELAY
                * (2 ** retry_exponent),
                POLICY_RECONCILE_RETRY_MAX_DELAY,
            )
            self._record_event(
                "listener_path_reconciliation_failed",
                error=str(error),
                retry_delay=retry_delay,
            )
            self._schedule_policy_reconcile_retry(retry_delay)

    def _cancel_policy_reconcile_retry(self, *, reset=False):
        handle = self._policy_reconcile_retry_handle
        if handle is not None:
            handle.cancel()
        self._policy_reconcile_retry_handle = None
        if reset:
            self._policy_reconcile_retry_attempt = 0

    def _schedule_policy_reconcile_retry(self, delay):
        self._cancel_policy_reconcile_retry()
        if self.state is not ConnectionState.ESTABLISHED:
            return
        self._policy_reconcile_retry_handle = self.loop.call_later(
            delay,
            self._run_policy_reconcile_retry,
        )

    def _run_policy_reconcile_retry(self):
        self._policy_reconcile_retry_handle = None
        if self.state is not ConnectionState.ESTABLISHED:
            return
        if (
            self._policy_reconcile_task is not None
            and not self._policy_reconcile_task.done()
        ):
            self._policy_reconcile_retry_handle = self.loop.call_soon(
                self._run_policy_reconcile_retry
            )
            return
        self._policy_reconcile_requested = True
        self._policy_reconcile_task = self.loop.create_task(
            self._reconcile_system_policy_bindings()
        )

    @staticmethod
    def _usable_policy_addresses(policy):
        if policy.get("available") is False:
            return []
        addresses = []
        for entry in policy.get("addresses", ()):
            address = (
                entry.get("address")
                if isinstance(entry, dict)
                else entry
            )
            if not address:
                continue
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if (
                parsed.is_unspecified
                or parsed.is_multicast
                or parsed.is_link_local
            ):
                continue
            normalized = str(parsed)
            if normalized not in addresses:
                addresses.append(normalized)
        return addresses

    @staticmethod
    def _normalize_multicast_interface_selector(selector, family):
        if selector is None:
            return None
        selector = str(selector).strip()
        if family == 6 and selector.isdigit():
            if int(selector) == 0:
                raise ValueError(
                    "IPv6 multicast interface index must not be zero"
                )
            return selector
        address, separator, scope = selector.partition("%")
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError as error:
            raise ValueError(
                f"Invalid multicast interface address: {selector}"
            ) from error
        if parsed.version != family:
            raise ValueError(
                "Multicast group and interface address families must match"
            )
        normalized = str(parsed)
        if separator:
            normalized = f"{normalized}%{scope}"
        return normalized

    @staticmethod
    def _multicast_interface_is_name(endpoint):
        interface = endpoint.interface
        if interface is None:
            return False
        group = ipaddress.ip_address(endpoint.multicast_group)
        if group.version == 6 and interface.isdigit():
            return False
        try:
            ipaddress.ip_address(interface.split("%", 1)[0])
        except ValueError:
            return True
        return False

    @staticmethod
    def _multicast_policy_addresses(policy, family):
        addresses = []
        for entry in policy.get("addresses", ()):
            address = (
                entry.get("address")
                if isinstance(entry, dict)
                else entry
            )
            if not address:
                continue
            address = str(address)
            try:
                parsed = ipaddress.ip_address(
                    address.split("%", 1)[0]
                )
            except ValueError:
                continue
            if (
                parsed.version != family
                or parsed.is_unspecified
                or parsed.is_multicast
            ):
                continue
            normalized = str(parsed)
            if "%" in address:
                normalized = (
                    f"{normalized}%{address.rsplit('%', 1)[1]}"
                )
            if normalized not in addresses:
                addresses.append(normalized)
        return addresses

    def _native_multicast_interface_selectors(
        self,
        interface,
        family,
    ):
        if family == 6:
            try:
                index = socket.if_nametoindex(interface)
            except OSError:
                index = 0
            if index:
                return [str(index)]
        _require_netifaces()
        addresses = netifaces.ifaddresses(interface)
        netifaces_family = (
            netifaces.AF_INET6 if family == 6 else netifaces.AF_INET
        )
        return self._multicast_policy_addresses(
            {"addresses": addresses.get(netifaces_family, ())},
            family,
        )

    def _multicast_interface_selectors(self, endpoint):
        group = ipaddress.ip_address(endpoint.multicast_group)
        explicit = getattr(
            self.preconnection,
            "multicast_interface_address",
            None,
        )
        if explicit is None:
            explicit = endpoint.address
        if explicit is not None:
            return [
                self._normalize_multicast_interface_selector(
                    explicit,
                    group.version,
                )
            ]
        if endpoint.interface is None:
            return [None]
        if not self._multicast_interface_is_name(endpoint):
            return [
                self._normalize_multicast_interface_selector(
                    endpoint.interface,
                    group.version,
                )
            ]

        policy = self.connection_context.interface_policy.get(
            endpoint.interface
        )
        if policy is not None and policy.get("available") is False:
            return []
        if group.version == 6:
            index = (policy or {}).get("index")
            if isinstance(index, int) and not isinstance(index, bool) and index > 0:
                return [str(index)]
            try:
                index = socket.if_nametoindex(endpoint.interface)
            except OSError:
                index = 0
            if index:
                return [str(index)]
        if policy is not None and "addresses" in policy:
            addresses = self._multicast_policy_addresses(
                policy,
                group.version,
            )
        else:
            addresses = self._native_multicast_interface_selectors(
                endpoint.interface,
                group.version,
            )
        return [
            self._normalize_multicast_interface_selector(
                address,
                group.version,
            )
            for address in addresses[:1]
        ]

    def _multicast_template_is_dynamic(self, endpoint):
        return (
            endpoint.is_multicast
            and endpoint.address is None
            and endpoint.interface is not None
            and getattr(
                self.preconnection,
                "multicast_interface_address",
                None,
            )
            is None
            and self._multicast_interface_is_name(endpoint)
        )

    async def _reconcile_interface_bindings(self):
        if self._views.enabled:
            await self._views.reconcile()
            self._refresh_system_policy_paths(record=False)
            return
        for template_index, template in enumerate(self.local_endpoints):
            if template.host_name is not None or template.is_multicast:
                continue
            if has_path_constraints(self.transport_properties):
                desired = {
                    endpoint.address: endpoint for endpoint in constrained_bindings(
                        template, self.transport_properties, self.connection_context
                    )
                }
            else:
                if template.interface is None or template.effective_address() is not None:
                    continue
                policy = self.connection_context.interface_policy.get(template.interface)
                if policy is None:
                    continue
                desired = {
                    address: template.clone().with_address(address)
                    for address in self._usable_policy_addresses(policy)
                }
            for protocol in self._protocol_candidates:
                if (
                    template.protocol is not None
                    and template.protocol != protocol
                ):
                    continue
                records = [
                    record
                    for record in self._binding_records
                    if (
                        record["templateIndex"] == template_index
                        and record["protocol"] == protocol
                    )
                ]
                existing_addresses = {
                    record["endpoint"].effective_address()
                    for record in records
                }
                for address in sorted(
                    desired.keys() - existing_addresses
                ):
                    endpoint = desired[address].clone()
                    started = await self._start_candidate(
                        protocol,
                        endpoint,
                        template_index=template_index,
                    )
                    if not started:
                        raise RuntimeError(
                            "Could not establish replacement "
                            f"{protocol} Listener binding on {address}"
                        )
                    self._record_event(
                        "listener_binding_added",
                        **self._endpoint_summary(endpoint),
                    )
                for record in records:
                    if (
                        record["endpoint"].effective_address()
                        not in desired
                    ):
                        summary = self._endpoint_summary(
                            record["endpoint"]
                        )
                        await self._close_binding(record)
                        self._record_event(
                            "listener_binding_removed",
                            **summary,
                        )
        self._refresh_system_policy_paths(record=False)

    async def _reconcile_multicast_bindings(self):
        if self._views.enabled:
            return
        if "udp" not in self._protocol_candidates:
            return
        processed_refreshes = set()
        for template_index, template in enumerate(self.local_endpoints):
            if not self._multicast_template_is_dynamic(template):
                continue
            force_refresh = (
                template.interface
                in self._multicast_refresh_interfaces
            )
            desired_interfaces = set(
                self._multicast_interface_selectors(template)
            )
            records = [
                record
                for record in self._binding_records
                if (
                    record["templateIndex"] == template_index
                    and record["kind"] == "multicast"
                )
            ]
            existing_interfaces = {
                record.get("multicastInterface")
                for record in records
            }
            interfaces_to_add = (
                desired_interfaces
                if force_refresh
                else desired_interfaces - existing_interfaces
            )
            for interface in sorted(
                interfaces_to_add,
                key=lambda value: value or "",
            ):
                endpoint = template.clone()
                endpoint.address = interface
                started = await self._start_candidate(
                    "udp",
                    endpoint,
                    template_index=template_index,
                )
                if not started:
                    raise RuntimeError(
                        "Could not establish replacement multicast "
                        f"subscription on {interface!r}"
                    )
                self._record_event(
                    "listener_binding_added",
                    **self._endpoint_summary(endpoint),
                    subscription_interface=interface,
                )
            for record in records:
                interface = record.get("multicastInterface")
                if (
                    force_refresh
                    or interface not in desired_interfaces
                ):
                    summary = self._endpoint_summary(
                        record["endpoint"]
                    )
                    await self._close_binding(record)
                    self._record_event(
                        "listener_binding_removed",
                        **summary,
                        subscription_interface=interface,
                    )
            if force_refresh:
                processed_refreshes.add(template.interface)
        self._multicast_refresh_interfaces.difference_update(
            processed_refreshes
        )

    async def _close_binding(self, record):
        resource = record["resource"]
        kind = record["kind"]
        if kind == "server":
            if "tls_binding" in record:
                record["tls_binding"].replace(None)
            resource.close()
            await self._wait_for_server_close(resource)
            if resource in self._servers:
                self._servers.remove(resource)
        elif kind == "datagram":
            record["handler"].stop_accepting()
            if resource in self._datagram_transports:
                self._datagram_transports.remove(resource)
            await asyncio.sleep(0)
        elif kind == "quic":
            await resource.stop_listener()
            if getattr(resource, "server", None) is not None:
                self._draining_quic_bindings[resource] = (
                    record["endpoint"].clone()
                )
            else:
                self._draining_quic_bindings.pop(resource, None)
        elif kind == "multicast":
            if self._multicast_stopping and any(
                source.membership == record.get("membership") for source in self._multicast_sources.values()
            ):
                # Stop admission, not traffic for already accepted publishers.
                self._draining_multicast.append(record)
            else:
                leave_subscription(resource)
        if record in self._binding_records:
            self._binding_records.remove(record)
        if "peers" in record:
            self._views.retire(record)
        if kind == "multicast" and self._join_ctx is resource:
            self._join_ctx = next(
                (
                    candidate["resource"]
                    for candidate in self._binding_records
                    if candidate["kind"] == "multicast"
                ),
                None,
            )
        if kind == "quic" and self.quic_association is resource:
            self.quic_association = next(
                (
                    candidate["resource"]
                    for candidate in self._binding_records
                    if candidate["kind"] == "quic"
                ),
                None,
            )

    def _quic_listener_drain_completed(self, association):
        self._draining_quic_bindings.pop(association, None)
        self._views.released(association)

    @staticmethod
    async def _wait_for_server_close(server):
        try:
            await asyncio.wait_for(server.wait_closed(), timeout=0.1)
        except TimeoutError:
            # Accepted Connections outlive their Listener by design.
            logger.debug(
                "Listener socket closed while accepted Connections remain active"
            )

    async def _close_owned_resources(self):
        if self._resources_closed:
            return

        for record in list(self._binding_records):
            await self._close_binding(record)
        if getattr(self, "_join_ctx", None) is not None:
            do_leave(self)
        if self.quic_association is not None:
            await self.quic_association.stop_listener()
            self.quic_association = None
        for transport in list(self._datagram_transports):
            transport.close()
        self._datagram_transports.clear()
        for server in list(self._servers):
            server.close()
        if self._servers:
            await asyncio.gather(
                *(
                    self._wait_for_server_close(server)
                    for server in self._servers
                ),
                return_exceptions=True,
            )
        self._servers.clear()
        self._binding_records.clear()
        await asyncio.sleep(0)
        self._resources_closed = True

    async def _resolve_remote_constraints(self):
        resolved = []
        for endpoint in self.remote_endpoints:
            if endpoint.effective_address() is not None:
                resolved.append(endpoint.clone())
                continue
            if endpoint.host_name is None:
                resolved.append(endpoint.clone())
                continue
            addresses = await resolve_addresses(self, endpoint.host_name, endpoint.effective_port(endpoint.protocol) or 0,
                                                endpoint.protocol, self.local_endpoints, common=True)
            for address in addresses:
                constraint = endpoint.clone()
                constraint.address = address
                resolved.append(constraint)
        self._resolved_remote_constraints = resolved

    def _store_binding(
        self,
        protocol,
        local_endpoint,
        resource,
        kind,
        template_index,
        **metadata,
    ):
        record = {
            "protocol": protocol,
            "endpoint": local_endpoint if "peers" in metadata else local_endpoint.clone(),
            "resource": resource,
            "kind": kind,
            "templateIndex": template_index,
        }
        record.update(metadata)
        self._binding_records.append(record)

    async def _start_candidate(
        self,
        protocol,
        local_endpoint,
        *,
        template_index,
        peers=None,
    ):
        if not path_satisfies_constraints(
            local_endpoint, self.transport_properties, self.connection_context
        ):
            return False
        local_endpoint.protocol = protocol
        port_key = (template_index, protocol)
        selected_port = local_endpoint.port if peers is not None else self._binding_ports.get(port_key)
        if selected_port is None:
            selected_port = local_endpoint.effective_port(protocol)
        local_endpoint.port = 0 if selected_port is None else selected_port
        ephemeral_port = local_endpoint.port == 0
        resource = None
        kind = None
        binding_metadata = {} if peers is None else {"peers": peers}

        if protocol == "udp":
            self.protocol = "udp"
            if local_endpoint.has_multicast_address and self.transport_properties.get("maxSendRate") != "Unlimited":
                raise NotImplementedError("maxSendRate is not supported for multicast UDP")
            logger.info(
                "UDP local endpoint: address %s port: %s",
                local_endpoint.address,
                local_endpoint.port,
            )
            check_addr = (
                ipaddress.ip_address(local_endpoint.address)
                if (
                    local_endpoint.address is not None
                    and not local_endpoint.is_multicast
                )
                else None
            )
            if local_endpoint.is_multicast or (
                check_addr is not None and check_addr.is_multicast
            ):
                if (
                    self.transport_properties.properties.get("direction")
                    != "Unidirectional Receive"
                ):
                    raise RuntimeError(
                        "Multicast listeners require direction "
                        "'Unidirectional Receive'."
                    )
                checksum_mode(local_endpoint.effective_address(), self.transport_properties,
                              native_multicast=True, listener=True)
                resource = join_subscription(
                    self,
                    local_endpoint=local_endpoint,
                    interface=local_endpoint.address,
                )
                kind = "multicast"
                if peers is not None:
                    binding_metadata["membership"] = multicast_membership(template_index, local_endpoint)
                binding_metadata["multicastInterface"] = resource[
                    "interface"
                ]
                if self._join_ctx is None:
                    self._join_ctx = resource
            else:
                binding = self._rendezvous_udp_bindings.get(template_index)
                mode = checksum_mode(local_endpoint.address, self.transport_properties, listener=True)
                handler = DatagramHandler(self, local_endpoint, binding=binding)
                if peers is not None:
                    handler.local_endpoint = local_endpoint
                if binding is not None:
                    if mode == "kernel-filter" and binding.checksum_mode != mode:
                        raise ValueError("STUN socket may already contain unchecked IPv4 UDP datagrams")
                    if (binding.checksum_mode == "kernel-filter"
                            and self.transport_properties.get("fullChecksumRecv") is PreferenceLevel.PROHIBIT):
                        raise ValueError("STUN socket already requires full UDP checksum coverage")
                    handler.checksum_mode = binding.checksum_mode
                    sock = binding.take_socket()
                    try:
                        resource, _ = await self.loop.create_datagram_endpoint(lambda: handler, sock=sock)
                    except BaseException:
                        sock.close()
                        raise
                else:
                    handler.checksum_mode = mode
                    resource, _ = await open_udp_endpoint(
                        self.loop, lambda: handler, mode,
                        local_addr=(local_endpoint.socket_address(), local_endpoint.port),
                        attachment=local_endpoint._attachment,
                    )
                self._datagram_transports.append(resource)
                binding_metadata["handler"] = handler
                if ephemeral_port:
                    sockname = resource.get_extra_info("sockname")
                    if sockname:
                        local_endpoint.port = sockname[1]
                kind = "datagram"
        elif protocol in {"tcp", "tls-tcp"}:
            if protocol == "tls-tcp" and self.security_context is None:
                logger.info(
                    "Skipping tls-tcp listener candidate on %s:%s because "
                    "no security context is configured.",
                    local_endpoint.address,
                    local_endpoint.port,
                )
                return False
            self.protocol = protocol
            logger.info(
                "TCP local endpoint: address %s port: %s",
                local_endpoint.address,
                local_endpoint.port,
            )
            fast_open = (protocol == "tcp" and not self.framers
                         and get_protocol_capabilities("tcp", self.transport_properties)["zeroRttMsg"])
            ssl_context = None
            if protocol == "tls-tcp":
                binding = TLSBinding(self._tls_tickets, self.preconnection)
                binding_metadata["tls_binding"] = binding
                ssl_context = binding.dispatcher()
            sock = None
            if local_endpoint._attachment:
                sock = network_views.listener_socket(local_endpoint, socket.SOCK_STREAM)
            try:
                addr = () if sock else (local_endpoint.socket_address(), local_endpoint.port)
                resource = await self.loop.create_server(
                    lambda: StreamHandler(self, protocol, local_endpoint, fast_open=fast_open),
                    *addr, sock=sock, start_serving=not fast_open, ssl=ssl_context,
                )
            except BaseException:
                if sock:
                    sock.close()
                raise
            if fast_open:
                try:
                    for sock in resource.sockets:
                        try:
                            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_FASTOPEN, 100)
                        except OSError:
                            if self.transport_properties.get("zeroRttMsg") is PreferenceLevel.REQUIRE:
                                raise
                            fast_open = False
                    await resource.start_serving()
                except BaseException:
                    resource.close()
                    raise
            self._servers.append(resource)
            if ephemeral_port and resource.sockets:
                local_endpoint.port = resource.sockets[0].getsockname()[1]
            kind = "server"
        elif protocol == "quic":
            if transport_impl.aioquic_serve is None:
                logger.info(
                    "Skipping quic listener candidate on %s:%s because "
                    "aioquic is not installed.",
                    local_endpoint.address,
                    local_endpoint.port,
                )
                return False
            self.protocol = "quic"
            association = QuicAssociationManager(
                loop=self.loop,
                listener=self,
            )
            await association.start_listener(
                self,
                local_endpoint=local_endpoint,
            )
            if ephemeral_port:
                bound_port = association.bound_port()
                if bound_port is not None:
                    local_endpoint.port = bound_port
            resource = association
            kind = "quic"
            if self.quic_association is None:
                self.quic_association = association
        else:
            return False

        if not self._binding_records:
            self.local_endpoint = local_endpoint.clone()
        self._binding_ports.setdefault(port_key, local_endpoint.port)
        self._store_binding(
            protocol,
            local_endpoint,
            resource,
            kind,
            template_index,
            **binding_metadata,
        )
        self._resources_closed = False
        logger.info(
            "Started %s Listener on %s:%s",
            protocol,
            local_endpoint.address or "default",
            local_endpoint.port,
        )
        return True

    async def start_listener(self):
        """ method wrapped by listen
        """
        logger.info("Starting listener with endpoints: %s.", self.local_endpoints)

        # Create set of candidate protocols
        protocol_candidates = build_protocol_candidates(
            self.transport_properties,
            connection_context=self.connection_context,
            available_protocols=self.preconnection._available_protocols(listener=True),
        )
        self._protocol_candidates = list(protocol_candidates)

        if self._views.enabled:
            try:
                while True:
                    self._policy_reconcile_requested = False
                    await self._views.reconcile()
                    if not self._policy_reconcile_requested:
                        break
            except Exception as err:
                self.last_error = err
            if not self._binding_records:
                self._fail_listen(self.last_error or OSError("No eligible network view for Listener"))
                return
            self._refresh_system_policy_paths(record=False)
            self._mark_listening()
            if self.last_error is not None:
                self._policy_reconcile_last_error = self.last_error
                self._schedule_policy_reconcile_retry(POLICY_RECONCILE_RETRY_BASE_DELAY)
            return

        try:
            await self._resolve_remote_constraints()
        except Exception as err:
            self._fail_listen(err)
            return
        # If the candidate set is empty issue an InitiateError cb
        if not protocol_candidates:
            logger.warning("Protocol selection Error occurred.")
            self._fail_listen(RuntimeError("Protocol selection error"))
            return

        listen_endpoints = []
        for template_index, endpoint in enumerate(self.local_endpoints):
            if endpoint.is_multicast:
                try:
                    multicast_interfaces = (
                        self._multicast_interface_selectors(endpoint)
                    )
                except Exception as error:
                    logger.warning(
                        "Could not resolve multicast interface: %s",
                        error,
                    )
                    self.last_error = error
                    continue
                if not multicast_interfaces:
                    self.last_error = RuntimeError(
                        "No usable multicast interface is available for "
                        f"{endpoint.interface!r}"
                    )
                    continue
                for interface in multicast_interfaces:
                    candidate_endpoint = endpoint.clone()
                    candidate_endpoint.address = interface
                    listen_endpoints.append(
                        (template_index, candidate_endpoint)
                    )
                continue
            if has_path_constraints(self.transport_properties) and not endpoint.host_name:
                listen_endpoints.extend(
                    (template_index, candidate) for candidate in constrained_bindings(
                        endpoint, self.transport_properties, self.connection_context
                    )
                )
                continue
            endpoint_addresses = []
            effective_address = endpoint.effective_address()
            if endpoint.host_name and effective_address is None:
                try:
                    endpoint_addresses.extend(await resolve_addresses(
                        self, endpoint.host_name, endpoint.effective_port(endpoint.protocol) or 0,
                        endpoint.protocol, [endpoint],
                    ))
                except (ValueError, OSError) as error:
                    self.last_error = error
                    continue
                logger.info(
                    "Resolved %s to %s",
                    endpoint.host_name,
                    endpoint_addresses,
                )
            if effective_address:
                endpoint_addresses.append(effective_address)
            if endpoint.interface and not endpoint_addresses:
                _require_netifaces()
                local_interface = endpoint.interface
                try:
                    interface_addresses = netifaces.ifaddresses(local_interface)
                    endpoint_addresses.extend(
                        entry["addr"]
                        for entry in interface_addresses.get(netifaces.AF_INET6, [])
                        if entry["addr"][:4] != "fe80"
                    )
                    endpoint_addresses.extend(
                        entry["addr"]
                        for entry in interface_addresses.get(netifaces.AF_INET, [])
                    )
                except ValueError as err:
                    logger.info(
                        "Cannot get IP addresses for %s: %s",
                        local_interface,
                        err,
                    )
            if not endpoint_addresses:
                endpoint_addresses.append(None)
            for address in dict.fromkeys(endpoint_addresses):
                candidate_endpoint = endpoint.clone()
                candidate_endpoint.address = address
                listen_endpoints.append(
                    (template_index, candidate_endpoint)
                )

        candidate_set = [
            (protocol, concrete, template_index)
            for template_index, endpoint in listen_endpoints
            for protocol in protocol_candidates
            if endpoint.protocol is None or endpoint.protocol == protocol
            if not (protocol == "udp" and template_index in self._rendezvous_udp_bindings)
            for concrete in (
                [endpoint.clone().with_address(host) for host in ("0.0.0.0", "::")]
                if protocol == "udp" and endpoint.effective_address() is None else [endpoint.clone()]
            )
        ]
        if "udp" in protocol_candidates:
            for index, binding in self._rendezvous_udp_bindings.items():
                endpoint = self.local_endpoints[index].clone()
                endpoint.with_address(binding.local[0]).with_port(binding.local[1])
                candidate_set.append(("udp", endpoint, index))

        # Attempt to set up the appropriate listener for the candidate protocol
        started = False
        for candidate in candidate_set:
            try:
                protocol, local_endpoint, template_index = candidate
                candidate_started = await self._start_candidate(
                    protocol,
                    local_endpoint,
                    template_index=template_index,
                )
                started = started or candidate_started
            except Exception as err:
                logger.warning("Listen Error occurred: %s", err)
                self.last_error = err
        if started:
            self._refresh_system_policy_paths(record=False)
            self._mark_listening()
            for record in self._binding_records:
                if record["kind"] == "datagram" and record["handler"].binding is not None:
                    record["handler"].start_reading()
        elif not self._listen_waiter.done():
            self._fail_listen(
                self.last_error
                or RuntimeError("Listener failed to start any candidates.")
            )
        return

    """ ASYNCIO function that gets called when joining a multicast flow
    """

    async def multicast_join(self):
        logger.info("Joining multicast session.")
        DatagramHandler(self)
        do_join(self)

    """ ASYNCIO function that receives data from multicast flows
    """

    # TODO: Fix this...
    async def do_multicast_receive(self):
        raise NotImplementedError("Multicast receive callback path is not implemented.")

    """ ASYNCIO function that gets called when leaving a multicast flow
    """

    async def multicast_leave(self):
        logger.info("Leaving multicast session.")
        self.multicast_false = True
        do_leave(self)
        self._mark_stopped()


class _UdpPeerTransport:
    """One peer's view of a socket shared by a UDP Listener."""

    def __init__(self, handler, address):
        self.handler = handler
        self.address = address

    def get_extra_info(self, name):
        if name == "peername":
            return self.address
        if name == "sockname" and self.handler is not None:
            return self.handler.local_sockname
        # Socket options would affect every peer sharing the binding.
        return None

    def sendto(self, data, addr):
        if self.handler is None or self.handler.transport is None:
            raise ConnectionAbortedError("UDP peer transport closed")
        self.handler.transport.sendto(data, self.address)

    def capacity_profile_effect(self, dscp):
        if self.handler is None:
            return "unsupported"
        return peer_dscp_effect(self.handler.transport, self.address, dscp)

    def send_with_controls(self, data, **controls):
        if self.handler is None or self.handler.transport is None:
            raise ConnectionAbortedError("UDP peer transport closed")
        send_with_controls(self.handler.transport, data, self.address, **controls)

    def close(self):
        if self.handler is not None:
            handler, self.handler = self.handler, None
            handler.release_peer(self.address)


class DatagramHandler(asyncio.DatagramProtocol):
    """ Class required to handle incoming datagram flows
    """

    def __init__(self, preconnection, local_endpoint=None, *, binding=None):
        self.preconnection = preconnection
        self.local_endpoint = (
            local_endpoint.clone()
            if local_endpoint is not None
            else preconnection.local_endpoint.clone()
        )
        self.remotes = dict()
        self.preconnection.handler = self
        self.transport = None
        self.local_sockname = None
        self.accepting = True
        self.binding = binding
        self._peer_checks = {}
        self.checksum_mode = None
        self._stop_metadata_reader = None

    def start_reading(self):
        self._stop_metadata_reader = start_udp_metadata_reader(self.preconnection.loop, self.transport, self)
        if self.binding is not None and self._stop_metadata_reader is None:
            set_udp_reading(self.transport, paused=False)
        if self.binding is not None and self.accepting:
            for addr, check in self._peer_checks.items():
                check.start(self.preconnection.loop, self.transport.sendto, addr)

    def connection_made(self, transport):
        self.transport = transport
        if self.binding is not None:
            self.preconnection.loop.call_soon(lambda: set_udp_reading(transport, paused=True))
        else:
            # Let asyncio finish registering its recvfrom reader first (3.11).
            self.preconnection.loop.call_soon(self.start_reading)
        if hasattr(transport, "get_extra_info"):
            self.local_sockname = transport.get_extra_info("sockname")
            if self.local_sockname:
                self.local_endpoint.port = self.local_sockname[1]
                self._peer_checks = peer_checks(self.preconnection._resolved_remote_constraints, self.local_sockname)
        logger.info("New UDP flow.")
        return

    def release_peer(self, addr):
        self.remotes.pop(addr, None)
        if not self.accepting and not self.remotes and self.transport is not None:
            self.transport.close()

    def stop_accepting(self):
        self.accepting = False
        for check in self._peer_checks.values():
            check.stop()
        if not self.remotes and self.transport is not None:
            self.transport.close()

    def connection_lost(self, exc):
        for check in self._peer_checks.values():
            check.stop()
        if self._stop_metadata_reader is not None:
            self._stop_metadata_reader()
            self._stop_metadata_reader = None
        if self.local_endpoint._attachment:
            self.preconnection._views.released(self.transport)
        self.transport = None
        self.accepting = False
        for connection in list(self.remotes.values()):
            connection.transports[0].connection_lost(exc)
        self.remotes.clear()

    def datagram_received(self, data, addr, *, ecn=None, arrival=None, ingress_path=None):
        if self.binding is not None and self.binding.is_discovery_response(data, addr):
            return
        check = self._peer_checks.get(addr)
        if check is not None:
            if check.consume(data, addr, self.transport.sendto if self.accepting else None):
                return
            check.stop()  # Application data won this path, even if a check reply is still in flight.
        logger.info("Received new datagram")
        if addr in self.remotes:
            self.remotes[addr].transports[0].datagram_received(data, addr, ecn=ecn, arrival=arrival, ingress_path=ingress_path)
            return
        if not self.accepting:
            return
        new_remote_endpoint = RemoteEndpoint().with_address(addr[0]).with_port(addr[1])
        if self.binding and not self.preconnection._matches_remote(
            new_remote_endpoint, "udp", strict_port=True
        ):
            return
        new_connection = self.preconnection._new_connection()
        new_connection.local_endpoint = self.local_endpoint.clone()
        new_connection.local_endpoints = [new_connection.local_endpoint]
        new_connection.protocol = "udp"
        logger.info("Received new connection from " +
                    str(addr[0]) + ":" + str(addr[1]) + ".")
        new_connection.remote_endpoint = new_remote_endpoint
        new_connection.remote_endpoints = [new_remote_endpoint]
        logger.info("Created new connection object.")
        new_udp = UdpTransport(new_connection,
                               new_connection.local_endpoint,
                               new_remote_endpoint)
        peer = _UdpPeerTransport(self, addr)
        new_udp.transport = peer
        new_udp.checksum_mode = self.checksum_mode
        self.remotes[addr] = new_connection
        if new_udp.framer_stack is not None:
            new_udp.datagram_received(data, addr, ecn=ecn, arrival=arrival, ingress_path=ingress_path)
            task = new_connection.loop.create_task(
                new_udp.passive_open(peer, self.preconnection)
            )
            task.add_done_callback(
                lambda completed: self._passive_open_done(completed, peer, new_connection)
            )
            return
        if not new_udp.finish_passive_open(self.preconnection):
            peer.close()
            return
        logger.info("Delivered new connection to listener.")
        new_udp.datagram_received(data, addr, ecn=ecn, arrival=arrival, ingress_path=ingress_path)
        return

    def _passive_open_done(self, task, peer, connection):
        if task.cancelled():
            peer.close()
            return
        error = task.exception()
        if error is None:
            logger.info("Delivered new framed connection to listener.")
            return
        peer.close()
        connection._report_connection_error(error)


class StreamHandler(asyncio.Protocol):

    def __init__(self, listener, protocol_name="tcp", local_endpoint=None, *, fast_open=False):
        self.listener = listener
        self.local_endpoint = local_endpoint
        self.connection = None
        self.protocol_name = protocol_name
        self.fast_open = fast_open

    def connection_made(self, transport):
        # asyncio creates the protocol before the TLS handshake. If it
        # fails, there may be no connection_lost to detach a TAPS group.
        if self.protocol_name == "tls-tcp":
            from .handshake_policy import tcp_provider_applied

            params = self.listener.security_parameters
            if self.listener._tls_tickets.managed:
                from .tls_server_openssl import ManagedTLSObject
                applied = isinstance(transport.get_extra_info("ssl_object"), ManagedTLSObject)
            else:
                applied = tcp_provider_applied(params, transport)
            if not applied:
                transport.abort()
                return
            if params.pre_shared_key is not None:
                from .tls_psk import authenticated

                if not authenticated(transport.get_extra_info("ssl_object"), params):
                    transport.abort()
                    return
            elif params.require_peer_authentication and params.trustedCA and params.trust_verification_callback:
                try:
                    chain = transport_impl._presented_tls_certificate_chain(transport.get_extra_info("ssl_object"))
                    params.run_trust_verification(chain)
                except (ssl.SSLError, ValueError, TypeError):
                    transport.abort()
                    return
        self.connection = self.listener._new_connection()
        if self.local_endpoint is not None:
            self.connection.local_endpoint = self.local_endpoint.clone()
            self.connection.local_endpoints = [self.connection.local_endpoint]
        new_remote_endpoint = RemoteEndpoint()
        logger.info("Received new connection.")
        # Get information about the newly connected endpoint
        new_remote_endpoint.with_address(
            transport.get_extra_info("peername")[0])
        new_remote_endpoint.with_port(
            transport.get_extra_info("peername")[1])
        self.connection.remote_endpoint = new_remote_endpoint
        self.connection.remote_endpoints = [new_remote_endpoint]
        new_tcp = TcpTransport(self.connection,
                               self.connection.local_endpoint,
                               new_remote_endpoint,
                               protocol_name=self.protocol_name)
        new_tcp.transport = transport
        new_tcp.fast_open_unavailable = not self.fast_open
        self.connection.protocol = self.protocol_name
        if new_tcp.framer_stack is not None:
            task = self.connection.loop.create_task(
                new_tcp.passive_open(transport, self.listener)
            )
            task.add_done_callback(self._passive_open_done)
            return
        if not new_tcp.finish_passive_open(self.listener):
            close = getattr(transport, "close", None)
            if callable(close):
                close()
        return

    def _passive_open_done(self, task):
        if task.cancelled():
            return
        error = task.exception()
        if error is None:
            return
        self.connection._report_connection_error(error)
        transport = self.connection.transports[0]
        self.connection.loop.create_task(transport._close_raw())

    def eof_received(self):
        if self.connection is not None:
            return self.connection.transports[0].eof_received()

    def data_received(self, data):
        if self.connection is not None:
            self.connection.transports[0].data_received(data)

    def pause_writing(self):
        self.connection.transports[0].pause_writing()

    def resume_writing(self):
        self.connection.transports[0].resume_writing()

    def error_received(self, err):
        self.connection.transports[0].error_received(err)

    def connection_lost(self, exc):
        if self.connection is not None:
            self.connection.transports[0].connection_lost(exc)
