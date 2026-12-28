import asyncio
import ipaddress
import socket
import weakref
from collections import deque
from copy import copy, deepcopy
try:
    import netifaces
except ImportError:
    netifaces = None

from . import tcp_fastopen
from .connection_group import ConnectionGroup
from . import dns_sd, ipv6_sources, nat64, network_views, resolver
from .racing import CandidateRace, MAX_BRANCHES
from .resolver import lookup, resolver_view
from .datagram_send import DatagramSends, PartialSeries
from .endpoint import LocalEndpoint, RemoteEndpoint
from .live_endpoints import LocalChanges, local_matches, remote_matches
from .tls_sessions import client_key as tls_client_key, offer_session
from .message import (
    MESSAGE_PROPERTY_DEFAULTS,
    MessageContext,
    ReceivedMessage,
    canonicalize_message_property_name,
    is_message_property,
)
from .transportProperties import (
    CONNECTION_PROPERTY_DEFAULTS,
    PREFERENCE_SELECTION_PROPERTIES,
    PreferenceLevel,
    canonicalize_property_name,
    get_backend_property_support,
    get_protocol_capabilities,
)
from .transports import (
    DatagramTransport, FramedStreamTransport, MulticastSendTransport, QuicAssociationManager, TcpTransport, UdpTransport,
)
from .udp import checksum_mode, open_udp_endpoint, udp_message_limits
from .utility import (
    EVENT_HISTORY_LIMIT,
    Candidate,
    CandidateBranch,
    ConnectionState,
    SleepClassForRacing,
    _CURRENT_CANDIDATE_VIEW,
    build_candidate_branches,
    build_protocol_candidates,
    constrained_bindings,
    create_candidates,
    current_task_or_none,
    has_path_constraints,
    order_candidates_for_racing,
    order_remote_addresses,
    path_satisfies_constraints,
    schedule_callback,
    setup_logger,
    uses_temporary_address,
)
logger = setup_logger(__name__)
# Staggered racing delays, following the Connection Attempt Delay of Section 5
# of RFC 8305, which Section 4.3.2 of RFC 9623 points at. The delay is derived
# from cached path history, so it needs the bounds that section requires: a
# subsequent attempt must never start within 10 ms of the previous one.
RACING_DELAY = 0.25
MINIMUM_RACING_DELAY = 0.1
MAXIMUM_RACING_DELAY = 2.0


async def _open_asyncio_candidate(open_awaitable, transport):
    # asyncio's protocol callback can publish Ready before this task
    # resumes from create_connection() or wait_open().
    task = asyncio.current_task()
    task._pytaps_transport = transport
    try:
        result = await open_awaitable
        await transport.wait_open()
        connection = transport.connection
        if (connection.state is ConnectionState.ESTABLISHED and connection.transports
                and connection.transports[0] is not transport and transport in connection.transports):
            connection.transports.remove(transport)
        return result
    except BaseException:
        await transport._close_raw()
        raise
    finally:
        del task._pytaps_transport


def _require_netifaces():
    if netifaces is None:
        raise ImportError(
            "Interface-constrained endpoint selection requires the 'netifaces' package."
        )


class PartialSendError(RuntimeError):
    """A stream provider accepted only a prefix of this Send, not a delivery receipt."""

    def __init__(self, bytes_sent, total_bytes, *, byte_domain="payload", cause=None):
        self.bytes_sent = bytes_sent
        self.total_bytes = total_bytes
        self.byte_domain = byte_domain
        self.__cause__ = cause
        super().__init__(
            f"Interrupted Send ({bytes_sent}/{total_bytes} {byte_domain} bytes accepted)"
        )


class Connection:
    """The TAPS connection class.

    Attributes:
        preconnection (Preconnection, required):
                Preconnection object from which this Connection
                object was created.
    """

    # Process-wide arrival order for queued Messages. A Connection Group needs a
    # total order over Messages that were enqueued on different Connections.
    _enqueue_order = 0

    def __getattribute__(self, name):
        if name in {
            "local_endpoint",
            "local_endpoints",
            "remote_endpoint",
            "remote_endpoints",
            "protocol",
        }:
            candidate_view = _CURRENT_CANDIDATE_VIEW.get()
            if (
                candidate_view is not None
                and candidate_view[0] is self
                and name in candidate_view[1]
            ):
                return candidate_view[1][name]
        return object.__getattribute__(self, name)

    def __init__(self, preconnection):
        # Initializations
        self.local_endpoints = [
            endpoint.clone() for endpoint in preconnection.local_endpoints
        ]
        self._temporary_source = False
        self._local_changes = LocalChanges()
        self._remote_withdrawn = False
        self.remote_endpoints = [
            endpoint.clone() for endpoint in preconnection.remote_endpoints
        ]
        self.local_endpoint = (
            self.local_endpoints[0] if self.local_endpoints else None
        )
        self.remote_endpoint = (
            self.remote_endpoints[0] if self.remote_endpoints else None
        )
        self.transport_properties = preconnection.transport_properties.clone()
        self.security_parameters = deepcopy(preconnection.security_parameters)
        self.security_context = preconnection.security_context
        self.message_properties = deepcopy(preconnection.message_properties)
        self.connection_context = preconnection.connection_context
        self.loop = preconnection.loop
        self.active = False
        self.framers = tuple(preconnection.framers)
        self.framer_stack = None
        self.sleeper_for_racing = SleepClassForRacing()
        self.pending = []
        self._originating_preconnection = preconnection
        self._ready_waiter = self.loop.create_future()
        self._closed_waiter = self.loop.create_future()
        self._first_message_waiter = self.loop.create_future()
        self._pending_message = None
        self._pre_ready_sends = []
        self._pre_ready_flush_task = None
        self._receive_waiters = []
        self.last_error = None
        # Current state of the connection object
        self.state = ConnectionState.ESTABLISHING
        # List of possible underlying transports
        self.transports = []
        self._pool = None
        self.protocol = None
        self._protocol_capabilities = None
        self._backend_property_effects = {}
        self._resolution_tasks = []
        self.multicast_open = False
        self._multicast_source = None
        # None for ordinary opens; even an empty dict denotes a pending
        # clone whose group overrides must wait for Ready.
        self._pending_clone_properties = None
        self.quic_association = None
        self.connection_group = ConnectionGroup(self)
        self.race_task = None
        self._batch_counter = 0
        self._batch_depth = 0
        self._active_batch_id = None
        self._send_sequence = 0
        self._send_call_sequence = 0
        self._message_sequence = 0
        self._next_send_event_id = 1
        self._pending_send_events = {}
        self._send_calls = {}
        self._send_drain_waiter = self.loop.create_future()
        self._send_drain_waiter.set_result(None)
        self._partial_send_contexts = {}
        self._datagram_sends = DatagramSends(self)
        self._receive_sequence = 0
        self._queued_messages = []
        self._race_gates = []
        self._race_stats = {}
        self._psk_claimed = False
        self._final_message_id = None
        self._sent_final_message = False
        self._received_final_message = False
        self._close_requested = False
        self._close_task = None
        self._aborting_race = False
        self._rendezvous_mode = getattr(preconnection, "_rendezvous_mode", False)
        self._rendezvous_companions = []
        self._context_ready_recorded = False
        self._context_detached = False
        self._establishment_started_at = self.loop.time()
        self._performance_establishment_recorded = False
        self._current_path = {
            "local": None,
            "remote": None,
        }
        self._previous_path = {
            "local": None,
            "remote": None,
        }
        self._soft_errors = []
        self._event_history = deque(maxlen=EVENT_HISTORY_LIMIT)
        self._event_count = 0
        self._recommended_candidates = []
        self._reestablishment_advice = None
        self._auto_reestablishment_enabled = False
        self._auto_reestablishment_triggers = {"connection_error"}
        self._auto_reestablishment_min_penalty = 3
        self.connection_context.attach_connection(self)
        self._auto_reestablishment_timeout = 5
        self._auto_reestablishment_task = None
        self._last_reestablished_connection = None
        self._system_policy_adaptation_task = None

        # Callbacks
        self.writer = None
        self.reader = None
        self.closed = None
        self.receive_error = None
        self.received_partial = None
        self.received = None
        self.connection_error = None
        self.expired = None
        self.send_error = None
        self.sent = None
        self.soft_error = None
        self.path_change = None
        self.clone_error = None
        self.reestablishment_suggested = None
        self.reestablished = None
        self.establishment_error = None
        self.rendezvous_done = None
        self.stopped = getattr(preconnection, "stopped", None)
        self.listen_error = getattr(preconnection, "listen_error", None)
        self.connection_received = getattr(preconnection, "connection_received", None)
        self.initiate_error = getattr(preconnection, "initiate_error", None)
        self.ready = getattr(preconnection, "ready", None)
        self.establishment_error = getattr(preconnection, "establishment_error", None)
        self.rendezvous_done = getattr(preconnection, "rendezvous_done", None)

    def _coerce_message_context(self, message_context=None, *, end_of_message=True):
        if message_context is None:
            message_context = MessageContext(end_of_message=end_of_message)
        message_context.end_of_message = end_of_message
        return self._apply_message_defaults(
            message_context.ensure_created(),
            resolve_connection_defaults=self.protocol is not None,
        )

    def _apply_message_defaults(
        self,
        context,
        *,
        resolve_connection_defaults=True,
        protocol_details=None,
    ):
        for prop in self.message_properties.explicit_properties:
            if prop not in context.explicit_properties:
                if getattr(context, prop) == MESSAGE_PROPERTY_DEFAULTS[prop]:
                    setattr(context, prop, getattr(self.message_properties, prop))
        if not resolve_connection_defaults:
            return context
        if protocol_details is None:
            protocol_details = self._selected_protocol_details()
        for attribute, prop in (("ordered", "preserveOrder"), ("reliable", "reliability")):
            if getattr(context, attribute) is None:
                value = (
                    bool(protocol_details[prop]) if protocol_details is not None
                    else self.transport_properties.get(prop) is not PreferenceLevel.PROHIBIT
                )
                setattr(context, attribute, value)
        if context.capacity_profile is None:
            context.capacity_profile = self.transport_properties.get("connCapacityProfile")
        return context

    def new_message_context(self, **properties):
        context = MessageContext()
        for name, value in properties.items():
            context.set_property(name, value)
        return self._apply_message_defaults(
            context.ensure_created(),
            resolve_connection_defaults=self.protocol is not None,
        )

    def get_message_properties(self, message_or_context):
        if isinstance(message_or_context, ReceivedMessage):
            properties = message_or_context.get_properties()
        else:
            properties = message_or_context.get_properties()
        properties["selection"] = self._selection_properties_view()
        return properties

    def _set_state(self, state, error=None):
        self.state = state
        if state is ConnectionState.ESTABLISHED:
            # Rotation can withdraw the address while this connection still uses it.
            self._temporary_source = uses_temporary_address(self.local_endpoint, self.connection_context)
        if error is not None:
            self.last_error = error

    def _is_terminal(self):
        return self.state is ConnectionState.CLOSED and self._closed_waiter.done()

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
            source="connection",
            state=event["state"],
            details=details,
        )
        return event

    def _detach_from_connection_context(self):
        if self._context_detached:
            return
        adaptation_task = self._system_policy_adaptation_task
        if adaptation_task is not None and not adaptation_task.done():
            current_task = current_task_or_none()
            if adaptation_task is not current_task:
                adaptation_task.cancel()
        self.connection_context.detach_connection(
            self,
            was_ready=self._context_ready_recorded,
        )
        # A QUIC association may outlive its members. Only live Connections
        # occupy group slots or receive shared property changes.
        if self._multicast_source is not None:
            self._multicast_source.detach(self)
        if self.connection_group is not None:
            self.connection_group.remove_connection(self)
        self._context_detached = True

    def _performance_network_id(self):
        interface_id = getattr(self.local_endpoint, "interface", None)
        local_address = (
            self.local_endpoint.effective_address()
            if self.local_endpoint is not None
            else None
        )
        return self.connection_context.get_network_id(
            interface_id,
            local_address=local_address,
            endpoint=self.local_endpoint,
        )

    def _records_protocol_establishment(self):
        if self._pool is not None:
            return False  # Establishment belongs to the underlying members.
        if self._multicast_source is not None and self.active:
            return False  # A local receiver clone reused the publisher's subscription.
        if self.protocol != "quic":
            return True
        return (
            self.quic_association is not None
            and self.quic_association._handshake_owner is self
        )

    def _record_establishment_performance(self):
        if (
            self._performance_establishment_recorded
            or self.protocol is None
            or not self._records_protocol_establishment()
        ):
            return

        local_path = self._current_path.get("local")
        remote_path = self._current_path.get("remote")
        if remote_path is None and self.remote_endpoint is not None:
            remote_address = self.remote_endpoint.effective_address()
            if remote_address is not None:
                remote_path = (
                    remote_address,
                    self.remote_endpoint.port,
                )
        if remote_path is None:
            return

        recorded = self.connection_context.record_performance_observation(
            local_path,
            remote_path,
            self.protocol,
            network_id=self._performance_network_id(),
            establishment_latency=max(
                0,
                self.loop.time() - self._establishment_started_at,
            ),
            success=True,
            source=(
                "quic-association-establishment"
                if self.protocol == "quic"
                else "connection-establishment"
            ),
        )
        self._performance_establishment_recorded = recorded

    def _mark_ready(self, *, stream_prefix=None):
        self.last_error = None
        self._set_state(ConnectionState.ESTABLISHED)
        if stream_prefix is not None:
            # Only the winner owns a prefix. Record it before an eager
            # task factory can drain the pre-Ready queue or run callbacks.
            self._record_stream_write(*stream_prefix, framed=False)
        if not self._context_ready_recorded:
            self.connection_context.mark_connection_ready()
            self._context_ready_recorded = True
        if not self._rendezvous_mode:
            self._record_event(
                "ready",
                protocol=self.protocol,
                path=self._current_path.copy(),
            )
        if self._records_protocol_establishment():
            self.connection_context.record_candidate_outcome(
                self._current_path.get("local"),
                self._current_path.get("remote"),
                self.protocol,
                True,
                network_id=self._performance_network_id(),
            )
        self._record_establishment_performance()
        self.sleeper_for_racing.cancel_all()
        if self._pre_ready_sends and (
            self._pre_ready_flush_task is None
            or self._pre_ready_flush_task.done()
        ):
            self._pre_ready_flush_task = self.loop.create_task(
                self._flush_pre_ready_sends()
            )
        # Queue any unsent Fast Open suffix before a wait_ready() caller
        # can start a subsequent Send.
        if not self._ready_waiter.done():
            self._ready_waiter.set_result(self)
        if not self._rendezvous_mode:
            schedule_callback(self.loop, self.ready, (self,))

    def _mark_passive_ready(self):
        self._set_state(ConnectionState.ESTABLISHED)
        if not self._context_ready_recorded:
            self.connection_context.mark_connection_ready()
            self._context_ready_recorded = True
        if self._records_protocol_establishment():
            self.connection_context.record_candidate_outcome(
                self._current_path.get("local"),
                self._current_path.get("remote"),
                self.protocol,
                True,
                network_id=self._performance_network_id(),
            )
        if not self._ready_waiter.done():
            self._ready_waiter.set_result(self)

    def _mark_first_message(self):
        if not self._first_message_waiter.done():
            self._first_message_waiter.set_result(self)

    async def wait_first_message(self, timeout=None):
        waiter = asyncio.shield(self._first_message_waiter)
        if timeout is None:
            return await waiter
        return await asyncio.wait_for(waiter, timeout)

    def _mark_rendezvous_done(self):
        if self.state is not ConnectionState.ESTABLISHED:
            self._mark_passive_ready()
        self._record_event(
            "rendezvous_done",
            protocol=self.protocol,
            path=self._current_path.copy(),
        )
        return self

    def _report_sent(self, message_context):
        self._queue_send_event("sent", message_context)

    def _mark_closed(self):
        if self._is_terminal():
            return
        self._set_state(ConnectionState.CLOSED)
        self._record_event("closed", last_error=str(self.last_error) if self.last_error else None)
        if not self._first_message_waiter.done():
            self._first_message_waiter.cancel()
        self._detach_from_connection_context()
        if not self._closed_waiter.done():
            self._closed_waiter.set_result(self)

    def _fail_initiate(self, error):
        if self._is_terminal():
            return
        self._fail_pending_sends(
            error,
            suppress_initiate_with_send=True,
        )
        self._fail_receive_waiters(error)
        self._set_state(ConnectionState.CLOSED, error)
        self._record_event("establishment_error", error=str(error))
        self._detach_from_connection_context()
        if not self._ready_waiter.done():
            self._ready_waiter.set_exception(error)
            self._ready_waiter.exception()
        if not self._first_message_waiter.done():
            self._first_message_waiter.cancel()
        if not self._closed_waiter.done():
            self._closed_waiter.set_result(self)
        if not self._rendezvous_mode:
            schedule_callback(
                self.loop,
                self.initiate_error,
                (error, self),
                (self,),
                (),
            )
            schedule_callback(
                self.loop,
                self.establishment_error,
                (error, self),
                (self,),
                (),
            )

    async def _discard_failed_clone(self, error):
        for transport in list(self.transports):
            try:
                try:
                    await transport._stop_framers()
                finally:
                    await transport._close_raw()
            except Exception:
                pass
        if self._is_terminal():
            return
        self._fail_pending_sends(
            error,
            suppress_initiate_with_send=True,
        )
        self._set_state(ConnectionState.CLOSED, error)
        self.last_error = error
        self._detach_from_connection_context()
        if not self._ready_waiter.done():
            if isinstance(error, asyncio.CancelledError):
                self._ready_waiter.cancel()
            else:
                self._ready_waiter.set_exception(error)
                self._ready_waiter.exception()
        if not self._first_message_waiter.done():
            self._first_message_waiter.cancel()
        if not self._closed_waiter.done():
            self._closed_waiter.set_result(self)

    def _report_connection_error(self, error, *, suggest_reestablishment=True):
        if self._is_terminal():
            return
        was_establishing = self.state is ConnectionState.ESTABLISHING
        if not isinstance(error, BaseException):
            error = ConnectionAbortedError(str(error))
        self._fail_pending_sends(error)
        self._fail_receive_waiters(error)
        current_local = self._current_path.get("local")
        current_remote = self._current_path.get("remote")
        if current_local is not None or current_remote is not None:
            self.connection_context.degrade_path(
                current_local,
                current_remote,
                reason=error,
                penalty=5,
                lifetime=180,
                network_id=self._performance_network_id(),
            )
        self.connection_context.record_candidate_outcome(
            self._current_path.get("local"),
            self._current_path.get("remote"),
            self.protocol,
            False,
            error,
            network_id=self._performance_network_id(),
        )
        if suggest_reestablishment:
            self._refresh_reestablishment_guidance("connection_error")
        self._set_state(ConnectionState.CLOSED, error)
        self.last_error = error
        self._record_event("connection_error", error=str(error))
        if was_establishing and not self._ready_waiter.done():
            self._ready_waiter.set_exception(error)
            self._ready_waiter.exception()
        if not self._first_message_waiter.done():
            self._first_message_waiter.cancel()
        self._detach_from_connection_context()
        if not self._closed_waiter.done():
            self._closed_waiter.set_result(self)
        schedule_callback(self.loop, self.connection_error, (error, self))

    def _report_receive_error(self, message_context, reason=None):
        if self._is_terminal():
            return
        self._record_event(
            "receive_error",
            reason=str(reason) if reason is not None else None,
            message_id=getattr(message_context, "message_id", None),
        )
        schedule_callback(
            self.loop,
            self.receive_error,
            (message_context, reason, self),
            (message_context, self),
            (self,),
            (),
        )

    def _fail_receive_waiters(self, reason, message_context=None):
        waiters = list(self._receive_waiters)
        self._receive_waiters.clear()
        for waiter in waiters:
            if waiter.done():
                continue
            self._report_receive_error(message_context, reason)
            waiter.set_exception(reason)
        if waiters and self.transports and (
            self._pool is not None or isinstance(self.transports[0], (DatagramTransport, FramedStreamTransport))
        ):
            self.transports[0]._wake_receive_waiter()

    def _report_clone_error(self, reason, *, detached=False):
        self.last_error = reason
        self._record_event(
            "clone_error",
            reason=str(reason),
            detached=detached,
        )
        schedule_callback(
            self.loop,
            self.clone_error,
            (reason, self),
            (self,),
            (),
        )

    def _report_soft_error(self, reason):
        if self._is_terminal():
            return
        self._soft_errors.append(reason)
        self._record_event("soft_error", reason=str(reason))
        schedule_callback(
            self.loop,
            self.soft_error,
            (reason, self),
            (self,),
            (),
        )

    def _candidate_summary(self, candidate):
        return {
            "protocol": candidate.protocol,
            "remoteAddress": candidate.remote_address,
            "addressFamily": candidate.address_family,
            "path": candidate.path,
            "localAddress": candidate.local_address,
        }

    def _refresh_reestablishment_guidance(self, trigger):
        candidates = self.get_reestablishment_candidates()
        self._recommended_candidates = candidates
        current_local = self._current_path.get("local")
        current_remote = self._current_path.get("remote")
        advisory = self.connection_context.get_path_advisory(
            current_local,
            current_remote,
            network_id=self._performance_network_id(),
        )
        if not candidates:
            self._reestablishment_advice = None
            return []

        best = candidates[0]
        current_remote_address = current_remote[0] if current_remote else None
        current_local_address = current_local[0] if current_local else None
        recommendation_needed = bool(advisory)
        if best.protocol != self.protocol:
            recommendation_needed = True
        if best.remote_address != current_remote_address:
            recommendation_needed = True
        if best.local_address is not None and best.local_address != current_local_address:
            recommendation_needed = True

        advice = {
            "trigger": trigger,
            "recommendedCandidate": self._candidate_summary(best),
            "candidateCount": len(candidates),
            "pathDegraded": advisory is not None,
            "pathAdvisory": advisory,
        }
        self._reestablishment_advice = advice
        if recommendation_needed:
            self._record_event(
                "reestablishment_suggested",
                trigger=trigger,
                recommendation=advice,
            )
            schedule_callback(
                self.loop,
                self.reestablishment_suggested,
                (advice, candidates, self),
                (advice, self),
                (self,),
                (),
            )
            self._maybe_schedule_auto_reestablishment(trigger, advice)
        return candidates

    def _maybe_schedule_auto_reestablishment(self, trigger, advice):
        if not self._auto_reestablishment_enabled:
            return False
        if (
            self._system_policy_adaptation_task is not None
            and not self._system_policy_adaptation_task.done()
        ):
            return False
        if trigger not in self._auto_reestablishment_triggers:
            return False
        if self._auto_reestablishment_task is not None and not self._auto_reestablishment_task.done():
            return False
        if advice.get("pathDegraded"):
            advisory = advice.get("pathAdvisory") or {}
            if advisory.get("penalty", 0) < self._auto_reestablishment_min_penalty:
                return False
        self._auto_reestablishment_task = self.loop.create_task(
            self.attempt_reestablishment(timeout=self._auto_reestablishment_timeout)
        )
        return True

    def _report_path_change(
        self,
        previous_path,
        current_path,
        *,
        record_transition=True,
    ):
        if self._is_terminal():
            return
        self._previous_path = previous_path.copy()
        if record_transition:
            self.connection_context.record_path_transition(
                previous_path,
                current_path,
                protocol=self.protocol,
            )
        self._record_event(
            "path_change",
            previous_path=previous_path.copy(),
            current_path=current_path.copy(),
        )
        schedule_callback(
            self.loop,
            self.path_change,
            (previous_path, current_path, self),
            (current_path, self),
            (self,),
            (),
        )

    def _report_closed(self):
        if self._is_terminal():
            return
        self._fail_pending_sends(
            ConnectionError("Connection closed before the Send completed")
        )
        self._fail_receive_waiters(
            ConnectionError("Connection closed before the Receive completed")
        )
        self._mark_closed()
        schedule_callback(self.loop, self.closed, (self,))

    def _report_expired(self, message_context):
        if self._is_terminal():
            return
        self._queue_send_event("expired", message_context)

    def _allocate_send_call_id(self):
        self._send_call_sequence += 1
        return self._send_call_sequence

    def _track_send_call(
        self,
        message_context,
        *,
        initiate_with_send=False,
    ):
        call_id = self._allocate_send_call_id()
        if not self._send_calls and self._send_drain_waiter.done():
            self._send_drain_waiter = self.loop.create_future()
        self._send_calls[call_id] = {
            "context": message_context,
            "initiateWithSend": initiate_with_send,
        }
        return call_id

    def _finish_send_call(self, call_id):
        self._send_calls.pop(call_id, None)
        if not self._send_calls and not self._send_drain_waiter.done():
            self._send_drain_waiter.set_result(None)

    def _record_stream_write(self, context, offset, total, *, framed):
        # A terminal event can settle the Send before the blocked writer runs
        # again. Keep progress per call, not per (possibly multipart) Message.
        # A speculative 0-RTT candidate may still be rejected and replayed.
        if context is None or self.state is ConnectionState.ESTABLISHING:
            return
        call = self._send_calls.get(getattr(context, "_pytaps_send_call_id", None))
        if call is not None:
            if 0 < offset < total:
                call["prefix"] = (offset, total, "encoded" if framed else "payload")
            else:
                call.pop("prefix", None)

    def _send_write_failed(self, context, reason, call_id):
        if "prefix" in self._send_calls.get(call_id, {}):
            # Never append a later Send to an incomplete frame or byte stream.
            # Abort is scoped to the affected Connection (one QUIC stream).
            self.abort(reason)
        else:
            self._queue_send_event("send_error", context, reason, send_call_id=call_id)

    def _fail_pending_sends(self, reason, *, suppress_initiate_with_send=False):
        self._datagram_sends.cancel_incomplete(reason)
        self._datagram_sends.writes.clear()
        self._partial_send_contexts.clear()
        for call_id in sorted(self._send_calls):
            send_call = self._send_calls.get(call_id)
            if send_call is None:
                continue
            if suppress_initiate_with_send and send_call["initiateWithSend"]:
                self._queue_send_event("suppressed", send_call["context"], send_call_id=call_id)
                continue
            failure = reason
            if "prefix" in send_call:
                offset, total, domain = send_call["prefix"]
                failure = PartialSendError(offset, total, byte_domain=domain, cause=reason)
            self._queue_send_event(
                "send_error",
                send_call["context"],
                failure,
                send_call_id=call_id,
            )
        self._pre_ready_sends.clear()
        self._queued_messages.clear()

    def _queue_send_event(self, kind, message_context, reason=None, *, send_call_id=None):
        if self._is_terminal():
            return
        call_id = send_call_id
        if call_id is None:
            call_id = getattr(message_context, "_pytaps_send_call_id", None)
        if call_id is None:
            call_id = self._allocate_send_call_id()
        if call_id < self._next_send_event_id or call_id in self._pending_send_events:
            return
        calls = self._datagram_sends.writes.pop(call_id, None)
        if calls is not None:
            for call in calls:
                self._queue_send_event(kind, self._send_calls[call]["context"], reason, send_call_id=call)
            return
        if (kind in {"send_error", "expired"} and getattr(message_context, "_pytaps_partial_datagram", False)
                and self._final_message_id == message_context.message_id):
            self._final_message_id = None
            self._sent_final_message = False
        self._pending_send_events[call_id] = (kind, message_context, reason)
        self._finish_send_call(call_id)
        self._flush_send_events()

    def _flush_send_events(self):
        while self._next_send_event_id in self._pending_send_events:
            if self._is_terminal():
                self._pending_send_events.clear()
                return
            kind, message_context, reason = self._pending_send_events.pop(
                self._next_send_event_id
            )
            self._next_send_event_id += 1
            if kind == "sent":
                self._record_event(
                    "sent",
                    message_id=getattr(message_context, "message_id", None),
                )
                schedule_callback(
                    self.loop,
                    self.sent,
                    (message_context, self),
                    (message_context,),
                    (self,),
                    (),
                )
            elif kind == "expired":
                self._record_event(
                    "expired",
                    message_id=getattr(message_context, "message_id", None),
                )
                schedule_callback(self.loop, self.expired, (message_context, self))
            elif kind == "send_error":
                self.last_error = reason
                reason_details = {
                    "message_id": getattr(message_context, "message_id", None),
                    "reason": str(reason),
                }
                if isinstance(reason, PartialSendError):
                    reason_details["bytesSent"] = reason.bytes_sent
                    reason_details["totalBytes"] = reason.total_bytes
                    reason_details["byteDomain"] = reason.byte_domain
                self._record_event(
                    "send_error",
                    **reason_details,
                )
                schedule_callback(
                    self.loop,
                    self.send_error,
                    (message_context, reason, self),
                    (message_context, self),
                    (self,),
                    (),
                )

    def _handle_attempt_done(self, task):
        if task in self.pending:
            self.pending.remove(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is None:
            return
        candidate = getattr(task, "_pytaps_candidate", None)
        if candidate is not None:
            local_path = (
                (candidate.local_address, candidate.local_endpoint.port)
                if candidate.local_address is not None
                and candidate.local_endpoint is not None
                else None
            )
            remote_path = (
                candidate.remote_address,
                candidate.remote_endpoint.port,
            )
            self.connection_context.record_candidate_outcome(
                local_path,
                remote_path,
                candidate.protocol,
                False,
                exc,
                network_id=self._candidate_network_id(candidate),
            )
            self.connection_context.record_performance_observation(
                local_path,
                remote_path,
                candidate.protocol,
                network_id=self._candidate_network_id(candidate),
                success=False,
                source="candidate-establishment",
            )
        if self.state is ConnectionState.ESTABLISHING:
            self.last_error = exc
        logger.warning("Connection attempt failed: %s", exc)

    def _candidate_racing_delay(self, candidate):
        local_path = (
            (candidate.local_address, candidate.local_endpoint.port)
            if candidate.local_address is not None
            and candidate.local_endpoint is not None
            else None
        )
        remote_path = (
            candidate.remote_address,
            candidate.remote_endpoint.port,
        )
        score = self.connection_context.get_path_score(
            local_path,
            remote_path,
            protocol=candidate.protocol,
            network_id=self._candidate_network_id(candidate),
        )
        if score > 0:
            return max(
                MINIMUM_RACING_DELAY,
                RACING_DELAY / (1 + min(score, 3)),
            )
        if score < 0:
            return min(
                MAXIMUM_RACING_DELAY,
                RACING_DELAY * (1 + min(abs(score), 3)),
            )
        return RACING_DELAY

    def _candidate_network_id(self, candidate):
        interface_id = (
            candidate.local_endpoint.interface
            if candidate.local_endpoint is not None
            else (
                candidate.path
                if candidate.path != "default"
                else None
            )
        )
        return self.connection_context.get_network_id(
            interface_id,
            local_address=candidate.local_address,
            endpoint=candidate.local_endpoint,
        )

    def _deliver_received(self, data, context):
        if self._is_terminal():
            return None
        self._mark_first_message()
        if context.final and context.end_of_message:
            self._received_final_message = True
        self._receive_sequence += 1
        context.received_at = context.received_at or self.loop.time()
        context.receive_sequence = self._receive_sequence
        received_message = ReceivedMessage(data, context, self)
        self._record_event(
            "received",
            bytesReceived=len(data),
            message_id=getattr(context, "message_id", None),
            receiveSequence=context.receive_sequence,
        )
        if self._receive_waiters:
            waiter = self._receive_waiters.pop(0)
            if not waiter.done():
                waiter.set_result(received_message)
        if self.received:
            self.loop.create_task(self.received(data, context, self))
        return received_message

    def _deliver_received_partial(self, data, context):
        if self._is_terminal():
            return None
        self._mark_first_message()
        if context.final and context.end_of_message:
            self._received_final_message = True
        self._receive_sequence += 1
        context.received_at = context.received_at or self.loop.time()
        context.receive_sequence = self._receive_sequence
        received_message = ReceivedMessage(data, context, self)
        self._record_event(
            "received_partial",
            bytesReceived=len(data),
            message_id=getattr(context, "message_id", None),
            receiveSequence=context.receive_sequence,
            endOfMessage=context.end_of_message,
        )
        if self._receive_waiters:
            waiter = self._receive_waiters.pop(0)
            if not waiter.done():
                waiter.set_result(received_message)
        if self.received_partial:
            self.loop.create_task(
                self.received_partial(
                    data,
                    context,
                    context.end_of_message,
                    self,
                )
            )
        return received_message

    def _check_send_allowed(self, message_context=None):
        if self._pool is not None and message_context is not None and message_context.ordered:
            return RuntimeError("msgOrdered requires an ordered Connection")
        if self._sent_final_message or (
            self._final_message_id is not None
            and getattr(message_context, "message_id", None) != self._final_message_id
        ):
            return RuntimeError("Cannot send after a final message has been sent")
        if self._close_requested or self.state in {
            ConnectionState.CLOSING,
            ConnectionState.CLOSED,
        }:
            return RuntimeError("Cannot send after Close has been requested")
        direction = str(self.transport_properties.get("direction") or "").lower()
        if direction == "unidirectional receive" or (
            self.state is ConnectionState.ESTABLISHED and self.transports
            and getattr(self.transports[0], "can_send", True) is False
        ):
            return RuntimeError("The Connection does not support sending")
        return None

    def _uses_datagrams(self):
        return self.protocol == "udp" or (
            self.protocol == "quic" and self.transport_properties.get("_pytaps.quicTransportMode") == "Datagram"
        )

    def _send_limits(self):
        if self.transports:
            message_size_limits = getattr(
                self.transports[0],
                "message_size_limits",
                None,
            )
            if callable(message_size_limits):
                return message_size_limits()
        if self.protocol == "udp":
            return udp_message_limits(self.remote_endpoint, self.local_endpoint)
        if self.protocol in {"tcp", "tls-tcp", "quic"}:
            return {
                "singularTransmissionMsgMaxLen": 0,
                "sendMsgMaxLen": (1 << 63) - 1,
                "recvMsgMaxLen": (1 << 63) - 1,
            }
        return {
            "singularTransmissionMsgMaxLen": 0,
            "sendMsgMaxLen": 0,
            "recvMsgMaxLen": 0,
        }

    def _can_send(self):
        direction = str(self.transport_properties.get("direction") or "").lower()
        if direction == "unidirectional receive":
            return False
        if self.transports and getattr(
            self.transports[0],
            "can_send",
            True,
        ) is False:
            return False
        return (self.state is ConnectionState.ESTABLISHED
                and not self._close_requested and not self._sent_final_message)

    def _can_receive(self):
        direction = str(self.transport_properties.get("direction") or "").lower()
        if direction == "unidirectional send":
            return False
        if self.transports and getattr(
            self.transports[0],
            "can_receive",
            True,
        ) is False:
            return False
        return (
            self.state is ConnectionState.ESTABLISHED
            and not self._close_requested
            and not self._received_final_message
        )

    def _selected_protocol_details(self):
        if self.protocol is None:
            return None
        # A committed stack already has a full snapshot. In particular,
        # don't probe Linux Fast Open policy on every established TCP Send.
        if self._protocol_capabilities and self._protocol_capabilities.get("name") == self.protocol:
            return self._protocol_capabilities.copy()
        selected = get_protocol_capabilities(
            self.protocol,
            self.transport_properties,
        )
        if self._protocol_capabilities:
            selected.update(self._protocol_capabilities)
        return selected

    def _runtime_available_protocols(self):
        return self._originating_preconnection._available_protocols()

    def _is_multicast_sender(self):
        return bool(self.transports) and isinstance(self.transports[0], MulticastSendTransport)

    def _unsupported_multicast_rates(self):
        if not self.transports:
            return ()
        transport = self.transports[0]
        remote = getattr(transport, "remote_endpoint", None)
        local = getattr(transport, "local_endpoint", None)
        if isinstance(transport, MulticastSendTransport) or (remote is not None and remote.has_multicast_address):
            return ("maxRecvRate",)
        if local is not None and local.has_multicast_address:
            return ("maxSendRate",)
        return ()

    def _backend_property_support(self):
        if self.protocol is None:
            return {"connection": {}, "message": {}}
        support = get_backend_property_support(
            self.protocol,
            self.transport_properties,
        )
        if self._pool is not None:
            support["message"]["msgOrdered"] = "unsupported"
            if self._pool.handover_enabled:
                support["connection"]["multipathPolicy"] = "pool-scheduler"
        multicast_sender = self._is_multicast_sender()
        if multicast_sender and self._backend_property_effects.get("connCapacityProfile") == "unsupported":
            support["message"]["msgCapacityProfile"] = "unsupported"
        effect = self._backend_property_effects.get("noFragmentation")
        if effect is not None and (self.protocol in {"tcp", "tls-tcp", "quic"} or multicast_sender):
            status = "unsupported" if effect == "unsupported" else "enforced"
            support["message"]["noFragmentation"] = status
            if self._uses_datagrams():
                support["message"]["noSegmentation"] = status
        if self.protocol == "udp":
            for prop in self._unsupported_multicast_rates():
                support["connection"][prop] = "unsupported-multicast"
        return support

    def _selection_properties_view(self):
        if self.state not in {
            ConnectionState.ESTABLISHED,
            ConnectionState.CLOSING,
            ConnectionState.CLOSED,
        }:
            return self.transport_properties.get_selection_properties()

        selected_protocol = self._selected_protocol_details() or {}
        properties = {}
        for prop, value in self.transport_properties.get_selection_properties().items():
            if prop == "useTemporaryLocalAddress":
                properties[prop] = self._temporary_source
            elif prop in PREFERENCE_SELECTION_PROPERTIES:
                properties[prop] = bool(selected_protocol.get(prop))
            else:
                properties[prop] = value
        return properties

    def _validate_message_context(self, data, context, *, protocol_details=None, size=None):
        if protocol_details is None:
            protocol_details = self._selected_protocol_details()
        if (
            protocol_details is not None
            and context.ordered
            and not protocol_details["preserveOrder"]
        ):
            return RuntimeError(
                "msgOrdered requires an ordered Connection"
            )
        if (
            protocol_details is not None
            and context.reliable is not None
            and context.reliable != protocol_details["reliability"]
            and not protocol_details["perMsgReliability"]
        ):
            return RuntimeError(
                "Per-message reliability overrides require perMsgReliability support"
            )
        if self.protocol == "udp" and not context.safely_replayable:
            return RuntimeError(
                "UDP Messages must set safelyReplayable to true"
            )
        if self.protocol in {"tcp", "tls-tcp"}:
            if context.no_segmentation:
                return NotImplementedError("TCP streams cannot guarantee noSegmentation")
            if context.no_fragmentation and self._pool is None and not (
                self.transports and isinstance(self.transports[0], TcpTransport)
                and self.transports[0].ensure_no_fragmentation()
            ):
                return NotImplementedError("This TCP socket cannot enforce noFragmentation")
        if self._uses_datagrams() and self.framers:
            # Only the Framer's output is a wire datagram. It may shrink as well as expand.
            return None
        limits = self._send_limits()
        data_len = len(data) if size is None else size
        send_limit = limits["sendMsgMaxLen"]
        singular_limit = limits["singularTransmissionMsgMaxLen"]
        if send_limit and data_len > send_limit:
            return RuntimeError("Message exceeds sendMsgMaxLen")
        if (
            (context.no_segmentation or (self.protocol == "udp" and context.no_fragmentation))
            and singular_limit
            and data_len > singular_limit
        ):
            return RuntimeError("Message exceeds singularTransmissionMsgMaxLen")
        return None

    def _report_send_error(self, message_context, reason):
        if self._is_terminal():
            return
        self._queue_send_event("send_error", message_context, reason)

    def _propose_connection_properties(self, changes, *, explicit):
        proposed = self.transport_properties.clone()
        for canonical, value in changes.items():
            if explicit:
                proposed.set_property(canonical, value)
            else:
                proposed.default(canonical)
        return proposed

    def _validate_connection_property(
        self,
        canonical,
        value,
        *,
        protocol=None,
        transport_properties=None,
        ignore_inapplicable_protocol=False,
        udp_multicast=None,
    ):
        properties = transport_properties or self.transport_properties
        selected_protocol = self.protocol if protocol is None else protocol
        if (canonical == "recvChecksumLen" and value != 0 and selected_protocol == "udp"
                and self.transports and getattr(self.transports[0], "checksum_mode", None) == "unchecked-permitted"):
            raise NotImplementedError("This IPv4 UDP socket cannot guarantee receive checksum coverage")

        if canonical in {"maxRecvRate", "maxSendRate"} and value != "Unlimited":
            if selected_protocol == "udp":
                if (udp_multicast and canonical == "maxRecvRate") or (
                    udp_multicast is None and canonical in self._unsupported_multicast_rates()
                ):
                    raise NotImplementedError(f"{canonical} is not supported for multicast UDP")
            elif selected_protocol not in {None, "tcp", "tls-tcp", "quic"}:
                raise NotImplementedError(
                    f"{canonical} requires application-rate shaping not available on {selected_protocol}"
                )
        if canonical.startswith("tcp."):
            if selected_protocol not in {None, "tcp", "tls-tcp"}:
                if ignore_inapplicable_protocol:
                    return
                raise ValueError(
                    f"TCP-specific Property {canonical} is not available "
                    f"on {selected_protocol}"
                )
            if value != CONNECTION_PROPERTY_DEFAULTS[canonical]:
                raise NotImplementedError(
                    f"{canonical} requires the RFC 5482 TCP User Timeout "
                    "Option, which is not exposed by this backend"
                )
        if (
            canonical == "multipathPolicy"
            and properties.get("multipath") != "Disabled"
            and value != "Handover"
            and not (self._pool is not None and properties.get("multipath") == "Active"
                     and selected_protocol in {None, "tcp", "tls-tcp", "udp", "quic"})
        ):
            raise NotImplementedError(
                "This implementation supports only the Handover "
                "multipathPolicy"
            )

    def _validate_connection_configuration(self, protocol, *, udp_multicast=None):
        for canonical in (
            self.transport_properties.get_explicit_connection_properties()
        ):
            self._validate_connection_property(
                canonical,
                self.transport_properties.get(canonical),
                protocol=protocol,
                ignore_inapplicable_protocol=True,
                udp_multicast=udp_multicast,
            )

    def _set_local_connection_property(
        self,
        canonical,
        value,
        *,
        explicit,
    ):
        proposed = self._propose_connection_properties({canonical: value}, explicit=explicit)
        normalized = proposed.get(canonical)
        self._validate_connection_property(
            canonical,
            normalized,
            transport_properties=proposed,
        )
        previous_properties = self.transport_properties
        previous_effects = self._backend_property_effects.copy()
        self.transport_properties = proposed
        try:
            self._apply_connection_properties(strict_property=canonical)
        except Exception:
            self.transport_properties = previous_properties
            self._backend_property_effects = previous_effects
            try:
                self._apply_connection_properties(
                    strict_property=canonical,
                )
            except Exception:
                pass
            raise

    def _apply_connection_properties(self, *, strict_property=None):
        if (
            self.protocol in {"tcp", "tls-tcp"}
            and self.transport_properties.get("connTimeout") != "Disabled"
        ):
            if self.connection_group is not None:
                self.connection_group.set_derived_property(
                    "tcp.userTimeoutChangeable",
                    False,
                )
            else:
                self.transport_properties.connection_properties[
                    "tcp.userTimeoutChangeable"
                ] = False
        if self.transports and self.protocol is not None:
            apply_properties = getattr(
                self.transports[0],
                "apply_connection_properties",
                None,
            )
            if callable(apply_properties):
                apply_properties(strict_property=strict_property)

    def set_property(self, prop, value):
        if is_message_property(prop):
            self.message_properties.set_property(prop, value)
        else:
            canonical = canonicalize_property_name(prop)
            if canonical in self.transport_properties.selection_properties:
                raise ValueError(
                    f"Selection Property {canonical} is read-only on a Connection"
                )
            if canonical in self.transport_properties.protocol_properties:
                raise ValueError(
                    f"Protocol Property {canonical} is fixed at establishment"
                )
            if (
                self.connection_group is not None
                and canonical in self.connection_group.ENTANGLED_PROPERTIES
            ):
                self.connection_group.set_property(
                    canonical,
                    value,
                )
            else:
                self._set_local_connection_property(
                    canonical,
                    value,
                    explicit=True,
                )
        return None

    def get_property(self, prop, default=None):
        if is_message_property(prop):
            return self.message_properties.get(prop, default)

        canonical = canonicalize_property_name(prop)
        read_only = self.get_properties()["readOnly"]
        if canonical in read_only:
            return read_only.get(canonical, default)
        selection = self.get_properties()["selection"]
        if canonical in selection:
            return selection.get(canonical, default)
        return self.transport_properties.get_property(prop, default)

    def default_property(self, prop):
        if is_message_property(prop):
            canonical = canonicalize_message_property_name(prop)
            setattr(self.message_properties, canonical, MESSAGE_PROPERTY_DEFAULTS[canonical])
            self.message_properties.explicit_properties.discard(canonical)
            return self

        canonical = canonicalize_property_name(prop)
        if canonical in self.transport_properties.selection_properties:
            raise ValueError(
                f"Selection Property {canonical} is read-only on a Connection"
            )
        if canonical in self.transport_properties.protocol_properties:
            raise ValueError(
                f"Protocol Property {canonical} is fixed at establishment"
            )
        if (
            self.connection_group is not None
            and canonical in self.connection_group.ENTANGLED_PROPERTIES
        ):
            self.connection_group.set_property(
                canonical,
                CONNECTION_PROPERTY_DEFAULTS[canonical],
                explicit=False,
            )
        else:
            self._set_local_connection_property(
                canonical,
                CONNECTION_PROPERTY_DEFAULTS[canonical],
                explicit=False,
            )
        return self

    def get_properties(self):
        limits = self._send_limits()
        can_send, can_receive = self._can_send(), self._can_receive()
        return {
            "selection": self._selection_properties_view(),
            "connection": self.transport_properties.get_connection_properties(),
            "protocolSpecific": (
                self.transport_properties.get_protocol_properties()
            ),
            "message": self.message_properties.get_properties(),
            "security": (
                self.security_parameters.get_configuration()
                if self.security_parameters else {}
            ),
            "readOnly": {
                "connState": self.state.name.title(),
                "canSend": can_send,
                "canReceive": can_receive,
                "singularTransmissionMsgMaxLen": limits["singularTransmissionMsgMaxLen"] if can_send else 0,
                "sendMsgMaxLen": limits["sendMsgMaxLen"] if can_send else 0,
                "recvMsgMaxLen": limits["recvMsgMaxLen"] if can_receive else 0,
                "protocol": self.protocol,
                "localEndpoint": self.local_endpoint,
                "remoteEndpoint": self.remote_endpoint,
                "groupSize": len(self.connection_group) if self.connection_group else 1,
                "poolSize": self._pool.size if self._pool is not None else 1,
                "poolPaths": self._pool.paths() if self._pool is not None else [],
                "securityAvailable": (
                    self.protocol in {"tls-tcp", "quic"}
                    or self.security_context is not None
                ),
                "backendCapabilities": self._selected_protocol_details(),
                "propertySupport": self._backend_property_support(),
                "propertyEffects": dict(self._backend_property_effects),
                "quicAssociation": (
                    self.quic_association.resource_snapshot()
                    if self.quic_association is not None
                    else None
                ),
                "messageDefaults": self.message_properties.get_properties(),
                "receiveSequence": self._receive_sequence,
                "udpReceiveQueueDrops": getattr(self.transports[0], "receive_queue_drops", None)
                if self.transports and self.protocol == "udp" else None,
                "quicDatagramReceiveQueueDrops": getattr(self.transports[0], "receive_queue_drops", None)
                if self.transports and self.protocol == "quic" else None,
                "softErrorCount": len(self._soft_errors),
                "connectionContext": self.connection_context.get_snapshot(),
                "currentPath": self._current_path.copy(),
                "previousPath": self._previous_path.copy(),
                "softErrors": [str(error) for error in self._soft_errors],
                "recommendedCandidate": (
                    self._reestablishment_advice["recommendedCandidate"]
                    if self._reestablishment_advice else None
                ),
                "reestablishmentCandidateCount": len(self._recommended_candidates),
                "autoReestablishmentEnabled": self._auto_reestablishment_enabled,
                "reestablishmentInProgress": (
                    self._auto_reestablishment_task is not None
                    and not self._auto_reestablishment_task.done()
                ),
                "systemPolicyAdaptationInProgress": (
                    self._system_policy_adaptation_task is not None
                    and not self._system_policy_adaptation_task.done()
                ),
                "pathDegraded": (
                    self._reestablishment_advice["pathDegraded"]
                    if self._reestablishment_advice else False
                ),
                "eventCount": self._event_count,
                "lastEvent": self._event_history[-1] if self._event_history else None,
                "lastError": str(self.last_error) if self.last_error else None,
            },
        }

    def get_event_history(self):
        """Return the latest 50 events in chronological order."""
        return list(self._event_history)

    async def wait_ready(self, timeout=None):
        async def wait_for_ready_and_race_cleanup():
            await asyncio.shield(self._ready_waiter)
            race_task = self.race_task
            if (
                race_task is not None
                and race_task is not current_task_or_none()
                and not race_task.done()
            ):
                await asyncio.shield(race_task)

        action = wait_for_ready_and_race_cleanup()
        if timeout is None:
            await action
        else:
            await asyncio.wait_for(action, timeout)
        return self

    def _needs_close_cleanup(self):
        # A cancelled candidate can still own DNS sockets or be stopping a Framer.
        return (self._pool is not None or self._aborting_race or self._pending_clone_properties is not None
                or self.protocol == "quic" or self._is_multicast_sender())

    async def wait_closed(self, timeout=None):
        async def wait_for_cleanup():
            await asyncio.shield(self._closed_waiter)
            if (self._needs_close_cleanup() and self._close_task is not None
                    and self._close_task is not current_task_or_none()):
                await asyncio.shield(self._close_task)

        if timeout is None:
            await wait_for_cleanup()
        else:
            await asyncio.wait_for(wait_for_cleanup(), timeout)
        return self

    @staticmethod
    def _add_endpoints(known, endpoints, endpoint_type):
        # Identifiers can include STUN credentials that are not hashable.
        identifiers = [endpoint._identifiers() for endpoint in known]
        added = []
        for endpoint in endpoints:
            if not isinstance(endpoint, endpoint_type):
                raise TypeError(f"Expected a {endpoint_type.__name__} object")
            key = endpoint._identifiers()
            if key not in identifiers:
                added.append(endpoint.clone())
                identifiers.append(key)
        known.extend(added)
        return added

    def add_remote(self, remote_endpoints):
        added = self._add_endpoints(self.remote_endpoints, remote_endpoints, RemoteEndpoint)
        if self.remote_endpoint is None and self.remote_endpoints:
            self.remote_endpoint = self.remote_endpoints[0]
        if added and self._pool and self.state is ConnectionState.ESTABLISHED:
            self._pool.endpoints_changed(added_remotes=added)
        return list(self.remote_endpoints)

    def remove_remote(self, remote_endpoints):
        return self._remove_endpoints(remote_endpoints, local=False)

    def add_local(self, local_endpoints):
        added = self._add_endpoints(self.local_endpoints, local_endpoints, LocalEndpoint)
        if self.local_endpoint is None and self.local_endpoints:
            self.local_endpoint = self.local_endpoints[0]
        if added and self.state is ConnectionState.ESTABLISHED:
            for endpoint in added:
                if endpoint.protocol in (None, self.protocol):
                    self._local_changes.add(endpoint)
            if self._pool:
                self._pool.endpoints_changed()
        return list(self.local_endpoints)

    async def migrate_path(self, local_endpoint=None, *, timeout=5):
        """Validate and hand over a live QUIC association to a local path.

        This implementation extension maps RFC 9622 Handover policy to QUIC
        connection migration. Every live Connection in the QUIC Connection
        Group receives PathChange only after the new path is validated.
        """
        if self.protocol != "quic" or self.quic_association is None:
            raise RuntimeError(
                "Path migration is currently available only for QUIC"
            )
        if local_endpoint is None:
            local_endpoint = LocalEndpoint()
        if not isinstance(local_endpoint, LocalEndpoint):
            raise TypeError("local_endpoint must be a LocalEndpoint")
        # Freeze the request even if we have to wait behind another migration.
        local_endpoint = local_endpoint.clone()
        if local_endpoint.network_view and not local_endpoint._attachment:
            matches = [
                endpoint for endpoint in self.connection_context.get_system_local_endpoints()
                if endpoint.network_view == local_endpoint.network_view
                and local_endpoint.interface in (None, endpoint.interface)
                and self._system_addresses_equal(endpoint.address, local_endpoint.address)
            ]
            if len(matches) != 1:
                raise ValueError("Migration requires an unambiguous network view and source address")
            local_endpoint.interface = matches[0].interface
            local_endpoint._attachment = matches[0]._attachment
        self._check_migration_path(local_endpoint)
        return await self.quic_association.migrate_local_path(
            self,
            local_endpoint,
            timeout=timeout,
        )

    def _check_migration_path(self, endpoint):
        if self._local_changes.excludes(endpoint):
            raise ValueError("Migration to a withdrawn Local Endpoint")
        context = self.connection_context
        old = self.local_endpoint._attachment if self.local_endpoint else None
        new = endpoint._attachment
        if old or new:
            if (not old or not new or (old.name, old.pvd, old.network) != (new.name, new.pvd, new.network)
                    or endpoint.network_view != new.name or endpoint.interface != new.interface):
                raise ValueError("Migration cannot change network views; initiate a new connection")
            constraint = self._system_policy_endpoint_constraint(endpoint)
            if constraint is False or (constraint and constraint.effective_port("quic") not in
                                       (None, 0, endpoint.port)):
                raise ValueError("Migration conflicts with the configured Local Endpoint")
            association = self.quic_association
            remote = self.remote_endpoint
            if association._migration_remote and not network_views.matches(association._migration_remote, endpoint):
                raise ValueError("Migration conflicts with the configured Remote Endpoint")
            if old != new and (remote.discovered_service or remote._nat64):
                raise ValueError("Migration requires fresh discovery for this peer")
            try:
                network_views.current(context, endpoint)
                if not network_views.permits_destination(context, endpoint, remote.effective_address()):
                    raise ValueError("Migration destination is outside advertised routes")
                if any(not network_views.accepts(context, endpoint, host)
                       for host in association._migration_dns_names):
                    raise ValueError("Migration conflicts with DNS routing policy")
            except OSError as error:
                raise ValueError("Migration network view is no longer available") from error
        if not path_satisfies_constraints(endpoint, self.transport_properties, context):
            raise ValueError("Migration path does not satisfy the required path constraints")

    def remove_local(self, local_endpoints):
        return self._remove_endpoints(local_endpoints, local=True)

    def _remove_endpoints(self, endpoints, *, local):
        known = self.local_endpoints if local else self.remote_endpoints
        selected = self.local_endpoint if local else self.remote_endpoint
        removed = []
        self._add_endpoints(removed, endpoints, LocalEndpoint if local else RemoteEndpoint)
        keys = [ep._identifiers() for ep in removed]
        if self.state is not ConnectionState.ESTABLISHED:
            known[:] = [ep for ep in known if ep._identifiers() not in keys]
            if selected and selected._identifiers() in keys:
                if local:
                    self.local_endpoint = known[0] if known else None
                else:
                    self.remote_endpoint = known[0] if known else None
            return list(known)

        # A configured Endpoint can also appear with a selected port,
        # address or network attachment. Retire both representations.
        def matches(ep):
            if not local:
                return remote_matches(ep, selected, self.protocol)
            return (ep.protocol in (None, self.protocol) and ep.port in (None, 0, selected.port)
                    and local_matches(ep, selected))

        if local:
            sources = self._pool.local_sources() if self._pool else []
            if selected:
                sources.append(selected)
            self._local_changes.remove(removed, known, sources, self.protocol)
            active = selected is not None and self._local_changes.excludes(selected)
        else:
            active = selected is not None and any(matches(ep) for ep in removed)
            if active:
                self._remote_withdrawn = True
            if self._pool:
                # The observed secondary may have acquired a network binding
                # which was not present on its configured Remote Endpoint.
                for peer in self._pool.remote_destinations():
                    if any(remote_matches(ep, peer, self.protocol) for ep in removed):
                        keys.extend(ep._identifiers() for ep in known if remote_matches(ep, peer, self.protocol))
        known[:] = [ep for ep in known if ep._identifiers() not in keys
                    and not (active and matches(ep))]
        self._recommended_candidates = []
        # Keep the last real path until a transport commits a new one.
        # Switching the pointer here would relabel a still-connected socket.
        if self._pool:
            self._pool.endpoints_changed()
        elif active and not (local and self._maybe_schedule_system_policy_adaptation()):
            self.abort(ConnectionError("Active Endpoint withdrawn"))
        return list(known)

    async def clone(self, framer=None, connection_properties=None):
        """Create another Connection entangled with this Connection.

        TCP, TLS/TCP and unicast UDP clones actively open a separate
        socket to the selected peer, even on an accepted Connection.
        A multicast sender clone opens its own publication to the same group.
        Only an explicitly requested local port is a bind constraint.
        A multicast receiver clone gets its own queue for future datagrams
        from the same publisher, without a second join or Listener event.
        A pooled clone has independent private members and delivery queues,
        but shares the public group's rate windows and entangled settings.

        On QUIC, a Clone normally creates another stream on the same
        association. ``_pytaps.quicStreamType`` can select a bidirectional or
        unidirectional stream, while
        ``_pytaps.quicTransportMode=Datagram`` exposes the association-wide
        RFC 9221 datagram service. Raw QUIC supports one such datagram
        Connection per association because DATAGRAM frames have no stream or
        application-flow identifier.
        """
        return await self._clone(framer, connection_properties)

    async def _clone(self, framer=None, connection_properties=None, *, framers=None):
        template = self._originating_preconnection.clone()
        # A pool pins each private open separately. Keep its original
        # Endpoint constraints for future path discovery and handover.
        if self._pool is None:
            template.local_endpoints = [self.local_endpoint.clone()] if self.local_endpoint else []
            template.remote_endpoints = [self.remote_endpoint.clone()] if self.remote_endpoint else []
        multicast_receiver = self.protocol == "udp" and self.local_endpoint is not None and self.local_endpoint.is_multicast
        socket_clone = self.protocol in {"tcp", "tls-tcp"} or (
            self.protocol == "udp" and not multicast_receiver and self.remote_endpoint is not None
        )
        quic_clone = self.protocol == "quic" and (self.quic_association is not None or self._pool is not None)
        if self._pool is None and template.local_endpoints and socket_clone:
            # The selected ephemeral port is an observation, not a bind
            # constraint. This also applies to an ephemeral Listener.
            if not any(ep.effective_port(self.protocol) == self.local_endpoint.port
                       for ep in self._originating_preconnection.local_endpoints):
                template.local_endpoints[0].with_port(0)
        template.transport_properties = self.transport_properties.clone()
        template.message_properties = deepcopy(self.message_properties)
        if framers is not None:
            # A recovering sibling pool may have its own entire Framer stack.
            template.framers = list(framers)
        elif framer is not None:
            template.framers = []
            template.add_framer(framer)
        protocol_specific_properties = set()
        shared_overrides = {}
        if connection_properties:
            for prop, value in connection_properties.items():
                template.transport_properties.set_property(prop, value)
                canonical = canonicalize_property_name(prop)
                if (
                    canonical
                    in template.transport_properties.protocol_properties
                ):
                    protocol_specific_properties.add(canonical)
                elif (socket_clone or quic_clone) and canonical in ConnectionGroup.ENTANGLED_PROPERTIES:
                    shared_overrides[canonical] = template.transport_properties.get(canonical)
                elif (socket_clone or quic_clone) and canonical != "connPriority":
                    raise ValueError(f"Selection Property {canonical} is read-only on a Connection")
        if (
            template.transport_properties.get("_pytaps.quicTransportMode")
            == "Datagram"
        ):
            template.transport_properties.prohibit("reliability")
            template.transport_properties.prohibit("preserveOrder")
            template.transport_properties.require("preserveMsgBoundaries")
            template.transport_properties.prohibit("perMsgReliability")
        template.connection_context = self.connection_context
        template._reuse_isolated_context = True
        cloned_connection = None
        try:
            if (socket_clone or self.protocol == "quic" or self._pool is not None) and (
                self.state is not ConnectionState.ESTABLISHED or self._close_requested
            ):
                raise ConnectionError(f"{self.protocol} connection is not open")
            if self._pool is not None:
                self._pool.validate(template, self._pool.target)
                cloned_connection = Connection(template)
                cloned_connection.protocol = self.protocol
                cloned_connection._local_changes = deepcopy(self._local_changes)
                cloned_connection.local_endpoints = [
                    ep for ep in cloned_connection.local_endpoints if not self._local_changes.excludes(ep)
                ]
                self._add_endpoints(cloned_connection.local_endpoints, self._local_changes.added, LocalEndpoint)
                cloned_connection.remote_endpoints = [ep.clone() for ep in self.remote_endpoints]
                self.connection_group.add_connection(cloned_connection)
                cloned_connection._pending_clone_properties = shared_overrides
                self._pool.start_clone(cloned_connection, framer)
                if quic_clone:
                    await cloned_connection.race_task
                    await cloned_connection.wait_ready()
                return cloned_connection
            if socket_clone:
                template.remote_endpoint.with_protocol(self.protocol)
                template._rendezvous_mode = False
                cloned_connection = template._prepare_initiate()
                cloned_connection.protocol = self.protocol
                # Attach before starting the race, including with an eager
                # task factory. CloseGroup and AbortGroup own pending opens.
                self.connection_group.add_connection(cloned_connection)
                cloned_connection._pending_clone_properties = shared_overrides
                cloned_connection.race_task = self.loop.create_task(cloned_connection.race())
                return cloned_connection
            if multicast_receiver:
                if self._multicast_source is None or not self._can_receive():
                    raise ConnectionError("Multicast receiver is not open")
                cloned_connection = Connection(template)
                cloned_connection.active = True
                cloned_connection.protocol = "udp"
                transport = self._multicast_source.attach(cloned_connection)
                self.connection_group.add_connection(cloned_connection)
                # A Framer can wait for input during Start. Group shutdown
                # must be able to cancel that work without cancelling its caller.
                cloned_connection.race_task = self.loop.create_task(transport._activate_candidate())
                if not await cloned_connection.race_task or cloned_connection._is_terminal():
                    raise ConnectionAbortedError("Multicast clone stopped during establishment")
            elif quic_clone:
                cloned_connection = Connection(template)
                cloned_connection.protocol = "quic"
                self.connection_group.add_connection(cloned_connection)
                cloned_connection._pending_clone_properties = shared_overrides
                await self.quic_association.open_clone(cloned_connection)
                return cloned_connection
            else:
                cloned_connection = await template.initiate()
                self.connection_group.add_connection(cloned_connection)
            if connection_properties:
                for prop, value in connection_properties.items():
                    canonical = canonicalize_property_name(prop)
                    if canonical not in protocol_specific_properties:
                        cloned_connection.set_property(prop, value)
            if multicast_receiver:
                cloned_connection._mark_ready()
            return cloned_connection
        except BaseException as exc:
            if (
                cloned_connection is not None
                and not cloned_connection._is_terminal()
            ):
                await cloned_connection._discard_failed_clone(exc)
            if (
                cloned_connection is not None
                and self.connection_group is not None
                and cloned_connection.connection_group is self.connection_group
            ):
                self.connection_group.remove_connection(cloned_connection)
            self._report_clone_error(exc)
            raise

    def _prepare_send_context(self, message_context, end_of_message):
        if not isinstance(end_of_message, bool):
            raise TypeError("endOfMessage must be a Boolean")
        if message_context is not None and not isinstance(
            message_context,
            MessageContext,
        ):
            raise TypeError("messageContext must be a MessageContext")
        if not end_of_message and message_context is None:
            raise ValueError("Partial sends require a MessageContext")

        partial_key = id(message_context) if message_context is not None else None
        partial = (
            self._partial_send_contexts.get(partial_key)
            if partial_key is not None
            else None
        )
        if partial is not None and partial[0]() is message_context:
            _, snapshot, series = partial
            context = deepcopy(snapshot)
        else:
            series = None
            context = deepcopy(message_context) if message_context is not None else MessageContext()
            context.end_of_message = end_of_message
            context = self._apply_message_defaults(
                context.ensure_created(),
                resolve_connection_defaults=self.protocol is not None,
            )
            self._message_sequence += 1
            context.message_id = self._message_sequence
            if message_context is not None:
                message_context.message_id = context.message_id
            if not end_of_message:
                series = PartialSeries()
                pending = self._partial_send_contexts

                def abandoned(ref):
                    if pending.get(partial_key, (None,))[0] is ref:
                        del pending[partial_key]
                    # Without the source identity no caller can supply the final part.
                    # Its last reference need not have been dropped on the event loop.
                    if series.failure is None and not self.loop.is_closed():
                        self.loop.call_soon_threadsafe(
                            self._datagram_sends.fail, series, "send_error",
                            ConnectionError("Partial MessageContext was abandoned"),
                        )

                source = weakref.ref(message_context, abandoned)
                pending[partial_key] = (source, deepcopy(context), series)

        context.end_of_message = end_of_message
        if series is not None:
            series.count += 1
            if end_of_message:
                series.last = series.count
        if end_of_message and partial_key is not None:
            self._partial_send_contexts.pop(partial_key, None)
        return context, series

    def _enqueue_send_action(
        self,
        data,
        message_context=None,
        end_of_message=True,
        *,
        defer=False,
        initiate_with_send=False,
    ):
        # Terminal events must be last. Do not allocate an ID that can no
        # longer get a completion if the caller retries on a failed stream.
        if self._is_terminal():
            raise RuntimeError("Cannot send on a closed Connection")
        if self._pool is not None and not end_of_message:
            raise ValueError("Pooled Connections require complete Messages")
        if isinstance(data, str):
            data = data.encode()
        context, series = self._prepare_send_context(
            message_context,
            end_of_message,
        )
        send_call_id = self._track_send_call(
            context,
            initiate_with_send=initiate_with_send,
        )
        setattr(context, "_pytaps_send_call_id", send_call_id)
        send_error = self._check_send_allowed(context)
        if send_error is not None:
            if series is not None and self._uses_datagrams():
                self._datagram_sends.fail(series, "send_error", send_error)
            self._queue_send_event(
                "send_error",
                context,
                send_error,
                send_call_id=send_call_id,
            )
            return context.message_id
        if context.final:
            self._final_message_id = context.message_id
            self._sent_final_message = end_of_message

        Connection._enqueue_order += 1
        entry = {
            "sequence": send_call_id,
            # Monotonic across every Connection, so a Connection Group can order
            # Messages of different members by arrival (RFC 9622 Section 8.1.5).
            "enqueueOrder": Connection._enqueue_order,
            "data": data,
            "context": context,
            "end_of_message": end_of_message,
            "send_call_id": send_call_id,
            "initiateWithSend": initiate_with_send,
            "series": series,
            "part": series.count if series is not None else None,
        }
        if series is not None and self._uses_datagrams() and self.state is ConnectionState.ESTABLISHED:
            context._pytaps_partial_datagram = True
            if not self._datagram_sends.admit(entry):
                return context.message_id
        if defer or (self._batch_depth and not initiate_with_send):
            if self._active_batch_id is not None and context.batch_id is None:
                context.batch_id = self._active_batch_id
            self._queued_messages.append(entry)
        elif self.state is ConnectionState.ESTABLISHING:
            self._pre_ready_sends.append(entry)
        elif self.state is ConnectionState.ESTABLISHED:
            self._dispatch_send(entry)
        else:
            self._queue_send_event(
                "send_error",
                context,
                RuntimeError("Connection is not established"),
                send_call_id=send_call_id,
            )
        return context.message_id

    def _replayable_initiate_with_send_entry(self):
        if (
            self.transport_properties.get("zeroRttMsg")
            is PreferenceLevel.PROHIBIT
        ):
            return None
        for entry in self._pre_ready_sends:
            context = entry["context"]
            if (
                entry.get("initiateWithSend")
                and context.safely_replayable
                and not context.is_expired()
                and entry["data"]
            ):
                return entry
        return None

    def _claim_pre_ready_send(self, entry):
        for index, queued in enumerate(self._pre_ready_sends):
            if queued is entry:
                return self._pre_ready_sends.pop(index)
        return None

    def _tcp_fast_open_entry(self):
        if self.framers or not self._pre_ready_sends:
            return None
        entry = self._replayable_initiate_with_send_entry()
        if entry is not self._pre_ready_sends[0] or not isinstance(entry["data"], bytes):
            return None
        context = entry["context"]
        # These need the established socket or may expire during the handshake.
        if context.no_fragmentation or context.no_segmentation or context.lifetime is not None:
            return None
        details = get_protocol_capabilities("tcp", self.transport_properties)
        if not details["zeroRttMsg"] or self._validate_message_context(
            entry["data"], context, protocol_details=details
        ) is not None:
            return None
        return entry

    def _dispatch_send(self, entry):
        if (self._pool is None and self.protocol == "quic" and self.local_endpoint
                and self._local_changes.excludes(self.local_endpoint)):
            # Do not submit a new write to the old socket while validation
            # is pending. Abort already settles all outstanding Send calls.
            migration = self._system_policy_adaptation_task
            if migration and not migration.done():
                def resume(_):
                    if entry["send_call_id"] in self._send_calls and not self._is_terminal():
                        self._dispatch_send(entry)

                migration.add_done_callback(resume)
            else:
                self._queue_send_event("send_error", entry["context"], ConnectionError("Local Endpoint withdrawn"),
                                       send_call_id=entry["send_call_id"])
            return
        context = self._apply_message_defaults(entry["context"])
        if entry.get("series") is not None and self._uses_datagrams():
            context._pytaps_partial_datagram = True
            entry = self._datagram_sends.release(entry)
            if entry is None:
                return
            context = entry["context"]
        send_call_id = entry["send_call_id"]
        if context.is_expired():
            self._queue_send_event("expired", context, send_call_id=send_call_id)
            return
        validation_error = self._validate_message_context(entry["data"], context)
        if validation_error is not None:
            # A rejected Final has not reached the Framer or closed the stream.
            if self.protocol in {"tcp", "tls-tcp"} and self._final_message_id == context.message_id:
                self._sent_final_message = False
                self._final_message_id = None
            self._queue_send_event(
                "send_error",
                context,
                validation_error,
                send_call_id=send_call_id,
            )
            return
        if not self.transports:
            self._queue_send_event(
                "send_error",
                context,
                RuntimeError("Connection has no established transport"),
                send_call_id=send_call_id,
            )
            return
        try:
            result = self.transports[0].send(
                entry["data"],
                context,
                entry["end_of_message"],
                send_call_id=send_call_id,
            )
        except Exception as exc:
            self._queue_send_event(
                "send_error",
                context,
                exc,
                send_call_id=send_call_id,
            )
            return
        if isinstance(result, PartialSendError):
            self._queue_send_event(
                "send_error",
                context,
                result,
                send_call_id=send_call_id,
            )
            return

    async def _flush_pre_ready_sends(self):
        queued = self._pre_ready_sends
        self._pre_ready_sends = []
        for entry in queued:
            self._dispatch_send(entry)

    async def send(self, data, message_context=None, end_of_message=True):
        return self._enqueue_send_action(
            data,
            message_context,
            end_of_message,
        )

    async def send_batch(self, messages):
        batch_id = self.start_batch()
        queued_ids = []

        for entry in messages:
            if isinstance(entry, tuple):
                data = entry[0]
                context = entry[1] if len(entry) > 1 else None
                end_of_message = entry[2] if len(entry) > 2 else True
            else:
                data = entry
                context = None
                end_of_message = True

            if context is None:
                context = MessageContext()
            if context.batch_id is None:
                context.batch_id = batch_id
            queued_ids.append(
                self.enqueue_message(data, context, end_of_message)
            )
        await self.end_batch()
        return queued_ids

    def enqueue_message(self, data, message_context=None, end_of_message=True):
        return self._enqueue_send_action(
            data,
            message_context,
            end_of_message,
            defer=True,
        )

    def _sorted_queued_messages(self):
        """Return this Connection's queued Messages in its own send order.

        A Final Message is always sorted to the end (RFC 9622 Section 9.1.3.5),
        then msgPriority applies, with FIFO among equal priorities.
        """
        def sort_key(entry):
            context = entry["context"]
            final_rank = 1 if context.final else 0
            ordered_rank = 0 if context.ordered else 1
            return (final_rank, context.priority, ordered_rank, entry["sequence"])

        return sorted(self._queued_messages, key=sort_key)

    def _dispatch_queued_entry(self, entry):
        if self.state is ConnectionState.ESTABLISHING:
            self._pre_ready_sends.append(entry)
        else:
            self._dispatch_send(entry)

    async def flush_messages(self):
        queued_messages = self._sorted_queued_messages()
        self._queued_messages = []

        message_ids = []
        for entry in queued_messages:
            message_ids.append(entry["context"].message_id)
            self._dispatch_queued_entry(entry)
        return message_ids

    async def flush_group_messages(self):
        """Flush every Connection of this Connection Group through its scheduler.

        Applies the connScheduler Connection Property (RFC 9622 Section 8.1.5)
        across the group so that connPriority is ordered over msgPriority
        (Section 9.2.6). Falls back to a plain flush when this Connection is not
        grouped.
        """
        if self.connection_group is None:
            return await self.flush_messages()
        return await self.connection_group.flush_messages()

    def start_batch(self):
        """Begin a send batch (RFC 9622 Section 9.2.4).

        Messages sent between StartBatch and EndBatch are queued and handed to
        the Protocol Stack together when the batch ends.
        """
        if self._is_terminal():
            raise RuntimeError("Cannot send on a closed Connection")
        self._batch_depth += 1
        if self._batch_depth == 1:
            self._batch_counter += 1
            self._active_batch_id = self._batch_counter
        return self._active_batch_id

    async def end_batch(self):
        """End a send batch and flush it (RFC 9622 Section 9.2.4)."""
        if self._batch_depth == 0:
            raise RuntimeError("EndBatch called without a matching StartBatch")
        self._batch_depth -= 1
        if self._batch_depth:
            return []
        self._active_batch_id = None
        return await self.flush_group_messages()

    async def initiate_with_send(self, data, message_context=None, end_of_message=True):
        if not end_of_message:
            raise ValueError("InitiateWithSend does not support partial sends")
        return self._enqueue_send_action(
            data,
            message_context,
            end_of_message,
            initiate_with_send=True,
        )

    async def close_group(self):
        if self.connection_group:
            await self.connection_group.close()

    def abort(self, reason="Aborted by local endpoint"):
        if self._is_terminal():
            return
        self._close_requested = True
        pending_clone = self._pending_clone_properties is not None
        if (
            self.state is ConnectionState.ESTABLISHING
            and self.race_task is not None
            and not self.race_task.done()
        ):
            self._aborting_race = True
            self.race_task.cancel()
        self._report_connection_error(reason, suggest_reestablishment=False)
        for transport in list(self.transports):
            abort_member = getattr(transport, "abort", None)
            if callable(abort_member):
                result = abort_member(reason)
                if asyncio.iscoroutine(result):
                    task = self.loop.create_task(result)
                    if self._close_task is None or self._close_task.done():
                        self._close_task = task
                continue
            if getattr(transport, "transport", None) is not None:
                abort_transport = getattr(transport.transport, "abort", None)
                if callable(abort_transport):
                    abort_transport()
                else:
                    transport.transport.close()
            else:
                self.loop.create_task(transport.close())
        if (self._aborting_race or pending_clone) and self.race_task is not None:
            # Cancelling a race starts, but does not finish, Framer and
            # socket teardown. Group shutdown also awaits this close task.
            cleanup = [self.race_task]
            if self._close_task is not None:
                cleanup.append(self._close_task)
            self._close_task = asyncio.gather(*cleanup, return_exceptions=True)

    async def abort_group(self):
        if self.connection_group:
            await self.connection_group.abort()

    def grouped_connections(self):
        if self.connection_group is None:
            return [self]
        return sorted(
            self.connection_group.connections,
            key=lambda connection: connection.transport_properties.get("connPriority"),
        )

    def _expanded_local_endpoints_for_racing(self):
        if self.remote_endpoints and all(ep.dns_sd for ep in self.remote_endpoints):
            return list({path._identifiers(): path for ep in self.remote_endpoints
                         for path in dns_sd.paths(self, ep)}.values())
        if (has_path_constraints(self.transport_properties) or network_views.active(self.connection_context)
                or ipv6_sources.classified(self.connection_context.interface_policy)
                or "useTemporaryLocalAddress" in self.transport_properties.get_explicit_selection_properties()
                or any(ep.network_view for ep in self.local_endpoints)):
            return [
                concrete for endpoint in self.local_endpoints or [None]
                for concrete in constrained_bindings(
                    endpoint, self.transport_properties, self.connection_context
                )
            ]
        if not self.local_endpoints:
            system_endpoints = (
                self.connection_context.get_system_local_endpoints()
            )
            return system_endpoints or [None]
        expanded = []
        for endpoint in self.local_endpoints:
            if endpoint.address is not None or endpoint.interface is None:
                expanded.append(endpoint.clone())
                continue
            if bindings := resolver.ipv6_only_bindings(self, endpoint):
                expanded.extend(bindings)
                continue
            _require_netifaces()
            try:
                interface_addresses = netifaces.ifaddresses(
                    endpoint.interface
                )
            except ValueError as error:
                logger.warning(
                    "Cannot get IP addresses for %s: %s",
                    endpoint.interface,
                    error,
                )
                continue
            addresses = []
            addresses.extend(
                entry["addr"].split("%", 1)[0]
                for entry in interface_addresses.get(netifaces.AF_INET6, [])
                if not entry["addr"].lower().startswith("fe80")
            )
            addresses.extend(
                entry["addr"]
                for entry in interface_addresses.get(netifaces.AF_INET, [])
            )
            logger.info(
                "Expanded path %s to local addresses %s",
                endpoint.interface,
                addresses,
            )
            for address in dict.fromkeys(addresses):
                candidate_endpoint = endpoint.clone()
                candidate_endpoint.address = address
                expanded.append(candidate_endpoint)
        return expanded

    @staticmethod
    def _branch_address_family(branch):
        local_endpoint = branch.local_endpoint
        if local_endpoint is None or local_endpoint.address is None:
            return socket.AddressFamily.AF_UNSPEC
        if ":" in local_endpoint.address:
            return socket.AddressFamily.AF_INET6
        return socket.AddressFamily.AF_INET

    async def _resolve_candidate_branch(self, branch: CandidateBranch, target=None, *, family=None):
        remote_endpoint = branch.remote_endpoint.clone()
        if remote_endpoint.interface and nat64.enabled(self, branch.local_endpoint):
            local = branch.local_endpoint
            interface = local.interface or self.connection_context.get_interface_for_address(local.address)
            if remote_endpoint.interface != interface:
                return []
        requested_family = self._branch_address_family(branch) if family is None else family
        if remote_endpoint.needs_discovery:
            started = self.loop.time()
            rows, source, view = await lookup(
                self, branch.local_endpoint, target.record.target, target.record.port,
                branch.protocol, requested_family, service=target,
            )
            endpoint = remote_endpoint.with_port(target.record.port)
            if target.identity:
                endpoint.with_hostname(target.identity)
            if target.discovered:
                endpoint.with_interface(target.discovered.interface)
                endpoint.discovered_service = target.discovered
            if source == "nat64":
                resolver.mark_translation(self, endpoint, view, target.record.target)
            return self._address_candidates(
                branch, endpoint, rows, "dns" if target.source == "dns" and source != "nat64" else source,
                self.loop.time() - started, view, target,
            )
        remote_endpoint.port = remote_endpoint.effective_port(branch.protocol)
        if remote_endpoint.port is None:
            raise ValueError(
                f"Remote Endpoint has no port for {branch.protocol}"
            )
        configured_address = remote_endpoint.effective_address()
        resolution_source = "configured"
        resolution_duration = 0.0
        view = None

        if remote_endpoint.discovered_service:
            dns_sd.validate(self, branch.local_endpoint, remote_endpoint, remote_endpoint.discovered_service)
        if (configured_address and ":" not in configured_address and not remote_endpoint.has_multicast_address
                and nat64.enabled(self, branch.local_endpoint)):
            started = self.loop.time()
            resolved_addresses, resolution_source, view = await resolver.translate(
                self, branch.local_endpoint, literal=configured_address, limit=branch.address_limit,
            )
            resolution_duration = self.loop.time() - started
            remote_endpoint.host_name = remote_endpoint.host_name or configured_address
            resolver.mark_translation(self, remote_endpoint, view, nat64.DISCOVERY_NAME)
        elif configured_address is not None:
            address_family = (
                socket.AddressFamily.AF_INET6
                if ":" in configured_address
                else socket.AddressFamily.AF_INET
            )
            resolved_addresses = [(address_family, configured_address)]
        elif remote_endpoint.host_name is not None:
            started = self.loop.time()
            resolved_addresses, resolution_source, view = await lookup(
                self, branch.local_endpoint, remote_endpoint.host_name, remote_endpoint.port,
                branch.protocol, requested_family,
            )
            resolution_duration = self.loop.time() - started
            if resolution_source == "nat64":
                resolver.mark_translation(self, remote_endpoint, view, remote_endpoint.host_name)
        else:
            raise ValueError(
                "A Remote Endpoint needs a hostname, IP address, "
                "or multicast group"
            )

        return self._address_candidates(
            branch, remote_endpoint, resolved_addresses, resolution_source, resolution_duration, view,
        )

    async def _synthesize_fallback(self, branch, native):
        endpoint = native.remote_endpoint.clone()
        target = native.service_target
        host = target.record.target if target else endpoint.host_name
        started = self.loop.time()
        rows, source, view = await resolver.translate(
            self, branch.local_endpoint, host=host, protocol=branch.protocol,
            view=native.dns_view, limit=branch.address_limit,
        )
        resolver.mark_translation(self, endpoint, view, host)
        return self._address_candidates(branch, endpoint, rows, source, self.loop.time() - started, view, target)

    def _address_candidates(self, branch, remote_endpoint, resolved_addresses, resolution_source,
                            resolution_duration, view, service=None):
        requested_family = self._branch_address_family(branch)
        # RFC 7050 preserves the resolver's Pref64 order, not lexical IP order.
        if resolution_source != "nat64":
            resolved_addresses = order_remote_addresses(
                resolved_addresses,
                connection_context=self.connection_context,
            )
        expanded_addresses = {}
        limit = branch.address_limit
        for index, (address_family, address) in enumerate(resolved_addresses):
            if limit is not None and len(expanded_addresses) >= limit:
                self._race_stats["addressesDiscarded"] += len(resolved_addresses) - index
                break
            if (
                requested_family != socket.AddressFamily.AF_UNSPEC
                and address_family != requested_family
            ):
                continue
            # A socket clone connects to the same peer, not
            # a new choice among that peer's advertised alternatives.
            alternates = ()
            if (self._pending_clone_properties is None and service is None
                    and not remote_endpoint.dns_sd and not remote_endpoint._nat64
                    and not (branch.local_endpoint and branch.local_endpoint.network_view)):
                alternates = self.connection_context.get_alternate_remotes(address, protocol=branch.protocol)
            for offset, (alternate_family, alternate_address) in enumerate(alternates):
                if limit is not None and len(expanded_addresses) >= limit:
                    self._race_stats["addressesDiscarded"] += len(alternates) - offset
                    break
                family = alternate_family or (socket.AF_INET6 if ":" in alternate_address else socket.AF_INET)
                if requested_family in (socket.AF_UNSPEC, family):
                    expanded_addresses[family, alternate_address] = None
            expanded_addresses[address_family, address] = None

        candidates = []
        checksum_error = None
        for index, (address_family, address) in enumerate(expanded_addresses):
            if not network_views.permits_destination(self.connection_context, branch.local_endpoint, address):
                continue
            if limit is not None and len(candidates) >= limit:
                self._race_stats["addressesDiscarded"] += len(expanded_addresses) - index
                break
            candidate_remote = remote_endpoint.clone()
            candidate_remote.address = address
            if branch.protocol == "udp" and not candidate_remote.is_multicast:
                try:
                    checksum_mode(address, self.transport_properties)
                except OSError as error:
                    logger.info("Skipping UDP candidate %s: %s", address, error)
                    checksum_error = error
                    continue
            candidate_local = (
                branch.local_endpoint.clone()
                if branch.local_endpoint is not None
                else None
            )
            network_views.pin(candidate_remote, candidate_local)
            candidates.append(
                Candidate(
                    protocol=branch.protocol,
                    remote_address=address,
                    address_family=address_family,
                    path=branch.path,
                    local_address=(
                        candidate_local.address
                        if candidate_local is not None
                        else None
                    ),
                    local_endpoint=candidate_local,
                    remote_endpoint=candidate_remote,
                    branch_id=branch.branch_id,
                    resolution_source=resolution_source,
                    resolution_duration=resolution_duration,
                    dns_view=view,
                    service_target=service,
                    configured_remote=branch.remote_endpoint,
                )
            )
        if not candidates and checksum_error is not None:
            raise checksum_error
        return candidates

    def _candidate_branches_for_racing(self):
        available_protocols = self._runtime_available_protocols()
        protocol_candidates = build_protocol_candidates(
            self.transport_properties,
            connection_context=self.connection_context,
            available_protocols=available_protocols,
        )
        local_endpoints = self._expanded_local_endpoints_for_racing()
        return build_candidate_branches(
            self,
            local_endpoints=local_endpoints,
            available_protocols=protocol_candidates,
            limit=MAX_BRANCHES,
        )

    async def _gather_candidate_leaves(self):
        branches = self._candidate_branches_for_racing()
        if not branches:
            return []
        return await CandidateRace(self, branches).run(gather_only=True)

    @staticmethod
    def _candidate_local_address(candidate):
        candidate_local = (
            candidate.local_endpoint.clone()
            if candidate.local_endpoint is not None
            else None
        )
        if candidate.local_address and candidate_local is not None:
            candidate_local.address = candidate.local_address
        return candidate_local

    def _candidate_local_bind(self, candidate_local):
        if candidate_local is None or (
            candidate_local.address is None
            and candidate_local.port is None
        ):
            return None
        return (
            candidate_local.socket_address(),
            0 if self._rendezvous_mode else candidate_local.port or 0,
        )

    async def _discard_candidate_transport(self, transport):
        if transport in self.transports:
            self.transports.remove(transport)
        try:
            await transport._stop_framers()
        finally:
            await transport._close_raw()

    async def _open_candidate(self, candidate):
        if self.state is not ConnectionState.ESTABLISHING:
            return
        logger.info(
            "Trying candidate protocol=%s path=%s remote=%s local=%s "
            "branch=%s source=%s",
            candidate.protocol,
            candidate.path,
            candidate.remote_address,
            candidate.local_address,
            candidate.branch_id,
            candidate.resolution_source,
        )
        candidate_remote = candidate.remote_endpoint.clone()
        # In particular, reject unsupported rates before a candidate can send early data.
        self._validate_connection_configuration(
            candidate.protocol,
            udp_multicast=candidate_remote.has_multicast_address if candidate.protocol == "udp" else None,
        )
        candidate_local = self._candidate_local_address(candidate)
        if candidate_remote.network_view:
            if not network_views.matches(candidate_remote, candidate_local):
                raise OSError("Candidate belongs to another network view")
            network_views.current(self.connection_context, candidate_local)
            if not network_views.permits_destination(self.connection_context, candidate_local, candidate_remote.address):
                raise OSError("Destination is outside advertised routes")
        target = candidate.service_target
        if candidate_remote.discovered_service:
            dns_sd.validate(self, candidate_local, candidate_remote, candidate_remote.discovered_service)
        else:
            if target and target.view != await resolver_view(self, candidate_local, target.owner):
                raise OSError("DNS network attachment changed before service candidate attempt")
            lookup_name = target.record.target if target else candidate_remote.host_name
            if candidate_remote._nat64:
                await resolver.check_translation(self, candidate_local, candidate_remote)
            elif candidate.dns_view is not None and candidate.dns_view != await resolver_view(self, candidate_local, lookup_name):
                raise OSError("DNS network attachment changed before candidate attempt")
        if not path_satisfies_constraints(candidate_local, self.transport_properties, self.connection_context):
            raise ValueError("Candidate no longer satisfies the required path constraints")
        local_address_to_use = self._candidate_local_bind(candidate_local)
        binding = candidate_remote.binding
        if binding:
            offers = binding.offers(self.security_parameters, candidate_remote)
            if candidate.protocol not in offers:
                raise ValueError(f"No compatible service binding for {candidate.protocol}")

        if candidate.protocol == "udp":
            if candidate_remote.is_multicast:
                transport = MulticastSendTransport(
                    connection=self,
                    local_endpoint=candidate_local,
                    remote_endpoint=candidate_remote,
                )
                try:
                    return await transport.active_open(None)
                except BaseException:
                    await self._discard_candidate_transport(transport)
                    raise
            transport = UdpTransport(
                connection=self,
                local_endpoint=candidate_local,
                remote_endpoint=candidate_remote,
            )
            try:
                transport.checksum_mode = checksum_mode(candidate.remote_address, self.transport_properties)
                return await _open_asyncio_candidate(
                    open_udp_endpoint(
                        self.loop, lambda: transport, transport.checksum_mode,
                        attachment=candidate_local._attachment if candidate_local else None,
                        remote_addr=(
                            candidate_remote.socket_address(),
                            candidate_remote.port,
                        ),
                        local_addr=local_address_to_use,
                    ),
                    transport,
                )
            except BaseException:
                await self._discard_candidate_transport(transport)
                raise

        if candidate.protocol == "quic":
            association, reserved = await QuicAssociationManager.client_candidate(
                self, candidate_local, candidate_remote, target.view if target else candidate.dns_view,
            )
            if reserved is None:
                # A clone's template describes its current socket, not the
                # application's constraints on the association's next path.
                association._migration_locals = tuple(ep.clone() for ep in self._originating_preconnection.local_endpoints)
                if candidate.configured_remote:
                    association._migration_remote = candidate.configured_remote.clone()
                if target:
                    association._migration_dns_names = (target.owner, target.record.target)
                elif candidate.dns_view is not None and candidate_remote.host_name:
                    association._migration_dns_names = (candidate_remote.host_name,)
            try:
                if self.transport_properties.get("_pytaps.quicTransportMode") == "Datagram":
                    return await association.open_datagram_connection(
                        self, local_endpoint=candidate_local, remote_endpoint=candidate_remote,
                    )
                return await association.open_stream_connection(
                    self, local_endpoint=candidate_local, remote_endpoint=candidate_remote, reserved_stream=reserved,
                )
            finally:
                if self.quic_association is not association:
                    # A stream may already be registered while a Framer
                    # holds Ready. Remove only this attempt's transports.
                    try:
                        for transport in list(self.transports):
                            if getattr(transport, "association", None) is association:
                                await self._discard_candidate_transport(transport)
                    finally:
                        if reserved is None:
                            await association.close_association()

        if candidate.protocol in {"tcp", "tls-tcp"}:
            server_hostname = None
            context = self.security_context
            parameters = self.security_parameters
            if candidate.protocol == "tls-tcp":
                if context is None:
                    raise ValueError("No TLS/TCP context can enforce the requested security parameters")
                if binding and parameters.alpn_protocols != offers["tls-tcp"]:
                    # The snapshot's context may be in use by another candidate.
                    parameters = copy(parameters)
                    parameters.alpn_protocols = offers["tls-tcp"]
                    context = self._originating_preconnection._build_security_context(
                        is_listener=False, alpn_protocols=parameters.alpn_protocols,
                    )
                server_hostname = (
                    self.security_parameters.server_name
                    if (
                        self.security_parameters is not None
                        and self.security_parameters.server_name
                    )
                    else (
                        candidate_remote.host_name
                        or candidate_remote.address
                    )
                )
            transport = TcpTransport(
                connection=self,
                local_endpoint=candidate_local,
                remote_endpoint=candidate_remote,
                protocol_name=candidate.protocol,
            )
            cached = None
            if candidate.protocol == "tls-tcp":
                transport._tls_session_key = tls_client_key(
                    parameters, context, candidate_remote, server_hostname,
                )
                cached = self.connection_context._tls_client_sessions.take(transport._tls_session_key)
                # OpenSSL requires the originating SSLContext even if the
                # peer declines the ticket and performs a full handshake.
                if cached and tls_client_key(
                    parameters, cached[0], candidate_remote, server_hostname,
                ) != transport._tls_session_key:
                    cached = None
                if cached:
                    transport._tls_offered_id = cached[1].id
            try:
                scoped = candidate_local and candidate_local._attachment
                psk = candidate.protocol == "tls-tcp" and parameters.pre_shared_key is not None
                if scoped or psk:
                    # The kernel Fast Open cookie cache is not partitioned
                    # by logical view. Never issue an unscoped early SYN.
                    if candidate.protocol == "tcp":
                        if self.transport_properties.get("zeroRttMsg") is PreferenceLevel.REQUIRE:
                            raise NotImplementedError("TCP Fast Open cannot isolate network views")
                        transport.fast_open_unavailable = True

                    async def connect_socket():
                        sock = socket.socket(candidate.address_family, socket.SOCK_STREAM)
                        try:
                            sock.setblocking(False)
                            if scoped:
                                network_views.bind_socket(sock, candidate_local._attachment)
                            if local_address_to_use is not None:
                                sock.bind(local_address_to_use)
                            await self.loop.sock_connect(sock, (candidate_remote.socket_address(), candidate_remote.port))
                            if scoped:
                                network_views.current(self.connection_context, candidate_local)
                            if psk:
                                # Race TCP connects, not PSK offers (RFC 9623 section 5.3).
                                # Claim once before handing the socket to TLS, even if
                                # authentication fails or the handshake is cancelled.
                                if self._psk_claimed or self.state is not ConnectionState.ESTABLISHING:
                                    raise asyncio.CancelledError
                                self._psk_claimed = True
                                for task in self.pending:
                                    if task is not asyncio.current_task():
                                        task.cancel()
                            with offer_session(context, server_hostname, cached):
                                return await self.loop.create_connection(
                                    lambda: transport, sock=sock,
                                    ssl=context if candidate.protocol == "tls-tcp" else None,
                                    server_hostname=server_hostname,
                                )
                        except BaseException:
                            if transport.transport is None:
                                sock.close()
                            raise

                    # Once asyncio accepts the fd, only its transport may close it.
                    return await _open_asyncio_candidate(connect_socket(), transport)
                if candidate.protocol == "tcp":
                    entry = self._tcp_fast_open_entry()
                    if entry is not None:
                        result = await tcp_fastopen.connect(
                            self.loop, (candidate_remote.socket_address(), candidate_remote.port),
                            local_address_to_use, entry["data"],
                        )
                        if result is not None:
                            sock, consumed = result
                            if consumed:
                                transport.fast_open_prefix = (entry["context"], consumed, len(entry["data"]))
                            try:
                                return await _open_asyncio_candidate(
                                    self.loop.create_connection(lambda: transport, sock=sock), transport,
                                )
                            except BaseException:
                                sock.close()
                                raise
                        if self.transport_properties.get("zeroRttMsg") is PreferenceLevel.REQUIRE:
                            raise NotImplementedError("This TCP socket does not support Fast Open")
                        transport.fast_open_unavailable = True
                with offer_session(context, server_hostname, cached):
                    return await _open_asyncio_candidate(
                        self.loop.create_connection(
                            lambda: transport,
                            candidate_remote.socket_address(),
                            candidate_remote.port,
                            ssl=context if candidate.protocol == "tls-tcp" else None,
                            server_hostname=server_hostname,
                            local_addr=local_address_to_use,
                        ),
                        transport,
                    )
            except BaseException:
                await self._discard_candidate_transport(transport)
                raise

        raise RuntimeError(
            f"No backend is registered for protocol {candidate.protocol}"
        )

    async def race(self):
        self.active = True
        self._establishment_started_at = self.loop.time()
        try:
            branches = self._candidate_branches_for_racing()
        except BaseException as error:
            self._fail_initiate(error)
            return

        if not branches:
            error = self.last_error or RuntimeError("Candidate set is empty")
            logger.critical("Candidate set is empty, aborting")
            self._fail_initiate(error)
            return

        await CandidateRace(self, branches).run()

        if self.state is not ConnectionState.ESTABLISHED:
            self._fail_initiate(
                self.last_error
                or RuntimeError("Connection establishment failed")
            )

    async def send_message(self, data, message_context=None, end_of_message=True):
        """ Attempts to send data on the connection.
            Attributes:
                data (string, required):
                    Data to be send.
        """
        if isinstance(data, str):
            data = data.encode()
        return await self.send(data, message_context, end_of_message)

    @staticmethod
    def _normalize_receive_length(value, name, *, allow_zero):
        if value in {None, "Infinite", -1} or value == float("inf"):
            return float("inf")
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
            or (value == 0 and not allow_zero)
        ):
            qualifier = "non-negative" if allow_zero else "positive"
            raise ValueError(f"{name} must be a {qualifier} Integer or Infinite")
        return value

    async def receive(
        self,
        min_incomplete_length=float("inf"),
        max_length=float("inf"),
        timeout=None,
    ):
        """ Queues the reception of a message.
        Attributes:
            min_incomplete_length (integer, optional):
                The minimum length an incomplete message
                needs to have.
            max_length (integer, optional):
                The maximum length a message can have.
        """
        min_incomplete_length = self._normalize_receive_length(
            min_incomplete_length,
            "minIncompleteLength",
            allow_zero=True,
        )
        max_length = self._normalize_receive_length(
            max_length,
            "maxLength",
            allow_zero=False,
        )
        if (
            min_incomplete_length != float("inf")
            and max_length != float("inf")
            and min_incomplete_length > max_length
        ):
            raise ValueError("minIncompleteLength cannot exceed maxLength")

        async def _receive_action():
            if self.state is ConnectionState.ESTABLISHING:
                await asyncio.shield(self._ready_waiter)
            if self._received_final_message:
                error = RuntimeError(
                    "No more messages can be received after a final message"
                )
                self._report_receive_error(None, error)
                raise error
            if not self._can_receive():
                error = RuntimeError("The Connection cannot receive data")
                self._report_receive_error(None, error)
                raise error
            if not self.transports:
                error = RuntimeError("Connection has no established transport")
                self._report_receive_error(None, error)
                raise error

            waiter = self.loop.create_future()
            self._receive_waiters.append(waiter)
            transport = self.transports[0]
            read_task = None
            try:
                if (self._pool is not None or isinstance(transport, DatagramTransport)
                        or (isinstance(transport, FramedStreamTransport) and transport.framer_stack is not None)):
                    return await transport.receive_for_waiter(min_incomplete_length, max_length, waiter)
                read_task = transport.receive(min_incomplete_length, max_length)
                if read_task is None:
                    return await waiter
                done, _pending = await asyncio.wait(
                    {waiter, read_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if waiter in done:
                    if not read_task.done():
                        read_task.cancel()
                    else:
                        try:
                            read_task.exception()
                        except asyncio.CancelledError:
                            pass
                    return await waiter

                error = read_task.exception()
                if error is not None:
                    self._report_receive_error(
                        getattr(
                            self.transports[0],
                            "current_message_context",
                            None,
                        ),
                        error,
                    )
                    raise error
                if waiter.done():
                    return await waiter
                error = RuntimeError(
                    "Receive completed without a Receive event"
                )
                self._report_receive_error(None, error)
                raise error
            finally:
                if read_task is not None and not read_task.done():
                    read_task.cancel()
                if waiter in self._receive_waiters:
                    self._receive_waiters.remove(waiter)
                if not waiter.done():
                    waiter.cancel()

        action = _receive_action()
        if timeout is None:
            return await action
        return await asyncio.wait_for(action, timeout)

    async def receive_message(
        self,
        min_incomplete_length=float("inf"),
        max_length=float("inf"),
        timeout=None,
    ):
        return await self.receive(min_incomplete_length, max_length, timeout=timeout)

    def close(self):
        """Request a graceful close and return an awaitable, even after peer EOF."""
        task = self._request_close()
        # Timing out a Close waiter must not interrupt resource cleanup.
        return asyncio.shield(task) if self._needs_close_cleanup() else task

    def _request_close(self):
        if self._is_terminal():
            return self._close_task or self._closed_waiter
        if self._close_task is not None and not self._close_task.done():
            return self._close_task
        self._close_requested = True
        if self.state is ConnectionState.ESTABLISHING:
            self.abort("Close requested before establishment completed")
            return self._close_task or self._closed_waiter
        if self._pool is not None:
            self._pool.cancel_handover()
        self._set_state(ConnectionState.CLOSING)
        self._close_task = self.loop.create_task(self._graceful_close())
        return self._close_task

    async def _graceful_close(self):
        try:
            if self._queued_messages:
                await self.flush_messages()
            self._datagram_sends.cancel_incomplete(ConnectionError("Close before the end of a partial datagram"))
            self._partial_send_contexts.clear()
            await asyncio.shield(self._send_drain_waiter)
            companion_tasks = []
            companions = self._rendezvous_companions
            self._rendezvous_companions = []
            for companion in companions:
                if companion._is_terminal():
                    continue
                close_task = companion.close()
                if close_task is not None:
                    companion_tasks.append(close_task)
            if companion_tasks:
                await asyncio.gather(
                    *companion_tasks,
                    return_exceptions=True,
                )
            if self.transports:
                await self.transports[0].close()
            else:
                self._report_closed()
        except Exception as exc:
            self._report_connection_error(exc)

    def parse(self, min_incomplete_length=0, max_length=0):
        """ Returns the message buffer of the
            connection.
        """
        transport = self.transports[0]
        return (
            transport.recv_buffer,
            getattr(transport, "current_message_context", None),
            getattr(transport, "at_eof", False),
        )

    def note_path_change(
        self,
        *,
        local_address=None,
        local_port=None,
        remote_address=None,
        remote_port=None,
        _record_transition=True,
        _update_group=True,
    ):
        previous_path = self._current_path.copy()
        if local_address is not None:
            if self.local_endpoint is None:
                origin = getattr(self._originating_preconnection, "local_endpoint", None)
                if origin is not None:
                    self.local_endpoint = origin.clone()
            if self.local_endpoint is None:
                self.local_endpoint = LocalEndpoint()
            self.local_endpoint.address = local_address
            if self.state is ConnectionState.ESTABLISHED:
                self._temporary_source = uses_temporary_address(self.local_endpoint, self.connection_context)
        if local_port is not None and self.local_endpoint is not None:
            self.local_endpoint.port = local_port
        if remote_address is not None:
            if self.remote_endpoint is None:
                origin = getattr(self._originating_preconnection, "remote_endpoint", None)
                if origin is not None:
                    self.remote_endpoint = origin.clone()
            if self.remote_endpoint is None:
                self.remote_endpoint = RemoteEndpoint()
            self.remote_endpoint.address = remote_address
        if remote_port is not None and self.remote_endpoint is not None:
            self.remote_endpoint.port = remote_port
        current_path = {
            "local": (self.local_endpoint.address, self.local_endpoint.port)
            if self.local_endpoint and self.local_endpoint.address else None,
            "remote": (self.remote_endpoint.address, self.remote_endpoint.port)
            if self.remote_endpoint and self.remote_endpoint.address else None,
        }
        if current_path == previous_path:
            return current_path
        self._current_path = current_path.copy()
        if self.local_endpoint is not None:
            self._add_endpoints(self.local_endpoints, [self.local_endpoint], LocalEndpoint)
        if self.remote_endpoint is not None:
            self._add_endpoints(self.remote_endpoints, [self.remote_endpoint], RemoteEndpoint)
        if _update_group and self.connection_group is not None:
            self.connection_group.note_path_change(
                previous_path,
                current_path,
                initial=(
                    previous_path["local"] is None
                    and previous_path["remote"] is None
                ),
            )
        self.connection_context.record_path_use(
            current_path["local"],
            current_path["remote"],
            protocol=self.protocol,
            network_id=self._performance_network_id(),
        )
        self._report_path_change(
            previous_path,
            current_path,
            record_transition=_record_transition,
        )
        self._refresh_reestablishment_guidance("path_change")
        return current_path

    def note_soft_error(self, reason, *, penalty=2, lifetime=60):
        current_local = self._current_path.get("local")
        current_remote = self._current_path.get("remote")
        if current_local is not None or current_remote is not None:
            self.connection_context.degrade_path(
                current_local,
                current_remote,
                reason=reason,
                penalty=penalty,
                lifetime=lifetime,
                network_id=self._performance_network_id(),
            )
        self._report_soft_error(reason)
        self._refresh_reestablishment_guidance("soft_error")
        return reason

    def _handle_system_policy_update(self, changes):
        if self._pool is not None:
            self._pool.policy_changed()
            return
        if self._is_terminal() or self.local_endpoint is None:
            return
        if self._multicast_source is not None and self.local_endpoint.network_view:
            # Only the Listener can replace the shared membership atomically.
            return
        interface_id = (
            self.local_endpoint.interface
            or self.connection_context.get_interface_for_address(
                self.local_endpoint.effective_address()
            )
        )
        interface_change = changes.get("interfaces", {}).get(interface_id)
        scope = self.local_endpoint._attachment
        pvd_change = changes.get("pvds", {}).get(scope.pvd) if scope else None
        if interface_change is None and not pvd_change:
            return
        if interface_change is not None:
            previous_policy = interface_change.get("previous") or {}
            current_policy = interface_change["current"]
        else:
            previous_policy = current_policy = self.connection_context.interface_policy.get(interface_id, {})
        if self.local_endpoint.network_view:
            name = self.local_endpoint.network_view
            previous_policy = network_views.policies(previous_policy).get(name, {})
            current_policy = network_views.policies(current_policy).get(name, {"available": False})
            if network_views.same_attachment(previous_policy, current_policy) and not pvd_change:
                return
            if pvd_change and pvd_change["current"].get("available") is False:
                current_policy = {**current_policy, "available": False}
        previous_network = previous_policy.get("networkId")
        current_network = current_policy.get("networkId")
        self._record_event(
            "system_policy_changed",
            interface=interface_id,
            available=current_policy.get("available", True),
            previous_network=previous_network,
            current_network=current_network,
        )
        if self.state is not ConnectionState.ESTABLISHED:
            return

        current_address = self.local_endpoint.effective_address()
        policy_addresses = current_policy.get("addresses")
        address_withdrawn = (
            policy_addresses is not None
            and current_address is not None
            and not any(
                self._system_addresses_equal(
                    (
                        entry.get("address")
                        if isinstance(entry, dict)
                        else entry
                    ),
                    current_address,
                )
                for entry in policy_addresses if ipv6_sources.usable(entry)
            )
        )
        network_changed = (
            previous_network is not None
            and current_network is not None
            and (previous_network != current_network
                 or (scope is not None and scope.pvd != current_policy.get("pvdId")))
        )
        if current_policy.get("available") is False:
            reason = (
                f"System Policy marked interface {interface_id!r} unavailable"
            )
        elif address_withdrawn:
            reason = (
                f"System Policy withdrew local address {current_address!r} "
                f"from interface {interface_id!r}"
            )
        elif network_changed:
            reason = (
                "System Policy changed network identity for interface "
                f"{interface_id!r}"
            )
        else:
            return

        self._maybe_schedule_system_policy_adaptation(
            allow_current_path=network_changed,
        )
        self.note_soft_error(
            RuntimeError(reason),
            penalty=4,
            lifetime=60,
        )

    def _system_policy_migration_candidate(
        self,
        *,
        allow_current_path=False,
    ):
        current_address = self.local_endpoint.effective_address()
        remote_address = (
            self.remote_endpoint.effective_address()
            if self.remote_endpoint is not None
            else None
        )
        family_reference = remote_address or current_address
        try:
            required_family = (
                ipaddress.ip_address(
                    str(family_reference).split("%", 1)[0]
                ).version
                if family_reference is not None
                else None
            )
        except ValueError:
            required_family = None
        try:
            remote_is_loopback = (
                ipaddress.ip_address(
                    str(remote_address).split("%", 1)[0]
                ).is_loopback
                if remote_address is not None
                else False
            )
        except ValueError:
            remote_is_loopback = False

        for endpoint in self._local_changes.candidates(self.connection_context):
            constraint = self._system_policy_endpoint_constraint(endpoint)
            if constraint is False:
                continue
            candidate_address = endpoint.effective_address()
            if (
                not allow_current_path
                and endpoint.interface == self.local_endpoint.interface
                and self._system_addresses_equal(
                    candidate_address,
                    current_address,
                )
            ):
                continue
            try:
                candidate_ip = ipaddress.ip_address(candidate_address)
            except ValueError:
                continue
            if (
                required_family is not None
                and candidate_ip.version != required_family
            ):
                continue
            if candidate_ip.is_loopback and not remote_is_loopback:
                continue
            candidate = endpoint.clone()
            candidate.port = (
                constraint.effective_port(self.protocol)
                if constraint is not None
                else 0
            ) or 0
            try:
                self._check_migration_path(candidate)
            except ValueError:
                continue
            if (
                allow_current_path
                and candidate.port != 0
                and endpoint.interface == self.local_endpoint.interface
                and self._system_addresses_equal(
                    candidate_address,
                    current_address,
                )
            ):
                continue
            return candidate
        return None

    def _system_policy_endpoint_constraint(self, candidate):
        if self._local_changes.excludes(candidate):
            return False
        for endpoint in self._local_changes.added:
            if local_matches(endpoint, candidate) and network_views.matches(endpoint, candidate):
                return endpoint
        configured = getattr(self.quic_association, "_migration_locals", None)
        if configured is None:
            configured = self._originating_preconnection.local_endpoints
        if not configured:
            return None
        candidate_address = candidate.effective_address()
        for constraint in configured:
            if constraint.network_view not in (None, candidate.network_view):
                continue
            if (
                constraint.interface is not None
                and constraint.interface != candidate.interface
            ):
                continue
            constraint_address = constraint.effective_address()
            if (
                constraint_address is not None
                and not self._system_addresses_equal(
                    constraint_address,
                    candidate_address,
                )
            ):
                continue
            return constraint
        return False

    @staticmethod
    def _system_addresses_equal(first, second):
        if first is None or second is None:
            return first == second
        try:
            return ipaddress.ip_address(
                str(first).split("%", 1)[0]
            ) == ipaddress.ip_address(
                str(second).split("%", 1)[0]
            )
        except ValueError:
            return str(first).casefold() == str(second).casefold()

    def _maybe_schedule_system_policy_adaptation(
        self,
        *,
        allow_current_path=False,
    ):
        if (
            self.protocol != "quic"
            or self.quic_association is None
            or self.transport_properties.get("multipath") != "Active"
            or self.transport_properties.get("multipathPolicy")
            != "Handover"
        ):
            return False
        association_owner = (
            self.quic_association.anchor_connection
            or self.quic_association._handshake_owner
        )
        if association_owner is not self:
            return False
        if (
            self._system_policy_adaptation_task is not None
            and not self._system_policy_adaptation_task.done()
        ):
            return False
        candidate = self._system_policy_migration_candidate(
            allow_current_path=allow_current_path,
        )
        if candidate is None:
            return False
        self._system_policy_adaptation_task = self.loop.create_task(
            self._adapt_quic_path_for_system_policy(candidate)
        )
        return True

    async def _adapt_quic_path_for_system_policy(self, local_endpoint):
        self._record_event(
            "path_adaptation_started",
            interface=local_endpoint.interface,
            address=local_endpoint.effective_address(),
        )
        try:
            path = await self.migrate_path(local_endpoint, timeout=5)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            if not self._is_terminal():
                if self._local_changes.excludes(self.local_endpoint):
                    self.abort(ConnectionError(f"Local Endpoint handover failed: {error}"))
                    return None
                self._record_event(
                    "path_adaptation_failed",
                    interface=local_endpoint.interface,
                    address=local_endpoint.effective_address(),
                    error=str(error),
                )
                self._refresh_reestablishment_guidance(
                    "path_adaptation_failed"
                )
                advice = self._reestablishment_advice
                if advice is not None:
                    self.loop.call_soon(
                        self._resume_auto_reestablishment_after_adaptation,
                        advice,
                    )
            return None
        if not self._is_terminal():
            self._record_event(
                "path_adaptation_succeeded",
                interface=local_endpoint.interface,
                address=local_endpoint.effective_address(),
                path=path,
            )
        return path

    def _resume_auto_reestablishment_after_adaptation(self, advice):
        adaptation_task = self._system_policy_adaptation_task
        if adaptation_task is not None and not adaptation_task.done():
            self.loop.call_soon(
                self._resume_auto_reestablishment_after_adaptation,
                advice,
            )
            return
        self._maybe_schedule_auto_reestablishment(
            "soft_error",
            advice,
        )

    def clear_path_degradation(self, *, local_path=None, remote_path=None):
        self.connection_context.clear_path_degradation(
            local_path if local_path is not None else self._current_path.get("local"),
            remote_path if remote_path is not None else self._current_path.get("remote"),
        )
        return self

    async def attempt_reestablishment(self, timeout=None):
        candidates = self._recommended_candidates or self.get_reestablishment_candidates()
        if not candidates:
            return None
        best = candidates[0]
        template = self._originating_preconnection.clone()
        template.connection_context = self.connection_context.clone()
        for protocol_name in template.connection_context.protocol_policy.keys():
            template.connection_context.set_protocol_policy(
                protocol_name,
                **{
                    **template.connection_context.protocol_policy[protocol_name],
                    "available": protocol_name == best.protocol,
                },
            )
        if best.protocol not in template.connection_context.protocol_policy:
            template.connection_context.set_protocol_policy(
                best.protocol,
                available=True,
                preference_adjustment=10,
            )
        if best.local_endpoint is not None:
            template.local_endpoints = [
                best.local_endpoint.clone()
            ]
        elif self.local_endpoint is not None:
            template.local_endpoints = [self.local_endpoint.clone()]
        if (
            template.local_endpoint is not None
            and best.local_address is not None
        ):
            template.local_endpoint.address = best.local_address
        if self.remote_endpoint is not None:
            template.remote_endpoints = [self.remote_endpoint.clone()]
            template.remote_endpoint.address = best.remote_address
        if self._pool is not None:
            new_connection = await template.initiate(timeout=timeout, pool_size=self._pool.target)
        else:
            new_connection = await template.initiate(timeout=timeout)
        self._last_reestablished_connection = new_connection
        self._record_event(
            "reestablished",
            protocol=new_connection.protocol,
            remote_address=best.remote_address,
            local_address=best.local_address,
        )
        schedule_callback(
            self.loop,
            self.reestablished,
            (new_connection, self),
            (new_connection,),
            (self,),
            (),
        )
        return new_connection

    def get_reestablishment_candidates(self):
        if self.remote_endpoint is None or self._remote_withdrawn:
            return []
        address = self.remote_endpoint.effective_address()
        if address is None:
            return []
        family = (
            socket.AddressFamily.AF_INET6
            if ":" in address
            else socket.AddressFamily.AF_INET
        )
        remote_addrs = [(family, address, self.remote_endpoint)]
        local_endpoints = self.local_endpoints
        if not self._originating_preconnection.local_endpoints:
            local_endpoints = (
                self.connection_context.get_system_local_endpoints()
                or local_endpoints
            )
        if self._local_changes.removed:
            local_endpoints = [ep for ep in local_endpoints if not self._local_changes.excludes(ep)]
            if not local_endpoints:
                return []
        return order_candidates_for_racing(
            self,
            create_candidates(
                self,
                remote_addrs,
                available_protocols=self._runtime_available_protocols(),
                local_endpoints=local_endpoints,
            ),
        )

    def enable_auto_reestablishment(
        self,
        *,
        triggers=None,
        min_penalty=3,
        timeout=5,
    ):
        self._auto_reestablishment_enabled = True
        if triggers is not None:
            self._auto_reestablishment_triggers = set(triggers)
        self._auto_reestablishment_min_penalty = min_penalty
        self._auto_reestablishment_timeout = timeout
        return self

    def disable_auto_reestablishment(self):
        self._auto_reestablishment_enabled = False
        return self

    def get_group_properties(self):
        if self.connection_group is None:
            return {
                "size": 1,
                "connections": [self],
                "sharedConnectionProperties": {},
                "connectionContext": self.connection_context.get_snapshot(),
            }
        return self.connection_group.get_properties()

    def get_connection_context(self):
        return self.connection_context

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
            "candidateRace": self._race_stats.copy(),
            "events": self.get_event_history(),
            "properties": self.get_properties(),
            "reestablishmentAdvice": self._reestablishment_advice,
            "reestablishmentCandidates": [
                self._candidate_summary(candidate)
                for candidate in self._recommended_candidates
            ],
        }

    # Events for active open
    def on_ready(self, callback):
        """ Set callback for ready events that
            get thrown once the connection is ready
            to send and receive data.

        Args:
            callback (callback, required): Function that implements the
                callback.
        """
        self.ready = callback

    def on_initiate_error(self, callback):
        """ Set callback for initiate error events that
            get thrown if an error occurs
            during initiation.

        Args:
            callback (callback, required): Function that implements the
                callback.
        """
        self.initiate_error = callback

    # Events for sending messages
    def on_sent(self, callback):
        """ Set callback for sent events that get thrown if a message has been
        successfully sent.

        Args:
            callback (callback, required): Function that implements the
                callback.
        """
        self.sent = callback

    def on_send_error(self, callback):
        """ Set callback for send error events
            that get thrown if an error occurs
            during sending of a message.

        Args:
            callback (callback, required): Function that implements the
                callback.
        """
        self.send_error = callback

    def on_expired(self, callback):
        """ Set callback for expired events that
            get thrown if a message expires.

        Args:
            callback (callback, required): Function that implements the
                callback.
        """
        self.expired = callback

    # Events for receiving messages
    def on_received(self, callback):
        """ Set callback for received events that get thrown if a new message
        has been received.

        Args:
            callback (callback, required): Function that implements the
                callback.
        """
        self.received = callback

    def on_received_partial(self, callback):
        """ Set callback for partial received events that
            get thrown if a new partial
            message has been received.

        Args:
            callback (callback, required): Function that implements the
                callback.
        """
        self.received_partial = callback

    def on_receive_error(self, callback):
        """ Set callback for receive error events that
            get thrown if an error occurs
            during reception of a message.

        Args:
            callback (callback, required): Function that implements the
                callback.
        """
        self.receive_error = callback

    def on_connection_error(self, callback):
        """ Set callback for connection error events that
            get thrown if an error occurs
            while the connection is open.

        Args:
            callback (callback, required): Function that implements the
                callback.
        """
        self.connection_error = callback

    def on_soft_error(self, callback):
        self.soft_error = callback

    def on_path_change(self, callback):
        self.path_change = callback

    def on_clone_error(self, callback):
        self.clone_error = callback

    def on_reestablishment_suggested(self, callback):
        self.reestablishment_suggested = callback

    def on_reestablished(self, callback):
        self.reestablished = callback

    def on_establishment_error(self, callback):
        self.establishment_error = callback

    def on_rendezvous_done(self, callback):
        self.rendezvous_done = callback

    # Events for closing a connection
    def on_closed(self, callback):
        """ Set callback for on closed events that get thrown if the
        connection has been closed successfully.

        Args:
            callback (callback, required): Function that implements the
                callback.  Callback signature should accept a connection
                as its parameter.
        """
        self.closed = callback

    def multicast_leave(self):
        if self.transports:
            self.loop.create_task(self.transports[0].close())
