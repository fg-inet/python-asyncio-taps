import asyncio
import errno
import ipaddress
import math
import socket
import ssl
import struct
import sys
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager, contextmanager, nullcontext
from copy import deepcopy
from weakref import WeakValueDictionary

from . import network_views
from .endpoint import LocalEndpoint, RemoteEndpoint
from .framer import FramerFailed, FramerStack
from .message import MessageContext
from .rate_limit import PayloadRateWindow
from .tcp_metrics import (
    SEND_POLL_INTERVAL, TCP_RECEIVE_SOURCE, DarwinDeliveryCounters, DarwinSendRateEstimator, ReceiveRateEstimator, SendRateEstimator,
    read_delivery_counters, read_received_bytes, read_tcp_rtt,
)
from .throughput import AssociationSendRate, SustainedReceiveRate, stream_acked_bytes
from .tls_sessions import trust_scope
from .udp import (
    multicast_interface, multicast_payload_limit, prevent_fragmentation, send_with_controls,
    set_datagram_df, start_udp_metadata_reader, udp_message_limits, udp_payload_limit,
)
from .transportProperties import (
    PreferenceLevel,
    get_protocol_capabilities,
)
from .utility import ConnectionState, current_task_or_none, path_satisfies_constraints, setup_logger

try:
    import mctx_core
except ImportError:
    mctx_core = None

try:
    from aioquic.buffer import Buffer, size_uint_var
    from aioquic.asyncio import serve as aioquic_serve
    from aioquic.asyncio.client import connect as aioquic_connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import (
        ConnectionTerminated,
        DatagramFrameReceived,
        HandshakeCompleted,
        PingAcknowledged,
        StopSendingReceived,
        StreamDataReceived,
        StreamReset,
    )
    from aioquic.quic.packet import pull_quic_header
    from .quic_datagram_metrics import DatagramDelivery
    from .quic_scheduler import MixedScheduler
    from .quic_receive_metrics import ReceivedPayload
    from .quic_probes import (
        reset_path_mtu, restore_path_challenges, restore_path_mtu, send_standby_responses,
        supports_mtu_discovery, take_path_challenges,
    )
except ImportError:
    Buffer = None
    aioquic_serve = None
    aioquic_connect = None
    QuicConnection = None
    QuicConnectionProtocol = None
    QuicConfiguration = None
    ConnectionTerminated = None
    DatagramFrameReceived = None
    HandshakeCompleted = None
    PingAcknowledged = None
    StopSendingReceived = None
    StreamDataReceived = None
    StreamReset = None
    pull_quic_header = None

logger = setup_logger(__name__, "blue")

QUIC_DATAGRAM_FRAME_SIZE = 65536
# RFC 9000 Section 14: safe starting UDP payload, not a measured path MTU.
QUIC_BASE_UDP_PAYLOAD = 1200
QUIC_DATAGRAM_PACKET_OVERHEAD = 64
QUIC_DATAGRAM_QUEUE_LIMIT = 64
QUIC_ASSOCIATION_WRITE_BUFFER_HIGH_WATER = 4 * 1024 * 1024
QUIC_STREAM_WRITE_BUFFER_HIGH_WATER = 256 * 1024
QUIC_TAPS_ABORT_ERROR_CODE = 0x100
QUIC_MAX_EARLY_DATA = 0xFFFFFFFF
QUIC_DEFAULT_KEEP_ALIVE = 15
CAPACITY_PROFILE_DSCP = {
    "Default": 0,
    "Scavenger": 1,
    "Low Latency/Interactive": 34,
    "Low Latency/Non-Interactive": 18,
    "Constant-Rate Streaming": 26,
    "Capacity-Seeking": 10,
}


def _keep_alive_interval(properties, default_interval):
    """Resolve the Selection request and RFC 9622 Section 8.1.4 overrides."""
    preference = properties.get("keepAlive")
    if preference is PreferenceLevel.PROHIBIT:
        return None, "disabled:prohibited"
    interval = properties.get("keepAliveTimeout")
    if interval == "Disabled":
        if ("keepAliveTimeout" in properties.explicit_connection_properties
                or preference not in {PreferenceLevel.REQUIRE, PreferenceLevel.PREFER}):
            return None, "disabled"
        interval = default_interval
    timeout = properties.get("connTimeout")
    if timeout != "Disabled" and (interval is None or interval > timeout):
        return None, "disabled:connTimeout"
    return interval, None


def _normalize_quic_host(host):
    if host is None:
        return None
    host = str(host)
    address = host.split("%", 1)[0]
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return host
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        return str(parsed.ipv4_mapped)
    return str(parsed)


def _normalize_quic_path_address(address):
    if not address:
        return None
    return (_normalize_quic_host(address[0]), address[1])


def _address_for_socket_family(address, family):
    if address is None or family != socket.AF_INET:
        return address
    host = _normalize_quic_host(address[0])
    return (host, address[1])


class QuicStreamError(ConnectionError):
    def __init__(self, stream_id, error_code, operation):
        self.stream_id = stream_id
        self.error_code = error_code
        self.operation = operation
        super().__init__(
            f"QUIC stream {stream_id} {operation} with error code "
            f"{error_code}"
        )


class QuicAssociationError(ConnectionError):
    def __init__(self, error_code, reason_phrase="", frame_type=None):
        self.error_code = error_code
        self.reason_phrase = reason_phrase
        self.frame_type = frame_type
        detail = f"QUIC association terminated with error code {error_code}"
        if reason_phrase:
            detail = f"{detail}: {reason_phrase}"
        super().__init__(detail)


def _traffic_class_option(family):
    if family == socket.AF_INET6:
        return socket.IPPROTO_IPV6, "IPV6_TCLASS"
    return socket.IPPROTO_IP, "IP_TOS"


def _set_dscp(sock, level, option, dscp):
    """Replace only the DSCP bits and return the original traffic class."""
    previous = sock.getsockopt(level, option)
    ecn = previous & 3 if previous >= 0 else 0
    sock.setsockopt(level, option, (dscp << 2) | ecn)
    return previous


class _QuicListenerTransport:
    """Send marked packets without changing a socket shared by other peers."""

    def __init__(self, transport, association):
        self._transport = transport
        self._association = association

    def get_extra_info(self, name, default=None):
        return self._transport.get_extra_info(name, default)

    def sendto(self, data, addr):
        association = self._association
        sender = association.parent._listener_sender
        if sender is not None and association._dscp and association._capacity_effect != "unsupported":
            try:
                level, name = _traffic_class_option(sender.family)
                option = getattr(socket, name)
                value = (association._dscp << 2) | (sender.getsockopt(level, option) & 3)
                sender.sendmsg([data], [(level, option, struct.pack("=i", value))], 0, addr)
                return
            except (AttributeError, NotImplementedError):
                association._set_capacity_effect("unsupported")
            except OSError as error:
                # Don't permanently disable marking on transient backpressure.
                if error.errno in (errno.EINVAL, errno.ENOPROTOOPT, errno.ENOTSUP, errno.EPERM, errno.EACCES):
                    association._set_capacity_effect("unsupported")
        # Leave queuing and ordinary socket error handling to asyncio.
        self._transport.sendto(data, addr)


class _QuicMigrationTransport:
    """Adapt an IPv4 or IPv6 asyncio UDP transport to aioquic."""

    def __init__(self, transport, family):
        self._transport = transport
        self.family = family

    def sendto(self, data, addr=None):
        self._transport.sendto(
            data,
            _address_for_socket_family(addr, self.family),
        )

    def get_extra_info(self, name, default=None):
        return self._transport.get_extra_info(name, default)

    def is_closing(self):
        return self._transport.is_closing()

    def close(self):
        self._transport.close()


class _QuicMigrationProtocol(asyncio.DatagramProtocol):
    def __init__(self, association, token):
        self.association = association
        self.token = token
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        # Use the same native sockaddr as the family-specific initial socket.
        self.association.migration_datagram_received(self.token, data, addr)

    def error_received(self, error):
        self.association.migration_transport_error(self.token, error)

    def connection_lost(self, error):
        if error is not None:
            self.association.migration_transport_error(self.token, error)


def _require_mctx_core():
    if mctx_core is None:
        raise ImportError(
            "Multicast send support requires the optional 'mctx-core-py' package."
        )


def _require_aioquic():
    if aioquic_connect is None or aioquic_serve is None or QuicConfiguration is None:
        raise ImportError("QUIC support requires the optional 'aioquic' package.")


def _load_quic_identity(configuration, certificate, private_key=None):
    configuration.load_cert_chain(
        certificate,
        keyfile=private_key,
    )
    if configuration.private_key is not None:
        return

    # aioquic's convenience loader expects certificates before an inline key.
    # Parse combined PEM files directly so TLS/TCP and QUIC accept either order.
    from cryptography.hazmat.primitives.serialization import (
        load_pem_private_key,
    )
    from cryptography.x509 import load_pem_x509_certificates

    with open(certificate, "rb") as identity_file:
        identity_data = identity_file.read()
    certificates = load_pem_x509_certificates(identity_data)
    if not certificates:
        raise ValueError("The QUIC identity does not contain a certificate")
    configuration.certificate = certificates[0]
    configuration.certificate_chain = certificates[1:]
    configuration.private_key = load_pem_private_key(
        identity_data,
        password=None,
    )


def _build_quic_configuration(owner, *, is_client):
    _require_aioquic()
    security_parameters = getattr(owner, "security_parameters", None)
    if security_parameters and "quic" not in security_parameters.eligible_protocols(quic_available=True):
        raise ValueError("Security Parameters do not permit QUIC with TLS 1.3")
    configuration = QuicConfiguration(
        is_client=is_client,
        alpn_protocols=(
            list(security_parameters.alpn_protocols)
            if security_parameters and security_parameters.alpn_protocols
            else ["taps"]
        ),
        max_datagram_frame_size=QUIC_DATAGRAM_FRAME_SIZE,
        # Native discovery starts at 1200 and probes up to the provider's
        # default ceiling. A fixed larger value would bypass validation.
        max_datagram_size=None if supports_mtu_discovery(QuicConnection) else QUIC_BASE_UDP_PAYLOAD,
    )

    if security_parameters:
        if any(security_parameters.algorithm_policy):
            from .handshake_policy import quic_policy

            configuration._pytaps_algorithm_policy = quic_policy(*security_parameters.algorithm_policy)
        if security_parameters.cipher_suites is not None:
            from aioquic.tls import CipherSuite

            configuration.cipher_suites = [
                CipherSuite[name.removeprefix("TLS_")]
                for name in security_parameters.quic_cipher_names()
            ]
        if security_parameters.identity:
            _load_quic_identity(
                configuration,
                security_parameters.identity,
                security_parameters.private_key,
            )
        elif security_parameters.public_key:
            _load_quic_identity(
                configuration,
                security_parameters.public_key,
                security_parameters.private_key,
            )
        trust_anchors = list(security_parameters.trustedCA)
        if not trust_anchors and security_parameters.pinned_server_certificates:
            trust_anchors = list(security_parameters.pinned_server_certificates)
        if trust_anchors:
            configuration.load_verify_locations(cafile=trust_anchors[0])
        configuration.server_name = (
            security_parameters.server_name
            or getattr(getattr(owner, "remote_endpoint", None), "host_name", None)
        )
        configuration.verify_mode = (
            ssl.CERT_REQUIRED
            if security_parameters.require_peer_authentication
            else ssl.CERT_NONE
        )
        configuration._pytaps_pinned_server_certificates = list(
            security_parameters.pinned_server_certificates
        )
        configuration._pytaps_allowed_security_protocols = list(
            security_parameters.allowed_security_protocols
        )
        configuration._pytaps_session_cache_capacity = (
            security_parameters.session_cache_capacity
        )
        configuration._pytaps_session_cache_lifetime = (
            security_parameters.session_cache_lifetime
        )
    else:
        configuration.verify_mode = ssl.CERT_REQUIRED if is_client else ssl.CERT_NONE

    return configuration


def _presented_tls_certificate_chain(ssl_object):
    get_chain = getattr(ssl_object, "get_unverified_chain", None)
    if callable(get_chain):
        chain = get_chain()
        if chain:
            return chain
    certificate = ssl_object.getpeercert(binary_form=True)
    return [certificate] if certificate else []


class PytapsQuicProtocol(
    QuicConnectionProtocol if QuicConnectionProtocol is not None else object
):
    def __init__(self, quic, *, association):
        policy = getattr(getattr(quic, "configuration", None), "_pytaps_algorithm_policy", None)
        if policy is not None:
            from .handshake_policy import configure_quic

            configure_quic(quic, policy)
        super().__init__(quic, stream_handler=self._handle_stream)
        self.datagram_delivery = DatagramDelivery(quic)
        self.mixed_scheduler = MixedScheduler(quic, association)
        self.received_payload = ReceivedPayload(quic)
        self._taps_readers = WeakValueDictionary()
        self._opening_on_stream_error = False
        self.association = association
        self._initial_transport = None
        self._initial_transport_token = object()
        self._initial_transport_closed = asyncio.Event()

    async def wait_connected(self):
        # Both HandshakeCompleted and ConnectionTerminated wake this event.
        # Unlike aioquic's shielded waiter, it leaves no pending exception
        # when a losing or timed-out candidate closes during the handshake.
        await self.association.wait_handshake_complete()

    def _create_stream(self, stream_id):
        reader, writer = super()._create_stream(stream_id)
        self._taps_readers[stream_id] = reader
        return reader, writer

    def connection_made(self, transport):
        parent = self.association.parent
        self.association.fragmentation_effect = (
            parent.fragmentation_effect if parent is not None and parent.server is not None
            else prevent_fragmentation(transport.get_extra_info("socket"))
        )
        if self.association.fragmentation_effect != "unsupported" and supports_mtu_discovery(self._quic):
            self._quic.enable_path_mtu_discovery()
            self.association.path_mtu_discovery = True
        if self._quic._is_client:
            super().connection_made(transport)
        else:
            super().connection_made(_QuicListenerTransport(transport, self.association))
        self.association.configure_capacity_socket(transport)
        if self._initial_transport is None:
            self._initial_transport = transport
            if self._quic._is_client:
                self.association.client_transport_created(
                    transport,
                    self._initial_transport_token,
                )

    def _handle_stream(self, reader, writer):
        if self._opening_on_stream_error:
            # Newer aioquic also calls the stream handler when the first event
            # is RESET_STREAM or STOP_SENDING. There is nothing to Accept.
            writer.transport.abort()
            return
        is_early_data = (
            not self._quic._is_client
            and not self.association.handshake_complete
        )
        self.association.create_background_task(
            self.association.accept_inbound_stream(
                reader,
                writer,
                self,
                is_early_data=is_early_data,
            )
        )

    def datagram_received(self, data, addr):
        self._receive_datagram(
            data,
            addr,
            self._initial_transport_token,
        )

    def _receive_datagram(self, data, addr, transport_token):
        before = self.received_payload.total
        established = self.association.handshake_complete
        arrival = self._loop.time()
        super().datagram_received(data, addr)
        # ACK-only packets do not generate a QUIC event.
        if self.association._timed_streams:
            for stream in tuple(self.association._timed_streams):
                stream._update_delivery_timeout()
        self.association.transport_state_changed()
        self.association.observe_protocol_path(
            received_on=transport_token,
        )
        size = self.received_payload.total - before
        if established and size and self.association.protocol is self:
            self.association._record_received_payload(addr, transport_token, size, arrival)

    def transmit(self):
        before = self._quic._packet_number
        if (not self._quic._is_client and len(self._quic._network_paths) > 1
                and not hasattr(self._quic, "_send_probing_frames")):
            send_standby_responses(self._quic, self._transport, self._loop.time())
        pending = self._quic._datagrams_pending
        queued = len(pending)
        super().transmit()
        # transmit() also runs on receive-only turns with nothing to send.
        if self._quic._packet_number != before and self.association.protocol is self:
            self.association._last_packet_sent = self._loop.time()
        if queued and len(pending) < queued:
            channel = self.association.datagram_transport
            if channel is not None and not pending:
                channel._datagram_queue_drained()
            self.association._wake_transport_waiters()

    def connection_lost(self, exc):
        self._initial_transport_closed.set()
        super().connection_lost(exc)
        if exc is not None:
            self.association.transport_lost(exc)

    def quic_event_received(self, event):
        self._opening_on_stream_error = isinstance(event, (StreamReset, StopSendingReceived))
        try:
            super().quic_event_received(event)
        finally:
            self._opening_on_stream_error = False
        if StreamDataReceived is not None and isinstance(event, StreamDataReceived) and event.end_stream:
            # aioquic also feeds EOF on association teardown, even without
            # STREAM FIN. Remember only real FIN, including before Accept.
            reader = self._taps_readers.get(event.stream_id)
            if reader is not None:
                reader._pytaps_received_fin = True
        if (
            DatagramFrameReceived is not None
            and isinstance(event, DatagramFrameReceived)
        ):
            self.received_payload.datagram_bytes += len(event.data)
            self.association.datagram_received(
                event.data,
                is_early_data=(
                    not self._quic._is_client
                    and not self.association.handshake_complete
                ),
            )
        elif (
            HandshakeCompleted is not None
            and isinstance(event, HandshakeCompleted)
        ):
            self.association.handshake_completed(event)
        elif PingAcknowledged is not None and isinstance(event, PingAcknowledged):
            if event.uid == id(self.association):
                self.association._keep_alive_pending = False
        elif StreamReset is not None and isinstance(event, StreamReset):
            self.association.stream_event_received(
                event.stream_id,
                event.error_code,
                "reset",
            )
        elif (
            StopSendingReceived is not None
            and isinstance(event, StopSendingReceived)
        ):
            self.association.stream_event_received(
                event.stream_id,
                event.error_code,
                "stop-sending",
            )
        elif (
            ConnectionTerminated is not None
            and isinstance(event, ConnectionTerminated)
        ):
            self.association.connection_terminated(event)
        self.association.transport_state_changed()


class QuicAssociationManager:
    def __init__(self, *, loop, listener=None, parent=None):
        self.loop = loop
        self.listener = listener
        self.parent = parent
        self.protocol = None
        self.context_manager = None
        self.server = None
        self._listener_accepting = False
        self._listener_draining = False
        self._listener_endpoint = None
        self._listener_datagram_received = None
        self._listener_sender = None
        self.child_associations = set()
        self.stream_transports = set()
        self._timed_streams = set()
        self._keep_alive_timer = None
        self._keep_alive_interval = None
        self._keep_alive_pending = False
        self._last_packet_sent = None
        self._dscp = None
        self._capacity_effect = "unsupported"
        self.fragmentation_effect = "unsupported"
        self.path_mtu_discovery = False
        self.streams_by_id = {}
        self.datagram_transport = None
        self.pending_datagrams = []
        self.anchor_connection = None
        self._group = None
        self._group_context = None
        self._connect_lock = asyncio.Lock()
        self._close_lock = asyncio.Lock()
        self._migration_lock = asyncio.Lock()
        self._stream_open_lock = asyncio.Lock()
        self._opening_clones = set()
        self._prepared_client = None
        self.negotiated_alpn = None
        self._reuse_key = None
        self._registry = None
        self._write_budget_lock = asyncio.Lock()
        self._passive_datagram_task = None
        self._background_tasks = set()
        self._transport_state_waiters = set()
        self._handshake_complete_event = asyncio.Event()
        self._terminated = False
        self._closing = False
        self._termination_error = None
        self.handshake_complete = False
        self.session_resumed = False
        self.early_data_attempted = False
        self._current_early_data_attempted = False
        self.early_data_accepted = False
        self.session_ticket_available = False
        self._session_ticket_key = None
        self._handshake_owner = None
        self._peer_certificate_verified = False
        self._resumption_ticket = None
        self._pending_client_session_tickets = []
        self.early_data_rejected = False
        self.stream_write_buffer_high_water = (
            QUIC_STREAM_WRITE_BUFFER_HIGH_WATER
        )
        self.association_write_buffer_high_water = (
            QUIC_ASSOCIATION_WRITE_BUFFER_HIGH_WATER
        )
        self.max_observed_stream_buffered_bytes = 0
        self.max_observed_association_buffered_bytes = 0
        self.current_path = {
            "local": None,
            "remote": None,
        }
        self.previous_path = {
            "local": None,
            "remote": None,
        }
        self.path_change_count = 0
        self.last_path_change_reason = None
        self._validated_host_cid = None
        self._migration_locals = None
        self._migration_remote = None
        self._migration_dns_names = ()
        self.path_validation_successes = 0
        self.path_validation_failures = 0
        self.migration_in_progress = False
        self._known_network_paths = {}
        self._client_transports = set()
        self._active_client_transport = None
        self._active_client_transport_token = None
        self._migration_transport = None
        self._migration_transport_token = None
        self._migration_waiter = None
        self._last_performance_recorded_at = None
        self._last_performance_path = None
        self._last_performance_rtt = None
        self._delivery = AssociationSendRate()
        self._delivery_samples_recorded = 0
        self._ingress = SustainedReceiveRate()
        self._ingress_samples_recorded = 0
        self._recv_capped_members = set()

    @staticmethod
    def _stream_id(writer):
        get_extra_info = getattr(writer, "get_extra_info", None)
        if callable(get_extra_info):
            stream_id = get_extra_info("stream_id")
            if stream_id is not None:
                return stream_id
        transport = getattr(writer, "transport", None)
        get_extra_info = getattr(transport, "get_extra_info", None)
        if callable(get_extra_info):
            return get_extra_info("stream_id")
        return None

    def create_background_task(self, awaitable):
        task = self.loop.create_task(awaitable)
        self._background_tasks.add(task)
        task.add_done_callback(self._background_task_done)
        return task

    def _background_task_done(self, task):
        self._background_tasks.discard(task)
        if task is self._passive_datagram_task:
            self._passive_datagram_task = None
        try:
            error = task.exception()
        except asyncio.CancelledError:
            return
        if error is not None:
            logger.error(
                "QUIC association task failed: %s",
                error,
                exc_info=(
                    type(error),
                    error,
                    error.__traceback__,
                ),
            )

    async def _cancel_background_tasks(self):
        current = current_task_or_none()
        tasks = [
            task
            for task in self._background_tasks
            if task is not current and not task.done()
        ]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def wait_idle(self):
        current = current_task_or_none()
        while True:
            tasks = [
                task
                for task in self._background_tasks
                if task is not current and not task.done()
            ]
            tasks.extend(
                member.race_task for member in self._opening_clones
                if member.race_task is not None and member.race_task is not current and not member.race_task.done()
            )
            if not tasks:
                return
            await asyncio.gather(*tasks, return_exceptions=True)

    def transport_state_changed(self):
        self._wake_transport_waiters()
        self._record_quic_performance()

    def _wake_transport_waiters(self):
        waiters = tuple(self._transport_state_waiters)
        self._transport_state_waiters.clear()
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(None)

    def _new_transport_state_waiter(self):
        waiter = self.loop.create_future()
        self._transport_state_waiters.add(waiter)
        return waiter

    async def _wait_for_transport_state_change(self, waiter):
        try:
            await waiter
        finally:
            self._transport_state_waiters.discard(waiter)

    def client_transport_created(self, transport, token):
        self._client_transports.add(transport)
        if self._active_client_transport is None:
            self._active_client_transport = transport
            self._active_client_transport_token = token

    def _set_capacity_effect(self, effect):
        self._capacity_effect = effect
        for transport in self.stream_transports:
            transport._record_property_effect("connCapacityProfile", effect)
        if self.datagram_transport is not None:
            self.datagram_transport._record_property_effect("connCapacityProfile", effect)

    def configure_capacity_socket(self, transport):
        # The handshake (including 0-RTT) precedes the first TAPS member.
        if self._dscp is None:
            properties = self._handshake_owner.transport_properties
            self._dscp = CAPACITY_PROFILE_DSCP[properties.get("connCapacityProfile")]
        try:
            sock = transport.get_extra_info("socket")
            level, name = _traffic_class_option(sock.family)
            option = getattr(socket, name)
            if self.parent is None:
                value = (self._dscp << 2) | (sock.getsockopt(level, option) & 3)
                sock.setsockopt(level, option, value)
                mode = "applied"
            else:
                # asyncio's TransportSocket hides sendmsg. Duplicate lazily,
                # once for the listener, not once per association or packet.
                if self._dscp and self.parent._listener_sender is None:
                    self.parent._listener_sender = sock.dup()
                mode = "per-packet"
        except (AttributeError, NotImplementedError, OSError):
            self._set_capacity_effect("unsupported")
        else:
            self._set_capacity_effect(f"{mode}:{name}:DSCP={self._dscp}")

    def apply_capacity_profile(self, transport):
        profile = transport.connection.transport_properties.get("connCapacityProfile")
        dscp = CAPACITY_PROFILE_DSCP[profile]
        # Group updates visit every member, but there is only one packetizer.
        if dscp != self._dscp:
            self._dscp = dscp
            self.configure_capacity_socket(getattr(self.protocol, "_transport", None))
        transport._record_property_effect("connCapacityProfile", self._capacity_effect)

    def check_fragmentation(self, transport, context):
        if context.no_segmentation and isinstance(transport, QuicTransport):
            raise NotImplementedError("QUIC streams cannot guarantee noSegmentation; use a DATAGRAM channel")
        if (context.no_fragmentation or context.no_segmentation) and self.fragmentation_effect == "unsupported":
            raise NotImplementedError("This QUIC socket cannot prevent IP fragmentation")

    def _association_context(self):
        owner = (
            self.anchor_connection
            or self._handshake_owner
            or self.listener
        )
        return getattr(owner, "connection_context", None)

    def performance_snapshot(self):
        quic = getattr(self.protocol, "_quic", None)
        recovery = getattr(quic, "_loss", None)
        rtt_available = bool(
            recovery is not None
            and getattr(recovery, "_rtt_initialized", False)
        )
        congestion_control = getattr(recovery, "_cc", None)
        return {
            "rttAvailable": rtt_available,
            "latestRtt": (
                getattr(recovery, "_rtt_latest", None)
                if rtt_available
                else None
            ),
            "smoothedRtt": (
                getattr(recovery, "_rtt_smoothed", None)
                if rtt_available
                else None
            ),
            "minimumRtt": (
                getattr(recovery, "_rtt_min", None)
                if rtt_available
                else None
            ),
            "rttVariation": (
                getattr(recovery, "_rtt_variance", None)
                if rtt_available
                else None
            ),
            "congestionWindow": getattr(
                congestion_control,
                "congestion_window",
                None,
            ),
            "bytesInFlight": getattr(
                congestion_control,
                "bytes_in_flight",
                None,
            ),
        }

    def _performance_network_id(self):
        owner = (
            self.anchor_connection
            or self._handshake_owner
            or self.listener
        )
        local_endpoint = getattr(owner, "local_endpoint", None)
        interface_id = getattr(local_endpoint, "interface", None)
        local_address = (
            local_endpoint.effective_address()
            if local_endpoint is not None
            else None
        )
        connection_context = self._association_context()
        if connection_context is None:
            return interface_id or "default"
        return connection_context.get_network_id(
            interface_id,
            local_address=local_address,
            endpoint=local_endpoint,
        )

    def _record_quic_performance(self, *, force=False):
        metrics = self.performance_snapshot()
        if not metrics["rttAvailable"]:
            return False
        connection_context = self._association_context()
        if connection_context is None:
            return False

        path = self.current_path
        if path["remote"] is None:
            path = self._path_from_protocol()
        if path["remote"] is None:
            return False

        now = self.loop.time()
        latest_rtt = metrics["latestRtt"]
        same_path = path == self._last_performance_path
        if (
            not force
            and same_path
            and self._last_performance_recorded_at is not None
        ):
            age = now - self._last_performance_recorded_at
            if age < 1:
                return False
            change_threshold = max(
                0.001,
                (self._last_performance_rtt or latest_rtt) * 0.125,
            )
            if (
                age < 5
                and self._last_performance_rtt is not None
                and abs(latest_rtt - self._last_performance_rtt)
                < change_threshold
            ):
                return False

        recorded = connection_context.record_performance_observation(
            path["local"],
            path["remote"],
            "quic",
            network_id=self._performance_network_id(),
            rtt=latest_rtt,
            rtt_variation=metrics["rttVariation"],
            source="aioquic-recovery",
        )
        if recorded:
            self._last_performance_recorded_at = now
            self._last_performance_path = path.copy()
            self._last_performance_rtt = latest_rtt
        return recorded

    def _record_association_event(self, name, **details):
        connection_context = self._association_context()
        if connection_context is not None:
            connection_context.record_event(
                name,
                source="quic-association",
                state=(
                    "Established"
                    if self.handshake_complete
                    else "Establishing"
                ),
                details=details,
            )

    def _network_path_snapshots(self):
        quic = getattr(self.protocol, "_quic", None)
        network_paths = getattr(quic, "_network_paths", ())
        snapshots = []
        for index, network_path in enumerate(network_paths):
            snapshots.append(
                {
                    "remote": _normalize_quic_path_address(
                        getattr(network_path, "addr", None)
                    ),
                    "active": index == 0,
                    "validated": bool(
                        getattr(network_path, "is_validated", False)
                    ),
                    "bytesReceived": getattr(
                        network_path,
                        "bytes_received",
                        0,
                    ),
                    "bytesSent": getattr(
                        network_path,
                        "bytes_sent",
                        0,
                    ),
                }
            )
        return snapshots

    def _path_from_protocol(self, transport=None):
        protocol = self.protocol
        if protocol is None:
            return {
                "local": None,
                "remote": None,
            }
        transport = transport or getattr(protocol, "_transport", None)
        get_extra_info = getattr(transport, "get_extra_info", None)
        sockname = (
            get_extra_info("sockname")
            if callable(get_extra_info)
            else None
        )
        quic = getattr(protocol, "_quic", None)
        network_paths = getattr(quic, "_network_paths", ())
        remote = (
            getattr(network_paths[0], "addr", None)
            if network_paths
            else None
        )
        return {
            "local": _normalize_quic_path_address(sockname),
            "remote": _normalize_quic_path_address(remote),
        }

    def _active_network_path_is_validated(self):
        quic = getattr(self.protocol, "_quic", None)
        network_paths = getattr(quic, "_network_paths", ())
        return bool(
            network_paths
            and getattr(network_paths[0], "is_validated", False)
        )

    @staticmethod
    def _path_arguments(path):
        local = path.get("local")
        remote = path.get("remote")
        return {
            "local_address": local[0] if local else None,
            "local_port": local[1] if local else None,
            "remote_address": remote[0] if remote else None,
            "remote_port": remote[1] if remote else None,
        }

    def _sync_transport_path(self, connection):
        for transport in connection.transports:
            if getattr(transport, "association", None) is not self:
                continue
            transport.local_endpoint = (
                connection.local_endpoint.clone()
                if connection.local_endpoint is not None
                else None
            )
            transport.remote_endpoint = (
                connection.remote_endpoint.clone()
                if connection.remote_endpoint is not None
                else None
            )

    def _initialize_connection_path(self, connection):
        if not self._active_network_path_is_validated():
            return
        path = self._path_from_protocol()
        if path["local"] is None and path["remote"] is None:
            return
        initial_association_path = (
            self.current_path["local"] is None
            and self.current_path["remote"] is None
        )
        if initial_association_path:
            self.current_path = path.copy()
            self._validated_host_cid = getattr(self.protocol._quic, "host_cid", None)
            self.previous_path = {
                "local": None,
                "remote": None,
            }
        group = connection.connection_group
        if group is not None and not any(group.current_path.values()):
            group.note_path_change(group.current_path.copy(), self.current_path, initial=True)
        connection.note_path_change(
            **self._path_arguments(self.current_path),
            _record_transition=initial_association_path,
            _update_group=False,
        )
        self._sync_transport_path(connection)
        self._record_quic_performance(force=True)

    def _commit_validated_path(
        self,
        path,
        *,
        reason,
        local_endpoint=None,
    ):
        if path == self.current_path:
            return self.current_path.copy()
        previous_path = self.current_path.copy()
        self.previous_path = previous_path
        self.current_path = path.copy()
        self.path_change_count += 1
        self.last_path_change_reason = reason
        self._validated_host_cid = getattr(self.protocol._quic, "host_cid", None)
        self._ingress.reset_window()
        self._reset_datagram_delivery_window()

        transports = list(self.stream_transports)
        if self.datagram_transport is not None:
            transports.append(self.datagram_transport)
        members = [t.connection for t in transports if t.connection.quic_association is self
                   and not t.connection._is_terminal() and t.connection.connection_group is not None]
        for group in {member.connection_group for member in members}:
            group.note_path_change(previous_path, self.current_path)

        for index, connection in enumerate(members):
            connection._backend_property_effects["noFragmentation"] = self.fragmentation_effect
            # Attribute the transition and the first RTT sample to the
            # validated attachment, never to the withdrawn one.
            if local_endpoint is not None:
                connection.local_endpoint = local_endpoint.clone()
                if connection.remote_endpoint is not None:
                    network_views.pin(connection.remote_endpoint, local_endpoint)
            connection.note_path_change(
                **self._path_arguments(self.current_path),
                _record_transition=index == 0,
                _update_group=False,
            )
            self._sync_transport_path(connection)

        self._record_association_event(
            "quic_path_changed",
            reason=reason,
            previousPath=previous_path,
            currentPath=self.current_path.copy(),
            validated=True,
        )
        self._record_quic_performance(force=True)
        return self.current_path.copy()

    def _observe_network_path_states(self):
        for snapshot in self._network_path_snapshots():
            remote = snapshot["remote"]
            if remote is None:
                continue
            previous = self._known_network_paths.get(remote)
            current = (
                snapshot["active"],
                snapshot["validated"],
            )
            if previous is None:
                self._record_association_event(
                    "quic_path_discovered",
                    remote=remote,
                    active=snapshot["active"],
                    validated=snapshot["validated"],
                )
            elif not previous[1] and snapshot["validated"]:
                self._record_association_event(
                    "quic_path_validated",
                    remote=remote,
                    active=snapshot["active"],
                )
            self._known_network_paths[remote] = current

    def observe_protocol_path(self, *, received_on=None):
        self._observe_network_path_states()
        if not self._active_network_path_is_validated():
            return
        quic = getattr(self.protocol, "_quic", None)
        if (
            self.migration_in_progress
            and quic is not None
            and quic._is_client
        ):
            if (
                received_on is self._migration_transport_token
                and self._migration_waiter is not None
                and not self._migration_waiter.done()
            ):
                self._migration_waiter.set_result(None)
            return
        if self.anchor_connection is None:
            return
        path = self._path_from_protocol()
        if (
            self.current_path["local"] is None
            and self.current_path["remote"] is None
        ):
            self._initialize_connection_path(self.anchor_connection)
            return
        if path == self.current_path:
            self._validated_host_cid = getattr(quic, "host_cid", None)
            return
        mode = self.anchor_connection.transport_properties.get(
            "multipath"
        )
        policy = self.anchor_connection.transport_properties.get(
            "multipathPolicy"
        )
        if mode != "Disabled" and policy == "Handover":
            # RFC 9000 section 9.3: port-only changes on the same CID
            # suggest rebinding, but cannot prove the presence of a NAT.
            old, new = self.current_path["remote"], path["remote"]
            possible_rebinding = (
                old and new and old[0] == new[0] and old[1] != new[1]
                and self.current_path["local"] == path["local"]
                and self._validated_host_cid and self._validated_host_cid == getattr(quic, "host_cid", None)
            )
            self.path_validation_successes += 1
            self._commit_validated_path(
                path,
                reason="possible_nat_rebinding" if possible_rebinding else "peer_migration",
            )

    def migration_datagram_received(self, token, data, addr):
        if token not in {
            self._migration_transport_token,
            self._active_client_transport_token,
        }:
            return
        if self.protocol is not None:
            self.protocol._receive_datagram(data, addr, token)

    def migration_transport_error(self, token, error):
        # The kernel can reject an oversized probe synchronously. As on
        # the initial socket, let QUIC loss recovery handle the missing ACK.
        if self.path_mtu_discovery and isinstance(error, OSError) and error.errno == errno.EMSGSIZE:
            return
        if (
            token is self._migration_transport_token
            and self._migration_waiter is not None
            and not self._migration_waiter.done()
        ):
            self._migration_waiter.set_exception(error)
        elif token is self._active_client_transport_token:
            self.transport_lost(error)

    async def _await_migration_validation(self, timeout):
        await asyncio.wait_for(
            asyncio.shield(self._migration_waiter),
            timeout,
        )

    @staticmethod
    def _client_socket(local_endpoint, remote_host):
        """Bind the client socket for a QUIC association.

        aioquic always binds its client to the IPv6 wildcard as a dual-stack
        socket. A dual-stack wildcard binding can share a port number with a
        socket bound to a specific IPv4 address, and the host then delivers
        datagrams to the more specific binding, so a local Listener would
        silently receive this Connection's packets and the handshake would
        never complete. Binding a socket of the Remote Endpoint's own address
        family makes the port allocation conflict visible to the host, and
        lets the Local Endpoint constraints of RFC 9622 Section 6.1.2 apply to
        QUIC as they do to every other protocol.
        """
        requested_address = (
            local_endpoint.socket_address()
            if local_endpoint is not None
            else None
        )
        requested_port = (
            local_endpoint.port
            if local_endpoint is not None and local_endpoint.port
            else 0
        )
        if (
            local_endpoint is not None
            and local_endpoint.interface is not None
            and requested_address is None
        ):
            raise ValueError(
                "A QUIC interface constraint also requires a local IP address"
            )

        if requested_address is not None:
            parsed = ipaddress.ip_address(requested_address.split("%", 1)[0])
            family = (
                socket.AF_INET if parsed.version == 4 else socket.AF_INET6
            )
            bind_address = requested_address
        else:
            try:
                remote_ip = ipaddress.ip_address(
                    str(remote_host).split("%", 1)[0]
                )
            except (TypeError, ValueError):
                remote_ip = None
            family = (
                socket.AF_INET
                if remote_ip is not None and remote_ip.version == 4
                else socket.AF_INET6
            )
            bind_address = "0.0.0.0" if family == socket.AF_INET else "::"

        sock = socket.socket(family, socket.SOCK_DGRAM)
        completed = False
        try:
            network_views.bind_socket(sock, local_endpoint._attachment if local_endpoint else None)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((bind_address, requested_port))
            completed = True
            return sock, family
        finally:
            if not completed:
                sock.close()

    @staticmethod
    def _migration_socket(local_endpoint, remote_path):
        requested_address = local_endpoint.socket_address()
        requested_port = local_endpoint.port or 0
        if local_endpoint.interface is not None and requested_address is None:
            raise ValueError(
                "QUIC migration with an interface constraint also requires "
                "a local IP address"
            )

        if requested_address is not None:
            unscoped_address = requested_address.split("%", 1)[0]
            parsed = ipaddress.ip_address(unscoped_address)
            family = (
                socket.AF_INET
                if parsed.version == 4
                else socket.AF_INET6
            )
            bind_address = requested_address
        else:
            remote_host = remote_path[0] if remote_path else None
            try:
                remote_ip = ipaddress.ip_address(remote_host)
            except (TypeError, ValueError):
                remote_ip = None
            family = (
                socket.AF_INET
                if remote_ip is not None and remote_ip.version == 4
                else socket.AF_INET6
            )
            bind_address = "0.0.0.0" if family == socket.AF_INET else "::"

        sock = socket.socket(family, socket.SOCK_DGRAM)
        completed = False
        try:
            network_views.bind_socket(sock, local_endpoint._attachment)
            if family == socket.AF_INET6:
                sock.setsockopt(
                    socket.IPPROTO_IPV6,
                    socket.IPV6_V6ONLY,
                    1,
                )
            sock.bind((bind_address, requested_port))
            completed = True
            return sock, family
        finally:
            if not completed:
                sock.close()

    async def migrate_local_path(
        self,
        connection,
        local_endpoint,
        *,
        timeout=5,
    ):
        async with self._migration_lock:
            self._ensure_operational()
            if connection.quic_association is not self:
                raise RuntimeError(
                    "The Connection does not belong to this QUIC association"
                )
            if connection.state is not ConnectionState.ESTABLISHED:
                raise RuntimeError(
                    "QUIC path migration requires an established Connection"
                )
            if not isinstance(local_endpoint, LocalEndpoint):
                raise TypeError(
                    "local_endpoint must be a LocalEndpoint"
                )
            if connection.transport_properties.get("multipath") != "Active":
                raise RuntimeError(
                    "QUIC path migration requires multipath=Active"
                )
            if (
                connection.transport_properties.get("multipathPolicy")
                != "Handover"
            ):
                raise NotImplementedError(
                    "The QUIC backend currently supports only the Handover "
                    "multipath policy"
                )

            protocol = self.protocol
            quic = protocol._quic
            if not quic._is_client:
                raise RuntimeError(
                    "Active local migration is available on initiating "
                    "QUIC associations; listeners observe peer migration"
                )
            network_paths = getattr(quic, "_network_paths", ())
            if not network_paths:
                raise RuntimeError("The QUIC association has no active path")

            connection._check_migration_path(local_endpoint)
            old_transport = getattr(protocol, "_transport", None)
            old_transport_token = self._active_client_transport_token
            network_path = network_paths[0]
            saved_network_state = {
                "is_validated": network_path.is_validated,
                "local_challenge_sent": (
                    network_path.local_challenge_sent
                ),
                "bytes_received": network_path.bytes_received,
                "bytes_sent": network_path.bytes_sent,
                "validation_deadline": getattr(network_path, "validation_deadline", None),
            }
            sock = None
            candidate_transport = None
            token = object()
            try:
                sock, family = self._migration_socket(
                    local_endpoint,
                    self.current_path.get("remote"),
                )
                candidate_effect = prevent_fragmentation(sock)
                if candidate_effect == "unsupported" and self.fragmentation_effect != "unsupported":
                    raise NotImplementedError("Cannot preserve QUIC fragmentation protection on the new path")
                migration_protocol = _QuicMigrationProtocol(
                    self,
                    token,
                )
                raw_transport, _ = await self.loop.create_datagram_endpoint(
                    lambda: migration_protocol,
                    sock=sock,
                )
                sock = None
                candidate_transport = _QuicMigrationTransport(
                    raw_transport,
                    family,
                )
                connection._check_migration_path(local_endpoint)
                self._client_transports.add(candidate_transport)
            except BaseException as error:
                if sock is not None:
                    sock.close()
                if candidate_transport is not None:
                    candidate_transport.close()
                self.path_validation_failures += 1
                self._record_association_event(
                    "quic_path_validation_failed",
                    reason=str(error),
                    requestedLocal=(
                        local_endpoint.address,
                        local_endpoint.port,
                    ),
                )
                raise

            self.migration_in_progress = True
            self._ingress.reset_window()
            self._reset_datagram_delivery_window()
            self._migration_transport = candidate_transport
            self._migration_transport_token = token
            self._migration_waiter = self.loop.create_future()
            protocol._transport = candidate_transport
            self.configure_capacity_socket(candidate_transport)
            self._record_association_event(
                "quic_path_validation_started",
                previousPath=self.current_path.copy(),
                requestedLocal=(
                    local_endpoint.address,
                    local_endpoint.port,
                ),
            )

            saved_challenges = take_path_challenges(quic, network_path)
            saved_mtu = None
            try:
                if self.path_mtu_discovery:
                    saved_mtu = reset_path_mtu(quic)
                    self._wake_transport_waiters()
                if hasattr(network_path, "validation_deadline"):
                    # aioquic keys paths by peer, so both local sockets share
                    # this path. Let our bounded wait restore the old socket
                    # before aioquic abandons the association's only path.
                    network_path.validation_deadline = None
                    if saved_network_state["is_validated"] and timeout is not None:
                        network_path.validation_deadline = self.loop.time() + timeout + 1
                network_path.is_validated = False
                network_path.local_challenge_sent = False
                migration_receive_floor = max(
                    network_path.bytes_received,
                    (network_path.bytes_sent + 4095) // 3,
                    QUIC_BASE_UDP_PAYLOAD,
                )
                network_path.bytes_received = migration_receive_floor
                network_path.bytes_sent = 0
                quic.change_connection_id()
                quic.send_ping(id(self._migration_waiter))
                protocol.transmit()
                await self._await_migration_validation(timeout)
                # The device, routes or VPN policy can change during the RTT.
                connection._check_migration_path(local_endpoint)

                migration_bytes_received = max(
                    0,
                    (
                        network_path.bytes_received
                        - migration_receive_floor
                    ),
                )
                migration_bytes_sent = network_path.bytes_sent
                network_path.bytes_received = (
                    saved_network_state["bytes_received"]
                    + migration_bytes_received
                )
                network_path.bytes_sent = (
                    saved_network_state["bytes_sent"]
                    + migration_bytes_sent
                )
                path = self._path_from_protocol(candidate_transport)
                self.path_validation_successes += 1
                self._active_client_transport = candidate_transport
                self._active_client_transport_token = token
                self.fragmentation_effect = candidate_effect
                self._migration_transport = None
                self._migration_transport_token = None
                self._commit_validated_path(
                    path,
                    reason="local_migration",
                    local_endpoint=local_endpoint,
                )
                if (
                    old_transport is not None
                    and old_transport is not candidate_transport
                ):
                    old_transport.close()
                    self._client_transports.discard(old_transport)
                return path
            except BaseException as error:
                self.path_validation_failures += 1
                protocol._transport = old_transport
                self.configure_capacity_socket(old_transport)
                network_path.is_validated = saved_network_state[
                    "is_validated"
                ]
                network_path.local_challenge_sent = saved_network_state[
                    "local_challenge_sent"
                ]
                network_path.bytes_received = saved_network_state[
                    "bytes_received"
                ]
                network_path.bytes_sent = saved_network_state[
                    "bytes_sent"
                ]
                restore_path_challenges(quic, network_path, saved_challenges)
                if saved_mtu is not None:
                    restore_path_mtu(quic, saved_mtu)
                if hasattr(network_path, "validation_deadline"):
                    network_path.validation_deadline = saved_network_state["validation_deadline"]
                candidate_transport.close()
                self._client_transports.discard(candidate_transport)
                self._migration_transport = None
                self._migration_transport_token = None
                self._active_client_transport = old_transport
                self._active_client_transport_token = old_transport_token
                self._record_association_event(
                    "quic_path_validation_failed",
                    reason=str(error),
                    previousPath=self.current_path.copy(),
                )
                if old_transport is not None:
                    quic.send_ping(id(error))
                    protocol.transmit()
                raise
            finally:
                self.migration_in_progress = False
                if (
                    self._migration_waiter is not None
                    and not self._migration_waiter.done()
                ):
                    self._migration_waiter.cancel()
                self._migration_waiter = None

    def _ensure_operational(self):
        if (
            self.protocol is None
            or self._terminated
            or self._closing
        ):
            raise ConnectionError("The QUIC association is closed")

    @staticmethod
    def _session_cache_settings(owner):
        security_parameters = getattr(owner, "security_parameters", None)
        if security_parameters is None:
            return None, None
        return (
            security_parameters.session_cache_capacity,
            security_parameters.session_cache_lifetime,
        )

    @staticmethod
    def _client_session_ticket_key(
        connection,
        remote_endpoint,
        configuration,
    ):
        # Neither a resumed handshake nor a shared association presents a
        # fresh certificate chain. Reuse requires verifiable trust inputs.
        params = connection.security_parameters
        trust = trust_scope(params) if params is not None else None
        if trust is None:
            return None
        return (
            getattr(configuration, "server_name", None),
            remote_endpoint.host_name,
            remote_endpoint.port,
            remote_endpoint._attachment,
            tuple(getattr(configuration, "alpn_protocols", None) or ()),
            tuple(params.alpn_protocols or ()),
            params.mode,
            trust,
            frozenset(params.get_pinned_server_certificate_digests()),
            tuple(map(str, params.trustedCA)),
            tuple(map(str, params.security_algorithms)),
            tuple(map(str, params.allowed_security_protocols)),
            repr(params.cipher_suites),
            params.algorithm_policy,
            params.session_cache_capacity,
            params.session_cache_lifetime,
        )

    @classmethod
    def _client_settings(cls, connection, remote, local):
        configuration = _build_quic_configuration(connection, is_client=True)
        if remote.binding:
            configuration.alpn_protocols = remote.binding.offers(connection.security_parameters, remote)["quic"]
        # A resolving branch can win for a different hostname. A DNS target
        # is not the peer identity, including on an already authenticated path.
        configuration.server_name = (
            getattr(connection.security_parameters, "server_name", None)
            or remote.host_name or remote.socket_address()
        )
        ticket_key = cls._client_session_ticket_key(connection, remote, configuration)
        if ticket_key is not None:
            # Named views include their attachment in the peer key. A
            # plain interface can change networks without changing address.
            ctx = connection.connection_context
            interface = local.interface if local else None
            if interface:
                policy = ctx.interface_policy.get(interface, {})
                scope = (interface, policy.get("pvdId"), ctx.get_network_id(interface, endpoint=local))
            else:
                scope = (None, ctx.system_policy_generation)
            ticket_key = (*ticket_key, scope)
        return configuration, ticket_key

    @classmethod
    async def client_candidate(cls, connection, local, remote, dns_view):
        """Only consult live associations after candidate resolution and path validation."""
        configuration, ticket_key = cls._client_settings(connection, remote, local)
        properties = connection.transport_properties
        context = connection.connection_context
        key = None
        # RFC 9623 section 4.5: Clone multiplexes within a Connection Group.
        # Independent Initiates must both opt in to the PyTAPS extension.
        if (properties.get("_pytaps.quicReuseAssociation") and ticket_key is not None
                and not properties.get("isolateSession") and properties.get("multipath") != "Active"
                and properties.get("_pytaps.quicTransportMode") != "Datagram"):
            key = (ticket_key, remote._identifiers(), local._identifiers() if local else None,
                   dns_view, properties.get("multipath"))
            for existing in tuple(context._quic_associations):
                if existing._reuse_key != key or not existing._can_join(connection):
                    continue
                # Reserve without waiting for MAX_STREAMS. A failed reservation
                # precedes Framer Start and any Send, so fallback is safe.
                try:
                    stream = await existing.create_stream(
                        is_unidirectional=cls._unidirectional(properties), wait_for_credit=False,
                    )
                except (OSError, RuntimeError) as error:
                    logger.info("Cannot reserve a shared QUIC stream: %s", error)
                    continue
                if stream is not None:
                    return existing, stream
        association = cls(loop=connection.loop)
        association._prepared_client = configuration, ticket_key
        association._reuse_key = key
        return association, None

    @staticmethod
    def _unidirectional(properties):
        kind = properties.get("_pytaps.quicStreamType")
        return kind == "Unidirectional" or (
            kind == "Auto" and str(properties.get("direction")).lower() == "unidirectional send"
        )

    def _packet_policy(self, properties):
        # One UDP traffic class and one keep-alive timer per association.
        interval, _ = _keep_alive_interval(properties, self._default_keep_alive())
        return (properties.get("connCapacityProfile"), properties.get("keepAlive"), interval,
                properties.get("isolateSession"))

    def _can_join(self, connection):
        if (self.loop is not connection.loop or self._closing or self._terminated or not self.protocol
                or not self.handshake_complete or not self._peer_certificate_verified
                or self.migration_in_progress or self.path_change_count or self.datagram_transport
                or self._stream_open_lock.locked() or self._connect_lock.locked()
                or not self._active_network_path_is_validated()):
            return False
        quic = self.protocol._quic
        if getattr(quic, "_close_event", None) is not None or self.protocol._transport.is_closing():
            return False
        properties = connection.transport_properties
        policy = self._packet_policy(properties)
        ready = False
        for transport in self.stream_transports:
            member = transport.connection
            if member is connection or self._packet_policy(member.transport_properties) != policy:
                return False
            if (member.state is ConnectionState.ESTABLISHED and not member._close_requested
                    and not transport._write_shutdown_pending()):
                ready = True
        return ready

    def check_group_policy(self, connection, properties):
        for transport in self.stream_transports:
            other = transport.connection
            if other.connection_group is not connection.connection_group and not transport.raw_closed:
                if (properties.get("_pytaps.quicTransportMode") == "Datagram"
                        or self._packet_policy(properties) != self._packet_policy(other.transport_properties)):
                    raise ValueError("Incompatible setting on a shared QUIC association; use isolateSession")

    def _unpublish(self):
        if self._registry is not None:
            self._registry.discard(self)
            self._registry = None

    def _cache_client_session_ticket(self, ticket):
        if self._handshake_owner is None or self._session_ticket_key is None:
            return
        if not self._peer_certificate_verified:
            self._pending_client_session_tickets.append(ticket)
            return
        capacity, lifetime = self._session_cache_settings(
            self._handshake_owner
        )
        self._handshake_owner.connection_context.cache_quic_client_session_ticket(
            self._session_ticket_key,
            ticket,
            capacity=capacity,
            lifetime=lifetime,
        )

    def _flush_pending_client_session_tickets(self):
        pending = self._pending_client_session_tickets
        self._pending_client_session_tickets = []
        for ticket in pending:
            self._cache_client_session_ticket(ticket)

    def _verify_peer_certificate(self, connection):
        if self._peer_certificate_verified:
            return
        security_parameters = connection.security_parameters
        if security_parameters is not None and (
            security_parameters.pinned_server_certificates
            or security_parameters.trust_verification_callback is not None
        ):
            # A resumed PSK authenticates the server represented by the
            # previously verified, policy-bound ticket cache entry.
            if not (
                self.session_resumed
                and self._resumption_ticket is not None
            ):
                tls = getattr(
                    getattr(self.protocol, "_quic", None),
                    "tls",
                    None,
                )
                peer_chain = []
                if tls is not None:
                    peer_certificate = getattr(
                        tls,
                        "_peer_certificate",
                        None,
                    )
                    if peer_certificate is not None:
                        peer_chain.append(peer_certificate)
                    peer_chain.extend(
                        getattr(
                            tls,
                            "_peer_certificate_chain",
                            None,
                        )
                        or []
                    )
                if security_parameters.pinned_server_certificates:
                    security_parameters.verify_pinned_server_certificates(
                        peer_chain
                    )
                # RFC 9622 Section 6.3.8: blocks establishment until the
                # application has decided whether it trusts the peer.
                security_parameters.run_trust_verification(peer_chain)
        self._peer_certificate_verified = True
        self._flush_pending_client_session_tickets()

    def handshake_completed(self, event):
        self.handshake_complete = True
        self.negotiated_alpn = getattr(event, "alpn_protocol", None)
        self.session_resumed = bool(event.session_resumed)
        self.early_data_accepted = bool(event.early_data_accepted)
        if (
            self._current_early_data_attempted
            and not self.early_data_accepted
        ):
            self.early_data_rejected = True
            # aioquic transmits again before the opener resumes. Suppress
            # retransmission on this leg; only the fresh connection may
            # deliver the queued InitiateWithSend.
            for transport in self.stream_transports:
                if transport._sender is not None:
                    self.protocol._quic.reset_stream(transport.stream_id, QUIC_TAPS_ABORT_ERROR_CODE)
        if not self._handshake_complete_event.is_set():
            self._handshake_complete_event.set()
        owner = self._handshake_owner or self.listener
        connection_context = getattr(owner, "connection_context", None)
        if connection_context is not None:
            connection_context.record_event(
                "quic_handshake_completed",
                source="quic-association",
                state="Established",
                details={
                    "sessionResumed": self.session_resumed,
                    "sessionTicketAvailable": (
                        self.session_ticket_available
                    ),
                    "earlyDataAttempted": (
                        self._current_early_data_attempted
                    ),
                    "earlyDataAccepted": self.early_data_accepted,
                    "earlyDataRejected": self.early_data_rejected,
                },
            )
        self._record_quic_performance(force=True)

    async def wait_handshake_complete(self):
        await self._handshake_complete_event.wait()
        if self.handshake_complete:
            return
        if self._termination_error is not None:
            raise self._termination_error
        raise ConnectionError(
            "The QUIC association closed before the handshake completed"
        )

    async def complete_handshake(self, connection):
        self._ensure_operational()
        if not self.handshake_complete:
            self.protocol.transmit()
            await self.protocol.wait_connected()
            if not self._handshake_complete_event.is_set():
                self.handshake_complete = True
                self._handshake_complete_event.set()
            await self.wait_handshake_complete()
        self._verify_peer_certificate(connection)

    def transport_lost(self, error):
        if self._terminated:
            return
        association_error = QuicAssociationError(
            QUIC_TAPS_ABORT_ERROR_CODE,
            str(error),
        )
        self._terminate_members(association_error)
        self.create_background_task(
            self.close_association(local_error=association_error)
        )

    def resource_snapshot(self):
        quic = getattr(self.protocol, "_quic", None)
        delivery = getattr(self.protocol, "datagram_delivery", None)
        ingress = getattr(self.protocol, "received_payload", None)
        pending_outbound_datagrams = len(
            getattr(quic, "_datagrams_pending", ())
        )
        return {
            "streamTransports": len(self.stream_transports),
            "streamIds": sorted(self.streams_by_id),
            "hasDatagramTransport": self.datagram_transport is not None,
            "pendingInboundDatagrams": len(self.pending_datagrams),
            "pendingOutboundDatagrams": pending_outbound_datagrams,
            "backgroundTasks": sum(
                not task.done() for task in self._background_tasks
            ),
            "transportStateWaiters": sum(
                not waiter.done()
                for waiter in self._transport_state_waiters
            ),
            "terminated": self._terminated,
            "closing": self._closing,
            "handshakeComplete": self.handshake_complete,
            "sessionResumed": self.session_resumed,
            "sessionTicketAvailable": self.session_ticket_available,
            "earlyDataAttempted": self.early_data_attempted,
            "earlyDataAccepted": self.early_data_accepted,
            "earlyDataRejected": self.early_data_rejected,
            "performance": self.performance_snapshot(),
            "sendThroughputSamplesRecorded": self._delivery_samples_recorded,
            "recvThroughputSamplesRecorded": self._ingress_samples_recorded,
            "receivedPayload": None if ingress is None else {
                "streamBytes": ingress.stream_bytes, "datagramBytes": ingress.datagram_bytes,
            },
            "datagramDelivery": delivery.snapshot() if delivery is not None else None,
            "currentPath": self.current_path.copy(),
            "previousPath": self.previous_path.copy(),
            "pathChangeCount": self.path_change_count,
            "lastPathChangeReason": self.last_path_change_reason,
            "pathValidationSuccesses": (
                self.path_validation_successes
            ),
            "pathValidationFailures": (
                self.path_validation_failures
            ),
            "migrationInProgress": self.migration_in_progress,
            "pathMtuDiscovery": self.path_mtu_discovery,
            "maxUdpPayloadSize": self.max_udp_payload if quic is not None else None,
            "networkPaths": self._network_path_snapshots(),
            "maxObservedStreamBufferedBytes": (
                self.max_observed_stream_buffered_bytes
            ),
            "maxObservedAssociationBufferedBytes": (
                self.max_observed_association_buffered_bytes
            ),
        }

    def _remote_stream_limit(self, is_unidirectional):
        self._ensure_operational()
        quic = self.protocol._quic
        attribute = (
            "_remote_max_streams_uni"
            if is_unidirectional
            else "_remote_max_streams_bidi"
        )
        return getattr(quic, attribute, 0)

    async def create_stream(
        self,
        *,
        is_unidirectional,
        wait_for_credit=True,
    ):
        async with self._stream_open_lock:
            while True:
                self._ensure_operational()
                quic = self.protocol._quic
                stream_id = quic.get_next_available_stream_id(
                    is_unidirectional=is_unidirectional
                )
                if (
                    stream_id // 4
                    < self._remote_stream_limit(is_unidirectional)
                ):
                    reader, writer = await self.protocol.create_stream(
                        is_unidirectional=is_unidirectional
                    )
                    try:
                        if self._stream_id(writer) != stream_id:
                            raise RuntimeError("aioquic returned an unexpected stream ID")
                        # aioquic reserves an ID only on first use. Materialize
                        # it before another Clone can get the same ID.
                        quic.send_stream_data(stream_id, b"")
                        self.protocol.transmit()
                    except BaseException:
                        # No QuicTransport owns this writer yet.
                        self._discard_stream_writer(writer)
                        raise
                    return reader, writer, stream_id

                if not wait_for_credit:
                    return None
                waiter = self._new_transport_state_waiter()
                await self._wait_for_transport_state_change(waiter)

    def _discard_stream_writer(self, writer):
        adapter = getattr(writer, "transport", None)
        abort = getattr(adapter, "abort", None)
        try:
            if callable(abort):
                abort()
                return
        except NotImplementedError:
            pass
        if not hasattr(adapter, "_closing"):
            writer.close()
            return

        # aioquic 1.3 inherits a stub abort(). A later StreamWriter.__del__
        # must not send FIN on an ID reused after a failed allocation.
        adapter._closing = True
        stream_id = self._stream_id(writer)
        quic = self.protocol._quic
        if stream_id not in quic._streams:
            self.protocol._stream_readers.pop(stream_id, None)
            return
        for operation in (quic.reset_stream, quic.stop_stream):
            try:
                operation(stream_id, QUIC_TAPS_ABORT_ERROR_CODE)
            except (AssertionError, ValueError):
                # Only one direction exists for a unidirectional stream.
                pass
        self.protocol.transmit()

    def _stream_buffered_bytes(self, stream_id):
        quic = getattr(self.protocol, "_quic", None)
        stream = (
            getattr(quic, "_streams", {}).get(stream_id)
            if quic is not None
            else None
        )
        sender = getattr(stream, "sender", None)
        if sender is None:
            return 0
        return max(
            0,
            getattr(sender, "_buffer_stop", 0)
            - getattr(sender, "_buffer_start", 0),
        )

    def _association_buffered_bytes(self):
        return sum(
            self._stream_buffered_bytes(stream_id)
            for stream_id in self.streams_by_id
        )

    def queued_stream_bytes(self):
        # Count unsent bytes on this path, including sibling streams.
        # Bytes already in flight are not a queue on a high-RTT path.
        quic = getattr(self.protocol, "_quic", None)
        if quic is None:
            return 0
        return sum(max(0, stream.sender._buffer_stop - stream.sender.highest_offset)
                   for stream in quic._streams.values() if stream.stream_id in self.streams_by_id)

    def _set_receive_cap(self, member, capped):
        if capped != (member in self._recv_capped_members):
            if capped:
                self._recv_capped_members.add(member)
            else:
                self._recv_capped_members.discard(member)
            self._ingress.reset_window()

    def _record_received_payload(self, addr, token, size, now):
        path = self.current_path
        if (self._recv_capped_members or self.migration_in_progress or self._closing or self._terminated
                or not path["local"] or not self._active_network_path_is_validated()
                or path["remote"] != _normalize_quic_path_address(addr)
                or (self.protocol._quic._is_client and token is not self._active_client_transport_token)):
            self._ingress.reset_window()
            return
        network = self._performance_network_id()
        rate = self._ingress.observe((path["local"], path["remote"], network), size, now)
        if rate is not None and (context := self._association_context()) is not None:
            if context.record_performance_observation(
                path["local"], path["remote"], "quic", network_id=network,
                recv_throughput_bps=rate, source="aioquic-received-payload",
            ):
                self._ingress_samples_recorded += 1

    def _reset_datagram_delivery_window(self):
        self._delivery.reset_window()
        if (delivery := getattr(self.protocol, "datagram_delivery", None)) is not None:
            delivery.new_epoch()

    def _begin_delivery_wait(self, transport, now, *, datagram=False):
        # Count unsatisfied application demand only when the writer could use
        # new transport credit, not a local rate cap or peer flow-control stall.
        if (not self.handshake_complete or self.migration_in_progress or self._closing
                or transport.connection.state is not ConnectionState.ESTABLISHED
                or transport._send_window.byte_limit is not None):
            return False
        quic = self.protocol._quic
        if not datagram:
            stream = quic._streams.get(transport.stream_id)
            if (stream is None or stream.is_blocked or stream.sender.highest_offset >= stream.max_stream_data_remote
                    or getattr(quic, "_remote_max_data_used", 0) >= getattr(quic, "_remote_max_data", 0)):
                return False
        if now >= self._delivery.next_poll:
            self._sample_delivery(quic, now)
        self._delivery.enter(now)
        return True

    def _sample_delivery(self, quic, now):
        path = self.current_path
        if not path["local"] or not path["remote"] or not self._active_network_path_is_validated():
            self._delivery.reset_window()
            return
        delivery = getattr(self.protocol, "datagram_delivery", None)
        acked = delivery.eligible_acked_bytes if delivery is not None else 0
        ids = []
        for stream_id, transport in self.streams_by_id.items():
            stream = quic._streams.get(stream_id)
            if (stream is not None and transport.can_send and not transport.raw_closed
                    and transport._send_window.byte_limit is None and stream.sender._reset_error_code is None):
                count = stream_acked_bytes(stream.sender)
                if count is None:
                    self._delivery.reset_window()
                    self._delivery.next_poll = now + 0.5
                    return
                acked += count
                ids.append(stream_id)
        network = self._performance_network_id()
        scope = (id(quic), path["local"], path["remote"], network, tuple(ids))
        rate = self._delivery.observe(scope, acked, now)
        if rate is not None and (context := self._association_context()) is not None:
            if context.record_performance_observation(
                path["local"], path["remote"], "quic", network_id=network,
                send_throughput_bps=rate, source="aioquic-acked-payload",
            ):
                self._delivery_samples_recorded += 1

    def _stream_write_limit(self, transport):
        limit = self.stream_write_buffer_high_water
        group = transport.connection.connection_group
        if group is None or len(self.stream_transports) < 2:
            return limit
        quic = self.protocol._quic
        contenders = [transport.connection]
        for other in self.stream_transports:
            if (other is transport or other.connection.connection_group is not group
                    or other.raw_closed or not other._send_tasks):
                continue
            stream = quic._streams.get(other.stream_id)
            if (stream is not None and not stream.is_blocked
                    and stream.sender.highest_offset < stream.max_stream_data_remote):
                contenders.append(other.connection)
        if len(contenders) == 1:
            return limit
        # aioquic rotates already-buffered streams at packetization. Bound
        # their unacknowledged bytes against the *same* congestion window so
        # group weights survive that rotation. No cap for an idle sibling.
        window = min(quic._loss.congestion_window, self.association_write_buffer_high_water)
        return group._capacity_budget(transport.connection, contenders, window, limit)

    async def write_stream_data(self, transport, data, message_context=None, *, payload_size=None):
        if (
            self.stream_write_buffer_high_water <= 0
            or self.association_write_buffer_high_water <= 0
        ):
            raise ValueError(
                "QUIC write-buffer high-water marks must be positive"
            )
        data = memoryview(bytes(data))
        offset = 0
        while True:
            async with self._write_budget_lock:
                self._ensure_operational()
                if transport._write_shutdown_pending() or transport.connection._is_terminal():
                    raise ConnectionError("The QUIC stream is closed")
                if self._current_early_data_attempted and self.early_data_rejected:
                    # Handshake rejection while waiting for write credit.
                    return False
                # Once any prefix has been committed, finish the message in
                # order even if its lifetime expires between rate windows.
                lifetime = transport._remaining_lifetime(message_context) if not offset else None
                if lifetime is not None and lifetime <= 0:
                    return False
                stream_buffered = self._stream_buffered_bytes(
                    transport.stream_id
                )
                association_buffered = self._association_buffered_bytes()
                stream_budget = max(
                    0,
                    self._stream_write_limit(transport) - stream_buffered,
                )
                association_budget = max(
                    0,
                    (
                        self.association_write_buffer_high_water
                        - association_buffered
                    ),
                )
                now = self.loop.time()
                if transport.framer_stack is None:
                    allowance, delay = transport._send_window.allowance(now, len(data) - offset)
                else:
                    # Admit the original Send once, before its first encoded byte. Subsequent
                    # chunks and out-of-band Framer writes obey QUIC credit, not a second rate cap.
                    delay = transport._framed_send_delay(payload_size) if not offset and message_context is not None else 0
                    allowance = 0 if delay else len(data) - offset
                chunk_length = min(allowance, stream_budget, association_budget)
                if chunk_length or (not data and (transport.framer_stack is None or not delay)):
                    transport.writer.write(
                        data[offset : offset + chunk_length]
                    )
                    transport.connection._record_stream_write(
                        message_context, offset + chunk_length, len(data), framed=transport.framer_stack is not None,
                    )
                    if transport._delivery_timeout != "Disabled":
                        transport._update_delivery_timeout()
                    if transport.framer_stack is None:
                        transport._send_window.record(now, chunk_length)
                    elif not offset and message_context is not None:
                        transport._send_window.record(now, payload_size or 0)
                    self.protocol.transmit()
                    offset += chunk_length
                    stream_buffered = self._stream_buffered_bytes(
                        transport.stream_id
                    )
                    association_buffered = (
                        self._association_buffered_bytes()
                    )
                    self.max_observed_stream_buffered_bytes = max(
                        self.max_observed_stream_buffered_bytes,
                        stream_buffered,
                    )
                    self.max_observed_association_buffered_bytes = max(
                        self.max_observed_association_buffered_bytes,
                        association_buffered,
                    )
                    if offset == len(data):
                        return True
                    continue
                if allowance:
                    wait = self._wait_for_transport_state_change(self._new_transport_state_waiter())
                else:
                    wait = transport._rate_changed.wait()
            measuring = allowance and self._begin_delivery_wait(transport, now)
            if lifetime is not None:
                delay = lifetime if delay is None else min(delay, lifetime)
            try:
                await asyncio.wait_for(wait, delay)
            except asyncio.TimeoutError:
                pass  # Recompute credit, the current rate, and the message deadline.
            finally:
                if measuring:
                    self._delivery.leave(self.loop.time())

    def _attach_connection(self, connection, *, from_peer=False):
        # Only a Listener groups newly accepted peer streams. On the client
        # Clone has already attached its group; Initiate owns a separate one.
        if self.listener is not None and self._group is None:
            if from_peer:
                connection.connection_group.add_connection(
                    connection,
                    from_peer=True,
                )
            self._group = connection.connection_group
            self._group_context = connection.connection_context
        elif self.listener is not None and connection.connection_group is not self._group:
            self._group.add_connection(
                connection,
                from_peer=from_peer,
            )
        if self.anchor_connection is None:
            self.anchor_connection = connection
            if self.listener is None:
                self._handshake_owner = connection
        self._update_endpoints_from_protocol(connection)
        self._initialize_connection_path(connection)

    def _resolved_endpoints_from_protocol(
        self,
        local_endpoint,
        remote_endpoint,
    ):
        resolved_local = (
            local_endpoint.clone()
            if local_endpoint is not None
            else None
        )
        resolved_remote = (
            remote_endpoint.clone()
            if remote_endpoint is not None
            else None
        )
        protocol_transport = getattr(self.protocol, "_transport", None)
        get_extra_info = getattr(protocol_transport, "get_extra_info", None)
        if not callable(get_extra_info):
            return resolved_local, resolved_remote
        peername = get_extra_info("peername")
        sockname = get_extra_info("sockname")
        if not peername:
            quic = getattr(self.protocol, "_quic", None)
            network_paths = getattr(quic, "_network_paths", ())
            if network_paths:
                peername = getattr(network_paths[0], "addr", None)
        if peername:
            if resolved_remote is None:
                resolved_remote = RemoteEndpoint()
            resolved_remote.with_address(_normalize_quic_host(peername[0])).with_port(peername[1])
        if sockname:
            if resolved_local is None:
                resolved_local = LocalEndpoint()
            resolved_local.address = _normalize_quic_host(sockname[0])
            resolved_local.port = sockname[1]
        return resolved_local, resolved_remote

    def _update_endpoints_from_protocol(self, connection):
        local_endpoint, remote_endpoint = self._resolved_endpoints_from_protocol(
            self._listener_endpoint or connection.local_endpoint,
            connection.remote_endpoint,
        )
        connection.local_endpoint = local_endpoint
        connection.remote_endpoint = remote_endpoint
        connection.local_endpoints = (
            [local_endpoint]
            if local_endpoint is not None
            else []
        )
        connection.remote_endpoints = (
            [remote_endpoint]
            if remote_endpoint is not None
            else []
        )

    @asynccontextmanager
    async def _connect_client_protocol(
        self,
        remote_host,
        remote_port,
        *,
        configuration,
        local_endpoint=None,
    ):
        """Open a QUIC client association over a socket this class owns.

        Mirrors the contract of ``aioquic.asyncio.client.connect`` with
        ``wait_connected=False``, but binds the socket through
        :meth:`_client_socket` instead of the dual-stack wildcard.
        """
        loop = asyncio.get_running_loop()
        # Discovery already selected a numeric address in its own DNS view.
        # Only convert it to a sockaddr (including any IPv6 scope ID).
        infos = socket.getaddrinfo(
            remote_host,
            remote_port,
            type=socket.SOCK_DGRAM,
            flags=socket.AI_NUMERICHOST,
        )
        sock, family = self._client_socket(local_endpoint, remote_host)
        completed = False
        try:
            addr = next(
                (info[4] for info in infos if info[0] == family),
                None,
            )
            if addr is None:
                raise ConnectionError(
                    f"No {family.name} address available for {remote_host}"
                )
            quic = QuicConnection(
                configuration=configuration,
                session_ticket_handler=self._cache_client_session_ticket,
            )
            transport, protocol = await loop.create_datagram_endpoint(
                lambda: PytapsQuicProtocol(quic, association=self),
                sock=sock,
            )
            completed = True
        finally:
            if not completed:
                sock.close()
        try:
            protocol.connect(addr, transmit=False)
            yield protocol
        finally:
            protocol.close()
            await protocol.wait_closed()
            transport.close()
            # QUIC termination precedes asyncio releasing the UDP port.
            # A rejected 0-RTT attempt may immediately rebind that port.
            await protocol._initial_transport_closed.wait()

    async def connect_client(
        self,
        connection,
        *,
        local_endpoint=None,
        remote_endpoint=None,
        allow_early_data=True,
        use_session_ticket=True,
    ):
        async with self._connect_lock:
            if self.protocol is not None:
                self._ensure_operational()
                return False
            if self._terminated or self._closing:
                raise ConnectionError("The QUIC association is closed")
            remote_endpoint = remote_endpoint or connection.remote_endpoint
            local_endpoint = local_endpoint or connection.local_endpoint
            configuration, self._session_ticket_key = (
                self._prepared_client or self._client_settings(connection, remote_endpoint, local_endpoint)
            )
            self._prepared_client = None
            remote_host = (
                remote_endpoint.socket_address()
                or remote_endpoint.host_name
            )
            self._handshake_owner = connection
            early_entry = (
                connection._replayable_initiate_with_send_entry()
                if allow_early_data
                else None
            )
            session_ticket = None
            if use_session_ticket and self._session_ticket_key is not None:
                session_ticket = (
                    connection.connection_context
                    .take_quic_client_session_ticket(
                        self._session_ticket_key
                    )
                )
            early_data_available = bool(
                early_entry is not None
                and session_ticket is not None
                and session_ticket.max_early_data_size
                == QUIC_MAX_EARLY_DATA
            )
            if session_ticket is not None:
                self.session_ticket_available = True
                self._resumption_ticket = session_ticket
                configuration.session_ticket = deepcopy(session_ticket)
                if not early_data_available:
                    # Resume the TLS session without offering application
                    # early data when TAPS has no replay-safe Message.
                    configuration.session_ticket.max_early_data_size = None
            context_manager = self._connect_client_protocol(
                remote_host,
                remote_endpoint.port,
                configuration=configuration,
                local_endpoint=local_endpoint,
            )
            try:
                self.protocol = await context_manager.__aenter__()
                self.context_manager = context_manager
                self._terminated = False
                self._termination_error = None
                self.transport_state_changed()
                if not early_data_available:
                    await self.complete_handshake(connection)
            except BaseException:
                self._pending_client_session_tickets.clear()
                # The peer's ConnectionTerminated callback may already be
                # closing this context. Serialize both exits under _close_lock.
                await self.close_association()
                raise
            return early_data_available

    async def start_listener(self, listener, *, local_endpoint=None):
        if self.server is not None:
            return self.server
        local_endpoint = local_endpoint or listener.local_endpoint
        self._listener_accepting = True
        self._listener_draining = False
        configuration = _build_quic_configuration(listener, is_client=False)
        if configuration.certificate is None and configuration.private_key is None:
            raise RuntimeError(
                "QUIC listeners require a certificate identity or public/private key."
            )

        def create_protocol(quic, stream_handler=None):
            association = QuicAssociationManager(
                loop=self.loop,
                listener=self.listener,
                parent=self,
            )
            protocol = PytapsQuicProtocol(
                quic,
                association=association,
            )
            association.protocol = protocol
            # A new binding generation must not relabel an accepted association.
            association._listener_endpoint = local_endpoint.clone()
            association._handshake_owner = listener
            self.child_associations.add(association)
            return protocol

        capacity, lifetime = self._session_cache_settings(listener)
        ticket_scope = local_endpoint._attachment
        params = listener.security_parameters
        if params and any(params.algorithm_policy):
            ticket_scope = (ticket_scope, params.algorithm_policy, params.cipher_suites)

        def store_session_ticket(ticket):
            listener.connection_context.cache_quic_server_session_ticket(
                ticket,
                capacity=capacity,
                lifetime=lifetime,
                attachment=ticket_scope,
            )

        def fetch_session_ticket(ticket_id):
            return listener.connection_context.take_quic_server_session_ticket(
                ticket_id, attachment=ticket_scope,
            )

        options = dict(
            configuration=configuration,
            create_protocol=create_protocol,
            session_ticket_fetcher=fetch_session_ticket,
            session_ticket_handler=store_session_ticket,
            stream_handler=None,
        )
        if local_endpoint._attachment:
            from aioquic.asyncio.server import QuicServer

            sock = network_views.listener_socket(local_endpoint, socket.SOCK_DGRAM)
            try:
                _, self.server = await self.loop.create_datagram_endpoint(lambda: QuicServer(**options), sock=sock)
            except BaseException:
                sock.close()
                raise
        else:
            self.server = await aioquic_serve(local_endpoint.address, local_endpoint.port, **options)
        transport = getattr(self.server, "_transport", None)
        if transport is not None:
            self.fragmentation_effect = prevent_fragmentation(transport.get_extra_info("socket"))
        if self.fragmentation_effect == "unsupported":
            # aioquic.serve may automatically enable discovery on creation
            # of child associations. Never probe an unprotected socket.
            configuration.max_datagram_size = QUIC_BASE_UDP_PAYLOAD
        self._listener_datagram_received = self.server.datagram_received
        return self.server

    def _draining_listener_datagram_received(self, data, addr):
        server = self.server
        if (
            server is None
            or Buffer is None
            or pull_quic_header is None
            or self._listener_datagram_received is None
        ):
            return
        try:
            header = pull_quic_header(
                Buffer(data=bytes(data)),
                host_cid_length=(
                    server._configuration.connection_id_length
                ),
            )
        except ValueError:
            return
        if header.destination_cid not in server._protocols:
            return
        self._listener_datagram_received(data, addr)

    def bound_port(self):
        transport = getattr(self.server, "_transport", None)
        get_extra_info = getattr(transport, "get_extra_info", None)
        if not callable(get_extra_info):
            return None
        sockname = get_extra_info("sockname")
        return sockname[1] if sockname else None

    def _should_close_if_unused(self):
        if self.stream_transports or self.datagram_transport is not None or self._opening_clones:
            return False
        return (
            self.context_manager is not None
            or (
                self.parent is not None
                and self.parent._listener_draining
            )
        )

    async def _close_if_unused(self):
        if not self._terminated and self.protocol is not None and self._should_close_if_unused():
            await self.close_association()

    async def _send_replayable_early_message(
        self,
        connection,
        transport,
        entry,
    ):
        # Validate 0-RTT against this candidate before it becomes the selected stack.
        details = get_protocol_capabilities("quic", connection.transport_properties)
        context = connection._apply_message_defaults(deepcopy(entry["context"]), protocol_details=details)
        context = transport._coerce_message_context(
            context,
            end_of_message=entry["end_of_message"],
        )
        validation_error = connection._validate_message_context(
            entry["data"],
            context,
            protocol_details=details,
        )
        if validation_error is not None:
            return False
        try:
            self.check_fragmentation(transport, context)
        except NotImplementedError:
            # Let the committed Connection report a message-local SendError.
            return False
        context.is_early_data = True
        await transport._start_framers()
        # A group property can change while the early-capable candidate is
        # opening. Defer the Send to its committed (rate-limited) channel.
        if connection.transport_properties.get("maxSendRate") != "Unlimited":
            return False
        self.early_data_attempted = True
        self._current_early_data_attempted = True
        result = await transport.write_before_ready(
            entry["data"],
            context,
            entry["end_of_message"],
        )
        return result is not False

    def _complete_replayable_early_message(
        self,
        connection,
        transport,
        entry,
    ):
        claimed = connection._claim_pre_ready_send(entry)
        if claimed is None:
            return False
        context = connection._apply_message_defaults(claimed["context"])
        context = transport._coerce_message_context(
            context,
            end_of_message=claimed["end_of_message"],
        )
        connection._queue_send_event(
            "sent",
            context,
            send_call_id=claimed["send_call_id"],
        )
        return True

    async def _discard_early_transport(self, transport):
        connection = transport.connection
        if transport in connection.transports:
            connection.transports.remove(transport)
        try:
            await transport._stop_framers()
        finally:
            if isinstance(transport, QuicTransport):
                await transport._close_raw(
                    abort=True,
                    error_code=QUIC_TAPS_ABORT_ERROR_CODE,
                    reason="QUIC 0-RTT was rejected",
                )
            else:
                await transport._close_raw(
                    abort=True,
                    reason="QUIC 0-RTT was rejected",
                )

    def _reset_client_for_reconnect(self, connection):
        self._ingress.reset_window()
        self._recv_capped_members.clear()
        self.protocol = None
        self.context_manager = None
        self.stream_transports.clear()
        self.streams_by_id.clear()
        self.datagram_transport = None
        self.pending_datagrams.clear()
        self.anchor_connection = None
        self._group = None
        self._group_context = None
        self._terminated = False
        self._closing = False
        self._termination_error = None
        self._handshake_complete_event = asyncio.Event()
        self.handshake_complete = False
        self.session_resumed = False
        self._current_early_data_attempted = False
        self.early_data_accepted = False
        self._peer_certificate_verified = False
        self._resumption_ticket = None
        self._handshake_owner = connection
        self._transport_state_waiters.clear()
        self.current_path = {
            "local": None,
            "remote": None,
        }
        self.previous_path = {
            "local": None,
            "remote": None,
        }
        self._known_network_paths.clear()
        self._client_transports.clear()
        self._active_client_transport = None
        self._active_client_transport_token = None
        self._last_performance_recorded_at = None
        self._last_performance_path = None
        self._last_performance_rtt = None

    async def _restart_after_early_rejection(
        self,
        connection,
        transport,
        *,
        local_endpoint,
        remote_endpoint,
    ):
        await self._discard_early_transport(transport)
        if connection.state is not ConnectionState.ESTABLISHING:
            return False
        self._reset_client_for_reconnect(connection)
        await self.connect_client(
            connection,
            local_endpoint=local_endpoint,
            remote_endpoint=remote_endpoint,
            allow_early_data=False,
            use_session_ticket=False,
        )
        return True

    async def open_clone(self, connection):
        self._ensure_operational()
        # Reserve before yielding: the peer can close the last existing
        # stream before the task gets its first turn. Group shutdown owns
        # the pending open, never the application's calling task.
        self._opening_clones.add(connection)
        try:
            connection.race_task = self.loop.create_task(self._open_clone_member(connection))
            await connection.race_task
        finally:
            if connection in self._opening_clones:
                # Cancelled before the coroutine started.
                self._opening_clones.remove(connection)
                await self._close_if_unused()

    async def _open_clone_member(self, connection):
        try:
            if connection.transport_properties.get("_pytaps.quicTransportMode") == "Datagram":
                await self.open_datagram_connection(connection)
            else:
                await self.open_stream_connection(connection)
            if connection.state is not ConnectionState.ESTABLISHED:
                raise ConnectionAbortedError("QUIC clone stopped during establishment")
        except BaseException as error:
            await connection._discard_failed_clone(error)
            raise
        finally:
            self._opening_clones.discard(connection)
            await self._close_if_unused()

    async def open_stream_connection(
        self,
        connection,
        *,
        local_endpoint=None,
        remote_endpoint=None,
        reserved_stream=None,
    ):
        local_endpoint = local_endpoint or connection.local_endpoint
        remote_endpoint = remote_endpoint or connection.remote_endpoint
        early_data_available = reserved_stream is None and await self.connect_client(
            connection,
            local_endpoint=local_endpoint,
            remote_endpoint=remote_endpoint,
            # A rejected early stream may have to be replayed on another
            # association. Start capped payloads only on the committed stream.
            allow_early_data=connection.transport_properties.get("maxSendRate") == "Unlimited",
        )
        local_endpoint, remote_endpoint = self._resolved_endpoints_from_protocol(
            local_endpoint,
            remote_endpoint,
        )
        requested_stream_type = connection.transport_properties.get(
            "_pytaps.quicStreamType"
        )
        is_unidirectional = self._unidirectional(connection.transport_properties)
        if requested_stream_type == "Unidirectional":
            connection.transport_properties.selection_properties[
                "direction"
            ] = "Unidirectional Send"
        elif requested_stream_type == "Bidirectional":
            connection.transport_properties.selection_properties[
                "direction"
            ] = "Bidirectional"

        transport = None
        try:
            stream = reserved_stream or await self.create_stream(
                is_unidirectional=is_unidirectional,
                wait_for_credit=not early_data_available,
            )
            if stream is None:
                await self.complete_handshake(connection)
                early_data_available = False
                stream = await self.create_stream(
                    is_unidirectional=is_unidirectional,
                )
            reader, writer, stream_id = stream
            transport = QuicTransport(
                connection=connection,
                local_endpoint=(
                    local_endpoint.clone() if local_endpoint else None
                ),
                remote_endpoint=(
                    remote_endpoint.clone() if remote_endpoint else None
                ),
                association=self,
                reader=reader,
                writer=writer,
                stream_id=stream_id,
                can_send=True,
                can_receive=not is_unidirectional,
            )
            self.register_stream(transport)
            early_entry = (
                connection._replayable_initiate_with_send_entry()
                if early_data_available
                else None
            )
            early_message_sent = False
            if early_entry is not None:
                early_message_sent = (
                    await self._send_replayable_early_message(
                        connection,
                        transport,
                        early_entry,
                    )
                )
            await self.complete_handshake(connection)
            if self._current_early_data_attempted and self.early_data_rejected:
                restarted = await self._restart_after_early_rejection(
                    connection,
                    transport,
                    local_endpoint=local_endpoint,
                    remote_endpoint=remote_endpoint,
                )
                if not restarted:
                    return transport
                local_endpoint, remote_endpoint = (
                    self._resolved_endpoints_from_protocol(
                        local_endpoint,
                        remote_endpoint,
                    )
                )
                reader, writer, stream_id = await self.create_stream(
                    is_unidirectional=is_unidirectional,
                )
                transport = QuicTransport(
                    connection=connection,
                    local_endpoint=(
                        local_endpoint.clone()
                        if local_endpoint
                        else None
                    ),
                    remote_endpoint=(
                        remote_endpoint.clone()
                        if remote_endpoint
                        else None
                    ),
                    association=self,
                    reader=reader,
                    writer=writer,
                    stream_id=stream_id,
                    can_send=True,
                    can_receive=not is_unidirectional,
                )
                self.register_stream(transport)
                early_message_sent = False
            activated = await transport.active_open_stream()
            if activated and self._reuse_key is not None and self._registry is None and not self._terminated:
                self._registry = connection.connection_context._quic_associations
                self._registry.add(self)
            if (
                activated
                and early_message_sent
                and self.early_data_accepted
            ):
                self._complete_replayable_early_message(
                    connection,
                    transport,
                    early_entry,
                )
            return transport
        except BaseException:
            if transport is not None:
                await transport._close_raw(
                    abort=True,
                    error_code=QUIC_TAPS_ABORT_ERROR_CODE,
                    reason="QUIC stream establishment cancelled",
                )
            else:
                await self._close_if_unused()
            raise

    async def accept_inbound_stream(
        self,
        reader,
        writer,
        protocol,
        *,
        is_early_data=False,
    ):
        self.protocol = protocol
        stream_id = self._stream_id(writer)
        if self.listener is None:
            logger.warning(
                "Rejecting peer-created QUIC stream %s because this "
                "association was not created by a Listener.",
                stream_id,
            )
            quic = protocol._quic
            try:
                quic.stop_stream(
                    stream_id,
                    error_code=QUIC_TAPS_ABORT_ERROR_CODE,
                )
            except (AssertionError, ValueError):
                pass
            if stream_id is not None and not bool(stream_id & 0x02):
                try:
                    quic.reset_stream(
                        stream_id,
                        error_code=QUIC_TAPS_ABORT_ERROR_CODE,
                    )
                except (AssertionError, ValueError):
                    pass
            protocol.transmit()
            return
        await self.wait_handshake_complete()
        connection = self.listener._new_connection(
            connection_context=self._group_context,
        )
        connection.protocol = "quic"
        connection.quic_association = self
        self._update_endpoints_from_protocol(connection)
        is_unidirectional = (
            stream_id is not None and bool(stream_id & 0x02)
        )
        connection.transport_properties.protocol_properties[
            "_pytaps.quicStreamType"
        ] = (
            "Unidirectional"
            if is_unidirectional
            else "Bidirectional"
        )
        connection.transport_properties.selection_properties[
            "direction"
        ] = (
            "Unidirectional Receive"
            if is_unidirectional
            else "Bidirectional"
        )
        try:
            self._attach_connection(connection, from_peer=True)
        except RuntimeError as exc:
            connection._report_connection_error(exc)
            self._discard_stream_writer(writer)
            return
        transport = QuicTransport(
            connection=connection,
            local_endpoint=connection.local_endpoint,
            remote_endpoint=connection.remote_endpoint,
            association=self,
            reader=reader,
            writer=writer,
            listener=self.listener,
            stream_id=stream_id,
            can_send=not is_unidirectional,
            can_receive=True,
            initial_data_is_early=is_early_data,
        )
        self.register_stream(transport)
        await self._open_passive_member(transport, transport.passive_open_stream)

    async def open_datagram_connection(
        self,
        connection,
        *,
        local_endpoint=None,
        remote_endpoint=None,
    ):
        self.check_group_policy(connection, connection.transport_properties)
        local_endpoint = local_endpoint or connection.local_endpoint
        remote_endpoint = remote_endpoint or connection.remote_endpoint
        early_data_available = await self.connect_client(
            connection,
            local_endpoint=local_endpoint,
            remote_endpoint=remote_endpoint,
            allow_early_data=connection.transport_properties.get("maxSendRate") == "Unlimited",
        )
        if early_data_available and not self.supports_datagrams:
            await self.complete_handshake(connection)
            early_data_available = False
        local_endpoint, remote_endpoint = self._resolved_endpoints_from_protocol(
            local_endpoint,
            remote_endpoint,
        )
        try:
            if not self._can_open_datagrams(connection):
                raise RuntimeError(
                    "The QUIC peer did not negotiate RFC 9221 DATAGRAM support"
                )
            if self.datagram_transport is not None:
                raise RuntimeError(
                    "Raw QUIC provides one association-wide datagram channel"
                )
        except BaseException:
            await self._close_if_unused()
            raise
        self._configure_datagram_connection(connection)
        transport = QuicDatagramTransport(
            connection=connection,
            local_endpoint=local_endpoint.clone() if local_endpoint else None,
            remote_endpoint=(
                remote_endpoint.clone() if remote_endpoint else None
            ),
            association=self,
        )
        self.register_datagram(transport)
        early_entry = (
            connection._replayable_initiate_with_send_entry()
            if early_data_available
            else None
        )
        early_message_sent = False
        if early_entry is not None:
            early_message_sent = await self._send_replayable_early_message(
                connection,
                transport,
                early_entry,
            )
        await self.complete_handshake(connection)
        if early_message_sent and self.early_data_rejected:
            restarted = await self._restart_after_early_rejection(
                connection,
                transport,
                local_endpoint=local_endpoint,
                remote_endpoint=remote_endpoint,
            )
            if not restarted:
                return transport
            local_endpoint, remote_endpoint = (
                self._resolved_endpoints_from_protocol(
                    local_endpoint,
                    remote_endpoint,
                )
            )
            if not self._can_open_datagrams(connection):
                await self._close_if_unused()
                raise RuntimeError(
                    "The QUIC peer did not negotiate RFC 9221 DATAGRAM support"
                )
            self._configure_datagram_connection(connection)
            transport = QuicDatagramTransport(
                connection=connection,
                local_endpoint=(
                    local_endpoint.clone() if local_endpoint else None
                ),
                remote_endpoint=(
                    remote_endpoint.clone() if remote_endpoint else None
                ),
                association=self,
            )
            self.register_datagram(transport)
            early_message_sent = False
        activated = await transport.active_open_datagram()
        if (
            activated
            and early_message_sent
            and self.early_data_accepted
        ):
            self._complete_replayable_early_message(
                connection,
                transport,
                early_entry,
            )
        return transport

    def _configure_datagram_connection(self, connection):
        connection.transport_properties.protocol_properties[
            "_pytaps.quicTransportMode"
        ] = "Datagram"
        connection.transport_properties.selection_properties.update(
            {
                "reliability": PreferenceLevel.PROHIBIT,
                "preserveOrder": PreferenceLevel.PROHIBIT,
                "preserveMsgBoundaries": PreferenceLevel.REQUIRE,
                "perMsgReliability": PreferenceLevel.PROHIBIT,
            }
        )
        connection._protocol_capabilities = {
            "reliability": False,
            "preserveOrder": False,
            "preserveMsgBoundaries": True,
            "perMsgReliability": False,
        }

    def _can_open_datagrams(self, connection):
        if connection.transport_properties.get("direction") == "Unidirectional Receive":
            return self.max_received_datagram_payload > 0
        return self.supports_datagrams

    @property
    def supports_datagrams(self):
        """Whether the peer permits outbound DATAGRAM payloads."""
        return self.max_datagram_payload > 0

    @property
    def max_received_datagram_payload(self):
        quic = getattr(self.protocol, "_quic", None)
        configuration = getattr(quic, "_configuration", None)
        frame_limit = getattr(configuration, "max_datagram_frame_size", None)
        if not frame_limit:
            return 0
        # A peer can omit the DATAGRAM length at the end of a 1-RTT packet.
        # The shortest header has one flags byte, the local CID, and one
        # packet-number byte. The authentication tag occupies 16 bytes.
        remote = self.current_path.get("remote")
        udp_limit = udp_payload_limit(remote[0] if remote else None)
        header_and_tag = 1 + configuration.connection_id_length + 1 + 16
        return max(0, min(frame_limit, udp_limit - header_and_tag) - 1)

    @property
    def max_udp_payload(self):
        """Current sending budget for every member, including QUIC overhead."""
        quic = getattr(self.protocol, "_quic", None)
        configuration = getattr(quic, "_configuration", None)
        configured = getattr(configuration, "max_datagram_size", None)
        packet_limit = getattr(quic, "_max_datagram_size", None) or configured or QUIC_BASE_UDP_PAYLOAD
        if configured is not None:
            packet_limit = min(packet_limit, configured)
        peer_limit = getattr(quic, "_remote_max_udp_payload_size", None)
        if peer_limit is not None:
            packet_limit = min(packet_limit, peer_limit)
        return packet_limit

    @property
    def max_datagram_payload(self):
        quic = getattr(self.protocol, "_quic", None)
        remote_limit = getattr(quic, "_remote_max_datagram_frame_size", None)
        if not remote_limit:
            return 0
        packet_limit = self.max_udp_payload
        capacity = getattr(quic, "get_datagram_frame_capacity", None)
        if callable(capacity) and packet_limit == quic._max_datagram_size:
            return capacity() or 0
        # aioquic sends DATAGRAM_WITH_LENGTH. Count the actual QUIC varint
        # rather than reserving eight length bytes even for tiny frames.
        payload = min(remote_limit - 2, packet_limit - QUIC_DATAGRAM_PACKET_OVERHEAD)
        while payload > 0 and 1 + size_uint_var(payload) + payload > remote_limit:
            payload -= 1
        return max(0, payload)

    async def send_datagram(self, transport, data, context, *, payload_size):
        self._ensure_operational()
        if not self.supports_datagrams:
            raise RuntimeError(
                "The QUIC peer did not negotiate RFC 9221 DATAGRAM support"
            )
        data = bytes(data)
        while True:
            waiter = None
            async with self._write_budget_lock:
                self._ensure_operational()
                if transport.raw_closed or transport.connection._is_terminal():
                    raise ConnectionError("The QUIC datagram channel is closed")
                if context is not None and context.is_expired():
                    return False
                # The provider's packet budget may change while admission waits.
                limit = self.max_datagram_payload
                if len(data) > limit:
                    raise ValueError(f"Message exceeds the negotiated QUIC DATAGRAM payload limit of {limit} bytes")
                delay = transport._datagram_send_delay(payload_size)
                pending = self.protocol._quic._datagrams_pending
                if delay:
                    wait = transport._rate_changed.wait()
                elif len(pending) < QUIC_DATAGRAM_QUEUE_LIMIT and (
                    transport._send_window.byte_limit is None or not pending
                ):
                    # A capped channel allows only one unsent provider frame.
                    # Start its window at packetization, not before a possible
                    # congestion wait that could otherwise release a burst.
                    delivery = getattr(self.protocol, "datagram_delivery", None)
                    if (delivery is not None and transport._send_window.byte_limit is None
                            and self.handshake_complete and not self.migration_in_progress):
                        data = delivery.eligible_payload(data)
                    self.protocol._quic.send_datagram_frame(data)
                    if transport._send_window.byte_limit is not None:
                        transport._pending_rate_charge = payload_size or 0
                    self.protocol.transmit()
                    return True
                else:
                    wait = waiter = self._new_transport_state_waiter()
                    delay = None
            measuring = waiter is not None and self._begin_delivery_wait(transport, self.loop.time(), datagram=True)
            if context is not None and context.lifetime is not None:
                remaining = context.created_at + context.lifetime - time.monotonic()
                delay = remaining if delay is None else min(delay, remaining)
            try:
                await asyncio.wait_for(wait, delay)
            except asyncio.TimeoutError:
                pass  # Recheck the live rate, provider capacity and message lifetime.
            finally:
                if measuring:
                    self._delivery.leave(self.loop.time())
                if waiter is not None:
                    self._transport_state_waiters.discard(waiter)

    def datagram_received(self, data, *, is_early_data=False):
        if self._terminated or self._closing:
            return
        if self.datagram_transport is not None:
            self.datagram_transport.datagram_received(
                data,
                is_early_data=is_early_data,
            )
            return
        self.pending_datagrams.append(
            (bytes(data), bool(is_early_data))
        )
        if len(self.pending_datagrams) > QUIC_DATAGRAM_QUEUE_LIMIT:
            self.pending_datagrams.pop(0)
        if (
            self.listener is not None
            and (
                self._passive_datagram_task is None
                or self._passive_datagram_task.done()
            )
        ):
            self._passive_datagram_task = self.create_background_task(
                self._open_passive_datagram_connection()
            )

    async def _open_passive_datagram_connection(self):
        await self.wait_handshake_complete()
        if self._terminated or self._closing:
            self.pending_datagrams.clear()
            return
        connection = self.listener._new_connection(
            connection_context=self._group_context,
        )
        connection.protocol = "quic"
        connection.quic_association = self
        self._update_endpoints_from_protocol(connection)
        self._configure_datagram_connection(connection)
        try:
            self._attach_connection(connection, from_peer=True)
        except RuntimeError as error:
            connection._report_connection_error(error)
            self.pending_datagrams.clear()
            return
        transport = QuicDatagramTransport(
            connection=connection,
            local_endpoint=connection.local_endpoint,
            remote_endpoint=connection.remote_endpoint,
            association=self,
            listener=self.listener,
        )
        self.register_datagram(transport)
        await self._open_passive_member(transport, transport.passive_open_datagram)

    async def _open_passive_member(self, transport, activate):
        connection = transport.connection
        task = current_task_or_none()
        if task in self._background_tasks:
            connection.race_task = task
        try:
            await activate()
        except BaseException as error:
            # Do not let queued setup data re-enter a failed Framer and
            # publish a second, unrelated error while Stop is yielding.
            if isinstance(transport, QuicTransport):
                transport._discard_frame_reader()
            else:
                transport._stop_decoder()
            try:
                try:
                    await transport._stop_framers()
                finally:
                    # Release the stream or DATAGRAM slot before wait_closed()
                    # lets the listener admit a replacement.
                    await transport.abort("Inbound QUIC member setup failed")
            finally:
                connection._report_connection_error(error, suggest_reestablishment=False)
            raise
        finally:
            connection.race_task = None

    def _default_keep_alive(self):
        default = QUIC_DEFAULT_KEEP_ALIVE
        # A buffered Receive can outlive the provider and still have its
        # rate limit changed. Do not require a live QUIC protocol here.
        quic = getattr(self.protocol, "_quic", None)
        remote_idle = getattr(quic, "_remote_max_idle_timeout", None)
        if remote_idle:
            default = min(default, remote_idle / 2)
        return default

    def apply_keep_alive(self, transport):
        quic = getattr(self.protocol, "_quic", None)
        interval, disabled = _keep_alive_interval(transport.connection.transport_properties, self._default_keep_alive())
        for prop in ("keepAlive", "keepAliveTimeout"):
            transport._record_property_effect(prop, disabled or "applied:QUIC_PING")
        if quic is None or interval == self._keep_alive_interval or self._closing or self._terminated:
            return
        self._stop_keep_alive()
        if interval is not None:
            self._keep_alive_interval = interval
            if self._last_packet_sent is None:
                self._last_packet_sent = self.loop.time()
            self._keep_alive_timer = self.loop.call_at(self._last_packet_sent + interval, self._keep_alive_due)

    def _stop_keep_alive(self):
        if self._keep_alive_timer is not None:
            self._keep_alive_timer.cancel()
            self._keep_alive_timer = None
        self._keep_alive_interval = None

    def _keep_alive_due(self):
        self._keep_alive_timer = None
        interval = self._keep_alive_interval
        if interval is None or self._terminated or self._closing or self.protocol is None:
            return
        now = self.loop.time()
        deadline = self._last_packet_sent + interval
        if now >= deadline:
            # One PING per association, not per stream. aioquic handles
            # loss recovery; do not queue more probes behind an unacked one.
            if self.handshake_complete and not self._keep_alive_pending and not self.migration_in_progress:
                self._keep_alive_pending = True
                self.protocol._quic.send_ping(id(self))
                self.protocol.transmit()
            deadline = max(now, self._last_packet_sent or now) + interval
        if self._keep_alive_interval is not None:
            self._keep_alive_timer = self.loop.call_at(deadline, self._keep_alive_due)

    def register_stream(self, transport):
        existing = self.streams_by_id.get(transport.stream_id)
        if existing is not None and existing is not transport:
            raise RuntimeError(
                f"QUIC stream ID {transport.stream_id} is already registered"
            )
        self.stream_transports.add(transport)
        if transport.stream_id is not None:
            self.streams_by_id[transport.stream_id] = transport

    def register_datagram(self, transport):
        self._ensure_operational()
        if (
            self.datagram_transport is not None
            and self.datagram_transport is not transport
        ):
            raise RuntimeError(
                "Raw QUIC provides one association-wide datagram channel"
            )
        if self.datagram_transport is not transport:
            self._reset_datagram_delivery_window()
            self.datagram_transport = transport
        pending = self.pending_datagrams
        self.pending_datagrams = []
        for data, is_early_data in pending:
            transport.datagram_received(
                data,
                is_early_data=is_early_data,
            )

    def remove_stream(self, transport):
        self._set_receive_cap(transport, False)
        self.stream_transports.discard(transport)
        if (
            transport.stream_id is not None
            and self.streams_by_id.get(transport.stream_id) is transport
        ):
            self.streams_by_id.pop(transport.stream_id, None)
        self._replace_anchor(transport.connection)
        self.transport_state_changed()

    def remove_datagram(self, transport):
        self._set_receive_cap(transport, False)
        if self.datagram_transport is transport:
            self.datagram_transport = None
            self._reset_datagram_delivery_window()
        self._replace_anchor(transport.connection)
        self.transport_state_changed()

    def _replace_anchor(self, removed_connection):
        if not self.stream_transports and self.datagram_transport is None:
            self._stop_keep_alive()
        if self.anchor_connection is not removed_connection:
            return
        candidates = [
            transport.connection
            for transport in self.stream_transports
        ]
        if self.datagram_transport is not None:
            candidates.append(self.datagram_transport.connection)
        self.anchor_connection = candidates[0] if candidates else None
        if self._handshake_owner is removed_connection:
            self._handshake_owner = self.anchor_connection

    def stream_event_received(self, stream_id, error_code, operation):
        transport = self.streams_by_id.get(stream_id)
        if transport is not None:
            transport.peer_stream_event(error_code, operation)

    def connection_terminated(self, event):
        if self._terminated:
            return
        error = None
        if event.error_code:
            error = QuicAssociationError(
                event.error_code,
                event.reason_phrase,
                event.frame_type,
            )
        self._terminate_members(error)
        # aioquic has finished the wire close. The application can leave the
        # loop as soon as the last member wakes, before a cleanup task runs.
        self._release_udp_transports()
        self.create_background_task(self.close_association())

    def _release_udp_transports(self):
        for transport in tuple(self._client_transports):
            try:
                transport.close()
            except RuntimeError:
                # The loop may already be closed during interpreter shutdown.
                if not self.loop.is_closed():
                    raise
        self._client_transports.clear()
        self._active_client_transport = None
        self._active_client_transport_token = None
        if self.parent is not None:
            self.parent._close_listener_server_if_idle()

    def _terminate_members(self, error):
        if self._terminated:
            return
        self._terminated = True
        self._unpublish()
        self._stop_keep_alive()
        self._keep_alive_pending = False
        self._last_packet_sent = None
        self._termination_error = error
        if not self._handshake_complete_event.is_set():
            self._handshake_complete_event.set()
        self.transport_state_changed()
        try:
            current = current_task_or_none()
        except RuntimeError:
            # Termination can also be reached during interpreter or loop
            # teardown, where there is no running loop to ask for a task.
            current = None
        for task in list(self._background_tasks):
            if task is not current and not task.done():
                task.cancel()
        for connection in tuple(self._opening_clones):
            task = connection.race_task
            if task is not None and task is not current and not task.done():
                task.cancel()

        transports = list(self.stream_transports)
        if self.datagram_transport is not None:
            transports.append(self.datagram_transport)
        self.stream_transports.clear()
        self.streams_by_id.clear()
        self.datagram_transport = None
        self.pending_datagrams.clear()
        self._passive_datagram_task = None
        for transport in transports:
            transport.association_terminated(error)
        self._recv_capped_members.clear()
        self.anchor_connection = None
        self._handshake_owner = None
        self._group = None
        self._group_context = None
        if self.parent is not None:
            self.parent.child_associations.discard(self)

    async def close_association(
        self,
        *,
        error_code=0,
        reason_phrase="",
        local_error=None,
    ):
        async with self._close_lock:
            if (
                self.protocol is None
                and self.context_manager is None
            ):
                self._closing = True
                if not self._terminated:
                    self._terminate_members(local_error)
                return
            self._closing = True
            self.transport_state_changed()
            protocol = self.protocol
            context_manager = self.context_manager
            if not self._terminated:
                self._terminate_members(local_error)
            try:
                if protocol is not None and error_code:
                    protocol.close(
                        error_code=error_code,
                        reason_phrase=reason_phrase,
                    )
                if context_manager is not None:
                    await context_manager.__aexit__(None, None, None)
                elif protocol is not None:
                    protocol.close(
                        error_code=error_code,
                        reason_phrase=reason_phrase,
                    )
                    wait_closed = getattr(protocol, "wait_closed", None)
                    if callable(wait_closed):
                        await wait_closed()
            finally:
                self.protocol = None
                self.context_manager = None
                self._release_udp_transports()
                await self._cancel_background_tasks()

    async def abort_association(self, reason="QUIC association aborted"):
        error = QuicAssociationError(
            QUIC_TAPS_ABORT_ERROR_CODE,
            str(reason),
        )
        await self.close_association(
            error_code=QUIC_TAPS_ABORT_ERROR_CODE,
            reason_phrase=str(reason),
            local_error=error,
        )

    def _close_listener_server_if_idle(self):
        if (
            self.server is None
            or self.child_associations
            or not self._listener_draining
        ):
            return False
        self.server.close()
        if self._listener_sender is not None:
            self._listener_sender.close()
            self._listener_sender = None
        self.server = None
        self._listener_draining = False
        drain_completed = getattr(
            self.listener,
            "_quic_listener_drain_completed",
            None,
        )
        if callable(drain_completed):
            drain_completed(self)
        return True

    def resume_listener(self):
        self.server.datagram_received = self._listener_datagram_received
        self._listener_accepting = True
        self._listener_draining = False

    async def stop_listener(self, *, close_associations=False):
        self._listener_accepting = False
        self._listener_draining = True
        if self.server is not None:
            self.server.datagram_received = (
                self._draining_listener_datagram_received
            )
        associations_to_close = (
            list(self.child_associations)
            if close_associations
            else [
                association
                for association in self.child_associations
                if association._should_close_if_unused()
            ]
        )
        if associations_to_close:
            await asyncio.gather(
                *(
                    association.close_association()
                    for association in associations_to_close
                ),
                return_exceptions=True,
            )
            if close_associations:
                self.child_associations.clear()
        self._close_listener_server_if_idle()

class TransportLayer(asyncio.Protocol):
    """ One possible underlying transport for a TAPS connection

        Attributes:
        connection (Connection, required):
                Connection object to which this
                Transport will be attached.
        local_endpoint (LocalEndpoint, optional):
                        LocalEndpoint
        remote_endpoint (RemoteEndpoint, optional):
                        RemoteEndpoint
    """

    def __init__(self, connection, local_endpoint=None, remote_endpoint=None):
        self.local_endpoint = local_endpoint
        self.remote_endpoint = remote_endpoint
        self.connection = connection
        self.loop = connection.loop
        self.connection.transports.append(self)
        self.waiters = []
        self._receive_lock = asyncio.Lock()
        self.open_receives = 0
        # Keeping track of how many messages have been sent for msgref
        self.message_count = 0
        # Determines if the protocol is message based or not (needed?)
        self.message_based = True
        # Reception buffer, holding data returned from the OS
        self.recv_buffer = None
        # Boolean to indicate that EOF has been reached
        self.at_eof = False

        self.framer_buffer = []
        self._framer_eof_task = None
        self.framer_stack = (
            FramerStack(connection, connection.framers, self)
            if connection.framers
            else None
        )

        self.transport = None
        self._raw_close_waiter = self.loop.create_future()
        self.current_message_context = None
        self._current_message_was_partial = False
        self._open_task = None
        self._open_error = None
        self._send_tasks = set()

    def _new_message_context(self, *, end_of_message=True):
        context = MessageContext(end_of_message=end_of_message)
        if self.remote_endpoint and self.remote_endpoint.address:
            context.remote_address = self.remote_endpoint.address
        if self.remote_endpoint and self.remote_endpoint.port:
            context.remote_port = self.remote_endpoint.port
        if self.local_endpoint and self.local_endpoint.address:
            context.local_address = self.local_endpoint.address
        if self.local_endpoint and self.local_endpoint.port:
            context.local_port = self.local_endpoint.port
        return context

    def _coerce_message_context(self, message_context=None, *, end_of_message=True):
        if message_context is None:
            return self._new_message_context(end_of_message=end_of_message)
        message_context.end_of_message = end_of_message
        if (
            message_context.remote_address is None
            and self.remote_endpoint
            and self.remote_endpoint.address
        ):
            message_context.remote_address = self.remote_endpoint.address
        if (
            message_context.remote_port is None
            and self.remote_endpoint
            and self.remote_endpoint.port
        ):
            message_context.remote_port = self.remote_endpoint.port
        if (
            message_context.local_address is None
            and self.local_endpoint
            and self.local_endpoint.address
        ):
            message_context.local_address = self.local_endpoint.address
        if (
            message_context.local_port is None
            and self.local_endpoint
            and self.local_endpoint.port
        ):
            message_context.local_port = self.local_endpoint.port
        return message_context

    """ Function that blocks until new data has arrived
    """

    async def await_data(self):
        waiter = self.loop.create_future()
        self.waiters.append(waiter)
        try:
            await waiter
        finally:
            if waiter in self.waiters:
                self.waiters.remove(waiter)

    def _wake_receive_waiter(self):
        for waiter in self.waiters:
            if not waiter.done():
                waiter.set_result(None)
                return

    def _decoded_queue_full(self):
        return False

    def _enqueue_decoded(self, data, context, end_of_message):
        self.framer_buffer.append((data, context, end_of_message))
        self._wake_receive_waiter()

    async def receive_for_waiter(self, minimum, maximum, waiter):
        # Charge and deliver in the caller's task: cancellation cannot leave
        # a separately scheduled reader consuming the next caller's data.
        async with self._receive_lock:
            try:
                await self.read(minimum, maximum, waiter=waiter)
            except Exception as error:
                if not waiter.done():
                    context = self.framer_buffer[0][1] if self.framer_buffer else self.current_message_context
                    self.connection._report_receive_error(context, error)
                    raise
            return waiter.result()

    async def _feed_framer(self, data, context, end_of_message):
        try:
            await self.framer_stack.feed_received(
                data,
                context,
                end_of_message,
            )
        except FramerFailed as error:
            await self._fail_from_framer(error)

    async def _start_framers(self):
        if self.framer_stack is not None:
            await self.framer_stack.start()

    async def _activate_candidate(self):
        try:
            await self._start_framers()
            if self._open_error is not None:
                # Framer Start may have caught cancellation during setup.
                raise self._open_error
            if not path_satisfies_constraints(self.local_endpoint, self.connection.transport_properties,
                                              self.connection.connection_context):
                raise OSError("Candidate path no longer satisfies System Policy")
        except BaseException:
            await self._close_raw()
            raise
        if (
            self.connection.state is ConnectionState.ESTABLISHED
            and self.connection.transports
            and self.connection.transports[0] is self
        ):
            self._select_transport()
            self._commit_candidate()
            return True
        if self.connection.state is not ConnectionState.ESTABLISHING:
            await self._stop_framers()
            await self._close_raw()
            return False
        self._select_transport()
        self._commit_candidate()
        return True

    def _commit_clone_properties(self):
        # Do not change surviving members until establishment and
        # Framer Start have succeeded on the new member.
        overrides = self.connection._pending_clone_properties
        if overrides is not None:
            self.connection.connection_group._set_properties(overrides)
            self.connection._pending_clone_properties = None
        return overrides is not None

    def _mark_socket_ready(self, *, stream_prefix=None):
        is_clone = self._commit_clone_properties()
        sockname = self.transport.get_extra_info("sockname") if self.transport else None
        if sockname:
            self.connection.note_path_change(
                local_address=sockname[0],
                local_port=sockname[1],
                remote_address=self.remote_endpoint.address,
                remote_port=self.remote_endpoint.port,
                _update_group=not is_clone,
            )
        self.connection._mark_ready(stream_prefix=stream_prefix)

    async def wait_open(self):
        while self._open_task is None:
            if self._open_error is not None:
                await self._wait_for_raw_close()
                raise self._open_error
            await asyncio.sleep(0)
        return await self._open_task

    async def _stop_framers(self):
        if self.framer_stack is not None:
            await self.framer_stack.stop()

    async def _wait_for_raw_close(self):
        if (
            self.transport is not None
            and isinstance(self.transport, asyncio.BaseTransport)
            and not self._raw_close_waiter.done()
        ):
            await asyncio.shield(self._raw_close_waiter)

    def _select_transport(self):
        if self in self.connection.transports:
            self.connection.transports.remove(self)
        self.connection.transports.insert(0, self)
        if self.framer_stack is not None:
            self.framer_stack.select()

    def _commit_candidate(self):
        protocol_name = getattr(
            self,
            "protocol_name",
            self.connection.protocol,
        )
        self.connection._validate_connection_configuration(protocol_name)
        self.connection.protocol = protocol_name
        self.connection.local_endpoint = (
            self.local_endpoint.clone()
            if self.local_endpoint is not None
            else None
        )
        self.connection.remote_endpoint = (
            self.remote_endpoint.clone()
            if self.remote_endpoint is not None
            else None
        )
        get_extra_info = getattr(self.transport, "get_extra_info", None)
        sockname = (
            get_extra_info("sockname")
            if callable(get_extra_info)
            else None
        )
        if sockname:
            if self.connection.local_endpoint is None:
                self.connection.local_endpoint = LocalEndpoint()
            self.connection.local_endpoint.address = sockname[0]
            self.connection.local_endpoint.port = sockname[1]
            self.local_endpoint = self.connection.local_endpoint.clone()
        self.connection._protocol_capabilities = get_protocol_capabilities(
            protocol_name,
            self.connection.transport_properties,
        )
        self.connection._apply_connection_properties()

    def _record_property_effect(self, property_name, effect):
        self.connection._backend_property_effects[property_name] = effect

    def _transport_socket(self):
        get_extra_info = getattr(self.transport, "get_extra_info", None)
        if not callable(get_extra_info):
            return None
        return get_extra_info("socket")

    def _set_socket_option(
        self,
        level,
        option,
        value,
        property_name,
        effect,
    ):
        transport_socket = self._transport_socket()
        if transport_socket is None:
            self._record_property_effect(property_name, "unsupported")
            return False
        try:
            transport_socket.setsockopt(level, option, value)
        except (AttributeError, OSError):
            self._record_property_effect(property_name, "unsupported")
            return False
        self._record_property_effect(property_name, effect)
        return True

    def _apply_capacity_profile(self, sock=None):
        profile = self.connection.transport_properties.get("connCapacityProfile")
        dscp = CAPACITY_PROFILE_DSCP[profile]
        peer_effect = getattr(self.transport, "capacity_profile_effect", None)
        if peer_effect is not None:
            self._record_property_effect("connCapacityProfile", peer_effect(dscp))
            return
        if sock is None:
            sock = self._transport_socket()
        effect = "unsupported"
        try:
            family = _tcp_ip_family(sock) if self.protocol_name in {"tcp", "tls-tcp"} else sock.family
            if family in (socket.AF_INET, socket.AF_INET6):
                level, name = _traffic_class_option(family)
                option = getattr(socket, name)
                _set_dscp(sock, level, option, dscp)
                # TCP may manage ECN itself, so compare only the codepoint.
                if sock.getsockopt(level, option) >> 2 == dscp:
                    effect = f"applied:{name}:DSCP={dscp}"
        except (AttributeError, NotImplementedError, OSError):
            pass  # Marking is advisory and must not interrupt delivery.
        self._record_property_effect("connCapacityProfile", effect)

    def apply_connection_properties(self, *, strict_property=None):
        return None

    async def _frame_outbound(self, data, context, end_of_message):
        if self.framer_stack is None:
            return data
        return await self.framer_stack.frame_outbound(
            data,
            context,
            end_of_message,
        )

    async def _write_framer_data(self, data):
        return await self._write_raw(data)

    async def _write_raw(self, data):
        raise NotImplementedError

    async def _close_raw(self):
        raise NotImplementedError

    async def _fail_from_framer(self, error):
        if self.connection._is_terminal():
            return
        try:
            await self._close_raw()
        finally:
            self.connection._report_connection_error(error)

    def send(self, data, message_context=None, end_of_message=True, send_call_id=None):
        """ Function responsible for sending data.
        """
        self.message_count += 1
        context = self._coerce_message_context(
            message_context,
            end_of_message=end_of_message,
        )
        if send_call_id is None:
            send_call_id = self.connection._allocate_send_call_id()
        setattr(context, "_pytaps_send_call_id", send_call_id)
        if context.message_id is None:
            context.message_id = self.message_count
        if self.connection.state not in {
            ConnectionState.ESTABLISHED,
            ConnectionState.CLOSING,
        }:
            logger.warning("SendError occurred, connection is not established.")
            self.connection._queue_send_event(
                "send_error",
                context,
                RuntimeError("Connection is not established"),
                send_call_id=send_call_id,
            )
            return
        if context.is_expired():
            self.connection._queue_send_event(
                "expired",
                context,
                send_call_id=send_call_id,
            )
            return self.message_count
        task = self.loop.create_task(
            self._write_with_expiration(
                data,
                context,
                end_of_message,
                send_call_id=send_call_id,
            )
        )
        self._send_tasks.add(task)
        task.add_done_callback(lambda done: self._send_task_done(done, context, send_call_id))
        return self.message_count

    def _send_task_done(self, task, context, call_id):
        self._send_tasks.discard(task)
        if not task.cancelled():
            task.exception()
        elif call_id in self.connection._send_calls:
            # Cancellation before the task's first step bypasses its except block.
            self._write_failed(context, InterruptedError("Send cancelled"), call_id)

    def _write_failed(self, context, reason, call_id):
        # Teardown can wake/cancel writers before reporting the actual reset.
        if self._write_shutdown_pending():
            return
        self.connection._send_write_failed(context, reason, call_id)

    def _write_shutdown_pending(self):
        return False

    async def _cancel_send_tasks(self):
        current = current_task_or_none()
        tasks = [
            task
            for task in self._send_tasks
            if task is not current and not task.done()
        ]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _write_with_expiration(self, data, message_context, end_of_message, send_call_id=None):
        if message_context.is_expired():
            self.connection._queue_send_event(
                "expired",
                message_context,
                send_call_id=send_call_id,
            )
            return
        try:
            write = self.write(
                data,
                message_context,
                end_of_message,
                send_call_id=send_call_id,
            )
            if getattr(message_context, "_pytaps_partial_datagram", False) and message_context.lifetime is not None:
                remaining = message_context.created_at + message_context.lifetime - time.monotonic()
                try:
                    await asyncio.wait_for(write, max(0, remaining))
                except asyncio.TimeoutError:
                    if not message_context.is_expired():
                        raise
                    self.connection._queue_send_event("expired", message_context, send_call_id=send_call_id)
            else:
                await write
        except asyncio.CancelledError:
            # Stop a partially written stream before the next writer gets its turn.
            self._write_failed(message_context, InterruptedError("Send cancelled"), send_call_id)
            raise
        except Exception as exc:
            self._write_failed(message_context, exc, send_call_id)

    async def write(self, data, message_context, end_of_message, send_call_id=None):
        pass

    def receive(self, min_incomplete_length, max_length):
        async def _serialized_read():
            async with self._receive_lock:
                await self.read(min_incomplete_length, max_length)

        return self.loop.create_task(_serialized_read())

    async def read(self, min_incomplete_length,
                   max_length):
        pass

    def _admit_stream_prefix(self, wanted):
        return wanted, None

    def _consume_stream_prefix(self, size):
        pass

    async def _read_stream_buffer(self, min_incomplete_length, max_length):
        if max_length == -1:
            max_length = float("inf")
        while True:
            buffered = len(self.recv_buffer) if self.recv_buffer is not None else 0
            available, delay = self._admit_stream_prefix(min(buffered, max_length))
            if self.at_eof and available == buffered:
                if available == 0:
                    if (
                        self.current_message_context is not None
                        and self._current_message_was_partial
                    ):
                        context = self.current_message_context
                        context.end_of_message = True
                        context.final = True
                        self.connection._deliver_received_partial(
                            b"",
                            context,
                        )
                        self.current_message_context = None
                        self._current_message_was_partial = False
                        return
                    self.connection._received_final_message = True
                    raise EOFError("The stream has reached EOF")
                break
            if available and (
                min_incomplete_length != float("inf")
                and available >= min_incomplete_length
            ):
                break
            if max_length != float("inf") and available >= max_length:
                break
            timer = None if delay is None else self.loop.call_later(delay, self._wake_receive_waiter)
            try:
                await self.await_data()
            finally:
                if timer is not None:
                    timer.cancel()

        self._consume_stream_prefix(available)
        if available == buffered:
            data = self.recv_buffer
            self.recv_buffer = None
        else:
            data = self.recv_buffer[:available]
            self.recv_buffer = self.recv_buffer[available:]

        if self.current_message_context is None:
            self.current_message_context = self._new_message_context(
                end_of_message=False
            )
        context = self.current_message_context
        end_of_message = self.at_eof and not self.recv_buffer
        context.end_of_message = end_of_message

        if end_of_message:
            context.final = True
            if self._current_message_was_partial:
                self.connection._deliver_received_partial(data, context)
            else:
                self.connection._deliver_received(data, context)
            self.current_message_context = None
            self._current_message_was_partial = False
            return

        self._current_message_was_partial = True
        self.connection._deliver_received_partial(data, context)

    async def close(self):
        logger.info("Closing connection.")
        try:
            await self._stop_framers()
        finally:
            # A failed application stop hook must not strand the socket.
            await self._close_raw()
        await self._wait_for_raw_close()
        self.connection._report_closed()

    """ ASYNCIO function that gets called when EOF is received
    """

    def eof_received(self):
        logger.info("EOF received")
        self.at_eof = True
        if self.current_message_context is None:
            self.current_message_context = self._new_message_context(
                end_of_message=True
            )
        else:
            self.current_message_context.end_of_message = True
        if self.framer_stack is not None:
            self._framer_eof_task = self.loop.create_task(self.framer_stack.mark_end_of_stream())
        for waiter in self.waiters:
            if not waiter.done():
                waiter.set_result(None)

    """ ASYNCIO function that gets called when the connection has
        an error.
        TODO: proper error handling
    """

    def error_received(self, err):
        if isinstance(err, ConnectionRefusedError) and self._owns_connection_events():
            logger.warning("Connection Error occurred.")
            self.connection._report_connection_error(err)
            if self.transport is not None:
                self.transport.close()
            return

    def _owns_connection_events(self):
        if not self.connection.active:
            return True
        return (
            self.connection.state is not ConnectionState.ESTABLISHING
            and self.connection.transports[:1] == [self]
        )

    def connection_lost(self, exc):
        if not self._raw_close_waiter.done():
            self._raw_close_waiter.set_result(None)
        if not self._owns_connection_events():
            return
        receive_reason = exc or ConnectionError(
            "Receive terminated before the current message completed"
        )
        if exc is not None:
            for waiter in list(self.waiters):
                if not waiter.done():
                    waiter.set_exception(receive_reason)
        if (
            not self.waiters
            and self.recv_buffer
            and self.current_message_context is not None
            and not self.at_eof
        ):
            self.connection._report_receive_error(
                self.current_message_context,
                receive_reason,
            )
        if self.framer_stack is not None and not self.connection._is_terminal():
            self.loop.create_task(self._finish_framed_connection_lost(exc))
            return
        self._report_connection_lost(exc)

    def _report_connection_lost(self, exc):
        if exc is None:
            logger.info("Connection closed by the peer.")
            self.connection._report_closed()
        else:
            logger.warning("Connection lost with error.")
            self.connection._report_connection_error(exc)

    async def _finish_framed_connection_lost(self, exc):
        try:
            await self._stop_framers()
        except Exception as error:
            self.connection._report_connection_error(error)
            return
        self._report_connection_lost(exc)

    async def passive_open(self, transport, listener=None):
        self.transport = transport
        get_extra_info = getattr(transport, "get_extra_info", None)
        peername = (
            get_extra_info("peername")
            if callable(get_extra_info)
            else None
        )
        if peername:
            new_remote_endpoint = RemoteEndpoint()
            logger.info("Received new connection.")
            new_remote_endpoint.with_address(peername[0])
            new_remote_endpoint.with_port(peername[1])
            self.remote_endpoint = new_remote_endpoint
        sockname = (
            get_extra_info("sockname")
            if callable(get_extra_info)
            else None
        )
        if sockname:
            self.connection.note_path_change(
                local_address=sockname[0],
                local_port=sockname[1],
                remote_address=self.remote_endpoint.address,
                remote_port=self.remote_endpoint.port,
            )
        await self._start_framers()
        if not self.finish_passive_open(listener):
            await self._stop_framers()
            await self._close_raw()

    def finish_passive_open(self, listener):
        try:
            self._select_transport()
            self._commit_candidate()
        except Exception as error:
            if listener is None:
                raise
            self.connection._report_connection_error(error)
            return False
        if listener is not None:
            return listener._deliver_connection(self.connection)
        self.connection._mark_passive_ready()
        return True


class DatagramSendTransport(TransportLayer):
    """Whole-payload send window, owned by a single Connection."""
    def __init__(self, connection, local_endpoint=None, remote_endpoint=None):
        super().__init__(connection, local_endpoint, remote_endpoint)
        self._send_window = PayloadRateWindow()
        self._rate_changed = asyncio.Event()

    def _wake_datagram_writers(self):
        self._rate_changed.set()
        self._rate_changed = asyncio.Event()

    def _apply_datagram_send_rate(self):
        rate = self.connection.transport_properties.get("maxSendRate")
        if self._send_window.configure(rate):
            self._wake_datagram_writers()
        self._record_property_effect("maxSendRate", "disabled" if rate == "Unlimited" else "applied:datagram-window")

    async def _wait_for_send_change(self, delay, context):
        if context.lifetime is not None:
            delay = min(delay, context.created_at + context.lifetime - time.monotonic())
        try:
            await asyncio.wait_for(self._rate_changed.wait(), delay)
        except asyncio.TimeoutError:
            pass

    def _datagram_send_delay(self, size):
        if size is None and self._send_window.byte_limit is not None:
            raise TypeError("maxSendRate requires a byte payload for a framed Send")
        return self._send_window.whole_payload_delay(self.loop.time(), size or 0)

    async def _wait_for_send_budget(self, size, context):
        while True:
            if self.connection._is_terminal() or self._raw_close_waiter.done():
                raise ConnectionError("Datagram connection closed before write completed")
            if context.is_expired():
                return False
            delay = self._datagram_send_delay(size)
            if not delay:
                return True
            await self._wait_for_send_change(delay, context)

    async def _prepare_datagram_send(self, data, context, end_of_message):
        if isinstance(data, str):
            data = data.encode()
        if self.framer_stack is not None:
            if isinstance(data, (bytearray, memoryview)):
                data = bytes(data)
            size = len(data) if isinstance(data, bytes) else None
            if not await self._wait_for_send_budget(size, context):
                return None
            data = await self._frame_outbound(data, context, end_of_message)
            if isinstance(data, str):
                data = data.encode()
        if not isinstance(data, bytes):
            data = bytes(memoryview(data))
        return data, size if self.framer_stack is not None else len(data)

    def message_size_limits(self):
        return udp_message_limits(self.remote_endpoint, self.local_endpoint, self._transport_socket())

    async def _prepare_udp_send(self, data, context, end_of_message):
        prepared = await self._prepare_datagram_send(data, context, end_of_message)
        if prepared is not None and len(prepared[0]) > self.message_size_limits()["sendMsgMaxLen"]:
            raise ValueError("UDP Message exceeds sendMsgMaxLen")
        return prepared


class DatagramTransport(DatagramSendTransport):
    """Whole-message budgets and bounded, cancellation-safe unframed delivery."""

    RECEIVE_QUEUE_BYTES = 1024 * 1024
    RECEIVE_QUEUE_DATAGRAMS = 1024

    def __init__(self, connection, local_endpoint=None, remote_endpoint=None):
        super().__init__(connection, local_endpoint, remote_endpoint)
        self._recv_window = PayloadRateWindow()
        self._queued_receive_bytes = 0
        self.receive_queue_drops = 0

    def _apply_datagram_rates(self):
        self._apply_datagram_send_rate()
        recv_rate = self.connection.transport_properties.get("maxRecvRate")
        if self._recv_window.configure(recv_rate):
            self._wake_receive_waiter()
        self._record_property_effect("maxRecvRate", "disabled" if recv_rate == "Unlimited" else "applied:delivery-window")

    def _receive_queue_full(self, size):
        if (
            self._queued_receive_bytes + size > self.RECEIVE_QUEUE_BYTES
            or (self.recv_buffer is not None and len(self.recv_buffer) >= self.RECEIVE_QUEUE_DATAGRAMS)
        ):
            self.receive_queue_drops += 1
            return True
        return False

    def _enqueue_datagram(self, data, context):
        if self.recv_buffer is None:
            self.recv_buffer = deque()
            self._wake_receive_waiter()
        self.recv_buffer.append((data, context))
        self._queued_receive_bytes += len(data)

    def _clear_datagrams(self):
        self.recv_buffer = None
        self._queued_receive_bytes = 0
        self._wake_receive_waiter()

    def _pop_datagram(self):
        data, _ = self.recv_buffer.popleft()
        self._queued_receive_bytes -= len(data)
        if not self.recv_buffer:
            self.recv_buffer = None

    async def read(self, min_incomplete_length, max_length, *, waiter=None):
        if max_length == -1:
            max_length = float("inf")
        while True:
            if waiter is not None and waiter.done():
                return
            if self.connection._is_terminal() or self._raw_close_waiter.done():
                raise ConnectionError("Datagram channel closed before Receive completed")
            if self.recv_buffer is None:
                await self.await_data()
                continue
            data, context = self.recv_buffer[0]
            now = self.loop.time()
            try:
                size, delay = self._recv_window.message_delivery(now, len(data), min_incomplete_length, max_length)
            except ValueError:
                self._pop_datagram()
                self.current_message_context = context
                raise
            if not delay:
                break
            timer = self.loop.call_later(delay, self._wake_receive_waiter)
            try:
                await self.await_data()
            finally:
                timer.cancel()

        # No await between charging, consuming bytes, and completing the Receive.
        self._recv_window.record(now, size)
        was_partial = getattr(context, "_pytaps_partial_delivery", False)
        if size < len(data):
            delivered = data[:size]
            self.recv_buffer[0] = (data[size:], context)
            self._queued_receive_bytes -= size
            context.end_of_message = False
            setattr(context, "_pytaps_partial_delivery", True)
            self.connection._deliver_received_partial(delivered, context)
            return
        self._pop_datagram()
        context.end_of_message = True
        if was_partial:
            self.connection._deliver_received_partial(data, context)
        else:
            self.connection._deliver_received(data, context)


class FramedPayloadReceiver:
    """Deliver decoded payload using the caller's receive window, not encoded sizes."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._decoded_bytes = 0
        self._partial_frame = False

    async def _read_decoded(self, minimum, maximum, waiter, *, at_eof=None, on_consume=None):
        if maximum == -1:
            maximum = float("inf")
        while waiter is None or not waiter.done():
            if self.connection._is_terminal():
                raise ConnectionError("Connection closed before framed Receive completed")
            if not self.framer_buffer:
                if at_eof is not None and at_eof():
                    self.connection._received_final_message = True
                    raise EOFError("The framed stream has reached EOF")
                await self.await_data()
                continue
            data, context, eom = self.framer_buffer[0]
            now = self.loop.time()
            if self._recv_window.byte_limit is not None:
                if not isinstance(data, (bytes, memoryview)):
                    raise TypeError("maxRecvRate requires a decoded byte payload")
                size, delay = self._recv_window.message_delivery(now, len(data), minimum, maximum)
                if delay:
                    timer = self.loop.call_later(delay, self._wake_receive_waiter)
                    try:
                        await self.await_data()
                    finally:
                        timer.cancel()
                    continue
            else:
                size = min(len(data), maximum) if hasattr(data, "__getitem__") and hasattr(data, "__len__") else None

            # No suspension between budget charge, dequeue and delivery to this caller.
            if isinstance(data, (bytes, memoryview)):
                self._recv_window.record(now, size)
                self._decoded_bytes -= size
            partial = self._partial_frame
            if size is not None and size < len(data):
                tail = memoryview(data)[size:] if isinstance(data, bytes) else data[size:]
                self.framer_buffer[0] = (tail, context, eom)
                data, eom = data[:size], False
            else:
                self.framer_buffer.pop(0)
            self._partial_frame = not eom
            if isinstance(data, memoryview):
                data = bytes(data)
            context.end_of_message = eom
            if on_consume is not None:
                on_consume()
            if not eom or partial:
                self.connection._deliver_received_partial(data, context)
            else:
                self.connection._deliver_received(data, context)
            return


class FramedDatagramTransport(FramedPayloadReceiver, DatagramTransport):
    """Keep wire input and decoded output bounded independently on each channel."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._wire_queue = deque()
        self._wire_bytes = 0
        self._decoder = None
        self._input_closed = False
        self._decoder_enabled = False

    async def _start_framers(self):
        # A listener can queue a burst before Start. Keep individual datagrams
        # in the FIFO until the decoder can handle each one, including setup data.
        self._decoder_enabled = True
        self._schedule_decoder()
        await super()._start_framers()

    def _schedule_decoder(self):
        if self._decoder_enabled and self._wire_queue and self._decoder is None:
            self._decoder = self.loop.create_task(self._decode_datagrams())

    def _receive_queue_full(self, size):
        if self.framer_stack is None:
            return super()._receive_queue_full(size)
        if self._wire_bytes + size > self.RECEIVE_QUEUE_BYTES or len(self._wire_queue) >= self.RECEIVE_QUEUE_DATAGRAMS:
            self.receive_queue_drops += 1
            return True
        return False

    def _enqueue_datagram(self, data, context):
        if self.framer_stack is None:
            return super()._enqueue_datagram(data, context)
        self._wire_queue.append((data, context))
        self._wire_bytes += len(data)
        self._schedule_decoder()

    def _enqueue_decoded(self, data, context, end_of_message):
        if self._input_closed or self.connection._is_terminal():
            return
        is_bytes = isinstance(data, (bytes, bytearray, memoryview))
        size = memoryview(data).nbytes if is_bytes else 0
        if (self._decoded_bytes + size > self.RECEIVE_QUEUE_BYTES
                or len(self.framer_buffer) >= self.RECEIVE_QUEUE_DATAGRAMS):
            self.receive_queue_drops += 1
            return
        self._decoded_bytes += size
        super()._enqueue_decoded(bytes(data) if is_bytes else data, context, end_of_message)

    async def read(self, min_incomplete_length, max_length, *, waiter=None):
        if self.framer_stack is not None:
            await self._read_decoded(min_incomplete_length, max_length, waiter)
        else:
            await super().read(min_incomplete_length, max_length, waiter=waiter)

    async def _decode_datagrams(self):
        try:
            while self._wire_queue:
                data, context = self._wire_queue[0]  # include the in-flight callback in the bound
                limits = self.RECEIVE_QUEUE_BYTES, self.RECEIVE_QUEUE_DATAGRAMS
                if self.framer_stack.input_exceeds_limits(*limits, extra_bytes=len(data), extra_items=1):
                    self.receive_queue_drops += 1
                else:
                    await self._feed_framer(data, context, True)
                    if self.framer_stack.input_exceeds_limits(*limits):
                        await self._fail_from_framer(FramerFailed(BufferError("Datagram Framer input limit exceeded")))
                if self._input_closed:
                    return
                self._wire_queue.popleft()
                self._wire_bytes -= len(data)
        finally:
            self._decoder = None

    def _stop_decoder(self):
        if self.framer_stack is None:
            return
        self._input_closed = True
        if self._decoder is not None and self._decoder is not current_task_or_none():
            self._decoder.cancel()
        self._decoder = None
        self._wire_queue.clear()
        self._wire_bytes = 0
        self.framer_stack.discard_input()
        self.framer_buffer.clear()
        self._decoded_bytes = 0


class UdpTransport(FramedDatagramTransport):
    MAX_INGRESS_PATHS = 8

    def __init__(self, connection, local_endpoint=None, remote_endpoint=None, *, protocol_name="udp"):
        super().__init__(connection, local_endpoint, remote_endpoint)
        self.protocol_name = protocol_name
        self._stop_metadata_reader = None
        self._ingress = SustainedReceiveRate()
        self._wildcard_ingress = OrderedDict()
        self._uncapped_since = 0.0
        self.checksum_mode = None

    def apply_connection_properties(self, *, strict_property=None):
        was_capped = self._recv_window.byte_limit is not None
        self._apply_datagram_rates()
        if self._recv_window.byte_limit is not None or was_capped:
            self._reset_ingress()
            self._uncapped_since = time.time()
        # A group update can reach a pending clone during Framer.start.
        # Commit reapplies these settings after creating the capabilities.
        if self.checksum_mode is not None and self.connection._protocol_capabilities is not None:
            self.connection._protocol_capabilities["fullChecksumRecv"] = (
                self.checksum_mode in {"native-ipv6", "kernel-filter"}
            )
            self._record_property_effect("recvChecksumLen", self.checksum_mode)
        if strict_property in {None, "connCapacityProfile"}:
            self._apply_capacity_profile()

    async def active_open(self, transport):
        self.transport = transport
        logger.info("Connected successfully UDP to " +
                    str(self.remote_endpoint.address) +
                    ":" + str(self.remote_endpoint.port) +
                    ".")
        if not await self._activate_candidate():
            return
        self._mark_socket_ready()

    async def write(self, data, message_context, end_of_message, send_call_id=None):
        """Send one whole UDP datagram."""
        logger.info("Writing UDP data to " +
                    str(self.remote_endpoint.address) +
                    ":" + str(self.remote_endpoint.port) +
                    ".")
        try:
            prepared = await self._prepare_udp_send(data, message_context, end_of_message)
            if prepared is None:
                self.connection._queue_send_event("expired", message_context, send_call_id=send_call_id)
                return
            data, payload_size = prepared
            unfragmented = message_context.no_fragmentation or message_context.no_segmentation
            if self.framer_stack is not None and unfragmented:
                limit = self.message_size_limits()["singularTransmissionMsgMaxLen"]
                if limit and len(data) > limit:
                    raise ValueError("Framed UDP Message exceeds singularTransmissionMsgMaxLen")
            if not await self._wait_for_send_budget(payload_size, message_context):
                self.connection._queue_send_event("expired", message_context, send_call_id=send_call_id)
                return
            # Send snapshots the requested profile, but a live change can
            # relabel the initiating socket while we wait for capacity.
            default = self.connection.transport_properties.get("connCapacityProfile")
            profile = message_context.capacity_profile or default
            baseline = default if self.connection.active else "Default"
            await self._write_raw(
                data, unfragmented=unfragmented,
                dscp=CAPACITY_PROFILE_DSCP[profile] if profile != baseline else None,
            )
            self._send_window.record(self.loop.time(), payload_size or 0)
        except InterruptedError:
            logger.warning("SendError occurred.")
            self.connection._queue_send_event(
                "send_error",
                message_context,
                InterruptedError("UDP send interrupted"),
                send_call_id=send_call_id,
            )
            return
        logger.info("Data written successfully.")
        self.connection._queue_send_event(
            "sent",
            message_context,
            send_call_id=send_call_id,
        )
        return

    async def _write_raw(self, data, *, unfragmented=False, dscp=None):
        if isinstance(data, str):
            data = data.encode()
        # UDP has no transport segmentation. Either property needs one
        # unfragmented datagram, including any bytes added by Framers.
        # Some asyncio versions silently discard an empty sendto().
        # Paced writes must not enter an asyncio write buffer and later burst
        # together. The socket send is synchronous with budget admission/charge.
        if self._send_window.byte_limit is not None or unfragmented or dscp is not None or not data:
            if self.connection.active:
                send_with_controls(self.transport, data, unfragmented=unfragmented, dscp=dscp)
            else:
                self.transport.send_with_controls(data, unfragmented=unfragmented, dscp=dscp)
        elif self.connection.active:
            self.transport.sendto(data)
        else:
            self.transport.sendto(
                data,
                (self.remote_endpoint.address, self.remote_endpoint.port),
            )

    async def close(self):
        self._stop_decoder()
        await super().close()

    async def _close_raw(self):
        self._stop_decoder()
        self._clear_datagrams()
        if self.transport is not None:
            self.transport.close()

    def abort(self, reason):
        self._stop_decoder()
        self._clear_datagrams()
        self._rate_changed.set()  # Listener peers do not get their own connection_lost callback.
        if self.transport is None:
            return self.close()
        return getattr(self.transport, "abort", self.transport.close)()

    # Asyncio Callbacks

    """ ASYNCIO function that gets called when a new
        connection has been made, similar to TAPS ready callback.
    """

    def connection_made(self, transport):
        if self.connection.state == ConnectionState.ESTABLISHED:
            transport.close()
            self._open_task = self.loop.create_task(asyncio.sleep(0))
            return

        self.transport = transport
        # Check if its an incoming or outgoing connection
        if self.connection.active:
            # Python 3.11 registers recvfrom immediately AFTER connection_made.
            # Replace it on the following turn, before publishing Ready.
            self.loop.call_soon(self._start_udp_reader, transport)
            self._open_task = self.loop.create_task(self.active_open(transport))
        else:
            self._open_task = self.loop.create_task(self.passive_open(transport))

    def _start_udp_reader(self, transport):
        if self.transport is transport and not transport.is_closing():
            self._stop_metadata_reader = start_udp_metadata_reader(self.loop, transport, self)

    """ ASYNCIO function that gets called when a new datagram
        is received. It stores the datagram in the recv_buffer
    """

    def _reset_ingress(self):
        self._ingress.reset_window()
        self._wildcard_ingress.clear()

    def _take_over_ingress(self, previous):
        self._wildcard_ingress, previous._wildcard_ingress = previous._wildcard_ingress, OrderedDict()
        self._uncapped_since = previous._uncapped_since

    def _sample_ingress(self, size, addr, arrival, ingress_path):
        conn = self.connection
        if (arrival is None or self._recv_window.byte_limit is not None
                or conn.state is not ConnectionState.ESTABLISHED or not conn.transports or conn.transports[0] is not self
                or arrival < self._uncapped_since or not 0 <= time.time() - arrival <= 0.1):
            self._reset_ingress()
            return
        # A multicast subscription owns the socket, not its per-publisher
        # transports. Like wildcard listeners it needs a path on every packet.
        multicast = self.local_endpoint is not None and self.local_endpoint.is_multicast
        local = None if multicast else self.transport.get_extra_info("sockname")
        if not multicast and not local:
            self._reset_ingress()
            return
        if multicast or local[0] in ("0.0.0.0", "::"):
            if ingress_path is None:
                # Never borrow the previous datagram's path to fill a gap.
                self._wildcard_ingress.clear()
                return
            destination, interface = ingress_path
            local = (destination, self.local_endpoint.port if multicast else local[1])
            if multicast and self.local_endpoint.network_view:
                network = conn._performance_network_id()
            else:
                network = conn.connection_context.get_network_id(interface, local_address=destination)
            meter = self._wildcard_ingress.get(ingress_path)
            if meter is None:
                if len(self._wildcard_ingress) >= self.MAX_INGRESS_PATHS:
                    self._wildcard_ingress.popitem(last=False)
                self._wildcard_ingress[ingress_path] = meter = SustainedReceiveRate()
            else:
                self._wildcard_ingress.move_to_end(ingress_path)
        else:
            meter = self._ingress
            network = conn._performance_network_id()
        scope = local, addr, network
        if meter.last is not None and arrival < meter.last:
            meter.reset_window()  # kernel receive timestamps use wall time
        rate = meter.observe(scope, size, arrival)
        if rate is not None:
            conn.connection_context.record_performance_observation(
                local, addr, "udp", network_id=network, recv_throughput_bps=rate, source="udp-received-payload",
            )

    def datagram_received(self, data, addr, *, ecn=None, arrival=None, ingress_path=None):
        if self._input_closed or self.checksum_mode == "send-only" or self.connection._is_terminal():
            return
        self._sample_ingress(len(data), addr, arrival, ingress_path)
        self._deliver_datagram(data, addr, ecn)

    def _deliver_datagram(self, data, addr, ecn):
        if self._input_closed or self.connection._close_requested or self._receive_queue_full(len(data)):
            return
        self.connection._mark_first_message()
        context = self._new_message_context(end_of_message=True)
        context.addr = addr
        context.ecn = ecn
        context.received_at = self.loop.time()
        self.current_message_context = context
        self._enqueue_datagram(data, context)

    def connection_lost(self, exc):
        self._stop_decoder()
        self._rate_changed.set()
        if self._stop_metadata_reader is not None:
            self._stop_metadata_reader()
            self._stop_metadata_reader = None
        super().connection_lost(exc)
        self._clear_datagrams()


class MulticastSendTransport(DatagramSendTransport):
    def __init__(self, connection, local_endpoint=None, remote_endpoint=None):
        super().__init__(connection, local_endpoint, remote_endpoint)
        self.protocol_name = "udp"
        self.message_based = True
        self.mctx_context = None
        self.publication = None
        self.async_publication = None
        self._multicast_interface = None

    def _publication_socket(self):
        # mctx owns the descriptor. A short-lived duplicate shares its socket
        # options but never takes ownership or keeps a closed publication alive.
        try:
            fd = self.publication.fileno()
            if isinstance(fd, int) and fd >= 0:
                family = socket.AF_INET6 if ":" in self.remote_endpoint.multicast_group else socket.AF_INET
                return socket.fromfd(fd, family, socket.SOCK_DGRAM)
        except (AttributeError, NotImplementedError, OSError, ValueError):
            pass
        return nullcontext(None)

    def apply_connection_properties(self, *, strict_property=None):
        self._apply_datagram_send_rate()
        if strict_property in {None, "connCapacityProfile"}:
            with self._publication_socket() as sock:
                if strict_property is None:
                    self._multicast_interface = multicast_interface(sock)
                    if sock is None:
                        self._record_property_effect("noFragmentation", "unsupported")
                self._apply_capacity_profile(sock)

    def message_size_limits(self):
        limits = super().message_size_limits()
        if self.publication is not None and self._multicast_interface:
            limits["singularTransmissionMsgMaxLen"] = multicast_payload_limit(
                self.publication, self._multicast_interface, self.remote_endpoint.multicast_group,
            )
        return limits

    @contextmanager
    def _unfragmented_publication(self, sock, size):
        # Local multicast can be looped back *before* the kernel checks MTU.
        # Recheck the encoded bytes after pacing, including on each retry.
        limit = self.message_size_limits()["singularTransmissionMsgMaxLen"]
        if limit and size > limit:
            raise ValueError("Multicast UDP Message exceeds singularTransmissionMsgMaxLen")
        try:
            restore = set_datagram_df(sock, sock.family)
        except (AttributeError, NotImplementedError, OSError) as exc:
            self._record_property_effect("noFragmentation", "unsupported")
            raise NotImplementedError("The multicast publisher cannot disable source fragmentation") from exc
        try:
            name = "IPV6_DONTFRAG" if sock.family == socket.AF_INET6 else "IPv4-DF"
            self._record_property_effect("noFragmentation", f"per-packet:{name}")
            yield
        finally:
            # A restore error must never cause a successful Send to be retried.
            try:
                sock.setsockopt(*restore)
            except OSError:
                logger.warning("Cannot restore multicast fragmentation policy", exc_info=True)

    def _publish(self, data, profile, *, unfragmented=False):
        if self.local_endpoint and self.local_endpoint._attachment:
            network_views.current(self.connection.connection_context, self.local_endpoint)
        # Compare the Send snapshot with the live default on *each* attempt:
        # either pacing or a would-block retry can span a profile change.
        override = profile is not None and profile != self.connection.transport_properties.get("connCapacityProfile")
        if not override and not unfragmented:
            return self.publication.send(data)

        with self._publication_socket() as sock, (
            self._unfragmented_publication(sock, len(data)) if unfragmented else nullcontext()
        ):
            if not override:
                return self.publication.send(data)
            try:
                level, name = _traffic_class_option(sock.family)
                option = getattr(socket, name)
                dscp = CAPACITY_PROFILE_DSCP[profile]
                previous = _set_dscp(sock, level, option, dscp)
            except (AttributeError, NotImplementedError, OSError):
                # Advisory marking must not prevent an otherwise valid Send.
                self._record_property_effect("msgCapacityProfile", "unsupported")
                return self.publication.send(data)
            try:
                self._record_property_effect("msgCapacityProfile", f"per-packet:{name}:DSCP={dscp}")
                return self.publication.send(data)
            finally:
                # Never yield with a temporary mark installed, even on failure.
                try:
                    sock.setsockopt(level, option, previous)
                except OSError:
                    # A restore error is not a failed publication. In particular,
                    # never retry an already transmitted datagram.
                    self._apply_capacity_profile(sock)

    async def active_open(self, transport):
        _require_mctx_core()

        source = None
        source_port = None
        if self.local_endpoint and self.local_endpoint.address:
            source = self.local_endpoint.address
        if self.local_endpoint and self.local_endpoint.port:
            source_port = self.local_endpoint.port

        # Candidate expansion has already resolved a named interface to
        # a source address. mctx's interface argument accepts IPs, not names.
        interface = getattr(
            self.connection._originating_preconnection,
            "multicast_interface_address",
            None,
        ) or source
        scope = self.local_endpoint._attachment if self.local_endpoint else None
        if scope and interface != source:
            raise OSError("Multicast interface conflicts with the selected network view")
        ttl = self.remote_endpoint.hop_limit
        if ttl is None:
            ttl = getattr(
                self.connection._originating_preconnection,
                "multicast_ttl",
                1,
            )
        loopback = not getattr(
            self.connection._originating_preconnection,
            "multicast_disable_loopback",
            False,
        )

        self.mctx_context = mctx_core.Context()
        self.publication = self.mctx_context.add_publication(
            self.remote_endpoint.multicast_group,
            self.remote_endpoint.port,
            source=source,
            source_port=source_port,
            interface=interface,
            ttl=ttl,
            loopback=loopback,
        )
        if scope:
            with self._publication_socket() as sock:
                if sock is None:
                    raise OSError("Cannot bind this multicast publication to its network view")
                network_views.bind_socket(sock, scope)
        self.async_publication = mctx_core.AsyncPublication(
            self.publication,
            loop=self.loop,
        )

        try:
            local_addr = self.publication.local_addr()
        except Exception:
            local_addr = None
        logger.info(
            "Connected multicast sender to %s:%s.",
            self.remote_endpoint.multicast_group,
            self.remote_endpoint.port,
        )
        if not await self._activate_candidate():
            return
        is_clone = self._commit_clone_properties()
        self.connection.multicast_open = True
        if local_addr:
            self.connection.note_path_change(
                local_address=local_addr[0],
                local_port=local_addr[1],
                remote_address=self.remote_endpoint.multicast_group,
                remote_port=self.remote_endpoint.port,
                _update_group=not is_clone,
            )
        self.connection._mark_ready()

    async def write(self, data, message_context, end_of_message, send_call_id=None):
        unfragmented = message_context.no_fragmentation or message_context.no_segmentation
        try:
            prepared = await self._prepare_udp_send(data, message_context, end_of_message)
            if prepared is None:
                self.connection._queue_send_event("expired", message_context, send_call_id=send_call_id)
                return
            data, payload_size = prepared
            retry_delay = 0.001
            while await self._wait_for_send_budget(payload_size, message_context):
                try:
                    # Check the live cap, publish and charge with no intervening await.
                    report = self._publish(data, message_context.capacity_profile, unfragmented=unfragmented)
                except BlockingIOError:
                    await self._wait_for_send_change(retry_delay, message_context)
                    retry_delay = min(0.05, 2 * retry_delay)
                    continue
                self._send_window.record(self.loop.time(), payload_size or 0)
                break
            else:
                self.connection._queue_send_event("expired", message_context, send_call_id=send_call_id)
                return
        except InterruptedError:
            logger.warning("SendError occurred.")
            self.connection._queue_send_event(
                "send_error",
                message_context,
                InterruptedError("Multicast send interrupted"),
                send_call_id=send_call_id,
            )
            return

        if report.local_addr:
            message_context.local_address = report.local_addr[0]
            message_context.local_port = report.local_addr[1]
        if report.source_addr:
            message_context.local_address = report.source_addr
        logger.info("Multicast packet written successfully.")
        self.connection._queue_send_event(
            "sent",
            message_context,
            send_call_id=send_call_id,
        )

    async def _write_raw(self, data):
        if isinstance(data, str):
            data = data.encode()
        if self.local_endpoint and self.local_endpoint._attachment:
            while True:
                try:
                    return self._publish(data, None)
                except BlockingIOError:
                    await asyncio.sleep(0.01)
        return await self.async_publication.send(data)

    async def _close_raw(self):
        if self._raw_close_waiter.done():
            return
        self._raw_close_waiter.set_result(None)
        self._wake_datagram_writers()
        if self.connection.transports[:1] == [self]:
            self.connection.multicast_open = False
        publication = self.publication
        self.publication = None
        self.async_publication = None
        try:
            if publication is not None:
                publication.remove()
        finally:
            self.mctx_context = None

    async def abort(self, reason):
        if self.framer_stack is not None:
            # A Framer can be blocked on application work, not the rate window.
            await self._cancel_send_tasks()
        elif self._send_tasks:
            # Connection.abort has already failed the Sends. Let paced writers
            # observe the terminal state instead of propagating CancelledError.
            self._wake_datagram_writers()
            await asyncio.gather(*self._send_tasks, return_exceptions=True)
        await self.close()

    async def close(self):
        logger.info("Closing multicast sender.")
        try:
            await self._stop_framers()
        finally:
            await self._close_raw()
        self.connection._report_closed()

    async def read(self, min_incomplete_length, max_length):
        raise RuntimeError("Multicast sender transports do not support receive().")


class StreamTransport(TransportLayer):
    """Application-byte budgets belong to each stream, not its ConnectionGroup."""

    def __init__(self, connection, local_endpoint=None, remote_endpoint=None):
        super().__init__(connection, local_endpoint, remote_endpoint)
        self._send_window = PayloadRateWindow()
        self._recv_window = PayloadRateWindow()
        self._recv_admitted = 0

    def _apply_stream_rates(self):
        properties = self.connection.transport_properties
        rate = properties.get("maxSendRate")
        if self._send_window.configure(rate):
            self._wake_next_writer()
        self._record_property_effect("maxSendRate", "disabled" if rate == "Unlimited" else "applied:payload-window")
        recv_rate = properties.get("maxRecvRate")
        if self._recv_window.configure(recv_rate):
            if recv_rate == "Unlimited":
                self._recv_admitted = 0
            self._update_read_flow()
            self._wake_receive_waiter()
        effect = "applied:delivery-window" if self.framer_stack is not None else "applied:payload-window"
        self._record_property_effect("maxRecvRate", "disabled" if recv_rate == "Unlimited" else effect)

    def _admit_stream_prefix(self, wanted):
        if self._recv_window.byte_limit is None:
            return wanted, None
        # A cancelled Receive must neither lose its prefix nor charge it
        # twice. Only consumption removes bytes from the admitted prefix.
        now = self.loop.time()
        need = max(0, wanted - self._recv_admitted)
        size, delay = self._recv_window.allowance(now, need) if need else (0, None)
        self._recv_window.record(now, size)
        self._recv_admitted += size
        if size and size < need:
            _, delay = self._recv_window.allowance(now, need - size)
        self._update_read_flow()
        return min(wanted, self._recv_admitted), delay

    def _consume_stream_prefix(self, size):
        self._recv_admitted = max(0, self._recv_admitted - size)


class FramedStreamTransport(FramedPayloadReceiver, StreamTransport):
    FRAMED_QUEUE_BYTES = 1024 * 1024
    FRAMED_QUEUE_MESSAGES = 1024

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._discard_framed_input = False

    def _decoded_queue_full(self):
        return self._recv_window.byte_limit is not None and bool(self.framer_buffer)

    def _enqueue_decoded(self, data, context, end_of_message):
        if self._discard_framed_input or self.connection._is_terminal():
            return
        is_bytes = isinstance(data, (bytes, bytearray, memoryview))
        size = memoryview(data).nbytes if is_bytes else 0
        if self._recv_window.byte_limit is not None and (
            self._decoded_bytes + size > self.FRAMED_QUEUE_BYTES
            or len(self.framer_buffer) >= self.FRAMED_QUEUE_MESSAGES
        ):
            raise FramerFailed(BufferError(f"Framer exceeded the capped {self.protocol_name.upper()} decoded queue limit"))
        if is_bytes and not isinstance(data, bytes):
            data = bytes(data)
        self._decoded_bytes += size
        super()._enqueue_decoded(data, context, end_of_message)
        self._update_read_flow()

    async def read(self, min_incomplete_length, max_length, *, waiter=None):
        if self.framer_stack is not None:
            await self._read_decoded(min_incomplete_length, max_length, waiter,
                                     at_eof=self._decoded_eof, on_consume=self._update_read_flow)
            return
        await self._read_stream_buffer(min_incomplete_length, max_length)

    def _discard_decoded(self):
        self._discard_framed_input = True
        self.framer_buffer.clear()
        self._decoded_bytes = 0
        self._wake_receive_waiter()


class QuicTransport(FramedStreamTransport):
    def __init__(
        self,
        connection,
        local_endpoint=None,
        remote_endpoint=None,
        *,
        association,
        reader,
        writer,
        listener=None,
        stream_id=None,
        can_send=True,
        can_receive=True,
        initial_data_is_early=False,
    ):
        super().__init__(connection, local_endpoint, remote_endpoint)
        self.protocol_name = "quic"
        self.message_based = False
        self.association = association
        self.reader = reader
        self.writer = writer
        self.listener = listener
        self.stream_id = stream_id
        self.can_send = can_send
        self.can_receive = can_receive
        self._sender = None
        self._delivery_timeout = "Disabled"
        self._delivery_timer = None
        self._delivery_progress_at = None
        self._acked_offset = 0
        self._initial_data_is_early = initial_data_is_early
        self._reader_task = None
        self._write_turns = deque()
        self._framed_wire_lock = asyncio.Lock()
        self._rate_changed = asyncio.Event()
        self._read_allowed = asyncio.Event()
        self._read_allowed.set()
        self._raw_close_lock = asyncio.Lock()
        self._raw_closed = False
        self._peer_event_task = None
        self._peer_error = None
        self.association_lost = False
        self._draining_receives = False
        if self.framer_stack is not None:
            # A passive Framer may decode peer input before the stream is committed.
            self._recv_window.configure(connection.transport_properties.get("maxRecvRate"))

    @property
    def raw_closed(self):
        return self._raw_closed

    def _write_shutdown_pending(self):
        return self._raw_closed or self._peer_event_task is not None

    def apply_connection_properties(self, *, strict_property=None):
        self.association.check_group_policy(self.connection, self.connection.transport_properties)
        previous_limit = self._send_window.byte_limit
        self._apply_stream_rates()
        self.association.apply_keep_alive(self)
        self.association.apply_capacity_profile(self)
        self._record_property_effect("noFragmentation", self.association.fragmentation_effect)
        timeout = self.connection.transport_properties.get("connTimeout")
        if timeout != self._delivery_timeout:
            self._delivery_timeout = timeout
            self._update_delivery_timeout()
        self._record_property_effect("connTimeout", "disabled" if timeout == "Disabled" else "applied:stream-ack")
        self.association._set_receive_cap(self, self._recv_window.byte_limit is not None)
        if self._send_window.byte_limit != previous_limit:
            self.association._delivery.reset_window()
        policy = self.connection.transport_properties.get(
            "multipathPolicy"
        )
        multipath = self.connection.transport_properties.get("multipath")
        if multipath == "Disabled":
            effect = "inactive:multipath-disabled"
        elif policy == "Handover":
            effect = "enforced-handover"
        else:
            effect = "unsupported-concurrent-policy"
        self.connection._backend_property_effects["multipathPolicy"] = effect

    def _wake_next_writer(self):
        self._rate_changed.set()
        self._rate_changed = asyncio.Event()
        self.association._wake_transport_waiters()

    def _update_read_flow(self):
        paused = (self._decoded_queue_full() if self.framer_stack is not None else
                  self._recv_window.byte_limit is not None and len(self.recv_buffer or b"") > self._recv_admitted)
        if paused:
            self._read_allowed.clear()
        else:
            self._read_allowed.set()

    async def _buffer_received(self, data):
        if self.current_message_context is None:
            self.current_message_context = self._new_message_context(
                end_of_message=False
            )
            self.current_message_context.is_early_data = (
                self._initial_data_is_early
            )
            self._initial_data_is_early = False
        else:
            self.current_message_context.end_of_message = False
        if self.framer_stack is not None:
            await self.framer_stack.feed_received(data, self.current_message_context, False)
            self.current_message_context = None
            return
        if self.recv_buffer is None:
            self.recv_buffer = data
        else:
            self.recv_buffer = self.recv_buffer + data
        self._update_read_flow()
        self._wake_receive_waiter()

    async def _pump_reader(self):
        try:
            while True:
                # Never pause the association's UDP socket or a sibling reader.
                await self._read_allowed.wait()
                if self.framer_stack is not None and self.framer_stack.delivery_deferred:
                    await self.framer_stack.drain_pending()
                    continue
                data = await self.reader.read(65536)
                if data == b"":
                    if self.framer_stack is None:
                        self.eof_received()
                    else:
                        await self.framer_stack.mark_end_of_stream()
                        while self.framer_stack.delivery_deferred:
                            await self._read_allowed.wait()
                            await self.framer_stack.drain_pending()
                        self.at_eof = True
                        self._wake_receive_waiter()
                    return
                await self._buffer_received(data)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            # A provider reader can wake with a generic exception for the
            # very same reset whose wire code the event handler is reporting.
            if self._peer_event_task is None:
                await self._terminate_from_stream_error(exc)

    def _decoded_eof(self):
        return self.at_eof

    def _discard_frame_reader(self):
        if self.framer_stack is None:
            return
        if self._reader_task is not None and self._reader_task is not current_task_or_none():
            self._reader_task.cancel()
        self._discard_decoded()
        self.framer_stack.discard_input()

    def _interrupt_candidate(self, error):
        # Until Ready this stream is just one attempt. A wire failure must
        # wake Framer Start, not fail the Connection or its queued Sends.
        if self._open_task is None:
            return False
        if self._open_error is None:
            self._open_error = error or ConnectionError("QUIC stream closed during establishment")
            if self._open_task is not current_task_or_none() and not self._open_task.cancelling():
                self._open_task.cancel()
        return True

    async def active_open_stream(self):
        if self.can_receive and self.framer_stack is not None:
            # A Framer can defer readiness until it parses peer setup bytes.
            self._reader_task = self.loop.create_task(self._pump_reader())
        if self.connection._pending_clone_properties is None:
            self._open_task = asyncio.current_task()
        try:
            if not await self._activate_candidate():
                return False
        except asyncio.CancelledError:
            if self._open_error is not None:
                raise self._open_error from None
            raise
        finally:
            self._open_task = None
        # Only the winner may publish its validated path to the Connection
        # and its group. Other candidates may still be starting Framers.
        self.association._attach_connection(self.connection)
        self._commit_clone_properties()
        self.connection.quic_association = self.association
        if self.can_receive and self._reader_task is None:
            self._reader_task = self.loop.create_task(self._pump_reader())
        if self.local_endpoint and self.remote_endpoint and self.remote_endpoint.address:
            self.connection.note_path_change(
                local_address=self.local_endpoint.address,
                local_port=self.local_endpoint.port,
                remote_address=self.remote_endpoint.address,
                remote_port=self.remote_endpoint.port,
            )
        self.connection._mark_ready()
        return True

    async def passive_open_stream(self):
        self.connection.protocol = self.protocol_name
        self.connection.quic_association = self.association
        self.connection.local_endpoint = self.local_endpoint
        self.connection.remote_endpoint = self.remote_endpoint
        if self.can_receive:
            self._reader_task = self.loop.create_task(self._pump_reader())
        await self._start_framers()
        self._select_transport()
        self._commit_candidate()
        if self.listener is not None:
            if not self.listener._deliver_connection(self.connection):
                await self.close()

    async def write(self, data, message_context, end_of_message, send_call_id=None):
        logger.info("Writing QUIC stream data.")
        written = await self.write_before_ready(data, message_context, end_of_message)
        self.connection._queue_send_event(
            "sent" if written else "expired",
            message_context,
            send_call_id=send_call_id,
        )

    @staticmethod
    def _remaining_lifetime(context):
        if context is not None and context.created_at is not None and context.lifetime is not None:
            return context.created_at + context.lifetime - time.monotonic()
        return None

    async def write_before_ready(
        self,
        data,
        message_context,
        end_of_message,
    ):
        remaining = self._remaining_lifetime(message_context)
        if remaining is not None and remaining <= 0:
            return False
        self.association.check_fragmentation(self, message_context)
        # Enqueue synchronously: an expiring write must not overtake, or be
        # overtaken by, an unlimited-lifetime write on this reliable stream.
        turn = self.loop.create_future()
        self._write_turns.append(turn)
        try:
            if self._write_turns[0] is not turn:
                try:
                    await asyncio.wait_for(turn, remaining)
                except asyncio.TimeoutError:
                    return False
            if self._raw_closed:
                raise ConnectionError("The QUIC stream is closed")
            if not self.can_send:
                raise RuntimeError("The QUIC stream is receive-only")
            if isinstance(data, str):
                data = data.encode()
            size = None
            if self.framer_stack is not None:
                if isinstance(data, (bytearray, memoryview)):
                    data = bytes(data)
                size = len(data) if isinstance(data, bytes) else None
                while True:
                    if self._raw_closed or self.connection._is_terminal():
                        raise ConnectionError("The QUIC stream is closed")
                    remaining = self._remaining_lifetime(message_context)
                    if remaining is not None and remaining <= 0:
                        return False
                    delay = self._framed_send_delay(size)
                    if not delay:
                        break
                    try:
                        await asyncio.wait_for(self._rate_changed.wait(), min(delay, remaining)
                                               if remaining is not None else delay)
                    except asyncio.TimeoutError:
                        pass
                data = await self._frame_outbound(data, message_context, end_of_message)
            if not await self._write_raw(data, message_context, payload_size=size):
                return False
            if message_context.final and end_of_message:
                self.writer.write_eof()
                self._update_delivery_timeout()
                if self.association.protocol is not None:
                    self.association.protocol.transmit()
            return True
        finally:
            was_first = self._write_turns[0] is turn
            self._write_turns.remove(turn)
            if was_first and self._write_turns and not self._write_turns[0].done():
                self._write_turns[0].set_result(None)

    def _framed_send_delay(self, size):
        if size is None and self._send_window.byte_limit is not None:
            raise TypeError("maxSendRate requires a byte payload for a framed QUIC Send")
        return self._send_window.whole_payload_delay(self.loop.time(), size or 0)

    async def _write_raw(self, data, message_context=None, *, payload_size=None):
        if isinstance(data, str):
            data = data.encode()
        if self._sender is None:
            # Retain the delivery state from the first write: aioquic may
            # retire the stream before Close after an acknowledged Final Send.
            self._sender = self.association.protocol._quic._streams[self.stream_id].sender
        if self.framer_stack is not None:
            # A control write must not interleave with a partially admitted frame.
            async with self._framed_wire_lock:
                return await self.association.write_stream_data(self, data, message_context, payload_size=payload_size)
        return await self.association.write_stream_data(self, data, message_context)

    def _mark_writer_adapter_closed(self):
        stream_adapter = getattr(
            self.writer,
            "transport",
            getattr(self.writer, "_transport", None),
        )
        if hasattr(stream_adapter, "_closing"):
            stream_adapter._closing = True
        # Newer aioquic tracks send closure with a Future instead. Our
        # low-level RESET_STREAM preserves the TAPS error code but bypasses
        # the adapter. Do not let StreamWriter.__del__ send a second FIN.
        closed = getattr(stream_adapter, "_closed", None)
        discard = getattr(stream_adapter, "_discard_if_finished", None)
        if isinstance(closed, asyncio.Future) and not closed.done() and callable(discard):
            stream_adapter._eof = True
            closed.set_result(None)
            discard()

    def _signal_stream_shutdown(
        self,
        *,
        abort,
        error_code,
        peer_operation=None,
    ):
        protocol = self.association.protocol
        if (
            protocol is None
            or self.association._terminated
            or self.stream_id is None
        ):
            return
        quic = protocol._quic
        if peer_operation == "reset":
            if self.can_send:
                try:
                    quic.reset_stream(self.stream_id, error_code)
                except (AssertionError, ValueError):
                    pass
        elif peer_operation == "stop-sending":
            if self.can_receive:
                try:
                    quic.stop_stream(self.stream_id, error_code)
                except (AssertionError, ValueError):
                    pass
        else:
            if self.can_send:
                try:
                    if abort:
                        self._mark_writer_adapter_closed()
                        quic.reset_stream(self.stream_id, error_code)
                    elif self.writer is not None:
                        self.writer.close()
                except (AssertionError, ValueError):
                    pass
            else:
                self._mark_writer_adapter_closed()
            if self.can_receive:
                try:
                    quic.stop_stream(self.stream_id, error_code)
                except (AssertionError, ValueError):
                    pass
        protocol.transmit()

    async def _close_raw(
        self,
        *,
        abort=False,
        error_code=0,
        reason="",
        peer_operation=None,
        abort_association_if_unused=False,
    ):
        async with self._raw_close_lock:
            if self._raw_closed:
                return
            self._raw_closed = True
            self._cancel_delivery_timeout()
            # A FIN on an unused stream would make a failed open appear
            # as a successful empty stream to the peer (especially for uni,
            # where no STOP_SENDING can follow).
            if (self.connection._pending_clone_properties is not None
                    or self.connection.quic_association is not self.association):
                abort = True
                error_code = QUIC_TAPS_ABORT_ERROR_CODE
            self._signal_stream_shutdown(
                abort=abort,
                error_code=error_code,
                peer_operation=peer_operation,
            )
            self._mark_writer_adapter_closed()
            await self._cancel_send_tasks()
            if (self._reader_task is not None and self._reader_task is not current_task_or_none()
                    and not self._draining_receives):
                self._reader_task.cancel()
                await asyncio.gather(self._reader_task, return_exceptions=True)
            if not self._draining_receives:
                self._discard_frame_reader()
            self.association.remove_stream(self)
            self._sender = None
            if (
                self.association._should_close_if_unused()
                and not self.association._terminated
            ):
                if abort_association_if_unused:
                    await self.association.abort_association(
                        reason or "Last QUIC stream aborted"
                    )
                else:
                    await self.association._close_if_unused()

    async def close(self):
        logger.info("Closing QUIC stream.")
        self._discard_frame_reader()
        try:
            await self._stop_framers()
        except BaseException as error:
            await self.abort(error)
            raise
        if self._draining_receives:
            self.connection._report_closed()
            return
        if self._sender is not None and not self._raw_closed and self._peer_event_task is None:
            self.writer.write_eof()
            self._update_delivery_timeout()
            self.association.protocol.transmit()
            # Sent only hands data to aioquic. Keep the stream registered so
            # it can retransmit until the contiguous data and FIN are ACKed.
            while self._delivery_pending() and not self._raw_closed and self._peer_event_task is None:
                # Some providers reset on STOP_SENDING after FIN without
                # emitting another event. That FIN can no longer be ACKed.
                if self._sender._reset_error_code is not None:
                    self.peer_stream_event(self._sender._reset_error_code, "stop-sending")
                    break
                waiter = self.association._new_transport_state_waiter()
                await self.association._wait_for_transport_state_change(waiter)
        if self._raw_closed or self._peer_event_task is not None:
            await self.connection.wait_closed()
            return
        await self._close_raw()
        self.connection._report_closed()

    def _delivery_pending(self):
        sender = self._sender
        return sender is not None and (
            sender._buffer_start < sender._buffer_stop
            or (sender._buffer_fin is not None and not sender._acked_fin)
        )

    def _cancel_delivery_timeout(self):
        if self._delivery_timer is not None:
            self._delivery_timer.cancel()
            self._delivery_timer = None
            self._delivery_progress_at = None
            self.association._timed_streams.discard(self)

    def _update_delivery_timeout(self):
        if (self._delivery_timeout == "Disabled" or self._raw_closed or self._peer_event_task is not None
                or not self._delivery_pending() or self._sender._reset_error_code is not None
                or self.connection._is_terminal()):
            self._cancel_delivery_timeout()
            return
        # Only contiguous stream ACKs advance the clock, not new writes,
        # retransmissions, or acknowledgments beyond a gap.
        offset = self._sender._buffer_start
        if self._delivery_progress_at is None or offset != self._acked_offset:
            self._acked_offset = offset
            self._delivery_progress_at = self.loop.time()
        deadline = self._delivery_progress_at + self._delivery_timeout
        if self._delivery_timer is not None:
            # Defer extensions until the existing timer fires rather than
            # allocating a new timer for every ACK.
            if self._delivery_timer.when() <= deadline:
                return
            self._delivery_timer.cancel()
        self.association._timed_streams.add(self)
        self._delivery_timer = self.loop.call_at(deadline, self._check_delivery_timeout)

    def _check_delivery_timeout(self):
        deadline = self._delivery_progress_at + self._delivery_timeout
        if self.loop.time() < deadline:
            self._delivery_timer = self.loop.call_at(deadline, self._check_delivery_timeout)
            return
        self._cancel_delivery_timeout()
        self.connection.abort(TimeoutError(
            f"QUIC stream {self.stream_id} delivery stalled for {self._delivery_timeout}s (connTimeout)"
        ))

    async def abort(self, reason="QUIC stream aborted"):
        await self._close_raw(
            abort=True,
            error_code=QUIC_TAPS_ABORT_ERROR_CODE,
            reason=str(reason),
            abort_association_if_unused=True,
        )

    def peer_stream_event(self, error_code, operation):
        if self._raw_closed or self._peer_event_task is not None:
            return
        self._cancel_delivery_timeout()
        if error_code or self._delivery_pending():
            self._peer_error = QuicStreamError(self.stream_id, error_code, operation)
        if self._interrupt_candidate(self._peer_error):
            return
        self._peer_event_task = self.association.create_background_task(
            self._handle_peer_stream_event(error_code, operation)
        )

    async def _stop_peer_framers(self):
        try:
            await self._stop_framers()
        except Exception:
            logger.exception("Failed to stop Framer after a QUIC stream event")

    async def _handle_peer_stream_event(self, error_code, operation):
        drain = self._peer_error is None and self._drain_receives_after_fin()
        if not drain:
            self._discard_frame_reader()
            await self._stop_peer_framers()
        await self._close_raw(
            abort=bool(error_code),
            error_code=error_code,
            peer_operation=operation,
        )
        if self._peer_error is not None:
            self.connection._report_connection_error(
                self._peer_error,
                suggest_reestablishment=False,
            )
        elif not drain:
            self.connection._report_closed()

    def _drain_receives_after_fin(self):
        if self._draining_receives:
            return True
        if (self._recv_window.byte_limit is None or self.connection._close_requested
                or not getattr(self.reader, "_pytaps_received_fin", False)):
            return False
        pending = tuple(w for w in self.connection._receive_waiters if not w.done())
        if not pending:
            return False
        # All stream bytes are already local. Release QUIC resources now,
        # but let the outstanding Receives finish admission (or be cancelled).
        self._draining_receives = True
        self.can_send = False

        def drained(_):
            if self._draining_receives and all(w.done() for w in pending):
                self._draining_receives = False
                if self._reader_task is not None:
                    self._reader_task.cancel()
                self._discard_frame_reader()
                if self.framer_stack is not None:
                    self.loop.create_task(self._stop_peer_framers())
                self.connection._report_closed()

        for waiter in pending:
            waiter.add_done_callback(drained)
        return True

    async def _terminate_from_stream_error(self, error):
        if self._interrupt_candidate(error):
            return
        await self._close_raw(
            abort=True,
            error_code=QUIC_TAPS_ABORT_ERROR_CODE,
        )
        self.connection._report_connection_error(
            error,
            suggest_reestablishment=False,
        )

    def association_terminated(self, error):
        if self._raw_closed and self.connection._is_terminal():
            return
        # A local last-stream close can also tear down the association.
        # Only members still using it at termination need pool recovery.
        self.association_lost = not self._raw_closed and not self.connection._close_requested
        # Association termination can cancel a concurrent stream cleanup
        # before it has published its terminal event.
        error = error or self._peer_error
        if error is None and self._delivery_pending():
            error = ConnectionError("QUIC association closed before stream delivery was acknowledged")
        self._raw_closed = True
        self._cancel_delivery_timeout()
        self._sender = None
        self._mark_writer_adapter_closed()
        drain = error is None and self._drain_receives_after_fin()
        if not drain and self._reader_task is not None:
            self._reader_task.cancel()
        if not drain:
            self._discard_frame_reader()
        for task in list(self._send_tasks):
            task.cancel()
        if self._interrupt_candidate(error):
            return
        if error is not None:
            self.connection._report_connection_error(
                error,
                suggest_reestablishment=False,
            )
        elif not drain:
            self.connection._report_closed()


class QuicDatagramTransport(FramedDatagramTransport):
    def _write_shutdown_pending(self):
        return self._raw_closed

    def __init__(
        self,
        connection,
        local_endpoint=None,
        remote_endpoint=None,
        *,
        association,
        listener=None,
    ):
        super().__init__(connection, local_endpoint, remote_endpoint)
        self.protocol_name = "quic"
        self.message_based = True
        self.association = association
        self.listener = listener
        self._raw_close_lock = asyncio.Lock()
        self._raw_closed = False
        self._pending_rate_charge = 0

    @property
    def raw_closed(self):
        return self._raw_closed

    def apply_connection_properties(self, *, strict_property=None):
        previous_limit = self._send_window.byte_limit
        self._apply_datagram_rates()
        self.association.apply_keep_alive(self)
        self.association.apply_capacity_profile(self)
        self._record_property_effect("noFragmentation", self.association.fragmentation_effect)
        self.association._set_receive_cap(self, self._recv_window.byte_limit is not None)
        if self._send_window.byte_limit != previous_limit:
            self.association._reset_datagram_delivery_window()
        policy = self.connection.transport_properties.get(
            "multipathPolicy"
        )
        multipath = self.connection.transport_properties.get("multipath")
        if multipath == "Disabled":
            effect = "inactive:multipath-disabled"
        elif policy == "Handover":
            effect = "enforced-handover"
        else:
            effect = "unsupported-concurrent-policy"
        self.connection._backend_property_effects["multipathPolicy"] = effect

    def _wake_datagram_writers(self):
        super()._wake_datagram_writers()
        if self._send_window.byte_limit is None:
            self._pending_rate_charge = 0
        # A writer blocked on provider capacity may now exceed a lowered cap.
        self.association._wake_transport_waiters()

    def _datagram_queue_drained(self):
        if self._pending_rate_charge:
            self._send_window.record(self.loop.time(), self._pending_rate_charge)
            self._pending_rate_charge = 0

    @property
    def can_send(self):
        return self.association.supports_datagrams

    @property
    def can_receive(self):
        return self.association.max_received_datagram_payload > 0

    def message_size_limits(self):
        maximum = self.association.max_datagram_payload
        return {
            "singularTransmissionMsgMaxLen": maximum,
            "sendMsgMaxLen": maximum,
            "recvMsgMaxLen": self.association.max_received_datagram_payload,
        }

    async def active_open_datagram(self):
        if not await self._activate_candidate():
            return False
        self.association._attach_connection(self.connection)
        self._commit_clone_properties()
        self.connection.quic_association = self.association
        self.connection._mark_ready()
        return True

    async def passive_open_datagram(self):
        self.connection.protocol = self.protocol_name
        self.connection.quic_association = self.association
        self.connection.local_endpoint = self.local_endpoint
        self.connection.remote_endpoint = self.remote_endpoint
        await self._start_framers()
        self._select_transport()
        self._commit_candidate()
        if self.listener is not None:
            if not self.listener._deliver_connection(self.connection):
                await self.close()

    async def write(
        self,
        data,
        message_context,
        end_of_message,
        send_call_id=None,
    ):
        admitted = await self.write_before_ready(
            data,
            message_context,
            end_of_message,
        )
        self.connection._queue_send_event(
            "sent" if admitted else "expired",
            message_context,
            send_call_id=send_call_id,
        )

    async def write_before_ready(
        self,
        data,
        message_context,
        end_of_message,
    ):
        if self._raw_closed:
            raise ConnectionError("The QUIC datagram channel is closed")
        if not end_of_message:
            raise ValueError(
                "QUIC DATAGRAM does not support partial Message sends"
            )
        self.association.check_fragmentation(self, message_context)
        prepared = await self._prepare_datagram_send(data, message_context, end_of_message)
        if prepared is None:
            return False
        wire, payload_size = prepared
        return await self.association.send_datagram(self, wire, message_context, payload_size=payload_size)

    async def _write_raw(self, data):
        # Out-of-band Framer control still obeys wire size and provider capacity.
        return await self.association.send_datagram(self, data, None, payload_size=0)

    def datagram_received(self, data, *, is_early_data=False):
        if self._raw_closed or self._input_closed or self.connection._is_terminal() or self._receive_queue_full(len(data)):
            return
        self.connection._mark_first_message()
        context = self._new_message_context(end_of_message=True)
        context.reliable = False
        context.ordered = False
        context.is_early_data = is_early_data
        self._enqueue_datagram(bytes(data), context)

    async def _close_raw(
        self,
        *,
        abort=False,
        reason="",
        abort_association_if_unused=False,
    ):
        async with self._raw_close_lock:
            if self._raw_closed:
                return
            self._raw_closed = True
            self._stop_decoder()
            self._clear_datagrams()
            await self._cancel_send_tasks()
            self.association.remove_datagram(self)
            if (
                self.association._should_close_if_unused()
                and not self.association._terminated
            ):
                if abort and abort_association_if_unused:
                    await self.association.abort_association(
                        reason or "Last QUIC datagram channel aborted"
                    )
                else:
                    await self.association._close_if_unused()

    async def close(self):
        logger.info("Closing QUIC datagram channel.")
        self._stop_decoder()
        await self._stop_framers()
        await self._close_raw()
        self.connection._report_closed()

    async def abort(self, reason="QUIC datagram channel aborted"):
        await self._close_raw(
            abort=True,
            reason=str(reason),
            abort_association_if_unused=True,
        )

    def association_terminated(self, error):
        if self._raw_closed:
            return
        self._raw_closed = True
        self._stop_decoder()
        self._clear_datagrams()
        for task in list(self._send_tasks):
            task.cancel()
        if error is None:
            self.connection._report_closed()
        else:
            self.connection._report_connection_error(
                error,
                suggest_reestablishment=False,
            )


def _tcp_ip_family(sock):
    """IPv4-mapped TCP peers use IPv4 headers even on a dual-stack socket."""
    family = getattr(sock, "family", None)
    if family == socket.AF_INET6:
        try:
            if ipaddress.IPv6Address(sock.getpeername()[0]).ipv4_mapped is not None:
                family = socket.AF_INET
        except (AttributeError, OSError, ValueError):
            return None
    return family


def _tcp_pmtu_option(sock):
    # Datagram DONTFRAG options are not portable to TCP. In particular,
    # Darwin can accept the option while TCP still chooses its own DF policy.
    if sys.platform != "linux" or sock is None:
        return None
    family = _tcp_ip_family(sock)
    # Linux UAPI constants are not all exported by older Python versions.
    if family == socket.AF_INET:
        return (socket.IPPROTO_IP, getattr(socket, "IP_MTU_DISCOVER", 10),
                getattr(socket, "IP_PMTUDISC_DO", 2), "applied:IP_MTU_DISCOVER")
    if family == socket.AF_INET6:
        return (socket.IPPROTO_IPV6, getattr(socket, "IPV6_MTU_DISCOVER", 23),
                getattr(socket, "IPV6_PMTUDISC_DO", 2), "applied:IPV6_MTU_DISCOVER")
    return None


class TcpTransport(FramedStreamTransport):
    # Give asyncio a chance to apply backpressure even for one large Send.
    WRITE_CHUNK_SIZE = 64 * 1024

    def __init__(
        self,
        connection,
        local_endpoint=None,
        remote_endpoint=None,
        *,
        protocol_name="tcp",
    ):
        super().__init__(connection, local_endpoint, remote_endpoint)
        self.protocol_name = protocol_name
        self.fast_open_prefix = None
        self.fast_open_unavailable = self.framer_stack is not None
        self._write_paused = False
        self._write_waiters = deque()
        self._frame_in_progress = False
        self._rate_paused_reading = False
        self._framer_feeds = 0
        self._next_rtt_poll = 0.0
        self._delivery_timer = None
        self._delivery_estimator = None
        self._receive_estimator = None
        self._tls_session_key = self._tls_offered_id = self._pending_tls_ticket = None
        self._default_keep_idle = None
        self._pmtu_option = None
        self._persist_timeout = None
        self._persist_timer = None
        self._persist_since = None
        self._persist_seq = None

    def ensure_no_fragmentation(self):
        # TCP can coalesce or retransmit bytes long after write() returns.
        # Enable strict PMTU discovery on demand and never toggle it back.
        sock = self._transport_socket()
        if self._pmtu_option is not None:
            level, option, required, effect = self._pmtu_option
            try:
                current = sock.getsockopt(level, option)
                if current != required:
                    sock.setsockopt(level, option, required)
                    current = sock.getsockopt(level, option)
                if current == required:
                    self._record_property_effect("noFragmentation", effect)
                    return True
            except (AttributeError, OSError):
                pass
        self._record_property_effect("noFragmentation", "unsupported")
        return False

    def _sample_tcp_ingress(self, size):
        conn = self.connection
        if (TCP_RECEIVE_SOURCE is None or self._recv_window.byte_limit is not None
                or conn.state is not ConnectionState.ESTABLISHED
                or not conn.transports or conn.transports[0] is not self):
            return
        now = self.loop.time()
        if self._receive_estimator is None:
            self._receive_estimator = ReceiveRateEstimator()
        if not self._receive_estimator.should_poll(size, now):
            return
        received = read_received_bytes(self._transport_socket())
        if received is None:
            self._receive_estimator.observe(None, None, now)
            return
        local = self.transport.get_extra_info("sockname")
        remote = self.transport.get_extra_info("peername")
        if not local or not remote:
            self._receive_estimator = None
            return
        network = conn._performance_network_id()
        rate = self._receive_estimator.observe((local, remote, network), received, now)
        if rate is not None:
            conn.connection_context.record_performance_observation(
                local, remote, self.protocol_name, network_id=network,
                recv_throughput_bps=rate, source=TCP_RECEIVE_SOURCE,
            )

    def _sample_tcp_rtt(self):
        conn = self.connection
        if (conn.state is not ConnectionState.ESTABLISHED
                or not conn.transports or conn.transports[0] is not self):
            return
        now = self.loop.time()
        if now < self._next_rtt_poll:
            return
        # Bound syscalls even when the kernel cannot provide a sample.
        self._next_rtt_poll = now + 1
        sample = read_tcp_rtt(self._transport_socket())
        if sample is None:
            return
        local = self.transport.get_extra_info("sockname")
        remote = self.transport.get_extra_info("peername")
        if not local or not remote:
            return
        rtt, variation, source = sample
        conn.connection_context.record_performance_observation(
            local, remote, self.protocol_name, network_id=conn._performance_network_id(),
            rtt=rtt, rtt_variation=variation, source=source,
        )

    def _commit_candidate(self):
        super()._commit_candidate()
        if self.fast_open_unavailable:
            self.connection._protocol_capabilities["zeroRttMsg"] = False

    def finish_passive_open(self, listener):
        accepted = super().finish_passive_open(listener)
        if accepted:
            self._sample_tcp_rtt()
        return accepted

    def _schedule_framer_feed(self, data=None, context=None):
        self._framer_feeds += 1

        async def feed():
            try:
                if not self._discard_framed_input and not self.connection._is_terminal():
                    if data is None:
                        await self.framer_stack.drain_pending()
                    else:
                        await self.framer_stack.feed_received(data, context, False)
            except FramerFailed as error:
                await self._fail_from_framer(error)
            finally:
                self._framer_feeds -= 1
                self._update_read_flow()
                self._wake_receive_waiter()

        self.loop.create_task(feed())

    def _update_read_flow(self):
        # Keep unadmitted input in TCP's flow-controlled socket rather than
        # accumulating an unlimited queue of asyncio data_received callbacks.
        pause = (self._recv_window.byte_limit is not None
                 and len(self.recv_buffer or b"") > self._recv_admitted)
        if self.framer_stack is not None:
            if self._discard_framed_input or self.connection._is_terminal():
                return
            if self.framer_stack.delivery_deferred and not self._decoded_queue_full() and not self._framer_feeds:
                self.framer_stack.delivery_deferred = False
                self._schedule_framer_feed()
            pause = self._recv_window.byte_limit is not None and (self._decoded_queue_full() or self._framer_feeds > 0)
        if (pause != self._rate_paused_reading and self.transport is not None
                and not self._raw_close_waiter.done()):
            if pause:
                self.transport.pause_reading()
            else:
                self.transport.resume_reading()
            self._rate_paused_reading = pause

    async def active_open(self, transport):
        self.transport = transport
        logger.info("Connected successfully on TCP.")
        if self.protocol_name == "tls-tcp" and self.remote_endpoint.binding:
            binding = self.remote_endpoint.binding
            offers = binding.offers(self.connection.security_parameters, self.remote_endpoint)["tls-tcp"]
            negotiated = transport.get_extra_info("ssl_object").selected_alpn_protocol()
            # Only HTTPS has an implicit HTTP/1.1 mode on a non-ALPN peer.
            if negotiated is None and binding.rdtype == "HTTPS":
                negotiated = "http/1.1"
            if negotiated not in offers:
                raise ssl.SSLError("TLS peer did not negotiate a supported application protocol")
        if not await self._activate_candidate():
            return
        if self._tls_session_key is not None:
            policy = self.connection.security_parameters
            self._pending_tls_ticket = self.connection.connection_context._tls_client_sessions.store(
                self._tls_session_key, transport.get_extra_info("ssl_object"),
                policy.session_cache_capacity, policy.session_cache_lifetime, self._tls_offered_id,
            )
        self._mark_socket_ready(stream_prefix=self.fast_open_prefix)
        self._sample_tcp_rtt()

    def _capture_tls_ticket(self):
        if self._pending_tls_ticket is not None and self._pending_tls_ticket.capture() is not None:
            self._pending_tls_ticket = None

    async def write(self, data, message_context, end_of_message, send_call_id=None):
        """ Send tcp data
        """
        logger.info("Writing TCP data.")
        if isinstance(data, str):
            data = data.encode()
        if self.framer_stack is None:
            written = await self._write_raw(data, message_context)
        else:
            written = await self._write_framed(data, message_context, end_of_message)
        if not written:
            self.connection._queue_send_event("expired", message_context, send_call_id=send_call_id)
            return
        if message_context.final and end_of_message:
            can_write_eof = getattr(self.transport, "can_write_eof", None)
            if callable(can_write_eof) and can_write_eof():
                self.transport.write_eof()
        logger.info("Data written successfully.")
        self._sample_tcp_rtt()
        if isinstance(data, (bytes, bytearray, memoryview)) and len(data) >= 65536:
            self._arm_delivery_poll()
        self.connection._queue_send_event(
            "sent",
            message_context,
            send_call_id=send_call_id,
        )
        return

    def _decoded_eof(self):
        eof = self._framer_eof_task
        if eof is not None and eof.done() and not self._framer_feeds:
            eof.result()
            return True
        return False

    def pause_writing(self):
        self._write_paused = True
        self._arm_delivery_poll()

    def _arm_delivery_poll(self):
        if SEND_POLL_INTERVAL is not None and self._delivery_timer is None and self._send_window.byte_limit is None:
            self._delivery_timer = self.loop.call_later(SEND_POLL_INTERVAL, self._poll_delivery)

    def _stop_delivery_poll(self):
        if self._delivery_timer is not None:
            self._delivery_timer.cancel()
            self._delivery_timer = None
        self._delivery_estimator = None

    def _poll_delivery(self):
        self._delivery_timer = None
        estimator, self._delivery_estimator = self._delivery_estimator, None
        conn = self.connection
        if (self._send_window.byte_limit is not None
                or conn.state is not ConnectionState.ESTABLISHED
                or not conn.transports or conn.transports[0] is not self):
            return
        counters = read_delivery_counters(self._transport_socket())
        if counters is None:
            return
        if not counters.notsent:
            # asyncio can still be backpressured when the kernel hands its
            # last queued bytes to the qdisc. Discard this window, not the
            # next chance to observe a kernel backlog.
            if self._write_paused:
                self._arm_delivery_poll()
            return
        now = self.loop.time()
        local = self.transport.get_extra_info("sockname")
        remote = self.transport.get_extra_info("peername")
        if not local or not remote:
            return
        network = conn._performance_network_id()
        self._delivery_estimator = estimator or (
            DarwinSendRateEstimator() if isinstance(counters, DarwinDeliveryCounters) else SendRateEstimator()
        )
        rate = self._delivery_estimator.observe((local, remote, network), counters, now)
        if rate is not None:
            conn.connection_context.record_performance_observation(
                local, remote, self.protocol_name, network_id=network,
                send_throughput_bps=rate, source=self._delivery_estimator.source,
            )
        self._arm_delivery_poll()

    def eof_received(self):
        self._capture_tls_ticket()
        super().eof_received()
        if self._framer_eof_task is not None:
            self._framer_eof_task.add_done_callback(lambda _: self._wake_receive_waiter())
        # A plain TCP FIN closes only the peer's write half. Returning None
        # here makes asyncio close our write half too, before we can reply.
        return self.protocol_name == "tcp" and not self.connection._close_requested

    def resume_writing(self):
        self._write_paused = False
        self._wake_next_writer()

    def _wake_next_writer(self):
        if self._write_waiters and not self._write_paused:
            self._write_waiters[0].set()

    def connection_lost(self, exc):
        self._stop_delivery_poll()
        self._stop_persist_poll()
        super().connection_lost(exc)
        self.resume_writing()

    def _report_connection_lost(self, exc):
        if (exc is None and self.at_eof and (self.recv_buffer or self.framer_buffer or self._framer_feeds)
                and self._recv_window.byte_limit is not None and not self.connection._close_requested):
            pending = tuple(w for w in self.connection._receive_waiters if not w.done())
            if pending:
                # TLS close_notify can finish the underlying socket before
                # an outstanding Receive has admitted its last plaintext.
                self.can_send = False

                def drained(_):
                    if all(w.done() for w in pending):
                        self._discard_decoded()
                        self.connection._report_closed()

                for waiter in pending:
                    waiter.add_done_callback(drained)
                return
        self._discard_decoded()
        super()._report_connection_lost(exc)

    @contextmanager
    def _write_turn(self, *, control=False):
        turn = asyncio.Event()
        # A Framer control write holds the Framer stack lock. It must not
        # queue behind an application Send waiting to enter that same stack.
        if control and self._frame_in_progress:
            # Never splice control bytes into an already started frame.
            self._write_waiters.insert(1, turn)
        elif control:
            self._write_waiters.appendleft(turn)
        else:
            self._write_waiters.append(turn)
        try:
            yield turn
        finally:
            self._write_waiters.remove(turn)
            self._wake_next_writer()

    def _write_shutdown_pending(self):
        return self._raw_close_waiter.done() or (
            isinstance(self.transport, asyncio.BaseTransport) and self.transport.is_closing()
        )

    def _can_write_now(self, turn):
        if self._write_shutdown_pending() or self.connection._is_terminal():
            raise ConnectionError("TCP connection closed before write completed")
        return not self._write_paused and self._write_waiters[0] is turn

    async def _wait_write_wakeup(self, turn, delay, context):
        if context is not None and context.lifetime is not None:
            expiry = context.created_at + context.lifetime - time.monotonic()
            delay = expiry if delay is None else min(delay, expiry)
        try:
            await asyncio.wait_for(turn.wait(), delay)
        except asyncio.TimeoutError:
            pass  # Recheck the live rate, remaining budget, and lifetime.

    async def _write_framed(self, data, context, end_of_message):
        if isinstance(data, (bytearray, memoryview)):
            data = bytes(data)
        payload_size = len(data) if isinstance(data, bytes) else None
        frame = None
        with self._write_turn() as turn:
            while True:
                turn.clear()
                writable = self._can_write_now(turn)
                if context.is_expired():
                    return False
                delay = None
                if writable:
                    if self._send_window.byte_limit is not None and payload_size is None:
                        raise TypeError("maxSendRate requires a byte payload for a framed TCP Send")
                    delay = self._send_window.whole_payload_delay(self.loop.time(), payload_size or 0)
                    if not delay:
                        if frame is None:
                            frame = await self._frame_outbound(data, context, end_of_message)
                            if isinstance(frame, str):
                                frame = frame.encode()
                            elif not isinstance(frame, bytes):
                                frame = bytes(memoryview(frame))
                            # A callback may suspend while the cap, socket or lifetime changes.
                            continue
                        self._frame_in_progress = True
                        try:
                            return await self._write_chunks(turn, frame, context, frame_charge=payload_size or 0)
                        finally:
                            self._frame_in_progress = False
                await self._wait_write_wakeup(turn, delay, context)

    async def _write_raw(self, data, message_context=None):
        if isinstance(data, str):
            data = data.encode()
        elif isinstance(data, (bytearray, memoryview)):
            data = bytes(data)
        control = self.framer_stack is not None and message_context is None
        with self._write_turn(control=control) as turn:
            if not control:
                return await self._write_chunks(turn, data, message_context)
            while not self._can_write_now(turn):
                turn.clear()
                await turn.wait()
            self.transport.write(data)
            self._arm_persist_poll()
            return True

    async def _write_chunks(self, turn, data, context, *, frame_charge=None):
        offset = 0
        if self.fast_open_prefix is not None and self.fast_open_prefix[0] is context:
            _, offset, _ = self.fast_open_prefix
            self.fast_open_prefix = None
            if offset == len(data):
                return True
        framed = frame_charge is not None
        while True:
            turn.clear()
            writable = self._can_write_now(turn)
            delay = None
            # Neither expiry nor a change in rate may truncate a committed frame.
            if not offset and context is not None and context.is_expired():
                return False
            if writable:
                size = min(self.WRITE_CHUNK_SIZE, len(data) - offset)
                if not framed:
                    size, delay = self._send_window.allowance(self.loop.time(), size)
                if size or not data:
                    chunk = data if size == len(data) else memoryview(data)[offset:offset + size]
                    self.transport.write(chunk)
                    self._arm_persist_poll()
                    # asyncio can swallow a socket error and schedule connection_lost
                    # for the next turn. Such a write did not accept the chunk.
                    if self._write_shutdown_pending():
                        raise ConnectionError("TCP connection closed during write")
                    self.connection._record_stream_write(context, offset + size, len(data), framed=framed)
                    if not framed or not offset:
                        self._send_window.record(self.loop.time(), frame_charge if framed else size)
                    offset += size
                    if offset == len(data):
                        return True
                    continue
            await self._wait_write_wakeup(turn, delay, None if offset else context)

    async def _close_raw(self):
        self._stop_delivery_poll()
        self._capture_tls_ticket()
        self._discard_decoded()
        if self.transport is not None:
            self.transport.close()

    def _apply_keep_alive(self, properties, *, strict_property):
        idle_option = getattr(socket, "TCP_KEEPIDLE", getattr(socket, "TCP_KEEPALIVE", None))
        if (self._default_keep_idle is None and idle_option is not None
                and properties.get("keepAlive") in {PreferenceLevel.REQUIRE, PreferenceLevel.PREFER}):
            # Remember the kernel default before a numeric override changes it.
            try:
                self._default_keep_idle = self._transport_socket().getsockopt(socket.IPPROTO_TCP, idle_option)
            except (AttributeError, OSError):
                pass
        interval, disabled = _keep_alive_interval(properties, self._default_keep_idle)
        strict = strict_property in {"keepAliveTimeout", "connTimeout"}
        # Set the idle period on an enabled socket so an already idle
        # connection can resume probing without another application write.
        applied = self._set_socket_option(
            socket.SOL_SOCKET, socket.SO_KEEPALIVE, int(not disabled),
            "keepAlive", disabled or "applied:SO_KEEPALIVE",
        )
        if strict and not applied:
            raise NotImplementedError("keepAliveTimeout is not supported by this TCP socket")
        if disabled:
            self._record_property_effect("keepAliveTimeout", disabled)
        elif interval is None:
            self._record_property_effect("keepAliveTimeout", "default:kernel")
        else:
            # TCP idle settings are integral seconds on Linux and Darwin.
            if idle_option is None or not self._set_socket_option(
                socket.IPPROTO_TCP, idle_option, max(1, int(interval)),
                "keepAliveTimeout", "applied:TCP_KEEPIDLE",
            ):
                self._record_property_effect("keepAliveTimeout", "unsupported")
                if strict:
                    raise NotImplementedError("keepAliveTimeout is not supported by this TCP socket")

    def _stop_persist_poll(self):
        if self._persist_timer is not None:
            self._persist_timer.cancel()
            self._persist_timer = None
        self._persist_since = self._persist_seq = None

    def _arm_persist_poll(self):
        if self._persist_timeout is not None and self._persist_timer is None:
            self._persist_timer = self.loop.call_later(min(0.05, self._persist_timeout), self._check_persist)

    def _check_persist(self):
        # XNU's PERSIST_TIMEOUT latches an absolute deadline on entry into
        # persist, so changing or disabling it during a stall isn't reliable.
        # Observe the socket send queue instead, never the asyncio write queue.
        self._persist_timer = None
        if self.connection._is_terminal() or self._raw_close_waiter.done():
            return
        counters = read_delivery_counters(self._transport_socket())
        if not isinstance(counters, DarwinDeliveryCounters) or not counters.buffered:
            self._stop_persist_poll()
            return
        if counters.notsent and (not counters.window or not counters.inflight):
            now = self.loop.time()
            if self._persist_seq != counters.next_seq:
                self._persist_since = now
                self._persist_seq = counters.next_seq
            elif now - self._persist_since >= self._persist_timeout:
                self.connection.abort(TimeoutError(errno.ETIMEDOUT, "TCP delivery stalled (connTimeout)"))
                return
        else:
            self._persist_since = self._persist_seq = None
        self._arm_persist_poll()

    def _apply_delivery_timeout(self, value, *, strict):
        enabled = value != "Disabled"
        if not enabled and not strict:
            return
        option = getattr(socket, "TCP_USER_TIMEOUT", None)
        darwin = option is None and sys.platform == "darwin"
        if darwin:
            # XNU's retransmission limit is in whole seconds, not milliseconds.
            option = getattr(socket, "TCP_RXT_CONNDROPTIME", 0x80)
        name = "TCP_RXT_CONNDROPTIME" if darwin else "TCP_USER_TIMEOUT"
        if option is None:
            self._record_property_effect("connTimeout", "unsupported")
            applied = False
        else:
            timeout = math.ceil(value * (1 if darwin else 1000)) if enabled else 0
            applied = self._set_socket_option(
                socket.IPPROTO_TCP, option, timeout, "connTimeout",
                f"applied:{name}" if enabled else f"disabled:{name}",
            )
        if not applied and strict:
            raise NotImplementedError("connTimeout is not supported by this TCP socket")
        if darwin and applied:
            self._persist_timeout = value if enabled else None
            if enabled:
                self._arm_persist_poll()
            else:
                self._stop_persist_poll()

    def apply_connection_properties(self, *, strict_property=None):
        # A failed clone is still a group member, but its dead socket must
        # not veto changes to the surviving siblings.
        if self.transport is None or self.connection._is_terminal():
            return
        properties = self.connection.transport_properties
        if strict_property is None:
            self._pmtu_option = _tcp_pmtu_option(self._transport_socket())
            if self._pmtu_option is None:
                self._record_property_effect("noFragmentation", "unsupported")
        self._apply_stream_rates()
        if self._recv_window.byte_limit is not None:
            self._receive_estimator = None
        if self._send_window.byte_limit is not None:
            self._stop_delivery_poll()
        elif self._write_paused:
            self._arm_delivery_poll()
        if strict_property in {None, "connCapacityProfile"}:
            self._apply_capacity_profile()
        if strict_property in {None, "keepAliveTimeout", "connTimeout"}:
            self._apply_keep_alive(properties, strict_property=strict_property)
        if strict_property in {None, "connTimeout"}:
            self._apply_delivery_timeout(properties.get("connTimeout"), strict=strict_property == "connTimeout")
        for property_name in {
            "tcp.userTimeoutValue",
            "tcp.userTimeoutEnabled",
            "tcp.userTimeoutChangeable",
        }:
            self._record_property_effect(
                property_name,
                "unsupported:RFC5482",
            )

    # Asyncio Callbacks

    """ ASYNCIO function that gets called when a new
        connection has been made, similar to TAPS ready callback.
    """

    def connection_made(self, transport):
        if self.connection.state == ConnectionState.ESTABLISHED:
            transport.close()
            self._open_task = self.loop.create_task(asyncio.sleep(0))
            return

        self.transport = transport
        # Check if its an incoming or outgoing connection
        if self.connection.active:
            security_parameters = self.connection.security_parameters
            if self.protocol_name == "tls-tcp" and security_parameters and security_parameters.pre_shared_key is not None:
                from .tls_psk import authenticated

                if not authenticated(transport.get_extra_info("ssl_object"), security_parameters):
                    self._open_error = ssl.SSLError("TLS peer did not authenticate with the external PSK")
                    transport.abort()
                    return
            if self.protocol_name == "tls-tcp" and security_parameters and any(security_parameters.algorithm_policy):
                from .tls_policy import PolicyTLSObject

                if not isinstance(transport.get_extra_info("ssl_object"), PolicyTLSObject):
                    self._open_error = ssl.SSLError("Event loop did not apply the TLS handshake policy")
                    transport.abort()
                    return
            if (
                self.protocol_name == "tls-tcp"
                and security_parameters is not None
                and (
                    security_parameters.pinned_server_certificates
                    or security_parameters.trust_verification_callback is not None
                )
            ):
                try:
                    ssl_object = transport.get_extra_info("ssl_object")
                    if ssl_object is None:
                        raise ssl.SSLCertVerificationError(
                            "TLS peer certificate is unavailable"
                        )
                    peer_chain = _presented_tls_certificate_chain(ssl_object)
                    if security_parameters.pinned_server_certificates:
                        security_parameters.verify_pinned_server_certificates(
                            peer_chain
                        )
                    # RFC 9622 Section 6.3.8: blocks establishment until the
                    # application has decided whether it trusts the peer.
                    security_parameters.run_trust_verification(peer_chain)
                except (TypeError, ValueError, ssl.SSLError) as exc:
                    # A rejected candidate has no application data to flush.
                    # Do not wait on the peer for a TLS close_notify exchange.
                    self._open_error = exc
                    transport.abort()
                    return
            self._open_task = self.loop.create_task(self.active_open(transport))
        else:
            self._open_task = self.loop.create_task(self.passive_open(transport))

    """ ASYNCIO function that gets called when new data is made available
        by the OS. Stores new data in buffer and triggers the receive waiter
    """

    def data_received(self, data):
        logger.info("Received %d bytes" % len(data))
        self._capture_tls_ticket()
        self._sample_tcp_rtt()
        self._sample_tcp_ingress(len(data))
        if self.current_message_context is None:
            self.current_message_context = self._new_message_context(
                end_of_message=False
            )
        else:
            self.current_message_context.end_of_message = False

        if self.framer_stack is not None:
            self._schedule_framer_feed(data, self.current_message_context)
            self._update_read_flow()
            return
        # See if we already have so data buffered
        if self.recv_buffer is None:
            self.recv_buffer = data
        else:
            self.recv_buffer = self.recv_buffer + data
        self._update_read_flow()
        self._wake_receive_waiter()
