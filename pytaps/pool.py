"""RFC 9623 section 7.1: one unordered Message Connection, private transports."""

import asyncio
from collections import deque
from copy import copy

from . import network_views
from .transportProperties import PreferenceLevel
from .transports import FramedPayloadReceiver, StreamTransport
from .utility import ConnectionState, path_satisfies_constraints


class PooledTransport(FramedPayloadReceiver, StreamTransport):
    """A pool is owned by a single Initiate, never keyed just by destination."""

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
        if any(props.get(name) != "Unlimited" for name in ("maxSendRate", "maxRecvRate")):
            raise NotImplementedError("Aggregate rate caps are not supported on pooled Connections")

    def __init__(self, connection, size):
        # The private stacks, not the multiplexer, own the Framers.
        connection.framers = ()
        super().__init__(connection)
        connection._pool = self
        self.target = size
        self._members = []
        self._live = deque()
        self._readers = set()
        self._credits = deque()
        self._stopping = False
        self._cleanup = None

    @property
    def size(self):
        return len(self._live)

    async def open(self):
        owner = self.connection
        try:
            template = owner._originating_preconnection.clone()
            template.connection_context = owner.connection_context.isolated()
            template._reuse_isolated_context = True
            template.ready = template.initiate_error = template.establishment_error = None
            first = await template.initiate()
            self._members.append(first)
            await first.wait_ready()
            # Clone pins the racing winner, its security parameters and view.
            # On QUIC this opens streams on the same authenticated association.
            for _ in range(self.target - 1):
                self._validate_member(first)
                member = await first.clone()
                self._members.append(member)
                await member.wait_ready()
            for member in self._members:
                self._validate_member(member)
                member.on_sent(self._sent)
                member.on_send_error(self._error)
                member.on_expired(self._expired)

            self._live.extend(self._members)
            owner.protocol = first.protocol
            owner.active = True
            owner._protocol_capabilities = dict(first._selected_protocol_details(),
                                               preserveOrder=False, preserveMsgBoundaries=True)
            owner._backend_property_effects = first._backend_property_effects.copy()
            self._select_path(first)
            owner._mark_ready()
            for member in self._members:
                task = self.loop.create_task(self._pump(member))
                self._readers.add(task)
                task.add_done_callback(self._readers.discard)
        except BaseException as error:
            await self._shutdown(abort=True)
            if not isinstance(error, Exception):
                raise
            owner._fail_initiate(error)

    def _validate_member(self, member):
        first = self._members[0]
        if member.state is not ConnectionState.ESTABLISHED or not member._can_send() or not member._can_receive():
            raise ConnectionError("Pool member is no longer available")
        local = member.local_endpoint
        remote = member.remote_endpoint
        peer = first.remote_endpoint
        if (member.protocol != first.protocol or member._performance_network_id() != first._performance_network_id()
                or (remote.address, remote.port, remote.host_name) != (peer.address, peer.port, peer.host_name)
                or local._attachment != first.local_endpoint._attachment
                or member.quic_association is not first.quic_association):
            raise ConnectionError("Pool member changed protocol, peer or network")
        ctx = self.connection.connection_context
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
        owner.local_endpoint = member.local_endpoint.clone()
        owner.remote_endpoint = member.remote_endpoint.clone()
        owner.note_path_change(local_address=owner.local_endpoint.address, local_port=owner.local_endpoint.port,
                               remote_address=owner.remote_endpoint.address, remote_port=owner.remote_endpoint.port)

    def check_policy(self):
        for member in tuple(self._live):
            try:
                self._validate_member(member)
            except OSError as error:
                self._retire(member, error)

    def _retire(self, member, error):
        if self._stopping or member not in self._live:
            return
        self._live.remove(member)
        if not member._is_terminal():
            member.abort(error)
        owner = self.connection
        owner._record_event("pool_member_lost", remaining=self.size, error=str(error))
        if not self._live:
            owner.abort(ConnectionError(f"All pool members failed: {error}"))
        elif owner.local_endpoint.port == member.local_endpoint.port:
            self._select_path(self._live[0])

    def send(self, data, message_context, end_of_message, send_call_id):
        self.check_policy()
        if not self._live:
            raise ConnectionError("No eligible pool member")
        member = self._live[0]
        self._live.rotate(-1)
        # Once handed to a transport, a failed Send may already have reached
        # the peer. Fail over subsequent Sends, never replay the failed one.
        member.transports[0]._coerce_message_context(message_context, end_of_message=end_of_message)
        context = copy(message_context)
        context._pool_call = send_call_id
        member._enqueue_send_action(data, context, end_of_message)

    def _complete(self, kind, context, reason=None):
        call_id = context._pool_call
        call = self.connection._send_calls.get(call_id)
        if call is not None:
            self.connection._queue_send_event(kind, call["context"], reason, send_call_id=call_id)

    async def _sent(self, context, member):
        self._complete("sent", context)

    async def _expired(self, context, member):
        self._complete("expired", context)

    async def _error(self, context, reason, member):
        self._complete("send_error", context, reason)

    async def _pump(self, member):
        try:
            while member in self._live:
                message = await member.receive()
                if not message.end_of_message:
                    raise ConnectionError("A pooled Framer must deliver complete Messages")
                if self._stopping or member not in self._live:
                    return
                # At most one unread Message per member. Completing a partial
                # application Receive does not give the member another turn.
                consumed = self.loop.create_future()
                self._credits.append(consumed)
                context = message.context
                final = context.final
                context.final = context.ordered = False
                if isinstance(message.data, (bytes, memoryview)):
                    self._decoded_bytes += len(message.data)
                self._enqueue_decoded(message.data, context, True)
                await consumed
                if final:
                    raise EOFError("Pool member reached its final Message")
        except Exception as error:
            self._retire(member, error)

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

    def apply_connection_properties(self, *, strict_property=None):
        if not self._live or strict_property is None:
            return
        properties = self.connection.transport_properties
        explicit = strict_property in properties.explicit_connection_properties
        value = properties.get(strict_property)
        if strict_property == "connPriority":
            for member in self._live:
                member._set_local_connection_property(strict_property, value, explicit=explicit)
        else:
            self._live[0].connection_group.set_property(strict_property, value, explicit=explicit)
        self.connection._backend_property_effects = self._live[0]._backend_property_effects.copy()

    async def _shutdown(self, *, abort):
        # A cancelled opening race and Abort can both request teardown.
        if self._cleanup is None:
            self._cleanup = self.loop.create_task(self._finish(abort))
        await asyncio.shield(self._cleanup)

    async def _finish(self, abort):
        self._stopping = True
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
        await asyncio.gather(*readers, *(m.wait_closed() for m in self._members), return_exceptions=True)
        # A TCP abort can report Closed before asyncio returns the socket or
        # stops its Framer. Do not retain callbacks into the public Connection.
        for member in self._members:
            member.sent = member.expired = member.send_error = None
            for transport in member.transports:
                if member.protocol in {"tcp", "tls-tcp", "udp"}:
                    await transport._cancel_send_tasks()
                    await transport._wait_for_raw_close()
                await asyncio.gather(transport._stop_framers(), return_exceptions=True)
        self._live.clear()
        self._members.clear()
        self._credits.clear()
        self.framer_buffer.clear()
        self._decoded_bytes = 0
        self._wake_receive_waiter()

    async def abort(self, reason):
        await self._shutdown(abort=True)

    async def close(self):
        await self._shutdown(abort=False)
        self.connection._report_closed()
