"""Share one aioquic packet budget between streams and RFC 9221 DATAGRAMs."""

from aioquic.quic.packet import QuicPacketType
from aioquic.quic.packet_builder import QuicPacketBuilderStop


class MixedScheduler:
    """Track normalized payload service, not Send calls or ACK timing.

    aioquic offers each packet to the DATAGRAM queue before visiting streams.
    Defer that offer when a stream is behind, and limit how much new stream
    data can fill the tail when the next indivisible DATAGRAM doesn't fit.
    None denotes the association's single DATAGRAM channel.
    """

    def __init__(self, quic, association):
        self.quic = quic
        self.association = association
        self.service = {}
        self.cost = {}
        self._datagram = quic._write_datagram_frame
        self._stream = quic._write_stream_frame
        quic._write_datagram_frame = self.write_datagram
        quic._write_stream_frame = self.write_stream

    def _contenders(self, builder):
        channel = self.association.datagram_transport
        if (channel is None or channel.raw_closed or not self.association.handshake_complete
                or builder._packet.packet_type != QuicPacketType.ONE_RTT):
            return {}
        group = channel.connection.connection_group
        scheduler = group._scheduler() if group is not None else None
        if scheduler not in ("Fair Capacity", "Weighted Fair Queueing"):
            return {}
        members = {None: channel.connection}
        credit = self.quic._remote_max_data - self.quic._remote_max_data_used
        for sid, transport in self.association.streams_by_id.items():
            if transport.raw_closed or transport.connection.connection_group is not group:
                continue
            stream = self.quic._streams.get(sid)
            if stream is None or stream.is_blocked or stream.sender.buffer_is_empty:
                continue
            sender = stream.sender
            limit = min(stream.max_stream_data_remote, sender.highest_offset + credit)
            if len(sender._pending) and sender.next_offset < limit:
                members[sid] = transport.connection
        if len(members) == 1:
            return {}
        if scheduler == "Fair Capacity":
            return dict.fromkeys(members, 1)
        return {key: group._service_cost(conn) for key, conn in members.items()}

    def write_datagram(self, builder, data, frame_type):
        cost = self._contenders(builder)
        if cost != self.cost:
            # Start a returning or reprioritized member at the current
            # virtual time. A short-lived sibling must not repeatedly erase
            # the debt between two continuously backlogged members.
            continuing = {key: self.service[key] for key in cost if cost[key] == self.cost.get(key)}
            now = min(continuing.values(), default=0)
            self.service = {key: continuing.get(key, now) - now for key in cost}
            self.cost = cost
        if not cost:
            return self._datagram(builder, data, frame_type)
        if min(self.service.values()) < self.service[None]:
            # aioquic pops the queue head on any normal return, even False.
            # Its no-room signal leaves the frame queued and visits streams.
            raise QuicPacketBuilderStop
        written = self._datagram(builder, data, frame_type)
        if written:
            self.service[None] += max(1, len(data)) * cost[None]
        return written

    def write_stream(self, builder, space, stream, max_offset):
        pending = self.quic._datagrams_pending
        if not pending and self.cost:
            self.cost.clear()
            self.service.clear()
        sid = stream.stream_id
        if sid not in self.cost:
            return self._stream(builder, space, stream, max_offset)
        # Allow at most one DATAGRAM's worth of lead for packing a partial
        # packet. Restrict only new offsets: retransmissions and FIN still run.
        limit = self.service[None] + max(1, len(pending[0])) * self.cost[None]
        minimum = 1 if self.service[sid] < self.service[None] else 0
        budget = max(minimum, (limit - self.service[sid]) // self.cost[sid])
        max_offset = min(max_offset, stream.sender.highest_offset + budget)
        used = self._stream(builder, space, stream, max_offset)
        self.service[sid] += used * self.cost[sid]
        return used
