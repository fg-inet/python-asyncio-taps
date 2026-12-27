"""Per-connection delivery accounting for aioquic's RFC 9221 encoder."""

from bisect import bisect_left, insort
from operator import itemgetter

from aioquic.quic.packet import QuicPacketType
from aioquic.quic.packet_builder import QuicDeliveryState
from aioquic.tls import Epoch


_packet_number = itemgetter(0)


class _MeasuredPayload(bytes):
    """Keep the sampling epoch alongside the provider queue entry, not on the wire."""


class DatagramDelivery:
    MAX_RECENT_LOSSES = 1024

    def __init__(self, quic):
        self.packetized_frames = self.packetized_bytes = 0
        self.acked_frames = self.acked_bytes = 0
        self.lost_frames = self.lost_bytes = 0
        self._recent_losses = []
        self.new_epoch()
        write = quic._write_datagram_frame

        def write_and_track(builder, data, frame_type):
            written = write(builder, data, frame_type)
            if written and builder._packet.packet_type == QuicPacketType.ONE_RTT:
                size = len(data)
                self.packetized_frames += 1
                self.packetized_bytes += size
                builder._packet.delivery_handlers.append(
                    (self._on_delivery, (builder._packet.packet_number, size, getattr(data, "epoch", None)))
                )
            return written

        quic._write_datagram_frame = write_and_track
        on_ack = quic._loss.on_ack_received

        def acknowledge(*, ack_rangeset, space, **kwargs):
            # aioquic drops a packet's handlers when it declares loss. Observe
            # subsequent ACKs without changing retransmission or congestion state.
            on_ack(ack_rangeset=ack_rangeset, space=space, **kwargs)
            if self._recent_losses and space is quic._spaces[Epoch.ONE_RTT]:
                self._correct_losses(ack_rangeset)

        quic._loss.on_ack_received = acknowledge

    def new_epoch(self):
        self.epoch = object()
        self.eligible_acked_bytes = 0

    def eligible_payload(self, data):
        tagged = _MeasuredPayload(data)
        tagged.epoch = self.epoch
        return tagged

    def _on_delivery(self, state, number, size, epoch):
        if state == QuicDeliveryState.ACKED:
            self.acked_frames += 1
            self.acked_bytes += size
            if epoch is self.epoch:
                self.eligible_acked_bytes += size
        elif state == QuicDeliveryState.LOST:
            self.lost_frames += 1
            self.lost_bytes += size
            # RFC 9221 Section 5.2: a later ACK can overturn presumed loss.
            # Retain frame metadata only, never payloads or packet objects.
            insort(self._recent_losses, (number, size, epoch), key=_packet_number)
            if len(self._recent_losses) > self.MAX_RECENT_LOSSES:
                self._recent_losses.pop(0)

    def _correct_losses(self, ranges):
        losses = self._recent_losses
        for span in ranges:
            # Search our bounded history, not every number in a peer's range.
            start = bisect_left(losses, span.start, key=_packet_number)
            stop = bisect_left(losses, span.stop, lo=start, key=_packet_number)
            for number, size, epoch in losses[start:stop]:
                self.lost_frames -= 1
                self.lost_bytes -= size
                self._on_delivery(QuicDeliveryState.ACKED, number, size, epoch)
            del losses[start:stop]

    def snapshot(self):
        return {
            "packetizedFrames": self.packetized_frames, "packetizedBytes": self.packetized_bytes,
            "ackedFrames": self.acked_frames, "ackedBytes": self.acked_bytes,
            "declaredLostFrames": self.lost_frames, "declaredLostBytes": self.lost_bytes,
        }
