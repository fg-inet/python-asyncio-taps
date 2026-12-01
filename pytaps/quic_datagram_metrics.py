"""Per-connection delivery accounting for aioquic's RFC 9221 encoder."""

from aioquic.quic.packet import QuicPacketType
from aioquic.quic.packet_builder import QuicDeliveryState


class _MeasuredPayload(bytes):
    """Keep the sampling epoch alongside the provider queue entry, not on the wire."""


class DatagramDelivery:
    def __init__(self, quic):
        self.packetized_frames = self.packetized_bytes = 0
        self.acked_frames = self.acked_bytes = 0
        self.lost_frames = self.lost_bytes = 0
        self.new_epoch()
        write = quic._write_datagram_frame

        def write_and_track(builder, data, frame_type):
            written = write(builder, data, frame_type)
            if written and builder._packet.packet_type == QuicPacketType.ONE_RTT:
                # Recovery resolves a sent packet at most once. Each frame in
                # it gets its own length, even when it shares a packet with STREAM.
                size = len(data)
                self.packetized_frames += 1
                self.packetized_bytes += size
                builder._packet.delivery_handlers.append(
                    (self._on_delivery, (size, getattr(data, "epoch", None)))
                )
            return written

        quic._write_datagram_frame = write_and_track

    def new_epoch(self):
        self.epoch = object()
        self.eligible_acked_bytes = 0

    def eligible_payload(self, data):
        tagged = _MeasuredPayload(data)
        tagged.epoch = self.epoch
        return tagged

    def _on_delivery(self, state, size, epoch):
        if state == QuicDeliveryState.ACKED:
            self.acked_frames += 1
            self.acked_bytes += size
            if epoch is self.epoch:
                self.eligible_acked_bytes += size
        elif state == QuicDeliveryState.LOST:
            self.lost_frames += 1
            self.lost_bytes += size

    def snapshot(self):
        return {
            "packetizedFrames": self.packetized_frames, "packetizedBytes": self.packetized_bytes,
            "ackedFrames": self.acked_frames, "ackedBytes": self.acked_bytes,
            "declaredLostFrames": self.lost_frames, "declaredLostBytes": self.lost_bytes,
        }
