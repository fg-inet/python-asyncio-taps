"""Count unique QUIC payload at ingress, before stream reassembly or TAPS reads."""

from bisect import bisect_right
from operator import attrgetter

from aioquic.quic.packet import QuicFrameType


def new_stream_bytes(receiver, frame):
    end = frame.offset + len(frame.data)
    start = max(frame.offset, receiver.starting_offset())
    size = max(0, end - start)
    ranges = receiver._ranges
    if size and len(ranges):
        i = bisect_right(ranges, start, key=attrgetter("stop"))
        while i < len(ranges) and ranges[i].start < end:
            span = ranges[i]
            size -= min(end, span.stop) - max(start, span.start)
            i += 1
    return size


class ReceivedPayload:
    def __init__(self, quic):
        self.stream_bytes = self.datagram_bytes = 0
        get_stream = quic._get_or_create_stream

        def observed_stream(frame_type, stream_id):
            stream = get_stream(frame_type, stream_id)
            receiver = stream.receiver
            if (frame_type & ~7 == QuicFrameType.STREAM_BASE
                    and not getattr(receiver, "_pytaps_observed", False)):
                # StreamDataReceived alone can release bytes from a previous
                # path when a gap fills. Count each offset on its arrival path.
                handle = receiver.handle_frame

                def receive(frame):
                    size = new_stream_bytes(receiver, frame)
                    result = handle(frame)
                    self.stream_bytes += size
                    return result

                receiver.handle_frame = receive
                receiver._pytaps_observed = True
            return stream

        quic._get_or_create_stream = observed_stream

    @property
    def total(self):
        return self.stream_bytes + self.datagram_bytes
