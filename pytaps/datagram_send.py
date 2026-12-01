"""Bounded assembly of one outbound datagram from several application Sends."""
import time
from dataclasses import dataclass, field


@dataclass(eq=False)
class PartialSeries:
    count: int = 0
    last: int | None = None
    parts: dict = field(default_factory=dict)
    size: int = 0
    released: int = 0
    timer: object = None
    failure: tuple | None = None


class DatagramSends:
    # Independent of wire size limits: also bound concurrent and zero-byte parts.
    MAX_BYTES = 1024 * 1024
    MAX_PARTS = 1024

    def __init__(self, connection):
        self.connection = connection
        self.active = set()
        self.bytes = 0
        self.parts = 0
        self.writes = {}

    def admit(self, entry):
        """Reserve before batching when possible. Pre-Ready Sends reserve at selection."""
        series = entry["series"]
        context = entry["context"]
        if series.failure:
            kind, reason = series.failure
            self.connection._queue_send_event(kind, context, reason)
            return False
        if entry.get("datagram_buffered"):
            return True  # already admitted
        kind = "send_error"
        if context.is_expired():
            kind, error = "expired", None
        else:
            try:
                view = memoryview(entry["data"])
                size = view.nbytes
                error = self.connection._validate_message_context(view, context, size=series.size + size)
                if not error and (self.parts >= self.MAX_PARTS or self.bytes + size > self.MAX_BYTES):
                    error = BufferError("Partial datagram buffer limit exceeded")
                if not error:
                    series.parts[entry["part"]] = (entry["send_call_id"], bytes(view))
                    series.size += size
                    self.bytes += size
                    self.parts += 1
                    self.active.add(series)
                    entry["data"] = None
                    entry["datagram_buffered"] = True
                    if context.lifetime is not None and series.timer is None:
                        remaining = context.created_at + context.lifetime - time.monotonic()
                        series.timer = self.connection.loop.call_later(
                            max(0, remaining), self.fail, series, "expired", None,
                        )
                    return True
            except (TypeError, ValueError):
                error = TypeError("A partial datagram requires bytes-like data")
        self.fail(series, kind, error)
        self.connection._queue_send_event(kind, context, error)
        return False

    def release(self, entry):
        """A queued part is eligible only at flush. Dispatch order need not be submission order."""
        if not self.admit(entry):
            return None
        series = entry["series"]
        series.released += 1
        if series.last != series.released:
            return None
        parts = [series.parts[i] for i in range(1, series.last + 1)]
        data = b"".join(chunk for _, chunk in parts)
        calls = [call for call, _ in parts]
        last = calls[-1]
        self._discard(series)
        self.writes[last] = calls
        return dict(entry, data=data, end_of_message=True, send_call_id=last,
                    context=self.connection._send_calls[last]["context"])

    def _discard(self, series):
        self.active.discard(series)
        if series.timer is not None:
            series.timer.cancel()
            series.timer = None
        self.bytes -= series.size
        self.parts -= len(series.parts)
        series.parts.clear()
        series.size = 0

    def fail(self, series, kind, reason):
        # Retain just the outcome until endOfMessage: a late suffix is not a new datagram.
        series.failure = kind, reason
        calls = [call for call, _ in series.parts.values()]
        self._discard(series)
        for call in calls:
            context = self.connection._send_calls[call]["context"]
            self.connection._queue_send_event(kind, context, reason)

    def cancel_incomplete(self, reason):
        for series in list(self.active):
            self.fail(series, "send_error", reason)
