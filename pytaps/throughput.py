"""Send-side delivery measurements, independent of application rate limits."""


class SustainedSendRate:
    def __init__(self, interval_rate):
        self.interval_rate = interval_rate
        self.previous = None
        self.previous_rate = None

    def observe(self, scope, counters, now):
        rate = None
        if self.previous is not None:
            old_scope, old_counters, start = self.previous
            if old_scope == scope:
                rate = self.interval_rate(old_counters, counters, now - start)
        # A cluster of ACKs in a single interval is not a faster path.
        sustained = min(rate, self.previous_rate) if rate is not None and self.previous_rate is not None else None
        self.previous = (scope, counters, now)
        self.previous_rate = rate
        return sustained


def stream_acked_bytes(sender):
    """Unique STREAM bytes: contiguous ACK prefix plus disjoint ACK ranges."""
    prefix = getattr(sender, "_buffer_start", None)
    ranges = getattr(sender, "_acked", None)
    if prefix is None or ranges is None:
        return None
    return prefix + sum(max(0, r.stop - max(prefix, r.start)) for r in ranges)


def _quic_interval_rate(before, after, elapsed):
    acked = after[0] - before[0]
    busy = after[1] - before[1]
    if not 0.25 <= elapsed <= 2 or busy < 0.9 * elapsed or acked <= 0:
        return None
    return 8 * acked / elapsed


class AssociationSendRate:
    """Integrate the union (not the sum) of qualified stream-writer waits."""

    def __init__(self):
        self.writers = 0
        self.since = None
        self.busy = 0.0
        self.reset_window()

    def reset_window(self):
        self.window = SustainedSendRate(_quic_interval_rate)
        self.next_poll = 0.0

    def enter(self, now):
        if not self.writers:
            self.since = now
        self.writers += 1

    def leave(self, now):
        self.writers -= 1
        if not self.writers:
            self.busy += now - self.since
            self.since = None

    def observe(self, scope, acked, now):
        busy = self.busy + (now - self.since if self.writers else 0)
        self.next_poll = now + 0.5
        return self.window.observe(scope, (acked, busy), now)
