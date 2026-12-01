"""Application payload admission for one Connection (RFC 9622, 8.1.8)."""
import math
from collections import deque


class PayloadRateWindow:
    def __init__(self):
        self.byte_limit = None
        self._history = deque()
        self._used = 0

    def configure(self, bits_per_second):
        limit = None if bits_per_second == "Unlimited" else int(bits_per_second) // 8
        if limit == self.byte_limit:
            return False
        self.byte_limit = limit
        if limit is None:
            self._history.clear()
            self._used = 0
        return True

    def _expire(self, now):
        while self._history and self._history[0][0] <= now:
            self._used -= self._history.popleft()[1]

    def allowance(self, now, wanted):
        """Return admissible bytes and, if blocked, seconds until the next release."""
        if self.byte_limit is None:
            return wanted, None
        self._expire(now)
        size = min(wanted, max(0, self.byte_limit - self._used))
        if size or not self._history or not self.byte_limit:
            return size, None
        return 0, self._history[0][0] - now

    def whole_payload_delay(self, now, size, *, property_name="maxSendRate"):
        """Delay until the whole payload fits; never reserve a prefix."""
        if self.byte_limit is None or size == 0:
            return 0
        if size > self.byte_limit:
            raise ValueError(f"Payload exceeds one second of {property_name}")
        self._expire(now)
        needed = self._used + size - self.byte_limit
        if needed > 0:
            for expires, count in self._history:
                needed -= count
                if needed <= 0:
                    return expires - now
        return 0

    def message_delivery(self, now, length, minimum, maximum):
        """Return bytes deliverable in one Receive and the delay if its minimum cannot yet fit."""
        wanted = min(length, maximum)
        if self.byte_limit is None or not wanted:
            return wanted, 0
        if minimum == math.inf:
            # By default deliver whole Messages, except when maxLength itself
            # requests a split. In that case it is an upper bound, not a target.
            minimum = wanted if length <= maximum else 1
        required = min(wanted, max(1, minimum))
        delay = self.whole_payload_delay(now, required, property_name="maxRecvRate")
        if delay:
            return 0, delay
        size, _ = self.allowance(now, wanted)
        return size, 0

    def record(self, now, size):
        if self.byte_limit is None or not size:
            return
        # Round expiry UP to 10 ms bins. This bounds history for tiny writes
        # without releasing any byte before its full rolling second elapses.
        expires = math.ceil(now * 100) / 100 + 1
        if self._history and self._history[-1][0] == expires:
            size_in_bin = self._history.pop()[1]
        else:
            size_in_bin = 0
        self._history.append((expires, size_in_bin + size))
        self._used += size
