"""Read kernel TCP measurements without treating unavailable counters as zero."""

import socket
import struct
import sys
from typing import NamedTuple

from .throughput import SustainedReceiveRate, SustainedSendRate


# Stable prefixes from linux/tcp.h (struct tcp_info) and Darwin netinet/tcp.h
# (struct tcp_connection_info). Later fields differ across kernel versions.
_LAYOUTS = {
    "linux": (getattr(socket, "TCP_INFO", 11), struct.Struct("=68xII"), 1_000_000, "linux-tcp-info"),
    "darwin": (getattr(socket, "TCP_CONNECTION_INFO", 0x106), struct.Struct("=40xIII"), 1_000, "darwin-tcp-connection-info"),
}


def read_tcp_rtt(sock):
    layout = _LAYOUTS.get(sys.platform)
    if layout is None or sock is None:
        return None
    option, fields, units, source = layout
    try:
        data = sock.getsockopt(socket.IPPROTO_TCP, option, 256)
        *latest, srtt, variation = fields.unpack_from(data)
    except (AttributeError, OSError, TypeError, struct.error):
        return None
    # Darwin also exposes tcpi_rttcur: don't use a seeded estimate before
    # the socket has a measured RTT. A zero variation is perfectly valid.
    if not srtt or (latest and not latest[0]):
        return None
    return srtt / units, variation / units, source


class DeliveryCounters(NamedTuple):
    acked: int
    notsent: int
    busy_us: int
    rwnd_limited_us: int
    app_limited: bool


# linux/tcp.h: bytes_acked, notsent_bytes, busy_time and rwnd_limited.
_DELIVERY = struct.Struct("=120xQ16xI20xQQ")
_RX_LAYOUTS = {
    "linux": (struct.Struct("=128xQ"), "linux-tcp-received"),  # tcpi_bytes_received
    "darwin": (struct.Struct("=88xQ"), "darwin-tcp-received"),  # tcpi_rxbytes
}
TCP_RECEIVE_SOURCE = _RX_LAYOUTS[sys.platform][1] if sys.platform in _RX_LAYOUTS else None
SEND_POLL_INTERVAL = {"linux": 0.5, "darwin": 0.05}.get(sys.platform)
_APP_LIMITED_MASK = 1 if sys.byteorder == "little" else 0x80


class DarwinDeliveryCounters(NamedTuple):
    flags: int
    window: int
    next_seq: int
    buffered: int
    transmitted: int
    retransmitted: int
    inflight: int

    @property
    def notsent(self):
        return self.buffered - self.inflight


# XNU netinet/tcp_private.h: TCP_INFO, pack(4). The public
# TCP_CONNECTION_INFO omits txunacked; txbytes alone is NOT delivery.
_XNU_TCP_INFO = struct.Struct("=4xI40xII8xI8xQQQ")


def read_delivery_counters(sock):
    if sock is None:
        return None
    try:
        if sys.platform == "darwin":
            data = sock.getsockopt(socket.IPPROTO_TCP, 0x200, _XNU_TCP_INFO.size)
            c = DarwinDeliveryCounters(*_XNU_TCP_INFO.unpack_from(data))
            # SYN and FIN consume sequence space but aren't payload bytes.
            return c if data[0] == 4 and c.notsent >= 0 else None
        if sys.platform != "linux":
            return None
        data = sock.getsockopt(socket.IPPROTO_TCP, getattr(socket, "TCP_INFO", 11), _DELIVERY.size)
        return DeliveryCounters(*_DELIVERY.unpack_from(data), bool(data[7] & _APP_LIMITED_MASK))
    except (AttributeError, OSError, TypeError, struct.error):
        return None


def backlogged_send_bps(before, after, elapsed):
    """ACKed TCP payload bits/s for an interval with evidence of sender backlog."""
    if elapsed < 0.25 or before.app_limited or after.app_limited or not before.notsent or not after.notsent:
        return None
    busy = after.busy_us - before.busy_us
    rwnd_limited = after.rwnd_limited_us - before.rwnd_limited_us
    acked = after.acked - before.acked
    # Allow for kernel clock granularity. Idle senders and stalled readers
    # tell us little about the available path capacity.
    if busy < elapsed * 900_000 or not 0 <= rwnd_limited <= busy * 0.1 or acked <= 0:
        return None
    return 8 * acked / elapsed


class SendRateEstimator(SustainedSendRate):
    source = "linux-tcp-acked"

    def __init__(self):
        super().__init__(backlogged_send_bps)


class DarwinSendRateEstimator:
    source = "darwin-tcp-acked"

    def __init__(self):
        self.previous = self.start = self.previous_rate = None
        self.window_bytes = 0

    def observe(self, scope, counters, now):
        previous, self.previous = self.previous, (scope, counters, now)
        if previous is not None:
            old_scope, old, then = previous
            sent = (counters.next_seq - old.next_seq) & 0xffffffff
            acked = sent - (counters.inflight - old.inflight)
            # SND.NXT can rewind in recovery. Only use unambiguous forward
            # sequence progress independently corroborated by TX byte deltas.
            # Sending less than the initial unsent queue proves it never emptied.
            if (scope == old_scope and 0 < now - then <= 0.25
                    and not ((old.flags | counters.flags) & 1)  # TCPI_FLAG_LOSSRECOVERY
                    and counters.retransmitted == old.retransmitted
                    and sent == counters.transmitted - old.transmitted
                    and sent < min(1 << 31, old.notsent) and counters.notsent > 0
                    and old.window and counters.window and acked >= 0):
                self.window_bytes += acked
                elapsed = now - self.start
                if elapsed < 0.5:
                    return None
                rate = 8 * self.window_bytes / elapsed
                self.start, self.window_bytes = now, 0
                last, self.previous_rate = self.previous_rate, rate or None
                return min(last, rate) if last and rate else None
        self.start, self.window_bytes, self.previous_rate = now, 0, None
        return None


def read_received_bytes(sock):
    if sys.platform not in _RX_LAYOUTS or sock is None:
        return None
    layout, _ = _RX_LAYOUTS[sys.platform]
    try:
        data = sock.getsockopt(socket.IPPROTO_TCP, _LAYOUTS[sys.platform][0], 256)
        return layout.unpack_from(data)[0]
    except (AttributeError, OSError, TypeError, struct.error):
        return None


class ReceiveRateEstimator:
    """One TCP socket's inbound sequence progress, not application reads."""

    def __init__(self, *, bound_by_payload=None):
        self.window = SustainedReceiveRate()
        self.bound_by_payload = sys.platform == "darwin" if bound_by_payload is None else bound_by_payload
        self.payload = 0
        self.previous = None
        self.next_poll = 0.0

    def should_poll(self, size, now):
        if self.bound_by_payload:
            self.payload += size
        return now >= self.next_poll

    def observe(self, scope, received, now):
        previous, self.previous = self.previous, received
        payload, self.payload = self.payload, 0
        # No idle timer. Bound TCP_INFO calls even on unsupported kernels.
        self.next_poll = now + (0.04 if received is not None else 1)
        progress = 0 if previous is None or received is None else received - previous
        if self.bound_by_payload:
            # XNU counts duplicate TCP segments in tcpi_rxbytes. Bound every
            # delta by newly delivered stream bytes (plaintext for TLS).
            progress = min(progress, payload)
        if progress <= 0:
            self.window.reset_window()
            return None
        return self.window.observe(scope, progress, now)
