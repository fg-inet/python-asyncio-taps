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
LINUX_DELIVERY_INFO = sys.platform == "linux"
_APP_LIMITED_MASK = 1 if sys.byteorder == "little" else 0x80


def read_delivery_counters(sock):
    if sys.platform != "linux" or sock is None:
        return None
    try:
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
    def __init__(self):
        super().__init__(backlogged_send_bps)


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
