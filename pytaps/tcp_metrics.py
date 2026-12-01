"""Read kernel TCP measurements without treating unavailable counters as zero."""

import socket
import struct
import sys
from typing import NamedTuple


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


class SendRateEstimator:
    """Keep only two adjacent, qualified intervals from the same socket path."""

    def __init__(self):
        self.previous = None
        self.previous_rate = None

    def observe(self, scope, counters, now):
        rate = None
        if self.previous is not None:
            old_scope, old_counters, start = self.previous
            if old_scope == scope:
                rate = backlogged_send_bps(old_counters, counters, now - start)
        # A cluster of ACKs in a single interval is not a faster path.
        sustained = min(rate, self.previous_rate) if rate is not None and self.previous_rate is not None else None
        self.previous = (scope, counters, now)
        self.previous_rate = rate
        return sustained
