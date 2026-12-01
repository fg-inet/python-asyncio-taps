"""Read the kernel's TCP smoothed RTT and variation, in seconds."""

import socket
import struct
import sys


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
