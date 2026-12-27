"""Per-message controls and receive metadata for UDP sockets."""
import ipaddress
import errno
import socket
import struct
import sys
from contextlib import ExitStack

from . import network_views
from .transportProperties import PreferenceLevel


def checksum_mode(address, properties, *, native_multicast=False, listener=False):
    """Decide on a resolved UDP address, not just an AF_INET6 socket family."""
    ip = ipaddress.ip_address(address)
    if ip.version == 6 and ip.ipv4_mapped is None:
        if properties.get("fullChecksumRecv") is PreferenceLevel.PROHIBIT:
            raise OSError(errno.ENOTSUP, "Ordinary IPv6 UDP always requires checksum coverage")
        return "native-ipv6"
    if not listener and properties.get("direction") == "Unidirectional Send":
        return "send-only"
    if (properties.get("fullChecksumRecv") is not PreferenceLevel.REQUIRE
            and properties.get("recvChecksumLen") == 0):
        return "unchecked-permitted"
    if sys.platform == "linux" and not native_multicast:
        return "kernel-filter"
    raise OSError(errno.ENOTSUP, "Cannot guarantee IPv4 UDP receive checksum coverage on this backend")


def _require_udp_checksum(sock):
    """Linux filters UDP sockets after checksum validation, before pulling the UDP header."""
    import ctypes

    # struct sock_filter / sock_fprog (linux/filter.h). A zero wire
    # checksum means omitted. Nonzero fields are validated by the UDP stack.
    instructions = ctypes.create_string_buffer(b"".join(
        struct.pack("=HBBI", *insn) for insn in (
            (0x28, 0, 0, 6),           # load halfword at UDP checksum offset
            (0x15, 0, 1, 0),           # zero -> discard; nonzero -> accept
            (0x06, 0, 0, 0),
            (0x06, 0, 0, 0xffffffff),
        )
    ))
    program = struct.pack("@HP", 4, ctypes.addressof(instructions))
    option = getattr(socket, "SO_ATTACH_FILTER", None)
    if option is None:
        # asm-generic/socket.h; architectures with a different socket ABI
        # must export the option rather than guessing its number.
        if socket.SOL_SOCKET != 1:
            raise OSError(errno.ENOTSUP, "SO_ATTACH_FILTER unavailable")
        option = 26
    sock.setsockopt(socket.SOL_SOCKET, option, program)


async def open_udp_endpoint(loop, factory, mode, *, local_addr=None, remote_addr=None, attachment=None):
    """Install ingress policy before bind: even already-queued packets matter."""
    host = (remote_addr or local_addr)[0]
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.setblocking(False)
        network_views.bind_socket(sock, attachment)
        if mode == "kernel-filter":
            _require_udp_checksum(sock)
        elif mode == "native-ipv6":
            # Do not inherit a platform dual-stack default on wildcard binds.
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if local_addr is not None:
            if local_addr[0] is None:
                local_addr = ("::" if family == socket.AF_INET6 else "0.0.0.0", local_addr[1])
            sock.bind(local_addr)
        if remote_addr is not None:
            await loop.sock_connect(sock, remote_addr)
        return await loop.create_datagram_endpoint(factory, sock=sock)
    except BaseException:
        sock.close()
        raise


def _enable_receive_ecn(sock):
    if sock.family == socket.AF_INET:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
    elif sock.family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVTCLASS, 1)
        # A dual-stack listener may also receive IPv4 control messages.
        try:
            if not sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY):
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
        except (AttributeError, OSError):
            pass
    else:
        raise NotImplementedError


def _received_ecn(ancillary, flags):
    if flags & socket.MSG_CTRUNC:
        return None
    for level, kind, value in ancillary:
        if level == socket.IPPROTO_IP and kind in (
            socket.IP_TOS, getattr(socket, "IP_RECVTOS", None)
        ):
            # Linux labels the byte IP_TOS; Darwin labels it IP_RECVTOS.
            if len(value) == 1:
                return value[0] & 3
        elif level == socket.IPPROTO_IPV6 and kind == getattr(socket, "IPV6_TCLASS", None):
            if len(value) == struct.calcsize("i"):
                return struct.unpack("i", value)[0] & 3
    return None


def set_udp_reading(transport, *, paused):
    try:
        if paused:
            transport.pause_reading()
        else:
            transport.resume_reading()
    except NotImplementedError:
        # Older CPython selector datagram transports inherit the abstract
        # methods. Their fd is owned by asyncio, so public add/remove_reader
        # cannot change its registration. Do not assume this on other loops.
        from asyncio.selector_events import _SelectorDatagramTransport

        if not isinstance(transport, _SelectorDatagramTransport):
            raise
        if transport.is_closing():
            return
        if paused:
            transport._loop._remove_reader(transport._sock_fd)
        else:
            transport._add_reader(transport._sock_fd, transport._read_ready)


def _enable_receive_time(sock):
    # Linux SO_TIMESTAMPNS_NEW has two signed 64-bit fields even on 32-bit
    # userspace. Darwin SO_TIMESTAMP delivers SCM_TIMESTAMP (native timeval).
    if sys.platform == "linux" and socket.SOL_SOCKET == 1:
        option = kind = 64
        layout, scale = struct.Struct("=qq"), 1_000_000_000
    elif sys.platform == "darwin":
        option, kind = 0x0400, 0x02
        layout, scale = struct.Struct("@li0l"), 1_000_000
    else:
        return None
    try:
        sock.setsockopt(socket.SOL_SOCKET, option, 1)
    except OSError:
        return None
    return kind, layout, scale


def _received_time(ancillary, flags, spec):
    if spec is not None and not flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC):
        kind, layout, scale = spec
        for level, code, data in ancillary:
            if level == socket.SOL_SOCKET and code == kind and len(data) == layout.size:
                seconds, fraction = layout.unpack(data)
                if seconds > 0 and 0 <= fraction < scale:
                    return seconds + fraction / scale
    return None


_IN_PKTINFO = struct.Struct("=I4s4s")  # ifindex, local routing address, IP destination
_IN6_PKTINFO = struct.Struct("=16sI")  # IPv6 destination, ifindex


def _enable_receive_path(sock):
    try:
        if sock.getsockname()[0] not in ("0.0.0.0", "::"):
            return None
        if sock.family == socket.AF_INET and sys.platform in {"darwin", "linux"}:
            # Some CPython versions omit the constants from the OS headers.
            kind = getattr(socket, "IP_PKTINFO", 26 if sys.platform == "darwin" else 8)
            level, option, layout = socket.IPPROTO_IP, kind, _IN_PKTINFO
        elif sock.family == socket.AF_INET6 and sys.platform == "darwin":
            # Use XNU's RFC 3542 pair even for Python built with headers
            # exposing only the older RFC 2292 IPV6_PKTINFO option.
            level, option, kind, layout = socket.IPPROTO_IPV6, 61, 46, _IN6_PKTINFO
        elif sock.family == socket.AF_INET6:
            level, option = socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO
            kind, layout = socket.IPV6_PKTINFO, _IN6_PKTINFO
        else:
            return None
        sock.setsockopt(level, option, 1)
        return level, kind, layout
    except (AttributeError, NotImplementedError, OSError):
        return None


def _packet_info(ancillary, spec):
    """Return the destination, incoming interface index and IPv4 routing address."""
    level, kind, layout = spec
    values = [value for lev, code, value in ancillary if (lev, code) == (level, kind)]
    if len(values) != 1 or len(values[0]) != layout.size:
        return None
    if level == socket.IPPROTO_IP:
        index, route_addr, destination = layout.unpack(values[0])
        return destination, index, route_addr
    destination, index = layout.unpack(values[0])
    return destination, index, None


def _ingress_interface(index):
    if not index:
        return None
    try:
        return socket.if_indextoname(index)
    except (AttributeError, OSError, ValueError, OverflowError):
        return None


def _received_path(ancillary, flags, spec):
    if spec is None:
        return None
    invalid = socket.MSG_CTRUNC | socket.MSG_TRUNC | getattr(socket, "MSG_BCAST", 0) | getattr(socket, "MSG_MCAST", 0)
    if flags & invalid:
        return None
    info = _packet_info(ancillary, spec)
    if info is None:
        return None
    destination, index, route_addr = info
    if route_addr is not None and route_addr != bytes(4) and route_addr != destination:
        return None  # e.g. a subnet broadcast, not the unicast local address
    address = ipaddress.ip_address(destination)
    if (address.is_unspecified or address.is_multicast or destination == b"\xff" * 4
            or getattr(address, "ipv4_mapped", None) is not None):
        return None
    interface = _ingress_interface(index)
    if not interface:
        return None
    if address.version == 6 and address.is_link_local:
        return f"{address}%{interface}", interface
    return str(address), interface


def start_udp_metadata_reader(loop, transport, protocol):
    """Replace asyncio's recvfrom reader, or leave it unchanged if unsupported."""
    if not hasattr(socket.socket, "recvmsg") or not hasattr(transport, "pause_reading"):
        return None
    sock = transport.get_extra_info("socket")
    if sock is None or not hasattr(sock, "dup"):
        return None
    with ExitStack() as cleanup:
        try:
            # asyncio owns writes, and its fd cannot be passed to add_reader.
            # Pause recvfrom so exactly one reader consumes each datagram.
            reader = cleanup.enter_context(sock.dup())
            timestamp = _enable_receive_time(reader)
            path = _enable_receive_path(reader)
            try:
                _enable_receive_ecn(reader)
            except (AttributeError, NotImplementedError, OSError):
                if timestamp is None and path is None:
                    return None
            control_size = 2 * socket.CMSG_SPACE(struct.calcsize("i"))
            if timestamp is not None:
                control_size += socket.CMSG_SPACE(timestamp[1].size)
            if path is not None:
                control_size += socket.CMSG_SPACE(path[2].size)

            def read_ready():
                if transport.is_closing():
                    return
                try:
                    data, ancillary, flags, addr = reader.recvmsg(65535, control_size)
                except (BlockingIOError, InterruptedError):
                    return
                except OSError as error:
                    protocol.error_received(error)
                    return
                protocol.datagram_received(data, addr, ecn=_received_ecn(ancillary, flags),
                                           arrival=_received_time(ancillary, flags, timestamp),
                                           ingress_path=_received_path(ancillary, flags, path))

            loop.add_reader(reader.fileno(), read_ready)
            cleanup.callback(loop.remove_reader, reader.fileno())
            set_udp_reading(transport, paused=True)
        except (AttributeError, NotImplementedError, OSError):
            return None
        return cleanup.pop_all().close


def _df_option(family):
    if family == socket.AF_INET:
        if sys.platform == "linux":
            # Linux UAPI <linux/in.h>; not exported by all Python versions.
            return (socket.IPPROTO_IP, getattr(socket, "IP_MTU_DISCOVER", 10),
                    getattr(socket, "IP_PMTUDISC_DO", 2))
        # Darwin <netinet/in.h> defines IP_DONTFRAG even when Python does not.
        name = getattr(socket, "IP_DONTFRAG", 28 if sys.platform == "darwin" else None)
        if name is not None:
            return socket.IPPROTO_IP, name, 1
    if family == socket.AF_INET6 and hasattr(socket, "IPV6_DONTFRAG"):
        return socket.IPPROTO_IPV6, socket.IPV6_DONTFRAG, 1
    raise NotImplementedError("No UDP source-fragmentation control on this platform")


def multicast_interface(sock):
    """Identify the publication's explicit egress, not the default route."""
    try:
        if sock.family == socket.AF_INET6:
            index = sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF)
            return socket.if_indextoname(index) if index else None
        address = socket.inet_ntoa(sock.getsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, 4))
        if address != "0.0.0.0":
            import netifaces

            for name in netifaces.interfaces():
                addresses = netifaces.ifaddresses(name).get(socket.AF_INET, ())
                if any(entry.get("addr") == address for entry in addresses):
                    return name
    except (AttributeError, ImportError, OSError, ValueError):
        pass
    return None


def multicast_payload_limit(publication, interface, group):
    """Local egress estimate only: multicast has no single receiver PMTU."""
    if sys.platform not in {"darwin", "linux"}:
        return 0
    import fcntl

    # SIOCGIFMTU on the publication descriptor, in its network namespace.
    # Both ifreq layouts put the MTU after the 16-byte interface name.
    request = 0xC0206933 if sys.platform == "darwin" else 0x8921
    try:
        result = fcntl.ioctl(publication, request, struct.pack("16s24x", interface.encode()))
        mtu, = struct.unpack_from("i", result, 16)
    except (OSError, ValueError, TypeError):
        return 0
    return max(0, min(udp_payload_limit(group), mtu - (48 if ":" in group else 28)))


def set_datagram_df(sock, family):
    """Set the family-specific DF control, returning its restore arguments."""
    level, option, enabled = _df_option(family)
    previous = sock.getsockopt(level, option)
    sock.setsockopt(level, option, enabled)
    return level, option, previous


def prevent_fragmentation(sock):
    """Apply a persistent no-fragment policy to a QUIC UDP socket."""
    try:
        sock.setsockopt(*_df_option(sock.family))
        if sock.family == socket.AF_INET6 and sys.platform == "linux":
            # aioquic's Listener enables PMTUDISC_PROBE, bypassing route
            # MTUs even with DONTFRAG. Respect them as on our IPv4 sockets.
            sock.setsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_MTU_DISCOVER", 23),
                            getattr(socket, "IPV6_PMTUDISC_DO", 2))
            if not sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY):
                # A dual-stack Listener can also send mapped IPv4 traffic.
                sock.setsockopt(*_df_option(socket.AF_INET))
    except (AttributeError, NotImplementedError, OSError):
        return "unsupported"
    return "applied:IPV6_DONTFRAG" if sock.family == socket.AF_INET6 else "applied:IPv4-DF"


def _packet_family(sock, destination=None):
    family = getattr(sock, "family", None)
    if family == socket.AF_INET6:
        host = (destination or sock.getpeername())[0]
        if ipaddress.IPv6Address(host).ipv4_mapped is not None:
            return socket.AF_INET
    return family


def _dscp_option(family):
    if family == socket.AF_INET:
        return socket.IPPROTO_IP, "IP_TOS"
    if family == socket.AF_INET6:
        return socket.IPPROTO_IPV6, "IPV6_TCLASS"
    raise NotImplementedError("No UDP traffic class for this address family")


def peer_dscp_effect(transport, destination, dscp):
    """Report the peer's send policy without changing the Listener's socket."""
    try:
        sock = transport.get_extra_info("socket")
        level, name = _dscp_option(_packet_family(sock, destination))
        # Per-datagram controls need a duplicate and a readable baseline
        # for preserving ECN and restoring the shared socket after the send.
        with sock.dup() as sender:
            sender.getsockopt(level, getattr(socket, name))
    except (AttributeError, NotImplementedError, OSError):
        return "unsupported"
    return f"per-packet:{name}:DSCP={dscp}"


def send_with_controls(transport, data, destination=None, *, unfragmented=False, dscp=None):
    sock = transport.get_extra_info("socket")
    if sock is None or not hasattr(sock, "dup"):
        raise NotImplementedError("This UDP transport cannot apply per-datagram socket controls")
    # The duplicate shares the socket options, source port and route. Keep
    # set/send/restore synchronous on its owning event loop, including for
    # listener peers. DatagramTransport.sendto may buffer or swallow EMSGSIZE.
    with sock.dup() as sender, ExitStack() as restore:
        family = _packet_family(sender, destination)

        if unfragmented:
            restore.callback(sender.setsockopt, *set_datagram_df(sender, family))
        if dscp is not None:
            level, name = _dscp_option(family)
            option = getattr(socket, name)
            previous = sender.getsockopt(level, option)
            sender.setsockopt(level, option, (dscp << 2) | (previous & 3))
            restore.callback(sender.setsockopt, level, option, previous)
        if destination is None:
            sender.send(data)
        else:
            sender.sendto(data, destination)


def udp_payload_limit(address=None, family=None):
    """Non-jumbo UDP payload, excluding the IP and UDP headers (RFC 8085)."""
    if address and ":" in address:
        if ipaddress.IPv6Address(address).ipv4_mapped is not None:
            return 65507
        family = socket.AF_INET6
    elif address:
        family = socket.AF_INET
    return 65527 if family == socket.AF_INET6 else 65507


def udp_message_limits(remote, local, sock=None):
    # A Listener peer has an address but deliberately hides the shared socket.
    address = next((ep.address or ep.multicast_group for ep in (remote, local)
                    if ep and (ep.address or ep.multicast_group)), None)
    maximum = udp_payload_limit(address, getattr(sock, "family", None))
    return {
        "singularTransmissionMsgMaxLen": min(maximum, unfragmented_payload_limit(sock)),
        "sendMsgMaxLen": maximum,
        "recvMsgMaxLen": maximum,
    }


def unfragmented_payload_limit(sock):
    """Linux exposes PMTU on connected UDP sockets; 0 means no estimate."""
    if sys.platform == "linux" and sock is not None:
        try:
            family = _packet_family(sock)
            if family == socket.AF_INET:
                mtu = sock.getsockopt(socket.IPPROTO_IP, getattr(socket, "IP_MTU", 14))
                options = sock.getsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, 40)
                return max(0, min(65535, mtu) - 28 - len(options))
            if family == socket.AF_INET6:
                mtu = sock.getsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_MTU", 24))
                return max(0, min(65527, mtu - 48))
        except OSError:
            pass
    return 0
