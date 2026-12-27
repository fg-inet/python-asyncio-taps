import socket
from contextlib import ExitStack

from . import network_views, udp


try:
    import mcrx_core
except ImportError:
    mcrx_core = None


def _require_mcrx_core():
    if mcrx_core is None:
        raise ImportError(
            "Multicast support requires the optional 'mcrx-core-py' package. "
            "Install the multicast extra to enable multicast listeners."
        )


def _got_packet(listener, packet):
    payload = bytes(packet.payload)
    listener.preconnection.got_mc(
        listener,
        payload,
        packet.source_port,
        source_address=packet.source_addr,
    )


class _MulticastReader:
    """Read payload, traffic class and ingress metadata from the same datagram."""

    def __init__(self, listener, sub, sock, path, timestamp, local=None):
        self.listener = listener
        self.sock = sock
        self.path = path
        self.timestamp = timestamp
        self.group_address = sub.group
        self.group = socket.inet_pton(sock.family, sub.group)
        self.source = sub.source
        self.index = getattr(sub, "interface_index", None)
        self.local = local
        if local is not None:
            self.index = socket.if_nametoindex(local.interface)
        self.closed = False
        listener.loop.add_reader(sock.fileno(), self._ready)

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                if not self.listener.loop.is_closed():
                    self.listener.loop.remove_reader(self.sock.fileno())
            finally:
                self.sock.close()

    def _ready(self):
        # Bound each turn even when unrelated traffic hits the wildcard port.
        for _ in range(64):
            if self.closed:
                return
            try:
                data, controls, flags, sender = self.sock.recvmsg(65535, 1024, socket.MSG_DONTWAIT)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as error:
                self.close()
                self.listener.loop.call_exception_handler(
                    {"message": "Multicast receive failed", "exception": error}
                )
                return

            # recvmsg replaces the binding's receive operation, so enforce
            # the same destination, SSM source and ingress-index checks here.
            info = udp._packet_info(controls, self.path)
            if flags & socket.MSG_TRUNC or info is None or (
                self.local is not None and flags & socket.MSG_CTRUNC
            ):
                continue
            destination, index, _ = info
            if (destination != self.group or (self.index is not None and index != self.index)
                    or (self.source is not None and sender[0] != self.source)):
                continue
            arrival = udp._received_time(controls, flags, self.timestamp)
            interface = udp._ingress_interface(index) if arrival is not None else None
            self.listener.preconnection.got_mc(
                self.listener, data, sender[1], source_address=sender[0],
                ecn=udp._received_ecn(controls, flags),
                arrival=arrival, ingress_path=(self.group_address, interface) if interface else None,
                **({"subscription": self.local} if self.local is not None else {}),
            )


def _start_metadata_reader(listener, sub, local=None):
    if not hasattr(socket.socket, "recvmsg") or not hasattr(socket, "MSG_DONTWAIT"):
        return None
    # mcrx owns membership and the original descriptor. Never run two
    # consumers: a peek followed by a filtered read can mix up datagrams.
    with ExitStack() as cleanup:
        try:
            family = socket.AF_INET6 if ":" in sub.group else socket.AF_INET
            sock = cleanup.enter_context(socket.fromfd(sub.fileno(), family, socket.SOCK_DGRAM))
            if sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_DGRAM:
                return None
            if local is not None:
                network_views.bind_socket(sock, local._attachment)
            path = udp._enable_receive_path(sock)
            if path is None:
                return None  # The binding must still filter by destination.
            timestamp = udp._enable_receive_time(sock)
            try:
                udp._enable_receive_ecn(sock)
            except (AttributeError, NotImplementedError, OSError):
                if timestamp is None and local is None:
                    return None
            reader = _MulticastReader(listener, sub, sock, path, timestamp, local)
        except (AttributeError, NotImplementedError, OSError, TypeError, ValueError):
            if local is not None:
                raise
            return None
        cleanup.pop_all()
        return reader


def _add_reader(listener, sub):
    reader = _start_metadata_reader(listener, sub)
    if reader is not None:
        return reader
    return mcrx_core.add_reader(sub, lambda packet: _got_packet(listener, packet), loop=listener.loop)


def join_subscription(
    listener,
    *,
    local_endpoint=None,
    interface=None,
):
    _require_mcrx_core()
    if listener.loop is None:
        raise Exception("joining with no asyncio loop attached to connection")

    local_endpoint = local_endpoint or listener.local_endpoint
    local = local_endpoint.multicast_group
    if local is None:
        raise ValueError(
            "A multicast Listener requires a Local Endpoint configured "
            "with a multicast group"
        )
    remote = local_endpoint.multicast_source
    if interface is None:
        interface = getattr(
            listener.preconnection,
            "multicast_interface_address",
            None,
        )
    if interface is None:
        interface = local_endpoint.address or local_endpoint.interface

    scoped = local_endpoint._attachment is not None
    if scoped and ":" in local:
        interface = str(socket.if_nametoindex(local_endpoint.interface))
    ctx = mcrx_core.Context()
    sub = ctx.add_subscription(
        local,
        int(local_endpoint.port),
        source=remote,
        interface=interface,
    )
    joined = False
    try:
        sub.join()
        joined = True
        if scoped:
            handle = _start_metadata_reader(listener, sub, local_endpoint)
            if handle is None:
                raise OSError("Cannot verify multicast ingress for network view")
        else:
            handle = _add_reader(listener, sub)
    except BaseException:
        if joined:
            sub.leave()
        remove = getattr(sub, "remove", None)
        if callable(remove):
            remove()
        raise
    return {
        "context": ctx,
        "subscription": sub,
        "reader_handle": handle,
        "local_endpoint": local_endpoint.clone(),
        "interface": interface,
        "closed": False,
    }


def leave_subscription(join_ctx):
    if join_ctx is None or join_ctx.get("closed"):
        return False
    join_ctx["closed"] = True
    subscription = join_ctx["subscription"]
    try:
        join_ctx["reader_handle"].close()
    finally:
        try:
            subscription.leave()
        finally:
            remove = getattr(subscription, "remove", None)
            if callable(remove):
                remove()
    return True


def do_join(listener):
    if getattr(listener, "_join_ctx", None) is not None:
        raise RuntimeError("Multicast Listener is already joined")
    listener._join_ctx = join_subscription(listener)
    return True


def do_leave(listener):
    _require_mcrx_core()
    if not hasattr(listener, "_join_ctx") or listener._join_ctx is None:
        return False
    join_ctx = listener._join_ctx
    listener._join_ctx = None
    return leave_subscription(join_ctx)
