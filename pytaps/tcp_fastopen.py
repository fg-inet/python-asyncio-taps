"""Linux TCP Fast Open. Cookies and SYN retransmission belong to the kernel."""
import errno
import os
import socket
import sys


# Offer only a short prefix. A SYN can have less room than the path MSS
# and the return value, not this bound, determines the next write offset.
MAX_PREFIX = 512


def available(*, listener):
    if sys.platform != "linux" or not hasattr(socket, "TCP_FASTOPEN" if listener else "MSG_FASTOPEN"):
        return False
    try:
        # This policy is network-namespace local and can change at runtime.
        with open("/proc/sys/net/ipv4/tcp_fastopen", encoding="ascii") as policy:
            return bool(int(policy.read()) & (2 if listener else 1))
    except (OSError, ValueError):
        return False


async def _wait_connected(loop, sock):
    ready = loop.create_future()

    def writable():
        if not ready.done():
            ready.set_result(None)

    loop.add_writer(sock.fileno(), writable)
    try:
        await ready
    finally:
        loop.remove_writer(sock.fileno())
    error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    if error:
        raise OSError(error, os.strerror(error))
    sock.getpeername()  # Writability alone is not proof of establishment.


async def connect(loop, remote, local, data):
    """Return a connected socket and bytes consumed, or None if TFO is unavailable."""
    family = socket.AF_INET6 if ":" in remote[0] else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        if local is not None:
            wildcard = "::" if family == socket.AF_INET6 else "0.0.0.0"
            sock.bind((local[0] or wildcard, local[1]))
        try:
            consumed = sock.sendto(data[:MAX_PREFIX], socket.MSG_FASTOPEN, remote)
        except OSError as exc:
            if exc.errno == errno.EINPROGRESS:
                # Cold cache: the SYN requests a cookie but consumes no bytes.
                consumed = 0
            elif exc.errno in (errno.EOPNOTSUPP, errno.ENOPROTOOPT, errno.ENOSYS):
                sock.close()
                return None
            else:
                raise
        await _wait_connected(loop, sock)
        return sock, consumed
    except BaseException:
        sock.close()
        raise
