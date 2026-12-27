"""Network attachments that share a physical interface (RFC 9623, 4.1.1.2)."""
import ipaddress
import socket
import struct
import sys
import time
from typing import NamedTuple

from . import ipv6_sources


class Attachment(NamedTuple):
    interface: str
    name: str
    network: str
    pvd: str
    epoch: tuple
    mark: int | None


def active(ctx):
    return any("views" in policy for policy in ctx.interface_policy.values())


def native(ctx):
    return ctx.system_policy_source == "native-pvds" or any(
        policy.get("nativePvDs") and policy.get("available") for policy in ctx.interface_policy.values()
    )


def matches(remote, local):
    if local is None:
        return remote.network_view is None
    return (remote.network_view in (None, local.network_view)
            and remote.interface in (None, local.interface)
            and remote._attachment in (None, local._attachment))


def validate_policy(policy):
    if "views" not in policy:
        return
    if not isinstance(policy["views"], dict):
        raise ValueError("Interface views must be a mapping")
    for name, view in policy["views"].items():
        if not isinstance(view, dict) or "views" in view:
            raise ValueError("Expected one level of network views")
        for key in (name, view.get("pvdId", name), view.get("networkId", name)):
            if not isinstance(key, str) or not key.strip():
                raise ValueError("Network view identifiers must be nonempty strings")
        mark = view.get("routingMark")
        if mark is not None and (type(mark) is not int or not 0 < mark <= 0xffffffff):
            raise ValueError("routingMark must be a positive 32-bit integer")
        domains = view.get("dnsDomains", [])
        if not isinstance(domains, (list, tuple)) or any(
                not isinstance(d, str) or not d.strip() or d.startswith(".") and d != "." for d in domains):
            raise ValueError("dnsDomains must list DNS suffixes")


def policies(parent):
    """A view inherits link attributes but never the link's default resolver."""
    if "views" not in parent:
        return {None: parent}
    shared = {k: v for k, v in parent.items() if k not in (
        "views", "lastUpdated", "dnsServers", "mdns", "networkId", "pvdId", "pvdType", "pvdTypes", "dnsDomains",
    )}
    return {
        name: {**shared, "pvdId": name, "networkId": name, **view,
               "available": parent.get("available", True) and view.get("available", True)}
        for name, view in parent["views"].items()
    }


def attachment(ctx, interface, name, policy):
    pvd = policy["pvdId"]
    return Attachment(interface, name, policy["networkId"], pvd,
                      ctx.dns_view_epoch(interface, pvd, name), policy.get("routingMark"))


def pvd_key(policy, value):
    if "ra" in policy and isinstance(value, str) and not value.startswith("implicit:"):
        return value.rstrip(".").lower()
    return value


def expired(policy):
    deadline = policy.get("ra", {}).get("expiresAt")
    return deadline is not None and time.monotonic() >= deadline


def same_attachment(previous, current):
    if not previous or not current or "ra" not in previous or "ra" not in current:
        return previous == current
    if expired(previous):
        return False
    # Neither a periodic RA refresh nor advisory HTTPS metadata changes
    # the attachment used by existing DNS answers and transport attempts.
    def path(view):
        return {**view, "ra": {key: value for key, value in view["ra"].items()
                              if key not in ("expiresAt", "additionalInformation")}}

    return path(previous) == path(current)


def permits_destination(ctx, local, address):
    if not local or not local.network_view:
        return True
    ra = current(ctx, local).get("ra")
    if not ra:
        return True
    ip = ipaddress.ip_address(address)
    return (any(ip in ipaddress.ip_network(prefix) for prefix in ra["onLink"])
            or any(ip in ipaddress.ip_network(prefix) for prefix, _, _ in ra["routes"]))


def current(ctx, local):
    """Never substitute the parent or a sibling for a withdrawn view."""
    interface = local.interface or ctx.get_interface_for_address(local.address)
    parent = ctx.interface_policy.get(interface, {})
    if "views" not in parent and local.network_view is None:
        return parent
    policy = policies(parent).get(local.network_view)
    if (local.network_view is None or not policy or not policy["available"]
            or ctx.pvd_policy.get(policy["pvdId"], {}).get("available") is False
            or local._attachment != attachment(ctx, interface, local.network_view, policy)):
        raise OSError("Network view unavailable or attachment changed")
    if expired(policy):
        raise OSError("Router Advertisement policy expired")
    return policy


def accepts(ctx, local, host):
    """Longest matching suffix wins, even when its private view goes down."""
    host = host.rstrip(".").encode("idna").decode("ascii").lower()
    if native(ctx):
        if not local or not local.network_view or "." not in host or host.endswith(".localhost"):
            return False
        view = current(ctx, local)
        # Native discovery resolved priorities up front. Walk label boundaries
        # from most to least specific, including withdrawn or ambiguous routes.
        suffix = host
        while suffix:
            if suffix in view["dnsDomains"]:
                return True
            if suffix in view["dnsExclusions"]:
                return False
            suffix = suffix.partition(".")[2]
        return "." in view["dnsDomains"] and not host.endswith(".local")
    best = -1
    owners = set()
    for interface, parent in ctx.interface_policy.items():
        for name, view in parent.get("views", {}).items():
            for domain in view.get("dnsDomains", ()):
                suffix = domain.rstrip(".").casefold()
                if suffix and host != suffix and not host.endswith("." + suffix):
                    continue
                if len(suffix) > best:
                    owners.clear()
                    best = len(suffix)
                if len(suffix) == best:
                    owners.add((interface, name))
    if owners:
        return local is not None and (local.interface, local.network_view) in owners
    if local and local.network_view:
        return not current(ctx, local).get("dnsDomains")
    return True


def addresses(policy, *, include_unusable=False):
    for entry in policy.get("addresses", ()):
        if not include_unusable and not ipv6_sources.usable(entry):
            continue
        value = entry.get("address") if isinstance(entry, dict) else entry
        try:
            address = ipaddress.ip_address(str(value).split("%", 1)[0])
        except ValueError:
            continue
        if not address.is_unspecified and not address.is_multicast:
            yield address, entry


def bindings(ctx, endpoint, interface, parent):
    address = ipaddress.ip_address(endpoint.address) if endpoint.address else None
    for name, policy in policies(parent).items():
        if pvd_key(policy, endpoint.network_view) not in (None, name) or not policy["available"] or expired(policy):
            continue
        scope = attachment(ctx, interface, name, policy)
        if endpoint._attachment and endpoint._attachment != scope:
            continue
        if ctx.pvd_policy.get(scope.pvd, {}).get("available") is False:
            continue
        for ip, _ in addresses(policy):
            if address and (address.version != ip.version or not address.is_unspecified and address != ip):
                continue
            local = endpoint.clone().with_interface(interface).with_address(str(ip))
            local.network_view = name
            local._attachment = scope
            yield local


def pin(remote, local):
    if local and local._attachment:
        remote.interface = local.interface
        remote.network_view = local.network_view
        remote._attachment = local._attachment
    return remote


def bind_socket(sock, scope):
    if scope is None:
        return
    if sys.platform == "linux":
        # A native multicast backend may already have bound the device.
        # Rebinding even to that same device can require CAP_NET_RAW.
        device = sock.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16).rstrip(b"\0")
        if not device:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, scope.interface.encode() + b"\0")
        elif device != scope.interface.encode():
            raise OSError("Socket is bound to another network interface")
        if scope.mark is not None:
            sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_MARK", 36), struct.pack("=I", scope.mark))
    elif sys.platform == "darwin" and scope.mark is None:
        level, option = (socket.IPPROTO_IP, 25) if sock.family == socket.AF_INET else (socket.IPPROTO_IPV6, 125)
        sock.setsockopt(level, option, socket.if_nametoindex(scope.interface))
    else:
        raise OSError("Cannot enforce network view routing on this platform")


def listener_socket(endpoint, kind):
    """Apply device and reply routing before a passive socket becomes visible."""
    family = socket.AF_INET6 if ":" in endpoint.address else socket.AF_INET
    sock = socket.socket(family, kind)
    try:
        sock.setblocking(False)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if kind == socket.SOCK_STREAM:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        bind_socket(sock, endpoint._attachment)
        sock.bind((endpoint.socket_address(), endpoint.port))
        return sock
    except BaseException:
        sock.close()
        raise
