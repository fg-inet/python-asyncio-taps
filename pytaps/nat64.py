"""IPv6-only path detection and RFC 6052/7050 address conversion."""
import ipaddress
import socket

from . import network_views


DISCOVERY_NAME = "ipv4only.arpa."
WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
MARKERS = (b"\xc0\x00\x00\xaa", b"\xc0\x00\x00\xab")
LENGTHS = (96, 64, 56, 48, 40, 32)


def enabled(owner, local):
    """Do not infer an IPv6-only network just from choosing a v6 source."""
    if not local or not local.address or ":" not in local.address:
        return False
    ctx = owner.connection_context
    interface = local.interface or ctx.get_interface_for_address(local.address)
    try:
        policy = network_views.current(ctx, local)
    except OSError:
        return False
    if not interface or policy.get("available") is False or policy.get("nat64") is False:
        return False
    addresses = set()
    for entry in policy.get("addresses", ()):
        value = entry.get("address") if isinstance(entry, dict) else entry
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            continue
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            continue
        if ip.is_loopback and policy.get("nat64") is not True:
            continue
        if ip.version == 4 or ip.ipv4_mapped:
            return False
        addresses.add(str(ip))
    return local.address in addresses


def embed(prefix, ipv4):
    """Insert the IPv4 bits around the reserved octet at bit 64."""
    if prefix.prefixlen not in LENGTHS:
        raise ValueError("Unsupported NAT64 prefix length")
    raw = prefix.network_address.packed[:prefix.prefixlen // 8] + ipv4.packed
    if prefix.prefixlen != 96:
        raw = raw[:8] + b"\x00" + raw[8:]
    return ipaddress.IPv6Address(raw.ljust(16, b"\x00"))


def prefixes(answers):
    """Accept unambiguous, canonical marker addresses in resolver order."""
    result = {}
    for _, address in answers:
        ip = ipaddress.IPv6Address(address)
        if ip.is_link_local or ip.is_multicast or ip.ipv4_mapped or ip.packed[8]:
            continue
        matches = []
        for length in LENGTHS:
            network = ipaddress.IPv6Network((ip, length), strict=False)
            if network.network_address.is_unspecified:
                continue
            for marker in MARKERS:
                if embed(network, ipaddress.IPv4Address(marker)) == ip and ip.packed.count(marker) <= 1:
                    matches.append(network)
        if len(matches) == 1:
            result[matches[0]] = None
    return list(result)


def synthesize(networks, addresses):
    for network in networks:
        for _, address in addresses:
            ip = ipaddress.IPv4Address(address)
            if (ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or (network == WELL_KNOWN and not ip.is_global)):
                continue
            yield socket.AF_INET6, str(embed(network, ip))
