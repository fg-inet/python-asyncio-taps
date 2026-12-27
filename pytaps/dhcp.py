"""Accepted DHCP configuration for RFC 8801. The OS remains the DHCP client."""
import asyncio
import ipaddress
import math
import struct
import sys
import time
from dataclasses import dataclass

import dns.exception
import dns.name

from . import resolved
from .pvd import _property, _routes


_INFINITE = 0xffffffff


def _deadline(now, seconds):
    if type(seconds) not in (int, float) or not 0 <= seconds <= _INFINITE:
        raise ValueError("Invalid DHCP lifetime")
    return math.inf if seconds == _INFINITE else now + seconds


def _address(value, version, *, server=False):
    ip = ipaddress.ip_address(value)
    if (ip.version != version or ip.is_unspecified or ip.is_multicast or ip.is_loopback
            or getattr(ip, "ipv4_mapped", None) or getattr(ip, "scope_id", None)
            or not server and ip.is_link_local or str(ip) == "255.255.255.255"):
        raise ValueError("Invalid DHCP address")
    return ip


@dataclass(frozen=True)
class Lease:
    addresses: tuple
    servers: tuple
    search: tuple
    deadline: float
    network: ipaddress.IPv4Network | None = None
    routers: tuple = ()

    def deadlines(self):
        yield self.deadline
        yield from (end for _, end in self.addresses)


def ipv4(now, *, address, lifetime, routers=(), dns_servers=(), search_domains=()):
    assignment = ipaddress.IPv4Interface(address)
    ip = _address(assignment.ip, 4)
    end = _deadline(now, lifetime)
    gateways = tuple(_address(addr, 4) for addr in routers)
    return Lease(((ip, end),), tuple(_address(addr, 4, server=True) for addr in dns_servers),
                 _routes(search_domains), end, assignment.network, gateways)


def ipv6(now, *, addresses=None, dns_servers=(), search_domains=(), information_lifetime=None):
    assignments = tuple(sorted((_address(addr, 6), _deadline(now, seconds))
                               for addr, seconds in (addresses or {}).items()))
    if information_lifetime is None:
        if dns_servers or search_domains:
            raise ValueError("Specify a lifetime for DHCPv6 stateless information")
        information_lifetime = 0
    return Lease(assignments, tuple(_address(addr, 6, server=True) for addr in dns_servers),
                 _routes(search_domains), _deadline(now, information_lifetime))


def v4_owners(headers, origin_expiry):
    """Map each eligible (link, PvD) to the end of its claim."""
    explicit = {}
    implicit = {}
    for origin, flags in headers.items():
        interface, name, _ = origin
        if not flags["explicit"]:
            implicit.setdefault(interface, set()).add(name)
        elif flags["legacy"]:
            claims = explicit.setdefault(interface, {})
            claims[name] = max(claims.get(name, 0), origin_expiry[origin])
    owners = {}
    for link in explicit.keys() | implicit.keys():
        claims = explicit.get(link, {})
        if len(claims) == 1:
            name, = claims
            owners[link, name] = claims[name]
        else:
            # With overlapping L claims, implicit ownership can change when
            # only one distinct ID remains, even if its own RA is still live.
            until = sorted(claims.values())[-2] if claims else math.inf
            for name in implicit.get(link, ()):
                owners[link, name] = until
    return owners


def _addresses(raw, width):
    if len(raw) % width:
        raise ValueError("Truncated DHCP address list")
    return [str(ipaddress.ip_address(raw[i:i + width])) for i in range(0, len(raw), width)]


def _search(raw):
    result = []
    pos = 0
    while pos < len(raw):
        try:
            name, size = dns.name.from_wire(raw, pos)
        except dns.exception.DNSException as error:
            raise ValueError("Malformed DHCP search domain") from error
        result.append(name.to_text())
        pos += size
    return result


def _tlvs(raw):
    pos = 0
    while pos < len(raw):
        if pos + 4 > len(raw):
            raise ValueError("Incomplete DHCPv6 option")
        code, size = struct.unpack_from("!HH", raw, pos)
        pos += 4
        if pos + size > len(raw):
            raise ValueError("Truncated DHCPv6 option")
        yield code, raw[pos:pos + size]
        pos += size


def _date(value):
    return value.timeIntervalSince1970() if hasattr(value, "timeIntervalSince1970") else float(value)


def _remaining(seconds, age, end):
    """Never restart a relative lifetime on repeated reads of the same lease."""
    if seconds == 0:
        return 0
    if age is None or seconds == _INFINITE:
        return end
    return min(end, max(0, seconds - age))


def _darwin_assignments(record, age, remaining):
    # IA_NA includes IAID/T1/T2; IA_TA has only an IAID before its options.
    assignments = {}
    for key, offset in (("Option_3", 12), ("Option_4", 4)):
        for ia in record.get(key, ()):
            if len(ia) < offset:
                raise ValueError("Truncated DHCPv6 identity association")
            for code, body in _tlvs(bytes(ia)[offset:]):
                if code != 5:
                    continue
                if len(body) < 24:
                    raise ValueError("Truncated DHCPv6 IAADDR")
                addr, preferred, valid = struct.unpack_from("!16sII", body)
                if preferred > valid:
                    raise ValueError("Invalid DHCPv6 address lifetimes")
                assignments[str(ipaddress.IPv6Address(addr))] = _remaining(valid, age, remaining)
    return assignments


def darwin_leases(records, interfaces, now, wall):
    """Use only the DHCP options for the service that owns the address."""
    leases = {}
    for key, record in records.items():
        path, _, kind = key.rpartition("/")
        if kind not in ("DHCP", "DHCPv6"):
            continue
        version = 4 if kind == "DHCP" else 6
        link = records.get(f"{path}/IPv{version}", {})
        interface = link.get("InterfaceName")
        if interface not in interfaces:
            continue
        if (interface, version) in leases:
            raise ValueError("Ambiguous DHCP service on this interface")
        start = record.get("LeaseStartTime")
        end = record.get("LeaseExpirationTime")
        age = max(0, wall - _date(start)) if start is not None else None
        remaining = max(0, _date(end) - wall) if end is not None else _INFINITE
        if version == 4:
            addresses = link.get("Addresses", ())
            if len(addresses) != 1:
                raise ValueError("Cannot identify the DHCPv4 assignment")
            mask, = _addresses(bytes(record["Option_1"]), 4)
            if "Option_51" in record:
                duration = bytes(record["Option_51"])
                if len(duration) != 4:
                    raise ValueError("Invalid DHCP lease duration")
                remaining = _remaining(int.from_bytes(duration, "big"), age, remaining)
            leases[interface, 4] = ipv4(
                now, address=f"{addresses[0]}/{mask}", lifetime=remaining,
                routers=_addresses(bytes(record.get("Option_3", b"")), 4),
                dns_servers=_addresses(bytes(record.get("Option_6", b"")), 4),
                search_domains=_search(bytes(record.get("Option_119", b""))),
            )
        else:
            # configd stores a list of option bodies per DHCPv6 option code.
            servers = [ip for raw in record.get("Option_23", ()) for ip in _addresses(bytes(raw), 16)]
            search = [name for raw in record.get("Option_24", ()) for name in _search(bytes(raw))]
            assignments = _darwin_assignments(record, age, remaining)
            leases[interface, 6] = ipv6(now, addresses=assignments, dns_servers=servers,
                                        search_domains=search, information_lifetime=remaining)
    return leases


def _darwin_records():
    try:
        import SystemConfiguration as sc
    except ImportError as error:
        raise OSError("Install the system-policy extra for macOS DHCP") from error
    store = sc.SCDynamicStoreCreate(None, "PyTAPS DHCP", None, None)
    if store is None:
        raise OSError("Cannot open the SystemConfiguration store")
    records = sc.SCDynamicStoreCopyMultiple(store, None, [
        "State:/Network/Service/[^/]+/(IPv4|IPv6|DHCP|DHCPv6)$",
    ])
    if records is None:
        raise OSError("Cannot read DHCP configuration")
    return records


def linux_leases(objects, interfaces, now, wall):
    """Follow device-to-DHCP object references, never the merged DNS manager."""
    nm = "org.freedesktop.NetworkManager"
    leases = {}
    for obj in objects.values():
        device = obj.get(nm + ".Device")
        if not device:
            continue
        interface = _property(device, "IpInterface", "s") or _property(device, "Interface", "s")
        if interface not in interfaces:
            continue
        for version in (4, 6):
            key = f"Dhcp{version}Config"
            if key not in device:
                continue
            path = _property(device, key, "o")
            if path == "/":
                continue
            if (interface, version) in leases:
                raise ValueError("Ambiguous DHCP service on this interface")
            props = objects[path][nm + f".DHCP{version}Config"]
            options = _property(props, "Options", "a{sv}")
            options = {k: v["data"] for k, v in options.items()}
            # Without absolute expiry, rely on live lease presence and the
            # OS address inventory, not a repeatedly restarted lease timer.
            lifetime = max(0, float(options["expiry"]) - wall) if "expiry" in options else _INFINITE
            if version == 4:
                leases[interface, 4] = ipv4(
                    now, address=options["ip_address"] + "/" + options["subnet_mask"], lifetime=lifetime,
                    routers=options.get("routers", "").split(),
                    dns_servers=options.get("domain_name_servers", "").split(),
                    search_domains=options.get("domain_search", "").split(),
                )
            else:
                leases[interface, 6] = ipv6(
                    now, addresses={addr: lifetime for addr in options.get("ip6_address", "").split()},
                    dns_servers=options.get("dhcp6_name_servers", "").split(),
                    search_domains=options.get("dhcp6_domain_search", "").split(), information_lifetime=lifetime,
                )
    return leases


async def discover(interfaces):
    if sys.platform == "darwin":
        records = await asyncio.to_thread(_darwin_records)
        return darwin_leases(records, interfaces, time.monotonic(), time.time())
    if sys.platform == "linux":
        objects = await resolved._call("/org/freedesktop", "org.freedesktop.DBus.ObjectManager",
                                       "GetManagedObjects", bus="org.freedesktop.NetworkManager")
        return linux_leases(objects, interfaces, time.monotonic(), time.time())
    raise OSError("Native DHCP discovery unavailable")
