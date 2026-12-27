"""Passive RFC 8801 Router Advertisement processing for System Policy."""
import asyncio
import ipaddress
import re
import socket
import struct
import sys
import time
from dataclasses import dataclass

from . import dhcp, network_views, pvd_https
from .pvd import Domain, ProvisioningDomainPolicyProvider, _routes
from .system_policy import SystemPolicyEventSource


_ALL_NODES = ipaddress.IPv6Address("ff02::1")
_INFINITE = 0xffffffff
_MAX_OBJECTS = 1024


@dataclass(frozen=True)
class Advertisement:
    router: str
    pvd: str | None
    legacy: bool
    sequence: int | None
    delay: int | None
    managed: bool
    other: bool
    # Each entry is (kind, identifier, value, lifetime in seconds).
    objects: tuple


def _name(data, pos):
    start = pos
    labels = []
    while pos < len(data):
        size = data[pos]
        pos += 1
        if not size:
            if not labels or pos - start > 255:
                break
            return ".".join(labels), pos
        label = data[pos:pos + size]
        if (size > 63 or len(label) != size
                or not re.fullmatch(rb"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)):
            break
        labels.append(label.decode("ascii").lower())
        pos += size
    raise ValueError("Invalid or compressed RA domain name")


def _options(data, pos):
    while pos < len(data):
        if pos + 2 > len(data) or not data[pos + 1]:
            raise ValueError("Invalid RA option length")
        end = pos + 8 * data[pos + 1]
        if end > len(data):
            raise ValueError("Truncated RA option")
        yield data[pos:end]
        pos = end


def _preference(flags):
    return (0, 1, None, -1)[(flags >> 3) & 3]


def _objects(options, managed):
    for opt in options:
        kind, units = opt[:2]
        lifetime, = struct.unpack_from("!I", opt, 4)
        if kind == 3:  # Prefix Information
            if units != 4 or opt[2] > 128:
                raise ValueError("Invalid prefix option")
            prefix = ipaddress.IPv6Network((opt[16:], opt[2]), strict=False)
            preferred, = struct.unpack_from("!I", opt, 8)
            if prefix.is_link_local or prefix.is_multicast or preferred > lifetime:
                continue
            # Additional Information must cover even non-SLAAC PIOs.
            yield "allPrefixes", prefix, True, lifetime
            # A managed assignment can match a PIO with neither L nor A
            # set. Do not combine a different router's M flag with this PIO.
            yield "managedPrefixes", prefix, True, lifetime if managed else 0
            if opt[3] & 0x80:
                yield "onLink", prefix, True, lifetime
            if opt[3] & 0x40 and prefix.prefixlen == 64:
                yield "prefixes", prefix, True, lifetime
                yield "preferred", prefix, True, preferred
        elif kind == 24:  # Route Information, RFC 4191
            if units > 3 or opt[2] > (units - 1) * 64:
                raise ValueError("Invalid route option")
            route = ipaddress.IPv6Network((opt[8:].ljust(16, b"\0"), opt[2]), strict=False)
            preference = _preference(opt[3])
            if preference is not None:
                yield "routes", route, preference, lifetime
        elif kind == 25:  # Recursive DNS Servers
            if units < 3 or not units % 2:
                raise ValueError("Invalid RDNSS length")
            for offset in range(8, len(opt), 16):
                ip = ipaddress.IPv6Address(opt[offset:offset + 16])
                if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.ipv4_mapped:
                    raise ValueError("Invalid RDNSS address")
                yield "dns", ip, True, lifetime
        elif kind == 31:  # DNS Search List, not DNS routing policy
            pos = 8
            while pos < len(opt) and opt[pos]:
                suffix, pos = _name(opt, pos)
                yield "search", suffix, True, lifetime
            if pos == 8 or len(opt) - pos > 7 or any(opt[pos:]):
                raise ValueError("Invalid DNSSL padding")


def parse_advertisement(packet, *, source, destination, hop_limit):
    """Validate an ICMPv6 payload and its IPv6 envelope before publishing anything."""
    src = ipaddress.IPv6Address(source)
    dst = ipaddress.IPv6Address(destination)
    if (hop_limit != 255 or not src.is_link_local or dst.is_unspecified
            or dst.is_multicast and dst != _ALL_NODES or len(packet) < 16
            or len(packet) > 65535 or len(packet) % 8 or packet[:2] != b"\x86\0"):
        raise ValueError("Invalid Router Advertisement envelope")
    pseudo = src.packed + dst.packed + struct.pack("!I3xB", len(packet), socket.IPPROTO_ICMPV6)
    total = sum(word for word, in struct.iter_unpack("!H", pseudo + packet))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    if total != 0xffff:
        raise ValueError("Invalid ICMPv6 checksum")

    header = packet[:16]
    options = list(_options(packet, 16))
    pvd = sequence = delay = None
    legacy = False
    # RFC 8801 Section 3.4: only the first PvD option counts. Its embedded
    # options and all outer options belong to that same provisioning domain.
    first = next((opt for opt in options if opt[0] == 21), None)
    if first is not None:
        flags = first[2]
        legacy = bool(flags & 0x40)
        if flags & 0x80:
            sequence, = struct.unpack_from("!H", first, 4)
            delay = first[3] & 15
        pvd, end = _name(first, 6)
        pos = (end + 7) & ~7
        if flags & 0x20:
            header = first[pos:pos + 16]
            if len(header) != 16:
                raise ValueError("Truncated inner RA header")
            pos += 16  # Inner type, code and checksum are ignored by receivers.
        options.extend(_options(first, pos))
    lifetime, = struct.unpack_from("!H", header, 6)
    default = ("routes", ipaddress.IPv6Network("::/0"), _preference(header[5]) or 0, lifetime)
    return Advertisement(str(src), pvd, legacy, sequence, delay, bool(header[5] & 0x80),
                         bool(header[5] & 0x40), (default, *_objects(options, bool(header[5] & 0x80))))


def _icmpv6_receiver(sock):
    if sock.family != socket.AF_INET6 or sock.type != socket.SOCK_RAW:
        return False
    if sock.proto == socket.IPPROTO_ICMPV6:
        return True
    if sys.platform != "darwin" or sock.proto != 0:
        return False
    # CPython loses the protocol when wrapping an inherited fd on Darwin
    # (no SO_PROTOCOL). XNU reports the fixed ICMPv6 checksum offset, 2,
    # rather than the default raw IPv6 offset of -1.
    try:
        return sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_CHECKSUM) == 2
    except (OSError, AttributeError):
        return False


class RouterAdvertisementPolicyProvider(ProvisioningDomainPolicyProvider):
    """Opt-in RA and DHCP policy for selected interfaces. Does not configure the OS."""

    def __init__(self, interfaces, *, dns_routes=None, listen=True, receive_socket=None,
                 native_dhcp=False, additional_information=False,
                 additional_information_ca_file=None, **kwargs):
        super().__init__(**kwargs)
        if isinstance(interfaces, str):
            interfaces = [interfaces]
        self.interfaces = frozenset(interfaces)
        if not self.interfaces or not all(isinstance(i, str) and i for i in self.interfaces):
            raise ValueError("Select at least one RA interface")
        self.listen = listen
        if receive_socket is not None and (not listen or not _icmpv6_receiver(receive_socket)):
            raise ValueError("RA monitoring needs a raw ICMPv6 socket")
        self.receive_socket = receive_socket
        self._selection_only = dns_routes is None
        self._routes = {name.rstrip(".").lower(): _routes(suffixes)
                        for name, suffixes in (dns_routes or {}).items()}
        for routes in self._routes.values():
            self._reserved.update(set(routes) - {"."})
        self._objects = {}
        self._headers = {}
        self._indexes = {}
        self._events = None
        self.native_dhcp = native_dhcp
        self._leases = {}
        self._assigned_v6 = {}
        self._next_dhcp_expiry = float("inf")
        self._information = {}
        self._attachments = {}
        self._revision = 0
        if additional_information:
            for interface in self.interfaces:
                self._information[interface] = pvd_https.Discovery(interface, additional_information_ca_file)

    def get_additional_information(self, interface, name):
        """Return a copy of the current authenticated object, or None."""
        discovery = self._information.get(interface)
        if discovery:
            return discovery.get(name.removesuffix(".").lower())
        return None

    def _sync_information(self):
        if not self._information:
            return
        # Headers are in reception order. A newer RA for the same ID wins
        # even if it came from another router, or the sequence wrapped.
        latest = {(link, name): header for (link, name, _), header in self._headers.items()
                  if header["explicit"]}
        prefixes = {}
        for link, name, _, kind, prefix in self._objects:
            if kind == "allPrefixes":
                prefixes.setdefault((link, name), set()).add(prefix)
        for interface, discovery in self._information.items():
            for name in list(discovery.entries):
                if (interface, name) not in latest:
                    discovery.observe(name, None, None, ())
        for key, header in latest.items():
            interface, name = key
            self._information[interface].observe(name, header["sequence"], header["delay"],
                                                 tuple(sorted(prefixes.get(key, ()))))

    async def snapshot(self):
        result = await super().snapshot()
        if not self._information:
            return result
        self._sync_information()
        changed = self._events.changed if self._events else None
        pending = []
        for interface, discovery in self._information.items():
            views = result.interfaces.get(interface, {}).get("views", {})
            discovery.refresh(views, changed)
            pending.extend(discovery.tasks)
        # Monitoring must publish address changes without waiting for HTTPS.
        # A standalone snapshot, on the other hand, waits for due requests.
        if pending and changed is None:
            revision = self._revision
            for outcome in await asyncio.gather(*pending, return_exceptions=True):
                if isinstance(outcome, Exception):
                    raise outcome
            if revision != self._revision:
                # Do not publish a pre-withdrawal snapshot after a slow GET.
                result = await super().snapshot()
                self._sync_information()
        for interface, discovery in self._information.items():
            for name, view in result.interfaces.get(interface, {}).get("views", {}).items():
                document = discovery.get(name)
                if document and view["available"] and discovery.entries[name].path == pvd_https.Path.from_view(interface, view):
                    view["ra"]["additionalInformation"] = document
        return result

    def _replace_lease(self, interface, version, lease):
        if self.native_dhcp:
            raise ValueError("Cannot mix native and supplied DHCP leases")
        if interface not in self.interfaces or version not in (4, 6):
            raise ValueError("Expected a monitored interface and IP version 4 or 6")
        self._revision += 1
        discovery = self._information.get(interface)
        if discovery:
            for entry in discovery.entries.values():
                if entry.path and version in dict(entry.path.sources):
                    entry.cancel()
        if lease is None:
            self._leases.pop((interface, version), None)
        else:
            self._leases[interface, version] = lease
            if version == 6:
                # The lease may be replaced or released before the next poll.
                self._assigned_v6.setdefault(interface, set()).update(ip for ip, _ in lease.addresses)
        if self._events:
            self._events.changed.set()

    def update_dhcpv4(self, interface, *, address, lifetime, routers=(), dns_servers=(), search_domains=()):
        """Replace one accepted lease. Address includes its prefix length; lifetimes are seconds."""
        lease = dhcp.ipv4(time.monotonic(), address=address, lifetime=lifetime, routers=routers,
                          dns_servers=dns_servers, search_domains=search_domains)
        self._replace_lease(interface, 4, lease)

    def update_dhcpv6(self, interface, *, addresses=None, dns_servers=(), search_domains=(),
                      information_lifetime=None):
        """Replace DHCPv6 state: address-to-valid-seconds mapping and independent option lifetime."""
        lease = dhcp.ipv6(time.monotonic(), addresses=addresses, dns_servers=dns_servers,
                          search_domains=search_domains, information_lifetime=information_lifetime)
        self._replace_lease(interface, 6, lease)

    def clear_dhcp(self, interface, version):
        """Withdraw a supplied DHCPv4 or DHCPv6 lease."""
        self._replace_lease(interface, version, None)

    def create_event_source(self, *, loop=None):
        if self._events is not None:
            raise RuntimeError("The RA provider already has an active monitor")
        self._events = _RAEvents(self, loop or asyncio.get_running_loop())
        return self._events

    def _expire(self, now):
        self._objects = {key: item for key, item in self._objects.items() if item[1] > now}
        self._prune_headers()

    def _prune_headers(self):
        active = {key[:3] for key in self._objects}
        self._headers = {key: header for key, header in self._headers.items() if key in active}

    def process_advertisement(self, packet, *, interface, source, destination, hop_limit):
        """Accept one ICMPv6 payload from an OS receiver. Invalid input changes nothing."""
        if interface not in self.interfaces:
            return False
        try:
            adv = parse_advertisement(packet, source=source, destination=destination, hop_limit=hop_limit)
        except ValueError:
            return False
        name = adv.pvd or f"implicit:{interface}:{adv.router}"
        origin = interface, name, adv.router
        now = time.monotonic()
        self._expire(now)
        updated = self._objects.copy()
        # A router may split its provisioning data over multiple RAs. Absence
        # does not withdraw an option, and zero lifetime affects only that key.
        for kind, key, value, lifetime in adv.objects:
            item = (*origin, kind, key)
            if not lifetime:
                updated.pop(item, None)
                continue
            if kind == "prefixes":
                # The last PIO owns addresses generated for this prefix.
                for old in list(updated):
                    if (old[0] == interface and old[1] != name and old[4] == key
                            and old[3] in ("prefixes", "preferred")):
                        del updated[old]
            deadline = float("inf") if lifetime == _INFINITE else now + lifetime
            updated[item] = value, deadline
            if len(updated) > _MAX_OBJECTS:
                return False
        discovery = self._information.get(interface)
        if discovery:
            for link, owner, _, kind, _ in self._objects.keys() ^ updated.keys():
                if link == interface and owner in discovery.entries and kind in ("dns", "routes", "prefixes", "onLink"):
                    discovery.entries[owner].cancel()
        self._revision += 1
        self._objects = updated
        self._headers.pop(origin, None)
        self._headers[origin] = {
            "explicit": adv.pvd is not None, "legacy": adv.legacy, "managed": adv.managed,
            "other": adv.other, "sequence": adv.sequence, "delay": adv.delay,
        }
        self._prune_headers()
        self._sync_information()
        if self._events:
            self._events.changed.set()
        return True

    def _refresh_links(self, interfaces, now):
        for interface in self.interfaces:
            parent = interfaces.get(interface, {})
            index = parent.get("index")
            attachment = (index, parent.get("networkId"))
            changed = interface in self._information and attachment != self._attachments.get(interface, attachment)
            if (not parent.get("available") or not index
                    or index != self._indexes.get(interface, index) or changed):
                self._objects = {k: v for k, v in self._objects.items() if k[0] != interface}
                self._leases.pop((interface, 4), None)
                self._leases.pop((interface, 6), None)
                self._assigned_v6.pop(interface, None)
                if interface in self._information:
                    old = self._information[interface]
                    old.stop()
                    self._information[interface] = pvd_https.Discovery(interface, old.ca_file)
            self._attachments[interface] = attachment
            self._indexes[interface] = index
            # An address may linger in the kernel after release. Never
            # reclassify it as SLAAC merely because its lease disappeared.
            known = self._assigned_v6.setdefault(interface, set())
            inventory = {ip for ip, _ in network_views.addresses(parent)}
            known.intersection_update(inventory)
            lease = self._leases.get((interface, 6))
            if lease:
                known.update(ip for ip, end in lease.addresses if end > now or ip in inventory)
        self._next_dhcp_expiry = min((end for lease in self._leases.values()
                                      for end in lease.deadlines() if end > now), default=float("inf"))
        self._prune_headers()

    async def _discover(self, interfaces):
        self._next_dhcp_expiry = float("inf")
        if self.native_dhcp:
            self._leases = await dhcp.discover(self.interfaces)
        now = time.monotonic()
        self._expire(now)
        self._refresh_links(interfaces, now)
        groups = {}
        origin_expiry = {}
        for (interface, name, router, kind, key), (value, deadline) in self._objects.items():
            groups.setdefault((interface, name), []).append((router, kind, key, value, deadline))
            origin = interface, name, router
            origin_expiry[origin] = max(origin_expiry.get(origin, 0), deadline)
        owners = dhcp.v4_owners(self._headers, origin_expiry)
        domains = []
        self._metadata = {}
        for (interface, name), entries in sorted(groups.items()):
            def keys(kind):
                return sorted({key for _, k, key, _, _ in entries if k == kind})

            prefixes = keys("prefixes")
            on_link = keys("onLink")
            routes = keys("routes")
            routers = {r: self._headers[interface, name, r] for r in sorted({e[0] for e in entries})}
            managed = {net for router, kind, net, _, _ in entries
                       if kind == "managedPrefixes" and routers[router]["managed"]}
            inventory = {ip for ip, _ in network_views.addresses(interfaces[interface])}
            sources = {ip for ip in inventory - self._assigned_v6[interface]
                       if any(ip in prefix for prefix in prefixes)}
            dns = keys("dns")
            search = set(keys("search"))
            deadline = min(entry[4] for entry in entries)
            assignments = {}
            v4 = self._leases.get((interface, 4))
            if v4 and (interface, name) in owners and v4.deadline > now:
                address = v4.addresses[0][0]
                if address in inventory:
                    sources.add(address)
                    on_link.append(v4.network)
                    if v4.routers:
                        routes.append(ipaddress.IPv4Network("0.0.0.0/0"))
                    dns.extend(v4.servers)
                    search.update(v4.search)
                    assignments["ipv4"] = {"address": str(address), "routers": list(map(str, v4.routers))}
                    deadline = min(deadline, v4.deadline, owners[interface, name])
            v6 = self._leases.get((interface, 6))
            if v6:
                stateful = []
                for address, end in v6.addresses:
                    if end > now and address in inventory and any(address in net for net in managed):
                        sources.add(address)
                        stateful.append(str(address))
                        deadline = min(deadline, end)
                if stateful:
                    assignments["ipv6"] = stateful
                if v6.deadline > now and any(flags["other"] for flags in routers.values()):
                    dns.extend(v6.servers)
                    search.update(v6.search)
                    assignments["ipv6Information"] = {
                        "dnsServers": list(map(str, v6.servers)), "searchDomains": list(v6.search),
                    }
                    deadline = min(deadline, v6.deadline)
            families = {ip.version for ip in sources}
            servers = tuple((f"{ip}%{interface}" if ip.version == 6 and ip.is_link_local else str(ip), 53)
                            for ip in dict.fromkeys(dns) if ip.version in families
                            and (ip.is_link_local or any(ip in net for net in on_link + routes)))
            suffixes = self._routes.get(name.lower(), ())
            domains.append(Domain(interface, name, suffixes, servers, addresses=tuple(map(str, sources))))
            self._metadata[interface, name] = {
                "routers": routers, "dhcp": assignments,
                "routes": sorted((str(key), router, preference)
                                 for router, kind, key, preference, _ in entries if kind == "routes")
                          + [("0.0.0.0/0", router, 0) for router in assignments.get("ipv4", {}).get("routers", ())],
                "onLink": list(map(str, on_link)), "prefixes": list(map(str, prefixes)),
                "preferredPrefixes": list(map(str, keys("preferred"))),
                "searchDomains": sorted(search), "requiresSelection": self._selection_only,
                "expiresAt": deadline if deadline != float("inf") else None,
            }
        return domains

    def _populate(self, interfaces, domains):
        super()._populate(interfaces, domains)
        for (interface, name), metadata in self._metadata.items():
            view = interfaces[interface]["views"][name]
            view["ra"] = metadata
            # A path to a numeric peer need not have an RDNSS option.
            view["available"] = bool(view["addresses"] and (metadata["routes"] or metadata["onLink"]))
            if self._selection_only:
                view["dnsDomains"] = ["."]


class _RAEvents(SystemPolicyEventSource):
    name = "icmpv6-router-advertisements"

    def __init__(self, provider, loop):
        self.provider = provider
        self.loop = loop
        self.changed = asyncio.Event()
        self.sock = None
        if provider.listen:
            sock = (provider.receive_socket.dup() if provider.receive_socket is not None else
                    socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6))
            try:
                sock.setblocking(False)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT, 1)
                loop.add_reader(sock.fileno(), self._receive)
            except BaseException:
                sock.close()
                raise
            self.sock = sock

    def _receive(self):
        try:
            data, control, flags, peer = self.sock.recvmsg(65535, socket.CMSG_SPACE(20) + socket.CMSG_SPACE(4))
            if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or data[:1] != b"\x86":
                return
            info = {kind: value for level, kind, value in control if level == socket.IPPROTO_IPV6}
            dst, index = struct.unpack("=16sI", info[socket.IPV6_PKTINFO])
            hops, = struct.unpack("=i", info[socket.IPV6_HOPLIMIT])
            interface = socket.if_indextoname(index)
        except (OSError, KeyError, struct.error):
            return
        self.provider.process_advertisement(data, interface=interface, source=peer[0],
                                            destination=dst, hop_limit=hops)

    async def wait_for_change(self):
        deadline = min((item[1] for item in self.provider._objects.values()), default=float("inf"))
        deadline = min(deadline, self.provider._next_dhcp_expiry)
        for discovery in self.provider._information.values():
            deadline = min(deadline, discovery.deadline)
        timeout = None if deadline == float("inf") else max(0, deadline - time.monotonic())
        try:
            await asyncio.wait_for(self.changed.wait(), timeout)
        except asyncio.TimeoutError:
            return "expiry"
        return "advertisement"

    def drain(self):
        self.changed.clear()

    def close(self):
        if self.sock is not None:
            self.loop.remove_reader(self.sock.fileno())
            self.sock.close()
            self.sock = None
        self.provider._events = None
        tasks = [task for discovery in self.provider._information.values() for task in discovery.stop()]
        if tasks:
            return asyncio.gather(*tasks, return_exceptions=True)
