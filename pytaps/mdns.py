"""Interface-local mDNS sockets and a bounded DNS-SD record set (RFCs 6762/6763)."""
import asyncio
import ipaddress
import re
import socket
import struct
import sys
from dataclasses import dataclass, field

import dns.exception
import dns.message
import dns.name
import dns.rdata
import dns.rrset
from dns.rdatatype import A, AAAA, PTR, SRV, TXT

from . import network_views
from .udp import _enable_receive_path, _packet_info


PORT = 5353
GROUP4 = "224.0.0.251"
GROUP6 = "ff02::fb"
MAX_INSTANCES = 64
MAX_RECORDS = 512
MAX_QUESTIONS = 16
LOCAL = dns.name.from_text("local.")


@dataclass(frozen=True)
class ServiceType:
    name: str
    instance: str | None = None

    def __post_init__(self):
        if not isinstance(self.name, str):
            raise ValueError("Expected a DNS-SD service type")
        name = self.name.lower().removesuffix(".").removesuffix(".local")
        if not re.fullmatch(r"_[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?\._(?:tcp|udp)", name):
            raise ValueError("Expected _service._tcp.local. or _service._udp.local.")
        if self.instance is not None and (not isinstance(self.instance, str)
                                          or not 1 <= len(self.instance.encode()) <= 63
                                          or not self.instance.isprintable()):
            raise ValueError("Expected a single UTF-8 DNS-SD instance label")
        object.__setattr__(self, "name", name + ".local.")

    def supports(self, protocol):
        allowed = ("tcp", "tls-tcp") if self.name.endswith("._tcp.local.") else ("udp", "quic")
        return protocol is None or protocol in allowed


@dataclass(frozen=True)
class Service:
    instance: str
    service_type: str
    target: str
    port: int
    priority: int
    weight: int
    txt: tuple
    addresses: tuple
    interface: str
    network_id: str
    epoch: tuple
    expires_at: float = field(compare=False)
    _attachment: network_views.Attachment | None = None

    @property
    def network_view(self):
        return self._attachment.name if self._attachment else None


@dataclass(frozen=True)
class ServiceEvent:
    kind: str
    service: Service


def _records(packet):
    # mDNS overloads the high bit of CLASS. Decode names and RDATA against
    # the original message so compressed PTR and SRV targets retain offsets.
    _, flags, questions, answers, authority, additional = struct.unpack_from("!6H", packet)
    if flags & 0xF80F != 0x8000 or questions > MAX_QUESTIONS or answers + authority + additional > MAX_RECORDS:
        return
    pos = 12
    for _ in range(questions):
        _, length = dns.name.from_wire(packet, pos)
        pos += length + 4
    for i in range(answers + authority + additional):
        name, length = dns.name.from_wire(packet, pos)
        pos += length
        kind, cls, ttl, size = struct.unpack_from("!HHIH", packet, pos)
        pos += 10
        if pos + size > len(packet):
            raise ValueError("Truncated mDNS resource record")
        if (not answers <= i < answers + authority and cls & 0x7fff == 1
                and kind in (PTR, SRV, TXT, A, AAAA)):
            data = dns.rdata.from_wire(1, kind, packet, pos, size)
            yield name, kind, data, ttl, bool(cls & 0x8000)
        pos += size


class Records:
    """Records for exactly one service type on one network attachment."""

    def __init__(self, query, interface, network, epoch, attachment=None):
        self.query = query
        self.owner = dns.name.from_text(query.name)
        self.interface = interface
        self.network = network
        self.epoch = epoch
        self.attachment = attachment
        self.entries = {}

    def expire(self, now):
        for key, (_, deadline) in list(self.entries.items()):
            if deadline <= now:
                del self.entries[key]

    def _instance(self, name):
        if len(name) != len(self.owner) + 1 or name.parent() != self.owner:
            return False
        try:
            label = name.labels[0].decode("utf-8")
        except UnicodeDecodeError:
            return False
        return label.isprintable() and (self.query.instance is None or label.casefold() == self.query.instance.casefold())

    def apply(self, packet, now):
        try:
            rows = list(_records(packet))
        except (dns.exception.DNSException, struct.error, ValueError, IndexError):
            return False
        self.expire(now)
        instances = {data.target for name, kind, data in self.entries if kind == PTR}
        hosts = {data.target for name, kind, data in self.entries if kind == SRV}
        accepted = {}
        flush = set()
        # Additional records need not be in dependency order.
        for name, kind, data, ttl, unique in sorted(rows, key=lambda row: {PTR: 0, SRV: 1}.get(row[1], 2)):
            key = name, kind, data
            if not ttl and key not in self.entries:
                continue
            if kind == PTR:
                if name != self.owner or not self._instance(data.target):
                    continue
                if data.target not in instances and len(instances) >= MAX_INSTANCES:
                    continue
                instances.add(data.target)
            elif kind in (SRV, TXT):
                if name not in instances:
                    continue
                if kind == SRV:
                    if not data.port or not data.target.is_subdomain(LOCAL) or data.target == LOCAL:
                        continue
                    hosts.add(data.target)
            elif name not in hosts:
                continue
            else:
                ip = ipaddress.ip_address(data.address)
                if ip.is_multicast or ip.is_unspecified or getattr(ip, "ipv4_mapped", None):
                    continue
            accepted[key] = ttl
            if unique and kind != PTR:
                flush.add((name, kind))
        # RFC 6762 Sections 10.1/10.2: give other responders a second to
        # rescue a goodbye; do not flush siblings in a recent packet burst.
        for key, (seen, deadline) in self.entries.items():
            if key[:2] in flush and key not in accepted and now - seen >= 1:
                self.entries[key] = seen, min(deadline, now + 1)
        for key, ttl in accepted.items():
            if key in self.entries or len(self.entries) < MAX_RECORDS:
                self.entries[key] = now, now + (ttl or 1)
        return bool(accepted)

    def _index(self):
        records = {}
        for (name, kind, data), (seen, deadline) in self.entries.items():
            records.setdefault((name, kind), []).append((data, seen, deadline))
        return records

    def services(self, families):
        records = self._index()
        result = {}
        for ptr, _, until in records.get((self.owner, PTR), []):
            name = ptr.target
            sources = records.get((name, SRV))
            if not sources:
                continue
            srv, _, expires = max(sources, key=lambda r: r[1])
            addresses = {rr.address: end for kind in families
                         for rr, _, end in records.get((srv.target, kind), [])}
            if not addresses:
                continue
            txt = records.get((name, TXT), [])
            attributes = ()
            if txt:
                data, _, txt_until = max(txt, key=lambda r: r[1])
                attributes = data.strings
                until = min(until, txt_until)
            result[name] = Service(
                name.labels[0].decode(), self.query.name, srv.target.to_text(omit_final_dot=True),
                srv.port, srv.priority, srv.weight, attributes, tuple(sorted(addresses)),
                self.interface, self.network, self.epoch, min(until, expires, *addresses.values()), self.attachment,
            )
        return result

    def questions(self, families):
        records = self._index()
        yield self.owner, PTR
        for ptr, _, _ in records.get((self.owner, PTR), []):
            for kind in (SRV, TXT):
                if (ptr.target, kind) not in records:
                    yield ptr.target, kind
            for srv, _, _ in records.get((ptr.target, SRV), []):
                for kind in families:
                    if (srv.target, kind) not in records:
                        yield srv.target, kind


class Channel:
    """One multicast membership with explicit egress and verified ingress."""

    def __init__(self, interface, address, receive, *, attachment=None):
        self.loop = asyncio.get_running_loop()
        self.index = socket.if_nametoindex(interface)
        self.receive = receive
        ipv6 = ":" in address
        family = socket.AF_INET6 if ipv6 else socket.AF_INET
        self.destination = (GROUP6, PORT, 0, self.index) if ipv6 else (GROUP4, PORT)
        self.group = socket.inet_pton(family, self.destination[0])
        self.sock = sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if sys.platform == "darwin":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            if attachment is not None:
                network_views.bind_socket(sock, attachment)
            elif sys.platform == "darwin":
                level, opt = (socket.IPPROTO_IPV6, 125) if ipv6 else (socket.IPPROTO_IP, 25)
                sock.setsockopt(level, opt, self.index)
            elif sys.platform == "linux":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
            else:
                raise OSError("No interface-bound mDNS backend")
            if ipv6:
                level = socket.IPPROTO_IPV6
                sock.setsockopt(level, socket.IPV6_V6ONLY, 1)
                sock.setsockopt(level, socket.IPV6_MULTICAST_IF, self.index)
                sock.setsockopt(level, socket.IPV6_MULTICAST_HOPS, 255)
                sock.bind(("::", PORT))
                sock.setsockopt(level, socket.IPV6_JOIN_GROUP, self.group + struct.pack("=I", self.index))
            else:
                level = socket.IPPROTO_IP
                local = socket.inet_aton(address)
                sock.setsockopt(level, socket.IP_MULTICAST_IF, local)
                sock.setsockopt(level, socket.IP_MULTICAST_TTL, 255)
                sock.bind(("0.0.0.0", PORT))
                sock.setsockopt(level, socket.IP_ADD_MEMBERSHIP, self.group + local)
            self.info = _enable_receive_path(sock)
            if not self.info:
                raise OSError("Cannot establish mDNS ingress interface")
            self.loop.add_reader(sock.fileno(), self._read)
        except BaseException:
            sock.close()
            raise

    def _read(self):
        try:
            packet, ancillary, flags, source = self.sock.recvmsg(9000, 256)
        except (BlockingIOError, InterruptedError):
            return
        info = _packet_info(ancillary, self.info)
        if (source[1] == PORT and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                and info and info[:2] == (self.group, self.index)):
            self.receive(packet)

    def send(self, packet):
        self.sock.sendto(packet, self.destination)

    def close(self):
        self.loop.remove_reader(self.sock.fileno())
        self.sock.close()


def question_packets(questions):
    query = dns.message.Message(id=0)
    size = 12
    for name, kind in questions:
        length = len(name.to_wire()) + 4
        if size + length > 1232 or len(query.question) >= MAX_QUESTIONS:
            yield query.to_wire()
            query.question.clear()
            size = 12
        query.question.append(dns.rrset.RRset(name, 1, kind))
        size += length
    if query.question:
        yield query.to_wire()
