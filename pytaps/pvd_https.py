"""RFC 8801 section 4: authenticated, attachment-scoped PvD information."""
import asyncio
import ipaddress
import json
import logging
import math
import random
import re
import socket
import ssl
import time
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urljoin, urlsplit

import dns.asyncresolver
import dns.exception
import dns.nameserver
import httpcore

from . import network_views
from .dns_https import _HTTPStream
from .dns_tls import authenticated_context, tls_server_name
from .resolver import _BoundDNS


_MEDIA = b"application/pvd+json"
_LOG = logging.getLogger(__name__)
_MAX_BODY = 65536
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                   r"(?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate PvD JSON key")
    return obj


def _check_json(value):
    if isinstance(value, dict):
        for key, item in value.items():
            _check_json(key)
            _check_json(item)
    elif isinstance(value, list):
        for item in value:
            _check_json(item)
    elif isinstance(value, str):
        if any(0xd800 <= ord(c) <= 0xdfff or 0xfdd0 <= ord(c) <= 0xfdef
               or ord(c) & 0xffff >= 0xfffe for c in value):
            raise ValueError("Invalid I-JSON character")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("Non-finite PvD JSON number")


def covers(document, advertised):
    prefixes = [ipaddress.IPv6Network(value) for value in document["prefixes"]]
    return all(any(pio.subnet_of(net) for net in prefixes) for pio in advertised)


def validate(body, name, advertised, now):
    obj = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
    _check_json(obj)
    if not isinstance(obj, dict):
        raise ValueError("PvD response is not a JSON object")
    identifier = obj.get("identifier")
    if (not isinstance(identifier, str) or not identifier.isascii()
            or identifier.lower().removesuffix(".") != name):
        raise ValueError("PvD identifier mismatch")
    expires = obj.get("expires")
    if not isinstance(expires, str) or not _DATE.fullmatch(expires.upper()):
        raise ValueError("Expected RFC 3339 PvD expiry")
    end = datetime.fromisoformat(expires.upper().replace("Z", "+00:00")).timestamp()
    if end <= now:
        raise ValueError("Expired PvD information")
    prefixes = obj.get("prefixes")
    if (not isinstance(prefixes, list) or not all(isinstance(p, str) and "/" in p and "%" not in p for p in prefixes)
            or not covers(obj, advertised)):
        raise ValueError("PvD information does not cover every advertised prefix")
    result = {key: obj[key] for key in ("identifier", "expires", "prefixes")}
    if isinstance(obj.get("noInternet"), bool):
        result["noInternet"] = obj["noInternet"]
    zones = obj.get("dnsZones")
    if isinstance(zones, list) and all(isinstance(zone, str) for zone in zones):
        result["dnsZones"] = zones
    return result, end


@dataclass(frozen=True)
class Path:
    interface: str
    sources: tuple
    servers: tuple
    routes: tuple

    @classmethod
    def from_view(cls, interface, view):
        ra = view["ra"]
        sources = {}
        for ip, entry in network_views.addresses(view):
            if ip.version not in sources or isinstance(entry, dict) and entry.get("temporary"):
                sources[ip.version] = str(ip)
        routes = [*ra["onLink"], *(route for route, _, _ in ra["routes"])]
        return cls(interface, tuple(sorted(sources.items())),
                   tuple((s["address"], s["port"]) for s in view["dnsServers"]),
                   tuple(ipaddress.ip_network(net) for net in routes))


async def _resolve(path, host, backend):
    # Even the PvD ID itself may be outside the application's split-DNS
    # suffixes. Never use a default resolver, search list or sibling view.
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [dns.nameserver.Do53Nameserver(addr, port) for addr, port in path.servers]
    for version, _ in reversed(path.sources):
        try:
            answer = await resolver.resolve(host, "AAAA" if version == 6 else "A",
                                            search=False, lifetime=2, backend=backend)
        except dns.exception.DNSException as error:
            _LOG.debug("No scoped PvD DNS answer for %s: %s", host, error)
            continue
        for record in list(answer)[:4]:
            ip = ipaddress.ip_address(record.address)
            if (ip.version == version and not ip.is_unspecified and not ip.is_multicast
                    and not ip.is_loopback and not ip.is_link_local and not getattr(ip, "ipv4_mapped", None)
                    and any(ip in route for route in path.routes)):
                yield ip


async def _connect(path, backend, host, port, ca_file, check):
    tls = _BoundDNS(path.interface, check, tls=True, dns_sources=dict(path.sources))
    # Validate the DNS identity before issuing a scoped lookup.
    host = tls_server_name(host)
    context = await authenticated_context(ca_file, ["http/1.1"])
    async for address in _resolve(path, host, backend):
        try:
            family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
            return await tls.make_socket(
                family, socket.SOCK_STREAM, destination=(str(address), port), timeout=2,
                ssl_context=context, server_hostname=host,
            )
        except ssl.SSLError:
            raise
        except (OSError, asyncio.TimeoutError) as error:
            _LOG.debug("Cannot reach PvD HTTPS peer %s: %s", host, error)
            continue
    raise OSError("No reachable HTTPS endpoint in this PvD")


async def _response(response):
    headers = {}
    for key, value in response.headers:
        headers.setdefault(key.lower(), []).append(value)
    if 300 <= response.status < 400:
        location, = headers.get(b"location", ())
        if not location or any(b <= 32 or b >= 127 for b in location):
            raise ValueError("Invalid PvD redirect")
        return location.decode("ascii")
    if not 200 <= response.status < 300:
        raise ValueError("PvD HTTP request failed")
    media, = headers.get(b"content-type", ())
    if (media.partition(b";")[0].strip().lower() != _MEDIA
            or headers.get(b"content-encoding", [b"identity"]) != [b"identity"]):
        raise ValueError("Invalid PvD media type or encoding")
    body = bytearray()
    async for chunk in response.aiter_stream():
        if len(body) + len(chunk) > _MAX_BODY:
            raise ValueError("Oversized PvD information")
        body.extend(chunk)
    return bytes(body)


async def fetch(path, name, ca_file, check):
    backend = _BoundDNS(path.interface, check, dns_sources=dict(path.sources))
    target = f"https://{name}/.well-known/pvd"
    for _ in range(5):
        parts = urlsplit(target)
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.port == 0 or "\\" in target):
            raise ValueError("Unsafe PvD redirect")
        url = httpcore.URL(target)
        stream = await _connect(path, backend, parts.hostname, parts.port or 443, ca_file, check)
        async with stream:
            # Normal chain and hostname verification has already succeeded.
            # Require an exact DNS-ID for the original PvD, even on redirects.
            cert = stream.writer.get_extra_info("peercert")
            if not any(kind == "DNS" and dns_id.lower().removesuffix(".") == name
                       for kind, dns_id in cert.get("subjectAltName", ())):
                raise ValueError("Missing exact PvD DNS-ID")
            await check()
            http = httpcore.AsyncHTTP11Connection(url.origin, _HTTPStream(stream))
            headers = [(b"Accept", _MEDIA), (b"Accept-Encoding", b"identity")]
            async with http.stream("GET", url, headers=headers) as response:
                result = await _response(response)
        if isinstance(result, bytes):
            return result
        target = urljoin(target, result)
    raise ValueError("Too many PvD redirects")


@dataclass
class _Entry:
    sequence: int
    due: float
    path: Path | None = None
    prefixes: tuple = ()
    valid_until: float = math.inf
    document: dict | None = None
    expires: float = math.inf
    task: asyncio.Task | None = None

    def cancel(self):
        if self.task:
            self.task.cancel()
            self.task = None

    def invalidate(self):
        self.cancel()
        self.document = None
        if self.expires != math.inf:
            self.due = time.monotonic()
            self.expires = math.inf


class Discovery:
    """Cache, backoff and failure budgets for one local network attachment."""

    def __init__(self, interface, ca_file):
        self.interface = interface
        self.ca_file = ca_file
        self.entries = {}
        self.requests = []
        self.failed = set()
        self.tasks = set()
        self.deadline = math.inf

    def observe(self, name, sequence, delay, prefixes):
        # Called at packet receipt, not just at the next monitor poll. Even
        # a change followed by a wrap back to the old value invalidates it.
        old = self.entries.get(name)
        if sequence is None:
            if old:
                self.entries.pop(name).cancel()
            return
        if not old or old.sequence != sequence:
            due = time.monotonic()
            if old:
                old.cancel()
                due += random.uniform(0, (1 << (10 + delay)) / 1000)
            self.entries[name] = _Entry(sequence, due, prefixes=prefixes)
        elif old.prefixes != prefixes:
            old.prefixes = prefixes
            if old.document and not covers(old.document, prefixes):
                old.cancel()
                old.document = None
                self.failed.add(name)

    def get(self, name):
        entry = self.entries.get(name)
        if (entry and entry.document and time.time() < entry.expires
                and time.monotonic() < entry.valid_until):
            return deepcopy(entry.document)
        return None

    def _permitted_at(self, name, entry):
        if name in self.failed or len(self.failed) >= 10:
            return math.inf
        # A request counts even if cancelled or unsuccessful.
        due = max([entry.due] + [sent + 10 for sent, peer in self.requests if peer == name])
        if len(self.requests) >= 5:
            due = max(due, self.requests[0][0] + 10)
        return due

    async def _retrieve(self, name, entry, changed):
        task = asyncio.current_task()

        async def check():
            if (self.entries.get(name) is not entry or entry.task is not task
                    or time.monotonic() >= entry.valid_until or len(self.failed) >= 10):
                raise OSError("PvD attachment no longer current")

        try:
            await check()
            body = await asyncio.wait_for(fetch(entry.path, name, self.ca_file, check), 8)
            await check()
            wall = time.time()
            document, end = validate(body, name, entry.prefixes, wall)
            entry.document = document
            entry.expires = end
            entry.due = time.monotonic() + random.uniform((end - wall) / 2, end - wall)
        except (ValueError, RecursionError, OverflowError, ssl.SSLError, httpcore.ProtocolError) as error:
            _LOG.debug("Rejected PvD information for %s: %s", name, error)
            self.failed.add(name)
            entry.document = None
        except (OSError, asyncio.TimeoutError, httpcore.NetworkError, httpcore.ConnectionNotAvailable) as error:
            _LOG.debug("PvD information unavailable for %s: %s", name, error)
            # A missing address, DNS timeout or interrupted link isn't a
            # certificate, HTTP status or document failure.
            entry.due = time.monotonic() + 10
        finally:
            if entry.task is task:
                entry.task = None
                if changed:
                    changed.set()

    def refresh(self, views, changed):
        now = time.monotonic()
        self.requests = [(sent, name) for sent, name in self.requests if sent + 10 > now]
        self.deadline = math.inf
        for name in self.entries.keys() - views.keys():
            self.entries.pop(name).cancel()
        for name, entry in sorted(self.entries.items(), key=lambda pair: pair[1].due):
            view = views[name]
            path = Path.from_view(self.interface, view) if view["available"] and view["dnsServers"] else None
            if entry.path != path or entry.valid_until <= now:
                entry.invalidate()
                entry.path = path
            entry.valid_until = view["ra"]["expiresAt"] or math.inf
            if entry.document:
                if entry.expires <= time.time():
                    entry.document = None
                    entry.due = now
                else:
                    self.deadline = min(self.deadline, now + entry.expires - time.time())
            if path is None or entry.task:
                continue
            due = self._permitted_at(name, entry)
            if due > now:
                self.deadline = min(self.deadline, due)
                continue
            self.requests.append((now, name))
            entry.task = asyncio.create_task(self._retrieve(name, entry, changed))
            self.tasks.add(entry.task)
            entry.task.add_done_callback(self.tasks.discard)

    def stop(self):
        for entry in self.entries.values():
            entry.cancel()
        return list(self.tasks)
