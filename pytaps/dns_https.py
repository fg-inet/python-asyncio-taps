"""RFC 8484 POST over a single authenticated, interface-bound TLS socket."""
import asyncio
import re
import socket
from copy import copy
from dataclasses import dataclass

import dns.message
import dns.nameserver
import httpcore

from .dns_tls import TLSResolver


_MEDIA = b"application/dns-message"
_MAX_MESSAGE = 65535


@dataclass(frozen=True)
class HTTPSResolver(TLSResolver):
    path: str = "/dns-query"

    def __post_init__(self):
        super().__post_init__()
        if self.port == 853:
            raise ValueError("DNS over HTTPS cannot use the DNS-over-TLS port")
        if (not isinstance(self.path, str) or self.path.startswith("//")
                or not re.fullmatch(r"/(?:[a-zA-Z0-9._~!$&'()*+,;=:@/?-]|%[0-9a-fA-F]{2})*", self.path)):
            raise ValueError("DNS over HTTPS requires an absolute request path, not a URL")

    @property
    def url(self):
        port = "" if self.port == 443 else f":{self.port}"
        return f"https://{self.server_name}{port}{self.path}"


class _HTTPStream(httpcore.AsyncNetworkStream):
    """HTTP framing only: httpcore never gets to resolve or dial a host."""

    def __init__(self, stream):
        self.stream = stream

    async def read(self, max_bytes, timeout=None):
        return await self.stream.recv(max_bytes, timeout)

    async def write(self, buffer, timeout=None):
        # HTTP/2 checks for pending control frames even after END_STREAM.
        if buffer:
            await self.stream.sendall(buffer, timeout)

    async def aclose(self):
        # The outer TLSStream context owns bounded shutdown, including cancellation.
        self.stream.writer.close()


def _seconds(value):
    if not value.isdigit():
        raise OSError("Invalid DNS-over-HTTPS cache lifetime")
    return int(value) if len(value) <= 10 else 2**31


async def _response(response, request, one_rr_per_rrset):
    if response.status != 200:
        raise OSError(f"DNS-over-HTTPS status {response.status}")
    age = None
    lifetime = 2**31
    media = None
    for key, value in response.headers:
        key = key.lower()
        if key == b"content-type":
            if media is not None:
                raise OSError("Multiple DNS-over-HTTPS content types")
            media = value.partition(b";")[0].strip().lower()
        elif key == b"content-encoding" and value.lower() != b"identity":
            raise OSError("Unexpected DNS-over-HTTPS content encoding")
        elif key == b"age":
            if age is not None:
                raise OSError("Multiple DNS-over-HTTPS Age headers")
            age = _seconds(value)
        elif key == b"cache-control":
            for directive in value.lower().split(b","):
                name, _, arg = directive.strip().partition(b"=")
                if name in (b"no-store", b"no-cache"):
                    lifetime = 0
                elif name == b"max-age":
                    lifetime = min(lifetime, _seconds(arg.strip(b'"')))
    if media != _MEDIA:
        raise OSError("Expected application/dns-message")
    body = bytearray()
    async for chunk in response.aiter_stream():
        if len(body) + len(chunk) > _MAX_MESSAGE:
            raise OSError("Oversized DNS-over-HTTPS response")
        body.extend(chunk)
    answer = dns.message.from_wire(bytes(body), one_rr_per_rrset=one_rr_per_rrset, raise_on_truncation=True)
    if not request.is_response(answer):
        raise OSError("DNS-over-HTTPS response does not match the query")
    # Apply HTTP age before dnspython computes the shortest TTL in an alias chain.
    for rrset in answer.answer:
        rrset.ttl = max(0, min(rrset.ttl, lifetime) - (age or 0))
    return answer


class BoundDoH(dns.nameserver.DoHNameserver):
    def __init__(self, server):
        super().__init__(server.url, bootstrap_address=server.address, verify=server.ca_file or True)
        self.server = server

    async def async_query(self, request, timeout, source, source_port, max_size, backend,
                          one_rr_per_rrset=False, ignore_trailing=False):
        if backend is None:
            raise OSError("DNS over HTTPS requires a scoped backend")
        try:
            return await asyncio.wait_for(self._exchange(request, backend, timeout, one_rr_per_rrset), timeout)
        except (httpcore.ProtocolError, httpcore.NetworkError, httpcore.ConnectionNotAvailable) as error:
            raise OSError("DNS-over-HTTPS exchange failed") from error

    async def _exchange(self, request, backend, timeout, one_rr_per_rrset):
        server = self.server
        context = await server.tls_context(["h2", "http/1.1"])
        family = socket.AF_INET6 if ":" in server.address else socket.AF_INET
        stream = await backend.make_socket(
            family, socket.SOCK_STREAM, destination=(server.address, server.port),
            timeout=timeout, ssl_context=context, server_hostname=server.server_name,
        )
        async with stream:
            alpn = stream.writer.get_extra_info("ssl_object").selected_alpn_protocol()
            connection = httpcore.AsyncHTTP2Connection if alpn == "h2" else httpcore.AsyncHTTP11Connection
            url = httpcore.URL(self.url)
            http = connection(url.origin, _HTTPStream(stream))
            query = copy(request)
            query.id = 0
            headers = [(b"Accept", _MEDIA), (b"Content-Type", _MEDIA), (b"Accept-Encoding", b"identity")]
            async with http.stream("POST", url, headers=headers, content=query.to_wire()) as response:
                return await _response(response, query, one_rr_per_rrset)
