"""Strict, authenticated DNS over TLS on a PyTAPS-selected interface."""
import asyncio
import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass

import dns.asyncbackend
import dns.asyncquery
import dns.nameserver


def tls_server_name(value):
    if not isinstance(value, str):
        raise ValueError("TLS requires a serverName")
    name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    if (len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                  for label in name.split("."))):
        raise ValueError("Invalid TLS serverName")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError("TLS serverName must be a DNS name")


async def authenticated_context(ca_file, protocols):
    context = await asyncio.to_thread(ssl.create_default_context, cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    context.set_alpn_protocols(protocols)
    return context


@dataclass(frozen=True)
class TLSResolver:
    """Include resolver identity and trust policy in the DNS view/cache key."""

    address: str
    port: int
    server_name: str
    ca_file: str | None = None

    def __post_init__(self):
        if type(self.port) is not int or not 1 <= self.port <= 65535 or self.port == 53:
            raise ValueError("Invalid DNS-over-TLS port")
        object.__setattr__(self, "server_name", tls_server_name(self.server_name))
        if self.ca_file is not None and (not isinstance(self.ca_file, str) or not self.ca_file):
            raise ValueError("DNS-over-TLS caFile must be a nonempty path")

    async def tls_context(self, protocols):
        return await authenticated_context(self.ca_file, protocols)


class BoundDoT(dns.nameserver.DoTNameserver):
    def __init__(self, server):
        super().__init__(server.address, server.port, hostname=server.server_name, verify=server.ca_file or True)
        self.server = server

    async def async_query(self, request, timeout, source, source_port, max_size, backend,
                          one_rr_per_rrset=False, ignore_trailing=False):
        # DoTNameserver.async_query does not forward the interface-bound
        # backend in all dnspython versions. Never use the default backend.
        if backend is None:
            raise OSError("DNS over TLS requires a scoped backend")
        context = await self.server.tls_context(["dot"])
        return await asyncio.wait_for(dns.asyncquery.tls(
            request, self.address, port=self.port, timeout=timeout, backend=backend,
            ssl_context=context, server_hostname=self.server.server_name,
            one_rr_per_rrset=one_rr_per_rrset, ignore_trailing=ignore_trailing,
        ), timeout)


class TLSStream(dns.asyncbackend.StreamSocket):
    """One DNS exchange. asyncio owns the bound socket after the upgrade."""

    def __init__(self, family, reader, writer):
        super().__init__(family, socket.SOCK_STREAM)
        self.reader = reader
        self.writer = writer

    async def getpeername(self):
        return self.writer.get_extra_info("peername")

    async def recv(self, size, timeout):
        return await asyncio.wait_for(self.reader.read(size), timeout)

    async def sendall(self, data, timeout):
        self.writer.write(data)
        await asyncio.wait_for(self.writer.drain(), timeout)

    async def close(self):
        self.writer.close()
        try:
            # A stalled resolver must not hold up the winner of a race.
            await asyncio.wait_for(self.writer.wait_closed(), 0.1)
        except (OSError, asyncio.TimeoutError):
            self.writer.transport.abort()
        except asyncio.CancelledError:
            self.writer.transport.abort()
            raise
