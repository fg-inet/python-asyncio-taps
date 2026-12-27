"""RFC 9460 service mappings and policy-independent DNS record parsing."""
import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import NamedTuple

from dns.rdtypes.svcbbase import ParamKey


@dataclass(frozen=True)
class ServiceBinding:
    scheme: str
    default_port: int
    transports: tuple
    defaults: tuple

    @property
    def rdtype(self):
        return "HTTPS" if self.scheme == "https" else "SVCB"

    def owner(self, endpoint):
        host = (endpoint.host_name or "").rstrip(".")
        if not host:
            raise ValueError("Service binding discovery requires a hostname")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("Service binding discovery requires a DNS name")
        port = self.default_port if endpoint.port is None else endpoint.port
        if not port:
            raise ValueError("Service binding requires a nonzero authority port")
        if port != self.default_port:
            name = f"_{port}._{self.scheme}.{host}."
        elif self.rdtype == "HTTPS":
            name = host + "."
        else:
            name = f"_{self.scheme}.{host}."
        return name, host, port

    def offers(self, security, endpoint):
        """Only the application, never DNS, defines the ClientHello lists."""
        if not security.require_peer_authentication or security.mode == "disabled":
            raise ValueError("Service bindings require authenticated TLS/TCP or QUIC")
        if not endpoint.host_name:
            raise ValueError("Service binding requires an origin hostname")
        if security.server_name and security.server_name.rstrip(".").lower() != endpoint.host_name.rstrip(".").lower():
            raise ValueError("The server name must match the service binding origin")
        mapping = dict(self.transports)
        offers = {}
        for alpn in security.alpn_protocols or self.defaults:
            transport = mapping.get(alpn)
            if transport and endpoint.protocol in (None, transport):
                offers.setdefault(transport, []).append(alpn)
        if not offers:
            raise ValueError("No compatible application ALPN for service binding")
        return offers


HTTPS = ServiceBinding("https", 443, (("http/1.1", "tls-tcp"), ("h2", "tls-tcp"), ("h3", "quic")), ("http/1.1",))


def custom_binding(scheme, default_port, alpn_transports, default_alpns):
    if not isinstance(scheme, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+-]{0,61}", scheme):
        raise ValueError("SVCB requires a single scheme label")
    if scheme.lower() in {"http", "https"}:
        raise ValueError("Use with_service('https') for HTTP service discovery")
    if type(default_port) is not int or not 1 <= default_port <= 65535:
        raise ValueError("Invalid default port for service binding")
    if not isinstance(alpn_transports, Mapping) or not alpn_transports or any(
        not isinstance(alpn, str) or not alpn.isascii() or not 1 <= len(alpn) <= 255
        or transport not in {"tls-tcp", "quic"} for alpn, transport in alpn_transports.items()
    ):
        raise ValueError("Map each ALPN to tls-tcp or quic")
    defaults = tuple(default_alpns)
    if not set(defaults) <= alpn_transports.keys():
        raise ValueError("Every default ALPN needs a transport mapping")
    return ServiceBinding(scheme.lower(), default_port, tuple(sorted(alpn_transports.items())), defaults)


class BindingRecord(NamedTuple):
    priority: int
    target: str
    port: int | None = None
    alpns: tuple = ()
    no_default: bool = False
    hints: tuple = ()
    compatible: bool = True


_SUPPORTED = {ParamKey.ALPN, ParamKey.NO_DEFAULT_ALPN, ParamKey.PORT, ParamKey.IPV4HINT, ParamKey.IPV6HINT}


def parse_binding(rr, owner):
    if not rr.priority:
        return BindingRecord(0, str(rr.target))  # Ignore all AliasMode SvcParams.
    params = rr.params
    mandatory = params.get(ParamKey.MANDATORY)
    no_default = ParamKey.NO_DEFAULT_ALPN in params
    alpn = params.get(ParamKey.ALPN)
    port = params.get(ParamKey.PORT)
    if ((mandatory and not set(mandatory.keys) <= _SUPPORTED.intersection(params))
            or (no_default and not alpn) or (port and port.port == 0)):
        return BindingRecord(rr.priority, str(rr.target), compatible=False)
    # SSLContext and aioquic take ASCII protocol names. Ignore opaque IDs
    # we cannot offer, without losing other usable protocol IDs in the RR.
    ids = tuple(value.decode("ascii") for value in alpn.ids if value.isascii()) if alpn else ()
    hints = tuple(ip for key in (ParamKey.IPV4HINT, ParamKey.IPV6HINT)
                  if key in params for ip in params[key].addresses)
    return BindingRecord(rr.priority, str(owner) if str(rr.target) == "." else str(rr.target),
                         port.port if port else None, ids, no_default, hints)


def compatible_transports(record, binding, offers):
    if not record.compatible:
        return ()
    advertised = set(record.alpns)
    if not record.no_default:
        advertised.update(binding.defaults)
    return tuple(proto for proto, alpns in offers.items() if not advertised.isdisjoint(alpns))
