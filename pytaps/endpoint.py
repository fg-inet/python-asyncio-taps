import ipaddress
import socket
from copy import deepcopy
from dataclasses import dataclass, field

from .svcb import HTTPS, custom_binding


@dataclass(frozen=True)
class StunServer:
    address: str
    port: int
    credentials: object = field(default=None, repr=False)


class Endpoint:
    """Identity and constraints for one RFC 9622 network Endpoint."""

    def __init__(self):
        self.interface = None
        self.network_view = None
        self._attachment = None
        self.port = None
        self.service = None
        self.address = None
        self.host_name = None
        self.protocol = None
        self.multicast_group = None
        self.multicast_source = None
        self.hop_limit = None
        self.stun_server = None

    def with_port(self, port):
        """Set the 16-bit port identifier."""
        if isinstance(port, bool):
            raise ValueError("Port must be an Integer between 0 and 65535")
        if isinstance(port, int):
            normalized = port
        elif isinstance(port, str):
            try:
                normalized = int(port)
            except ValueError as exc:
                raise ValueError(
                    "Port must be an Integer between 0 and 65535"
                ) from exc
        else:
            raise ValueError("Port must be an Integer between 0 and 65535")
        if normalized < 0 or normalized > 65535:
            raise ValueError("Port must be an Integer between 0 and 65535")
        self.port = normalized
        return self

    def with_hostname(self, hostname):
        """Set the hostname identifier."""
        if not isinstance(hostname, str) or not hostname.strip():
            raise ValueError("Hostname must be a non-empty string")
        self.host_name = hostname.strip()
        return self

    def with_service(self, service):
        """Set an IANA service name or a DNS SRV identifier such as _chat._tcp."""
        if not isinstance(service, str) or not service.strip():
            raise ValueError("Service must be a non-empty string")
        self.service = service.strip()
        return self

    @property
    def uses_srv(self):
        return self.port is None and bool(self.service and self.service.startswith("_"))

    def srv_owner(self, protocol=None):
        """Return the absolute DNS owner and the application's reference name."""
        service, _, suffix = self.service.rstrip(".").partition(".")
        transport, _, domain = suffix.partition(".")
        protocol = protocol or self.protocol
        if not transport and protocol:
            transport = "_udp" if protocol in ("udp", "quic") else "_tcp"
        transport = transport.lower()
        if len(service) < 2 or transport not in ("_tcp", "_udp"):
            raise ValueError("SRV service must specify a service and _tcp or _udp")
        if protocol and (protocol in ("udp", "quic")) != (transport == "_udp"):
            raise ValueError(f"SRV transport {transport} does not match {protocol}")
        host = (self.host_name or domain).rstrip(".")
        if not host or (domain and domain.lower() != host.lower()) or self.effective_address() is not None:
            raise ValueError("SRV requires one matching hostname and no fixed address")
        return f"{service}.{transport}.{host}.", host

    def with_ip_address(self, address):
        """Set one IPv4 or IPv6 address identifier."""
        address_value = address
        if isinstance(address, str) and "%" in address:
            address_value, scope_id = address.rsplit("%", 1)
            if self.interface is not None and self.interface != scope_id:
                raise ValueError(
                    "IPv6 scope ID conflicts with the Endpoint interface"
                )
            self.with_interface(scope_id)
        try:
            normalized = str(ipaddress.ip_address(address_value))
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {address}") from exc
        self.address = normalized
        return self

    def with_address(self, address):
        """Python-friendly alias for :meth:`with_ip_address`."""
        return self.with_ip_address(address)

    def without_address(self, address=None):
        if address is None or self.address == str(address):
            self.address = None
        return self

    def with_protocol(self, protocol):
        """Restrict this Endpoint to one transport protocol identifier."""
        if not isinstance(protocol, str) or not protocol.strip():
            raise ValueError("Protocol must be a non-empty string")
        self.protocol = protocol.strip().lower()
        return self

    def with_interface(self, interface):
        if not isinstance(interface, str) or not interface.strip():
            raise ValueError("Interface must be a non-empty string")
        self.interface = interface.strip()
        return self

    def with_network_view(self, name):
        """Restrict the endpoint to a named view of its interface."""
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Expected a nonempty network view name")
        if self._attachment and name != self._attachment.name:
            raise ValueError("Cannot move a resolved endpoint between views")
        self.network_view = name
        return self

    def without_interface(self, interface=None):
        if interface is None or self.interface == interface:
            self.interface = None
        return self

    def with_hop_limit(self, hop_limit):
        if (
            not isinstance(hop_limit, int)
            or isinstance(hop_limit, bool)
            or hop_limit < 0
            or hop_limit > 255
        ):
            raise ValueError("Hop limit must be an Integer between 0 and 255")
        self.hop_limit = hop_limit
        return self

    def effective_port(self, protocol=None):
        if self.port is not None:
            return self.port
        if self.service is None:
            return None
        socket_protocol = "udp" if protocol in {"udp", "quic"} else "tcp"
        try:
            return socket.getservbyname(self.service, socket_protocol)
        except OSError as exc:
            raise ValueError(f"Unknown service: {self.service}") from exc

    def effective_address(self):
        return self.multicast_group or self.address

    def socket_address(self):
        """Return the IP literal in the form expected by socket APIs."""
        address = self.effective_address()
        if address is None or self.interface is None or "%" in address:
            return address
        parsed = ipaddress.ip_address(address)
        if parsed.version == 6 and (parsed.is_link_local or parsed.is_multicast):
            return f"{address}%{self.interface}"
        return address

    @property
    def is_multicast(self):
        return self.multicast_group is not None

    @property
    def has_multicast_address(self):
        address = self.effective_address()
        if address is None:
            return False
        ip = ipaddress.ip_address(address)
        return (getattr(ip, "ipv4_mapped", None) or ip).is_multicast

    def _identifiers(self):
        """Compare configured identifiers, not object identity or resolver metadata."""
        return (
            self.host_name.casefold() if self.host_name else None,
            self.address, self.port, self.service, self.interface, self.protocol,
            self.network_view, self._attachment,
            self.multicast_group, self.multicast_source, self.hop_limit, self.stun_server,
        )

    def clone(self):
        new_endpoint = self.__class__()
        new_endpoint.interface = self.interface
        new_endpoint.network_view = self.network_view
        new_endpoint._attachment = self._attachment
        new_endpoint.port = self.port
        new_endpoint.service = self.service
        new_endpoint.address = self.address
        new_endpoint.host_name = self.host_name
        new_endpoint.protocol = self.protocol
        new_endpoint.multicast_group = self.multicast_group
        new_endpoint.multicast_source = self.multicast_source
        new_endpoint.hop_limit = self.hop_limit
        new_endpoint.stun_server = deepcopy(self.stun_server)
        return new_endpoint

    def __repr__(self):
        identifiers = []
        for name in (
            "host_name",
            "port",
            "service",
            "address",
            "interface",
            "network_view",
            "protocol",
            "multicast_group",
            "multicast_source",
            "hop_limit",
            "stun_server",
        ):
            value = getattr(self, name)
            if value is not None:
                identifiers.append(f"{name}={value!r}")
        return f"{self.__class__.__name__}({', '.join(identifiers)})"


class LocalEndpoint(Endpoint):
    """A local Endpoint and its binding constraints."""

    _source_hint = None

    def clone(self):
        endpoint = super().clone()
        if self._source_hint:
            endpoint._source_hint = self._source_hint
        return endpoint

    def with_stun_server(self, address, port, credentials=None):
        self.stun_server = StunServer(
            address=str(address),
            port=Endpoint().with_port(port).port,
            credentials=credentials,
        )
        return self

    def with_any_source_multicast_group_ip(self, group_address):
        self.multicast_group = _normalize_multicast_address(group_address)
        self.multicast_source = None
        return self

    def with_single_source_multicast_group_ip(
        self,
        group_address,
        source_address,
    ):
        self.multicast_group = _normalize_multicast_address(group_address)
        source = ipaddress.ip_address(source_address)
        if source.is_multicast:
            raise ValueError("Multicast source must be a unicast IP address")
        self.multicast_source = str(source)
        return self


class RemoteEndpoint(Endpoint):
    """A remote Endpoint to resolve or contact."""

    _rendezvous_check = None
    binding = None
    dns_sd = None
    discovered_service = None
    _nat64 = None

    def with_dns_sd(self, service_type, *, instance=None):
        """Browse a local DNS-SD type, optionally selecting one UTF-8 instance."""
        from .mdns import ServiceType

        self.dns_sd = ServiceType(service_type, instance)
        self.binding = self.service = self.discovered_service = None
        return self

    def with_service(self, service):
        """Select HTTPS discovery for https, or an ordinary service/SRV name."""
        super().with_service(service)
        self.dns_sd = self.discovered_service = None
        self.binding = HTTPS if self.service.lower() == "https" else None
        return self

    def with_svcb(self, scheme, *, default_port, alpn_transports, default_alpns=()):
        """Opt into an RFC 9460 Port Prefix Naming mapping for a non-HTTP scheme."""
        self.binding = custom_binding(scheme, default_port, alpn_transports, default_alpns)
        self.dns_sd = self.discovered_service = None
        self.service = self.binding.scheme
        return self

    @property
    def needs_discovery(self):
        if self.dns_sd:
            return self.discovered_service is None
        return self.uses_srv or (self.binding is not None and self.effective_address() is None)

    def _identifiers(self):
        return (*super()._identifiers(), self.binding, self.dns_sd)

    def with_rendezvous_check(self, username, password):
        """Agree to short-term SHA-256 STUN checks with this UDP peer only."""
        for value, minimum, maximum in ((username, 1, 508), (password, 16, 256)):
            if (not isinstance(value, str) or not minimum <= len(value) <= maximum
                    or not value.isascii() or not all("!" <= ch <= "~" for ch in value)):
                raise ValueError("Use a printable ASCII check username and a 16-256 character secret")
        self._rendezvous_check = (username.encode("ascii"), password.encode("ascii"))
        return self

    def clone(self):
        cloned = super().clone()
        cloned.binding = self.binding
        cloned.dns_sd = self.dns_sd
        cloned.discovered_service = self.discovered_service
        cloned._nat64 = self._nat64
        cloned._rendezvous_check = self._rendezvous_check
        return cloned

    def with_multicast_group_ip(self, group_address):
        self.multicast_group = _normalize_multicast_address(group_address)
        return self


def _normalize_multicast_address(address):
    normalized = ipaddress.ip_address(address)
    if not normalized.is_multicast:
        raise ValueError(f"Not a multicast IP address: {address}")
    return str(normalized)
