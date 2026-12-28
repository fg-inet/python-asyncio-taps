"""Application Endpoint edits, separate from observations of socket addresses."""
import ipaddress

from . import network_views


def _address(value):
    return ipaddress.ip_address(str(value).split("%", 1)[0]) if value else None


def local_matches(selector, local):
    """Match a source path, not the ephemeral ports of its private sockets."""
    if selector.interface and selector.interface != local.interface:
        return False
    if selector.network_view and selector.network_view != local.network_view:
        return False
    if selector._attachment:
        a, b = selector._attachment, local._attachment
        # A link going down and coming back changes its epoch, not the
        # application's withdrawal of this path.
        if not b or (a.pvd, a.network) != (b.pvd, b.network):
            return False
    address = _address(selector.effective_address())
    return not address or address == _address(local.effective_address())


def remote_matches(selector, peer, protocol):
    if selector.protocol not in (None, protocol) or not network_views.matches(selector, peer):
        return False
    if selector.port is not None and selector.port != peer.port:
        return False
    if selector.service and selector.service != peer.service:
        return False
    if selector.host_name and selector.host_name.casefold() != (peer.host_name or "").casefold():
        return False
    address = selector.effective_address()
    return (_address(address) == _address(peer.effective_address()) if address
            else bool(selector.host_name or selector.dns_sd and selector.dns_sd == peer.dns_sd))


class LocalChanges:
    """Preserve explicit choices across policy refreshes and pool repairs."""

    def __init__(self):
        self.added = []
        self.removed = []

    def excludes(self, local):
        return any(local_matches(ep, local) for ep in self.removed)

    def add(self, endpoint):
        self.removed = [ep for ep in self.removed
                        if not local_matches(ep, endpoint) and not local_matches(endpoint, ep)]
        self.added.append(endpoint.clone())

    def remove(self, endpoints, known, sources, protocol):
        """Withdraw a used path, but not a different, unused bind port."""
        keys = [ep._identifiers() for ep in known]
        for endpoint in endpoints:
            if endpoint.protocol not in (None, protocol):
                continue
            used = any(endpoint.port in (None, 0, source.port) and local_matches(endpoint, source)
                       for source in sources)
            if endpoint._identifiers() not in keys:
                # Secondary pool paths may have been found automatically,
                # without a corresponding application AddLocal.
                if not used or not (endpoint.effective_address() or endpoint.interface or endpoint.network_view):
                    continue
            self.added = [ep for ep in self.added if ep._identifiers() != endpoint._identifiers()
                          and not (used and any(local_matches(ep, source) and local_matches(endpoint, source)
                                                for source in sources))]
            if (used or not endpoint.port) and not self.excludes(endpoint):
                self.removed.append(endpoint.clone())

    def candidates(self, context):
        yield from context.get_system_local_endpoints()
        # An application can supply a literal bind address without a
        # System Policy provider. Never use that to bypass managed views.
        if not context.interface_policy:
            for ep in self.added:
                if (ep.address and not ep.interface and not ep.network_view and not ep._attachment
                        and not ep.has_multicast_address and not _address(ep.address).is_unspecified):
                    yield ep.clone()
