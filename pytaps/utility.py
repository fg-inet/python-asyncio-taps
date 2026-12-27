import asyncio
import contextvars
import datetime
import ipaddress
import logging
import socket
import warnings
from dataclasses import dataclass, replace
from enum import Enum
from heapq import nsmallest
from math import inf

from . import ipv6_sources, network_views, path_types
from .endpoint import LocalEndpoint
from .system_policy import PortableInterfacePolicyProvider
from .udp import checksum_mode
from pytaps.transportProperties import (
    PreferenceLevel,
    canonicalize_property_name,
    get_protocol_capabilities,
    get_protocols,
)

_CURRENT_CANDIDATE_VIEW = contextvars.ContextVar(
    "pytaps_current_candidate_view",
    default=None,
)

EVENT_HISTORY_LIMIT = 50


def current_task_or_none():
    """Return the running Task, or None when there is no running loop.

    Cleanup paths use the current Task only to avoid cancelling themselves.
    They can also run while a loop is being torn down, where asking for the
    current Task raises instead of answering.
    """
    try:
        return asyncio.current_task()
    except RuntimeError:
        return None

# Contiguous addresses of the leading family to try before alternating, the
# "First Address Family Count" of Section 4 of RFC 8305.
FIRST_ADDRESS_FAMILY_COUNT = 1

colors = {
    "red": "\x1b[31;1m",
    "green": "\x1b[32;1m",
    "yellow": "\x1b[33;1m",
    "blue": "\x1b[34;1m",
    "magenta": "\x1b[35;1m",
    "cyan": "\x1b[36;1m",
    "grey": "\x1b[37;1m",
    "white": "\x1b[38;1m"
}


class ConnectionState(Enum):
    ESTABLISHING = 0
    ESTABLISHED = 1
    CLOSING = 2
    CLOSED = 3


def print_time(msg="", color="red"):
    warnings.warn("\x1b[31;1mprint_time is deprecated, switch to a logger (e.g. with setup_logger()).\x1b[0m", DeprecationWarning, 2)
    print(str(datetime.datetime.now()) + ": " + msg, color)


def color_emit(emit):
    def new(*args):
        level = args[0].levelno
        if level == logging.CRITICAL:
            color = "red"
        elif level == logging.WARNING:
            color = "yellow"
        elif level == logging.INFO:
            color = "green"
        else:
            color = "white"
        args[0].levelname = f'{colors[color]}{args[0].levelname}\x1b[0m'
        return emit(*args)
    return new


def setup_logger(module, color="white"):
    logger = logging.getLogger(module)
    if getattr(logger, "_pytaps_configured", False):
        return logger

    logger.setLevel(logging.INFO)
    logger.propagate = False
    ch = logging.StreamHandler()
    ch.setLevel(logging.INFO)
    ch.setFormatter(logging.Formatter(f'%(asctime)s - {colors[color]}%(name)s \x1b[0m- %(levelname)s: %(message)s'))
    ch.emit = color_emit(ch.emit)
    logger.addHandler(ch)
    logger._pytaps_configured = True
    return logger


def schedule_callback(loop, callback, *arg_variants):
    if callback is None:
        return False

    if not arg_variants:
        arg_variants = ((),)

    last_error = None
    for args in arg_variants:
        try:
            loop.create_task(callback(*args))
            return True
        except TypeError as exc:
            last_error = exc
            continue

    if last_error is not None:
        raise last_error
    return False


@dataclass(frozen=True)
class Candidate:
    protocol: str
    remote_address: str
    address_family: int
    path: str = "default"
    local_address: str | None = None
    local_endpoint: object | None = None
    remote_endpoint: object | None = None
    branch_id: str | None = None
    resolution_source: str = "configured"
    resolution_duration: float | None = None
    dns_view: object | None = None
    service_target: object | None = None
    configured_remote: object | None = None


@dataclass(frozen=True)
class CandidateBranch:
    protocol: str
    path: str
    local_endpoint: object | None
    remote_endpoint: object
    branch_id: str
    address_limit: int | None = None

    @property
    def local_address(self):
        return self.local_endpoint.effective_address() if self.local_endpoint is not None else None

    @property
    def remote_address(self):
        return self.remote_endpoint.effective_address()


def _preference_weight(property_name, transport_properties):
    if property_name in transport_properties.get_explicit_selection_properties():
        return 2
    return 1


def _supports_selection_property(protocol, property_name, property_value):
    if property_name not in protocol:
        return None
    supported_value = protocol[property_name]
    if property_name == "multipath" and isinstance(property_value, str):
        return property_value == "Disabled" or supported_value is not False
    if property_name == "advertisesAltaddr":
        return bool(supported_value) if property_value else True
    return supported_value is not False


def _protocol_details(protocol_name, transport_properties=None):
    return get_protocol_capabilities(protocol_name, transport_properties)


def rank_protocol_candidates(
    transport_properties,
    connection_context=None,
    available_protocols=None,
):
    """Rank protocol branches per RFC 9623 sorting guidance."""
    available_protocols = (
        set(available_protocols)
        if available_protocols is not None
        else None
    )
    ranked_protocols = []
    for protocol in get_protocols(transport_properties):
        if (
            available_protocols is not None
            and protocol["name"] not in available_protocols
        ):
            continue
        if (
            protocol["name"] == "udp"
            and transport_properties.get("direction")
            != "Unidirectional Receive"
            and transport_properties.get_profile_message_properties().get(
                "safelyReplayable"
            )
            is not True
        ):
            continue
        quic_datagram_mode = (
            protocol["name"] == "quic"
            and transport_properties.get("_pytaps.quicTransportMode")
            == "Datagram"
        )
        if (
            connection_context is not None
            and connection_context.protocol_policy.get(protocol["name"], {}).get("available") is False
        ):
            continue
        prefer_score = 0
        avoid_score = 0
        excluded = False

        for property_name, property_value in transport_properties.selection_properties.items():
            canonical_property = canonicalize_property_name(property_name)
            if canonical_property in {"direction", "interface", "pvd"}:
                continue
            if (
                quic_datagram_mode
                and canonical_property
                in {
                    "reliability",
                    "preserveMsgBoundaries",
                    "perMsgReliability",
                    "preserveOrder",
                }
                and canonical_property
                not in transport_properties.explicit_selection_properties
            ):
                continue

            support = _supports_selection_property(protocol, canonical_property, property_value)
            if support is None:
                continue
            if canonical_property in {
                "advertisesAltaddr",
            }:
                if not support:
                    excluded = True
                    break
                continue
            if canonical_property == "multipath":
                if property_value != "Disabled" and support:
                    prefer_score += _preference_weight(
                        canonical_property,
                        transport_properties,
                    )
                continue

            weight = _preference_weight(canonical_property, transport_properties)
            if property_value is PreferenceLevel.PROHIBIT and support:
                excluded = True
                break
            if property_value is PreferenceLevel.REQUIRE and not support:
                excluded = True
                break
            if property_value is PreferenceLevel.PREFER and support:
                prefer_score += weight
            if property_value is PreferenceLevel.AVOID and support:
                avoid_score += weight

        if not excluded:
            cache_score = (
                connection_context.get_protocol_score(protocol["name"])
                if connection_context is not None else 0
            )
            ranked_protocols.append((protocol, prefer_score, avoid_score, cache_score))

    ranked_protocols.sort(
        key=lambda value: (
            -value[1],
            -value[3],
            value[2],
            value[0]["name"],
        )
    )
    return ranked_protocols


def describe_unsatisfiable_properties(
    transport_properties,
    connection_context=None,
    available_protocols=None,
):
    """Explain why no protocol matches, or return None when one does.

    Section 3.1 of RFC 9623 asks for a Property set that no available protocol
    can satisfy to be reported during preestablishment, as early as possible,
    rather than after resources have been allocated for an attempt that cannot
    succeed.
    """
    if rank_protocol_candidates(
        transport_properties,
        connection_context=connection_context,
        available_protocols=available_protocols,
    ):
        return None

    protocols = [
        protocol
        for protocol in get_protocols(transport_properties)
        if available_protocols is None
        or protocol["name"] in available_protocols
    ]
    if not protocols:
        return "no transport protocol is available"

    unmet_requirements = []
    unavoidable_prohibitions = []
    for name, value in transport_properties.selection_properties.items():
        canonical = canonicalize_property_name(name)
        if canonical in {"direction", "interface", "pvd"}:
            continue
        if value is PreferenceLevel.REQUIRE:
            if not any(
                _supports_selection_property(protocol, canonical, value)
                for protocol in protocols
            ):
                unmet_requirements.append(canonical)
        elif value is PreferenceLevel.PROHIBIT:
            if all(
                _supports_selection_property(protocol, canonical, value)
                for protocol in protocols
            ):
                unavoidable_prohibitions.append(canonical)

    reasons = []
    if unmet_requirements:
        reasons.append(
            "no available protocol provides required "
            + ", ".join(sorted(unmet_requirements))
        )
    if unavoidable_prohibitions:
        reasons.append(
            "every available protocol provides prohibited "
            + ", ".join(sorted(unavoidable_prohibitions))
        )
    if not reasons:
        # Each constraint is individually satisfiable, so the combination the
        # application asked for is what no single protocol offers.
        explicit = transport_properties.get_explicit_selection_properties()
        constraints = []
        for name in sorted(explicit):
            value = transport_properties.selection_properties.get(name)
            if value is PreferenceLevel.REQUIRE:
                constraints.append(f"require {name}")
            elif value is PreferenceLevel.PROHIBIT:
                constraints.append(f"prohibit {name}")
        reasons.append(
            "no single available protocol satisfies "
            + ", ".join(constraints)
            if constraints
            else "no available protocol satisfies the Transport Properties"
        )
    return "; ".join(reasons)


_HARD = {PreferenceLevel.REQUIRE, PreferenceLevel.PROHIBIT}


def has_path_constraints(properties):
    return properties.get("useTemporaryLocalAddress") in _HARD or any(
        level in _HARD for key in ("interface", "pvd") for level, _ in properties.get(key)
    )


def _selection_scores(properties, interface, policy, context):
    """Match identifiers and categories without collapsing conflicting rules."""
    pvd = policy.get("pvdId")
    domain = context.pvd_policy.get(pvd, {}) if context else {}
    if domain.get("available") is False:
        return None
    scores = []
    for key, actual in (("interface", interface), ("pvd", pvd)):
        required = set()
        satisfied = set()
        score = 0
        for level, value in properties.get(key):
            if level is PreferenceLevel.IGNORE:
                continue
            if isinstance(value, path_types.InterfaceType):
                group = "type"
                choices = path_types.interface_types(policy)
            elif isinstance(value, path_types.PvDType):
                if value.name in ("metered", "unmetered"):
                    group = "metering"
                    metered = policy.get("metered", domain.get("metered"))
                    choices = ({path_types.PvDType("metered" if metered else "unmetered")}
                               if isinstance(metered, bool) else None)
                else:
                    group = "type"
                    choices = path_types.pvd_types(policy, domain)
            else:
                group = "id"
                if key == "pvd":
                    value = network_views.pvd_key(policy, value)
                choices = {actual} if actual is not None else None
            # Unknown is not proof of either inclusion or exclusion.
            if choices is None:
                if level in _HARD:
                    return None
                continue
            if level is PreferenceLevel.REQUIRE:
                required.add(group)
                if value in choices:
                    satisfied.add(group)
            elif value in choices:
                if level is PreferenceLevel.PROHIBIT:
                    return None
                score += level.value
        # Alternatives within one dimension; an ID never overrides a type.
        if required != satisfied:
            return None
        scores.append(score)
    return scores


def _path_inventory(context, *, classify=False):
    if context and (context.interface_policy or context.system_policy_source != "manual"):
        return context.interface_policy
    try:
        interfaces = PortableInterfacePolicyProvider().snapshot().interfaces
        if classify:
            ipv6_sources.enrich(interfaces)
        return interfaces
    except (OSError, ImportError):
        return {}


def constrained_bindings(endpoint, properties, context):
    """Expand wildcard binds to concrete source addresses, preserving port and family."""
    classify = "useTemporaryLocalAddress" in properties.get_explicit_selection_properties()
    inventory = _path_inventory(context, classify=classify)
    endpoint = endpoint if endpoint is not None else LocalEndpoint()
    address = ipaddress.ip_address(endpoint.address) if endpoint.address else None
    scoped = []
    scope_required = endpoint.network_view is not None or (context is not None and network_views.native(context))
    for interface, parent in inventory.items():
        if "views" in parent and endpoint.interface in (None, interface):
            # Include withdrawn views and expired addresses when deciding ownership.
            # Otherwise an empty set of eligible binds turns into a default route.
            if endpoint.interface or any(
                address == ip for policy in (parent, *parent["views"].values())
                for ip, _ in network_views.addresses(policy, include_unusable=True)
            ):
                scope_required = True
            scoped.extend(network_views.bindings(context, endpoint, interface, parent))
    if (address and not address.is_unspecified) or endpoint.host_name or endpoint.is_multicast:
        candidates = [] if scope_required else [endpoint]
    else:
        candidates = []
        for interface, policy in inventory.items():
            if "views" in policy or endpoint.network_view:
                continue
            if policy.get("available") is False or endpoint.interface not in (None, interface):
                continue
            for ip, entry in network_views.addresses(policy):
                if address and address.version != ip.version:
                    continue
                if ip.is_link_local and not endpoint.interface:
                    continue
                local = endpoint.clone().with_address(str(ip)).with_interface(interface)
                if (classify and ip.version == 6 and isinstance(entry, dict)
                        and context and not context.interface_policy and context.system_policy_source == "manual"):
                    # Preserve the one-shot native inventory across branch clones
                    # without installing a policy on the shared ConnectionContext.
                    local._source_hint = (interface, str(ip), entry)
                candidates.append(local)
    return [candidate for candidate in scoped + candidates if path_satisfies_constraints(
        candidate, properties, context, inventory=inventory
    )]


def _source_owner(address, inventory):
    # A source address alone identifies a path only when it has one owner.
    owners = []
    for interface, policy in inventory.items():
        for entry in policy.get("addresses", ()):
            value = entry.get("address") if isinstance(entry, dict) else entry
            try:
                matches = ipaddress.ip_address(value) == address
            except ValueError:
                continue
            if matches:
                owners.append((interface, policy, entry))
                break
    return owners[0] if len(owners) == 1 else (None, {}, {})


def _temporary_status(address, entry):
    if address.version == 4 or address.ipv4_mapped or address.is_loopback:
        return False
    return entry.get("temporary") if isinstance(entry, dict) else None


def source_entry(endpoint, context):
    if not endpoint or not endpoint.address or context is None:
        return None
    try:
        address = ipaddress.ip_address(endpoint.address)
        if (not context.interface_policy and context.system_policy_source == "manual"
                and endpoint._source_hint and endpoint._source_hint[:2] == (endpoint.interface, endpoint.address)):
            return endpoint._source_hint[2]
        if endpoint.interface:
            policy = network_views.current(context, endpoint)
            return next((entry for ip, entry in network_views.addresses(policy) if ip == address), None)
        return _source_owner(address, context.interface_policy)[2]
    except (ValueError, OSError):
        return None


def uses_temporary_address(endpoint, context):
    if not endpoint or not endpoint.address:
        return False
    try:
        address = ipaddress.ip_address(endpoint.address)
    except ValueError:
        return False
    if _temporary_status(address, None) is False:
        return False
    entry = source_entry(endpoint, context)
    if not entry and not context.interface_policy and context.system_policy_source == "manual":
        entry = _source_owner(address, _path_inventory(context, classify=True))[2]
    return _temporary_status(address, entry) is True


def _source_cost(endpoint, properties, context):
    """Order usable sources within a path, before cached performance."""
    entry = source_entry(endpoint, context)
    temporary = isinstance(entry, dict) and _temporary_status(ipaddress.ip_address(endpoint.address), entry) is True
    preference = properties.get("useTemporaryLocalAddress")
    bias = 0
    if temporary:
        if preference is PreferenceLevel.PREFER:
            bias = -1
        elif preference is PreferenceLevel.AVOID:
            bias = 1
    return ipv6_sources.deprecated(entry), bias


def path_satisfies_constraints(endpoint, properties, context, *, inventory=None):
    """Only admit hard path preferences that the concrete bind can satisfy."""
    scoped = endpoint is not None and endpoint.network_view is not None
    hard = has_path_constraints(properties)
    if not scoped and not hard and not (endpoint and endpoint.address and context and ":" in endpoint.address):
        return True
    if endpoint is None or not endpoint.address:
        return False
    try:
        address = ipaddress.ip_address(endpoint.address)
    except ValueError:
        return False
    if not scoped and context and address.version == 6 and not address.is_unspecified:
        policy = context.interface_policy.get(endpoint.interface, {})
        entry = source_entry(endpoint, context)
        if "addresses" in policy and (not policy.get("available", True) or entry is None):
            return False
        if not ipv6_sources.usable(entry):
            return False
    if not scoped and not hard:
        return True
    if address.is_unspecified or address.is_multicast:
        return False
    if inventory is None:
        inventory = _path_inventory(context, classify=properties.get("useTemporaryLocalAddress") in _HARD)
    if scoped:
        interface = endpoint.interface
        try:
            policy = network_views.current(context, endpoint)
        except OSError:
            return False
        entry = next((e for ip, e in network_views.addresses(policy) if ip == address), None)
        if entry is None:
            return False
    else:
        interface, policy, entry = _source_owner(address, inventory)
        if not ipv6_sources.usable(entry):
            return False
    if policy.get("available") is False or (
        endpoint.interface and interface and endpoint.interface != interface
    ):
        return False
    if _selection_scores(properties, interface, policy, context) is None:
        return False
    temporary = properties.get("useTemporaryLocalAddress")
    if temporary in _HARD:
        is_temporary = _temporary_status(address, entry)
        if is_temporary is not (temporary is PreferenceLevel.REQUIRE):
            return False
    return True


def _minimum_rate_targets(properties):
    direction = properties.get("direction")
    send, recv = properties.get("minSendRate"), properties.get("minRecvRate")
    targets = {}
    if direction != "Unidirectional Receive" and send != "Unlimited":
        targets["maxSendThroughputBps"] = send
    if direction != "Unidirectional Send" and recv != "Unlimited":
        targets["maxRecvThroughputBps"] = recv
    return targets


def _minimum_rate_cost(properties, context, local, remote, protocol, network):
    """Prefer meeting every active bound (-1) to falling short (+1); 0 is unknown."""
    targets = _minimum_rate_targets(properties)
    if not targets or None in remote:
        return 0

    cost = 0
    for peaks in context._throughput_by_path(local, remote, protocol, network):
        if any(peaks[metric] is None for metric in targets):
            return 0
        path_cost = -1 if all(peaks[metric] >= target for metric, target in targets.items()) else 1
        if cost and cost != path_cost:
            return 0
        cost = path_cost
    return cost


_LATENCY_PROFILES = {"Low Latency/Interactive", "Low Latency/Non-Interactive"}


def _profile_cost(properties, context, local, remote, protocol, network):
    """Compare rate suitability first, then the profile's own metrics."""
    rate = _minimum_rate_cost(properties, context, local, remote, protocol, network)
    profile = properties.get("connCapacityProfile")
    if profile == "Capacity-Seeking":
        metric = ("maxRecvThroughputBps" if properties.get("direction") == "Unidirectional Receive"
                  else "maxSendThroughputBps")
        paths = context._throughput_by_path(local, remote, protocol, network)
        return rate, -max((path[metric] or 0 for path in paths), default=0), 0
    if profile not in _LATENCY_PROFILES:
        return rate, 0, 0

    metrics = None if None in remote else context.get_performance_metrics(local, remote, protocol, network_id=network)
    if not metrics or metrics["matchCount"] != 1 or metrics["smoothedRtt"] is None:
        return rate, inf, inf
    variation = metrics["rttVariation"] if profile == "Low Latency/Non-Interactive" else None
    return rate, metrics["smoothedRtt"], variation if variation is not None else inf


def _break_profile_ties(ranked, properties):
    """Order (priority, profile cost, candidate) triples, preserving input order on ties."""
    # Missing evidence disables just the rate comparison for this tie, not
    # the normal profile ordering. A shortfall never removes a fallback.
    unknown = {priority for priority, (rate, _, _), _candidate in ranked if not rate}
    ranked = [
        ((priority, 0 if priority in unknown else rate), (cost, secondary), candidate)
        for priority, (rate, cost, secondary), candidate in ranked
    ]
    profile = properties.get("connCapacityProfile")
    if profile in _LATENCY_PROFILES:
        missing_rtt = {priority for priority, (rtt, _), _candidate in ranked if rtt == inf}
        missing_variation = {(priority, rtt) for priority, (rtt, variation), _ in ranked if variation == inf}

        def latency_key(item):
            priority, (rtt, variation), _ = item
            if priority in missing_rtt:
                return priority, 0, 0
            return priority, rtt, 0 if (priority, rtt) in missing_variation else variation

        ranked.sort(key=latency_key)
        return [candidate for _, _, candidate in ranked]

    incomplete = set()
    if profile == "Capacity-Seeking" and properties.get("direction") == "Unidirectional Receive":
        incomplete = {priority for priority, (cost, _), _candidate in ranked if not cost}
    ranked.sort(key=lambda item: (item[0], 0 if item[0] in incomplete else item[1][0]))
    return [candidate for _, _, candidate in ranked]


def _rank_path_candidate(
    local_endpoint,
    transport_properties,
    connection_context,
    performance_targets,
):
    if not path_satisfies_constraints(local_endpoint, transport_properties, connection_context):
        return None

    def performance_order():
        neutral_cost = (0, inf, inf) if transport_properties.get("connCapacityProfile") in _LATENCY_PROFILES else (0, 0, 0)
        if connection_context is None:
            return 0, neutral_cost
        address = local_endpoint.effective_address() if local_endpoint is not None else None
        interface = local_endpoint.interface if local_endpoint is not None else None
        network = connection_context.get_network_id(interface, local_address=address, endpoint=local_endpoint)
        if performance_targets is None:  # standalone path ranking, no race
            return -connection_context.get_network_performance_score(network), neutral_cost
        return min((
            (-connection_context.get_performance_score(address, remote, proto, network_id=network),
             _profile_cost(transport_properties, connection_context, address, remote, proto, network))
            for remote, proto in performance_targets
            if local_endpoint is None or local_endpoint.protocol in (None, proto)
        ), default=(0, neutral_cost))

    def ranked(interface, prefer=0, avoid=0, system=0):
        performance, cost = performance_order()
        source = _source_cost(local_endpoint, transport_properties, connection_context)
        priority = (-(prefer - avoid + system), -prefer, avoid, source, performance)
        label = f"{interface}@{local_endpoint.network_view}" if local_endpoint and local_endpoint.network_view else interface
        return priority, cost, (label or "default", interface, local_endpoint)

    if local_endpoint is None or not local_endpoint.interface:
        return ranked(None)
    interface_id = local_endpoint.interface

    policy = (
        network_views.current(connection_context, local_endpoint)
        if connection_context is not None else {}
    )
    if policy.get("available") is False:
        return None

    scores = _selection_scores(transport_properties, interface_id, policy, connection_context)
    if scores is None:
        return None
    interface_score, pvd_score = scores
    interface_pvd = policy.get("pvdId")
    prefer_score = max(0, interface_score)
    avoid_score = max(0, -interface_score)
    system_score = policy.get("preferenceAdjustment", 0) + 2 * pvd_score

    if policy.get("relativeCost") == "low":
        system_score += 1
    elif policy.get("relativeCost") == "high":
        system_score -= 1

    if (
        transport_properties.selection_properties.get("useTemporaryLocalAddress")
        is PreferenceLevel.PREFER
        and policy
        and not policy.get("supportsTemporaryAddress", True)
    ):
        system_score -= 1

    if connection_context is not None and interface_pvd in connection_context.pvd_policy:
        pvd_policy = connection_context.pvd_policy[interface_pvd]
        system_score += pvd_policy.get("preferenceAdjustment", 0)

    return ranked(interface_id, prefer_score, avoid_score, system_score)


def _rank_path_candidates_with_endpoints(
    local_endpoints,
    transport_properties,
    connection_context=None,
    performance_targets=None,
):
    if local_endpoints is None:
        local_endpoints = [None]
    elif not isinstance(local_endpoints, (list, tuple)):
        local_endpoints = [local_endpoints]

    ranked = []
    for local_endpoint in local_endpoints:
        candidate = _rank_path_candidate(
            local_endpoint,
            transport_properties,
            connection_context,
            performance_targets,
        )
        if candidate is not None:
            ranked.append(candidate)
    return _break_profile_ties(ranked, transport_properties)


def rank_path_candidates(local_endpoint, transport_properties, connection_context=None):
    """Rank one or more RFC 9622 Local Endpoint candidates."""
    return [
        (path, path_interface)
        for path, path_interface, _endpoint in _rank_path_candidates_with_endpoints(
            local_endpoint,
            transport_properties,
            connection_context=connection_context,
        )
    ]


def _interleave_address_families(ordered, first_address_family_count):
    """Interleave the two address families of an ordered address list.

    Section 4 of RFC 8305 asks the first address family to be followed by an
    address of the other family, so that a long run of one family cannot stall
    establishment when connectivity over that family is impaired.
    ``first_address_family_count`` is the number of contiguous addresses of the
    leading family to attempt before alternating.
    """
    if len(ordered) < 2:
        return list(ordered)
    leading_family = ordered[0][0]
    primary = [entry for entry in ordered if entry[0] == leading_family]
    secondary = [entry for entry in ordered if entry[0] != leading_family]
    if not secondary:
        return list(ordered)

    interleaved = []
    take = max(1, first_address_family_count)
    while primary or secondary:
        for _ in range(take):
            if primary:
                interleaved.append(primary.pop(0))
        take = 1
        if secondary:
            interleaved.append(secondary.pop(0))
    return interleaved


def order_remote_addresses(
    remote_addrs,
    connection_context=None,
    *,
    first_address_family_count=None,
):
    """Order resolved Remote Endpoint addresses for staggered racing.

    Addresses are ranked by System Policy and address family preference, then
    the two families are interleaved following Section 4 of RFC 8305, which
    Section 4.3.2 of RFC 9623 points at for racing between IP addresses.
    """
    def sort_key(entry):
        family, address = entry
        family_name = "ipv6" if family == socket.AddressFamily.AF_INET6 else "ipv4"
        family_rank = 1 if family_name == "ipv6" else 0
        policy_adjustment = (
            connection_context.address_family_policy.get(family_name, 0)
            if connection_context is not None else 0
        )
        return (-policy_adjustment, -family_rank, address)

    ordered = sorted(remote_addrs, key=sort_key)
    if first_address_family_count is None:
        first_address_family_count = FIRST_ADDRESS_FAMILY_COUNT
    return _interleave_address_families(ordered, first_address_family_count)


def build_protocol_candidates(
    transport_properties,
    connection_context=None,
    available_protocols=None,
):
    return [
        protocol_info[0]["name"]
        for protocol_info in rank_protocol_candidates(
            transport_properties,
            connection_context=connection_context,
            available_protocols=available_protocols,
        )
    ]


def _performance_targets(remotes, protocols):
    # An unresolved name (or port) is not a wildcard for all TCP history.
    return {
        ((address, endpoint.port), protocol)
        for address, endpoint in remotes
        if address is not None and endpoint is not None and endpoint.port is not None
        for protocol in protocols
        if endpoint.protocol in (None, protocol) and (not endpoint.is_multicast or protocol == "udp")
    }


def build_candidate_branches(
    connection,
    *,
    local_endpoints=None,
    available_protocols=None,
    limit=None,
):
    """Build unresolved path -> protocol -> endpoint branches."""
    if local_endpoints is None:
        local_endpoints = getattr(connection, "local_endpoints", None) or [None]
    ordered_protocols = build_protocol_candidates(
        connection.transport_properties,
        connection_context=connection.connection_context,
        available_protocols=available_protocols,
    )
    ordered_paths = _rank_path_candidates_with_endpoints(
        local_endpoints, connection.transport_properties, connection.connection_context,
        _performance_targets(((ep.effective_address(), ep) for ep in connection.remote_endpoints), ordered_protocols),
    )

    branches = []
    count = 0
    for path_index, (path_label, _path_interface, local_endpoint) in enumerate(
        ordered_paths
    ):
        for protocol_index, protocol_name in enumerate(ordered_protocols):
            if local_endpoint is not None and local_endpoint.protocol not in (None, protocol_name):
                continue
            siblings = []
            for endpoint_index, remote_endpoint in enumerate(
                connection.remote_endpoints
            ):
                if (
                    remote_endpoint.protocol is not None
                    and remote_endpoint.protocol != protocol_name
                ):
                    continue
                if remote_endpoint.is_multicast and protocol_name != "udp":
                    continue
                if remote_endpoint.network_view and (
                    not local_endpoint or remote_endpoint.network_view != local_endpoint.network_view
                    or remote_endpoint.interface not in (None, local_endpoint.interface)
                    or remote_endpoint._attachment not in (None, local_endpoint._attachment)
                ):
                    continue
                if (local_endpoint and local_endpoint.network_view
                        and remote_endpoint.interface not in (None, local_endpoint.interface)):
                    continue
                if remote_endpoint.dns_sd and (
                    not remote_endpoint.dns_sd.supports(protocol_name)
                    or not local_endpoint or not local_endpoint.interface
                    or remote_endpoint.interface not in (None, local_endpoint.interface)
                    or (protocol_name in ("tls-tcp", "quic") and not remote_endpoint.host_name
                        and not getattr(connection.security_parameters, "server_name", None))
                ):
                    continue
                branch_id = (
                    f"path-{path_index}:protocol-{protocol_index}:"
                    f"endpoint-{endpoint_index}"
                )
                siblings.append(
                    CandidateBranch(
                        protocol=protocol_name,
                        path=path_label,
                        local_endpoint=local_endpoint,
                        remote_endpoint=remote_endpoint,
                        branch_id=branch_id,
                    )
                )
            # Each configured endpoint gets a separate launch delay. Sorting
            # the leaves of a single DNS lookup cannot change those delays.
            if (len(siblings) > 1 and _minimum_rate_targets(connection.transport_properties)
                    and all(b.remote_address is not None and b.remote_endpoint.port is not None for b in siblings)):
                siblings = order_candidates_for_racing(connection, siblings)
            # One sibling per path and protocol before admitting seconds.
            # Keep only references until admission, not a Cartesian product
            # of cloned Local and Remote Endpoints.
            count += len(siblings)
            branches.extend((rank, protocol_index, path_index, branch)
                            for rank, branch in enumerate(siblings))
            if limit is not None and len(branches) > limit:
                branches = nsmallest(limit, branches)
    if limit is not None:
        connection._race_stats["branchesDiscarded"] = count - len(branches)
    if count == len(branches):
        branches.sort(key=lambda row: (row[2], row[1], row[0]))
    return [replace(branch,
                    local_endpoint=branch.local_endpoint.clone() if branch.local_endpoint else None,
                    remote_endpoint=branch.remote_endpoint.clone())
            for _, _, _, branch in branches]


def create_candidates(
    connection,
    remote_addrs=None,
    available_protocols=None,
    local_endpoints=None,
):
    """Build leaf candidates ordered as path -> protocol -> endpoint."""
    remote_addrs = list(remote_addrs or ())

    if local_endpoints is None:
        local_endpoints = (
            getattr(connection, "local_endpoints", None) or [None]
        )
    ordered_protocols = build_protocol_candidates(
        connection.transport_properties,
        connection_context=connection.connection_context,
        available_protocols=available_protocols,
    )
    ordered_paths = _rank_path_candidates_with_endpoints(
        local_endpoints, connection.transport_properties, connection.connection_context,
        _performance_targets(
            ((entry[1], entry[2] if len(entry) == 3 else connection.remote_endpoint) for entry in remote_addrs),
            ordered_protocols,
        ),
    )

    candidates = []
    for path_label, _path_interface, local_endpoint in ordered_paths:
        for protocol_name in ordered_protocols:
            if local_endpoint is not None and local_endpoint.protocol not in (None, protocol_name):
                continue
            protocol_remotes = []
            for remote_entry in remote_addrs:
                if len(remote_entry) == 2:
                    family, remote_address = remote_entry
                    remote_endpoint = connection.remote_endpoint
                else:
                    family, remote_address, remote_endpoint = remote_entry
                if (
                    remote_endpoint is not None
                    and remote_endpoint.protocol is not None
                    and remote_endpoint.protocol != protocol_name
                ):
                    continue
                if (
                    remote_endpoint is not None
                    and remote_endpoint.is_multicast
                    and protocol_name != "udp"
                ):
                    continue
                protocol_remotes.append(
                    (family, remote_address, remote_endpoint)
                )
            for family, remote_address, remote_endpoint in list(
                protocol_remotes
            ):
                for alt_family, alt_remote in (
                    connection.connection_context.get_alternate_remotes(
                        remote_address,
                        protocol=protocol_name,
                    )
                ):
                    resolved_family = alt_family
                    if resolved_family is None:
                        resolved_family = (
                            socket.AddressFamily.AF_INET6
                            if ":" in alt_remote else socket.AddressFamily.AF_INET
                        )
                    protocol_remotes.append(
                        (resolved_family, alt_remote, remote_endpoint)
                    )
            ordered_remotes = order_remote_addresses(
                [
                    (family, remote_address)
                    for family, remote_address, _endpoint in protocol_remotes
                ],
                connection_context=connection.connection_context,
            )
            address_order = {}
            for index, key in enumerate(ordered_remotes):
                address_order.setdefault(key, index)
            protocol_remotes = sorted(
                protocol_remotes,
                key=lambda entry: address_order[(entry[0], entry[1])],
            )
            seen = set()
            deduped_remotes = []
            for family, remote_address, remote_endpoint in protocol_remotes:
                remote_port = (
                    remote_endpoint.effective_port(protocol_name)
                    if remote_endpoint is not None
                    else None
                )
                key = (family, remote_address, remote_port, protocol_name)
                if key in seen:
                    continue
                seen.add(key)
                deduped_remotes.append(
                    (family, remote_address, remote_endpoint)
                )
            for family, remote_address, remote_endpoint in deduped_remotes:
                if protocol_name == "udp" and not (remote_endpoint and remote_endpoint.is_multicast):
                    try:
                        checksum_mode(remote_address, connection.transport_properties)
                    except OSError:
                        continue
                candidate_remote = (
                    remote_endpoint.clone()
                    if remote_endpoint is not None
                    else None
                )
                if candidate_remote is not None:
                    candidate_remote.address = remote_address
                    candidate_remote.port = candidate_remote.effective_port(
                        protocol_name
                    )
                candidate_local = (
                    local_endpoint.clone()
                    if local_endpoint is not None
                    else None
                )
                local_address = (
                    candidate_local.address
                    if candidate_local is not None
                    else None
                )
                if (
                    local_address is not None
                    and (":" in local_address)
                    != (family == socket.AddressFamily.AF_INET6)
                ):
                    continue
                candidates.append(
                    Candidate(
                        protocol=protocol_name,
                        remote_address=remote_address,
                        address_family=family,
                        path=path_label,
                        local_address=local_address,
                        local_endpoint=candidate_local,
                        remote_endpoint=candidate_remote,
                    )
                )
    return candidates


def order_candidates_for_racing(connection, candidates):
    protocol_order = {}
    path_order = {}
    for candidate in candidates:
        protocol_order.setdefault(candidate.protocol, len(protocol_order))
        path_order.setdefault(candidate.path, len(path_order))

    def rank(candidate):
        local_path = (
            (
                candidate.local_address,
                (
                    candidate.local_endpoint.port
                    if candidate.local_endpoint is not None
                    else (
                        connection.local_endpoint.port
                        if connection.local_endpoint is not None
                        else None
                    )
                ),
            )
            if candidate.local_address is not None
            else None
        )
        remote_port = (
            candidate.remote_endpoint.port
            if candidate.remote_endpoint is not None
            else connection.remote_endpoint.port
        )
        remote_path = (candidate.remote_address, remote_port)
        network_id = connection.connection_context.get_network_id(
            (
                candidate.local_endpoint.interface
                if candidate.local_endpoint is not None
                else (
                    candidate.path
                    if candidate.path != "default"
                    else None
                )
            ),
            local_address=candidate.local_address,
            endpoint=candidate.local_endpoint,
        )
        cache_score = connection.connection_context.get_path_score(
            local_path,
            remote_path,
            protocol=candidate.protocol,
            network_id=network_id,
        )
        target = getattr(candidate, "service_target", None)
        service_order = (target.record.priority, target.rank) if target else (0, 0)
        source = _source_cost(candidate.local_endpoint, connection.transport_properties, connection.connection_context)
        priority = (path_order[candidate.path], protocol_order[candidate.protocol], service_order, source, -cache_score)
        cost = _profile_cost(connection.transport_properties, connection.connection_context,
                             local_path, remote_path, candidate.protocol, network_id)
        return priority, cost, candidate

    return _break_profile_ties([rank(candidate) for candidate in candidates], connection.transport_properties)


# Define our own sleep function which keeps track of its running calls
# so we can cancel them once the Connection is established
# https://stackoverflow.com/questions/37209864/interrupt-all-asyncio-sleep-currently-executing
class SleepClassForRacing:
    tasks = set()

    async def sleep(self, delay, result=None, *, loop=None):
        coro = asyncio.sleep(delay, result=result)
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        try:
            return await task
        except asyncio.CancelledError:
            return result
        finally:
            self.tasks.remove(task)

    def cancel_all(self):
        for task in self.tasks:
            task.cancel()
