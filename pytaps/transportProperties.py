import math
from enum import Enum

from . import tcp_fastopen
from .path_types import InterfaceType, PvDType, validate_selector


class PreferenceLevel(Enum):
    REQUIRE = 2
    PREFER = 1
    IGNORE = 0
    AVOID = -1
    PROHIBIT = -2


PROPERTY_ALIASES = {
    "preserve-msg-boundaries": "preserveMsgBoundaries",
    "per-msg-reliability": "perMsgReliability",
    "perMessageReliability": "perMsgReliability",
    "_pytaps.quic-stream-type": "_pytaps.quicStreamType",
    "_pytaps.quic-transport-mode": "_pytaps.quicTransportMode",
    "_pytaps.quic-reuse-association": "_pytaps.quicReuseAssociation",
    "preserve-order": "preserveOrder",
    "zero-rtt-msg": "zeroRttMsg",
    "per-msg-checksum-len-send": "fullChecksumSend",
    "per-msg-checksum-len-recv": "fullChecksumRecv",
    "congestion-control": "congestionControl",
    "soft-error-notify": "softErrorNotify",
    "retransmit-notify": "softErrorNotify",
    "unidirection-send": "Unidirectional Send",
    "unidirection-receive": "Unidirectional Receive",
    "bidirectional": "Bidirectional",
}


PREFERENCE_SELECTION_PROPERTIES = frozenset(
    {
        "reliability",
        "preserveMsgBoundaries",
        "perMsgReliability",
        "preserveOrder",
        "zeroRttMsg",
        "multistreaming",
        "fullChecksumSend",
        "fullChecksumRecv",
        "congestionControl",
        "keepAlive",
        "useTemporaryLocalAddress",
        "softErrorNotify",
        "activeReadBeforeSend",
        # Security feature properties are implementation extensions used to
        # prevent an insecure candidate from satisfying Security Parameters.
        "confidentiality",
        "integrity",
        "peerAuthentication",
        "secureKeyExchange",
    }
)

SET_SELECTION_PROPERTIES = frozenset({"interface", "pvd"})

SELECTION_PROPERTY_DEFAULTS = {
    "reliability": PreferenceLevel.REQUIRE,
    "preserveMsgBoundaries": PreferenceLevel.IGNORE,
    "perMsgReliability": PreferenceLevel.IGNORE,
    "preserveOrder": PreferenceLevel.REQUIRE,
    "zeroRttMsg": PreferenceLevel.IGNORE,
    "multistreaming": PreferenceLevel.PREFER,
    "fullChecksumSend": PreferenceLevel.REQUIRE,
    "fullChecksumRecv": PreferenceLevel.REQUIRE,
    "congestionControl": PreferenceLevel.REQUIRE,
    "keepAlive": PreferenceLevel.IGNORE,
    "interface": set(),
    "pvd": set(),
    "useTemporaryLocalAddress": PreferenceLevel.PREFER,
    "multipath": "Disabled",
    "advertisesAltaddr": False,
    "direction": "Bidirectional",
    "softErrorNotify": PreferenceLevel.IGNORE,
    "activeReadBeforeSend": PreferenceLevel.IGNORE,
    "confidentiality": PreferenceLevel.IGNORE,
    "integrity": PreferenceLevel.IGNORE,
    "peerAuthentication": PreferenceLevel.IGNORE,
    "secureKeyExchange": PreferenceLevel.IGNORE,
}

ACTION_SELECTION_DEFAULTS = {
    "initiate": {
        "useTemporaryLocalAddress": PreferenceLevel.PREFER,
        "multipath": "Disabled",
    },
    "listen": {
        "useTemporaryLocalAddress": PreferenceLevel.AVOID,
        "multipath": "Passive",
    },
    "rendezvous": {
        "useTemporaryLocalAddress": PreferenceLevel.AVOID,
        "multipath": "Disabled",
        "activeReadBeforeSend": PreferenceLevel.IGNORE,
    },
}

CONNECTION_PROPERTY_DEFAULTS = {
    "recvChecksumLen": "Full Coverage",
    "connPriority": 100,
    "connTimeout": "Disabled",
    "keepAliveTimeout": "Disabled",
    "connScheduler": "Weighted Fair Queueing",
    "connCapacityProfile": "Default",
    "multipathPolicy": "Handover",
    "minSendRate": "Unlimited",
    "minRecvRate": "Unlimited",
    "maxSendRate": "Unlimited",
    "maxRecvRate": "Unlimited",
    "groupConnLimit": "Unlimited",
    "isolateSession": False,
    "tcp.userTimeoutValue": None,
    "tcp.userTimeoutEnabled": False,
    "tcp.userTimeoutChangeable": True,
}

PROTOCOL_PROPERTY_DEFAULTS = {
    "_pytaps.quicStreamType": "Auto",
    "_pytaps.quicTransportMode": "Stream",
    "_pytaps.quicReuseAssociation": False,
}

PROTOCOL_ENUM_VALUES = {
    "_pytaps.quicStreamType": {
        "Auto",
        "Bidirectional",
        "Unidirectional",
    },
    "_pytaps.quicTransportMode": {
        "Stream",
        "Datagram",
    },
}

CONNECTION_ENUM_VALUES = {
    "connCapacityProfile": {
        "Default",
        "Scavenger",
        "Low Latency/Interactive",
        "Low Latency/Non-Interactive",
        "Constant-Rate Streaming",
        "Capacity-Seeking",
    },
    "multipathPolicy": {
        "Handover",
        "Interactive",
        "Aggregate",
    },
}


# RFC 9622 Section 8.1.5 types connScheduler as an Enumeration and points at the
# scheduler set of RFC 8260 Section 3. The canonical names below are the RFC 8260
# section titles; the aliases accept the SCTP socket-API spellings and the usual
# abbreviations.
CONNECTION_SCHEDULERS = (
    "First-Come, First-Served",
    "Round-Robin",
    "Round-Robin per Packet",
    "Priority-Based",
    "Fair Capacity",
    "Weighted Fair Queueing",
)

CONNECTION_SCHEDULER_ALIASES = {
    "sctp_ss_fcfs": "First-Come, First-Served",
    "fcfs": "First-Come, First-Served",
    "first come first served": "First-Come, First-Served",
    "sctp_ss_rr": "Round-Robin",
    "rr": "Round-Robin",
    "round robin": "Round-Robin",
    "sctp_ss_rr_pkt": "Round-Robin per Packet",
    "rr-p": "Round-Robin per Packet",
    "rr_pkt": "Round-Robin per Packet",
    "round robin per packet": "Round-Robin per Packet",
    "sctp_ss_prio": "Priority-Based",
    "pb": "Priority-Based",
    "prio": "Priority-Based",
    "priority based": "Priority-Based",
    "sctp_ss_fc": "Fair Capacity",
    "fc": "Fair Capacity",
    "fair capacity": "Fair Capacity",
    "fair bandwidth": "Fair Capacity",
    "sctp_ss_wfq": "Weighted Fair Queueing",
    "wfq": "Weighted Fair Queueing",
    "weighted fair queueing": "Weighted Fair Queueing",
    "weighted fair queuing": "Weighted Fair Queueing",
}

# Schedulers that apportion capacity according to Connection priority. RFC 9622
# Section 9.2.6 requires connPriority to be ordered over msgPriority, which only
# the priority-aware schedulers can honour.
PRIORITY_AWARE_SCHEDULERS = frozenset(
    {
        "Priority-Based",
        "Weighted Fair Queueing",
    }
)


def normalize_conn_scheduler(value):
    """Map an RFC 8260 scheduler spelling onto its canonical RFC 9622 name."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("connScheduler must be a non-empty Enumeration")
    candidate = value.strip()
    for scheduler in CONNECTION_SCHEDULERS:
        if candidate.casefold() == scheduler.casefold():
            return scheduler
    lookup = candidate.casefold().replace(",", "").replace("-", " ")
    lookup = " ".join(lookup.split())
    normalized = CONNECTION_SCHEDULER_ALIASES.get(
        candidate.casefold()
    ) or CONNECTION_SCHEDULER_ALIASES.get(lookup)
    if normalized is None:
        raise ValueError(f"Invalid connScheduler value: {value}")
    return normalized


PROTOCOLS = [
    {
        "name": "tcp",
        "reliability": True,
        "confidentiality": False,
        "integrity": False,
        "peerAuthentication": False,
        "secureKeyExchange": False,
        "preserveMsgBoundaries": False,
        "perMsgReliability": False,
        "preserveOrder": True,
        # Linux TFO is opt-in and depends on the role and network namespace.
        "zeroRttMsg": False,
        "multistreaming": False,
        "fullChecksumSend": True,
        "fullChecksumRecv": True,
        "congestionControl": True,
        "keepAlive": True,
        "multipath": False,
        "advertisesAltaddr": False,
        "softErrorNotify": False,
        "activeReadBeforeSend": True,
    },
    {
        "name": "udp",
        "reliability": False,
        "confidentiality": False,
        "integrity": False,
        "peerAuthentication": False,
        "secureKeyExchange": False,
        "preserveMsgBoundaries": True,
        "perMsgReliability": False,
        "preserveOrder": False,
        "zeroRttMsg": False,
        "multistreaming": False,
        "fullChecksumSend": True,
        "fullChecksumRecv": True,
        "congestionControl": False,
        "keepAlive": False,
        "multipath": False,
        "advertisesAltaddr": False,
        "softErrorNotify": False,
        "activeReadBeforeSend": True,
    },
    {
        "name": "tls-tcp",
        "reliability": True,
        "confidentiality": True,
        "integrity": True,
        "peerAuthentication": True,
        "secureKeyExchange": True,
        "preserveMsgBoundaries": False,
        "perMsgReliability": False,
        "preserveOrder": True,
        "zeroRttMsg": False,
        "multistreaming": False,
        "fullChecksumSend": True,
        "fullChecksumRecv": True,
        "congestionControl": True,
        "keepAlive": True,
        "multipath": False,
        "advertisesAltaddr": False,
        "softErrorNotify": False,
        "activeReadBeforeSend": True,
    },
    {
        "name": "quic",
        "reliability": True,
        "confidentiality": True,
        "integrity": True,
        "peerAuthentication": True,
        "secureKeyExchange": True,
        "preserveMsgBoundaries": False,
        "perMsgReliability": False,
        "preserveOrder": True,
        "zeroRttMsg": True,
        "multistreaming": True,
        "fullChecksumSend": True,
        "fullChecksumRecv": True,
        "congestionControl": True,
        "keepAlive": True,
        # QUIC migration provides validated path handover. This does not
        # advertise concurrent multipath scheduling.
        "multipath": True,
        "advertisesAltaddr": False,
        "softErrorNotify": False,
        "activeReadBeforeSend": True,
    },
]


CONNECTION_PROPERTY_SUPPORT = {
    "tcp": {
        "recvChecksumLen": "enforced",
        "connPriority": "advisory",
        "connTimeout": "platform-dependent",
        "keepAliveTimeout": "platform-dependent",
        "connScheduler": "sender-side",
        "connCapacityProfile": "advisory:dscp",
        "multipathPolicy": "no-op",
        "minSendRate": "advisory",
        "minRecvRate": "advisory",
        "maxSendRate": "enforced",
        "maxRecvRate": "enforced",
        "groupConnLimit": "enforced",
        "isolateSession": "enforced",
        "tcp.userTimeoutValue": "unsupported",
        "tcp.userTimeoutEnabled": "unsupported",
        "tcp.userTimeoutChangeable": "unsupported",
    },
    "tls-tcp": {
        "recvChecksumLen": "enforced",
        "connPriority": "advisory",
        "connTimeout": "platform-dependent",
        "keepAliveTimeout": "platform-dependent",
        "connScheduler": "sender-side",
        "connCapacityProfile": "advisory:dscp",
        "multipathPolicy": "no-op",
        "minSendRate": "advisory",
        "minRecvRate": "advisory",
        "maxSendRate": "enforced",
        "maxRecvRate": "enforced",
        "groupConnLimit": "enforced",
        "isolateSession": "enforced",
        "tcp.userTimeoutValue": "unsupported",
        "tcp.userTimeoutEnabled": "unsupported",
        "tcp.userTimeoutChangeable": "unsupported",
    },
    "udp": {
        "recvChecksumLen": "platform-dependent",
        "connPriority": "advisory",
        "connTimeout": "no-op",
        "keepAliveTimeout": "no-op",
        "connScheduler": "sender-side",
        "connCapacityProfile": "advisory:dscp",
        "multipathPolicy": "no-op",
        "minSendRate": "advisory",
        "minRecvRate": "advisory",
        "maxSendRate": "enforced",
        "maxRecvRate": "enforced",
        "groupConnLimit": "enforced",
        "isolateSession": "enforced",
        "tcp.userTimeoutValue": "not-applicable",
        "tcp.userTimeoutEnabled": "not-applicable",
        "tcp.userTimeoutChangeable": "not-applicable",
    },
    "quic": {
        "recvChecksumLen": "enforced",
        "connPriority": "advisory",
        "connTimeout": "enforced",
        "keepAliveTimeout": "enforced",
        "connScheduler": "sender-side",
        "connCapacityProfile": "advisory:dscp",
        "multipathPolicy": "handover-only",
        "minSendRate": "advisory",
        "minRecvRate": "advisory",
        "maxSendRate": "enforced",
        "maxRecvRate": "enforced",
        "groupConnLimit": "enforced",
        "isolateSession": "enforced",
        "tcp.userTimeoutValue": "not-applicable",
        "tcp.userTimeoutEnabled": "not-applicable",
        "tcp.userTimeoutChangeable": "not-applicable",
    },
}


MESSAGE_PROPERTY_SUPPORT = {
    "msgLifetime": "enforced",
    "msgPriority": "advisory",
    "msgOrdered": "capability-dependent",
    "msgReliable": "capability-dependent",
    "safelyReplayable": "metadata-only",
    "final": "enforced",
    "msgChecksumLen": "advisory",
    "msgCapacityProfile": "advisory",
    "noFragmentation": "capability-dependent",
    "noSegmentation": "capability-dependent",
}


_PROPERTY_NAME_LOOKUP = {
    **{
        name.casefold(): name
        for name in (
            set(SELECTION_PROPERTY_DEFAULTS)
            | set(CONNECTION_PROPERTY_DEFAULTS)
            | set(PROTOCOL_PROPERTY_DEFAULTS)
        )
    },
    **{
        alias.casefold(): canonical
        for alias, canonical in PROPERTY_ALIASES.items()
    },
}


def canonicalize_property_name(prop):
    if not isinstance(prop, str):
        raise TypeError("Transport Property names must be strings")
    return _PROPERTY_NAME_LOOKUP.get(prop.casefold(), prop)


def normalize_direction(value):
    if value is None:
        return SELECTION_PROPERTY_DEFAULTS["direction"]
    normalized = PROPERTY_ALIASES.get(value, value)
    if isinstance(normalized, str):
        by_lowercase = {
            "bidirectional": "Bidirectional",
            "unidirectional send": "Unidirectional Send",
            "unidirectional receive": "Unidirectional Receive",
        }
        normalized = by_lowercase.get(normalized.lower(), normalized)
    if normalized not in {
        "Bidirectional",
        "Unidirectional Send",
        "Unidirectional Receive",
    }:
        raise ValueError(f"Invalid direction value: {value}")
    return normalized


def _copy_value(value):
    return value.copy() if isinstance(value, set) else value


def _normalize_preference(value):
    if isinstance(value, PreferenceLevel):
        return value
    if isinstance(value, str):
        normalized = value.replace("_", " ").replace("-", " ").strip().lower()
        preferences = {
            "require": PreferenceLevel.REQUIRE,
            "prefer": PreferenceLevel.PREFER,
            "no preference": PreferenceLevel.IGNORE,
            "ignore": PreferenceLevel.IGNORE,
            "avoid": PreferenceLevel.AVOID,
            "prohibit": PreferenceLevel.PROHIBIT,
        }
        if normalized in preferences:
            return preferences[normalized]
    raise ValueError(f"Invalid Preference value: {value}")


def _normalize_multipath(value):
    if not isinstance(value, str):
        raise ValueError(f"Invalid multipath value: {value}")
    normalized = value.strip().lower()
    values = {
        "disabled": "Disabled",
        "active": "Active",
        "passive": "Passive",
    }
    if normalized not in values:
        raise ValueError(f"Invalid multipath value: {value}")
    return values[normalized]


def get_protocol_capabilities(protocol_name, transport_properties=None):
    for protocol in PROTOCOLS:
        if protocol["name"] != protocol_name:
            continue
        capabilities = protocol.copy()
        if (protocol_name == "tcp" and transport_properties is not None
                and transport_properties.get("zeroRttMsg") in {PreferenceLevel.PREFER, PreferenceLevel.REQUIRE}
                and not transport_properties.get("isolateSession")
                and transport_properties.action in {"initiate", "listen"}):
            listener = transport_properties.action == "listen"
            if listener or transport_properties.get("maxSendRate") == "Unlimited":
                capabilities["zeroRttMsg"] = tcp_fastopen.available(listener=listener)
        if transport_properties is not None and transport_properties.get("keepAlive") is PreferenceLevel.PROHIBIT:
            # Optional probes can be switched off without excluding the stack.
            capabilities["keepAlive"] = False
        if (protocol_name == "udp" and transport_properties is not None
                and transport_properties.get("recvChecksumLen") == 0
                and transport_properties.get("fullChecksumRecv") is PreferenceLevel.PROHIBIT):
            # IPv4 can admit unchecked packets. Resolved IPv6 leaves cannot.
            capabilities["fullChecksumRecv"] = False
        if (
            protocol_name == "quic"
            and transport_properties is not None
            and transport_properties.get("_pytaps.quicTransportMode")
            == "Datagram"
        ):
            capabilities.update(
                {
                    "reliability": False,
                    "preserveMsgBoundaries": True,
                    "perMsgReliability": False,
                    "preserveOrder": False,
                }
            )
        return capabilities
    raise KeyError(f"Unknown protocol: {protocol_name}")


def get_protocols(transport_properties=None):
    return [
        get_protocol_capabilities(protocol["name"], transport_properties)
        for protocol in PROTOCOLS
    ]


def get_backend_property_support(protocol_name, transport_properties=None):
    message_support = MESSAGE_PROPERTY_SUPPORT.copy()
    connection_support = CONNECTION_PROPERTY_SUPPORT.get(
        protocol_name,
        {},
    ).copy()
    if protocol_name == "udp":
        message_support["safelyReplayable"] = "required-for-send"
        message_support["msgCapacityProfile"] = "platform-dependent:dscp"
        message_support["noFragmentation"] = "platform-dependent"
        message_support["noSegmentation"] = "platform-dependent"
    elif protocol_name == "quic":
        message_support["noFragmentation"] = "platform-dependent"
        message_support["noSegmentation"] = "unsupported-for-stream"
        message_support["safelyReplayable"] = "enforced-for-0rtt"
        if (
            transport_properties is not None
            and transport_properties.get("_pytaps.quicTransportMode")
            == "Datagram"
        ):
            connection_support["connTimeout"] = "not-applicable"
            message_support["noSegmentation"] = "platform-dependent"
    elif protocol_name in {"tcp", "tls-tcp"}:
        message_support["noFragmentation"] = "platform-dependent"
        message_support["noSegmentation"] = "unsupported-for-stream"
    return {
        "connection": connection_support,
        "message": message_support,
    }


class TransportProperties:
    """Handle RFC 9622 Selection and Connection Properties.

    PyTAPS also accepts protocol-specific QUIC creation properties:
    ``_pytaps.quicStreamType`` (``Auto``, ``Bidirectional``, or
    ``Unidirectional``) and ``_pytaps.quicTransportMode`` (``Stream`` or
    ``Datagram``). ``_pytaps.quicReuseAssociation`` opts into live sharing
    across independent groups. They use the RFC 9622 implementation-specific namespace
    because no IETF-stream RFC defines equivalent ``quic.*`` properties.
    Protocol-specific properties configure QUIC only if QUIC is selected;
    they do not participate in protocol selection and are fixed once a
    Connection is established.
    """

    def __init__(
        self,
        selection_properties=None,
        connection_properties=None,
        protocol_properties=None,
        *,
        action="initiate",
    ):
        if action not in ACTION_SELECTION_DEFAULTS:
            raise ValueError(f"Unknown preestablishment action: {action}")
        self.action = action
        self.selection_properties = {
            key: _copy_value(value)
            for key, value in SELECTION_PROPERTY_DEFAULTS.items()
        }
        self.connection_properties = CONNECTION_PROPERTY_DEFAULTS.copy()
        self.protocol_properties = PROTOCOL_PROPERTY_DEFAULTS.copy()
        self.profile_message_properties = {}
        self.explicit_selection_properties = set()
        self.explicit_connection_properties = set()
        self.explicit_protocol_properties = set()
        self._apply_action_defaults(action)

        if selection_properties:
            for prop, value in selection_properties.items():
                self.set_property(prop, value)
        if connection_properties:
            for prop, value in connection_properties.items():
                self.set_property(prop, value)
        if protocol_properties:
            for prop, value in protocol_properties.items():
                self.set_property(prop, value)

    @property
    def properties(self):
        return self.selection_properties

    def _apply_action_defaults(self, action):
        for prop, value in ACTION_SELECTION_DEFAULTS[action].items():
            if prop not in self.explicit_selection_properties:
                self.selection_properties[prop] = _copy_value(value)

    def for_action(self, action):
        if action not in ACTION_SELECTION_DEFAULTS:
            raise ValueError(f"Unknown preestablishment action: {action}")
        cloned = self.clone()
        cloned.action = action
        cloned._apply_action_defaults(action)
        if action == "rendezvous":
            cloned.selection_properties["activeReadBeforeSend"] = PreferenceLevel.IGNORE
        return cloned

    def clone(self):
        cloned = object.__new__(TransportProperties)
        cloned.action = self.action
        cloned.selection_properties = {
            key: _copy_value(value)
            for key, value in self.selection_properties.items()
        }
        cloned.connection_properties = self.connection_properties.copy()
        cloned.protocol_properties = self.protocol_properties.copy()
        cloned.profile_message_properties = self.profile_message_properties.copy()
        cloned.explicit_selection_properties = set(self.explicit_selection_properties)
        cloned.explicit_connection_properties = set(self.explicit_connection_properties)
        cloned.explicit_protocol_properties = set(self.explicit_protocol_properties)
        return cloned

    def _normalize_selection_value(self, prop, value):
        if prop in PREFERENCE_SELECTION_PROPERTIES:
            return _normalize_preference(value)
        if prop in SET_SELECTION_PROPERTIES:
            if not isinstance(value, (set, list, tuple)):
                raise ValueError(f"{prop} must be a set of (Preference, value) pairs")
            normalized = set()
            for preference, identifier in value:
                normalized.add((_normalize_preference(preference), validate_selector(prop, identifier)))
            return normalized
        if prop == "multipath":
            return _normalize_multipath(value)
        if prop == "advertisesAltaddr":
            if not isinstance(value, bool):
                raise ValueError("advertisesAltaddr must be a Boolean")
            return value
        if prop == "direction":
            return normalize_direction(value)
        raise KeyError(f"Unknown Selection Property: {prop}")

    def _validate_connection_value(self, prop, value):
        if prop in {"connPriority"}:
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{prop} must be a non-negative Integer")
        elif prop in {"connTimeout", "keepAliveTimeout"}:
            if value != "Disabled" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or (isinstance(value, float) and not math.isfinite(value))
                or value <= 0
            ):
                raise ValueError(f"{prop} must be positive or Disabled")
        elif prop in {
            "minSendRate",
            "minRecvRate",
            "maxSendRate",
            "maxRecvRate",
            "groupConnLimit",
        }:
            if value != "Unlimited" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or (isinstance(value, float) and not math.isfinite(value))
                or value <= 0
            ):
                raise ValueError(f"{prop} must be positive or Unlimited")
        elif prop == "recvChecksumLen":
            if value != "Full Coverage" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value < 0
            ):
                raise ValueError(
                    "recvChecksumLen must be a non-negative Integer or Full Coverage"
                )
        elif prop in {
            "isolateSession",
            "tcp.userTimeoutEnabled",
            "tcp.userTimeoutChangeable",
        } and not isinstance(value, bool):
            raise ValueError(f"{prop} must be a Boolean")
        elif prop == "tcp.userTimeoutValue" and value is not None and (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value <= 0
        ):
            raise ValueError(
                "tcp.userTimeoutValue must be a positive Integer or None"
            )
        elif prop == "connScheduler":
            return normalize_conn_scheduler(value)
        elif (
            prop in CONNECTION_ENUM_VALUES
            and value not in CONNECTION_ENUM_VALUES[prop]
        ):
            raise ValueError(f"Invalid {prop} value: {value}")
        return value

    @staticmethod
    def _validate_protocol_value(prop, value):
        if prop == "_pytaps.quicReuseAssociation":
            if not isinstance(value, bool):
                raise ValueError(f"{prop} must be a Boolean")
            return value
        if not isinstance(value, str):
            raise ValueError(f"{prop} must be an Enumeration")
        normalized = {
            candidate.lower(): candidate
            for candidate in PROTOCOL_ENUM_VALUES[prop]
        }.get(value.lower())
        if normalized is None:
            raise ValueError(f"Invalid {prop} value: {value}")
        return normalized

    def set_property(self, prop, value):
        canonical = canonicalize_property_name(prop)
        if canonical in SELECTION_PROPERTY_DEFAULTS:
            self.selection_properties[canonical] = self._normalize_selection_value(
                canonical,
                value,
            )
            self.explicit_selection_properties.add(canonical)
            return self
        if canonical in CONNECTION_PROPERTY_DEFAULTS:
            self.connection_properties[canonical] = self._validate_connection_value(
                canonical,
                value,
            )
            self.explicit_connection_properties.add(canonical)
            return self
        if canonical in PROTOCOL_PROPERTY_DEFAULTS:
            self.protocol_properties[canonical] = self._validate_protocol_value(
                canonical,
                value,
            )
            self.explicit_protocol_properties.add(canonical)
            return self
        raise KeyError(f"Unknown Transport Property: {prop}")

    def add(self, prop, value):
        return self.set_property(prop, value)

    def get_property(self, prop, default=None):
        return self.get(prop, default)

    def default_property(self, prop):
        self.default(prop)
        return self

    def _set_preference(self, prop, preference):
        canonical = canonicalize_property_name(prop)
        if canonical not in PREFERENCE_SELECTION_PROPERTIES:
            if canonical not in SELECTION_PROPERTY_DEFAULTS:
                raise KeyError(f"Unknown Selection Property: {prop}")
            raise TypeError(f"{canonical} is not a Preference Selection Property")
        self.selection_properties[canonical] = preference
        self.explicit_selection_properties.add(canonical)
        return self

    def require(self, prop):
        return self._set_preference(prop, PreferenceLevel.REQUIRE)

    def prefer(self, prop):
        return self._set_preference(prop, PreferenceLevel.PREFER)

    def ignore(self, prop):
        return self._set_preference(prop, PreferenceLevel.IGNORE)

    def no_preference(self, prop):
        """RFC 9622 Appendix B.1 spelling of :meth:`ignore`."""
        return self._set_preference(prop, PreferenceLevel.IGNORE)

    def allow_unchecked_receive(self):
        """Permit, but do not require, receiving IPv4 UDP without a checksum."""
        return self.ignore("fullChecksumRecv").set_property("recvChecksumLen", 0)

    def avoid(self, prop):
        return self._set_preference(prop, PreferenceLevel.AVOID)

    def prohibit(self, prop):
        return self._set_preference(prop, PreferenceLevel.PROHIBIT)

    def default(self, prop):
        canonical = canonicalize_property_name(prop)
        if canonical in SELECTION_PROPERTY_DEFAULTS:
            default_value = ACTION_SELECTION_DEFAULTS[self.action].get(
                canonical,
                SELECTION_PROPERTY_DEFAULTS[canonical],
            )
            self.selection_properties[canonical] = _copy_value(default_value)
            self.explicit_selection_properties.discard(canonical)
            return self
        if canonical in CONNECTION_PROPERTY_DEFAULTS:
            self.connection_properties[canonical] = CONNECTION_PROPERTY_DEFAULTS[
                canonical
            ]
            self.explicit_connection_properties.discard(canonical)
            return self
        if canonical in PROTOCOL_PROPERTY_DEFAULTS:
            self.protocol_properties[canonical] = PROTOCOL_PROPERTY_DEFAULTS[
                canonical
            ]
            self.explicit_protocol_properties.discard(canonical)
            return self
        raise KeyError(f"Unknown Transport Property: {prop}")

    def get(self, prop, default=None):
        canonical = canonicalize_property_name(prop)
        if canonical in self.selection_properties:
            return self.selection_properties[canonical]
        if canonical in self.connection_properties:
            return self.connection_properties[canonical]
        if canonical in self.protocol_properties:
            return self.protocol_properties[canonical]
        return default

    def get_selection_properties(self):
        return {
            key: _copy_value(value)
            for key, value in self.selection_properties.items()
        }

    def get_connection_properties(self):
        return self.connection_properties.copy()

    def get_explicit_selection_properties(self):
        return set(self.explicit_selection_properties)

    def get_explicit_connection_properties(self):
        return set(self.explicit_connection_properties)

    def get_protocol_properties(self):
        return self.protocol_properties.copy()

    def get_explicit_protocol_properties(self):
        return set(self.explicit_protocol_properties)

    def get_profile_message_properties(self):
        return self.profile_message_properties.copy()

    def get_properties(self):
        return {
            "selection": self.get_selection_properties(),
            "connection": self.get_connection_properties(),
            "protocolSpecific": self.get_protocol_properties(),
            "profileMessage": self.get_profile_message_properties(),
            "explicitSelection": self.get_explicit_selection_properties(),
            "explicitConnection": self.get_explicit_connection_properties(),
            "explicitProtocolSpecific": (
                self.get_explicit_protocol_properties()
            ),
        }

    def add_interface_preference(self, interface_id, preference):
        self.selection_properties["interface"].add(
            (_normalize_preference(preference), validate_selector("interface", interface_id))
        )
        self.explicit_selection_properties.add("interface")
        return self

    def add_interface_type_preference(self, interface_type, preference):
        """Select an interface category without matching an interface name."""
        return self.add_interface_preference(InterfaceType(interface_type), preference)

    def add_pvd_preference(self, pvd_id, preference):
        self.selection_properties["pvd"].add(
            (_normalize_preference(preference), validate_selector("pvd", pvd_id))
        )
        self.explicit_selection_properties.add("pvd")
        return self

    def add_pvd_type_preference(self, pvd_type, preference):
        """Select a provisioning service category or explicit metering state."""
        return self.add_pvd_preference(PvDType(pvd_type), preference)

    def apply_profile(self, profile_name):
        normalized = profile_name.replace("_", "-").lower()
        if normalized == "reliable-inorder-stream":
            self.require("reliability")
            self.require("preserveOrder")
            self.require("congestionControl")
            self.ignore("preserveMsgBoundaries")
            return self
        if normalized == "reliable-message":
            self.require("reliability")
            self.require("preserveMsgBoundaries")
            self.require("preserveOrder")
            self.require("congestionControl")
            return self
        if normalized == "unreliable-datagram":
            self.avoid("reliability")
            self.avoid("preserveOrder")
            self.ignore("congestionControl")
            self.require("preserveMsgBoundaries")
            self.profile_message_properties["safelyReplayable"] = True
            return self
        raise KeyError(f"Unknown Transport Property profile: {profile_name}")

    def reliable_inorder_stream(self):
        return self.apply_profile("reliable-inorder-stream")

    def reliable_message(self):
        return self.apply_profile("reliable-message")

    def unreliable_datagram(self):
        return self.apply_profile("unreliable-datagram")
