"""Type selectors are distinct from literal interface names and PvD IDs."""
from dataclasses import dataclass


_INTERFACE_TYPES = {
    "wi-fi": "wifi", "802-11-wireless": "wifi",
    "ethernet": "wired", "wired ethernet": "wired", "802-3-ethernet": "wired",
    "gsm": "cellular", "cdma": "cellular", "wwan": "cellular",
}


def _name(value):
    if not isinstance(value, str) or not value.strip() or value.strip().casefold() == "unknown":
        raise ValueError("Expected a nonempty, known path type")
    return value.strip().casefold()


@dataclass(frozen=True)
class InterfaceType:
    name: str

    def __post_init__(self):
        name = _name(self.name)
        object.__setattr__(self, "name", _INTERFACE_TYPES.get(name, name))


@dataclass(frozen=True)
class PvDType:
    name: str

    def __post_init__(self):
        object.__setattr__(self, "name", _name(self.name))


def validate_selector(prop, selector):
    if ((prop == "interface" and isinstance(selector, PvDType))
            or (prop == "pvd" and isinstance(selector, InterfaceType))):
        raise ValueError(f"Wrong type selector for {prop}")
    return selector


def interface_types(policy):
    try:
        return {InterfaceType(policy.get("interfaceType", policy.get("interface_type")))}
    except ValueError:
        return None


def pvd_types(policy, domain):
    # A view can specialize the administrator's classification for a PvD ID.
    # Never infer a VPN from a service name, DNS suffix or HTTPS hint.
    for source in (policy, domain):
        if "pvdTypes" in source:
            values = source["pvdTypes"]
        elif "pvdType" in source:
            values = [source["pvdType"]]
        else:
            continue
        if not isinstance(values, (list, tuple, set, frozenset)) or not values:
            return None
        try:
            return {PvDType(value) for value in values}
        except ValueError:
            return None
    return None
