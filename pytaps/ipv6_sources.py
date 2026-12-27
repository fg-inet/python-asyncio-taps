"""Per-address IPv6 source policy. Lifetimes use the monotonic clock."""
import ipaddress
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path


def classified(interfaces):
    fields = {"temporary", "deprecated", "validUntil", "preferredUntil", "tentative", "dadFailed"}
    return any(isinstance(entry, dict) and not fields.isdisjoint(entry)
               for policy in interfaces.values() for entry in policy.get("addresses", ()))


def usable(entry):
    if not isinstance(entry, dict):
        return True
    deadline = entry.get("validUntil")
    return not (entry.get("tentative") or entry.get("dadFailed")
                or deadline is not None and time.monotonic() >= deadline)


def deprecated(entry):
    if not isinstance(entry, dict):
        return False
    deadline = entry.get("preferredUntil")
    return bool(entry.get("deprecated") or deadline is not None and time.monotonic() >= deadline)


def _metadata(flags, preferred, valid, now, *, uncertainty=0):
    result = {"temporary": "temporary" in flags}
    for flag, key in (("deprecated", "deprecated"), ("tentative", "tentative"),
                      ("dadfailed", "dadFailed"), ("duplicated", "dadFailed")):
        if flag in flags:
            result[key] = True
    for key, seconds in (("preferredUntil", preferred), ("validUntil", valid)):
        if seconds not in (None, "infty", "forever", 0xffffffff):
            result[key] = now + max(0, int(seconds) - uncertainty)
    return result


def _darwin(output, now):
    interface = None
    for line in output.splitlines():
        if line and not line[0].isspace():
            interface = line.partition(":")[0]
        fields = line.split()
        if not interface or fields[:1] != ["inet6"] or "prefixlen" not in fields:
            continue
        address = str(ipaddress.IPv6Address(fields[1].split("%")[0]))
        preferred = fields[fields.index("pltime") + 1] if "pltime" in fields else None
        valid = fields[fields.index("vltime") + 1] if "vltime" in fields else None
        yield (interface, address), _metadata(fields, preferred, valid, now)


def _linux(output, now):
    for link in json.loads(output):
        for info in link["addr_info"]:
            if info["family"] != "inet6":
                continue
            flags = {key for key, value in info.items() if value is True}
            # IFA_F_SECONDARY denotes IFA_F_TEMPORARY for IPv6 only.
            if "secondary" in flags:
                flags.add("temporary")
            # Linux subtracts the age rounded down to whole seconds. A
            # cached source must not outlive the earliest possible expiry.
            yield (link["ifname"], str(ipaddress.IPv6Address(info["local"]))), _metadata(
                flags, info.get("preferred_life_time"), info.get("valid_life_time"), now, uncertainty=1)


def _proc_linux(output):
    # Minimal installations without iproute2 still expose the kernel flags.
    for line in output.splitlines():
        address, _, _, _, bits, interface = line.split()
        flags = {name for bit, name in ((1, "temporary"), (8, "dadfailed"),
                                        (32, "deprecated"), (64, "tentative")) if int(bits, 16) & bit}
        yield (interface, str(ipaddress.IPv6Address(int(address, 16)))), _metadata(flags, None, None, 0)


def _read():
    now = time.monotonic()
    if sys.platform == "darwin":
        command, parse = ["/sbin/ifconfig", "-aL", "inet6"], _darwin
    elif sys.platform == "linux":
        if not (ip := shutil.which("ip")):
            return dict(_proc_linux(Path("/proc/net/if_inet6").read_text(encoding="ascii")))
        command, parse = [ip, "-j", "-6", "address", "show"], _linux
    else:
        return {}
    output = subprocess.run(command, capture_output=True, check=True, text=True, timeout=1).stdout
    return dict(parse(output, now))


def enrich(interfaces, previous=None):
    """Only annotate addresses actually enumerated on the matching interface."""
    try:
        metadata = _read()
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, IndexError):
        # A failed read is not proof of a stable (non-temporary) address.
        return {}
    for interface, policy in interfaces.items():
        for entry in policy.get("addresses", ()):
            if not isinstance(entry, dict):
                continue
            key = interface, entry.get("address")
            values = metadata.get(key)
            if values is None:
                continue
            # Whole-second countdowns must not churn DNS epochs on each poll.
            old = (previous or {}).get(key, {})
            for field in ("preferredUntil", "validUntil"):
                if field in values and field in old and abs(values[field] - old[field]) < 1:
                    values[field] = old[field]
            entry.update(values)
    return metadata
