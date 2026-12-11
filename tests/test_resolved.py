import socket

import pytest

from pytaps.resolved import discover, parse_link


def properties():
    return {k: {"type": typ, "data": data} for k, typ, data in [
        ("ScopesMask", "t", 1), ("DNSOverTLS", "s", "no"), ("DNSSEC", "s", "no"),
        ("DNSEx", "a(iayqs)", [[2, [192, 0, 2, 1], 0, ""],
                                [socket.AF_INET6, list(bytes.fromhex("20010db8" + "00" * 11 + "01")), 5353, ""]]),
        ("Domains", "a(sb)", [["split.test", True]]), ("DefaultRoute", "b", False)]}


def test_resolved_servers_and_routing_domains():
    settings = parse_link(12, properties())
    assert settings.servers == (("192.0.2.1", 53), ("2001:db8::1", 5353))
    assert settings.permits("HOST.Split.Test.")
    assert not settings.permits("notsplit.test") and not settings.permits("printer")


@pytest.mark.parametrize(("key", "value"), [
    ("DNSSEC", "allow-downgrade"), ("DNSOverTLS", "opportunistic"), ("ScopesMask", 2),
    ("DNSEx", []), ("DNSEx", [[2, [127, 0, 0, 53], 53, ""]]),
    ("DNSEx", [[2, [192, 0, 2, 1], 853, "vpn.example"]]),
])
def test_cannot_bypass_native_policy(key, value):
    props = properties()
    props[key]["data"] = value
    with pytest.raises(OSError):
        parse_link(12, props)


@pytest.mark.asyncio
async def test_missing_link_properties_fail_closed(monkeypatch):
    props = properties()
    del props["DNSSEC"]
    async def call(path, interface, method, signature, arg):
        return "/link/12" if method == "GetLink" else props
    monkeypatch.setattr("pytaps.resolved._call", call)
    monkeypatch.setattr(socket, "if_nametoindex", lambda name: 12)
    with pytest.raises(OSError, match="Invalid systemd-resolved"):
        await discover("vpn")
