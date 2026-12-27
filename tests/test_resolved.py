import socket

import pytest

from pytaps.dns_tls import TLSResolver
from pytaps.resolved import discover, parse_link
from pytaps.resolver import _servers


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


def test_strict_resolved_link_keeps_names_and_ports():
    props = properties()
    props["DNSOverTLS"]["data"] = "yes"
    for row in props["DNSEx"]["data"]:
        row[-1] = "Resolver.Example."
    link = parse_link(12, props)
    assert link.servers_for("service.split.test") == (
        TLSResolver("192.0.2.1", 853, "resolver.example"),
        TLSResolver("2001:db8::1", 5353, "resolver.example"),
    )
    with pytest.raises(OSError):
        link.servers_for("outside.test")
    props["DNSSEC"]["data"] = "yes"
    with pytest.raises(OSError):
        parse_link(12, props)


@pytest.mark.parametrize("name,port", [("", 853), ("192.0.2.1", 853), ("bad name", 853), ("dns.test", 53)])
def test_reject_entire_link_if_one_tls_resolver_is_invalid(name, port):
    props = properties()
    props["DNSOverTLS"]["data"] = "yes"
    first, second = props["DNSEx"]["data"]
    first[-1] = "resolver.test"
    second[-2:] = [port, name]
    with pytest.raises(OSError):
        parse_link(12, props)


def test_explicit_dns_defaults_and_strict_policy_validation():
    tls = {"address": "192.0.2.1", "transport": "tls", "serverName": "dns.example"}
    assert _servers([tls]) == (TLSResolver("192.0.2.1", 853, "dns.example"),)
    for servers in [
        [tls, "192.0.2.2"], ["192.0.2.2", tls], [dict(tls, transport="plain")],
        [dict(tls, transport="unknown")], [dict(tls, verify=False)], [dict(tls, caFile="")],
        [dict(tls, address="resolver.example")], [dict(tls, port=53)], [dict(tls, serverName=None)],
        [dict(tls, serverName="*.example")], [{"address": "192.0.2.1", "port": 853}],
    ]:
        with pytest.raises(ValueError):
            _servers(servers)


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
