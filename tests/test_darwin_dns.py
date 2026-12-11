import pytest

from pytaps.darwin_dns import parse_scoped


def record(address, *, domain=None, index="7 (utun2)", flags="Scoped, Request A records"):
    return (f"resolver #1\n  if_index : {index}\n  flags : {flags}\n  nameserver[0] : {address}\n"
            + (f"  domain : {domain}\n" if domain else ""))


def snapshot(records):
    return ("DNS configuration\n" + record("192.0.2.1") + "DNS configuration (for scoped queries)\n"
            + records + "DNS configuration (for service-specific queries)\n" + record("192.0.2.2"))


def test_darwin_uses_only_matching_interface_scoped_resolvers():
    settings = parse_scoped(snapshot(record("192.0.2.3", index="8 (en0)") + record("198.51.100.1")
                                     + record("fe80::1%utun2", domain="office.test") + "  port : 5353\n"),
                            "utun2", 7)
    assert settings.servers_for("SERVICE.office.test.") == (("fe80::1%utun2", 5353),)
    assert settings.servers_for("notoffice.test") == (("198.51.100.1", 53),)


@pytest.mark.parametrize("records", [
    "", record("192.0.2.1", index="7 (other)"), record("192.0.2.1", index="9 (utun2)"),
    record("127.0.0.1"), record("fe80::1%en0"), record("192.0.2.1%utun2"), record("fe80::1%"),
    record("192.0.2.1", flags="Supplemental"),
    record("192.0.2.1") + "  options : mdns\n", record("192.0.2.1") + record("198.51.100.2"),
])
def test_darwin_never_borrows_a_default_or_ambiguous_view(records):
    with pytest.raises(OSError):
        parse_scoped(snapshot(records), "utun2", 7)


def test_darwin_search_list_does_not_grant_routing_scope():
    settings = parse_scoped(snapshot(record("198.51.100.1", domain="corp.test") + "  search domain[0] : public.test\n"),
                            "utun2", 7)
    with pytest.raises(OSError):
        settings.servers_for("service.public.test")
