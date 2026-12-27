"""RFC 8801 HTTPS discovery. No requests leave loopback or the private veth."""
import asyncio
import ipaddress
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import time
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
from types import SimpleNamespace

import dns.message
import dns.rrset
import pytest
from test_router_advertisement import HOME, IFACE, WORK, DNSPeer, feed, ip, opt, packet, prefix, pvd, server, views
from test_scoped_dns import LO, authority

import pytaps as taps
from pytaps import network_views, pvd as native, pvd_https as info, router_advertisement as ra


def document(name=WORK, **values):
    expires = datetime.fromtimestamp(info.time.time() + 120, timezone.utc).isoformat()
    return {"identifier": name.upper() + ".", "prefixes": ["fd00::/8"], "expires": expires,
            "noInternet": True, "dnsZones": ["private.example"], "extra": 1, **values}


def advertise(provider, name=WORK, seq=1, n=1, interface=IFACE, flags=0x80, delay=1):
    assert feed(provider, packet(pvd(name, flags=flags, seq=seq, delay=delay), prefix(n), server(n)),
                interface=interface)


@pytest.fixture
def inventory(monkeypatch):
    policy = {"index": 4, "available": True, "addresses": [f"fd00:{n}::1" for n in range(1, 16)]}
    monkeypatch.setattr(taps.NativeSystemPolicyProvider, "snapshot",
                        lambda self: taps.SystemPolicySnapshot(interfaces={IFACE: policy}))
    return policy


@pytest.fixture
def clock(monkeypatch):
    now = SimpleNamespace(seconds=0)
    start = time.monotonic()
    wall = int(time.time())
    fake = SimpleNamespace(monotonic=lambda: start + now.seconds, time=lambda: wall + now.seconds)
    for module in (ra, info, network_views):
        monkeypatch.setattr(module, "time", fake)
    monkeypatch.setattr(info, "random", SimpleNamespace(uniform=lambda a, b: (a + b) / 2))
    return now


@pytest.fixture
def requests(monkeypatch):
    log = []

    async def fetch(path, name, ca_file, check):
        await check()
        log.append(name)
        return json.dumps(document(name)).encode()

    monkeypatch.setattr(info, "fetch", fetch)
    return log


@pytest.mark.asyncio
async def test_opt_in_and_h_flag_required(inventory, requests):
    off = taps.RouterAdvertisementPolicyProvider(IFACE, listen=False)
    advertise(off)
    assert (await views(off))[WORK]["available"]
    provider = taps.RouterAdvertisementPolicyProvider(IFACE, listen=False, additional_information=True)
    advertise(provider, flags=0)
    assert feed(provider, packet(prefix(2), server(2)))
    assert len(await views(provider)) == 2 and not requests
    advertise(provider)
    await views(provider)
    assert requests == [WORK]
    advertise(provider, flags=0)
    assert provider.get_additional_information(IFACE, WORK) is None
    assert "additionalInformation" not in (await views(provider))[WORK]["ra"]
    assert requests == [WORK]


@pytest.mark.asyncio
async def test_cache_sequence_wrap_jitter_renewal_and_expiry(inventory, requests, clock):
    provider = taps.RouterAdvertisementPolicyProvider(IFACE, listen=False, additional_information=True)
    advertise(provider, seq=65535)
    row = (await views(provider))[WORK]
    doc = row["ra"]["additionalInformation"]
    assert "extra" not in doc and doc["noInternet"]
    doc["prefixes"].clear()
    assert provider.get_additional_information(IFACE, "WoRK.example.")["prefixes"] == ["fd00::/8"]
    clock.seconds = 12
    advertise(provider, seq=65535)
    assert (await views(provider))[WORK]["ra"]["additionalInformation"]
    advertise(provider, seq=0, delay=5)
    assert provider.get_additional_information(IFACE, WORK) is None
    clock.seconds = 28
    assert "additionalInformation" not in (await views(provider))[WORK]["ra"]
    assert requests == [WORK]  # 12 + 16.384 seconds
    clock.seconds = 29
    await views(provider)
    assert requests == [WORK] * 2
    clock.seconds = 118
    await views(provider)
    assert len(requests) == 2
    clock.seconds = 119
    await views(provider)
    assert len(requests) == 3  # randomized refresh three quarters through the lifetime
    clock.seconds = 239
    assert provider.get_additional_information(IFACE, WORK) is None
    assert (await views(provider))[WORK]["ra"]["additionalInformation"]
    assert len(requests) == 4
    inventory["networkId"] = "new-attachment"
    assert not await views(provider)
    assert provider.get_additional_information(IFACE, WORK) is None


@pytest.mark.asyncio
async def test_all_pios_checked_again_on_change(inventory, requests, clock):
    provider = taps.RouterAdvertisementPolicyProvider(IFACE, listen=False, additional_information=True)
    advertise(provider)
    await views(provider)
    # Neither autonomous, on-link nor managed, but still a PIO.
    pio = opt(3, struct.pack("!BBIII", 56, 0, 100, 50, 0) + ip("2001:db8:3::"))
    assert feed(provider, packet(pvd(WORK, pio, flags=0x80, seq=1)))
    assert provider.get_additional_information(IFACE, WORK) is None
    clock.seconds = 120
    advertise(provider, seq=2)
    assert "additionalInformation" not in (await views(provider))[WORK]["ra"]
    assert requests == [WORK]


@pytest.mark.asyncio
async def test_same_id_on_different_interfaces_has_independent_trust_and_cache(monkeypatch, clock):
    interfaces = {
        f"if{n}": {"index": n, "available": True, "addresses": [f"fd00:{n}::1"]}
        for n in (1, 2)
    }
    monkeypatch.setattr(taps.NativeSystemPolicyProvider, "snapshot",
                        lambda self: taps.SystemPolicySnapshot(interfaces=interfaces))
    calls = []

    async def fetch(path, name, ca_file, check):
        calls.append(path.interface)
        if path.interface == "if1":
            raise ssl.SSLCertVerificationError("untrusted")
        return json.dumps(document(name)).encode()

    monkeypatch.setattr(info, "fetch", fetch)
    provider = taps.RouterAdvertisementPolicyProvider(interfaces, listen=False, additional_information=True)
    for n in (1, 2):
        advertise(provider, interface=f"if{n}", n=n)
    await provider.snapshot()
    assert not provider.get_additional_information("if1", WORK)
    assert provider.get_additional_information("if2", WORK)
    advertise(provider, seq=2, interface="if1")
    clock.seconds = 30
    await provider.snapshot()
    assert sorted(calls) == ["if1", "if2"]
    assert provider.get_additional_information("if2", WORK)
    interfaces["if1"]["networkId"] = "replacement"
    await provider.snapshot()
    advertise(provider, interface="if1")
    await provider.snapshot()
    assert calls.count("if1") == 2 and calls.count("if2") == 1


@pytest.mark.asyncio
async def test_request_limits_and_network_failure_budget(inventory, clock, monkeypatch):
    calls = []

    async def invalid(path, name, ca_file, check):
        calls.append(name)
        return b"{}"

    monkeypatch.setattr(info, "fetch", invalid)
    provider = taps.RouterAdvertisementPolicyProvider(IFACE, listen=False, additional_information=True)
    for n in range(1, 13):
        advertise(provider, f"p{n}.example", n=n)
    for seconds, count in [(0, 5), (9, 5), (10, 10), (100, 10)]:
        clock.seconds = seconds
        assert len(await views(provider)) == 12
        assert len(set(calls)) == len(calls) == count
    inventory["index"] += 1
    await views(provider)
    advertise(provider, "p1.example")
    await views(provider)
    assert len(calls) == 11


@pytest.mark.parametrize("changes", [
    {"identifier": HOME}, {"identifier": None}, {"expires": "2000-01-01T10:00:00Z"},
    {"expires": "2099-01-01T10:00:00"}, {"expires": "2099-01-01T10:00:00+00:62"},
    {"prefixes": []}, {"prefixes": ["fd00:1::/80"]}, {"prefixes": ["192.0.2.0/24"]},
    {"prefixes": [1]}, {"prefixes": ["fd00::"]}, {"extra": float("nan")}, {"extra": "\ud800"},
])
def test_invalid_document(changes):
    with pytest.raises(ValueError):
        info.validate(json.dumps(document(**changes)).encode(), WORK,
                      [ipaddress.ip_network("fd00:1::/64")], time.time())


@pytest.mark.parametrize("body", [b"{}", b"[]", b'{"a":1,"a":2}', b"\xff", b'{}{}'])
def test_invalid_ijson(body):
    with pytest.raises(ValueError):
        info.validate(body, WORK, (), time.time())


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    folder = tmp_path_factory.mktemp("pvd-tls")
    cert, key = folder / "cert.pem", folder / "key.pem"
    config = """[req]
distinguished_name=subject
prompt=no
x509_extensions=ext
[subject]
CN=work.example
[ext]
subjectAltName=DNS:work.example,DNS:home.example,DNS:*.wild.example
basicConstraints=critical,CA:TRUE
keyUsage=critical,digitalSignature,keyCertSign,keyEncipherment
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
"""
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "2",
                    "-config", "/dev/stdin", "-out", str(cert), "-keyout", str(key)],
                   input=config.encode(), capture_output=True, check=True)
    return str(cert), str(key)


class Resolver(DNSPeer):
    def __init__(self, address):
        super().__init__()
        self.address = address

    def reply(self, wire, kind):
        query = dns.message.from_wire(wire)
        question, = query.question
        self.queries.append((str(question.name), question.rdtype.name))
        answer = dns.message.make_response(query)
        answer.answer.append(dns.rrset.from_text(question.name, 60, "IN", question.rdtype, self.address))
        return answer.to_wire()


@asynccontextmanager
async def peer(certificate, n, private=False):
    peer = SimpleNamespace(sni=[], gets=[], sources=[], status=200, location=None, media="application/pvd+json",
                           arrived=asyncio.Event(), hold=False, closed=asyncio.Event(), body=None)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate)
    context.set_servername_callback(lambda sock, name, ctx: peer.sni.append(name))
    tasks = set()

    async def accept(reader, writer):
        tasks.add(asyncio.current_task())
        try:
            peer.sources.append(writer.get_extra_info("peername")[0])
            request = await reader.readuntil(b"\r\n\r\n")
            peer.gets.append(request.lower())
            peer.arrived.set()
            if peer.hold:
                await reader.read()
                return
            body = peer.body if peer.body is not None else json.dumps(document(peer.sni[-1])).encode()
            status, extra = peer.status, ""
            if peer.location and len(peer.gets) == 1:
                status, extra = 302, f"Location: {peer.location}\r\n"
            writer.write((f"HTTP/1.1 {status} Response\r\nContent-Type: {peer.media}\r\n"
                          f"{extra}Content-Length: {len(body)}\r\n\r\n").encode() + body)
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()
            peer.closed.set()
            tasks.discard(asyncio.current_task())

    if private and n == 0:
        dns_sock = socket.socket(fileno=os.dup(int(os.environ["PYTAPS_DHCP4_FD"])))
        web_sock = socket.socket(fileno=os.dup(int(os.environ["PYTAPS_PVD_HTTPS"].split(",")[2])))
    elif private:
        dns_sock = socket.socket(fileno=os.dup(int(os.environ["PYTAPS_RA_FDS"].split(",")[n])))
        web_sock = socket.socket(fileno=os.dup(int(os.environ["PYTAPS_PVD_HTTPS"].split(",")[n - 1])))
    else:
        family, address = (socket.AF_INET6, "::1") if n else (socket.AF_INET, "127.0.0.1")
        dns_sock = socket.socket(family, socket.SOCK_DGRAM)
        dns_sock.bind((address, 0))
        web_sock = socket.socket(family, socket.SOCK_STREAM)
        web_sock.bind((address, 0))
    peer.port = web_sock.getsockname()[1]
    async with authority(dns_sock, factory=lambda: Resolver(f"fd00:{n}::53" if n else "192.0.2.53")) as ns:
        peer.dns = ns
        async with await asyncio.start_server(accept, sock=web_sock, ssl=context):
            try:
                yield peer
            finally:
                for task in tasks:
                    task.cancel()
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)


def setup(monkeypatch, certificate, peers, private=False):
    interface = "client0" if private else LO
    if not private:
        policy = {"index": socket.if_nametoindex(LO), "available": True,
                  "addresses": [f"fd00:{n}::1" if n else "192.0.2.1" for n in peers]}
        monkeypatch.setattr(taps.NativeSystemPolicyProvider, "snapshot",
                            lambda self: taps.SystemPolicySnapshot(interfaces={LO: policy}))
        original = info._BoundDNS.make_socket
        mapped = {(f"fd00:{n}::53" if n else "192.0.2.53"): peer.dns.server for n, peer in peers.items()}
        monkeypatch.setattr(native, "_server", lambda row: mapped[row[0]])

        async def loopback(self, af, socktype, proto=0, source=None, destination=None, *args, **kwargs):
            addr, port = destination[:2]
            n = int(addr.split(":")[1]) if self.tls and af == socket.AF_INET6 else 0
            if not self.tls:
                n = next(i for i, peer in peers.items() if peer.dns.server["port"] == port)
            version, local = (6, "::1") if n else (4, "127.0.0.1")
            assert self.interface == LO and version in self.dns_sources
            if self.tls:
                assert addr == (f"fd00:{n}::53" if n else "192.0.2.53") and port == 443
            else:
                assert addr == local and port == peers[n].dns.server["port"]
            bound = info._BoundDNS(LO, self.check_view, tls=self.tls, dns_sources={version: local})
            dest = (local, peers[n].port if self.tls else port)
            return await original(bound, af, socktype, proto, source, dest, *args, **kwargs)

        monkeypatch.setattr(info._BoundDNS, "make_socket", loopback)

    async def forbidden(*args, **kwargs):
        pytest.fail("unscoped lookup")

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", forbidden)
    return taps.RouterAdvertisementPolicyProvider(
        interface, listen=False, additional_information=True, additional_information_ca_file=certificate,
        dns_routes={WORK: ["split.test"], HOME: ["."]})


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform not in ("darwin", "linux"), reason="requires interface binding")
async def test_authenticated_isolated_peers(monkeypatch, certificate, clock):
    private = bool(os.getenv("PYTAPS_PVD_HTTPS"))
    interface = "client0" if private else LO
    async with peer(certificate, 1, private) as work, peer(certificate, 2, private) as home:
        provider = setup(monkeypatch, certificate[0], {1: work, 2: home}, private)
        advertise(provider, WORK, interface=interface)
        advertise(provider, HOME, n=2, interface=interface)
        snapshot = await provider.snapshot()
        for n, name, endpoint in [(1, WORK, work), (2, HOME, home)]:
            row = snapshot.interfaces[interface]["views"][name]
            assert row["ra"]["additionalInformation"]["identifier"] == name.upper() + "."
            assert endpoint.sni == [name] and endpoint.dns.queries == [(name + ".", "AAAA")]
            assert endpoint.sources == endpoint.dns.sources == [f"fd00:{n}::1" if private else "::1"]
            request, = endpoint.gets
            assert request.startswith(b"get /.well-known/pvd http/1.1\r\n")
            assert b"accept: application/pvd+json\r\n" in request
            assert f"host: {name}\r\n".encode() in request
            assert "private.example" not in row["dnsDomains"]
        advertise(provider, WORK, seq=2, interface=interface)
        await provider.snapshot()
        assert provider.get_additional_information(interface, WORK) is None
        assert provider.get_additional_information(interface, HOME)
        clock.seconds = 10
        await provider.snapshot()
        assert work.sni == [WORK, WORK] and home.sni == [HOME]


@pytest.mark.asyncio
async def test_ipv4_lease_supplies_dns_and_https_source(monkeypatch, certificate):
    private = bool(os.getenv("PYTAPS_PVD_HTTPS"))
    interface = "client0" if private else LO
    async with peer(certificate, 0, private) as endpoint:
        provider = setup(monkeypatch, certificate[0], {0: endpoint}, private)
        assert feed(provider, packet(pvd(WORK, flags=0xc0)), interface=interface)
        await provider.snapshot()
        assert not endpoint.sni and not endpoint.dns.queries
        provider.update_dhcpv4(interface, address="192.0.2.1/24", lifetime=60, dns_servers=["192.0.2.53"])
        await provider.snapshot()
        assert endpoint.dns.queries == [(WORK + ".", "A")]
        assert endpoint.sources == endpoint.dns.sources == ["192.0.2.1" if private else "127.0.0.1"]
        assert provider.get_additional_information(interface, WORK)
        provider.clear_dhcp(interface, 4)
        await provider.snapshot()
        assert provider.get_additional_information(interface, WORK) is None


@pytest.mark.asyncio
async def test_resolver_replacement_during_standalone_get(monkeypatch, certificate, clock):
    async with peer(certificate, 1) as first, peer(certificate, 2) as second:
        first.hold = True
        provider = setup(monkeypatch, certificate[0], {1: first, 2: second})
        advertise(provider, interface=LO)
        pending = asyncio.create_task(provider.snapshot())
        try:
            await asyncio.wait_for(first.arrived.wait(), 2)
            assert feed(provider, packet(pvd(WORK, flags=0x80, seq=1), server(1, 0), server(2)), interface=LO)
            snapshot = await asyncio.wait_for(pending, 2)
            view = snapshot.interfaces[LO]["views"][WORK]
            assert view["dnsServers"] == [second.dns.server] and "additionalInformation" not in view["ra"]
            await asyncio.wait_for(first.closed.wait(), 2)
            clock.seconds = 11
            await provider.snapshot()
            assert provider.get_additional_information(LO, WORK)
            assert first.sni == second.sni == [WORK]
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["wrong-name", "untrusted", "wildcard", "http", "media", "mismatch",
                                     "oversize", "prefix", "downgrade", "redirect-identity"])
async def test_failure_blocks_retries_until_detachment(monkeypatch, certificate, clock, failure):
    async with peer(certificate, 1) as endpoint:
        name = {"wrong-name": "other.example", "wildcard": "one.wild.example"}.get(failure, WORK)
        provider = setup(monkeypatch, None if failure == "untrusted" else certificate[0], {1: endpoint})
        if failure == "http":
            endpoint.status = 404
        elif failure == "media":
            endpoint.media = "application/json"
        elif failure == "mismatch":
            endpoint.body = json.dumps(document(HOME)).encode()
        elif failure == "prefix":
            endpoint.body = json.dumps(document(prefixes=["fd00:2::/64"])).encode()
        elif failure == "oversize":
            endpoint.body = b" " * 65536 + json.dumps(document()).encode()
        elif failure == "downgrade":
            endpoint.location = "http://work.example/insecure"
        elif failure == "redirect-identity":
            endpoint.location = "https://other.example/pvd"
        advertise(provider, name, interface=LO)
        snapshot = await provider.snapshot()
        row = snapshot.interfaces[LO]["views"][name]
        assert row["available"] and "additionalInformation" not in row["ra"]
        assert endpoint.sni == ([name, "other.example"] if failure == "redirect-identity" else [name])
        assert len(endpoint.gets) == (0 if failure in ("wrong-name", "untrusted", "wildcard") else 1)
        queries = list(endpoint.dns.queries)
        clock.seconds += 15
        advertise(provider, name, seq=55, interface=LO)
        clock.seconds += 30
        await provider.snapshot()
        assert endpoint.dns.queries == queries
        assert provider.get_additional_information(LO, name) is None


@pytest.mark.asyncio
async def test_https_redirect_authenticated_again(monkeypatch, certificate):
    async with peer(certificate, 1) as endpoint:
        endpoint.location = "/next?version=1"
        provider = setup(monkeypatch, certificate[0], {1: endpoint})
        advertise(provider, interface=LO)
        await provider.snapshot()
        assert provider.get_additional_information(LO, WORK)
        assert endpoint.sni == [WORK, WORK]
        assert endpoint.gets[1].startswith(b"get /next?version=1 http/1.1")


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["withdraw", "sequence", "stop"])
async def test_monitor_does_not_block_and_cancels_stale_fetches(monkeypatch, certificate, action):
    async with peer(certificate, 1) as endpoint:
        endpoint.hold = True
        provider = setup(monkeypatch, certificate[0], {1: endpoint})
        advertise(provider, interface=LO)
        ctx = taps.ConnectionContext()
        monitor = taps.SystemPolicyMonitor(ctx, provider, interval=60, debounce_interval=0)
        monitor.start()
        try:
            await asyncio.wait_for(endpoint.arrived.wait(), 3)
            assert ctx.get_system_local_endpoints()
            if action == "withdraw":
                assert feed(provider, packet(pvd(WORK), prefix(1, 0), server(1, 0), lifetime=0), interface=LO)
            elif action == "sequence":
                advertise(provider, seq=2, interface=LO)
            else:
                await monitor.stop()
            await asyncio.wait_for(endpoint.closed.wait(), 2)
            assert provider.get_additional_information(LO, WORK) is None
            assert not monitor.last_error
        finally:
            await monitor.stop()


@pytest.mark.asyncio
async def test_monitor_publishes_and_expires_without_changing_attachment(inventory, monkeypatch):
    async def brief(path, name, ca_file, check):
        expires = datetime.fromtimestamp(time.time() + .6, timezone.utc).isoformat()
        return json.dumps(document(name, expires=expires)).encode()

    monkeypatch.setattr(info, "fetch", brief)
    provider = taps.RouterAdvertisementPolicyProvider(IFACE, listen=False, additional_information=True)
    advertise(provider)
    ctx = taps.ConnectionContext()
    monitor = taps.SystemPolicyMonitor(ctx, provider, interval=60, debounce_interval=0)

    def published():
        return ctx.interface_policy.get(IFACE, {}).get("views", {}).get(WORK, {}).get("ra", {}).get("additionalInformation")

    monitor.start()
    try:
        async with asyncio.timeout(4):
            while not published():
                await asyncio.sleep(.01)
            path, = ctx.get_system_local_endpoints()
            while published():
                await asyncio.sleep(.01)
            assert network_views.current(ctx, path)["available"] and monitor.refresh_count < 10
    finally:
        await monitor.stop()
