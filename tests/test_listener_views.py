"""Passive PvD selection with actual TCP, TLS, UDP and QUIC peers."""
import asyncio
import os
import socket
import ssl
import sys
from contextlib import AsyncExitStack

import pytest
from test_happy_eyeballs import KEYS, ORIGIN, V4, V6
from test_network_views import networks
from test_scoped_dns import LO

import pytaps as taps


pytestmark = [pytest.mark.asyncio, pytest.mark.skipif(sys.platform not in ("darwin", "linux"),
                                                      reason="requires device-bound sockets")]
PROTOCOLS = pytest.mark.parametrize("protocol", ["tcp", "tls-tcp", "udp", "quic"])
HOSTS = pytest.mark.parametrize("host", [V4, V6])


def template(protocol, *, server=True, host=None, port=0, peer=None):
    props = taps.TransportProperties()
    if protocol == "udp":
        props.unreliable_datagram().allow_unchecked_receive()
    if protocol == "quic":
        pytest.importorskip("aioquic.asyncio")
        props.require("multistreaming")
    security = taps.SecurityParameters.disabled()
    if protocol in ("tls-tcp", "quic"):
        security = taps.SecurityParameters()
        security.set_alpn_protocols(["taps-test"])
        if server:
            security.add_identity(str(KEYS / "localhost.pem"))
        else:
            security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
            security.with_server_name("localhost")
    local = taps.LocalEndpoint().with_protocol(protocol).with_port(port) if server else None
    if not server:
        peer = taps.RemoteEndpoint().with_address(host).with_protocol(protocol).with_port(port)
    return taps.Preconnection(local_endpoint=local, remote_endpoint=peer,
                              transport_properties=props, security_parameters=security)


def attach(pre, host, **views):
    return pre.connection_context.apply_system_policy({
        "interfaces": {LO: {"addresses": [host], "views": views}},
    })


async def reconcile(listener):
    await asyncio.sleep(0)
    if listener._policy_reconcile_task:
        await asyncio.wait_for(listener._policy_reconcile_task, 4)


def endpoints(listener):
    return {ep.network_view: ep for ep in listener.get_property("boundLocalEndpoints")}


async def open_peer(stack, protocol, endpoint):
    pre = template(protocol, server=False, host=endpoint.address, port=endpoint.port)
    client = await pre.initiate(timeout=3)
    stack.push_async_callback(client.close)
    await client.send(b"hello")
    return client


async def exchange(stack, listener, protocol, endpoint):
    client = await open_peer(stack, protocol, endpoint)
    accepted = await listener.accept(timeout=2)
    stack.push_async_callback(accepted.close)
    assert accepted.local_endpoint._attachment == endpoint._attachment
    assert accepted.remote_endpoint._attachment == endpoint._attachment
    assert accepted.local_endpoint.port == endpoint.port
    assert (await accepted.receive(1, 1024, timeout=2)).data == b"hello"
    await accepted.send(b"reply")
    assert (await client.receive(1, 1024, timeout=2)).data == b"reply"
    return client, accepted


@PROTOCOLS
@HOSTS
async def test_overlapping_views_live_refresh_and_drain(protocol, host):
    pre = template(protocol)
    attach(pre, host, work={"networkId": "one"}, outside={})
    async with AsyncExitStack() as stack:
        listener = await pre.listen(timeout=3)
        stack.push_async_callback(listener.stop)
        bound = endpoints(listener)
        assert set(bound) == {"work", "outside"}
        work, outside = bound["work"], bound["outside"]
        assert work.port and outside.port and work.port != outside.port
        assert {e.network_view for e in listener.get_property("systemPolicyPaths")} == set(bound)
        old, accepted = await exchange(stack, listener, protocol, work)
        await exchange(stack, listener, protocol, outside)
        attach(pre, host, work={"networkId": "two"}, outside={})
        await reconcile(listener)
        refreshed = endpoints(listener)
        assert refreshed["work"]._attachment.network == "two"
        assert refreshed["work"].port == work.port
        assert refreshed["outside"]._attachment == outside._attachment
        await exchange(stack, listener, protocol, refreshed["work"])
        attach(pre, host, outside={})
        await reconcile(listener)
        assert set(endpoints(listener)) == {"outside"}
        draining = listener.get_property("drainingLocalEndpoints")
        assert [ep.network_view for ep in draining] == (["work"] if protocol in ("udp", "quic") else [])
        assert accepted.local_endpoint._attachment == work._attachment
        await old.send(b"still here")
        assert (await accepted.receive(1, 1024, timeout=2)).data == b"still here"
        await accepted.send(b"still here")
        assert (await old.receive(1, 1024, timeout=2)).data == b"still here"
        attach(pre, host, work={"networkId": "three"}, outside={})
        await reconcile(listener)
        restored = endpoints(listener)["work"]
        assert restored.port == work.port and restored._attachment.network == "three"
        assert not listener.get_property("drainingLocalEndpoints")
        await exchange(stack, listener, protocol, restored)
        await listener.stop()
        assert not endpoints(listener)
        await old.send(b"after stop")
        assert (await accepted.receive(1, 1024, timeout=2)).data == b"after stop"
    for _ in range(100):
        if not listener.get_property("drainingLocalEndpoints"):
            break
        await asyncio.sleep(0.01)
    assert not listener.get_property("drainingLocalEndpoints")
    assert not listener._views.draining


@PROTOCOLS
@HOSTS
async def test_split_peer_dns_isolation(protocol, host, monkeypatch):
    async def forbidden(*args, **kwargs):
        pytest.fail("unscoped resolver used by a scoped Listener")

    async with networks() as (public, vpn), AsyncExitStack() as stack:
        pre = template(protocol, peer=taps.RemoteEndpoint().with_hostname("localhost"))
        monkeypatch.setattr(pre.loop, "getaddrinfo", forbidden)
        family = "AAAA" if host == V6 else "A"
        public.addresses[ORIGIN][family] = "2001:db8::1" if host == V6 else "192.0.2.1"
        outside = {"dnsServers": [public.server]}
        work = {"dnsServers": [vpn.server]}
        attach(pre, host, outside=outside, work=work)
        listener = await pre.listen(timeout=3)
        stack.push_async_callback(listener.stop)
        assert public.queries == vpn.queries == [(ORIGIN, family)]
        bound = endpoints(listener)
        await exchange(stack, listener, protocol, bound["work"])
        if protocol == "tls-tcp":
            # Admission is decided on connect. A denied TLS stream can already
            # be closed before initiate() returns; don't race a first Send.
            outside_endpoint = bound["outside"]
            denied = template(protocol, server=False, host=outside_endpoint.address, port=outside_endpoint.port)
            connection = await denied.initiate(timeout=3)
            stack.push_async_callback(connection.close)
            await connection.wait_closed(timeout=3)
        else:
            await open_peer(stack, protocol, bound["outside"])
        with pytest.raises(TimeoutError):
            await listener.accept(timeout=0.15)
        vpn.refuse.add(ORIGIN)
        attach(pre, host, outside=outside, work=dict(work, networkId="new"))
        await reconcile(listener)
        assert set(endpoints(listener)) == {"outside"}
        assert len(public.queries) == 1 and len(vpn.queries) == 2
        vpn.refuse.clear()
        attach(pre, host, outside=outside, work=dict(work, networkId="restored"))
        await reconcile(listener)
        await exchange(stack, listener, protocol, endpoints(listener)["work"])
        assert len(public.queries) == 1


@PROTOCOLS
async def test_live_address_replacement_and_manual_withdrawal(protocol):
    pre = template(protocol)
    attach(pre, V4, work={})
    async with AsyncExitStack() as stack:
        listener = await pre.listen(timeout=3)
        stack.push_async_callback(listener.stop)
        before = endpoints(listener)["work"]
        client, accepted = await exchange(stack, listener, protocol, before)
        attach(pre, V6, work={})
        await reconcile(listener)
        after = endpoints(listener)["work"]
        assert after.port == before.port and after.address == V6
        await exchange(stack, listener, protocol, after)
        listener.set_pvd_policy("work", available=False)
        await reconcile(listener)
        assert not endpoints(listener) and not listener.get_property("systemPolicyPaths")
        await accepted.send(b"retained")
        assert (await client.receive(1, 1024, timeout=2)).data == b"retained"
        listener.set_pvd_policy("work", available=True)
        await reconcile(listener)
        await exchange(stack, listener, protocol, endpoints(listener)["work"])


@PROTOCOLS
async def test_required_view_resolves_local_and_peer_without_default(protocol):
    async with networks() as (public, vpn), AsyncExitStack() as stack:
        pre = template(protocol, peer=taps.RemoteEndpoint().with_hostname("peer.work.test"))
        pre.local_endpoint.with_hostname("service.work.test")
        pre.transport_properties.add_pvd_type_preference("vpn", "require")
        vpn.addresses["peer.work.test."] = vpn.addresses["service.work.test."] = {"A": V4}
        attach(pre, V4, outside={"dnsServers": [public.server], "pvdType": "link"},
               work={"dnsServers": [vpn.server], "pvdType": "vpn"})
        listener = await pre.listen(timeout=3)
        stack.push_async_callback(listener.stop)
        assert set(endpoints(listener)) == {"work"}
        assert vpn.queries == [("service.work.test.", "A"), ("peer.work.test.", "A")]
        await exchange(stack, listener, protocol, endpoints(listener)["work"])
        assert not public.queries


@PROTOCOLS
async def test_peer_name_moves_to_more_specific_view(protocol):
    async with networks() as (public, vpn), AsyncExitStack() as stack:
        pre = template(protocol, peer=taps.RemoteEndpoint().with_hostname("peer.work.test"))
        for ns in (public, vpn):
            ns.addresses["peer.work.test."] = {"A": V4}
        outside = {"dnsDomains": ["."], "dnsServers": [public.server]}
        work = {"dnsDomains": ["work.test"], "dnsServers": [vpn.server]}
        attach(pre, V4, outside=outside)
        listener = await pre.listen(timeout=3)
        stack.push_async_callback(listener.stop)
        assert set(endpoints(listener)) == {"outside"}
        attach(pre, V4, outside=outside, work=work)
        await reconcile(listener)
        assert set(endpoints(listener)) == {"work"}
        await exchange(stack, listener, protocol, endpoints(listener)["work"])
        attach(pre, V4, outside=outside, work=dict(work, available=False))
        await reconcile(listener)
        assert not endpoints(listener)
        assert public.queries == vpn.queries == [("peer.work.test.", "A")]


@PROTOCOLS
@pytest.mark.parametrize("stop", [False, True])
async def test_cancel_pending_listener_dns(protocol, stop):
    async with networks() as (public, vpn), AsyncExitStack() as stack:
        pre = template(protocol, peer=taps.RemoteEndpoint().with_hostname("localhost"))
        pre.local_endpoint.with_network_view("work")
        vpn.block.add(ORIGIN)
        outside = {"dnsServers": [public.server]}
        attach(pre, V4, outside=outside, work={"dnsServers": [vpn.server]})
        listener = await pre.listen()
        stack.push_async_callback(listener.stop)
        await asyncio.wait_for(vpn.blocked.wait(), 2)
        if stop:
            await listener.stop()
            assert listener.listen_task.done() and not endpoints(listener)
        else:
            vpn.block.clear()
            attach(pre, V4, outside=outside, work={"networkId": "new", "dnsServers": [vpn.server]})
            await listener.wait_listening(timeout=2)
            current = endpoints(listener)["work"]
            assert current._attachment.network == "new"
            await exchange(stack, listener, protocol, current)
        vpn.transport.sendto(*vpn.pending)
        await asyncio.sleep(0)
        assert not listener._views.queries and not public.queries
        assert len(pre.connection_context.resolution_cache) == (0 if stop else 1)


@PROTOCOLS
@pytest.mark.parametrize("pin", ["local", "remote"])
async def test_ambiguous_fixed_port_requires_explicit_view(protocol, pin):
    kind = socket.SOCK_STREAM if protocol in ("tcp", "tls-tcp") else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((V4, 0))
        port = sock.getsockname()[1]
    pre = template(protocol, port=port)
    attach(pre, V4, outside={}, work={})
    with pytest.raises(OSError, match="Ambiguous"):
        await pre.listen(timeout=2)
    if pin == "local":
        pre.local_endpoint.with_network_view("work")
    else:
        pre.remote_endpoint = taps.RemoteEndpoint().with_address(V4).with_network_view("work")
    async with AsyncExitStack() as stack:
        listener = await pre.listen(timeout=2)
        stack.push_async_callback(listener.stop)
        assert set(endpoints(listener)) == {"work"}
        await exchange(stack, listener, protocol, endpoints(listener)["work"])


@PROTOCOLS
@pytest.mark.skipif(not os.getenv("PYTAPS_VIEW_MARKS"), reason="private Linux network namespace")
async def test_listener_reply_mark(protocol):
    pre = template(protocol)
    attach(pre, V4, work={"routingMark": 77}, outside={"routingMark": 42})
    pre.transport_properties.add_pvd_preference("work", "require")
    async with AsyncExitStack() as stack:
        listener = await pre.listen(timeout=2)
        stack.push_async_callback(listener.stop)
        record, = listener._binding_records
        resource = record["resource"]
        if protocol == "quic":
            resource = resource.server._transport
        sock = resource.sockets[0] if record["kind"] == "server" else resource.get_extra_info("socket")
        assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == 77
        assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b"\0").decode() == LO
        await exchange(stack, listener, protocol, endpoints(listener)["work"])


async def link_peer(stack, sock, protocol, destination):
    """Run an independent peer on an inherited socket from another namespace."""
    loop = asyncio.get_running_loop()
    sock.setblocking(False)
    if protocol == "udp":
        await loop.sock_connect(sock, destination)
        await loop.sock_sendall(sock, b"request")
        return await loop.sock_recv(sock, 32)
    if protocol == "quic":
        from aioquic.asyncio import QuicConnectionProtocol
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.quic.connection import QuicConnection

        config = QuicConfiguration(is_client=True, server_name="localhost", alpn_protocols=["taps-test"])
        config.load_verify_locations(cafile=str(KEYS / "MyRootCA.pem"))
        transport, peer = await loop.create_datagram_endpoint(
            lambda: QuicConnectionProtocol(QuicConnection(configuration=config)), sock=sock)
        stack.callback(transport.close)
        stack.push_async_callback(peer.wait_closed)
        stack.callback(peer.close)
        peer.connect((*destination, 0, 0) if sock.family == socket.AF_INET6 else destination)
        await peer.wait_connected()
        reader, writer = await peer.create_stream()
    else:
        await loop.sock_connect(sock, destination)
        options = {}
        if protocol == "tls-tcp":
            context = ssl.create_default_context(cafile=KEYS / "MyRootCA.pem")
            context.set_alpn_protocols(["taps-test"])
            options.update(ssl=context, server_hostname="localhost")
        reader, writer = await asyncio.open_connection(sock=sock, **options)
        stack.push_async_callback(writer.wait_closed)
    stack.callback(writer.close)
    writer.write(b"request")
    return await reader.read(32)


@PROTOCOLS
@pytest.mark.parametrize("family,host", [(socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")])
@pytest.mark.skipif(not os.getenv("PYTAPS_LISTENER_LINKS"), reason="requires two private Linux interfaces")
async def test_overlapping_links(protocol, family, host):
    pre = template(protocol)
    sides = ["work", "home"]
    pre.connection_context.apply_system_policy({
        "interfaces": {side: {"addresses": [host], "views": {side: {}}} for side in sides},
    })
    async with AsyncExitStack() as stack:
        listener = await pre.listen(timeout=3)
        stack.push_async_callback(listener.stop)
        bound = endpoints(listener)
        assert set(bound) == set(sides)
        assert bound["work"].port == bound["home"].port
        fds = os.environ[f"PYTAPS_PEERS_{family.value}_{protocol}"].split(",")

        async def run_peer(fd):
            sock = stack.enter_context(socket.socket(fileno=int(fd)))
            return await link_peer(stack, sock, protocol, (host, bound["work"].port))

        async def respond():
            conn = await listener.accept(timeout=4)
            stack.push_async_callback(conn.close)
            assert (await conn.receive(1, 1024, timeout=2)).data == b"request"
            assert conn.local_endpoint.interface == conn.local_endpoint.network_view
            await conn.send(conn.local_endpoint.network_view.encode())

        tasks = [asyncio.create_task(run_peer(fd)) for fd in fds]
        tasks.extend(asyncio.create_task(respond()) for _ in sides)
        try:
            results = await asyncio.wait_for(asyncio.gather(*tasks), 6)
            assert results[:2] == [b"work", b"home"]
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
