import asyncio
import ssl
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

import pytaps as taps


KEYS = Path(__file__).parent / "keys"
CA = KEYS / "MyRootCA.pem"
LEAF = KEYS / "localhost.pem"
VERSIONS = [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3]


@asynccontextmanager
async def server(version, port=0):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = version
    ctx.load_cert_chain(LEAF)
    peers = asyncio.Queue()
    writers = []

    def accept(reader, writer):
        writers.append(writer)
        peers.put_nowait((reader, writer))

    async with await asyncio.start_server(accept, "127.0.0.1", port, ssl=ctx) as listener:
        try:
            yield listener.sockets[0].getsockname()[1], peers
        finally:
            for writer in writers:
                writer.close()
            await asyncio.gather(*(w.wait_closed() for w in writers), return_exceptions=True)


def template(port, params, cache):
    remote = taps.RemoteEndpoint().with_address("127.0.0.1").with_hostname("localhost").with_port(port).with_protocol("tls-tcp")
    return taps.Preconnection(remote_endpoint=remote, security_parameters=params, connection_context=cache)


def trust(ca=CA):
    params = taps.SecurityParameters()
    params.add_trust_ca(str(ca))
    return params


async def exchange(pre, peers):
    conn = await pre.initiate(timeout=3)
    try:
        reader, writer = await asyncio.wait_for(peers.get(), 3)
        await conn.send(b"ping")
        assert await asyncio.wait_for(reader.readexactly(4), 3) == b"ping"
        writer.write(b"pong")
        await writer.drain()
        assert (await conn.receive(4, 4, timeout=3)).data == b"pong"
        client = conn.transports[0].transport.get_extra_info("ssl_object")
        peer = writer.get_extra_info("ssl_object")
        assert client.version() == peer.version()
        assert client.session_reused == peer.session_reused
        return peer.session_reused
    finally:
        conn.close()
        await conn.wait_closed(timeout=3)


@pytest.mark.asyncio
@pytest.mark.parametrize("version", VERSIONS)
async def test_second_tcp_handshake_resumes_and_changed_identity_does_not(version):
    async with server(version) as (port, peers):
        cache = taps.ConnectionContext()
        pre = template(port, trust(), cache)
        assert not await exchange(pre, peers)
        # Both names are valid SANs on this one certificate and hit the same server.
        other = trust()
        other.with_server_name("127.0.0.1")
        alternate = template(port, other, cache)
        assert not await exchange(alternate, peers)
        assert await exchange(pre, peers)  # the alternate name did not even consume the original entry
        assert await exchange(alternate, peers)
        assert not await exchange(template(port, trust(), taps.ConnectionContext()), peers)


@pytest.mark.asyncio
@pytest.mark.parametrize("version", VERSIONS)
async def test_changed_trust_bundle_and_pin_require_fresh_handshake(version, tmp_path):
    bundle = tmp_path / "roots.pem"
    bundle.write_bytes(CA.read_bytes())
    async with server(version) as (port, peers):
        cache = taps.ConnectionContext()
        pre = template(port, trust(bundle), cache)
        assert not await exchange(pre, peers)
        # Change the contents, not the path. Both policies still authorize this peer.
        pem = LEAF.read_bytes()
        amended = CA.read_bytes() + pem[pem.index(b"-----BEGIN CERTIFICATE-----"):]
        bundle.write_bytes(amended)
        assert not await exchange(pre, peers)
        bundle.write_bytes(CA.read_bytes())
        assert await exchange(pre, peers)  # B did not take A's session
        bundle.write_bytes(amended)
        pinned = trust(bundle)
        pinned.add_pinned_server_certificate(str(LEAF))
        pinned_pre = template(port, pinned, cache)
        assert not await exchange(pinned_pre, peers)
        assert await exchange(pre, peers)
        assert await exchange(pinned_pre, peers)


@pytest.mark.asyncio
@pytest.mark.parametrize("version", VERSIONS)
async def test_cached_session_does_not_bypass_denied_trust_or_wrong_hostname(version):
    async with server(version) as (port, peers):
        cache = taps.ConnectionContext()
        pre = template(port, trust(), cache)
        assert not await exchange(pre, peers)
        for kind in ("hostname", "ca", "pin", "callback"):
            params = trust()
            if kind == "hostname":
                params.with_server_name("wrong.invalid")
            elif kind == "ca":
                params = taps.SecurityParameters()  # no longer trusts the test CA
            elif kind == "pin":
                params.add_pinned_server_certificate(str(CA))
            else:
                params.set_trust_verification_callback(lambda chain: False)
            with pytest.raises(ssl.SSLCertVerificationError):
                await template(port, params, cache).initiate(timeout=3)


@pytest.mark.asyncio
@pytest.mark.parametrize("disable", ["capacity", "lifetime", "isolation", "callback", "client_identity", "unauthenticated"])
async def test_no_resumption_when_disabled_or_isolated(disable):
    async with server(ssl.TLSVersion.TLSv1_3) as (port, peers):
        policy = trust()
        if disable == "capacity":
            policy.set_session_cache_capacity(0)
        elif disable == "lifetime":
            policy.set_session_cache_lifetime(0)
        elif disable == "callback":
            policy.set_trust_verification_callback(lambda chain: bool(chain))
        elif disable == "client_identity":
            policy.add_identity(str(LEAF))
        elif disable == "unauthenticated":
            policy.disable_peer_authentication()
        pre = template(port, policy, taps.ConnectionContext())
        if disable == "isolation":
            pre.set_property("isolateSession", True)
        assert not await exchange(pre, peers)
        assert not await exchange(pre, peers)


@pytest.mark.asyncio
@pytest.mark.parametrize("version", VERSIONS)
async def test_server_declines_old_ticket_and_next_connection_can_resume(version):
    cache = taps.ConnectionContext()
    async with server(version) as (port, peers):
        pre = template(port, trust(), cache)
        assert not await exchange(pre, peers)
    # Same certificate, address and port; a new server context has new ticket keys.
    async with server(version, port) as (_, peers):
        assert not await exchange(pre, peers)
        assert await exchange(pre, peers)


@pytest.mark.asyncio
async def test_capacity_eviction_and_expiration():
    async with server(ssl.TLSVersion.TLSv1_3) as (port, peers):
        cache = taps.ConnectionContext()
        params = trust()
        params.set_session_cache_capacity(1)
        a = template(port, params, cache)
        params.with_server_name("127.0.0.1")
        b = template(port, params, cache)
        assert not await exchange(a, peers)
        assert not await exchange(b, peers)
        assert not await exchange(a, peers)  # B evicted A
        assert await exchange(a, peers)
        params.set_session_cache_lifetime(.2)
        short = template(port, params, cache)
        assert not await exchange(short, peers)
        await asyncio.sleep(.25)
        assert not await exchange(short, peers)


@pytest.mark.asyncio
@pytest.mark.parametrize("version", VERSIONS)
async def test_pytaps_listener_reports_negotiated_resumption(version):
    local = taps.LocalEndpoint().with_address("127.0.0.1").with_port(0).with_protocol("tls-tcp")
    policy = taps.SecurityParameters()
    policy.add_identity(str(LEAF))
    policy.set_allowed_security_protocols(["TLS1.2" if version == ssl.TLSVersion.TLSv1_2 else "TLS1.3"])
    listener = await taps.Preconnection(local_endpoint=local, security_parameters=policy).listen(timeout=3)
    try:
        pre = template(listener.local_endpoint.port, trust(), taps.ConnectionContext())
        for resumed in (False, True):
            client = await pre.initiate(timeout=3)
            peer = await listener.accept(timeout=3)
            try:
                await peer.send(b"response")
                assert (await client.receive(8, 8, timeout=3)).data == b"response"
                for conn in (peer, client):
                    assert conn.transports[0].transport.get_extra_info("ssl_object").session_reused is resumed
            finally:
                client.close()
                peer.close()
                await asyncio.gather(client.wait_closed(timeout=3), peer.wait_closed(timeout=3))
    finally:
        await listener.stop()


@pytest.mark.asyncio
async def test_idle_tls13_ticket_is_used_by_only_one_concurrent_attempt():
    async with server(ssl.TLSVersion.TLSv1_3) as (port, peers):
        pre = template(port, trust(), taps.ConnectionContext())
        first = await pre.initiate(timeout=3)
        connections = [first]
        try:
            await asyncio.wait_for(peers.get(), 3)
            obj = first.transports[0].transport.get_extra_info("ssl_object")
            # Ticket-only records are not delivered to TCP's data_received.
            async with asyncio.timeout(3):
                while not obj.session.has_ticket:
                    await asyncio.sleep(.01)
            connections.extend(await asyncio.gather(pre.initiate(timeout=3), pre.initiate(timeout=3)))
            observed = []
            for _ in range(2):
                _, writer = await asyncio.wait_for(peers.get(), 3)
                observed.append(writer.get_extra_info("ssl_object").session_reused)
            assert sorted(observed) == [False, True]
        finally:
            for conn in connections:
                conn.close()
            await asyncio.gather(*(conn.wait_closed(timeout=3) for conn in connections))
