"""RFC 9622 section 6.3.7: external authentication, never a ticket or certificate fallback."""
import asyncio
import logging
import secrets
import ssl
from contextlib import AsyncExitStack

import pytest
from test_listener_views import HOSTS, KEYS
from test_scoped_dns import leaves
from test_tls_sessions import exchange

import pytaps as taps
from pytaps import tls_psk


IDENTITY = "external-test-user"
WIRE = pytest.mark.skipif(not tls_psk.available(), reason="requires Python 3.13+ with OpenSSL PSK callbacks")
VERSIONS = pytest.mark.parametrize("version", ["TLS1.2", "TLS1.3"])
FAILED = (ConnectionError, ssl.SSLError)


def security(version, key, identity=IDENTITY):
    params = taps.SecurityParameters().set_pre_shared_key(key, identity)
    params.set_allowed_security_protocols([version])
    params.set_alpn_protocols(["taps-test"])
    return params


def remote(host, port):
    return taps.RemoteEndpoint().with_address(host).with_port(port)


def client(host, port, params, *, context=None):
    return taps.Preconnection(remote_endpoint=remote(host, port), security_parameters=params,
                              connection_context=context)


async def listen(stack, host, params):
    local = taps.LocalEndpoint().with_address(host).with_port(0)
    listener = await taps.Preconnection(local_endpoint=local, security_parameters=params).listen(timeout=3)
    stack.push_async_callback(listener.stop)
    return listener


def stock_context(version, *, server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = (
        ssl.TLSVersion.TLSv1_2 if version == "TLS1.2" else ssl.TLSVersion.TLSv1_3
    )
    if version == "TLS1.2":
        ctx.set_ciphers("ECDHE-PSK-CHACHA20-POLY1305")
    ctx.set_alpn_protocols(["taps-test"])
    return ctx


async def stock_server(stack, host, context):
    peers = asyncio.Queue()

    def accepted(reader, writer):
        stack.callback(writer.close)
        peers.put_nowait((reader, writer))

    server = await stack.enter_async_context(await asyncio.start_server(accepted, host, 0, ssl=context))
    return server.sockets[0].getsockname()[1], peers


def check_negotiated(obj, version):
    assert obj.selected_alpn_protocol() == "taps-test"
    assert obj.getpeercert(binary_form=True) is None
    if version == "TLS1.2":
        assert obj.version() == "TLSv1.2"
        assert obj.cipher()[0] == "ECDHE-PSK-CHACHA20-POLY1305"
        assert not obj.session_reused
    else:
        assert obj.version() == "TLSv1.3"
        assert obj.cipher()[0] in ("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256")
        # OpenSSL uses the same flag for an external PSK on first contact.
        assert obj.session_reused


@WIRE
@pytest.mark.asyncio
@HOSTS
@VERSIONS
@pytest.mark.parametrize("listener_role", [False, True])
async def test_real_external_psk_peer(host, version, listener_role):
    key = secrets.token_bytes(32)
    params = security(version, key)
    stock = stock_context(version, server=not listener_role)
    seen = []
    async with AsyncExitStack() as stack:
        if listener_role:
            listener = await listen(stack, host, params)
            stock.set_psk_client_callback(lambda hint: (IDENTITY, key))
            reader, writer = await asyncio.wait_for(asyncio.open_connection(
                host, listener.local_endpoint.port, ssl=stock, server_hostname="localhost"), 3)
            stack.callback(writer.close)
            conn = await listener.accept(timeout=3)
        else:
            def lookup(identity):
                seen.append(identity)
                return key if identity == IDENTITY else b""

            stock.set_psk_server_callback(lookup)
            port, peers = await stock_server(stack, host, stock)
            conn = await client(host, port, params).initiate(timeout=3)
            reader, writer = await asyncio.wait_for(peers.get(), 3)
            assert seen == [IDENTITY]
        stack.push_async_callback(conn.close)
        assert conn.protocol == "tls-tcp"
        check_negotiated(writer.get_extra_info("ssl_object"), version)
        check_negotiated(conn.transports[0].transport.get_extra_info("ssl_object"), version)
        await conn.send(b"ping")
        assert await asyncio.wait_for(reader.readexactly(4), 3) == b"ping"
        writer.write(b"pong")
        await writer.drain()
        assert (await conn.receive(4, 4, timeout=3)).data == b"pong"
        if listener_role:
            assert not writer.get_extra_info("ssl_object").session.has_ticket
        assert not conn.connection_context._tls_client_sessions._entries


@WIRE
@pytest.mark.asyncio
@HOSTS
@VERSIONS
async def test_auth_failure_and_recovery(host, version):
    key = secrets.token_bytes(32)
    async with AsyncExitStack() as stack:
        listener = await listen(stack, host, security(version, key))
        pre = client(host, listener.local_endpoint.port, security(version, key))
        for invalid, name in [(key, "unknown"), (secrets.token_bytes(32), IDENTITY)]:
            pre.security_parameters.set_pre_shared_key(invalid, name)
            with pytest.raises(FAILED):
                await pre.initiate_with_send(b"never", timeout=3)
            assert not listener._accepted_connections
            assert not pre.connection_context._tls_client_sessions._entries
            assert listener.connection_context.connection_counts["active"] == 0
        pre.security_parameters.set_pre_shared_key(key, IDENTITY)
        conn = await pre.initiate_with_send(b"hello", timeout=3)
        stack.push_async_callback(conn.close)
        accepted = await listener.accept(timeout=3)
        stack.push_async_callback(accepted.close)
        assert (await accepted.receive(5, 5, timeout=3)).data == b"hello"


@WIRE
@pytest.mark.asyncio
@HOSTS
@VERSIONS
async def test_rotation_does_not_use_server_tickets_or_mutate_a_clone(host, version):
    old, new = secrets.token_bytes(32), secrets.token_bytes(32)
    current = old
    requests = []

    def lookup(identity):
        requests.append(identity)
        return current if identity == IDENTITY else b""

    async with AsyncExitStack() as stack:
        stock = stock_context(version, server=True)
        stock.set_psk_server_callback(lookup)
        port, peers = await stock_server(stack, host, stock)
        pre = client(host, port, security(version, old))
        original = pre.clone()

        async def open_peer():
            conn = await pre.initiate(timeout=3)
            stack.push_async_callback(conn.close)
            reader, writer = await asyncio.wait_for(peers.get(), 3)
            writer.write(b"ok")
            await writer.drain()
            assert (await conn.receive(2, 2, timeout=3)).data == b"ok"
            assert not pre.connection_context._tls_client_sessions._entries
            return conn, reader

        first, reader = await open_peer()
        await open_peer()
        current = new
        pre.security_parameters.set_pre_shared_key(new, IDENTITY)
        with pytest.raises(FAILED):
            await original.initiate_with_send(b"stale", timeout=3)
        await open_peer()
        assert requests == [IDENTITY] * 4
        await first.send(b"unchanged")
        assert await asyncio.wait_for(reader.readexactly(9), 3) == b"unchanged"


@WIRE
@pytest.mark.asyncio
@HOSTS
@VERSIONS
async def test_listener_rotation_same_port(host, version):
    old, new = secrets.token_bytes(32), secrets.token_bytes(32)
    local = taps.LocalEndpoint().with_address(host).with_port(0)
    server = taps.Preconnection(local_endpoint=local, security_parameters=security(version, old))
    listener = await server.listen(timeout=3)
    port = listener.local_endpoint.port
    server.local_endpoint.with_port(port)
    server.security_parameters.set_pre_shared_key(new, IDENTITY)
    pre = client(host, port, security(version, old))
    for generation, retired, active in [(0, new, old), (1, old, new)]:
        async with AsyncExitStack() as stack:
            if generation:
                listener = await server.listen(timeout=3)
            stack.push_async_callback(listener.stop)
            assert listener.local_endpoint.port == port
            pre.security_parameters.set_pre_shared_key(retired, IDENTITY)
            with pytest.raises(FAILED):
                await pre.initiate_with_send(b"never", timeout=3)
            pre.security_parameters.set_pre_shared_key(active, IDENTITY)
            conn = await pre.initiate_with_send(b"fresh", timeout=3)
            stack.push_async_callback(conn.close)
            accepted = await listener.accept(timeout=3)
            stack.push_async_callback(accepted.close)
            assert (await accepted.receive(5, 5, timeout=3)).data == b"fresh"
            assert not pre.connection_context._tls_client_sessions._entries


@WIRE
@pytest.mark.asyncio
@HOSTS
@VERSIONS
async def test_no_certificate_fallback_even_if_trusted(host, version, monkeypatch):
    stock = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    stock.load_cert_chain(KEYS / "localhost.pem")
    stock.set_alpn_protocols(["taps-test"])
    build = tls_psk.build_context

    def with_test_root(*args):
        ctx = build(*args)
        ctx.load_verify_locations(KEYS / "MyRootCA.pem")
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        return ctx

    monkeypatch.setattr(tls_psk, "build_context", with_test_root)
    async with AsyncExitStack() as stack:
        port, peers = await stock_server(stack, host, stock)
        pre = client(host, port, security(version, secrets.token_bytes(32)))
        pre.security_parameters.with_server_name("localhost")
        with pytest.raises(FAILED) as rejected:
            await pre.initiate_with_send(b"never", timeout=3)
        if version == "TLS1.3":
            # The stock server can authenticate with a certificate after
            # declining the PSK. TAPS must not publish Ready or flush data.
            assert "did not authenticate with the external PSK" in str(rejected.value)
        if not peers.empty():
            reader, _ = peers.get_nowait()
            try:
                assert await asyncio.wait_for(reader.read(5), 3) == b""
            except ConnectionResetError:
                pass
        assert not pre.connection_context._tls_client_sessions._entries


@WIRE
@pytest.mark.asyncio
@HOSTS
@VERSIONS
async def test_certificate_ticket_cannot_replace_external_psk(host, version):
    async with AsyncExitStack() as stack:
        stock = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        stock.load_cert_chain(KEYS / "localhost.pem")
        stock.set_alpn_protocols(["taps-test"])
        port, peers = await stock_server(stack, host, stock)
        params = taps.SecurityParameters()
        params.set_allowed_security_protocols([version])
        params.set_alpn_protocols(["taps-test"])
        params.with_server_name("localhost")
        params.add_trust_ca(str(KEYS / "MyRootCA.pem"))
        pre = client(host, port, params)
        assert not await exchange(pre, peers)
        cache = pre.connection_context._tls_client_sessions._entries
        assert len(cache) == 1
        original = list(cache.items())
        external = security(version, secrets.token_bytes(32))
        external.with_server_name("localhost")
        psk = client(host, port, external, context=pre.connection_context)
        with pytest.raises(FAILED):
            await psk.initiate_with_send(b"never", timeout=3)
        assert peers.empty()
        assert list(cache.items()) == original
        assert await exchange(pre, peers)


@WIRE
@pytest.mark.asyncio
@HOSTS
@VERSIONS
@pytest.mark.parametrize("outcome", ["refused", "overlap", "rejected"])
async def test_race_only_one_offer(host, version, outcome, monkeypatch):
    key = secrets.token_bytes(32)
    seen = []
    addresses = []
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    connect = loop.sock_connect

    def lookup(identity):
        seen.append(identity)
        return b"" if outcome == "rejected" else key

    async def open_socket(sock, address):
        addresses.append(address)
        if len(addresses) == 1 and outcome == "refused":
            raise ConnectionRefusedError("first TCP path unavailable")
        await connect(sock, address)
        if len(addresses) == 1 and outcome == "overlap":
            try:
                await asyncio.Future()
            finally:
                stopped.set()

    async with AsyncExitStack() as stack:
        stock = stock_context(version, server=True)
        stock.set_psk_server_callback(lookup)
        first, one = await stock_server(stack, host, stock)
        second, two = await stock_server(stack, host, stock)
        pre = client(host, first, security(version, key))
        pre.add_remote_endpoint(remote(host, second))
        monkeypatch.setattr(loop, "sock_connect", open_socket)
        pending = pre.initiate_with_send(b"exactly once", taps.MessageContext(safely_replayable=True), timeout=4)
        if outcome == "rejected":
            with pytest.raises(FAILED):
                await pending
            assert one.empty() and two.empty()
        else:
            conn = await pending
            stack.push_async_callback(conn.close)
            await asyncio.wait_for(conn.race_task, 3)
            assert len(addresses) == 2 and not conn.pending
            if outcome == "overlap":
                assert stopped.is_set()
                assert conn.get_monitoring_snapshot()["candidateRace"]["peakAttempts"] == 2
            assert one.qsize() + two.qsize() == 1
            reader, _ = (one if not one.empty() else two).get_nowait()
            await conn.close()
            assert await asyncio.wait_for(reader.read(), 3) == b"exactly once"
        assert seen == [IDENTITY]


@WIRE
@pytest.mark.asyncio
@HOSTS
@VERSIONS
async def test_cancel_during_handshake(host, version):
    async with AsyncExitStack() as stack:
        port, peers = await stock_server(stack, host, None)
        other, backup = await stock_server(stack, host, None)
        pre = client(host, port, security(version, secrets.token_bytes(32)))
        pre.add_remote_endpoint(remote(host, other))
        opening = asyncio.create_task(pre.initiate_with_send(b"not early", timeout=5))
        try:
            reader, _ = await asyncio.wait_for(peers.get(), 3)
            assert await asyncio.wait_for(reader.readexactly(1), 3) == b"\x16"
            await asyncio.sleep(.35)
            assert backup.empty()
        finally:
            opening.cancel()
            with pytest.raises(asyncio.CancelledError):
                await opening
        assert b"not early" not in await asyncio.wait_for(reader.read(), 3)
        assert pre.connection_context.connection_counts["active"] == 0
        assert not pre.connection_context._tls_client_sessions._entries


@pytest.mark.asyncio
async def test_unavailable_provider_never_downgrades(monkeypatch):
    monkeypatch.setattr(ssl, "HAS_PSK", False, raising=False)
    params = taps.SecurityParameters.opportunistic().set_pre_shared_key(secrets.token_bytes(32), IDENTITY)
    assert not params.eligible_protocols(quic_available=True)
    pre = client("127.0.0.1", 1, params)
    pre.add_local_endpoint(taps.LocalEndpoint().with_address("127.0.0.1").with_port(0))
    with pytest.raises(taps.UnsatisfiableTransportProperties, match="preSharedKey"):
        await pre.initiate_with_send(b"never", timeout=1)
    with pytest.raises(taps.UnsatisfiableTransportProperties, match="preSharedKey"):
        await pre.listen(timeout=1)


@WIRE
@pytest.mark.asyncio
async def test_psk_filters_versions_algorithms_and_certificates():
    params = taps.SecurityParameters.opportunistic().set_pre_shared_key(secrets.token_bytes(32), IDENTITY)
    assert params.eligible_protocols(quic_available=True) == {"tls-tcp"}
    pre = client("127.0.0.1", 1, params)
    assert {leaf.protocol for leaf in await leaves(pre)} == {"tls-tcp"}
    ctx = taps.Preconnection(security_parameters=params).security_context
    assert ctx.minimum_version == ctx.maximum_version == ssl.TLSVersion.TLSv1_3
    params.set_allowed_security_protocols(["TLS1.2", "TLS1.3"])
    assert not params.eligible_protocols(quic_available=True)
    params.set_allowed_security_protocols(["TLS1.2"])
    params.set_cipher_suites("ECDHE-PSK-CHACHA20-POLY1305")
    assert params.eligible_protocols(quic_available=True) == {"tls-tcp"}
    params.set_cipher_suites("ECDHE-RSA-AES128-GCM-SHA256")
    assert not params.eligible_protocols(quic_available=True)
    params.set_allowed_security_protocols(["TLS1.3"])
    params.set_cipher_suites("TLS_AES_256_GCM_SHA384")
    assert not params.eligible_protocols(quic_available=True)
    params.set_cipher_suites(None)
    params.set_supported_groups("x25519")
    assert not params.eligible_protocols(quic_available=True)
    params.set_supported_groups(None).set_signature_algorithms("rsa_pss_rsae_sha256")
    assert not params.eligible_protocols(quic_available=True)
    params.set_signature_algorithms(None)
    params.add_pinned_server_certificate(str(KEYS / "localhost.pem"))
    assert not params.eligible_protocols(quic_available=True)
    params.set_pre_shared_key(None)
    assert params.get_configuration()["preSharedKey"] is None


@pytest.mark.parametrize("key,identity", [
    (None, IDENTITY), (b"", IDENTITY), (b"short", IDENTITY), ("not bytes", IDENTITY),
    (bytes(257), IDENTITY), (bytes(32), ""), (bytes(32), None), (bytes(32), "a\x00b"),
    (bytes(32), "a" * 257), (bytes(32), b"wrong type"),
], ids=["missing-key", "empty-key", "short-key", "non-binary-key", "long-key",
        "empty-identity", "missing-identity", "nul-identity", "long-identity", "non-text-identity"])
def test_invalid_replacement_does_not_remove_existing_psk(key, identity):
    params = taps.SecurityParameters().add_pre_shared_key(secrets.token_bytes(32), IDENTITY)
    original = params.pre_shared_key
    with pytest.raises(ValueError, match="preSharedKey"):
        params.set_pre_shared_key(key, identity)
    assert params.pre_shared_key is original


@WIRE
@pytest.mark.asyncio
@VERSIONS
async def test_psk_redaction(version, caplog):
    caplog.set_level(logging.DEBUG)
    key = secrets.token_hex(16).encode()
    identity = secrets.token_hex(8)
    async with AsyncExitStack() as stack:
        params = security(version, key, identity)
        listener = await listen(stack, "127.0.0.1", params)
        pre = client("127.0.0.1", listener.local_endpoint.port, params)
        failed = pre.clone()
        failed.security_parameters.set_pre_shared_key(key, "unknown")
        with pytest.raises(FAILED) as rejected:
            await failed.initiate(timeout=3)
        conn = await pre.initiate(timeout=3)
        stack.push_async_callback(conn.close)
        peer = await listener.accept(timeout=3)
        stack.push_async_callback(peer.close)
        assert params.get_configuration()["preSharedKey"] == "[redacted]"
        report = repr((params.pre_shared_key, params.get_configuration(), pre.get_monitoring_snapshot(),
                       failed.get_monitoring_snapshot(), rejected.value, listener.get_properties(),
                       conn.get_monitoring_snapshot(), peer.get_monitoring_snapshot(), caplog.text))
        assert all(value not in report for value in (key.decode(), key.hex(), identity))
