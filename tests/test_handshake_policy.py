"""RFC 9622 section 6.3.5: check the negotiation, not just the configuration."""
import asyncio
import ssl
from contextlib import AsyncExitStack
from datetime import datetime, timedelta, timezone

import pytest
from test_cipher_policy import AES128, RSA128
from test_listener_views import HOSTS, KEYS, template
from test_pool import service
from test_quic_integration import _wait_until
from test_quic_reuse import REUSE, connect, expect
from test_tls_sessions import exchange

import pytaps as taps
from pytaps import handshake_policy


P256, P384 = "secp256r1", "secp384r1"
SHA256, SHA384 = "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384"
TLS = pytest.mark.parametrize("version", ["TLS1.2", "TLS1.3"])
STACKS = pytest.mark.parametrize("version", ["TLS1.2", "TLS1.3", "quic"])


def restrict(pre, version, group=P256, signature=SHA256):
    params = pre.security_parameters
    params.set_supported_groups(group).set_signature_algorithms(signature)
    if version != "quic":
        params.set_allowed_security_protocols([version])
    return pre


@pytest.mark.parametrize("invalid", [[], "", "DEFAULT", "x25519:P-256", ["x25519", None], 23])
def test_exact_names_and_reset(invalid):
    params = taps.SecurityParameters.opportunistic()
    params.set_supported_groups(["X25519", P256, "x25519"]).set_signature_algorithms(SHA256.upper())
    with pytest.raises(ValueError, match="supportedGroup"):
        params.set_supported_groups(invalid)
    with pytest.raises(ValueError, match="signatureAlgorithm"):
        params.signature_algorithms = invalid
    assert params.get_configuration()["supportedGroup"] == ("x25519", P256)
    assert params.get_configuration()["signatureAlgorithm"] == (SHA256,)
    assert P256 in params.supported_group_names()
    assert SHA256 in params.supported_signature_algorithms()
    assert params.eligible_protocols(quic_available=True).isdisjoint({"tcp", "udp"})
    params.set_supported_groups(None).set_signature_algorithms(None)
    assert params.algorithm_policy == (None, None)


@pytest.mark.asyncio
async def test_filter_before_open_or_bind(monkeypatch):
    from pytaps import tls_policy

    params = taps.SecurityParameters.disabled().set_supported_groups(P256)
    with pytest.raises(ValueError, match="Disabled"):
        params.eligible_protocols(quic_available=True)
    params = taps.SecurityParameters().set_signature_algorithms("rsa_pkcs1_sha256")
    assert params.eligible_protocols(quic_available=True) == {"tls-tcp"}
    assert taps.Preconnection(security_parameters=params).security_context.maximum_version == ssl.TLSVersion.TLSv1_2
    params.set_allowed_security_protocols(["TLS1.3"])
    assert not params.eligible_protocols(quic_available=True)
    params.add_identity(str(KEYS / "localhost.pem"))
    pre = taps.Preconnection(security_parameters=params,
                             remote_endpoint=taps.RemoteEndpoint().with_address("127.0.0.1").with_port(1),
                             local_endpoint=taps.LocalEndpoint().with_address("127.0.0.1").with_port(0))
    with pytest.raises(taps.UnsatisfiableTransportProperties):
        await pre.initiate_with_send(b"never", timeout=1)
    with pytest.raises(taps.UnsatisfiableTransportProperties):
        await pre.listen(timeout=1)
    params = taps.SecurityParameters().set_cipher_suites(RSA128)
    params.set_signature_algorithms("ecdsa_secp256r1_sha256")
    assert not params.eligible_protocols(quic_available=True)
    params = taps.SecurityParameters.opportunistic().set_supported_groups(P256)
    monkeypatch.setattr(tls_policy, "available", lambda *args: False)
    assert not params.eligible_protocols(quic_available=False)
    pytest.importorskip("aioquic")
    assert params.eligible_protocols(quic_available=True) == {"quic"}
    monkeypatch.setattr(handshake_policy, "quic_policy", lambda *args: None)
    assert not params.eligible_protocols(quic_available=True)


def observe_tls(messages):
    def observe(conn, direction, version, content_type, kind, data):
        if content_type != 22:
            return
        if kind == 12:  # TLS 1.2 ServerKeyExchange: ECParameters, ECPoint, DigitallySigned
            messages["group"] = int.from_bytes(data[5:7], "big")
            pos = 8 + data[7]
            messages["signature"] = int.from_bytes(data[pos:pos + 2], "big")
        elif kind == 2:  # TLS 1.3 ServerHello, skip session ID, suite, compression and extensions length
            pos = 44 + data[38]
            while pos + 4 <= len(data):
                length = int.from_bytes(data[pos + 2:pos + 4], "big")
                if data[pos:pos + 2] == b"\x00\x33":  # key_share
                    messages["group"] = int.from_bytes(data[pos + 4:pos + 6], "big")
                pos += 4 + length
        elif kind == 15:  # TLS 1.3 CertificateVerify
            messages["signature"] = int.from_bytes(data[4:6], "big")

    return observe


async def stock_tls(stack, host, messages):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(KEYS / "localhost.pem")
    ctx.set_alpn_protocols(["taps-test"])
    ctx._msg_callback = observe_tls(messages)
    peers = asyncio.Queue()

    def accepted(reader, writer):
        peers.put_nowait((reader, writer))

    server = await stack.enter_async_context(await asyncio.start_server(accepted, host, 0, ssl=ctx))
    return server.sockets[0].getsockname()[1], peers


@pytest.mark.asyncio
@HOSTS
@TLS
@pytest.mark.parametrize("listener_role", [False, True])
async def test_tls_negotiation_at_stock_peer(host, version, listener_role):
    messages = {}
    tls12 = version == "TLS1.2"
    group, signature, suite = (P256, "rsa_pkcs1_sha256", RSA128) if tls12 else (P384, SHA384, AES128)
    async with AsyncExitStack() as stack:
        if listener_role:
            pre = template("tls-tcp")
            pre.local_endpoint.with_address(host)
            restrict(pre, version, group, signature).security_parameters.set_cipher_suites(suite)
            listener = await pre.listen(timeout=3)
            stack.push_async_callback(listener.stop)
            peer = ssl.create_default_context(cafile=str(KEYS / "MyRootCA.pem"))
            peer.set_alpn_protocols(["taps-test"])
            peer._msg_callback = observe_tls(messages)
            reader, writer = await asyncio.wait_for(asyncio.open_connection(
                host, listener.local_endpoint.port, ssl=peer, server_hostname="localhost"), 3)
            conn = await listener.accept(timeout=3)
        else:
            port, peers = await stock_tls(stack, host, messages)
            pre = template("tls-tcp", host=host, port=port, server=False)
            restrict(pre, version, group, signature).security_parameters.set_cipher_suites(suite)
            conn = await pre.initiate(timeout=3)
            reader, writer = await asyncio.wait_for(peers.get(), 3)
        stack.push_async_callback(conn.close)
        stack.callback(writer.close)
        obj = writer.get_extra_info("ssl_object")
        assert obj.version() == ("TLSv1.2" if tls12 else "TLSv1.3")
        assert obj.cipher()[0] == suite
        assert obj.selected_alpn_protocol() == "taps-test"
        assert messages == {"group": 23 if tls12 else 24, "signature": 0x401 if tls12 else 0x805}
        await conn.send(b"hello")
        assert await asyncio.wait_for(reader.readexactly(5), 3) == b"hello"


@pytest.mark.asyncio
@HOSTS
@TLS
async def test_tcp_ticket_isolation(host, version):
    async with AsyncExitStack() as stack:
        port, peers = await stock_tls(stack, host, {})
        pre = template("tls-tcp", host=host, port=port, server=False)
        for group, signature, resumed in [(P256, SHA256, False), (P384, SHA256, False),
                                          (P256, SHA384, False), (P256, SHA256, True)]:
            assert await exchange(restrict(pre, version, group, signature), peers) is resumed
        pre.security_parameters.with_server_name("wrong.invalid")
        with pytest.raises((ssl.SSLError, ConnectionError)):
            await pre.initiate_with_send(b"never", timeout=3)
        assert peers.empty()


async def pair(stack, host, version, listener_policy=None):
    protocol = "quic" if version == "quic" else "tls-tcp"
    server = template(protocol)
    server.local_endpoint.with_address(host)
    if listener_policy:
        restrict(server, version, *listener_policy)
    listener = await server.listen(timeout=3)
    stack.push_async_callback(listener.stop)
    endpoint, = listener.get_property("boundLocalEndpoints")
    return listener, template(protocol, server=False, host=host, port=endpoint.port)


@pytest.mark.asyncio
@HOSTS
@pytest.mark.parametrize("listener_role", [False, True])
async def test_quic_negotiated_key_share_and_certificate_verify(host, listener_role, monkeypatch):
    tls = pytest.importorskip("aioquic.tls")
    groups, signatures = [], []
    hello, verify = tls.pull_server_hello, tls.pull_certificate_verify

    def observe_hello(buf):
        message = hello(buf)
        if message.key_share:
            groups.append(message.key_share[0])
        return message

    def observe_verify(buf):
        message = verify(buf)
        signatures.append(message.algorithm)
        return message

    monkeypatch.setattr(tls, "pull_server_hello", observe_hello)
    monkeypatch.setattr(tls, "pull_certificate_verify", observe_verify)
    async with AsyncExitStack() as stack:
        listener, pre = await pair(stack, host, "quic", (P384, SHA384) if listener_role else None)
        if not listener_role:
            restrict(pre, "quic", P384, SHA384)
        conn = await connect(pre, stack)
        await conn.send(b"hello")
        peer = await listener.accept(timeout=3)
        stack.push_async_callback(peer.close)
        assert (await peer.receive(1, 5, timeout=3)).data == b"hello"
        assert groups[-1] == tls.Group.SECP384R1
        assert signatures == [tls.SignatureAlgorithm.RSA_PSS_RSAE_SHA384]


@pytest.mark.asyncio
@HOSTS
@STACKS
@pytest.mark.parametrize("group,signature", [(P384, SHA256), (P256, SHA384)])
async def test_disjoint_peer_fails_without_plaintext_or_poisoning_listener(host, version, group, signature):
    async with AsyncExitStack() as stack:
        listener, pre = await pair(stack, host, version, (P256, SHA256))
        restrict(pre, version, group, signature)
        with pytest.raises((ssl.SSLError, ConnectionError)):
            await pre.initiate_with_send(b"never", timeout=3)
        restrict(pre, version)
        await connect(pre, stack, b"hello")
        peer = await listener.accept(timeout=3)
        stack.push_async_callback(peer.close)
        assert (await peer.receive(1, 5, timeout=3)).data == b"hello"


@pytest.mark.asyncio
@HOSTS
@pytest.mark.parametrize("live", [False, True])
async def test_quic_session_and_live_association_isolation(host, live):
    async with service("quic", host) as (pre, accept, stack):
        pre.set_property(REUSE, live)
        associations = []
        for i, (group, signature) in enumerate([(P256, SHA256), (P384, SHA256), (P256, SHA384), (P256, SHA256)]):
            restrict(pre, "quic", group, signature)
            conn = await connect(pre, stack)
            await conn.send(b"hello")
            peer = await accept()
            await expect(peer, b"hello")
            associations.append(conn.quic_association)
            assert peer.quic_association.session_resumed is (i == 3 and not live)
            if i == 0:
                await _wait_until(lambda: pre.connection_context.get_quic_session_cache_snapshot()["clientTickets"])
        assert len(set(associations[:3])) == 3
        assert (associations[0] is associations[3]) is live


@pytest.mark.asyncio
@HOSTS
@pytest.mark.parametrize("changed", ["group", "signature"])
async def test_quic_listener_ticket_cannot_cross_policy(host, changed):
    server = template("quic")
    server.local_endpoint.with_address(host)
    client = None
    for group, signature, resumed in [(P256, SHA256, False), (P256, SHA256, True),
                                      (P384 if changed == "group" else P256,
                                       SHA384 if changed == "signature" else SHA256, False)]:
        async with AsyncExitStack() as stack:
            listener = await restrict(server, "quic", group, signature).listen(timeout=3)
            stack.push_async_callback(listener.stop)
            if client is None:
                endpoint, = listener.get_property("boundLocalEndpoints")
                server.local_endpoint.with_port(endpoint.port)
                client = template("quic", server=False, host=host, port=endpoint.port)
            conn = await connect(client, stack, b"hello")
            peer = await listener.accept(timeout=3)
            stack.push_async_callback(peer.close)
            assert (await peer.receive(1, 5, timeout=3)).data == b"hello"
            assert conn.quic_association.session_resumed is resumed
            assert peer.quic_association.session_resumed is resumed
            await _wait_until(lambda: client.connection_context.get_quic_session_cache_snapshot()["clientTickets"])


@pytest.mark.asyncio
@HOSTS
@TLS
async def test_policy_bio_preserves_chain_and_ip_verification(host, version):
    async with AsyncExitStack() as stack:
        port, peers = await stock_tls(stack, host, {})
        pre = template("tls-tcp", host=host, port=port, server=False)
        security = restrict(pre, version).security_parameters
        security.with_server_name(host)
        for failure in ("unknown-ca", "wrong-pin", "veto", None):
            security.trustedCA = [] if failure == "unknown-ca" else [str(KEYS / "MyRootCA.pem")]
            security.pinned_server_certificates = []
            if failure == "wrong-pin":
                security.add_pinned_server_certificate(str(KEYS / "MyRootCA.pem"))
            security.set_trust_verification_callback((lambda chain: False) if failure == "veto" else None)
            if failure:
                with pytest.raises((ssl.SSLError, ConnectionError)):
                    await pre.initiate_with_send(b"never", timeout=3)
            else:
                security.add_pinned_server_certificate(str(KEYS / "localhost.pem"))
                await connect(pre, stack, b"hello")
        # A local pin or callback veto can happen after the TLS handshake.
        # No application data may reach any such accepted connection.
        for _ in range(3):
            reader, writer = await asyncio.wait_for(peers.get(), 3)
            stack.callback(writer.close)
            try:
                result = await asyncio.wait_for(reader.read(5), 3)
            except ConnectionError:
                continue
            if result:
                assert result == b"hello"
                return
        pytest.fail("No authenticated application data")


@pytest.mark.asyncio
@STACKS
@pytest.mark.parametrize("groups,signatures", [([P384, P256], None), (None, [SHA384, SHA256])])
async def test_independent_lists_can_negotiate_a_later_choice(version, groups, signatures):
    async with AsyncExitStack() as stack:
        listener, pre = await pair(stack, "127.0.0.1", version, (P256, SHA256))
        restrict(pre, version, groups, signatures)
        await connect(pre, stack, b"hello")
        peer = await listener.accept(timeout=3)
        stack.push_async_callback(peer.close)
        assert (await peer.receive(1, 5, timeout=3)).data == b"hello"


@pytest.fixture(scope="module")
def ecdsa_identity(tmp_path_factory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    path = tmp_path_factory.mktemp("ecdsa")
    public, private = path / "cert.pem", path / "key.pem"
    public.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return str(public), str(private)


@pytest.mark.asyncio
@HOSTS
@STACKS
async def test_rfc_ecdsa_example(host, version, ecdsa_identity):
    signature = "ecdsa_secp256r1_sha256"
    protocol = "quic" if version == "quic" else "tls-tcp"
    server = template(protocol)
    server.local_endpoint.with_address(host)
    public, private = ecdsa_identity
    server.security_parameters.identity = None
    server.security_parameters.add_public_key(public)
    server.security_parameters.add_private_key(private)
    restrict(server, version, P256, signature)
    async with AsyncExitStack() as stack:
        listener = await server.listen(timeout=3)
        stack.push_async_callback(listener.stop)
        endpoint, = listener.get_property("boundLocalEndpoints")
        pre = template(protocol, server=False, host=host, port=endpoint.port)
        pre.security_parameters.trustedCA = [public]
        restrict(pre, version, P256, SHA256)
        with pytest.raises((ssl.SSLError, ConnectionError)):
            await pre.initiate_with_send(b"never", timeout=3)
        restrict(pre, version, P256, signature)
        await connect(pre, stack, b"hello")
        peer = await listener.accept(timeout=3)
        stack.push_async_callback(peer.close)
        assert (await peer.receive(1, 5, timeout=3)).data == b"hello"
