"""RFC 9622 section 6.3.2: local certificate choice and distinct trust anchors."""
import asyncio
import ssl
from contextlib import AsyncExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from test_handshake_policy import STACKS
from test_listener_views import HOSTS, template
from test_quic_integration import _wait_until

import pytaps as taps


RSA = "rsa_pss_rsae_sha256"
EC = "ecdsa_secp256r1_sha256"
SCHEMES = pytest.mark.parametrize("scheme", [RSA, EC])
PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER
PASSWORD = b"fixture passphrase"


def key_for(scheme):
    if scheme == RSA:
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return ec.generate_private_key(ec.SECP256R1())


def issue(name, key, *, issuer=None, purpose=None, rsa_padding=None):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    parent, signing_key = issuer if issuer else (None, key)
    ca = purpose is None
    builder = (x509.CertificateBuilder().subject_name(subject).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).issuer_name(parent.subject if parent else subject)
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=2))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                            key_encipherment=False, data_encipherment=False,
                                            key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                                            encipher_only=False, decipher_only=False), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()), critical=False))
    if purpose:
        builder = (builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
                   .add_extension(x509.ExtendedKeyUsage([purpose]), critical=False))
    return builder.sign(signing_key, hashes.SHA256(), rsa_padding=rsa_padding)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    return make_pki(tmp_path_factory)


def make_pki(tmp_path_factory, schemes=(RSA, EC), rsa_padding=None):
    result = {}
    for scheme in schemes:
        directory = tmp_path_factory.mktemp(scheme)
        root_key = key_for(scheme)
        root = issue("Root " + scheme, root_key, rsa_padding=rsa_padding)
        root_file = directory / "root.pem"
        root_file.write_bytes(root.public_bytes(PEM))
        intermediate_key = key_for(scheme)
        intermediate = issue("Issuer " + scheme, intermediate_key, issuer=(root, root_key), rsa_padding=rsa_padding)
        result[scheme] = {"root": str(root_file)}
        for role in ("server", "rotated", "client"):
            key = key_for(scheme)
            client = role == "client"
            usage = x509.ExtendedKeyUsageOID.CLIENT_AUTH if client else x509.ExtendedKeyUsageOID.SERVER_AUTH
            cert = issue("client.test" if client else "localhost", key,
                         issuer=(intermediate, intermediate_key), purpose=usage, rsa_padding=rsa_padding)
            chain = cert.public_bytes(PEM) + intermediate.public_bytes(PEM)
            cert_file = directory / (role + ".crt")
            cert_file.write_bytes(chain)
            key_file = directory / (role + ".key")
            secret = key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            key_file.write_bytes(secret)
            combined = directory / (role + ".pem")
            combined.write_bytes(chain + secret)
            protected = directory / (role + "-encrypted.pem")
            protected.write_bytes(chain + key.private_bytes(
                PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(PASSWORD)))
            result[scheme][role] = taps.CertificateBundle(cert_file, key_file)
            result[scheme][role + "_der"] = cert.public_bytes(DER)
            result[scheme][role + "_pem"] = str(combined)
            result[scheme][role + "_encrypted"] = str(protected)
    return result


def parameters(host, version, *, server, identities=(), roots=(), scheme=None, port=0):
    protocol = "quic" if version == "quic" else "tls-tcp"
    pre = template(protocol, server=server, host=host, port=port)
    if server:
        pre.local_endpoint.with_address(host)
    params = pre.security_parameters
    params.set_identities(identities or None)
    params.trustedCA = list(roots)
    if version != "quic":
        params.set_allowed_security_protocols([version])
    if scheme:
        params.set_signature_algorithms(scheme)
    return pre


async def listen(stack, pre):
    listener = await pre.listen(timeout=4)
    stack.push_async_callback(listener.stop)
    endpoint, = listener.get_property("boundLocalEndpoints")
    return listener, endpoint.port


async def exchange(stack, pre, listener):
    conn = await pre.initiate(timeout=4)
    stack.push_async_callback(conn.close)
    await conn.send(b"hello")
    peer = await listener.accept(timeout=3)
    stack.push_async_callback(peer.close)
    assert (await peer.receive(5, 5, timeout=3)).data == b"hello"
    await peer.send(b"world")
    assert (await conn.receive(5, 5, timeout=3)).data == b"world"
    return conn, peer


def observed(conn):
    if conn.protocol == "quic":
        tls = conn.quic_association.protocol._quic.tls
        return tls._peer_certificate.public_bytes(DER)
    return conn.transports[0].transport.get_extra_info("ssl_object").getpeercert(binary_form=True)


def resumed(conn):
    if conn.protocol == "quic":
        return conn.quic_association.session_resumed
    return conn.transports[0].transport.get_extra_info("ssl_object").session_reused


@pytest.mark.asyncio
@HOSTS
@STACKS
async def test_concurrent_peer_selection_and_second_anchor(host, version, pki):
    server = parameters(host, version, server=True, identities=[pki[RSA]["server"], pki[EC]["server"]])
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)

        async def open_client(scheme):
            other = EC if scheme == RSA else RSA
            pre = parameters(host, version, server=False, port=port, scheme=scheme,
                             roots=[pki[other]["root"], pki[scheme]["root"]])
            conn = await pre.initiate_with_send(b"hello", timeout=4)
            stack.push_async_callback(conn.close)
            assert observed(conn) == pki[scheme]["server_der"]
            return conn

        clients = await asyncio.gather(open_client(RSA), open_client(EC))
        for _ in clients:
            peer = await listener.accept(timeout=3)
            stack.push_async_callback(peer.close)
            assert (await peer.receive(5, 5, timeout=3)).data == b"hello"
        assert observed(clients[0]) != observed(clients[1])


@pytest.mark.asyncio
@HOSTS
@STACKS
@SCHEMES
async def test_mutual_selection_and_fresh_authentication(host, version, scheme, pki):
    other = EC if scheme == RSA else RSA
    roots = [pki[other]["root"], pki[scheme]["root"]]
    server = parameters(host, version, server=True, scheme=scheme, roots=roots,
                        identities=[pki[other]["server_pem"], pki[scheme]["server_pem"]])
    verified = []
    server.security_parameters.set_trust_verification_callback(lambda chain: verified.append(chain[0]) or True)
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        pre = parameters(host, version, server=False, port=port, roots=roots)
        pre.security_parameters.add_identity(pki[other]["client"]).add_identity(pki[scheme]["client"])
        if version == "quic":
            pre.set_property("_pytaps.quicReuseAssociation", True)
        for _ in range(2):
            conn, peer = await exchange(stack, pre, listener)
            assert observed(conn) == pki[scheme]["server_der"]
            assert observed(peer) == pki[scheme]["client_der"]
            assert not resumed(conn) and not resumed(peer)
        assert verified == [pki[scheme]["client_der"]] * 2
        assert not pre.connection_context._tls_client_sessions._entries
        assert not pre.connection_context.get_quic_session_cache_snapshot()["clientTickets"]
        assert not listener.connection_context.get_quic_session_cache_snapshot()["serverTickets"]


async def rejected(stack, pre, listener):
    active = listener.connection_context.connection_counts["active"]
    try:
        conn = await pre.initiate_with_send(b"never", timeout=4)
    except (ConnectionError, ssl.SSLError):
        pass
    else:
        # A TLS 1.3 client may finish its flight before the server rejects it.
        stack.push_async_callback(conn.close)
        await conn.wait_closed(timeout=3)
    assert not listener._accepted_connections
    assert listener.connection_context.connection_counts["active"] == active


@pytest.mark.asyncio
@HOSTS
@STACKS
async def test_client_rotation_and_listener_trust_veto(host, version, pki):
    roots = [pki[RSA]["root"], pki[EC]["root"]]
    server = parameters(host, version, server=True, identities=[pki[RSA]["server"]], roots=roots)
    allowed = pki[RSA]["client_der"]
    seen = []

    def verify(chain):
        seen.append(chain[0])
        return chain[0] == allowed

    server.security_parameters.set_trust_verification_callback(verify)
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        pre = parameters(host, version, server=False, port=port, roots=roots, identities=[pki[RSA]["client"]])
        if version == "quic":
            pre.set_property("_pytaps.quicReuseAssociation", True)
        original, first = await exchange(stack, pre, listener)
        assert observed(first) == allowed
        allowed = pki[EC]["client_der"]
        await rejected(stack, pre, listener)
        pre.security_parameters.set_identities(pki[EC]["client"])
        current, second = await exchange(stack, pre, listener)
        assert not resumed(current) and observed(second) == allowed
        assert seen == [pki[RSA]["client_der"], pki[RSA]["client_der"], allowed]
        await original.send(b"old")
        assert (await first.receive(3, 3, timeout=3)).data == b"old"
        assert observed(first) == pki[RSA]["client_der"]


@pytest.mark.asyncio
@HOSTS
@STACKS
async def test_missing_untrusted_and_wrong_purpose_client_rejected(host, version, pki):
    server = parameters(host, version, server=True, identities=[pki[RSA]["server"]],
                        roots=[pki[EC]["root"]])
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        pre = parameters(host, version, server=False, port=port, roots=[pki[RSA]["root"]])
        for invalid in (None, pki[RSA]["client"], pki[EC]["server"]):
            pre.security_parameters.set_identities(invalid)
            await rejected(stack, pre, listener)
        pre.security_parameters.set_identities(pki[EC]["client"])
        _, peer = await exchange(stack, pre, listener)
        assert observed(peer) == pki[EC]["client_der"]


async def wait_ticket(pre, version):
    if version == "quic":
        await _wait_until(lambda: pre.connection_context.get_quic_session_cache_snapshot()["clientTickets"])
    else:
        await _wait_until(lambda: pre.connection_context._tls_client_sessions._entries)


@pytest.mark.asyncio
@HOSTS
@STACKS
async def test_rotated_bundle_at_same_path_and_port_cannot_resume(host, version, pki, tmp_path):
    current = tmp_path / "current.pem"
    current.write_bytes(Path(pki[RSA]["server_pem"]).read_bytes())
    server = parameters(host, version, server=True, identities=[pki[EC]["server"], current])
    async with AsyncExitStack() as first:
        listener, port = await listen(first, server)
        pre = parameters(host, version, server=False, port=port, scheme=RSA, roots=[pki[RSA]["root"]])
        conn, peer = await exchange(first, pre, listener)
        assert not resumed(conn) and observed(conn) == pki[RSA]["server_der"]
        await wait_ticket(pre, version)
        again, other = await exchange(first, pre, listener)
        assert resumed(again) and resumed(other)
        await wait_ticket(pre, version)
    current.write_bytes(Path(pki[RSA]["rotated_pem"]).read_bytes())
    server.local_endpoint.with_port(port)
    async with AsyncExitStack() as second:
        listener, bound = await listen(second, server)
        assert bound == port
        conn, peer = await exchange(second, pre, listener)
        assert not resumed(conn) and not resumed(peer)
        assert observed(conn) == pki[RSA]["rotated_der"]


@pytest.mark.asyncio
@HOSTS
@STACKS
async def test_change_only_second_root_isolates_tickets_and_live_associations(host, version, pki, tmp_path):
    current = tmp_path / "trusted.pem"
    current.write_bytes(Path(pki[EC]["root"]).read_bytes())
    server = parameters(host, version, server=True, identities=[pki[EC]["server"]])
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        pre = parameters(host, version, server=False, port=port, roots=[pki[RSA]["root"], current])
        if version == "quic":
            pre.set_property("_pytaps.quicReuseAssociation", True)
        conn, peer = await exchange(stack, pre, listener)
        await wait_ticket(pre, version)
        current.write_bytes(Path(pki[RSA]["root"]).read_bytes())
        with pytest.raises((ConnectionError, ssl.SSLError)):
            await pre.initiate_with_send(b"never", timeout=4)
        assert not listener._accepted_connections
        await conn.send(b"old")
        assert (await peer.receive(3, 3, timeout=3)).data == b"old"


@pytest.mark.asyncio
@STACKS
async def test_scoped_bundles_and_encrypted_keys(version, pki):
    host = "127.0.0.1"
    identities = [taps.CertificateBundle(pki[RSA]["server_encrypted"], protocols=("tls-tcp",)),
                  taps.CertificateBundle(pki[EC]["server_encrypted"], protocols=("quic",))]
    server = parameters(host, version, server=True, identities=identities)
    calls = []
    server.security_parameters.set_identity_challenge_callback(lambda: calls.append(True) or PASSWORD)
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        scheme = EC if version == "quic" else RSA
        pre = parameters(host, version, server=False, port=port, roots=[pki[scheme]["root"]])
        conn, _ = await exchange(stack, pre, listener)
        assert calls and observed(conn) == pki[scheme]["server_der"]
        assert PASSWORD.decode() not in repr(listener.get_properties())


@pytest.mark.asyncio
@STACKS
async def test_mismatched_second_key_rejects_whole_configuration(version, pki):
    from pytaps.transports import _build_quic_configuration

    broken = taps.CertificateBundle(pki[EC]["server"].certificate, pki[EC]["rotated"].private_key)
    server = parameters("127.0.0.1", version, server=True, identities=[pki[RSA]["server"], broken])
    with pytest.raises(ssl.SSLError):
        if version == "quic":
            _build_quic_configuration(server, is_client=False)
        else:
            server._build_security_context(is_listener=True)


@pytest.mark.asyncio
async def test_configuration_scope_ambiguity_and_snapshot(pki):
    params = taps.SecurityParameters.opportunistic()
    params.add_identity(taps.CertificateBundle(pki[RSA]["server_pem"], protocols="quic"))
    assert params.eligible_protocols(quic_available=True) == {"quic"}
    assert params.eligible_protocols(quic_available=False) == set()
    snapshot = taps.Preconnection(security_parameters=params)
    params.set_identities([pki[EC]["server"], pki[RSA]["server"]])
    assert len(snapshot.security_parameters.bundles_for("quic")) == 1
    assert not snapshot.security_parameters.bundles_for("tls-tcp")
    assert len(params.get_configuration()["certificateBundles"]) == 2
    assert pki[RSA]["server"].private_key not in repr(params.get_configuration())
    with pytest.raises(ValueError):
        params.set_identities([])
    assert len(params.bundles_for("tls-tcp")) == 2
    params.add_identity(pki[RSA]["rotated"])
    with pytest.raises(ValueError, match="Ambiguous"):
        taps.Preconnection(security_parameters=params)


@pytest.mark.asyncio
async def test_missing_quic_certificate_hooks_filter_only_affected_candidates(pki, monkeypatch):
    tls = pytest.importorskip("aioquic.tls")
    from pytaps.transports import _build_quic_configuration

    host = "127.0.0.1"
    server = parameters(host, "quic", server=True, identities=[pki[RSA]["server"], pki[EC]["server"]])
    client = parameters(host, "quic", server=False, identities=[pki[RSA]["client"], pki[EC]["client"]])
    assert "quic" in server._available_protocols(listener=True)
    monkeypatch.delattr(tls.Context, "_server_handle_hello")
    assert "quic" not in server._available_protocols(listener=True)
    assert "tls-tcp" in server._available_protocols(listener=True)
    assert "quic" in client._available_protocols()
    monkeypatch.delattr(tls.Context, "_client_handle_certificate_request")
    assert "quic" not in client._available_protocols()
    server.security_parameters.set_identities(pki[RSA]["server"])
    server.security_parameters.add_trust_ca(pki[RSA]["root"])
    monkeypatch.delattr(tls.Context, "_server_expect_finished")
    assert "quic" not in server._available_protocols(listener=True)
    with pytest.raises(ValueError, match="certificate policy"):
        _build_quic_configuration(server, is_client=False)
