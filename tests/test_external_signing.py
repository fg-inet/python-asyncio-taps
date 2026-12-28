"""External signing on real loopback TLS and QUIC handshakes."""
import asyncio
import socket
import ssl
from contextlib import AsyncExitStack
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, utils
from test_certificate_bundles import (
    EC, HOSTS, RSA, SCHEMES, STACKS, exchange, listen, make_pki, observed, parameters,
    pki as pki, rejected, resumed, wait_ticket,
)

import pytaps as taps


class Token:
    """Only the fake device has the key. PyTAPS gets a certificate and a callable."""

    def __init__(self, bundle):
        self.cert = bundle.certificate
        self._key = serialization.load_pem_private_key(Path(bundle.private_key).read_bytes(), password=None)
        self.calls = []
        self.error = None

    def __deepcopy__(self, memo):
        raise AssertionError("A hardware key handle cannot be copied")

    def __repr__(self):
        return "sensitive-device-handle"

    def __call__(self, scheme, digest):
        self.calls.append((scheme, digest))
        if self.error:
            raise self.error
        algo = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}[
            scheme.rsplit("_", 1)[1]]()
        if scheme.startswith("rsa_pss_rsae_"):
            method = padding.PSS(mgf=padding.MGF1(algo), salt_length=algo.digest_size)
            return self._key.sign(digest, method, utils.Prehashed(algo))
        return self._key.sign(digest, ec.ECDSA(utils.Prehashed(algo)))

    def bundle(self):
        return taps.CertificateBundle(self.cert, signer=self)


@pytest.fixture
def provider(version):
    if version == "quic":
        pytest.importorskip("aioquic")
    else:
        pytest.importorskip("pytaps.tls_external", exc_type=ImportError)


@pytest.fixture(scope="module")
def pss_chain(tmp_path_factory):
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    return make_pki(tmp_path_factory, schemes=(RSA,), rsa_padding=pss)


@pytest.mark.asyncio
@HOSTS
@pytest.mark.parametrize("version", ["TLS1.3"])
@pytest.mark.parametrize("strict", [False, True], ids=["default-pkcs1-chain", "strict-pss-chain"])
async def test_external_rsa_chain_policy(host, version, strict, pki, pss_chain, provider):
    credentials = (pss_chain if strict else pki)[RSA]
    root = credentials["root"]
    server_key = Token(credentials["server"])
    client_key = Token(credentials["client"])
    scheme = RSA if strict else None
    server = parameters(host, version, server=True, identities=[server_key.bundle()], roots=[root], scheme=scheme)
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        pre = parameters(host, version, server=False, port=port, identities=[client_key.bundle()],
                         roots=[root], scheme=scheme)
        conn, peer = await exchange(stack, pre, listener)
        assert observed(conn) == credentials["server_der"]
        assert observed(peer) == credentials["client_der"]
        for token in (client_key, server_key):
            (selected, _), = token.calls
            assert selected == RSA if strict else selected.startswith("rsa_pss_rsae_")


@pytest.mark.asyncio
@HOSTS
@STACKS
@SCHEMES
async def test_external_mutual_fresh_handshakes(host, version, scheme, pki, provider):
    root = pki[scheme]["root"]
    server_key = Token(pki[scheme]["server"])
    client_key = Token(pki[scheme]["client"])
    server = parameters(host, version, server=True, identities=[server_key.bundle()], roots=[root], scheme=scheme)
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        pre = parameters(host, version, server=False, port=port, identities=[client_key.bundle()],
                         roots=[root], scheme=scheme)
        if version == "quic":
            pre.set_property("_pytaps.quicReuseAssociation", True)
        assert not server_key.calls and not client_key.calls
        for _ in range(2):
            conn, peer = await exchange(stack, pre, listener)
            assert observed(conn) == pki[scheme]["server_der"]
            assert observed(peer) == pki[scheme]["client_der"]
            assert not resumed(conn) and not resumed(peer)
            if version != "quic":
                for endpoint in (conn, peer):
                    tls = endpoint.transports[0].transport.get_extra_info("ssl_object")
                    assert tls.version() == version.replace("TLS", "TLSv")
                    assert tls.selected_alpn_protocol() == "taps-test"
        for token in (server_key, client_key):
            assert [name for name, _ in token.calls] == [scheme, scheme]
            assert len({digest for _, digest in token.calls}) == 2
        assert not pre.connection_context._tls_client_sessions._entries
        assert not pre.connection_context.get_quic_session_cache_snapshot()["clientTickets"]
        assert not listener.connection_context.get_quic_session_cache_snapshot()["serverTickets"]


@pytest.mark.asyncio
@HOSTS
@STACKS
@SCHEMES
@pytest.mark.parametrize("role", ["client", "server"])
async def test_failure_is_closed_redacted_and_recoverable(host, version, scheme, role, pki, provider, caplog):
    root = pki[scheme]["root"]
    token = Token(pki[scheme][role])
    identities = {name: pki[scheme][name] for name in ("client", "server")}
    identities[role] = token.bundle()
    server = parameters(host, version, server=True, identities=[identities["server"]], roots=[root])
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        pre = parameters(host, version, server=False, port=port, identities=[identities["client"]], roots=[root])
        for error in (RuntimeError("internal provider details"), asyncio.CancelledError()):
            token.error = error
            await rejected(stack, pre, listener)
        assert len(token.calls) == 2
        token.error = None
        conn, peer = await exchange(stack, pre, listener)
        assert observed(conn) == pki[scheme]["server_der"]
        assert observed(peer) == pki[scheme]["client_der"]
        report = repr((token.bundle(), listener.get_properties(), pre.get_monitoring_snapshot(), caplog.text))
        assert "internal provider details" not in report and "sensitive-device-handle" not in report


@pytest.mark.asyncio
@HOSTS
@STACKS
@SCHEMES
async def test_rotation_disables_old_tickets_and_new_resumption(host, version, scheme, pki, provider):
    root = pki[scheme]["root"]
    server = parameters(host, version, server=True, identities=[pki[scheme]["server"]])
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        pre = parameters(host, version, server=False, port=port, roots=[root])
        first, _ = await exchange(stack, pre, listener)
        assert not resumed(first)
        await wait_ticket(pre, version)
        second, _ = await exchange(stack, pre, listener)
        assert resumed(second)
        await wait_ticket(pre, version)

    server.local_endpoint.with_port(port)
    # A shared ConnectionContext can still hold tickets for the PEM listener.
    # Switching providers must neither consume them nor issue replacements.
    old_tickets = tuple(server.connection_context._quic_server_session_tickets)
    assert bool(old_tickets) == (version == "quic")
    for role in ("server", "rotated"):
        token = Token(pki[scheme][role])
        server.security_parameters.set_identities(token.bundle())
        async with AsyncExitStack() as stack:
            listener, bound = await listen(stack, server)
            assert bound == port
            for _ in range(2):
                conn, peer = await exchange(stack, pre, listener)
                assert observed(conn) == pki[scheme][role + "_der"]
                assert not resumed(conn) and not resumed(peer)
            assert len(token.calls) == 2
            assert tuple(listener.connection_context._quic_server_session_tickets) == old_tickets


@pytest.mark.asyncio
@HOSTS
@STACKS
async def test_client_rotation_invalid_signature_and_existing_connection(host, version, pki, provider):
    roots = [pki[RSA]["root"], pki[EC]["root"]]
    server = parameters(host, version, server=True, identities=[pki[RSA]["server"]], roots=roots)
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        rsa = Token(pki[RSA]["client"])
        ec_key = Token(pki[EC]["client"])
        pre = parameters(host, version, server=False, port=port, roots=roots, identities=[rsa.bundle()])
        if version == "quic":
            pre.set_property("_pytaps.quicReuseAssociation", True)
        first, old = await exchange(stack, pre, listener)
        # A signature with the right algorithm but the wrong key must fail locally.
        wrong = Token(pki[EC]["server"])
        pre.security_parameters.set_identities(taps.CertificateBundle(ec_key.cert, signer=wrong))
        await rejected(stack, pre, listener)
        assert len(wrong.calls) == 1
        pre.security_parameters.set_identities(ec_key.cert)
        pre.security_parameters.add_private_key_callback_handle(ec_key)
        second, new = await exchange(stack, pre, listener)
        assert not resumed(second)
        assert observed(new) == pki[EC]["client_der"]
        assert observed(old) == pki[RSA]["client_der"]
        assert len(rsa.calls) == len(ec_key.calls) == 1
        await first.send(b"old")
        assert (await old.receive(3, 3, timeout=3)).data == b"old"
        assert pre.security_parameters.get_configuration()["privateKeyCallbackHandle"] == "[redacted]"


@pytest.mark.asyncio
@HOSTS
@STACKS
@SCHEMES
async def test_cancel_before_peer_challenge(host, version, scheme, pki, provider):
    loop = asyncio.get_running_loop()
    quic = version == "quic"
    token = Token(pki[scheme]["client"])
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM if quic else socket.SOCK_STREAM) as server:
        server.setblocking(False)
        server.bind((host, 0))
        if not quic:
            server.listen()
        pre = parameters(host, version, server=False, port=server.getsockname()[1],
                         roots=[pki[scheme]["root"]], identities=[token.bundle()])
        opening = asyncio.create_task(pre.initiate_with_send(b"not early", timeout=5))
        async with AsyncExitStack() as stack:
            try:
                if quic:
                    peer = server
                else:
                    peer, _ = await asyncio.wait_for(loop.sock_accept(server), 3)
                    stack.enter_context(peer)
                assert await asyncio.wait_for(loop.sock_recv(peer, 4096), 3)
            finally:
                opening.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await opening
            if not quic:
                assert await asyncio.wait_for(loop.sock_recv(peer, 4096), 3) == b""
            assert not token.calls
            assert pre.connection_context.connection_counts["active"] == 0
            assert not pre.connection_context.get_quic_session_cache_snapshot()["clientTickets"]
            assert not pre.connection_context._tls_client_sessions._entries


@pytest.mark.asyncio
@HOSTS
@STACKS
async def test_two_external_server_keys_and_peer_selection(host, version, pki, provider):
    keys = [Token(pki[name]["server"]) for name in (RSA, EC)]
    server = parameters(host, version, server=True, identities=[key.bundle() for key in keys])
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        for scheme in (RSA, EC):
            pre = parameters(host, version, server=False, port=port, scheme=scheme, roots=[pki[scheme]["root"]])
            conn, _ = await exchange(stack, pre, listener)
            assert observed(conn) == pki[scheme]["server_der"]
        assert [len(key.calls) for key in keys] == [1, 1]


@pytest.mark.asyncio
@HOSTS
@pytest.mark.parametrize("version", ["TLS1.2", "TLS1.3"])
@SCHEMES
async def test_external_client_selection_respects_requested_ca(host, version, scheme, pki, provider):
    server_key = Token(pki[RSA]["server"])
    server = parameters(host, version, server=True, identities=[server_key.bundle()], roots=[pki[scheme]["root"]])
    matching = Token(pki[scheme]["client"])
    other = Token(pki[EC if scheme == RSA else RSA]["client"])
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        pre = parameters(host, version, server=False, port=port, identities=[other.bundle()],
                         roots=[pki[RSA]["root"]])
        await rejected(stack, pre, listener)
        pre.security_parameters.add_identity(matching.bundle())
        _, peer = await exchange(stack, pre, listener)
        assert observed(peer) == pki[scheme]["client_der"]
        assert len(matching.calls) == 1
        assert not other.calls


@pytest.mark.asyncio
@HOSTS
@STACKS
async def test_invalid_server_identity_never_authorizes_client_signing(host, version, pki, provider):
    server = parameters(host, version, server=True, identities=[pki[RSA]["server"]], roots=[pki[EC]["root"]])
    token = Token(pki[EC]["client"])
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server)
        for name, anchor in (("elsewhere.test", RSA), ("localhost", EC)):
            pre = parameters(host, version, server=False, port=port, roots=[pki[anchor]["root"]],
                             identities=[token.bundle()])
            pre.security_parameters.with_server_name(name)
            with pytest.raises((ssl.SSLError, ConnectionError)):
                await pre.initiate_with_send(b"never", timeout=4)
            assert not token.calls
            assert not listener._accepted_connections


@pytest.mark.asyncio
async def test_explicit_signer_cannot_fall_back_to_pem_or_plaintext(pki, monkeypatch):
    tls = pytest.importorskip("pytaps.tls_external", exc_type=ImportError)
    token = Token(pki[RSA]["server"])
    with pytest.raises(ValueError):
        taps.CertificateBundle(token.cert, pki[RSA]["server"].private_key, signer=token)
    params = taps.SecurityParameters.opportunistic().add_identity(
        taps.CertificateBundle(pki[RSA]["server_pem"], signer=token))
    with pytest.raises(ValueError, match="certificate-only"):
        taps.Preconnection(security_parameters=params)
    params.set_identities(token.bundle())
    assert params.eligible_protocols(quic_available=False) == {"tls-tcp"}
    monkeypatch.setattr(tls, "available", lambda params: False)
    assert params.eligible_protocols(quic_available=False) == set()
    assert params.eligible_protocols(quic_available=True) == {"quic"}
    params.set_identities(taps.CertificateBundle(token.cert, signer=token, protocols="tls-tcp"))
    assert params.eligible_protocols(quic_available=True) == set()
    assert not token.calls


def test_signer_and_separate_key_never_override_each_other(pki):
    token = Token(pki[RSA]["server"])
    params = taps.SecurityParameters().add_identity(token.bundle())
    params.add_private_key(pki[RSA]["server"].private_key)
    for protocol in ("tls-tcp", "quic"):
        with pytest.raises(ValueError, match="separate private key"):
            params.bundles_for(protocol)
    assert not token.calls


def test_invalid_signer_return_is_rejected_without_logging_secrets(pki):
    from pytaps.signing import SigningKey, public_chain

    async def invalid(scheme, digest):
        raise AssertionError("A coroutine should not be run")

    leaf = public_chain(pki[RSA]["server"])[0]
    for callback in (invalid, lambda *_: None, lambda *_: b"bad", lambda *_: "secret"):
        key = SigningKey(leaf, callback)
        with pytest.raises(ssl.SSLError, match="External certificate signing failed") as error:
            key.sign_digest(RSA, bytes(32))
        assert error.value.__context__ is None
