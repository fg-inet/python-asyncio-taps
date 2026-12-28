"""Certificate selection and client authentication for aioquic handshakes."""
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

from .certificates import load_key
from .signing import SigningKey, public_chain


def supported(params, *, is_client):
    """Do not offer a QUIC candidate that cannot enforce this policy."""
    bundles = params.bundles_for("quic")
    multiple = len(bundles) > 1
    external = any(b.signer is not None for b in bundles)
    mutual = not is_client and params.require_peer_authentication and params.trustedCA
    if not multiple and not mutual and not external:
        return True
    try:
        from aioquic import tls
        from aioquic.quic.connection import QuicConnection
    except ImportError:
        return False
    if not (hasattr(QuicConnection, "_initialize") and hasattr(QuicConnection, "configuration")):
        return False
    if mutual and not (hasattr(tls.Context, "_server_expect_finished")
                       and hasattr(tls.Context, "_server_handle_certificate_verify")
                       and hasattr(tls.Context(is_client=False), "_request_client_certificate")):
        return False
    if (multiple or external) and not hasattr(tls.Context, "_signature_algorithms_for_private_key"):
        return False
    if not multiple:
        return True
    if is_client:
        return hasattr(tls.Context, "_client_handle_certificate_request")
    return (hasattr(tls.Context, "_server_handle_hello") and hasattr(tls, "pull_client_hello")
            and all(hasattr(tls.Buffer, name) for name in ("seek", "tell")))


def _read_chain(path):
    return x509.load_pem_x509_certificates(Path(path).read_bytes())


def _load_bundle(bundle, challenge):
    if bundle.signer is not None:
        leaf, *chain = public_chain(bundle)
        return leaf, chain, SigningKey(leaf, bundle.signer)
    leaf, *chain = _read_chain(bundle.certificate)
    try:
        key = load_key(bundle, challenge)
    except (TypeError, ValueError) as error:
        raise ssl.SSLError("Could not load QUIC identity") from error
    if key.public_key() != leaf.public_key():
        raise ssl.SSLError("QUIC certificate and private key do not match")
    return leaf, chain, key


def configure(configuration, params, is_client):
    if not supported(params, is_client=is_client):
        raise ValueError("QUIC provider cannot enforce the requested certificate policy")
    identities = tuple(_load_bundle(bundle, params.identity_challenge_callback)
                       for bundle in params.bundles_for("quic"))
    if len({leaf.public_key_algorithm_oid for leaf, _, _ in identities}) != len(identities):
        raise ValueError("Ambiguous QUIC certificate bundles for the same key type")
    if identities:
        configuration.certificate, configuration.certificate_chain, configuration.private_key = identities[0]
    configuration._pytaps_identities = identities
    configuration._pytaps_external = any(isinstance(key, SigningKey) for _, _, key in identities)
    configuration._pytaps_client_trust = None
    anchors = params.trustedCA or params.pinned_server_certificates
    if anchors:
        # load_verify_locations replaces earlier inputs. Pass one deduplicated
        # PEM set, never the private key in a combined identity file.
        roots = {cert.public_bytes(Encoding.PEM): cert for path in anchors for cert in _read_chain(path)}
        configuration.load_verify_locations(cadata=b"".join(roots))
        if not is_client and params.require_peer_authentication and params.trustedCA:
            configuration._pytaps_client_trust = Store(list(roots.values()))
            configuration._pytaps_check_client = params.run_trust_verification


def ticket_scope(configuration):
    # Bind tickets to the contents actually loaded, not paths which can
    # be replaced while another listener is still draining.
    return tuple(tuple(cert.fingerprint(hashes.SHA256()) for cert in (leaf, *chain))
                 for leaf, chain, _ in configuration._pytaps_identities)


def _select(context, identities, offered):
    from aioquic import tls

    for leaf, chain, key in identities:
        context.certificate_private_key = key
        # Includes the local signature allowlist installed by handshake_policy.
        if any(scheme in (offered or ()) for scheme in context._signature_algorithms_for_private_key()):
            context.certificate = leaf
            context.certificate_chain = chain
            return
    raise tls.AlertHandshakeFailure("No compatible certificate bundle")


def install(context, configuration):
    """Only modify the TLS context of this association, never the shared configuration."""
    from aioquic import tls

    identities = configuration._pytaps_identities
    if configuration._pytaps_external:
        for_key = context._signature_algorithms_for_private_key

        def schemes():
            key = context.certificate_private_key
            if not isinstance(key, SigningKey):
                return for_key()
            return [s for s in context._signature_algorithms if getattr(s, "name", "").lower() in key.schemes]

        context._signature_algorithms_for_private_key = schemes
    if len(identities) > 1:
        if configuration.is_client:
            on_request = context._client_handle_certificate_request

            def client_request(buf):
                on_request(buf)
                _select(context, identities, context._certificate_request.signature_algorithms)

            context._client_handle_certificate_request = client_request
        else:
            on_hello = context._server_handle_hello

            def server_hello(buf, *args, **kwargs):
                position = buf.tell()
                try:
                    hello = tls.pull_client_hello(buf)
                finally:
                    buf.seek(position)
                _select(context, identities, hello.signature_algorithms)
                return on_hello(buf, *args, **kwargs)

            context._server_handle_hello = server_hello

    store = configuration._pytaps_client_trust
    if store is not None:
        context._request_client_certificate = True
        expect_finished = context._server_expect_finished

        def verify_client():
            # aioquic verifies CertificateVerify but also permits an empty
            # Certificate. Require a trusted client chain before Finished.
            leaf = context._peer_certificate
            if leaf is None:
                raise tls.AlertBadCertificate("Client certificate required")
            chain = context._peer_certificate_chain
            try:
                verifier = PolicyBuilder().store(store).build_client_verifier()
                verifier.verify(leaf, chain)
                configuration._pytaps_check_client([leaf, *chain])
            except (VerificationError, ValueError, ssl.SSLError) as exc:
                raise tls.AlertBadCertificate("Client certificate rejected") from exc
            expect_finished()

        context._server_expect_finished = verify_client
