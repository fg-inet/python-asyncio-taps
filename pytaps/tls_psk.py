"""External PSKs (RFC 9622 section 6.3.7), distinct from resumption PSKs."""
import ssl
from dataclasses import dataclass, field
from functools import cache


TLS12 = ssl.TLSVersion.TLSv1_2
TLS13 = ssl.TLSVersion.TLSv1_3
# Use ephemeral key exchange, not certificate-authenticated RSA-PSK or
# static PSK suites. Python's TLS 1.3 PSK callback uses SHA-256.
TLS12_SUITE = "ECDHE-PSK-CHACHA20-POLY1305"
TLS13_SUITES = ("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256")


@dataclass(frozen=True, slots=True, eq=False)
class Credential:
    key: bytes = field(repr=False)
    identity: str = field(repr=False)

    def __post_init__(self):
        if not isinstance(self.key, bytes) or not 16 <= len(self.key) <= 256:
            raise ValueError("preSharedKey requires 16 to 256 bytes of key material")
        if not isinstance(self.identity, str) or not self.identity or "\x00" in self.identity:
            raise ValueError("preSharedKey requires a nonempty identity without NUL")
        try:
            length = len(self.identity.encode("utf-8"))
        except UnicodeError:
            raise ValueError("Invalid preSharedKey identity") from None
        if length > 256:
            raise ValueError("preSharedKey identity exceeds 256 UTF-8 bytes")


def available():
    return (getattr(ssl, "HAS_PSK", False)
            and hasattr(ssl.SSLContext, "set_psk_client_callback")
            and hasattr(ssl.SSLContext, "set_psk_server_callback"))


@cache
def _enabled(version):
    # Cache provider capabilities only, never credentials or SSL contexts.
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if version == TLS12:
        if not ssl.HAS_TLSv1_2:
            return ()
        try:
            probe.set_ciphers(TLS12_SUITE)
        except ssl.SSLError:
            return ()
        return (TLS12_SUITE,)
    if version == TLS13 and ssl.HAS_TLSv1_3:
        return tuple(c["name"] for c in probe.get_ciphers() if c["name"] in TLS13_SUITES)
    return ()


def policy(params):
    """Return a single protocol version and enforceable suites, or None."""
    if not available() or not isinstance(params.pre_shared_key, Credential):
        return None
    # Never silently ignore a certificate policy or switch TLS providers.
    if (params.mode == "disabled" or params.identity or params.public_key or params.private_key
            or params.trustedCA or params.pinned_server_certificates or any(params.algorithm_policy)
            or params.identity_challenge_callback is not None or params.trust_verification_callback is not None):
        return None
    versions = params.tls_versions() or {TLS13}
    if len(versions) != 1:
        return None  # Do not offer the same key across versions.
    version, = versions
    enabled = _enabled(version)
    allowed = tuple(name for name in params.cipher_suites or enabled if name in enabled)
    if not allowed or (version == TLS13 and set(enabled) != set(allowed)
                       and not hasattr(ssl.SSLContext, "set_ciphersuites")):
        return None
    return version, allowed


def build_context(params, is_listener, protocols):
    version, suites = policy(params)
    credential = params.pre_shared_key
    # No certificate, trust store, session offer or early application data.
    # Even a normally trusted certificate is not an alternative to this PSK.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if is_listener else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = version
    ctx.options |= ssl.OP_NO_TICKET | getattr(ssl, "OP_NO_RENEGOTIATION", 0)
    if version == TLS12:
        ctx.set_ciphers(":".join(suites))
    elif hasattr(ctx, "set_ciphersuites"):
        ctx.set_ciphersuites(":".join(suites))
    if protocols:
        ctx.set_alpn_protocols(protocols)
    if is_listener:
        ctx.num_tickets = 0
        ctx.set_psk_server_callback(lambda identity: credential.key if identity == credential.identity else b"")
    else:
        ctx.set_psk_client_callback(lambda hint: (credential.identity, credential.key))
    return ctx


def authenticated(obj, params):
    """Check the negotiated authentication, not merely that a callback ran."""
    selected = policy(params)
    if not selected or obj is None or obj.getpeercert(binary_form=True) is not None:
        return False
    version, suites = selected
    if not obj.cipher() or obj.cipher()[0] not in suites:
        return False
    if version == TLS13:
        # OpenSSL reports external TLS 1.3 PSKs as reused sessions, even
        # on first contact. The context above never issues or offers tickets.
        return obj.version() == "TLSv1.3" and obj.session_reused
    return obj.version() == "TLSv1.2" and not obj.session_reused
