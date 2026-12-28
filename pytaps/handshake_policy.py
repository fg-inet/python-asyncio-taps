"""RFC 9622 section 6.3.5: exact names, not OpenSSL configuration strings."""

import ssl
from functools import lru_cache


GROUPS = ("x25519", "secp256r1", "secp384r1", "secp521r1", "x448", "x25519mlkem768")
SIGNATURES = (
    "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512",
    "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
    "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512",
    "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512", "ed25519", "ed448",
)


def allowlist(values, names, prop):
    if values is None:
        return None
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (tuple, list)) or not values:
        raise ValueError(f"{prop} requires a nonempty list of names")
    result = []
    for value in values:
        if not isinstance(value, str) or value.lower() not in names:
            raise ValueError(f"Unsupported {prop}: {value!r}")
        if value.lower() not in result:
            result.append(value.lower())
    return tuple(result)


def tls13_signatures(names):
    # PKCS#1 v1.5 is never a TLS 1.3 CertificateVerify signature.
    return tuple(name for name in names if not name.startswith("rsa_pkcs1_"))


@lru_cache(maxsize=64)
def quic_policy(groups, signatures):
    """Intersect the allowlists with this aioquic provider's capabilities."""
    try:
        from aioquic import tls
        from aioquic.quic.connection import QuicConnection
    except ImportError:
        return None
    if not (hasattr(QuicConnection, "_initialize") and hasattr(QuicConnection, "configuration")
            and hasattr(tls.Context, "_signature_algorithms_for_private_key")
            and (not groups or hasattr(tls.Context, "_server_send_hello_retry_request"))):
        return None
    context = tls.Context(is_client=True)
    supported = {g.name.lower(): g for g in getattr(context, "_supported_groups", ()) if hasattr(g, "name")}
    schemes = {s.name.lower(): s for s in getattr(context, "_signature_algorithms", ()) if hasattr(s, "name")}
    selected = tuple(supported[g] for g in groups or () if g in supported)
    signing = tuple(schemes[s] for s in tls13_signatures(signatures or ()) if s in schemes)
    if (groups and not selected) or (signatures and not signing):
        return None
    return selected, signing


def configure_quic(quic, policy, *, certificates=False):
    """Install restrictions on this association before either hello is processed."""
    initialize = quic._initialize
    groups, signatures = policy or ((), ())

    def initialize_tls(*args, **kwargs):
        initialize(*args, **kwargs)
        context = quic.tls
        if groups:
            context._supported_groups = list(groups)
        if signatures:
            context._signature_algorithms = list(signatures)
            # aioquic chooses local signatures from the certificate key,
            # independently of the list advertised for peer signatures.
            for_key = context._signature_algorithms_for_private_key

            def allowed_for_key():
                usable = for_key()
                return [scheme for scheme in signatures if scheme in usable]

            context._signature_algorithms_for_private_key = allowed_for_key
        if certificates:
            from .quic_certificates import install
            install(context, quic.configuration)

    quic._initialize = initialize_tls


def tcp_provider_applied(params, transport):
    if params.uses_external_signer("tls-tcp"):
        from .tls_external import ExternalTLSObject as expected
    elif any(params.algorithm_policy):
        from .tls_policy import PolicyTLSObject as expected
    else:
        return True
    return isinstance(transport.get_extra_info("ssl_object"), expected)


def tcp_versions(params):
    """Intersect versions, ciphers and key types before racing a TLS socket."""
    try:
        from .tls_policy import available
    except ImportError:
        return set()
    if not available(*params.algorithm_policy):
        return set()
    versions = params.tls_versions() or {ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3}
    groups, signatures = params.algorithm_policy
    if signatures and not tls13_signatures(signatures):
        versions.discard(ssl.TLSVersion.TLSv1_3)
    if groups == ("x25519mlkem768",):
        versions.discard(ssl.TLSVersion.TLSv1_2)
    if params.cipher_suites is not None:
        policy = params.tcp_cipher_policy()
        versions.intersection_update(policy)
        if not any(tls12_cipher(s, groups, signatures) for s in policy.get(ssl.TLSVersion.TLSv1_2, ())):
            versions.discard(ssl.TLSVersion.TLSv1_2)
    return versions


def tls12_cipher(name, groups, signatures):
    if groups and not name.startswith("ECDHE-"):
        return False
    if not signatures:
        return True
    return any(("-RSA-" in name) == s.startswith("rsa_") for s in signatures)
