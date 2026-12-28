"""Local certificate bundles shared by TLS/TCP and QUIC."""
import os
import ssl
from dataclasses import dataclass, field
from pathlib import Path


_STACKS = ("tls-tcp", "quic")


@dataclass(frozen=True)
class CertificateBundle:
    """PEM chain (leaf first), optionally with a separate PEM key."""

    certificate: str
    private_key: str | None = field(default=None, repr=False)
    protocols: tuple[str, ...] = _STACKS

    def __post_init__(self):
        for name in ("certificate", "private_key"):
            path = getattr(self, name)
            if name == "private_key" and path is None:
                continue
            path = os.fsdecode(path)
            if not path or "\x00" in path or "-----BEGIN " in path:
                raise ValueError("Certificate bundles require file paths")
            object.__setattr__(self, name, path)
        protocols = (self.protocols,) if isinstance(self.protocols, str) else tuple(self.protocols)
        if not protocols or not set(protocols).issubset(_STACKS):
            raise ValueError("Certificate bundle protocols must be tls-tcp or quic")
        object.__setattr__(self, "protocols", tuple(dict.fromkeys(protocols)))


def bundles(values):
    if not isinstance(values, (tuple, list)):
        values = (values,)
    if not values:
        raise ValueError("Expected at least one certificate bundle")
    return tuple(value if isinstance(value, CertificateBundle) else CertificateBundle(value) for value in values)


def check_tls_slots(identities):
    if len(identities) < 2:
        return
    try:
        from cryptography import x509
    except ImportError as exc:
        raise ImportError("Multiple TLS identities require the tls-policy extra") from exc

    # OpenSSL keeps separate chains per key type. Loading another key of
    # the same type would silently replace the first identity.
    seen = set()
    for identity in identities:
        cert = x509.load_pem_x509_certificates(Path(identity.certificate).read_bytes())[0]
        kind = cert.public_key_algorithm_oid
        if kind in seen:
            raise ValueError("Ambiguous TLS/TCP certificate bundles for the same key type")
        seen.add(kind)


def load_key(identity, challenge):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    pem = Path(identity.private_key or identity.certificate).read_bytes()
    try:
        return load_pem_private_key(pem, password=None)
    except TypeError:
        if not challenge:
            raise ssl.SSLError("An encrypted identity requires an identity challenge callback") from None
    password = challenge()
    return load_pem_private_key(pem, password=password.encode() if isinstance(password, str) else password)
