"""Provider-independent contract for synchronous, external TLS signatures."""
import asyncio
import inspect
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils


_HASHES = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
_EC = {"secp256r1": "sha256", "secp384r1": "sha384", "secp521r1": "sha512"}


def public_chain(bundle):
    data = Path(bundle.certificate).read_bytes()
    if b"PRIVATE KEY-----" in data:
        raise ValueError("An external signer requires a certificate-only PEM file")
    return x509.load_pem_x509_certificates(data)


class SigningKey:
    def __init__(self, leaf, signer):
        self._sign = signer
        self.public = leaf.public_key()
        if isinstance(self.public, rsa.RSAPublicKey) and self.public.key_size >= 2048:
            self.schemes = tuple("rsa_pss_rsae_" + name for name in _HASHES)
        elif isinstance(self.public, ec.EllipticCurvePublicKey) and self.public.curve.name in _EC:
            curve = self.public.curve.name
            self.schemes = (f"ecdsa_{curve}_{_EC[curve]}",)
        else:
            raise ValueError("External signing requires RSA (2048+ bits) or a supported NIST EC key")

    def sign_digest(self, scheme, digest):
        # Never pass provider exceptions, handles or unverified bytes to TLS.
        if scheme not in self.schemes:
            raise ssl.SSLError("Unsupported external signing scheme")
        algorithm = _HASHES[scheme.rsplit("_", 1)[1]]()
        if len(digest) != algorithm.digest_size:
            raise ssl.SSLError("Invalid external signing digest size")
        try:
            signature = self._sign(scheme, digest)
            if inspect.iscoroutine(signature):
                signature.close()
            if not isinstance(signature, bytes):
                raise TypeError("Expected synchronous signature bytes")
            prehashed = utils.Prehashed(algorithm)
            if isinstance(self.public, rsa.RSAPublicKey):
                pss = padding.PSS(mgf=padding.MGF1(algorithm), salt_length=algorithm.digest_size)
                self.public.verify(signature, digest, pss, prehashed)
            else:
                self.public.verify(signature, digest, ec.ECDSA(prehashed))
            return signature
        except (Exception, asyncio.CancelledError):
            pass
        raise ssl.SSLError("External certificate signing failed")

    def sign(self, data, method, algorithm=None):
        """aioquic supplies the CertificateVerify input, not a precomputed digest."""
        from aioquic import tls

        if isinstance(method, ec.ECDSA) and isinstance(self.public, ec.EllipticCurvePublicKey):
            algorithm = method.algorithm
            scheme = f"ecdsa_{self.public.curve.name}_{algorithm.name}"
        elif isinstance(method, padding.PSS) and algorithm is not None:
            scheme = "rsa_pss_rsae_" + algorithm.name
        else:
            raise tls.AlertHandshakeFailure("Unsupported external signing scheme")
        digest = hashes.Hash(algorithm)
        digest.update(data)
        try:
            return self.sign_digest(scheme, digest.finalize())
        except ssl.SSLError:
            raise tls.AlertHandshakeFailure("External certificate signing failed") from None
