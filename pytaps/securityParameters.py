import hashlib
import math
import inspect
import os
import re
import ssl
from functools import cache

from . import handshake_policy, tls_psk
from .certificates import CertificateBundle, SignerHandle, bundles
from .utility import setup_logger

logger = setup_logger(__name__, "magenta")

_PEM_CERTIFICATE_PATTERN = re.compile(
    br"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)

_QUIC_SUITES = frozenset({
    "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
})


@cache
def _default_cipher_names():
    suites = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).get_ciphers()
    return {v: frozenset(s["name"] for s in suites if s["protocol"] == v)
            for v in ("TLSv1.2", "TLSv1.3")}


def _certificate_bytes(value):
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    if isinstance(value, str):
        if "-----BEGIN CERTIFICATE-----" not in value:
            try:
                is_file = os.path.isfile(value)
            except OSError:
                is_file = False
            if is_file:
                with open(value, "rb") as certificate_file:
                    return certificate_file.read()
        return value.encode("ascii")
    if isinstance(value, bytes):
        return value
    return None


def _certificate_to_der(value):
    raw = _certificate_bytes(value)
    if raw is not None:
        blocks = _PEM_CERTIFICATE_PATTERN.findall(raw)
        if blocks:
            return [
                ssl.PEM_cert_to_DER_cert(block.decode("ascii"))
                for block in blocks
            ]
        return [raw]

    public_bytes = getattr(value, "public_bytes", None)
    if not callable(public_bytes):
        raise TypeError(f"Unsupported certificate object: {type(value).__name__}")

    try:
        import _ssl

        return [public_bytes(_ssl.ENCODING_DER)]
    except (ImportError, TypeError, ValueError):
        try:
            from cryptography.hazmat.primitives.serialization import Encoding

            return [public_bytes(Encoding.DER)]
        except (ImportError, TypeError, ValueError) as exc:
            raise TypeError(
                f"Unsupported certificate object: {type(value).__name__}"
            ) from exc


def _flatten_certificates(value):
    if isinstance(value, (list, tuple)):
        certificates = []
        for certificate in value:
            certificates.extend(_flatten_certificates(certificate))
        return certificates
    return _certificate_to_der(value)


class SecurityParameters:
    """ Class to handle the TAPS security parameters.

    """

    def __init__(self, *, mode="required"):
        if mode not in {"required", "disabled", "opportunistic"}:
            raise ValueError(f"Unknown security mode: {mode}")
        self._mode = mode
        self._identities = ()
        self.trustedCA = []
        self.allowed_security_protocols = []
        self.pinned_server_certificates = []
        self.security_algorithms = []
        self.supported_groups = None
        self.signature_algorithms = None
        self.pre_shared_key = None
        self.private_key = None
        self.private_key_callback_handle = None
        self.public_key = None
        self.alpn_protocols = []
        self.server_name = None
        self.require_peer_authentication = mode == "required"
        self.cipher_suites = None
        self.session_cache_capacity = None
        self.session_cache_lifetime = None
        self.trust_verification_callback = None
        self.identity_challenge_callback = None

    @property
    def mode(self):
        return self._mode

    @classmethod
    def disabled(cls):
        return cls(mode="disabled")

    @classmethod
    def opportunistic(cls):
        return cls(mode="opportunistic")

    def tls_versions(self):
        supported = {"tls12": ssl.TLSVersion.TLSv1_2, "tls13": ssl.TLSVersion.TLSv1_3}
        versions = set()
        for value in self.allowed_security_protocols:
            key = str(value).lower().replace(".", "").replace("_", "")
            if key not in supported:
                raise ValueError(f"Unsupported allowed security protocol: {value!r}")
            versions.add(supported[key])
        return versions

    def eligible_protocols(self, *, quic_available):
        versions = self.tls_versions()
        if self.unsupported_handshake_parameters():
            return set()
        if self.pre_shared_key is not None:
            return {"tls-tcp"}
        if self.mode == "disabled":
            if self.has_signer:
                raise ValueError("Disabled security cannot use an external signer")
            if versions:
                raise ValueError("Disabled security cannot enforce allowed TLS versions")
            if self.cipher_suites is not None:
                raise ValueError("Disabled security cannot enforce ciphersuites")
            if any(self.algorithm_policy):
                raise ValueError("Disabled security cannot enforce groups or signature algorithms")
            return {"tcp", "udp"}
        protocols = {"tls-tcp"} if self.cipher_suites is None or self.tcp_cipher_policy() else set()
        restricted = any(self.algorithm_policy)
        if self.uses_external_signer("tls-tcp"):
            try:
                from .tls_external import available
                supported = available(self)
            except (ImportError, OSError):
                supported = False
            if not supported:
                protocols.discard("tls-tcp")
        elif restricted and not handshake_policy.tcp_versions(self):
            protocols.discard("tls-tcp")
        if (quic_available and (not versions or ssl.TLSVersion.TLSv1_3 in versions)
                and (self.cipher_suites is None or self.quic_cipher_names())
                and (not restricted or handshake_policy.quic_policy(*self.algorithm_policy) is not None)):
            protocols.add("quic")
        if self._identities:
            protocols = {protocol for protocol in protocols if self.bundles_for(protocol)}
        if (self.mode == "opportunistic" and not versions and self.cipher_suites is None and not restricted
                and not (self._identities or self.public_key)
                and not self.require_peer_authentication and not self.pinned_server_certificates
                and self.trust_verification_callback is None):
            protocols.update(("tcp", "udp"))
        return protocols

    def unsupported_handshake_parameters(self):
        return [name for name, supplied in (
            ("securityAlgorithms", bool(self.security_algorithms)),
            ("preSharedKey", self.pre_shared_key is not None and tls_psk.policy(self) is None),
            ("privateKeyCallbackHandle", self.private_key_callback_handle is not None and
             (not callable(self.private_key_callback_handle) or not (self._identities or self.public_key))),
        ) if supplied]

    @property
    def identity(self):
        paths = tuple(bundle.certificate for bundle in self._identities)
        return paths[0] if len(paths) == 1 else paths or None

    @identity.setter
    def identity(self, value):
        self._identities = () if value is None else bundles(value)

    def add_identity(self, identity):
        """Append one or more combined PEM paths or CertificateBundle objects."""
        self._identities += bundles(identity)
        return self

    def set_identities(self, identities):
        """Replace the entire identity set for subsequent establishment actions."""
        self.identity = identities
        return self

    @property
    def has_signer(self):
        return callable(self.private_key_callback_handle) or any(b.signer is not None for b in self._identities)

    def uses_external_signer(self, protocol):
        return self.has_signer and any(b.signer is not None for b in self.bundles_for(protocol))

    def bundles_for(self, protocol):
        if callable(self.private_key_callback_handle):
            if len(self._identities) > 1 or self.private_key is not None:
                raise ValueError("Bind the external signer to a single certificate bundle")
            bundle = self._identities[0] if self._identities else CertificateBundle(self.public_key)
            if bundle.private_key is not None or bundle.signer is not None:
                raise ValueError("A certificate bundle cannot have two key providers")
            if protocol not in bundle.protocols:
                return ()
            return (CertificateBundle(bundle.certificate, protocols=bundle.protocols,
                                      signer=self.private_key_callback_handle),)
        if not self._identities:
            return (CertificateBundle(self.public_key, self.private_key),) if self.public_key else ()
        if self.private_key is not None:
            if self.has_signer or len(self._identities) != 1 or self._identities[0].private_key is not None:
                raise ValueError("Specify a separate private key on each certificate bundle")
            bundle, = self._identities
            if protocol not in bundle.protocols:
                return ()
            return (CertificateBundle(bundle.certificate, self.private_key, bundle.protocols),)
        return tuple(bundle for bundle in self._identities if protocol in bundle.protocols)

    def add_trust_ca(self, cert):
        """ Adds a certificate to be trusted.

        Args:
            cert (string, required):  Certificate to be trusted.
        """
        self.trustedCA.append(cert)
        logger.info("Trusting certificate: " + str(cert))

    def add_allowed_security_protocol(self, protocol):
        self.allowed_security_protocols.append(protocol)
        logger.info("Allowing security protocol: " + str(protocol))

    def set_allowed_security_protocols(self, protocols):
        self.allowed_security_protocols = list(protocols)
        logger.info("Setting allowed security protocols: " + str(self.allowed_security_protocols))

    def add_pinned_server_certificate(self, certificate_chain):
        self.pinned_server_certificates.append(certificate_chain)
        logger.info("Configured pinned server certificate chain.")

    def set_pinned_server_certificates(self, certificate_chains):
        self.pinned_server_certificates = list(certificate_chains)
        logger.info("Configured pinned server certificate chains.")

    def add_security_algorithm(self, algorithm):
        self.security_algorithms.append(algorithm)
        logger.info("Allowing security algorithm: " + str(algorithm))

    def set_security_algorithms(self, algorithms):
        self.security_algorithms = list(algorithms)
        logger.info("Setting security algorithms: " + str(self.security_algorithms))

    @property
    def algorithm_policy(self):
        return self.supported_groups, self.signature_algorithms

    @staticmethod
    def supported_group_names():
        return handshake_policy.GROUPS

    @staticmethod
    def supported_signature_algorithms():
        return handshake_policy.SIGNATURES

    @property
    def supported_groups(self):
        return self._supported_groups

    @supported_groups.setter
    def supported_groups(self, groups):
        self._supported_groups = handshake_policy.allowlist(groups, handshake_policy.GROUPS, "supportedGroup")

    def set_supported_groups(self, groups):
        self.supported_groups = groups
        return self

    @property
    def signature_algorithms(self):
        return self._signature_algorithms

    @signature_algorithms.setter
    def signature_algorithms(self, signatures):
        self._signature_algorithms = handshake_policy.allowlist(
            signatures, handshake_policy.SIGNATURES, "signatureAlgorithm"
        )

    def set_signature_algorithms(self, signatures):
        self.signature_algorithms = signatures
        return self

    def set_pre_shared_key(self, key, identity=None):
        """Replace an external key and its peer-visible identity, or clear both with None."""
        if key is None and identity is None:
            self.pre_shared_key = None
        else:
            self.pre_shared_key = tls_psk.Credential(key, identity)
        return self

    def add_pre_shared_key(self, pre_shared_key, identity=None):
        if identity is None:
            # The old YANG input has no PSK identity. Keep it ineligible
            # without retaining its secret or treating it as no restriction.
            self.pre_shared_key = "[missing identity]"
            return self
        return self.set_pre_shared_key(pre_shared_key, identity)

    def add_private_key(self, private_key):
        self.private_key = private_key
        logger.info("Configured private key path.")

    def add_private_key_callback_handle(self, handle):
        self.private_key_callback_handle = SignerHandle(handle) if callable(handle) else handle
        logger.info("Configured external private key callback handle.")

    def add_public_key(self, public_key):
        self.public_key = public_key
        logger.info("Configured public key path.")

    def add_alpn_protocol(self, protocol):
        self.alpn_protocols.append(protocol)
        logger.info("Offering ALPN protocol: " + str(protocol))

    def set_alpn_protocols(self, protocols):
        self.alpn_protocols = list(protocols)
        logger.info("Setting ALPN protocols: " + str(self.alpn_protocols))

    def with_server_name(self, server_name):
        self.server_name = server_name
        logger.info("Setting server name: " + str(server_name))

    def set_server_name(self, server_name):
        self.with_server_name(server_name)

    def disable_peer_authentication(self):
        self.require_peer_authentication = False
        logger.info("Peer authentication disabled.")

    def enable_peer_authentication(self):
        self.require_peer_authentication = True
        logger.info("Peer authentication enabled.")

    def set_trust_verification_callback(self, callback):
        """Set the RFC 9622 Section 6.3.8 trust verification callback.

        The callback is invoked with the peer certificate chain (a list of DER
        encoded certificates) once the peer has presented it and before
        establishment is allowed to continue. Returning a falsy value or
        raising rejects the peer, which fails that candidate.

        Args:
            callback (callable or None, required): Called as
                ``callback(peer_certificate_chain)``.
        """
        if callback is not None and not callable(callback):
            raise TypeError("Trust verification callback must be callable")
        self.trust_verification_callback = callback
        logger.info("Configured trust verification callback.")
        return self

    def set_identity_challenge_callback(self, callback):
        """Set the RFC 9622 Section 6.3.8 identity challenge callback.

        The callback is invoked when a private key operation is required for
        local authentication, i.e. when the configured local identity is
        protected and has to be unlocked. It returns the passphrase, as bytes
        or a string.

        Args:
            callback (callable or None, required): Called as ``callback()``.
        """
        if callback is not None and not callable(callback):
            raise TypeError("Identity challenge callback must be callable")
        self.identity_challenge_callback = callback
        logger.info("Configured identity challenge callback.")
        return self

    def run_trust_verification(self, peer_certificate_chain):
        """Run the trust verification callback, blocking establishment.

        Raises:
            ssl.SSLCertVerificationError: If the application rejected the peer.
        """
        callback = self.trust_verification_callback
        if callback is None:
            return True
        try:
            accepted = callback(_flatten_certificates(list(peer_certificate_chain or [])))
            if inspect.isawaitable(accepted):
                if inspect.iscoroutine(accepted):
                    accepted.close()
                raise TypeError("Trust verification callbacks must return a synchronous decision")
        except Exception as exc:
            logger.warning("Trust verification callback rejected the peer.")
            raise ssl.SSLCertVerificationError(
                f"Trust verification callback rejected the peer: {exc}"
            ) from exc
        if not accepted:
            logger.warning("Trust verification callback rejected the peer.")
            raise ssl.SSLCertVerificationError(
                "Trust verification callback rejected the peer"
            )
        return True

    @staticmethod
    def supported_cipher_suites():
        """Exact configurable suite names; availability also depends on the candidate."""
        return tuple(sorted(_QUIC_SUITES.union({tls_psk.TLS12_SUITE}, *_default_cipher_names().values())))

    @property
    def cipher_suites(self):
        return self._cipher_suites

    @cipher_suites.setter
    def cipher_suites(self, suites):
        if suites is None:
            self._cipher_suites = None
            return
        if isinstance(suites, str):
            suites = suites.split(":")
        if not isinstance(suites, (tuple, list)) or not suites:
            raise ValueError("Expected a nonempty list of exact ciphersuite names")
        supported = self.supported_cipher_suites()
        for name in suites:
            if name not in supported:
                raise ValueError(f"Unsupported ciphersuite: {name!r}")
        self._cipher_suites = tuple(dict.fromkeys(suites))

    def set_cipher_suites(self, cipher_suites):
        self.cipher_suites = cipher_suites
        return self

    def quic_cipher_names(self):
        return tuple(s for s in self.cipher_suites or () if s in _QUIC_SUITES)

    def tcp_cipher_policy(self, context=None):
        """Allowed suites by usable TLS version for an explicit allowlist."""
        if self.pre_shared_key is not None:
            selected = tls_psk.policy(self)
            return {selected[0]: selected[1]} if selected else {}
        versions = self.tls_versions()
        policy = {}
        for version, label in ((ssl.TLSVersion.TLSv1_2, "TLSv1.2"), (ssl.TLSVersion.TLSv1_3, "TLSv1.3")):
            if versions and version not in versions:
                continue
            enabled = (_default_cipher_names()[label] if context is None else
                       {s["name"] for s in context.get_ciphers() if s["protocol"] == label})
            allowed = tuple(s for s in self.cipher_suites if s in enabled)
            if not allowed:
                continue
            if (version == ssl.TLSVersion.TLSv1_3 and not any(self.algorithm_policy)
                    and not hasattr(ssl.SSLContext, "set_ciphersuites")
                    and enabled.difference(allowed)):
                continue  # set_ciphers() cannot restrict TLS 1.3 on these Python versions.
            policy[version] = allowed
        return policy

    def set_session_cache_capacity(self, capacity):
        if (
            not isinstance(capacity, int)
            or isinstance(capacity, bool)
            or capacity < 0
        ):
            raise ValueError(
                "Session cache capacity must be a non-negative Integer"
            )
        self.session_cache_capacity = capacity
        logger.info("Configured session cache capacity: " + str(capacity))

    def set_session_cache_lifetime(self, lifetime):
        if (
            not isinstance(lifetime, (int, float))
            or isinstance(lifetime, bool)
            or (isinstance(lifetime, float) and not math.isfinite(lifetime))
            or lifetime < 0
        ):
            raise ValueError(
                "Session cache lifetime must be a non-negative duration"
            )
        self.session_cache_lifetime = lifetime
        logger.info("Configured session cache lifetime: " + str(lifetime))

    def get_pinned_server_certificate_digests(self):
        digests = set()
        for certificate_chain in self.pinned_server_certificates:
            certificates = _flatten_certificates(certificate_chain)
            if certificates:
                # The first certificate identifies the server; later
                # certificates only establish its chain of trust.
                digests.add(hashlib.sha256(certificates[0]).digest())
        return digests

    def verify_pinned_server_certificates(self, peer_certificate_chain):
        if not self.pinned_server_certificates:
            return True
        if peer_certificate_chain is None:
            peer_certificate_chain = []
        if not isinstance(peer_certificate_chain, (list, tuple)):
            peer_certificate_chain = [peer_certificate_chain]

        pinned = self.get_pinned_server_certificate_digests()
        presented = _flatten_certificates(peer_certificate_chain)
        presented_leaf = (
            hashlib.sha256(presented[0]).digest()
            if presented
            else None
        )
        if presented_leaf not in pinned:
            raise ssl.SSLCertVerificationError(
                "The presented server certificate chain does not match "
                "a configured pinnedServerCertificate"
            )
        return True

    def get_configuration(self):
        return {
            "mode": self.mode,
            "identity": self.identity,
            "certificateBundles": [
                {"certificate": bundle.certificate, "protocols": bundle.protocols}
                for bundle in self._identities
            ],
            "trustedCAs": list(self.trustedCA),
            "allowedSecurityProtocols": list(self.allowed_security_protocols),
            "pinnedServerCertificate": list(self.pinned_server_certificates),
            "securityAlgorithms": list(self.security_algorithms),
            "supportedGroup": self.supported_groups,
            "signatureAlgorithm": self.signature_algorithms,
            "preSharedKey": "[redacted]" if self.pre_shared_key is not None else None,
            "privateKey": self.private_key,
            "privateKeyCallbackHandle": "[redacted]" if self.has_signer else self.private_key_callback_handle,
            "publicKey": self.public_key,
            "alpnProtocols": list(self.alpn_protocols),
            "serverName": self.server_name,
            "requirePeerAuthentication": self.require_peer_authentication,
            "cipherSuites": self.cipher_suites,
            "sessionCacheCapacity": self.session_cache_capacity,
            "sessionCacheLifetime": self.session_cache_lifetime,
            "trustVerificationCallback": self.trust_verification_callback,
            "identityChallengeCallback": self.identity_challenge_callback,
        }
