"""GnuTLS memory BIO provider used only for external TLS/TCP identities."""
import errno
import ipaddress
import logging
import os
import ssl

from cryptography.hazmat.primitives.serialization import Encoding

from ._gnutls import ffi, lib
from .signing import SigningKey, public_chain


# GnuTLS distinguishes TLS 1.2 ECDSA and TLS 1.3 curve-bound ECDSA.
_SIGNATURES = {
    14: "ecdsa_secp256r1_sha256", 15: "ecdsa_secp384r1_sha384", 16: "ecdsa_secp521r1_sha512",
    37: "ecdsa_secp256r1_sha256", 38: "ecdsa_secp384r1_sha384", 39: "ecdsa_secp521r1_sha512",
    40: "rsa_pss_rsae_sha256", 41: "rsa_pss_rsae_sha384", 42: "rsa_pss_rsae_sha512",
}
_GROUPS = {"x25519", "x448", "secp256r1", "secp384r1", "secp521r1"}
_VERSIONS = {ssl.TLSVersion.TLSv1_2: "TLS1.2", ssl.TLSVersion.TLSv1_3: "TLS1.3"}
_CLIENT, _SERVER, _NONBLOCK, _NO_TICKETS = 2, 1, 8, 1 << 10
_CERTIFICATE, _REQUIRE, _PEM, _DER = 1, 2, 1, 0
_AGAIN, _INTERRUPTED, _VERIFY_FAILED, _SIGN_FAILED = -28, -52, -348, -46


def available(params):
    groups, signatures = params.algorithm_policy
    return (params.cipher_suites is None and set(groups or ()) <= _GROUPS
            and set(signatures or ()) <= set(_SIGNATURES.values())
            and all(b.signer is not None for b in params.bundles_for("tls-tcp")))


def _priority(params):
    # No static RSA, anonymous credentials, or legacy TLS. Exact ciphersuite
    # policies are excluded above: GnuTLS priority lists combine primitives.
    parts = ["NORMAL", "-VERS-ALL"]
    for version in sorted(params.tls_versions() or _VERSIONS, reverse=True):
        parts.append("+VERS-" + _VERSIONS[version])
    parts += ["-KX-ALL", "+ECDHE-RSA", "+ECDHE-ECDSA", "-CIPHER-ALL",
              "+AES-256-GCM", "+CHACHA20-POLY1305", "+AES-128-GCM"]
    groups, signatures = params.algorithm_policy
    if groups:
        parts.append("-GROUP-ALL")
        parts.extend("+GROUP-" + g.upper() for g in groups)
    if signatures:
        parts.append("-SIGN-ALL")
        for name in signatures:
            parts.append("+SIGN-" + name.upper().replace("_", "-"))
            if name.startswith("ecdsa_"):
                parts.append("+SIGN-ECDSA-" + name.rsplit("_", 1)[1].upper())
    return ":".join(parts).encode("ascii")


def _check(result):
    if result in (_AGAIN, _INTERRUPTED):
        raise ssl.SSLWantReadError()
    if result == _VERIFY_FAILED:
        raise ssl.SSLCertVerificationError("Peer certificate verification failed")
    if result < 0:
        raise ssl.SSLError(ffi.string(lib.gnutls_strerror(result)).decode())
    return result


def _bytes(value):
    return bytes(ffi.buffer(value.data, value.size))


def _data(values):
    buffers = [ffi.new("unsigned char[]", value) for value in values]
    return ffi.new("datum[]", [(buf, len(buf) - 1) for buf in buffers]), buffers


@ffi.callback("info_fn", error=-1)
def _info(key, flags, handle):
    signer = ffi.from_handle(handle)
    if flags == 1:  # GNUTLS_PRIVKEY_INFO_PK_ALGO
        return 1 if signer.schemes[0].startswith("rsa_") else 4
    if flags == 8:  # GNUTLS_PRIVKEY_INFO_PK_ALGO_BITS
        return signer.public.key_size
    if flags & 4:  # GNUTLS_PRIVKEY_INFO_HAVE_SIGN_ALGO
        return int(_SIGNATURES.get(flags >> 20) in signer.schemes)
    return 0


@ffi.callback("sign_fn", error=_SIGN_FAILED)
def _sign(key, scheme, handle, flags, digest, output):
    try:
        signature = ffi.from_handle(handle).sign_digest(_SIGNATURES.get(scheme), _bytes(digest))
    except ssl.SSLError:
        return _SIGN_FAILED
    # GnuTLS takes ownership of the returned signature.
    data = lib.gnutls_malloc(len(signature))
    if not data:
        return _SIGN_FAILED
    ffi.memmove(data, signature, len(signature))
    output.data, output.size = data, len(signature)
    return 0


def _install(cred, bundle, *, server):
    chain = public_chain(bundle)
    signer = SigningKey(chain[0], bundle.signer)
    handle = ffi.new_handle(signer)
    certs = ffi.new("pcert[]", len(chain))
    key = ffi.new("void **")
    _check(lib.gnutls_privkey_init(key))
    imported = 0
    try:
        _check(lib.gnutls_privkey_import_ext4(key[0], handle, ffi.NULL, _sign,
                                              ffi.NULL, ffi.NULL, _info, 0))
        for cert in chain:
            der, backing = _data([cert.public_bytes(Encoding.DER)])
            _check(lib.gnutls_pcert_import_x509_raw(certs + imported, der, _DER, 0))
            imported += 1
        if server:
            _check(lib.gnutls_certificate_set_key(cred, ffi.NULL, 0, certs, len(chain), key[0]))
    except BaseException:
        for i in range(imported):
            lib.gnutls_pcert_deinit(certs + i)
        lib.gnutls_privkey_deinit(key[0])
        raise
    if server:
        # Server credentials own both native objects, but not the Python handle.
        return handle

    # GnuTLS borrows the objects returned by a retrieval callback.
    def free_chain(array):
        for i in range(imported):
            lib.gnutls_pcert_deinit(array + i)

    certs = ffi.gc(certs, free_chain)
    private = ffi.gc(key[0], lib.gnutls_privkey_deinit)
    issuers = {cert.issuer.public_bytes() for cert in chain}
    # ffi.gc does not preserve the length of a variable-size C array.
    return handle, issuers, certs, imported, private


def _client_selector(keys, allowed):
    # GnuTLS 3.8.12 can omit an RSAE client certificate on a PSS-only
    # CertificateRequest. Match the actual signature schemes, not just
    # the provider's inferred PK type. Never force a mismatched issuer.
    @ffi.callback("retrieve_fn", error=-1)
    def select(session, names, n_names, pk_types, n_types, output, length, key):
        issuers = {_bytes(names[i]) for i in range(n_names)}
        algorithm = ffi.new("int *")
        requested = set()
        index = 0
        while lib.gnutls_sign_algorithm_get_requested(session, index, algorithm) == 0:
            requested.add(_SIGNATURES.get(algorithm[0]))
            index += 1
        if allowed:
            requested.intersection_update(allowed)
        for handle, chain_issuers, certs, count, private in keys:
            if issuers and issuers.isdisjoint(chain_issuers):
                continue
            if requested.isdisjoint(ffi.from_handle(handle).schemes):
                continue
            output[0], length[0], key[0] = certs, count, private
            return 0
        output[0], length[0], key[0] = ffi.NULL, 0, ffi.NULL
        return 0

    return select


def configure(context, params, is_listener, protocols, identities):
    pointer = ffi.new("void **")
    _check(lib.gnutls_certificate_allocate_credentials(pointer))
    cred = ffi.gc(pointer[0], lib.gnutls_certificate_free_credentials)
    if not is_listener and context.verify_mode == ssl.CERT_REQUIRED:
        _check(lib.gnutls_certificate_set_x509_system_trust(cred))
    for path in params.trustedCA or params.pinned_server_certificates:
        _check(lib.gnutls_certificate_set_x509_trust_file(cred, os.fsencode(path), _PEM))
    if is_listener:
        # Avoid a synthetic test signature at configuration time. SigningKey
        # checks every actual handshake signature against the supplied leaf.
        lib.gnutls_certificate_set_flags(cred, 1)  # GNUTLS_CERTIFICATE_SKIP_KEY_CERT_MATCH
    handles = [_install(cred, bundle, server=is_listener) for bundle in identities]
    if not is_listener:
        handles = _client_selector(handles, params.signature_algorithms)
        lib.gnutls_certificate_set_retrieve_function2(cred, handles)
    context._pytaps_external = cred, handles, _priority(params), tuple(protocols)
    context.sslobject_class = ExternalTLSObject


@ffi.callback("pull_fn", error=-1)
def _pull(handle, dest, length):
    incoming, _ = ffi.from_handle(handle)
    if not incoming.pending and not incoming.eof:
        ffi.errno = errno.EAGAIN
        return -1
    chunk = incoming.read(length)
    ffi.memmove(dest, chunk, len(chunk))
    return len(chunk)


@ffi.callback("push_fn", error=-1)
def _push(handle, source, length):
    _, outgoing = ffi.from_handle(handle)
    return outgoing.write(ffi.buffer(source, length))


class ExternalTLSObject:
    """ssl.SSLObject interface driven by asyncio's existing TLS machinery."""

    session = None
    session_reused = False

    @classmethod
    def _create(cls, incoming, outgoing, *, server_side, server_hostname, session, context):
        if session is not None:
            raise ssl.SSLError("External signing requires a full handshake")
        self = cls()
        self.context = context
        self.server_hostname = server_hostname
        cred, handles, priority, protocols = context._pytaps_external
        pointer = ffi.new("void **")
        flags = (_SERVER if server_side else _CLIENT) | _NONBLOCK | _NO_TICKETS
        _check(lib.gnutls_init(pointer, flags))
        self._tls = tls = ffi.gc(pointer[0], lib.gnutls_deinit)
        _check(lib.gnutls_priority_set_direct(tls, priority, ffi.NULL))
        _check(lib.gnutls_credentials_set(tls, _CERTIFICATE, cred))
        self._io = ffi.new_handle((incoming, outgoing))
        lib.gnutls_transport_set_ptr(tls, self._io)
        lib.gnutls_transport_set_pull_function(tls, _pull)
        lib.gnutls_transport_set_push_function(tls, _push)
        if protocols:
            offers, backing = _data([p.encode("ascii") for p in protocols])
            _check(lib.gnutls_alpn_set_protocols(tls, offers, len(protocols), 2 if server_side else 0))
        self._verify(server_side)
        return self

    def _verify(self, server):
        # Typed verification inputs must remain live through the handshake.
        criteria = [(2, b"1.3.6.1.5.5.7.3.2" if server else b"1.3.6.1.5.5.7.3.1")]
        if not server and self.server_hostname:
            try:
                criteria.append((4, ipaddress.ip_address(self.server_hostname).packed))
            except ValueError:
                name = self.server_hostname.encode("idna")
                if b"\0" in name:
                    raise ValueError("Invalid server hostname")
                _check(lib.gnutls_server_name_set(self._tls, 1, name, len(name)))
                criteria.append((1, name))
        elif not server and self.context.check_hostname:
            raise ValueError("check_hostname requires server_hostname")
        if self.context.verify_mode == ssl.CERT_REQUIRED:
            if server:
                lib.gnutls_certificate_server_set_request(self._tls, _REQUIRE)
            self._names = [ffi.new("unsigned char[]", value) for _, value in criteria]
            self._criteria = ffi.new("verify_data[]", [
                (kind, buf, len(value)) for (kind, value), buf in zip(criteria, self._names)
            ])
            lib.gnutls_session_set_verify_cert2(self._tls, self._criteria, len(criteria), 0)

    def do_handshake(self):
        status = lib.gnutls_handshake(self._tls)
        if status < 0 and status not in (_AGAIN, _INTERRUPTED):
            logging.getLogger(__name__).info("GnuTLS handshake failed (%d): %s", status,
                                             ffi.string(lib.gnutls_strerror(status)).decode())
        _check(status)

    def read(self, size, buf=None):
        dest = ffi.new("unsigned char[]", size) if buf is None else ffi.from_buffer(buf)
        count = _check(lib.gnutls_record_recv(self._tls, dest, min(size, len(dest))))
        return bytes(ffi.buffer(dest, count)) if buf is None else count

    def write(self, data):
        data = bytes(data)
        return _check(lib.gnutls_record_send(self._tls, data, len(data)))

    def unwrap(self):
        _check(lib.gnutls_bye(self._tls, 1))  # GNUTLS_SHUT_WR

    def version(self):
        name = lib.gnutls_protocol_get_name(lib.gnutls_protocol_get_version(self._tls))
        return ffi.string(name).decode().replace("TLS", "TLSv") if name else None

    def cipher(self):
        name = lib.gnutls_ciphersuite_get(self._tls)
        bits = lib.gnutls_cipher_get_key_size(lib.gnutls_cipher_get(self._tls)) * 8
        return (ffi.string(name).decode(), self.version(), bits) if name else None

    def compression(self):
        return None

    def selected_alpn_protocol(self):
        value = ffi.new("datum *")
        if lib.gnutls_alpn_get_selected_protocol(self._tls, value) == 0:
            return _bytes(value).decode("ascii")
        return None

    def get_unverified_chain(self):
        size = ffi.new("unsigned *")
        chain = lib.gnutls_certificate_get_peers(self._tls, size)
        return [_bytes(chain[i]) for i in range(size[0])]

    def getpeercert(self, binary_form=False):
        chain = self.get_unverified_chain()
        if not chain:
            return None
        if binary_form:
            return chain[0]
        from cryptography import x509
        leaf = x509.load_der_x509_certificate(chain[0])
        return {"notAfter": leaf.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT")}
