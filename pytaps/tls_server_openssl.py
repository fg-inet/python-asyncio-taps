"""OpenSSL 3 server BIO for explicit RFC 9622 session cache limits.

The public ticket callbacks are not exposed by ssl or pyOpenSSL. All native
objects here belong to this libssl, never to either Python binding.
"""
import math
import os
import secrets
import ssl
import sys
from ctypes.util import find_library
from pathlib import Path

from cffi import FFI


ffi = FFI()
ffi.cdef("""
    typedef int (*generate_fn)(void *, void *);
    typedef int (*decrypt_fn)(void *, void *, const unsigned char *, size_t, int, void *);
    typedef int (*alpn_fn)(void *, const unsigned char **, unsigned char *,
                           const unsigned char *, unsigned, void *);
    typedef int (*password_fn)(char *, int, int, void *);
    unsigned long OpenSSL_version_num(void);
    void ERR_clear_error(void);
    const void *TLS_server_method(void);
    void *SSL_CTX_new(const void *);
    void SSL_CTX_free(void *);
    long SSL_CTX_ctrl(void *, int, long, void *);
    uint64_t SSL_CTX_set_options(void *, uint64_t);
    long SSL_CTX_set_timeout(void *, long);
    int SSL_CTX_set_num_tickets(void *, size_t);
    int SSL_CTX_set_session_ticket_cb(void *, generate_fn, decrypt_fn, void *);
    int SSL_SESSION_set1_ticket_appdata(void *, const void *, size_t);
    int SSL_SESSION_get0_ticket_appdata(void *, void **, size_t *);
    int SSL_SESSION_get_protocol_version(const void *);
    void *SSL_get_session(const void *);
    void SSL_CTX_set_default_passwd_cb(void *, password_fn);
    int SSL_CTX_use_certificate_chain_file(void *, const char *);
    int SSL_CTX_use_PrivateKey_file(void *, const char *, int);
    int SSL_CTX_check_private_key(const void *);
    void SSL_CTX_set_alpn_select_cb(void *, alpn_fn, void *);
    int SSL_select_next_proto(unsigned char **, unsigned char *, const unsigned char *,
                              unsigned, const unsigned char *, unsigned);
    int SSL_CTX_set_cipher_list(void *, const char *);
    int SSL_CTX_set_ciphersuites(void *, const char *);
    void *SSL_new(void *);
    void SSL_free(void *);
    void SSL_set_accept_state(void *);
    const void *BIO_s_mem(void);
    void *BIO_new(const void *);
    void BIO_free_all(void *);
    int BIO_read(void *, void *, int);
    int BIO_write(void *, const void *, int);
    size_t BIO_ctrl_pending(void *);
    void SSL_set_bio(void *, void *, void *);
    int SSL_do_handshake(void *);
    int SSL_get_error(const void *, int);
    int SSL_read_ex(void *, void *, size_t, size_t *);
    int SSL_write_ex(void *, const void *, size_t, size_t *);
    int SSL_shutdown(void *);
    const char *SSL_get_version(const void *);
    int SSL_session_reused(const void *);
    const void *SSL_get_current_cipher(const void *);
    const char *SSL_CIPHER_get_name(const void *);
    int SSL_CIPHER_get_bits(const void *, int *);
    void SSL_get0_alpn_selected(const void *, const unsigned char **, unsigned *);
""")


def _library():
    path = None
    if sys.platform == "darwin":
        for prefix in ("/opt/homebrew", "/usr/local"):
            candidate = Path(prefix, "opt/openssl@3/lib/libssl.3.dylib")
            if candidate.is_file():
                path = str(candidate)
                break
    path = path or find_library("ssl")
    if path:
        try:
            library = ffi.dlopen(path)
            if 0x30000000 <= library.OpenSSL_version_num() < 0x40000000:
                return library
        except (OSError, AttributeError):
            pass
    raise ImportError("Managed TLS listener tickets require OpenSSL 3")


lib = _library()
_SUCCESS, _SUCCESS_RENEW = 5, 6
_IGNORE_RENEW, _USE, _USE_RENEW = 2, 3, 4
_TOKEN_SIZE = 32


@ffi.callback("generate_fn", error=0)
def _generate(tls, handle):
    state = ffi.from_handle(handle)
    if not state.active:
        return 1  # An in-progress handshake belongs to a retired generation.
    session = lib.SSL_get_session(tls)
    token = secrets.token_bytes(_TOKEN_SIZE)
    if not session or not lib.SSL_SESSION_set1_ticket_appdata(session, token, len(token)):
        return 0
    state.cache.remember(state, token)
    return 1


@ffi.callback("decrypt_fn", error=0)
def _decrypt(tls, session, keyname, length, status, handle):
    # OpenSSL also invokes this callback for empty and undecryptable tickets.
    if status not in (_SUCCESS, _SUCCESS_RENEW):
        return _IGNORE_RENEW
    state = ffi.from_handle(handle)
    data, size = ffi.new("void **"), ffi.new("size_t *")
    if (not state.active or not session
            or not lib.SSL_SESSION_get0_ticket_appdata(session, data, size)
            or not data[0] or size[0] != _TOKEN_SIZE):
        return _IGNORE_RENEW
    token = bytes(ffi.buffer(data[0], size[0]))
    renew = (status == _SUCCESS_RENEW
             or lib.SSL_SESSION_get_protocol_version(session) == ssl.TLSVersion.TLSv1_3)
    if not state.cache.use(state, token, single_use=renew):
        return _IGNORE_RENEW
    return _USE_RENEW if renew else _USE


@ffi.callback("alpn_fn", error=2)
def _select(tls, output, size, offered, length, handle):
    protocols = ffi.from_handle(handle).protocols
    result = lib.SSL_select_next_proto(ffi.cast("unsigned char **", output), size,
                                       protocols, len(protocols), offered, length)
    return 0 if result == 1 else 3  # SSL_TLSEXT_ERR_OK or SSL_TLSEXT_ERR_NOACK


def _check(result):
    if result != 1:
        raise ssl.SSLError("OpenSSL cannot apply TLS listener credentials or policy")


class _Tickets:
    def __init__(self, cache, protocols):
        self.active = True
        self.cache = cache
        self.protocols = b"".join(bytes([len(p)]) + p.encode("ascii") for p in protocols)

    def retire(self):
        self.active = False
        self.cache.retire(self)


def _credentials(ctx, params):
    @ffi.callback("password_fn", error=0)
    def password(dest, size, writing, userdata):
        if not params.identity_challenge_callback:
            return 0
        try:
            value = params.identity_challenge_callback()
            if isinstance(value, str):
                value = value.encode()
            if not isinstance(value, bytes) or len(value) > size:
                return 0
            ffi.memmove(dest, value, len(value))
            return len(value)
        except Exception:
            return 0

    lib.SSL_CTX_set_default_passwd_cb(ctx, password)
    try:
        for bundle in params.bundles_for("tls-tcp"):
            _check(lib.SSL_CTX_use_certificate_chain_file(ctx, os.fsencode(bundle.certificate)))
            path = os.fsencode(bundle.private_key or bundle.certificate)
            _check(lib.SSL_CTX_use_PrivateKey_file(ctx, path, 1))  # SSL_FILETYPE_PEM
            _check(lib.SSL_CTX_check_private_key(ctx))
    finally:
        lib.SSL_CTX_set_default_passwd_cb(ctx, ffi.NULL)


def configure(context, params, cache):
    from .handshake_policy import tls12_cipher

    if (context.protocol != ssl.PROTOCOL_TLS_SERVER or context.verify_mode != ssl.CERT_NONE
            or params.uses_external_signer("tls-tcp") or params.pre_shared_key is not None):
        raise ssl.SSLError("Managed tickets require a server-only PEM identity")
    raw = lib.SSL_CTX_new(lib.TLS_server_method())
    if not raw:
        raise ssl.SSLError("Failed to allocate TLS listener context")
    ctx = ffi.gc(raw, lib.SSL_CTX_free)
    # SSL_CTRL_SET_{MIN,MAX}_PROTO_VERSION. Preserve the Python context's
    # negotiated policy rather than silently accepting provider defaults.
    versions = {ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3}
    if context.minimum_version > 0:
        versions = {v for v in versions if v >= context.minimum_version}
    if context.maximum_version > 0:
        versions = {v for v in versions if v <= context.maximum_version}
    _check(lib.SSL_CTX_ctrl(ctx, 123, min(versions), ffi.NULL))
    _check(lib.SSL_CTX_ctrl(ctx, 124, max(versions), ffi.NULL))
    lib.SSL_CTX_set_options(ctx, ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION)
    groups, signatures = params.algorithm_policy
    for ctrl, names in ((92, groups), (98, signatures)):
        if names:
            value = ffi.new("char[]", ":".join(names).encode("ascii"))
            _check(lib.SSL_CTX_ctrl(ctx, ctrl, 0, value))
    ciphers = context.get_ciphers()
    if ssl.TLSVersion.TLSv1_2 in versions:
        names = [c["name"] for c in ciphers if c["protocol"] == "TLSv1.2"
                 and tls12_cipher(c["name"], groups, signatures)]
        _check(lib.SSL_CTX_set_cipher_list(ctx, ":".join(names).encode("ascii")))
    if ssl.TLSVersion.TLSv1_3 in versions:
        names = [c["name"] for c in ciphers if c["protocol"] == "TLSv1.3"]
        if params.cipher_suites is not None:
            names = params.tcp_cipher_policy(context)[ssl.TLSVersion.TLSv1_3]
        _check(lib.SSL_CTX_set_ciphersuites(ctx, ":".join(names).encode("ascii")))
    _credentials(ctx, params)
    state = _Tickets(cache, params.alpn_protocols)
    handle = ffi.new_handle(state)
    if state.protocols:
        lib.SSL_CTX_set_alpn_select_cb(ctx, _select, handle)
    # SSL_CTRL_SET_SESS_CACHE_MODE / SSL_SESS_CACHE_OFF: no alternate
    # stateful session-ID path around the bounded ticket admission policy.
    lib.SSL_CTX_ctrl(ctx, 44, 0, ffi.NULL)
    if cache.capacity and cache.lifetime:
        # OpenSSL uses whole wall-clock seconds. Let the monotonic cache
        # deadline decide subsecond expiry, even across a second boundary.
        lib.SSL_CTX_set_timeout(ctx, min(604800, math.ceil(cache.lifetime) + 1))
        _check(lib.SSL_CTX_set_num_tickets(ctx, 1))
        _check(lib.SSL_CTX_set_session_ticket_cb(ctx, _generate, _decrypt, handle))
    else:
        lib.SSL_CTX_set_options(ctx, ssl.OP_NO_TICKET)
        _check(lib.SSL_CTX_set_num_tickets(ctx, 0))
    context._pytaps_ticket_provider = state
    context._pytaps_server_context = ctx, handle
    context.sslobject_class = ManagedTLSObject


class ManagedTLSObject:
    """asyncio SSLObject surface for a ticket-managed, server-only context."""
    session = None

    @classmethod
    def _create(cls, incoming, outgoing, *, server_side, server_hostname, session, context):
        if not server_side or session is not None:
            raise ssl.SSLError("Managed TLS context requires a server handshake")
        self = cls()
        self.context, self.incoming, self.outgoing = context, incoming, outgoing
        raw = lib.SSL_new(context._pytaps_server_context[0])
        if not raw:
            raise ssl.SSLError("Failed to allocate TLS connection")
        self._tls = ffi.gc(raw, lib.SSL_free)
        self._input = lib.BIO_new(lib.BIO_s_mem())
        self._output = lib.BIO_new(lib.BIO_s_mem())
        if not self._input or not self._output:
            lib.BIO_free_all(self._input)
            lib.BIO_free_all(self._output)
            raise ssl.SSLError("Failed to allocate TLS BIO")
        lib.SSL_set_bio(raw, self._input, self._output)  # transfers ownership
        lib.SSL_set_accept_state(raw)
        return self

    def _operate(self, method, *args):
        while self.incoming.pending:
            data = self.incoming.read(65536)
            if lib.BIO_write(self._input, data, len(data)) != len(data):
                raise ssl.SSLError("Failed to feed TLS BIO")
        lib.ERR_clear_error()
        result = method(self._tls, *args)
        if method == lib.SSL_shutdown and result == 0:
            error = 2  # close_notify sent, waiting for the peer's reply
        else:
            error = lib.SSL_get_error(self._tls, result) if result <= 0 else 0
        while pending := lib.BIO_ctrl_pending(self._output):
            output = ffi.new("unsigned char[]", min(pending, 65536))
            count = lib.BIO_read(self._output, output, len(output))
            if count <= 0:
                raise ssl.SSLError("Failed to drain TLS BIO")
            self.outgoing.write(ffi.buffer(output, count))
        if error == 2:
            if self.incoming.eof:
                raise ssl.SSLEOFError("Unexpected EOF")
            raise ssl.SSLWantReadError()
        if error == 3:
            raise ssl.SSLWantWriteError()
        if error == 6:
            raise ssl.SSLZeroReturnError()
        if error:
            raise ssl.SSLError("OpenSSL TLS operation failed")

    def do_handshake(self):
        self._operate(lib.SSL_do_handshake)

    def read(self, size, buf=None):
        dest = ffi.new("unsigned char[]", size) if buf is None else ffi.from_buffer(buf)
        count = ffi.new("size_t *")
        try:
            self._operate(lib.SSL_read_ex, dest, min(size, len(dest)), count)
        except ssl.SSLZeroReturnError:
            return b"" if buf is None else 0
        return bytes(ffi.buffer(dest, count[0])) if buf is None else count[0]

    def write(self, data):
        count = ffi.new("size_t *")
        self._operate(lib.SSL_write_ex, bytes(data), len(data), count)
        return count[0]

    def unwrap(self):
        self._operate(lib.SSL_shutdown)

    def version(self):
        return ffi.string(lib.SSL_get_version(self._tls)).decode()

    @property
    def session_reused(self):
        return bool(lib.SSL_session_reused(self._tls))

    def cipher(self):
        cipher = lib.SSL_get_current_cipher(self._tls)
        if cipher:
            return (ffi.string(lib.SSL_CIPHER_get_name(cipher)).decode(),
                    self.version(), lib.SSL_CIPHER_get_bits(cipher, ffi.NULL))
        return None

    def selected_alpn_protocol(self):
        value, size = ffi.new("const unsigned char **"), ffi.new("unsigned *")
        lib.SSL_get0_alpn_selected(self._tls, value, size)
        return bytes(ffi.buffer(value[0], size[0])).decode("ascii") if size[0] else None

    def compression(self):
        return None

    def getpeercert(self, binary_form=False):
        return None  # Client certificate authentication never uses this provider.
