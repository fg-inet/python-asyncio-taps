"""Optional OpenSSL memory-BIO provider for explicit handshake allowlists.

asyncio drives this object just like ssl.SSLObject. All native objects and
calls belong to the same pyOpenSSL binding, never to CPython's libssl.
"""
import ipaddress
import ssl
from functools import lru_cache
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key
from OpenSSL import SSL

from .handshake_policy import tls12_cipher


_GROUP_NAMES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def _restrict(ctx, groups, signatures):
    if groups:
        names = ":".join(_GROUP_NAMES.get(g, g.upper()) for g in groups)
        if SSL._lib.SSL_CTX_set1_curves_list(ctx._context, names.encode("ascii")) != 1:
            raise ValueError("OpenSSL cannot enforce supportedGroup")
    if signatures:
        names = ":".join(signatures).encode("ascii")
        if SSL._lib.SSL_CTX_set1_sigalgs_list(ctx._context, names) != 1:
            raise ValueError("OpenSSL cannot enforce signatureAlgorithm")


@lru_cache(maxsize=64)
def available(groups, signatures):
    required = ("SSL_get0_param", "X509_VERIFY_PARAM_set1_host", "X509_VERIFY_PARAM_set1_ip",
                "X509_VERIFY_PARAM_set_flags", "SSL_session_reused", "SSL_get_verify_result",
                "X509_VERIFY_PARAM_set_hostflags", "X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS",
                "SSL_CTX_set_ciphersuites")
    if not all(hasattr(SSL._lib, name) for name in required):
        return False
    try:
        _restrict(SSL.Context(SSL.TLS_METHOD), groups, signatures)
    except (AttributeError, SSL.Error, ValueError):
        return False
    return True


def _load_identity(ctx, identity, params):
    try:
        ctx.use_certificate_chain_file(identity)
        pem = Path(params.private_key or identity).read_bytes()
        try:
            key = load_pem_private_key(pem, password=None)
        except TypeError:
            if not params.identity_challenge_callback:
                raise
            password = params.identity_challenge_callback()
            key = load_pem_private_key(pem, password=password.encode() if isinstance(password, str) else password)
        ctx.use_privatekey(key)
        ctx.check_privatekey()
    except (SSL.Error, TypeError, ValueError) as error:
        raise ssl.SSLError("Could not load TLS identity") from error


def configure(context, params, is_listener, protocols):
    ctx = SSL.Context(SSL.TLS_SERVER_METHOD if is_listener else SSL.TLS_CLIENT_METHOD)
    ctx.set_min_proto_version(int(context.minimum_version))
    ctx.set_max_proto_version(int(context.maximum_version))
    ctx.set_options(SSL.OP_NO_COMPRESSION | getattr(SSL, "OP_NO_RENEGOTIATION", 0))
    _restrict(ctx, *params.algorithm_policy)
    if is_listener:
        ctx.set_session_id(b"pytaps")
    else:
        paths = ssl.get_default_verify_paths()
        if paths.cafile or paths.capath:
            ctx.load_verify_locations(paths.cafile, paths.capath)
    for path in params.trustedCA or params.pinned_server_certificates:
        ctx.load_verify_locations(path)
    mode = SSL.VERIFY_NONE
    if context.verify_mode == ssl.CERT_REQUIRED:
        mode = SSL.VERIFY_PEER
        if is_listener:
            mode |= SSL.VERIFY_FAIL_IF_NO_PEER_CERT
    ctx.set_verify(mode, None)

    identity = params.identity or params.public_key
    if identity:
        _load_identity(ctx, identity, params)
    if protocols:
        names = [name.encode("ascii") for name in protocols]
        if is_listener:
            def select(connection, offered):
                return next((name for name in names if name in offered), SSL.NO_OVERLAPPING_PROTOCOLS)

            ctx.set_alpn_select_callback(select)
        else:
            ctx.set_alpn_protos(names)

    ciphers = context.get_ciphers()
    if context.maximum_version >= ssl.TLSVersion.TLSv1_3:
        suites = [c["name"] for c in ciphers if c["protocol"] == "TLSv1.3"]
        if params.cipher_suites is not None:
            suites = params.tcp_cipher_policy(context)[ssl.TLSVersion.TLSv1_3]
        if SSL._lib.SSL_CTX_set_ciphersuites(ctx._context, ":".join(suites).encode("ascii")) != 1:
            raise ValueError("OpenSSL cannot enforce TLS 1.3 ciphersuites")
    if context.minimum_version <= ssl.TLSVersion.TLSv1_2:
        suites = [c["name"] for c in ciphers if c["protocol"] == "TLSv1.2"
                  and tls12_cipher(c["name"], *params.algorithm_policy)]
        ctx.set_cipher_list(":".join(suites).encode("ascii"))
    context._pytaps_policy_context = ctx
    context.sslobject_class = PolicyTLSObject


class _Session:
    def __init__(self, native):
        self.native = native
        # Compare opaque session handles without exporting their contents.
        self.id = native._session


class PolicyTLSObject:
    @classmethod
    def _create(cls, incoming, outgoing, *, server_side, server_hostname, session, context):
        obj = cls()
        obj.context = context
        obj.incoming = incoming
        obj.outgoing = outgoing
        obj.conn = conn = SSL.Connection(context._pytaps_policy_context, None)
        param = SSL._lib.SSL_get0_param(conn._ssl)
        if SSL._lib.X509_VERIFY_PARAM_set_flags(param, int(context.verify_flags)) != 1:
            raise ssl.SSLError("Could not configure certificate verification")
        SSL._lib.X509_VERIFY_PARAM_set_hostflags(param, SSL._lib.X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS)
        if server_side:
            conn.set_accept_state()
        else:
            conn.set_connect_state()
            if not server_hostname and context.check_hostname:
                raise ValueError("check_hostname requires server_hostname")
            if server_hostname:
                try:
                    name = ipaddress.ip_address(server_hostname).packed
                    set_name = SSL._lib.X509_VERIFY_PARAM_set1_ip
                except ValueError:
                    name = server_hostname.encode("ascii")
                    conn.set_tlsext_host_name(name)
                    set_name = SSL._lib.X509_VERIFY_PARAM_set1_host
                if context.check_hostname and set_name(param, name, len(name)) != 1:
                    raise ssl.SSLError("Could not configure TLS peer identity")
            if session is not None:
                conn.set_session(session.native)
        return obj

    def _operate(self, method, *args):
        try:
            while self.incoming.pending:
                self.conn.bio_write(self.incoming.read())
            if self.incoming.eof:
                self.conn.bio_shutdown()
            return method(*args)
        except SSL.WantReadError:
            raise ssl.SSLWantReadError() from None
        except SSL.WantWriteError:
            raise ssl.SSLWantWriteError() from None
        except SSL.ZeroReturnError:
            raise ssl.SSLZeroReturnError() from None
        except SSL.Error as error:
            if SSL._lib.SSL_get_verify_result(self.conn._ssl):
                raise ssl.SSLCertVerificationError(str(error)) from error
            raise ssl.SSLError(str(error)) from error
        finally:
            while True:
                try:
                    self.outgoing.write(self.conn.bio_read(65536))
                except SSL.WantReadError:
                    break

    def do_handshake(self):
        self._operate(self.conn.do_handshake)
        # TLS 1.3 replaces the initial, non-resumable session on receipt
        # of a NewSessionTicket, often after asyncio signals Ready.
        self._initial = self.conn.get_session() if self.version() == "TLSv1.3" else None

    @property
    def session(self):
        native = self.conn.get_session()
        if native is None or (self._initial and native._session == self._initial._session):
            return None
        return _Session(native)

    @property
    def session_reused(self):
        return bool(SSL._lib.SSL_session_reused(self.conn._ssl))

    def read(self, size, buf=None):
        try:
            data = self._operate(self.conn.recv, size)
        except ssl.SSLZeroReturnError:
            data = b""
        if buf is None:
            return data
        buf[:len(data)] = data
        return len(data)

    def write(self, data):
        return self._operate(self.conn.send, bytes(data))

    def unwrap(self):
        if not self._operate(self.conn.shutdown):
            raise ssl.SSLWantReadError()

    def version(self):
        return self.conn.get_protocol_version_name()

    def cipher(self):
        return self.conn.get_cipher_name(), self.conn.get_cipher_version(), self.conn.get_cipher_bits()

    def compression(self):
        return None

    def selected_alpn_protocol(self):
        return self.conn.get_alpn_proto_negotiated().decode("ascii") or None

    def getpeercert(self, binary_form=False):
        cert = self.conn.get_peer_certificate(as_cryptography=True)
        if cert is None:
            return None
        if binary_form:
            return cert.public_bytes(Encoding.DER)
        return {"notAfter": cert.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT")}

    def get_unverified_chain(self):
        return [cert.public_bytes(Encoding.DER)
                for cert in self.conn.get_peer_cert_chain(as_cryptography=True) or ()]
