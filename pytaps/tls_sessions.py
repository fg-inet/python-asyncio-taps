"""Client-side TLS/TCP resumption. Never share SSLSession objects across policies."""
import hashlib
import os
import re
import ssl
import time
import weakref
from collections import OrderedDict
from contextlib import contextmanager
from contextvars import ContextVar
from types import MethodType


_offer = ContextVar("pytaps_tls_session_offer", default=None)


def _trust_files(anchors):
    digest = hashlib.sha256()
    # Non-CA pins, bundles and CRLs need not be enumerable by get_ca_certs.
    paths = ssl.get_default_verify_paths()
    files = list(anchors)
    if paths.cafile:
        files.append(paths.cafile)
    for path in files:
        with open(path, "rb") as f:
            digest.update(hashlib.file_digest(f, "sha256").digest())
    # OpenSSL loads hashed CA directories lazily. Include changes to their
    # entries (including replacement of a symlink target) in the policy scope.
    for directory in (os.environ.get(paths.openssl_capath_env, paths.openssl_capath) or "").split(os.pathsep):
        if not directory:
            continue
        digest.update(os.fsencode(directory) + b"\0")
        try:
            entries = os.scandir(directory)
        except FileNotFoundError:
            continue
        with entries:
            for entry in sorted(entries, key=lambda e: e.name):
                if not re.fullmatch(r"[a-fA-F0-9]{8}\.r?\d+", entry.name):
                    continue
                try:
                    s = entry.stat()
                except FileNotFoundError:
                    stamp = None  # Dangling links cannot authorize a peer.
                else:
                    stamp = (s.st_dev, s.st_ino, s.st_size, s.st_ctime_ns)
                digest.update(repr((entry.name, stamp)).encode())
    return digest.digest()


def trust_scope(params):
    if (params.pre_shared_key is not None or not params.require_peer_authentication
            or params.trust_verification_callback is not None
            or params.identity_challenge_callback is not None or params.identity or params.public_key or params.private_key
            or params.session_cache_capacity == 0 or params.session_cache_lifetime == 0):
        return None
    try:
        return _trust_files(params.trustedCA or params.pinned_server_certificates)
    except (OSError, ValueError):
        return None


def client_key(params, context, remote, name):
    if (params.pre_shared_key is not None or not name or not isinstance(context, ssl.SSLContext)
            or context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname):
        return None
    trust = getattr(context, "_pytaps_trust_scope", None)
    if trust is None or trust != trust_scope(params):
        return None  # Trust inputs changed since this context was built.
    anchors = params.trustedCA or params.pinned_server_certificates
    try:
        pins = frozenset(params.get_pinned_server_certificate_digests())
        roots = hashlib.sha256()
        for der in sorted(context.get_ca_certs(binary_form=True)):
            roots.update(hashlib.sha256(der).digest())
    except (OSError, ValueError):
        return None  # Cache evidence unavailable; perform a normal handshake.
    return (name, remote.host_name, remote.socket_address(), remote.port, remote.service,
            params.mode, trust, roots.digest(), tuple(map(os.fspath, anchors)), pins,
            context.verify_flags, context.hostname_checks_common_name,
            context.minimum_version, context.maximum_version, context.options,
            tuple(c["id"] for c in context.get_ciphers()), tuple(params.alpn_protocols),
            params.algorithm_policy, params.cipher_suites,
            params.session_cache_capacity, params.session_cache_lifetime, remote._attachment)


def _wrap_bio(context, incoming, outgoing, server_side=False, server_hostname=None, session=None):
    offer = _offer.get()
    if offer and not server_side and session is None:
        target, name, owner, ticket = offer[0]
        if target is context and name == server_hostname:
            offer.clear()
            context, session = owner, ticket
    return ssl.SSLContext.wrap_bio(context, incoming, outgoing, server_side=server_side,
                                   server_hostname=server_hostname, session=session)


@contextmanager
def offer_session(context, name, cached):
    if cached is None:
        yield
        return
    # asyncio has no session= argument. Its per-handshake wrap_bio call does.
    # Only the matching candidate task can offer this one ticket. A loop that
    # bypasses wrap_bio still receives the fully configured fresh SSLContext.
    context.wrap_bio = MethodType(_wrap_bio, context)
    offer = [(context, name, *cached)]
    token = _offer.set(offer)
    try:
        yield
    finally:
        offer.clear()
        _offer.reset(token)


class _Entry:
    def __init__(self, obj, lifetime, cert_expiry, offered_id):
        self.live = weakref.ref(obj)
        self.cached = None
        self.deadline = time.monotonic() + lifetime
        self.valid_until = cert_expiry
        self.spent_id = offered_id if obj.session_reused else None
        self.capture()

    def capture(self):
        # TLS 1.3 NewSessionTicket can arrive after Ready, without app data.
        obj = self.live()
        if self.cached is None and obj is not None:
            session = obj.session
            if session and session.id != self.spent_id:
                # The policy BIO only returns usable sessions; its native
                # provider enforces the ticket lifetime on resumption.
                if hasattr(session, "has_ticket"):
                    if not session.has_ticket and not (obj.version() == "TLSv1.2" and session.id):
                        return None
                    self.valid_until = min(self.valid_until, session.time + session.timeout)
                self.cached = (obj.context, session)
        return self.cached

    def valid(self):
        return time.monotonic() < self.deadline and time.time() < self.valid_until


class TlsClientSessions:
    def __init__(self):
        self._entries = OrderedDict()

    def _prune(self):
        for key, entry in list(self._entries.items()):
            if not entry.valid() or (entry.cached is None and entry.live() is None):
                del self._entries[key]

    def store(self, key, obj, capacity, lifetime, offered_id):
        if key is None or obj is None or capacity == 0 or lifetime == 0:
            return None
        cert = obj.getpeercert()
        if not cert or not cert.get("notAfter"):
            return None
        try:
            cert_expiry = ssl.cert_time_to_seconds(cert["notAfter"])
        except (OverflowError, ValueError):
            return None
        self._prune()
        entry = _Entry(obj, 86400 if lifetime is None else lifetime, cert_expiry, offered_id)
        self._entries[key] = entry
        self._entries.move_to_end(key)
        while len(self._entries) > (32 if capacity is None else capacity):
            self._entries.popitem(last=False)
        return entry if entry.cached is None else None

    def take(self, key):
        if key is None:
            return None
        self._prune()
        entry = self._entries.pop(key, None)
        if entry is not None:
            cached = entry.capture()
            if entry.valid():
                return cached
        return None
