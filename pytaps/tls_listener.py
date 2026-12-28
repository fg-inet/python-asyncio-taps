"""Listener-wide admission budget, with separate TLS contexts per binding."""
import ssl
from collections import OrderedDict


class TicketCache:
    """Only opaque application IDs and monotonic deadlines, never TLS sessions."""

    def __init__(self, params, loop, *, isolated=False):
        self.loop = loop
        self.capacity = 32 if params.session_cache_capacity is None else params.session_cache_capacity
        self.lifetime = min(604800, 86400 if params.session_cache_lifetime is None else params.session_cache_lifetime)
        if isolated or params.trust_verification_callback is not None:
            self.capacity = 0
        self.managed = managed(params, isolated)
        self.entries = OrderedDict()
        self._expiry = None
        self.generation = 0

    def _schedule(self):
        if self.entries and self._expiry is not None:
            # Every new deadline is at least as late as the pending timer.
            # Evicting its entry may cause an early sweep, never a late one.
            return
        if self._expiry is not None:
            self._expiry.cancel()
            self._expiry = None
        if self.entries:
            self._expiry = self.loop.call_at(min(self.entries.values()), self._expire)

    def _expire(self):
        self._expiry = None
        now = self.loop.time()
        for key, deadline in list(self.entries.items()):
            if deadline <= now:
                del self.entries[key]
        self._schedule()

    def remember(self, scope, token):
        if self._expiry is not None and self._expiry.when() <= self.loop.time():
            # The event loop may deliver a handshake before its due timer.
            self._expiry.cancel()
            self._expire()
        self.entries[scope, token] = self.loop.time() + self.lifetime
        while len(self.entries) > self.capacity:
            self.entries.popitem(last=False)
        self._schedule()

    def use(self, scope, token, *, single_use):
        key = scope, token
        deadline = self.entries.pop(key, None)
        if deadline is None:
            return False
        valid = self.loop.time() < deadline
        if valid and not single_use:
            self.entries[key] = deadline
        self._schedule()
        return valid

    def retire(self, scope):
        for key in list(self.entries):
            if key[0] is scope:
                del self.entries[key]
        self._schedule()


def managed(params, isolated):
    return (params.pre_shared_key is None and not params.uses_external_signer("tls-tcp")
            and not (params.require_peer_authentication and params.trustedCA)
            and (isolated or params.trust_verification_callback is not None
                 or params.session_cache_capacity is not None or params.session_cache_lifetime is not None))


def available():
    try:
        from .tls_server_openssl import ManagedTLSObject
    except ImportError:
        return False
    return ManagedTLSObject is not None


class TLSBinding:
    """Select the current ticket-key generation once, before each handshake."""

    def __init__(self, cache, preconnection):
        self.cache = cache
        self.pre = preconnection
        self.current = self.prepare()
        self._used = False

    def prepare(self):
        context = self.pre._build_security_context(
            is_listener=True, ticket_cache=self.cache if self.cache.managed else None,
        )
        if context is None:
            raise ssl.SSLError("TLS listener policy is unavailable")
        return context

    def dispatcher(self):
        # asyncio retains this SSLContext for the lifetime of the socket.
        # It deliberately has no identity if a loop bypasses wrap_bio.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.wrap_bio = self.wrap_bio
        return context

    def wrap_bio(self, *args, **kwargs):
        context = self.current
        if context is None:
            raise ssl.SSLError("TLS listener stopped")
        # OP_NO_TICKET does not disable TLS 1.2 session IDs. The stdlib
        # has no cache-off switch, so never reuse that mTLS context.
        if (context.verify_mode == ssl.CERT_REQUIRED and context.sslobject_class is ssl.SSLObject
                and context.minimum_version <= ssl.TLSVersion.TLSv1_2):
            if self._used:
                context = self.prepare()
            self._used = True
        return context.wrap_bio(*args, **kwargs)

    def replace(self, context):
        old, self.current = self.current, context
        self._used = False
        provider = getattr(old, "_pytaps_ticket_provider", None)
        if provider is not None:
            provider.retire()
