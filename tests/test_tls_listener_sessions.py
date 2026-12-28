"""Exercise TLS/TCP server cache decisions with independent unbounded clients."""
import asyncio
import ssl
from contextlib import AsyncExitStack

import pytest
from test_certificate_bundles import EC, RSA, exchange, listen, parameters, pki as pki, rejected, resumed
from test_external_signing import Token
from test_listener_views import HOSTS, KEYS, attach, endpoints, reconcile, template

import pytaps as taps
from pytaps import tls_listener
from pytaps.tls_sessions import offer_session


TLS = pytest.mark.parametrize("version", ["TLS1.2", "TLS1.3"])
LEAF = str(KEYS / "localhost.pem")
CA = str(KEYS / "MyRootCA.pem")


@pytest.fixture
def managed():
    pytest.importorskip("pytaps.tls_server_openssl", exc_type=ImportError)


def server(host, version, *, capacity=None, lifetime=None):
    pre = parameters(host, version, server=True, identities=[LEAF])
    if capacity is not None:
        pre.security_parameters.set_session_cache_capacity(capacity)
    if lifetime is not None:
        pre.security_parameters.set_session_cache_lifetime(lifetime)
    return pre


def client(host, version, port):
    return parameters(host, version, server=False, port=port, roots=[CA])


def tls(conn):
    return conn.transports[0].transport.get_extra_info("ssl_object")


async def check(stack, listener, pre, version, *, reuse):
    conn, peer = await exchange(stack, pre, listener)
    for endpoint in (conn, peer):
        assert tls(endpoint).version() == version.replace("TLS", "TLSv")
        assert tls(endpoint).selected_alpn_protocol() == "taps-test"
        assert resumed(endpoint) is reuse
    return conn, peer


@pytest.mark.asyncio
@HOSTS
@TLS
@pytest.mark.parametrize("capacity", [2, None])
async def test_live_rotation_and_shutdown(host, version, capacity):
    if capacity:
        pytest.importorskip("pytaps.tls_server_openssl", exc_type=ImportError)
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server(host, version, capacity=capacity))
        pre = client(host, version, port)
        first, peer = await check(stack, listener, pre, version, reuse=False)
        assert tls(first).session.has_ticket
        await check(stack, listener, pre, version, reuse=True)
        # A separate client holds an unspent old-generation ticket.
        idle = client(host, version, port)
        previous, _ = await check(stack, listener, idle, version, reuse=False)
        assert tls(previous).session.has_ticket
        if capacity:
            assert listener.get_property("tlsSessionCacheSize") == 2
        assert listener.rotate_tls_ticket_keys() == 1
        assert listener.get_property("tlsTicketGeneration") == 1
        if capacity:
            assert listener.get_property("tlsSessionCacheSize") == 0
        await check(stack, listener, idle, version, reuse=False)
        await check(stack, listener, idle, version, reuse=True)
        await listener.stop()
        assert not listener._tls_tickets.entries
        assert listener._tls_tickets._expiry is None
        with pytest.raises(RuntimeError, match="active"):
            listener.rotate_tls_ticket_keys()
        await first.send(b"old")
        assert (await peer.receive(3, 3, timeout=3)).data == b"old"


@pytest.mark.asyncio
@HOSTS
@TLS
@pytest.mark.parametrize("option", ["capacity", "lifetime", "isolate"])
async def test_server_disables_resumption(host, version, option, managed):
    pre = server(host, version, capacity=3)
    if option == "isolate":
        pre.set_property("isolateSession", True)
    else:
        getattr(pre.security_parameters, "set_session_cache_" + option)(0)
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, pre)
        sender = client(host, version, port)
        for _ in range(2):
            conn, _ = await check(stack, listener, sender, version, reuse=False)
            session = tls(conn).session
            assert not session or not session.has_ticket
        assert listener.get_property("tlsSessionCacheSize") == 0
        assert listener._tls_tickets._expiry is None


@pytest.mark.asyncio
@HOSTS
@TLS
async def test_bounded_cache_evicts_least_recently_used(host, version, managed):
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server(host, version, capacity=2))
        a, b, c = [client(host, version, port) for _ in range(3)]
        for sender, reuse in ((a, False), (b, False), (a, True), (c, False), (b, False), (c, True)):
            await check(stack, listener, sender, version, reuse=reuse)
            assert 0 < listener.get_property("tlsSessionCacheSize") <= 2


@pytest.mark.asyncio
@HOSTS
@TLS
async def test_fractional_server_expiry_while_client_still_has_ticket(host, version, managed):
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server(host, version, lifetime=0.25))
        sender = client(host, version, port)
        first, _ = await check(stack, listener, sender, version, reuse=False)
        assert tls(first).session.has_ticket
        assert listener.get_property("tlsSessionCacheSize") == 1
        async with asyncio.timeout(3):
            while listener._tls_tickets.entries:
                await asyncio.sleep(.01)
        assert listener._tls_tickets._expiry is None
        entry, = sender.connection_context._tls_client_sessions._entries.values()
        assert entry.valid() and entry.capture() is not None
        await check(stack, listener, sender, version, reuse=False)
        await check(stack, listener, sender, version, reuse=True)


@pytest.mark.asyncio
@HOSTS
@TLS
async def test_concurrent_clients_rotate_without_sharing_or_losing_data(host, version, managed):
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, server(host, version, capacity=6))
        clients = [client(host, version, port) for _ in range(6)]

        async def wave(reuse):
            connections = await asyncio.gather(*(pre.initiate(timeout=5) for pre in clients))
            for idx, conn in enumerate(connections):
                stack.push_async_callback(conn.close)
                await conn.send(bytes([idx]))
            for _ in connections:
                peer = await listener.accept(timeout=3)
                stack.push_async_callback(peer.close)
                assert resumed(peer) is reuse
                await peer.send((await peer.receive(1, 1, timeout=3)).data)
            for idx, conn in enumerate(connections):
                assert (await conn.receive(1, 1, timeout=3)).data == bytes([idx])
                assert resumed(conn) is reuse
            assert listener.get_property("tlsSessionCacheSize") == 6

        await wave(False)
        await wave(True)
        listener.rotate_tls_ticket_keys()
        await wave(False)
        await wave(True)


@pytest.mark.asyncio
@HOSTS
@TLS
async def test_restart_same_port_and_policy_change_do_not_reuse(host, version, pki, managed):
    pre = parameters(host, version, server=True, identities=[pki[RSA]["server"]])
    pre.security_parameters.set_session_cache_capacity(5)
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, pre)
        sender = parameters(host, version, server=False, port=port, roots=[pki[RSA]["root"]])
        first, _ = await check(stack, listener, sender, version, reuse=False)
        assert tls(first).session.has_ticket
    pre.local_endpoint.with_port(port)
    async with AsyncExitStack() as stack:
        listener, _ = await listen(stack, pre)
        await check(stack, listener, sender, version, reuse=False)
        await check(stack, listener, sender, version, reuse=True)
    pre.security_parameters.add_trust_ca(pki[EC]["root"])
    async with AsyncExitStack() as stack:
        listener, _ = await listen(stack, pre)
        await rejected(stack, sender, listener)
        sender.security_parameters.set_identities(pki[EC]["client"])
        for _ in range(2):
            await check(stack, listener, sender, version, reuse=False)


@pytest.mark.asyncio
@HOSTS
@TLS
async def test_shared_budget_but_distinct_view_keys_and_atomic_rotation(host, version, managed, monkeypatch):
    pre = template("tls-tcp")
    pre.security_parameters.set_allowed_security_protocols([version])
    pre.security_parameters.set_session_cache_capacity(2)
    attach(pre, host, work={"networkId": "one"}, outside={})
    async with AsyncExitStack() as stack:
        listener = await pre.listen(timeout=4)
        stack.push_async_callback(listener.stop)
        work, outside = (endpoints(listener)[name] for name in ("work", "outside"))
        sender = client(host, version, work.port)
        conn, _ = await check(stack, listener, sender, version, reuse=False)
        obj = tls(conn)
        session = obj.session
        assert session.has_ticket
        # A stock client deliberately offers the work ticket on the other view.
        with offer_session(obj.context, "localhost", (obj.context, session)):
            reader, writer = await asyncio.open_connection(host, outside.port, server_hostname="localhost",
                                                           ssl=obj.context)
        stack.callback(writer.close)
        peer = await listener.accept(timeout=3)
        stack.push_async_callback(peer.close)
        assert not resumed(peer) and not writer.get_extra_info("ssl_object").session_reused
        await peer.send(b"outside")
        assert await asyncio.wait_for(reader.readexactly(7), 3) == b"outside"
        assert listener.get_property("tlsSessionCacheSize") == 2
        with monkeypatch.context() as patch:
            def unavailable():
                raise ssl.SSLError("failed to create replacement")
            patch.setattr(listener._binding_records[-1]["tls_binding"], "prepare", unavailable)
            with pytest.raises(ssl.SSLError):
                listener.rotate_tls_ticket_keys()
        assert listener.get_property("tlsTicketGeneration") == 0
        assert listener.get_property("tlsSessionCacheSize") == 2
        await check(stack, listener, sender, version, reuse=True)
        attach(pre, host, work={"networkId": "two"}, outside={})
        await reconcile(listener)
        assert listener.get_property("tlsSessionCacheSize") == 1
        assert endpoints(listener)["work"].port == work.port
        await check(stack, listener, sender, version, reuse=False)
        listener.rotate_tls_ticket_keys()
        assert not listener._tls_tickets.entries


@pytest.mark.asyncio
@HOSTS
@TLS
async def test_stock_client_cannot_resume_mutual_authentication(host, version, pki):
    pre = parameters(host, version, server=True, identities=[pki[RSA]["server"]], roots=[pki[EC]["root"]])
    pre.security_parameters.set_session_cache_capacity(5)
    ctx = ssl.create_default_context(cafile=pki[RSA]["root"])
    ctx.load_cert_chain(pki[EC]["client_pem"])
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, pre)
        cached = None
        for _ in range(2):
            with offer_session(ctx, "localhost", cached):
                reader, writer = await asyncio.open_connection(host, port, ssl=ctx, server_hostname="localhost")
            stack.callback(writer.close)
            peer = await listener.accept(timeout=3)
            stack.push_async_callback(peer.close)
            await peer.send(b"hello")
            assert await asyncio.wait_for(reader.readexactly(5), 3) == b"hello"
            obj = writer.get_extra_info("ssl_object")
            assert not obj.session_reused and not resumed(peer)
            assert tls(peer).getpeercert(binary_form=True) == pki[EC]["client_der"]
            if obj.session:
                cached = ctx, obj.session


@pytest.mark.asyncio
@HOSTS
@TLS
async def test_external_signer_stays_fresh_with_server_cache_limits(host, version, pki):
    pytest.importorskip("pytaps.tls_external", exc_type=ImportError)
    token = Token(pki[RSA]["server"])
    pre = parameters(host, version, server=True, identities=[token.bundle()])
    pre.security_parameters.set_session_cache_capacity(8)
    pre.security_parameters.set_session_cache_lifetime(600)
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, pre)
        sender = parameters(host, version, server=False, port=port, roots=[pki[RSA]["root"]])
        for _ in range(2):
            await check(stack, listener, sender, version, reuse=False)
        assert len(token.calls) == 2
        assert not listener._tls_tickets.entries


@pytest.mark.asyncio
@HOSTS
@TLS
async def test_failed_handshake_and_large_transfer_after_resumption(host, version, managed):
    pre = server(host, version, capacity=2)
    pre.security_parameters.set_supported_groups(["x25519"])
    pre.security_parameters.set_signature_algorithms(RSA)
    async with AsyncExitStack() as stack:
        listener, port = await listen(stack, pre)
        denied = client(host, version, port)
        denied.security_parameters.with_server_name("elsewhere.invalid")
        with pytest.raises(ssl.SSLCertVerificationError):
            await denied.initiate(timeout=3)
        assert not listener._tls_tickets.entries
        assert not listener._accepted_connections
        sender = client(host, version, port)
        await check(stack, listener, sender, version, reuse=False)
        conn, peer = await check(stack, listener, sender, version, reuse=True)
        payload = bytes(range(256)) * 1024
        for src, dst in ((peer, conn), (conn, peer)):
            await src.send(payload)
            received = bytearray()
            while len(received) < len(payload):
                part = await dst.receive(1, 65536, timeout=4)
                assert part.data
                received.extend(part.data)
            assert received == payload


@pytest.mark.parametrize("value", [float("inf"), float("nan"), -float("inf")])
def test_nonfinite_cache_lifetime_is_invalid(value):
    with pytest.raises(ValueError):
        taps.SecurityParameters().set_session_cache_lifetime(value)


@pytest.mark.asyncio
async def test_unavailable_ticket_controls_only_filter_managed_listeners(monkeypatch):
    pre = server("127.0.0.1", "TLS1.3")
    monkeypatch.setattr(tls_listener, "available", lambda: False)
    original = pre._available_protocols(listener=True)
    assert "tls-tcp" in original
    pre.security_parameters.set_session_cache_capacity(5)
    assert pre._available_protocols(listener=True) == original - {"tls-tcp"}
    assert "tls-tcp" in pre._available_protocols()


@pytest.mark.asyncio
async def test_late_expiry_timer_does_not_evict_a_valid_ticket(monkeypatch):
    loop = asyncio.get_running_loop()
    now = loop.time()
    monkeypatch.setattr(loop, "time", lambda: now)
    params = taps.SecurityParameters()
    params.set_session_cache_capacity(2)
    params.set_session_cache_lifetime(10)
    cache = tls_listener.TicketCache(params, loop)
    scope = object()
    cache.remember(scope, b"old")
    now += 5
    cache.remember(scope, b"valid")
    assert cache.use(scope, b"old", single_use=False)
    now += 6
    cache.remember(scope, b"new")
    assert cache.use(scope, b"valid", single_use=True)
    assert not cache.use(scope, b"old", single_use=True)
    cache.retire(scope)
    assert cache._expiry is None
