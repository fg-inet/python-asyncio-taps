"""RFC 9622 section 6.3.5: explicit suites constrain actual handshakes."""
import asyncio
import ssl
from pathlib import Path

import pytest

import pytaps as taps


KEYS = Path(__file__).parent / "keys"
RSA128 = "ECDHE-RSA-AES128-GCM-SHA256"
RSA256 = "ECDHE-RSA-AES256-GCM-SHA384"
AES128 = "TLS_AES_128_GCM_SHA256"


def remote(port, protocol):
    return (taps.RemoteEndpoint().with_hostname("localhost").with_address("127.0.0.1")
            .with_port(port).with_protocol(protocol))


@pytest.mark.parametrize("invalid", [[], "", "DEFAULT", [AES128, "unknown"]])
def test_cipher_list_does_not_silently_widen(invalid):
    security = taps.SecurityParameters.opportunistic().set_cipher_suites([AES128])
    with pytest.raises(ValueError):
        security.set_cipher_suites(invalid)
    assert security.cipher_suites == (AES128,)
    assert security.eligible_protocols(quic_available=True).isdisjoint({"tcp", "udp"})
    with pytest.raises(ValueError, match="ciphersuites"):
        taps.SecurityParameters.disabled().set_cipher_suites(AES128).eligible_protocols(quic_available=True)


@pytest.mark.asyncio
@pytest.mark.parametrize(("setter", "name"), [
    ("add_security_algorithm", "securityAlgorithms"),
    ("add_pre_shared_key", "preSharedKey"),
    ("add_private_key_callback_handle", "privateKeyCallbackHandle"),
])
async def test_unsupported_security_input_fails_before_connect_or_bind(setter, name):
    security = taps.SecurityParameters.opportunistic()
    getattr(security, setter)("fixture-value")
    pre = taps.Preconnection(security_parameters=security,
                             remote_endpoint=remote(1, "tcp"),
                             local_endpoint=taps.LocalEndpoint().with_address("127.0.0.1").with_port(0))
    assert pre.security_context is None
    assert not security.eligible_protocols(quic_available=True)
    if name == "preSharedKey":
        assert "fixture-value" not in repr(pre.get_properties())
    with pytest.raises(taps.UnsatisfiableTransportProperties, match=name):
        await pre.initiate_with_send(b"never send", timeout=1)
    with pytest.raises(taps.UnsatisfiableTransportProperties, match=name):
        await pre.listen(timeout=1)


def test_explicit_tls_version_does_not_admit_plaintext_in_opportunistic_mode():
    security = taps.SecurityParameters.opportunistic()
    security.set_allowed_security_protocols(["TLS1.2"])
    assert security.eligible_protocols(quic_available=True) == {"tls-tcp"}


@pytest.mark.asyncio
async def test_tls13_candidate_eligibility_matches_runtime():
    security = taps.SecurityParameters().set_cipher_suites(AES128)
    pre = taps.Preconnection(security_parameters=security)
    assert "quic" in security.eligible_protocols(quic_available=True)
    if hasattr(ssl.SSLContext, "set_ciphersuites"):
        assert pre.security_context.minimum_version == ssl.TLSVersion.TLSv1_3
        assert {s["name"] for s in pre.security_context.get_ciphers()
                if s["protocol"] == "TLSv1.3"} == {AES128}
    elif any(s["name"] != AES128 for s in ssl.create_default_context().get_ciphers()
             if s["protocol"] == "TLSv1.3"):
        assert pre.security_context is None
        assert "tls-tcp" not in pre._available_protocols()
    security.set_allowed_security_protocols(["TLS1.2"])
    assert not security.eligible_protocols(quic_available=True)


@pytest.mark.asyncio
async def test_tls_peer_observes_allowed_cipher_and_rejects_disjoint_list():
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(KEYS / "localhost.pem")
    tls.set_ciphers(RSA256)
    observed = asyncio.Queue()

    async def accepted(reader, writer):
        negotiated = writer.get_extra_info("ssl_object")
        observed.put_nowait((negotiated.version(), negotiated.cipher()[0], await reader.readexactly(2)))
        writer.close()
        await writer.wait_closed()

    async with await asyncio.start_server(accepted, "127.0.0.1", 0, ssl=tls) as server:
        for suite in (RSA128, RSA256):
            security = taps.SecurityParameters().set_cipher_suites(suite)
            security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
            endpoint = remote(server.sockets[0].getsockname()[1], "tls-tcp")
            pre = taps.Preconnection(remote_endpoint=endpoint, security_parameters=security)
            if suite == RSA128:
                with pytest.raises((ConnectionError, ssl.SSLError)):
                    await pre.initiate_with_send(b"no", timeout=3)
                assert observed.empty()
            else:
                conn = await pre.initiate_with_send(b"ok", timeout=3)
                try:
                    assert await asyncio.wait_for(observed.get(), 3) == ("TLSv1.2", RSA256, b"ok")
                finally:
                    await conn.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("tls13", [False, True], ids=["tls12", "tls13"])
async def test_tcp_listener_enforces_cipher_policy(tls13):
    client = ssl.create_default_context(cafile=str(KEYS / "MyRootCA.pem"))
    if tls13 and not hasattr(client, "set_ciphersuites"):
        # All provider-enabled 1.3 suites can still be honored by disabling
        # 1.2; the strict-subset case above must reject this same backend.
        allowed = [s["name"] for s in client.get_ciphers() if s["protocol"] == "TLSv1.3"]
    else:
        allowed = [AES128 if tls13 else RSA256]
    security = taps.SecurityParameters().set_cipher_suites(allowed)
    security.add_identity(str(KEYS / "localhost.pem"))
    local = taps.LocalEndpoint().with_address("127.0.0.1").with_port(0).with_protocol("tls-tcp")
    listener = await taps.Preconnection(local_endpoint=local, security_parameters=security).listen(timeout=3)
    async def connect():
        return await asyncio.wait_for(asyncio.open_connection(
            "127.0.0.1", listener.local_endpoint.port, ssl=client, server_hostname="localhost"
        ), 3)

    try:
        client.maximum_version = ssl.TLSVersion.TLSv1_2
        client.set_ciphers(RSA128)
        with pytest.raises((ConnectionError, ssl.SSLError)):
            await connect()
        if tls13:
            client.maximum_version = ssl.TLSVersion.TLSv1_3
        else:
            client.set_ciphers(RSA256)
        _, writer = await connect()
        conn = await listener.accept(timeout=3)
        try:
            session = writer.get_extra_info("ssl_object")
            assert session.version() == ("TLSv1.3" if tls13 else "TLSv1.2")
            assert session.cipher()[0] in allowed
        finally:
            conn.close()
            writer.close()
            await writer.wait_closed()
            await conn.wait_closed(timeout=3)
    finally:
        await listener.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("listener_role", [False, True], ids=["initiator", "listener"])
async def test_quic_negotiated_cipher_with_stock_peer(listener_role):
    quic = pytest.importorskip("aioquic.asyncio")
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.tls import CipherSuite

    security = taps.SecurityParameters().set_cipher_suites(AES128)
    peer = QuicConfiguration(is_client=listener_role, alpn_protocols=["taps"])
    if listener_role:
        security.add_identity(str(KEYS / "localhost.pem"))
        local = taps.LocalEndpoint().with_address("127.0.0.1").with_port(0).with_protocol("quic")
        listener = await taps.Preconnection(local_endpoint=local, security_parameters=security).listen(timeout=3)
        peer.load_verify_locations(cafile=str(KEYS / "MyRootCA.pem"))
        peer.server_name = "localhost"
        port = listener.quic_association.bound_port()
        try:
            peer.cipher_suites = [CipherSuite.AES_256_GCM_SHA384]
            with pytest.raises(ConnectionError):
                async with quic.connect("127.0.0.1", port, configuration=peer):
                    pytest.fail("disjoint QUIC handshake succeeded")
            peer.cipher_suites.append(CipherSuite.AES_128_GCM_SHA256)
            async with quic.connect("127.0.0.1", port, configuration=peer) as protocol:
                assert protocol._quic.tls.key_schedule.cipher_suite == CipherSuite.AES_128_GCM_SHA256
        finally:
            await listener.stop()
    else:
        from aioquic.asyncio.protocol import QuicConnectionProtocol
        from aioquic.quic.events import StreamDataReceived

        observed = asyncio.Queue()

        class Peer(QuicConnectionProtocol):
            def quic_event_received(self, event):
                if isinstance(event, StreamDataReceived) and event.data:
                    observed.put_nowait((self._quic.tls.key_schedule.cipher_suite, event.data))

        security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
        peer.load_cert_chain(KEYS / "localhost.pem", KEYS / "localhost.pem")
        peer.cipher_suites = [CipherSuite.AES_256_GCM_SHA384]
        server = await quic.serve("127.0.0.1", 0, configuration=peer, create_protocol=Peer)
        try:
            port = server._transport.get_extra_info("sockname")[1]
            pre = taps.Preconnection(remote_endpoint=remote(port, "quic"), security_parameters=security)
            with pytest.raises(ConnectionError):
                await pre.initiate_with_send(b"no", timeout=3)
            assert observed.empty()
            peer.cipher_suites.append(CipherSuite.AES_128_GCM_SHA256)
            conn = await pre.initiate(timeout=3)
            try:
                await conn.send(b"ok")
                assert await asyncio.wait_for(observed.get(), 3) == (CipherSuite.AES_128_GCM_SHA256, b"ok")
            finally:
                await conn.close()
        finally:
            server.close()
