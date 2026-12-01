"""RFC 9622 Section 7.3: Resolve discovers NAT bindings via STUN (RFC 8489)."""
import asyncio
import hmac
import os
import socket
import struct
import sys

import pytest

import pytaps as taps
from pytaps import stun


class StunServerProtocol(asyncio.DatagramProtocol):
    """A Binding-Request-only STUN server, enough to exercise the client."""

    def __init__(self, *, password=None, xor=True, respond=True, error=None):
        self.password = password
        self.xor = xor
        self.respond = respond
        self.error = error
        self.requests = []
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        message_type, transaction_id, attributes = stun.parse_message(data)
        self.requests.append((message_type, attributes, addr))
        if not self.respond:
            return
        if self.error is not None:
            body = self._error_attribute(self.error)
            self.transport.sendto(
                self._message(stun.BINDING_ERROR, transaction_id, body),
                addr,
            )
            return
        body = self._address_attribute(addr, transaction_id)
        self.last_response = self._message(stun.BINDING_SUCCESS, transaction_id, body)
        self.transport.sendto(self.last_response, addr)

    @staticmethod
    def _message(message_type, transaction_id, body):
        return (
            struct.pack("!HHI", message_type, len(body), stun.MAGIC_COOKIE)
            + transaction_id
            + body
        )

    @staticmethod
    def _error_attribute(code):
        value = struct.pack("!HBB", 0, code // 100, code % 100) + b"Nope"
        return stun._attribute(stun.ATTR_ERROR_CODE, value)

    def _address_attribute(self, addr, transaction_id):
        address, port = addr[0], addr[1]
        packed = socket.inet_pton(
            socket.AF_INET6 if ":" in address else socket.AF_INET,
            address.split("%")[0],
        )
        family = stun._FAMILY_IPV6 if ":" in address else stun._FAMILY_IPV4
        if self.xor:
            port ^= stun.MAGIC_COOKIE >> 16
            mask = struct.pack("!I", stun.MAGIC_COOKIE) + transaction_id
            packed = bytes(b ^ m for b, m in zip(packed, mask))
            attr = stun.ATTR_XOR_MAPPED_ADDRESS
        else:
            attr = stun.ATTR_MAPPED_ADDRESS
        return stun._attribute(
            attr,
            struct.pack("!BBH", 0, family, port) + packed,
        )


async def _stun_server(**kwargs):
    loop = asyncio.get_running_loop()
    protocol = StunServerProtocol(**kwargs)
    transport, _ = await loop.create_datagram_endpoint(
        lambda: protocol,
        local_addr=("127.0.0.1", 0),
    )
    return transport, protocol, transport.get_extra_info("sockname")[1]


# --- message encoding ---


def test_rfc8489_binding_request_is_well_formed():
    transaction_id = os.urandom(12)
    request = stun.build_binding_request(transaction_id, fingerprint=False)

    message_type, parsed_id, attributes = stun.parse_message(request)

    assert message_type == stun.BINDING_REQUEST
    assert parsed_id == transaction_id
    assert attributes == {}
    # Two leading zero bits and the magic cookie.
    assert struct.unpack("!H", request[:2])[0] & 0xC000 == 0
    assert struct.unpack("!I", request[4:8])[0] == stun.MAGIC_COOKIE


def test_rfc8489_fingerprint_and_credentials_are_attached():
    transaction_id = os.urandom(12)
    request = stun.build_binding_request(
        transaction_id,
        credentials=("alice", "secret"),
    )

    _type, _id, attributes = stun.parse_message(request)

    assert attributes[stun.ATTR_USERNAME] == b"alice"
    assert len(attributes[stun.ATTR_MESSAGE_INTEGRITY]) == 20
    assert len(attributes[stun.ATTR_FINGERPRINT]) == 4


def test_rfc8489_rejects_a_foreign_magic_cookie():
    bogus = struct.pack("!HHI", stun.BINDING_REQUEST, 0, 0xDEADBEEF) + os.urandom(12)

    with pytest.raises(stun.StunError, match="magic cookie"):
        stun.parse_message(bogus)


def test_rfc8489_transaction_id_must_be_96_bits():
    with pytest.raises(stun.StunError, match="96 bits"):
        stun.build_binding_request(b"short")


def test_endpoint_log_representation_omits_stun_credentials():
    endpoint = taps.LocalEndpoint().with_stun_server("localhost", 3478, ("alice", "secret"))
    assert "secret" not in repr(endpoint)


# --- the exchange ---


@pytest.mark.asyncio
@pytest.mark.parametrize("xor", [True, False])
async def test_rfc8489_discovers_the_reflexive_address(xor):
    transport, protocol, port = await _stun_server(xor=xor)
    try:
        server = taps.LocalEndpoint().with_stun_server("127.0.0.1", port)
        address, mapped_port, local_port = await stun.discover_reflexive_address(
            server.stun_server
        )

        assert address == "127.0.0.1"
        # On loopback the mapping is the socket's own address and port.
        assert mapped_port == local_port
        assert protocol.requests, "the server saw no Binding Request"
    finally:
        transport.close()


@pytest.mark.asyncio
async def test_rfc8489_binding_is_discovered_for_a_chosen_local_port():
    """The mapping only describes the port it was learned on."""
    transport, _protocol, port = await _stun_server()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            chosen = probe.getsockname()[1]

        server = taps.LocalEndpoint().with_stun_server("127.0.0.1", port)
        _address, mapped_port, local_port = await stun.discover_reflexive_address(
            server.stun_server,
            local_address="127.0.0.1",
            local_port=chosen,
        )

        assert local_port == chosen
        assert mapped_port == chosen
    finally:
        transport.close()


@pytest.mark.asyncio
async def test_rfc8489_server_error_is_surfaced():
    transport, _protocol, port = await _stun_server(error=401)
    try:
        server = taps.LocalEndpoint().with_stun_server("127.0.0.1", port)
        with pytest.raises(stun.StunError, match="401"):
            await stun.discover_reflexive_address(server.stun_server)
    finally:
        transport.close()


@pytest.mark.asyncio
async def test_rfc8489_retransmits_then_gives_up():
    transport, protocol, port = await _stun_server(respond=False)
    try:
        server = taps.LocalEndpoint().with_stun_server("127.0.0.1", port)
        with pytest.raises(stun.StunError, match="No STUN Binding Response"):
            await stun.discover_reflexive_address(
                server.stun_server,
                attempts=3,
                initial_rto=0.01,
            )
        # Section 6.2.1 of RFC 8489: the request is retransmitted, not sent once.
        assert len(protocol.requests) == 3
    finally:
        transport.close()


# --- Section 7.3: Resolve returns local and server-reflexive candidates ---


@pytest.mark.asyncio
async def test_section_7_3_resolve_returns_reflexive_candidates():
    transport, _protocol, port = await _stun_server()
    try:
        host_candidate = taps.LocalEndpoint().with_address("127.0.0.1").with_port(0)
        stun_candidate = taps.LocalEndpoint().with_stun_server("127.0.0.1", port)
        preconnection = taps.Preconnection(
            local_endpoints=[host_candidate, stun_candidate],
            transport_properties=taps.TransportProperties().allow_unchecked_receive(),
            remote_endpoints=[],
        )

        locals_, remotes = await preconnection.resolve()

        assert remotes == []
        reflexive = [
            endpoint
            for endpoint in locals_
            if getattr(endpoint, "reflexive_local_port", None) is not None
        ]
        assert len(reflexive) == 1, locals_
        candidate = reflexive[0]
        assert candidate.address == "127.0.0.1"
        assert candidate.port == candidate.reflexive_local_port
        # The discovered candidate is what gets signalled, so it must not still
        # carry the STUN server it was learned from.
        assert candidate.stun_server is None
        # The host candidate survives alongside it.
        assert any(
            getattr(endpoint, "reflexive_local_port", None) is None
            for endpoint in locals_
        )
    finally:
        preconnection.release_resolved_bindings()
        transport.close()


@pytest.mark.asyncio
async def test_section_7_3_unreachable_stun_server_leaves_host_candidates(monkeypatch):
    """Resolve degrades to host candidates rather than failing outright."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        dead_port = probe.getsockname()[1]

    stun_candidate = taps.LocalEndpoint().with_stun_server("127.0.0.1", dead_port)
    preconnection = taps.Preconnection(
        local_endpoints=[
            taps.LocalEndpoint().with_address("127.0.0.1").with_port(0),
            stun_candidate,
        ],
        remote_endpoints=[],
    )

    async def fast_discovery(server, **kwargs):
        kwargs.update(attempts=2, initial_rto=0.01)
        return await stun.discover_reflexive_binding(server, **kwargs)

    monkeypatch.setattr("pytaps.preconnection.discover_reflexive_binding", fast_discovery)
    locals_, _remotes = await preconnection.resolve()

    # Resolve still succeeds; the addressed host candidate is unaffected, and
    # the undiscoverable STUN candidate simply contributes nothing.
    assert [endpoint.address for endpoint in locals_] == ["127.0.0.1"]
    assert all(
        getattr(endpoint, "reflexive_local_port", None) is None
        for endpoint in locals_
    )


@pytest.mark.asyncio
async def test_section_7_3_resolved_candidates_feed_add_remote():
    """The peer's resolved candidates are added with AddRemote."""
    transport, _protocol, port = await _stun_server()
    try:
        preconnection = taps.Preconnection(
            local_endpoints=[
                taps.LocalEndpoint().with_stun_server("127.0.0.1", port)
            ],
            transport_properties=taps.TransportProperties().allow_unchecked_receive(),
            remote_endpoints=[],
        )
        locals_, _remotes = await preconnection.resolve()
        # A Local Endpoint that only names a STUN server resolves to its
        # discovered binding, not to an address-less placeholder.
        assert len(locals_) == 1
        assert all(candidate.address is not None for candidate in locals_)

        # Signalled to the peer out of band, then offered back as remotes.
        for candidate in locals_:
            preconnection.add_remote_endpoint(
                taps.RemoteEndpoint()
                .with_address(candidate.address)
                .with_port(candidate.port)
            )

        assert len(preconnection.remote_endpoints) == len(locals_)
    finally:
        preconnection.release_resolved_bindings()
        transport.close()


def _udp_preconnection(stun_port):
    return taps.Preconnection(
        local_endpoint=taps.LocalEndpoint().with_stun_server("127.0.0.1", stun_port),
        transport_properties=taps.TransportProperties().unreliable_datagram().allow_unchecked_receive(),
        security_parameters=taps.SecurityParameters.disabled(),
    )


class PacketQueue(asyncio.DatagramProtocol):
    def __init__(self):
        self.packets = asyncio.Queue()

    def datagram_received(self, data, addr):
        self.packets.put_nowait((data, addr))


_USERNAME = "signaled-peer"
_PASSWORD = "a-session-specific-random-test-key"


def _peer_frame(txid, *, request=False, key=_PASSWORD):
    # Independent wire peer: full STUN SHA-256 integrity, without optional fingerprint.
    kind = stun.BINDING_REQUEST if request else stun.BINDING_SUCCESS
    header = struct.pack("!HHI12s", kind, 0, stun.MAGIC_COOKIE, txid)
    if request:
        body = stun._attribute(stun.ATTR_USERNAME, _USERNAME.encode())
    else:
        body = stun._attribute(stun.ATTR_XOR_MAPPED_ADDRESS,
                               struct.pack("!BBHI", 0, 1, 1234 ^ 0x2112, 0x7f000001 ^ stun.MAGIC_COOKIE))
    signed = header[:2] + struct.pack("!H", len(body) + 36) + header[4:] + body
    return signed + struct.pack("!HH", 0x001c, 32) + hmac.digest(key.encode(), signed, "sha256")


@pytest.mark.asyncio
@pytest.mark.parametrize("app_first", [False, True], ids=["check-first", "app-first"])
async def test_mapped_rendezvous_opens_filtered_path_without_delivering_checks(monkeypatch, app_first):
    # The gate discards peer-first packets until the *STUN source socket*
    # sends to this path. Discovery and application peers are distinct sockets.
    loop = asyncio.get_running_loop()
    discovery, server, port = await _stun_server()
    peer, wire = await loop.create_datagram_endpoint(PacketQueue, local_addr=("127.0.0.1", 0))
    remote = peer.get_extra_info("sockname")
    dropped = asyncio.Event()
    opened = False
    pre = _udp_preconnection(port)

    class Gate(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            nonlocal opened
            retained = server.requests[0][2]
            if addr == remote:
                if opened:
                    gate.sendto(data, retained)
                else:
                    dropped.set()
            elif addr == retained:
                opened = True
                gate.sendto(data, remote)

    gate, _ = await loop.create_datagram_endpoint(Gate, local_addr=("127.0.0.1", 0))
    path = gate.get_extra_info("sockname")
    plain, no_checks = await loop.create_datagram_endpoint(PacketQueue, local_addr=("127.0.0.1", 0))
    conn = task = None
    try:
        (mapped,), _ = await pre.resolve()
        peer.sendto(b"too early", path)
        await asyncio.wait_for(dropped.wait(), 1)
        pre.add_remote_endpoint(taps.RemoteEndpoint().with_address(path[0]).with_port(path[1])
                                .with_rendezvous_check(_USERNAME, _PASSWORD))
        pre.add_remote_endpoint(taps.RemoteEndpoint().with_address("127.0.0.1")
                                .with_port(plain.get_extra_info("sockname")[1]))
        monkeypatch.setattr(stun, "DEFAULT_INITIAL_RTO", 0.1)
        task = asyncio.create_task(pre.rendezvous(timeout=3))
        check, _ = await asyncio.wait_for(wire.packets.get(), 1)
        kind, txid, attrs = stun.parse_message(check)
        assert opened and kind == stun.BINDING_REQUEST and attrs[stun.ATTR_USERNAME] == _USERNAME.encode()
        assert _PASSWORD.encode() not in check
        unsigned = _peer_frame(txid, request=True)
        assert attrs[0x001c] == unsigned[-32:]
        # Neither an unrelated transaction nor a bad MAC ends the retries.
        peer.sendto(_peer_frame(os.urandom(12)), path)
        peer.sendto(_peer_frame(txid, key="incorrect"), path)
        with socket.socket(type=socket.SOCK_DGRAM) as stranger:
            stranger.sendto(_peer_frame(txid), (mapped.address, mapped.port))
        assert (await asyncio.wait_for(wire.packets.get(), 1))[0] == check
        if not app_first:
            peer.sendto(_peer_frame(txid), path)
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(wire.packets.get(), 0.3)
        assert not task.done() and no_checks.packets.empty()
        peer.sendto(b"first application message", path)
        conn = await task
        assert conn.local_endpoint.port == mapped.reflexive_local_port
        assert [e["name"] for e in conn.get_event_history()].count("rendezvous_done") == 1
        peer.sendto(_peer_frame(txid), path)  # A late first or duplicate response must not leak after handoff.
        peer.sendto(b"second", path)
        assert (await conn.receive(timeout=1)).data == b"first application message"
        assert (await conn.receive(timeout=1)).data == b"second"
        with pytest.raises(asyncio.TimeoutError):
            await conn.receive(timeout=0.05)
        await conn.send(b"reply")
        assert (await asyncio.wait_for(wire.packets.get(), 1))[0] == b"reply"
    finally:
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if conn is not None:
            await conn.close()
        pre.release_resolved_bindings()
        for transport in (plain, peer, gate, discovery):
            transport.close()


@pytest.mark.asyncio
async def test_mapped_checks_try_each_agreed_candidate_and_stop_loser(monkeypatch):
    loop = asyncio.get_running_loop()
    discovery, _, port = await _stun_server()
    pre = _udp_preconnection(port)
    peers = []
    task = conn = None
    try:
        (mapped,), _ = await pre.resolve()
        for _ in range(2):
            sock, queue = await loop.create_datagram_endpoint(PacketQueue, local_addr=("127.0.0.1", 0))
            peers.append((sock, queue))
            address, port = sock.get_extra_info("sockname")
            pre.add_remote_endpoint(taps.RemoteEndpoint().with_address(address).with_port(port)
                                    .with_rendezvous_check(_USERNAME, _PASSWORD))
        monkeypatch.setattr(stun, "DEFAULT_INITIAL_RTO", 0.25)
        task = asyncio.create_task(pre.rendezvous(timeout=2))
        probes = await asyncio.wait_for(asyncio.gather(*(q.packets.get() for _, q in peers)), 1)
        assert probes[0][1] == probes[1][1] == (mapped.address, mapped.port)
        assert probes[0][0][8:20] != probes[1][0][8:20]
        peers[1][0].sendto(b"winner", probes[1][1])
        conn = await task
        assert conn.remote_endpoint.port == peers[1][0].get_extra_info("sockname")[1]
        assert (await conn.receive(timeout=1)).data == b"winner"
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(peers[0][1].packets.get(), 0.35)
    finally:
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if conn is not None:
            await conn.close()
        pre.release_resolved_bindings()
        for sock, _ in peers:
            sock.close()
        discovery.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("finish", ["cancel", "timeout"])
async def test_mapped_check_cleanup_releases_socket_and_stops_retries(finish, monkeypatch):
    discovery, _, port = await _stun_server()
    loop = asyncio.get_running_loop()
    peer, wire = await loop.create_datagram_endpoint(PacketQueue, local_addr=("127.0.0.1", 0))
    pre = _udp_preconnection(port)
    try:
        (mapped,), _ = await pre.resolve()
        pre.add_remote_endpoint(taps.RemoteEndpoint().with_address("127.0.0.1")
                                .with_port(peer.get_extra_info("sockname")[1]).with_rendezvous_check(_USERNAME, _PASSWORD))
        monkeypatch.setattr(stun, "DEFAULT_INITIAL_RTO", 0.25)
        task = asyncio.create_task(pre.rendezvous(timeout=0.1 if finish == "timeout" else 3))
        request, source = await asyncio.wait_for(wire.packets.get(), 1)
        assert stun.parse_message(request)[0] == stun.BINDING_REQUEST
        assert source == (mapped.address, mapped.port)
        if finish == "cancel":
            task.cancel()
        with pytest.raises(asyncio.CancelledError if finish == "cancel" else TimeoutError):
            await task
        with socket.socket(type=socket.SOCK_DGRAM) as probe:
            probe.bind(source)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(wire.packets.get(), 0.3)
    finally:
        pre.release_resolved_bindings()
        peer.close()
        discovery.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
@pytest.mark.parametrize("opt_in", [False, True])
async def test_udp_listener_only_reserves_control_for_agreed_peer(opt_in, address):
    loop = asyncio.get_running_loop()
    try:
        peer, wire = await loop.create_datagram_endpoint(PacketQueue, local_addr=(address, 0))
    except OSError:
        if address == "::1":
            pytest.skip("IPv6 loopback unavailable")
        raise
    remote = taps.RemoteEndpoint().with_address(address).with_port(peer.get_extra_info("sockname")[1])
    if opt_in:
        remote.with_rendezvous_check(_USERNAME, _PASSWORD)
        assert _PASSWORD not in repr(remote.clone())
    pre = taps.Preconnection(local_endpoint=taps.LocalEndpoint().with_address(address).with_port(0),
                             remote_endpoint=remote, security_parameters=taps.SecurityParameters.disabled(),
                             transport_properties=taps.TransportProperties().unreliable_datagram().allow_unchecked_receive())
    listener = await pre.listen(timeout=2)
    conn = None
    try:
        addr = (address, listener.local_endpoint.port)
        request = _peer_frame(os.urandom(12), request=True)
        if opt_in:
            peer.sendto(_peer_frame(os.urandom(12), request=True, key="incorrect"), addr)
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(wire.packets.get(), 0.05)
        peer.sendto(request, addr)
        if opt_in:
            response, origin = await asyncio.wait_for(wire.packets.get(), 1)
            kind, txid, attrs = stun.parse_message(response)
            assert origin[:2] == addr and kind == stun.BINDING_SUCCESS and txid == request[8:20]
            assert stun.reflexive_address(attrs, txid) == peer.get_extra_info("sockname")[:2]
            # Strip FINGERPRINT and adjust length independently to check the response HMAC.
            authenticated = response[:2] + struct.pack("!H", len(response) - 28) + response[4:-44]
            assert hmac.compare_digest(attrs[0x001c], hmac.digest(_PASSWORD.encode(), authenticated, "sha256"))
            assert not listener._accepted_connections
            peer.sendto(b"real payload", addr)
        conn = await listener.accept(timeout=1)
        assert (await conn.receive(timeout=1)).data == (b"real payload" if opt_in else request)
        assert wire.packets.empty()
    finally:
        if conn is not None:
            await conn.close()
        await listener.stop()
        peer.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("strict", [False, pytest.param(True, marks=pytest.mark.skipif(
    sys.platform != "linux", reason="IPv4 UDP receive checksum filter requires Linux"))])
async def test_signaled_udp_binding_keeps_queued_payload_and_reply_source(strict):
    server, protocol, port = await _stun_server()
    pre = _udp_preconnection(port)
    if strict:
        pre.transport_properties.require("fullChecksumRecv").set_property("recvChecksumLen", "Full Coverage")
    connection = None
    try:
        with socket.socket(type=socket.SOCK_DGRAM) as peer:
            peer.bind(("127.0.0.1", 0))
            peer.setblocking(False)
            (candidate,), _ = await pre.resolve()
            advertised = (candidate.address, candidate.port)
            assert candidate.protocol == "udp"
            assert advertised == protocol.requests[0][2]
            with socket.socket(type=socket.SOCK_DGRAM) as stranger:
                with pytest.raises(OSError):
                    stranger.bind(advertised)
                stranger.sendto(b"wrong peer", advertised)
            peer.connect(advertised)
            if strict:
                opt = getattr(socket, "SO_NO_CHECK", 11)
                peer.setsockopt(socket.SOL_SOCKET, opt, 1)
                peer.send(b"unchecked during signaling")
                peer.setsockopt(socket.SOL_SOCKET, opt, 0)
            peer.send(b"sent during signaling")
            pre.add_remote_endpoint(taps.RemoteEndpoint().with_address("127.0.0.1")
                                    .with_port(peer.getsockname()[1]).with_protocol("udp"))
            connection = await pre.rendezvous(timeout=2)
            assert (await connection.receive(timeout=2)).data == b"sent during signaling"
            assert "connection_error" not in pre.connection_context.event_counters
            await connection.send(b"reply")
            assert await asyncio.wait_for(asyncio.get_running_loop().sock_recv(peer, 32), 2) == b"reply"
            await connection.close()
            with socket.socket(type=socket.SOCK_DGRAM) as probe:
                probe.bind(advertised)
    finally:
        if connection is not None:
            connection.abort()
        pre.release_resolved_bindings()
        server.close()


@pytest.mark.asyncio
async def test_relaxed_stun_socket_cannot_be_adopted_under_stricter_policy():
    server, _, port = await _stun_server()
    pre = _udp_preconnection(port)
    try:
        (candidate,), _ = await pre.resolve()
        with socket.socket(type=socket.SOCK_DGRAM) as peer:
            peer.bind(("127.0.0.1", 0))
            peer.sendto(b"already queued", (candidate.address, candidate.port))
            pre.add_remote_endpoint(taps.RemoteEndpoint().with_address("127.0.0.1")
                                    .with_port(peer.getsockname()[1]).with_protocol("udp"))
            pre.transport_properties.require("fullChecksumRecv")
            with pytest.raises((ValueError, OSError), match="unchecked|checksum coverage"):
                await pre.rendezvous(timeout=2)
    finally:
        pre.release_resolved_bindings()
        server.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("constraint", ["security", "interface"])
async def test_resolved_socket_does_not_bypass_rendezvous_policy(constraint):
    server, _, port = await _stun_server()
    pre = _udp_preconnection(port)
    pre.local_endpoint.with_protocol("udp")
    try:
        (candidate,), _ = await pre.resolve()
        pre.add_remote_endpoint(taps.RemoteEndpoint().with_address("127.0.0.1")
                                .with_port(port).with_protocol("udp"))
        if constraint == "interface":
            pre.transport_properties.set_property("interface", {(taps.PreferenceLevel.REQUIRE, "missing")})
        else:
            pre.security_parameters = taps.SecurityParameters()
        server.sendto(b"must not establish", (candidate.address, candidate.port))
        with pytest.raises((ValueError, RuntimeError)):
            await pre.rendezvous(timeout=2)
        with socket.socket(type=socket.SOCK_DGRAM) as probe:
            probe.bind((candidate.address, candidate.port))
    finally:
        pre.release_resolved_bindings()
        server.close()


@pytest.mark.asyncio
async def test_cancelled_resolve_releases_already_gathered_bindings(monkeypatch):
    server, _, port = await _stun_server()
    pre = _udp_preconnection(port)
    pre.add_local_endpoint(pre.local_endpoint)
    second_discovery = asyncio.Event()
    first = []

    async def discover(server, **kwargs):
        if first:
            second_discovery.set()
            await asyncio.Future()
        binding = await stun.discover_reflexive_binding(server, **kwargs)
        first.append(binding.local)
        return binding

    monkeypatch.setattr("pytaps.preconnection.discover_reflexive_binding", discover)
    try:
        task = asyncio.create_task(pre.resolve())
        await asyncio.wait_for(second_discovery.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        with socket.socket(type=socket.SOCK_DGRAM) as probe:
            probe.bind(first[0])
    finally:
        server.close()


@pytest.mark.asyncio
async def test_rendezvous_across_a_translated_udp_port():
    # Two UDP sockets model the private and public sides of a one-peer NAT.
    # A private source change must not be allowed to reuse the first mapping.
    loop = asyncio.get_running_loop()
    private_source = None
    reply = loop.create_future()

    class PrivateSide(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            nonlocal private_source
            if private_source is None:
                private_source = addr
            if addr == private_source:
                outside.sendto(data, peer_address)

    class PublicSide(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if addr == peer_address:
                inside.sendto(data, private_source)

    class Peer(StunServerProtocol):
        def datagram_received(self, data, addr):
            if data == b"reply":
                reply.set_result(addr)
            else:
                super().datagram_received(data, addr)

    peer, _ = await loop.create_datagram_endpoint(Peer, local_addr=("127.0.0.1", 0))
    peer_address = peer.get_extra_info("sockname")
    outside, _ = await loop.create_datagram_endpoint(PublicSide, local_addr=("127.0.0.1", 0))
    inside, _ = await loop.create_datagram_endpoint(PrivateSide, local_addr=("127.0.0.1", 0))
    pre = _udp_preconnection(inside.get_extra_info("sockname")[1])
    conn = None
    try:
        (mapped,), _ = await pre.resolve()
        public = (mapped.address, mapped.port)
        assert public == outside.get_extra_info("sockname")
        assert mapped.port != mapped.reflexive_local_port
        pre.add_remote_endpoint(taps.RemoteEndpoint().with_address("127.0.0.1")
                                .with_port(inside.get_extra_info("sockname")[1]))
        peer.sendto(b"arrived through mapping", public)
        conn = await pre.rendezvous(timeout=2)
        assert (await conn.receive(timeout=2)).data == b"arrived through mapping"
        await conn.send(b"reply")
        assert await asyncio.wait_for(reply, 2) == public
        assert conn.local_endpoint.port == private_source[1]
    finally:
        if conn is not None:
            await conn.close()
        pre.release_resolved_bindings()
        for transport in (inside, outside, peer):
            transport.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("finish", ["abandon", "cancel", "timeout"])
async def test_unused_udp_mapping_is_released(finish):
    server, protocol, port = await _stun_server()
    pre = _udp_preconnection(port)
    try:
        (first,), _ = await pre.resolve()
        (candidate,), _ = await pre.resolve()
        if first.port != candidate.port:
            with socket.socket(type=socket.SOCK_DGRAM) as probe:
                probe.bind((first.address, first.port))
        if finish == "abandon":
            pre.clone().release_resolved_bindings()
            with socket.socket(type=socket.SOCK_DGRAM) as probe, pytest.raises(OSError):
                probe.bind((candidate.address, candidate.port))
            pre.release_resolved_bindings()
        else:
            pre.add_remote_endpoint(taps.RemoteEndpoint().with_address("127.0.0.1")
                                    .with_port(port).with_protocol("udp"))
            # A retransmitted discovery response from the *configured peer*
            # is not the first application message, even when STUN is colocated.
            server.sendto(protocol.last_response, (candidate.address, candidate.port))
            task = asyncio.create_task(pre.rendezvous(timeout=0.1 if finish == "timeout" else 2))
            if finish == "cancel":
                await asyncio.sleep(0.02)
                task.cancel()
            with pytest.raises(asyncio.CancelledError if finish == "cancel" else TimeoutError):
                await task
        with socket.socket(type=socket.SOCK_DGRAM) as probe:
            probe.bind((candidate.address, candidate.port))
    finally:
        pre.release_resolved_bindings()
        server.close()


@pytest.mark.external_network
@pytest.mark.asyncio
async def test_section_7_3_public_stun_server_returns_a_binding():
    """Against a real STUN deployment, not our own server."""
    server = taps.LocalEndpoint().with_stun_server("stun.l.google.com", 19302)
    try:
        address, port, local_port = await stun.discover_reflexive_address(
            server.stun_server,
            attempts=2,
            initial_rto=1.0,
        )
    except (stun.StunError, OSError) as exc:
        pytest.skip(f"public STUN server unreachable: {exc}")

    assert port > 0 and local_port > 0
    import ipaddress

    ipaddress.ip_address(address)
