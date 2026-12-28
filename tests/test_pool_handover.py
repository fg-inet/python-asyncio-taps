"""Path loss, security boundaries and delivery across a pooled handover."""
import asyncio
import os
import socket
import ssl
from contextlib import asynccontextmanager

import pytest
from test_listener_views import HOSTS, KEYS, LO, PROTOCOLS, V4, attach, template
from test_pool import service
from test_pool_multipath import loopback as loopback, paths, update as update_paths
from test_quic_integration import _wait_until

import pytaps as taps
from examples.framer_example.lengthPrefixFramer import LengthPrefixFramer

pytestmark = pytest.mark.asyncio


def policy(pre, host, *, available=True, network="corp"):
    attach(pre, host, work={"pvdId": "vpn", "networkId": network, "available": available},
           outside={"pvdId": "public", "networkId": "corp"})


def configure(pre, host, multipath="Active"):
    policy(pre, host)
    pre.transport_properties.add_pvd_preference("vpn", "require")
    pre.set_property("multipath", multipath)
    pre.set_property("isolateSession", True)


async def connected(pre, accept, stack):
    pool = await pre.initiate(pool_size=2, timeout=4)
    stack.push_async_callback(pool.close)
    peers = []
    for data in (b"one", b"two"):
        await pool.send(data)
        peer = await accept()
        assert (await peer.receive(timeout=2)).data == data
        peers.append(peer)
    return pool, peers


@PROTOCOLS
@HOSTS
async def test_loss_then_recovery_preserves_connection_and_pending_receive(protocol, host):
    async with service(protocol, host) as (pre, accept, stack):
        configure(pre, host)
        pool, peers = await connected(pre, accept, stack)
        before = pool.get_property("currentPath")
        original = list(pool._pool._members)
        paths = []

        async def change(old, new, connection):
            paths.append((old, new, connection))

        pool.on_path_change(change)
        waiting = asyncio.create_task(pool.receive(timeout=4))
        policy(pre, host, available=False)
        await _wait_until(lambda: pool.get_property("systemPolicyAdaptationInProgress"))
        await pool.send(b"stale", taps.MessageContext(lifetime=.04))
        await pool.send(b"held")
        # A same-address VPN with another identity cannot take over.
        policy(pre, host, network="other")
        await _wait_until(lambda: any(e["name"] == "expired" for e in pool.get_event_history()))
        assert not paths and not waiting.done() and len(pool._send_calls) == 1
        policy(pre, host)
        await _wait_until(lambda: bool(paths))
        after = pool.get_property("currentPath")
        assert paths == [(before, after, pool)] and before != after
        assert pool.local_endpoint._attachment.pvd == "vpn"
        assert pool.local_endpoint._attachment.network == "corp"
        if protocol == "quic":
            assert pool._pool._members == original
            assert original[0].quic_association.path_validation_successes == 1
            peer = peers[0]
        else:
            assert all(m._is_terminal() for m in original)
            peer = await accept()
        assert (await peer.receive(timeout=1)).data == b"held"
        await peer.send(b"reply")
        assert (await waiting).data == b"reply"
        await _wait_until(lambda: pool.get_property("poolSize") == 2)
        assert sum(e["name"] == "ready" for e in pool.get_event_history()) == 1
        await pool.close()
        assert not pool._pool._held and not pool._pool._readers and not pool._pool._members
        assert not pool._pool._handover and not pool._pool._repair
        assert not pool.connection_context.connection_groups


@PROTOCOLS
@pytest.mark.parametrize("multipath", ["Disabled", "Passive"])
async def test_no_active_path_change_without_permission(protocol, multipath):
    async with service(protocol) as (pre, accept, stack):
        configure(pre, V4, multipath)
        pool, _ = await connected(pre, accept, stack)
        policy(pre, V4, available=False)
        await pool.wait_closed(timeout=2)
        assert not any(e["name"] == "pool_handover_started" for e in pool.get_event_history())


@PROTOCOLS
@pytest.mark.parametrize("stop", ["timeout", "close", "abort"])
async def test_no_public_fallback_and_teardown_of_held_sends(protocol, stop):
    async with service(protocol) as (pre, accept, stack):
        configure(pre, V4)
        pool, _ = await connected(pre, accept, stack)
        members = list(pool._pool._members)
        pool._pool.HANDOVER_TIMEOUT = .2
        policy(pre, V4, available=False)
        await _wait_until(lambda: pool._pool._handover is not None)
        await pool.send(b"private", taps.MessageContext(lifetime=20))
        assert pool._pool._held
        if stop == "close":
            pool.enqueue_message(b"queued")
            await asyncio.wait_for(pool.close(), 2)
        elif stop == "abort":
            pool.abort()
        await pool.wait_closed(timeout=2)
        assert all(m._is_terminal() for m in members)
        assert not pool._pool._held and not pool._send_calls
        assert not pool._pool._handover and not pool._pool._readers and not pool._pool._reapers
        assert not pre.connection_context._policy_dependents
        assert sum(e["name"] == "send_error" for e in pool.get_event_history()) == (2 if stop == "close" else 1)
        if protocol == "quic":
            assert not members[0].quic_association._client_transports


@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp", "udp"])
async def test_interrupted_send_is_not_replayed_on_another_path(protocol):
    started = asyncio.Event()
    attempts = []

    class Block(LengthPrefixFramer):
        async def new_sent_message(self, connection, data, context, end_of_message):
            attempts.append(data)
            if data == b"uncertain":
                started.set()
                await asyncio.Event().wait()
            if protocol == "udp":
                return data
            return await super().new_sent_message(connection, data, context, end_of_message)

    async with service(protocol) as (pre, accept, stack):
        configure(pre, V4)
        pre.framers = [Block()]
        pool, _ = await connected(pre, accept, stack)
        await pool.send(b"uncertain")
        await asyncio.wait_for(started.wait(), 1)
        policy(pre, V4, available=False)
        await _wait_until(lambda: pool._pool._handover is not None)
        await pool.send(b"safe")
        policy(pre, V4)
        peer = await accept()
        assert (await peer.receive(timeout=2)).data == b"safe"
        assert attempts == [b"one", b"two", b"uncertain", b"safe"]
        assert sum(e["name"] == "send_error" for e in pool.get_event_history()) == 1


async def test_quic_inflight_stream_survives_validation_without_replay():
    started, release = asyncio.Event(), asyncio.Event()
    writes = []

    class Gate(LengthPrefixFramer):
        async def new_sent_message(self, connection, data, context, end_of_message):
            writes.append(data)
            if data == b"in-flight":
                started.set()
                await release.wait()
            return await super().new_sent_message(connection, data, context, end_of_message)

    async with service("quic") as (pre, accept, stack):
        configure(pre, V4)
        pre.framers = [Gate()]
        pool, peers = await connected(pre, accept, stack)
        await pool.send(b"in-flight")
        await asyncio.wait_for(started.wait(), 1)
        policy(pre, V4, available=False)
        await _wait_until(lambda: pool._pool._handover is not None)
        await pool.send(b"held")
        policy(pre, V4)
        await _wait_until(lambda: pool._pool._handover is None)
        release.set()
        assert (await peers[0].receive(timeout=2)).data == b"in-flight"
        assert (await peers[1].receive(timeout=2)).data == b"held"
        assert writes == [b"one", b"two", b"in-flight", b"held"]
        assert not pool._send_calls


@HOSTS
async def test_quic_unacknowledged_data_survives_pool_handover(host, monkeypatch):
    async with service("quic", host) as (pre, accept, stack):
        configure(pre, host)
        pool, peers = await connected(pre, accept, stack)
        old_port = pool.local_endpoint.port
        protocol = peers[0].quic_association.protocol
        receive = protocol.datagram_received
        dropped = asyncio.Event()
        payload = b"q" * 800
        completions = []

        def drop_old_path(data, addr):
            # Discard packets at the peer socket, before QUIC can ACK them.
            if addr[1] == old_port:
                if len(data) > len(payload):
                    dropped.set()
                return
            receive(data, addr)

        async def sent(context, connection):
            completions.append(context.message_id)

        monkeypatch.setattr(protocol, "datagram_received", drop_old_path)
        pool.on_sent(sent)
        first = await pool.send(payload)
        await asyncio.wait_for(dropped.wait(), 2)
        policy(pre, host, available=False)
        await _wait_until(lambda: pool._pool._handover is not None)
        policy(pre, host)
        assert (await peers[0].receive(timeout=3)).data == payload
        await _wait_until(lambda: pool._pool._handover is None)
        assert pool.local_endpoint.port != old_port
        other = await pool.send(b"other")
        last = await pool.send(b"last")
        assert (await peers[1].receive(timeout=2)).data == b"other"
        assert (await peers[0].receive(timeout=2)).data == b"last"
        assert completions == [first, other, last]


async def test_quic_vpn_withdrawn_during_validation_does_not_commit(monkeypatch):
    async with service("quic") as (pre, accept, stack):
        configure(pre, V4)
        pool, _ = await connected(pre, accept, stack)
        pool._pool.HANDOVER_TIMEOUT = .6
        association = pool._pool._members[0].quic_association
        validate = association._await_migration_validation
        before = pool.get_property("currentPath")

        async def withdraw(timeout):
            await validate(timeout)
            policy(pre, V4, network="unrelated")
            await asyncio.sleep(0)

        monkeypatch.setattr(association, "_await_migration_validation", withdraw)
        policy(pre, V4, available=False)
        await _wait_until(lambda: pool._pool._handover is not None)
        await pool.send(b"never")
        policy(pre, V4)
        await pool.wait_closed(timeout=2)
        assert association.path_validation_failures == 1
        assert pool.get_property("currentPath") == before
        assert not pool._send_calls and not association._client_transports
        assert sum(e["name"] == "sent" for e in pool.get_event_history()) == 2


@HOSTS
async def test_quic_association_lost_during_handover_fails_held_send(host):
    async with service("quic", host) as (pre, accept, stack):
        configure(pre, host)
        pool, _ = await connected(pre, accept, stack)
        association = pool._pool._members[0].quic_association
        policy(pre, host, available=False)
        await _wait_until(lambda: pool._pool._handover is not None)
        await pool.send(b"never")
        await association.abort_association("peer gone")
        await pool.wait_closed(timeout=2)
        assert "QUIC association lost" in pool.get_property("lastError")
        assert sum(e["name"] == "send_error" for e in pool.get_event_history()) == 1
        assert not pool._pool._handover and not pool._pool._members
        assert not pool._send_calls and not association._client_transports


@HOSTS
async def test_loss_during_validation_uses_authenticated_alternative(host, loopback, monkeypatch):
    async with service("quic", host) as (pre, accept, stack):
        configure(pre, host)
        update_paths(pre, (host, host))
        pool, _ = await connected(pre, accept, stack)
        lost = pool._pool._members[0].quic_association
        entered, release = asyncio.Event(), asyncio.Event()

        async def hold_validation(timeout):
            entered.set()
            await release.wait()
            raise ConnectionError("association disappeared during path validation")

        monkeypatch.setattr(lost, "_await_migration_validation", hold_validation)
        update_paths(pre, (host, host), devices=("beta",))
        await asyncio.wait_for(entered.wait(), 2)
        await pool.send(b"held")
        await lost.abort_association("lost")
        await _wait_until(lambda: not pool._pool._live)
        release.set()
        peer = await accept()
        assert (await peer.receive(timeout=2)).data == b"held"
        await _wait_until(lambda: pool.get_property("poolSize") == 2)
        assert paths(pool) == {"beta"}
        new = {m.quic_association for m in pool._pool._live}
        assert len(new) == 1 and lost not in new
        assert all(m.local_endpoint.network_view == "work" for m in pool._pool._live)
        await pool.close_group()
        assert not lost._client_transports and not new.pop()._client_transports


@HOSTS
async def test_quic_validation_timeout_retries_without_another_policy_event(host, monkeypatch):
    async with service("quic", host) as (pre, accept, stack):
        configure(pre, host)
        pool, peers = await connected(pre, accept, stack)
        association = pool._pool._members[0].quic_association
        receive = association.migration_datagram_received
        pool._pool.PATH_TIMEOUT = 1
        dropped = []

        def drop_first_path(token, data, addr):
            if not association.path_validation_failures:
                dropped.append(token)
                return
            receive(token, data, addr)

        monkeypatch.setattr(association, "migration_datagram_received", drop_first_path)
        policy(pre, host, available=False)
        await _wait_until(lambda: pool._pool._handover is not None)
        await pool.send(b"once")
        policy(pre, host)
        assert (await peers[0].receive(timeout=3)).data == b"once"
        assert len(set(dropped)) == 1
        assert association.path_validation_failures == association.path_validation_successes == 1
        assert len(association._client_transports) == 1
        assert pool.connection_group.path_change_count == 1
        assert not pool._send_calls


@asynccontextmanager
async def echo(sock, protocol, sources):
    """Run on a socket in the peer namespace and observe actual sources."""
    loop = asyncio.get_running_loop()
    if protocol in ("tcp", "tls-tcp"):
        writers = set()

        async def respond(reader, writer):
            writers.add(writer)
            try:
                while data := await reader.read(4096):
                    sources.append(writer.get_extra_info("peername")[0])
                    writer.write(data)
                    await writer.drain()
            except (OSError, ssl.SSLError):
                pass
            finally:
                writers.discard(writer)
                writer.close()

        context = None
        if protocol == "tls-tcp":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(KEYS / "localhost.pem")
            context.set_alpn_protocols(["taps-test"])
        async with await asyncio.start_server(respond, sock=sock, ssl=context):
            try:
                yield
            finally:
                for writer in tuple(writers):
                    writer.transport.abort()
        return

    if protocol == "udp":
        class DatagramEcho(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                sources.append(addr[0])
                self.transport.sendto(data, addr)

        backend = DatagramEcho()
    else:
        from aioquic.asyncio import QuicConnectionProtocol
        from aioquic.asyncio.server import QuicServer
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.quic.events import StreamDataReceived

        class StreamEcho(QuicConnectionProtocol):
            def datagram_received(self, data, addr):
                self.source = addr[0]
                super().datagram_received(data, addr)

            def quic_event_received(self, event):
                if isinstance(event, StreamDataReceived) and event.data:
                    sources.append(self.source)
                    self._quic.send_stream_data(event.stream_id, event.data)

        config = QuicConfiguration(is_client=False, alpn_protocols=["taps-test"])
        config.load_cert_chain(KEYS / "localhost.pem", KEYS / "localhost.pem")
        backend = QuicServer(configuration=config, create_protocol=StreamEcho)
    transport, _ = await loop.create_datagram_endpoint(lambda: backend, sock=sock)
    try:
        yield
    finally:
        if protocol == "quic":
            backend.close()
        transport.close()
        await asyncio.sleep(0)


def link_state(up):
    # The helper only controls the peer end of alpha inside the disposable namespace.
    with socket.socket(fileno=os.dup(int(os.environ["PYTAPS_POOL_LINK"]))) as control:
        control.settimeout(3)
        control.sendall(b"U" if up else b"D")
        assert control.recv(1) == b"K"


@pytest.mark.skipif("PYTAPS_PAIR_tcp_4_0" not in os.environ, reason="requires independent relay addresses")
@PROTOCOLS
@pytest.mark.parametrize("version,addresses", [
    (4, ("192.0.2.2", "198.51.100.2")), (6, ("2001:db8:1::2", "2001:db8:2::2")),
])
async def test_wire_remote_pair(protocol, version, addresses):
    key = f"PYTAPS_PAIR_{protocol}_{version}"
    first, second = [], []
    with (socket.socket(fileno=int(os.environ[key + "_0"])) as a,
          socket.socket(fileno=int(os.environ[key + "_1"])) as b):
        primary, port = a.getsockname()[:2]
        alternate = b.getsockname()[0]
        pre = template(protocol, server=False, host=primary, port=port)
        pre.transport_properties.ignore("preserveOrder")
        if protocol != "udp":
            pre.add_framer(LengthPrefixFramer())
        pre.transport_properties.add_pvd_preference("vpn", "require")
        pre.set_property("multipath", "Active")
        pre.set_property("multipathPolicy", "Aggregate")
        update_paths(pre, addresses, devices=("alpha",))
        async with echo(a, protocol, first), echo(b, protocol, second):
            pool = await pre.initiate(pool_size=2, timeout=4)
            try:
                pool.add_remote([pre.remote_endpoint.clone().with_address(alternate).with_interface("beta")])
                update_paths(pre, addresses)
                await _wait_until(lambda: {p["remoteAddress"] for p in pool.get_property("poolPaths")}
                                  == {primary, alternate})
                for data in (b"one", b"two"):
                    await pool.send(data)
                    assert (await pool.receive(timeout=2)).data == data
                assert first == [addresses[0]] and second == [addresses[1]]
                pool.remove_remote([pool.remote_endpoint])
                assert pool.remote_endpoint.address == alternate
                await pool.send(b"survivor")
                assert (await pool.receive(timeout=2)).data == b"survivor"
                assert first == [addresses[0]] and second == [addresses[1]] * 2
            finally:
                await pool.close_group()
            assert not pool._pool._members and not pool._pool._readers and not pool._pool._reapers


@PROTOCOLS
@HOSTS
@pytest.mark.parametrize("independent", [False, pytest.param(True, marks=pytest.mark.skipif(
    "PYTAPS_POOL_LINK" not in os.environ, reason="requires linux_quic_handover.sh"))])
async def test_wire_paths_and_aggregate_windows(protocol, host, independent):
    v6 = ":" in host
    if independent:
        ips = ("2001:db8:1::2", "2001:db8:2::2") if v6 else ("192.0.2.2", "198.51.100.2")
        key = f"PYTAPS_POOL_{protocol}_{6 if v6 else 4}"
        sock = socket.socket(fileno=int(os.environ[key]))
    else:
        ips = host, host
        kind = socket.SOCK_DGRAM if protocol in ("udp", "quic") else socket.SOCK_STREAM
        sock = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, kind)
        sock.bind((host, 0))
    sources = []
    with sock:
        target, port = sock.getsockname()[:2]
        pre = template(protocol, server=False, host=target, port=port)
        pre.transport_properties.ignore("preserveOrder")
        if protocol != "udp":
            pre.add_framer(LengthPrefixFramer())
        pre.transport_properties.add_pvd_preference("vpn", "require")
        pre.set_property("multipath", "Active")
        pre.set_property("maxSendRate", 64)

        def update(*indices):
            state = {}
            for index in indices:
                device = ("alpha", "beta")[index] if independent else LO
                state[device] = {"views": {
                    "work": {"addresses": [ips[index]], "networkId": "corp", "pvdId": "vpn"},
                    "outside": {"addresses": [ips[index]], "pvdId": "public"},
                }}
            pre.connection_context.apply_system_policy({"interfaces": state})

        async with echo(sock, protocol, sources):
            update(0)
            pool = await pre.initiate(pool_size=2, timeout=4)
            original = list(pool._pool._members)
            now = asyncio.get_running_loop().time
            try:
                child = await pool.clone() if protocol == "quic" else None
                start = now()
                for data in (b"1234", b"5678"):
                    await pool.send(data)
                    assert (await pool.receive(timeout=2)).data == data
                    assert sources[-1] == ips[0]
                if independent:
                    link_state(False)
                update()
                await _wait_until(lambda: pool._pool._handover is not None)
                await pool.send(b"next")
                update(1)
                assert (await pool.receive(timeout=4)).data == b"next"
                assert now() - start >= .99
                assert sources[-1] == pool.local_endpoint.address == ips[1]
                await _wait_until(lambda: pool.get_property("poolSize") == 2)
                assert all(m.local_endpoint.address == ips[1] for m in pool._pool._members)
                # Check the two directions separately: a blocked writer
                # must not conceal a reset of the Receive budget.
                pool.default_property("maxSendRate")
                pool.set_property("maxRecvRate", 32)
                if independent:
                    link_state(True)
                    # Handover does not switch back just because alpha recovers.
                    update(0, 1)
                await pool.send(b"stay")
                start = now()
                assert (await pool.receive(timeout=2)).data == b"stay"
                assert sources[-1] == ips[1]
                update()
                await _wait_until(lambda: pool._pool._handover is not None)
                update(0)
                await pool.send(b"back")
                try:
                    reply = await pool.receive(timeout=6)
                except (TimeoutError, ConnectionError) as error:
                    events = [e for e in pool.get_event_history() if e["name"].startswith("pool_")]
                    pytest.fail(f"Return path failed: {error!r}; sources={sources}; events={events}")
                assert reply.data == b"back"
                assert now() - start >= .99
                assert sources[-1] == pool.local_endpoint.address == ips[0]
                assert pool.connection_group.path_change_count == 2
                if protocol == "quic":
                    assert pool._pool._members == original
                    assert original[0].quic_association.path_validation_successes == 2
                    assert child.get_property("currentPath") == pool.get_property("currentPath")
                    # The parent's "back" consumed the shared four-byte
                    # allowance, even though the next Receive is on a clone.
                    start = now()
                    await child.send(b"also")
                    assert (await child.receive(timeout=3)).data == b"also"
                    assert now() - start >= .98
                    assert sources[-1] == ips[0]
                if independent:
                    # Both links are healthy and advertised. Only the live
                    # Endpoint actions should move packets to beta and back.
                    pool.default_property("maxRecvRate")
                    update(0, 1)
                    for index in (1, 0):
                        target = (taps.LocalEndpoint().with_address(ips[index])
                                  .with_interface(("alpha", "beta")[index]).with_network_view("work"))
                        pool.add_local([target])
                        pool.remove_local([pool.local_endpoint])
                        await pool.send(b"move")
                        assert (await pool.receive(timeout=5)).data == b"move"
                        assert sources[-1] == pool.local_endpoint.address == ips[index]
                        await _wait_until(lambda: pool.get_property("poolSize") == 2)
                        if child is not None:
                            await _wait_until(lambda: child.local_endpoint.address == ips[index])
                            assert original[0].quic_association.path_validation_successes == 4 - index
            finally:
                if independent:
                    link_state(True)
                await pool.close_group()
