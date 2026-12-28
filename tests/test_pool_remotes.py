"""Remote failover and scheduling with independent loopback services."""
import asyncio
import socket

import pytest
from test_listener_views import HOSTS, PROTOCOLS as ALL_PROTOCOLS, V4
from test_pool import LengthPrefixFramer, service
from test_pool_clone import clone_pool, identify, open_pool
from test_pool_handover import configure, echo, policy
from test_pool_multipath import PROTOCOLS, observe
from test_quic_integration import _wait_until

import pytaps as taps

pytestmark = pytest.mark.asyncio
STREAMS = pytest.mark.parametrize("protocol", ["tcp", "tls-tcp"])


def ports(pool):
    return {path["remotePort"] for path in pool.get_property("poolPaths")}


def refused(host):
    # Reserve the port without listening. Never race for a guessed unused port.
    sock = socket.socket(socket.AF_INET if host == V4 else socket.AF_INET6)
    sock.bind((host, 0))
    return sock


async def collect(primary, secondary, count):
    """Read the actual split instead of blocking on an assumed next destination."""
    deliveries = [[], []]
    readers = {asyncio.create_task(peer.receive()): i for i, peer in enumerate((primary, secondary))}
    try:
        async with asyncio.timeout(3):
            while sum(map(len, deliveries)) < count:
                ready, _ = await asyncio.wait(readers, return_when=asyncio.FIRST_COMPLETED)
                for task in ready:
                    side = readers.pop(task)
                    deliveries[side].append(bytes(task.result().data))
                    peer = (primary, secondary)[side]
                    readers[asyncio.create_task(peer.receive())] = side
    except TimeoutError:
        pytest.fail(f"Timed out after deliveries {deliveries!r}")
    finally:
        for task in readers:
            task.cancel()
        await asyncio.gather(*readers, return_exceptions=True)
    return deliveries


@HOSTS
@PROTOCOLS
async def test_loss_without_remove_remote(host, protocol):
    async with (service(protocol, host) as (pre, accept, stack),
                service(protocol, host) as (other, backup, _)):
        configure(pre, host)
        pool = await open_pool(pre, stack)
        peers = await identify(pool, accept, b"old")
        child = await clone_pool(pool, stack)
        siblings = await identify(child, accept, b"child")
        pool.add_remote([other.remote_endpoint])
        before = pool.get_property("currentPath")
        changes = []

        async def change(old, new, connection):
            changes.append((old, new, connection))

        pool.on_path_change(change)
        pending = asyncio.create_task(pool.receive(timeout=4))
        await _wait_until(lambda: bool(pool._receive_waiters))
        # UDP has no peer FIN. Report an actual socket loss, not silence.
        for conn in list(pool._pool._members) if protocol == "udp" else peers:
            conn.abort("lost")
        await _wait_until(lambda: pool._pool._handover or pool.remote_endpoint.port == other.remote_endpoint.port)
        await pool.send(b"next")
        peer = await backup()
        assert (await peer.receive(timeout=2)).data == b"next"
        await peer.send(b"recovered")
        assert (await pending).data == b"recovered"
        await _wait_until(lambda: pool.get_property("poolSize") == 2)
        # One socket may survive briefly on the original peer, changing
        # only the ephemeral local port before remote failover.
        switches = [(old["remote"], new, conn) for old, new, conn in changes if old["remote"] != new["remote"]]
        assert switches == [(before["remote"], pool.get_property("currentPath"), pool)]
        assert ports(pool) == {other.remote_endpoint.port}
        assert ports(child) == {pre.remote_endpoint.port}
        await child.send(b"still here")
        assert (await siblings[0].receive(timeout=2)).data == b"still here"
        await pool.close_group()
        assert not pre.connection_context._policy_dependents
        for conn in (pool, child):
            assert not conn._pool._members and not conn._pool._readers and not conn._pool._reapers
            assert not conn._pool._held and not conn._pool._joining and not conn._send_calls


@HOSTS
@STREAMS
async def test_refused_then_listening_with_expiration_and_shared_rate(host, protocol):
    with refused(host) as sock:
        async with service(protocol, host) as (pre, accept, stack):
            configure(pre, host)
            pool = await open_pool(pre, stack)
            peers = await identify(pool, accept, b"old")
            child = await clone_pool(pool, stack)
            siblings = await identify(child, accept, b"child")
            target = pre.remote_endpoint.clone().with_port(sock.getsockname()[1])
            pool.add_remote([target])
            pool.set_property("maxSendRate", 32)
            start = asyncio.get_running_loop().time()
            await child.send(b"debt")
            assert (await siblings[0].receive(timeout=2)).data == b"debt"
            for peer in peers:
                peer.abort("lost")
            await _wait_until(lambda: pool._pool._handover)
            await pool.send(b"late", taps.MessageContext(lifetime=.04))
            await pool.send(b"next")
            await _wait_until(lambda: any(e["name"] == "pool_path_failed" for e in pool.get_event_history()))
            await _wait_until(lambda: any(e["name"] == "expired" for e in pool.get_event_history()))
            sources = []
            async with echo(sock, protocol, sources):
                assert (await pool.receive(timeout=3)).data == b"next"
                assert asyncio.get_running_loop().time() - start >= .98
                assert sources == [host] and pool.remote_endpoint.port == target.port
                assert not pool._pool._held and not pool._send_calls
                await pool.close_group()


@HOSTS
@STREAMS
async def test_assigned_send_fails_once_and_held_send_survives(host, protocol):
    started, opening, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    attempts, completed = [], []

    class Gate(LengthPrefixFramer):
        async def start(self, connection):
            if connection.remote_endpoint.port == other.remote_endpoint.port:
                opening.set()
                await release.wait()

        async def new_sent_message(self, connection, data, context, end_of_message):
            attempts.append(data)
            if data == b"assigned":
                started.set()
                await asyncio.Event().wait()
            return await super().new_sent_message(connection, data, context, end_of_message)

    async def failed(context, reason, connection):
        completed.append(("failed", context.message_id))

    async def sent(context, connection):
        completed.append(("sent", context.message_id))

    async with (service(protocol, host) as (pre, accept, stack),
                service(protocol, host) as (other, backup, _)):
        configure(pre, host)
        pre.framers = [Gate()]
        pool = await open_pool(pre, stack)
        peers = [await accept(), await accept()]
        pool.add_remote([other.remote_endpoint])
        pool.on_sent(sent)
        pool.on_send_error(failed)
        first = await pool.send(b"assigned")
        await asyncio.wait_for(started.wait(), 2)
        for peer in peers:
            peer.abort("disconnected")
        await asyncio.wait_for(opening.wait(), 3)
        second = await pool.send(b"held")
        assert len(pool._pool._held) == 1
        release.set()
        peer = await backup()
        assert (await peer.receive(timeout=2)).data == b"held"
        await pool.close()
        assert attempts == [b"assigned", b"held"]
        assert sorted(completed) == [("failed", first), ("sent", second)]
        assert not pool._pool._held and not pool._send_calls


@HOSTS
@ALL_PROTOCOLS
async def test_backup_cannot_cross_view_or_identity(host, protocol):
    async with (service(protocol, host) as (pre, accept, stack),
                service(protocol, host) as (other, _, _)):
        configure(pre, host)
        pre.set_property("multipathPolicy", "Aggregate")
        pool = await open_pool(pre, stack)
        peers = await identify(pool, accept, b"old")
        pool.add_remote([other.remote_endpoint.clone().with_network_view("outside"),
                         other.remote_endpoint.clone().with_hostname("other.invalid")])
        assert not list(pool._pool._alternatives())
        pool._pool.HANDOVER_TIMEOUT = .25
        for member in list(pool._pool._members) if protocol == "udp" else peers:
            member.abort("lost")
        await pool.wait_closed(timeout=2)
        assert pool.remote_endpoint.port == pre.remote_endpoint.port
        assert not pool._pool._members and not pool._pool._reapers
        assert not any(e["name"] == "pool_path_failed" for e in pool.get_event_history())


@HOSTS
@pytest.mark.parametrize("stop", ["withdraw", "vpn", "abort"])
async def test_cancel_pending_remote_open(host, stop):
    entered, cancelled = asyncio.Event(), asyncio.Event()

    class Gate(LengthPrefixFramer):
        async def start(self, connection):
            if connection.remote_endpoint.port == other.remote_endpoint.port:
                entered.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()

    async with (service("tls-tcp", host) as (pre, _, stack),
                service("tls-tcp", host) as (other, _, _)):
        configure(pre, host)
        pre.set_property("multipathPolicy", "Interactive")
        pre.framers = [Gate()]
        pool = await open_pool(pre, stack)
        original = list(pool._pool._members)
        pool.add_remote([other.remote_endpoint])
        await asyncio.wait_for(entered.wait(), 3)
        assert pool._pool._members == original
        if stop == "withdraw":
            pool.remove_remote([other.remote_endpoint])
        elif stop == "vpn":
            policy(pre, host, network="different")
        else:
            pool.abort()
        await asyncio.wait_for(cancelled.wait(), 2)
        if stop == "withdraw":
            assert pool._pool._members == original
        if stop == "vpn":
            await _wait_until(lambda: pool._pool._handover)
            await pool.send(b"not public")
            assert pool._pool._held and not list(pool._pool._alternatives())
        pool.abort()
        await pool.wait_closed(timeout=3)
        assert not pool._pool._joining and not pool._pool._held and not pool._send_calls
        assert not pool._pool._reapers and not pool._pool._repair and not pool._pool._readers
        assert not pre.connection_context._policy_dependents


@HOSTS
@STREAMS
async def test_refused_backup_does_not_hide_next(host, protocol):
    with refused(host) as closed:
        async with (service(protocol, host) as (pre, accept, stack),
                    service(protocol, host) as (other, backup, _)):
            pre.set_property("multipath", "Active")
            pool = await open_pool(pre, stack)
            peers = await identify(pool, accept, b"before")
            pool.add_remote([other.remote_endpoint.clone().with_port(closed.getsockname()[1]), other.remote_endpoint])
            for peer in peers:
                peer.abort("lost")
            await _wait_until(lambda: pool._pool._handover or pool.remote_endpoint.port == other.remote_endpoint.port)
            await pool.send(b"once")
            assert (await (await backup()).receive(timeout=2)).data == b"once"
            assert pool.remote_endpoint.port == other.remote_endpoint.port
            assert any(event["name"] == "pool_path_failed" for event in pool.get_event_history())


@HOSTS
@ALL_PROTOCOLS
async def test_concurrent_remotes_and_clones(host, protocol):
    async with (service(protocol, host) as (pre, accept, stack),
                service(protocol, host) as (other, backup, _)):
        configure(pre, host)
        pre.set_property("multipathPolicy", "Aggregate")
        pool = await open_pool(pre, stack)
        original = await identify(pool, accept, b"before")
        remote = other.remote_endpoint
        pool.add_remote([remote, remote.clone()])
        await _wait_until(lambda: len(ports(pool)) == 2)
        assert ports(pool) == {pre.remote_endpoint.port, remote.port}
        child = await clone_pool(pool, stack)
        assert ports(child) == ports(pool)
        for index, conn in enumerate((pool, child)):
            a, b = conn._pool._members
            observe(a, 4_000_000, .09)
            observe(b, 12_000_000, .001)
            for i in range(8):
                # Sent does not mean TLS or the kernel has drained. Aggregate
                # intentionally favors the less busy path over its rate weight.
                await _wait_until(lambda: not any(conn._pool._scheduler._backlog(m) for m in (a, b)))
                await conn.send(bytes([index, i]))
                await _wait_until(lambda: not conn._send_calls)
            primary = original[0] if not index else await accept()
            secondary = await backup()
            slow, fast = await collect(primary, secondary, 8)
            assert (len(slow), len(fast)) == (2, 6), (slow, fast)
            assert sorted(slow + fast) == [bytes([index, i]) for i in range(8)]
            await secondary.send(b"response")
            reply = await conn.receive(timeout=2)
            assert reply.data == b"response" and reply.context.remote_port == remote.port
        pool.set_property("multipathPolicy", "Interactive")
        # Refresh the latency inputs after the stream ACKs and reply.
        observe(a, 4_000_000, .4)
        observe(b, 12_000_000, .001)
        await child.send(b"fast")
        assert await collect(primary, secondary, 1) == [[], [b"fast"]]
        pool.remove_remote([remote])
        assert ports(pool) == {pre.remote_endpoint.port}
        assert len(ports(child)) == 2
        child.remove_remote([pre.remote_endpoint])
        assert ports(child) == {remote.port}
        assert child.remote_endpoint.port == remote.port
        await child.send(b"promoted")
        assert (await secondary.receive(timeout=2)).data == b"promoted"
        await pool.close_group()
        assert not pre.connection_context._policy_dependents


@HOSTS
@PROTOCOLS
async def test_secondary_loss_rejoins_and_promotion_keeps_receive_budget(host, protocol):
    async with (service(protocol, host) as (pre, accept, stack),
                service(protocol, host) as (other, backup, _)):
        configure(pre, host)
        pre.set_property("multipathPolicy", "Aggregate")
        pool = await open_pool(pre, stack)
        primary, _ = await identify(pool, accept, b"old")
        pool.add_remote([other.remote_endpoint])
        await _wait_until(lambda: len(ports(pool)) == 2)
        for data in (b"first", b"second"):
            await pool.send(data)
        peer = await backup()
        assert {(await primary.receive(timeout=2)).data, (await peer.receive(timeout=2)).data} == {
            b"first", b"second"}
        old_primary, old_backup = pool._pool._members
        (old_backup if protocol == "udp" else peer).abort("secondary lost")
        await _wait_until(lambda: old_backup not in pool._pool._members)
        await _wait_until(lambda: len(ports(pool)) == 2)
        assert pool._pool._members[0] is old_primary
        pool.set_property("maxRecvRate", 32)
        await primary.send(b"debt")
        start = asyncio.get_running_loop().time()
        assert (await pool.receive(timeout=2)).data == b"debt"
        (old_primary if protocol == "udp" else primary).abort("primary lost")
        await _wait_until(lambda: pool.remote_endpoint.port == other.remote_endpoint.port)
        pool.set_property("multipathPolicy", "Handover")
        await pool.send(b"promoted")
        fresh = await backup()
        assert (await fresh.receive(timeout=2)).data == b"promoted"
        await fresh.send(b"next")
        assert (await pool.receive(timeout=2)).data == b"next"
        assert asyncio.get_running_loop().time() - start >= .98
        assert ports(pool) == {other.remote_endpoint.port}
        assert not any(e["name"] == "pool_handover_started" for e in pool.get_event_history())


@HOSTS
@STREAMS
async def test_unavailable_concurrent_backup_does_not_evict_or_starve(host, protocol):
    with refused(host) as closed:
        async with (service(protocol, host) as (pre, _, stack),
                    service(protocol, host) as (other, _, _)):
            configure(pre, host)
            pre.set_property("multipathPolicy", "Interactive")
            pool = await open_pool(pre, stack)
            old = list(pool._pool._members)
            bad = other.remote_endpoint.clone().with_port(closed.getsockname()[1])
            pool.add_remote([bad, other.remote_endpoint])
            await _wait_until(lambda: any(e["name"] == "pool_repair_failed" for e in pool.get_event_history()))
            assert pool._pool._members == old
            await _wait_until(lambda: len(ports(pool)) == 2)
            assert ports(pool) == {pre.remote_endpoint.port, other.remote_endpoint.port}
            assert old[0] in pool._pool._members and old[1] not in pool._pool._members
            await old[1].wait_closed(timeout=2)
            pool.set_property("multipathPolicy", "Handover")
            await _wait_until(lambda: pool.get_property("poolSize") == 2)
            assert ports(pool) == {pre.remote_endpoint.port}


@HOSTS
async def test_quic_stream_resets_do_not_trigger_remote_failover(host):
    async with (service("quic", host) as (pre, _, stack),
                service("quic", host) as (other, _, _)):
        configure(pre, host)
        pool = await open_pool(pre, stack)
        pool.add_remote([other.remote_endpoint])
        assert any(pool._pool._alternatives())
        association = pool._pool._members[0].quic_association
        for member in list(pool._pool._members):
            member.abort("reset")
        await pool.wait_closed(timeout=3)
        assert pool.remote_endpoint.port == pre.remote_endpoint.port
        assert not association._client_transports and not pool._pool._held


@HOSTS
async def test_quic_loss_replaces_association_on_explicit_backup(host):
    async with (service("quic", host) as (pre, accept, stack),
                service("quic", host) as (other, backup, _)):
        configure(pre, host)
        pool = await open_pool(pre, stack)
        pool.add_remote([other.remote_endpoint])
        child = await clone_pool(pool, stack)
        peers = await identify(pool, accept, b"old")
        await identify(child, accept, b"sibling")
        association = pool._pool._members[0].quic_association
        await peers[0].quic_association.abort_association("lost")
        await _wait_until(lambda: all(c.get_property("poolSize") == 2 and ports(c) == {other.remote_endpoint.port}
                                      for c in (pool, child)))
        replacements = {m.quic_association for c in (pool, child) for m in c._pool._live}
        assert len(replacements) == 1 and association not in replacements
        for index, conn in enumerate((pool, child)):
            await identify(conn, backup, bytes([index]))
        await pool.close_group()
        assert not association._client_transports and not pool._pool._held
        assert not replacements.pop()._client_transports
