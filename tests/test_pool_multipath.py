"""Concurrent pool policies. Real loopback sockets with logical interface labels."""
import asyncio

import pytest
from test_listener_views import HOSTS, LO, PROTOCOLS as ALL_PROTOCOLS, V4
from test_pool import LengthPrefixFramer, service
from test_quic_integration import _wait_until

from pytaps import network_views

pytestmark = pytest.mark.asyncio
PROTOCOLS = pytest.mark.parametrize("protocol", ["tcp", "tls-tcp", "udp"])


def configure(pre, mode="Aggregate"):
    pre.transport_properties.add_pvd_preference("vpn", "require")
    pre.set_property("multipath", "Active")
    pre.set_property("multipathPolicy", mode)


def update(pre, addresses, *, devices=("alpha", "beta"), network="corp", expensive=False):
    pre.connection_context.apply_system_policy({"interfaces": {
        device: {
            "addresses": [address],
            "relativeCost": "high" if expensive and device == "alpha" else "normal",
            "metered": expensive and device == "alpha",
            "views": {
                "work": {"pvdId": "vpn", "networkId": network if device == "beta" else "corp"},
                "outside": {"pvdId": "public", "networkId": "corp"},
            },
        }
        for device, address in zip(("alpha", "beta"), addresses) if device in devices
    }})


def paths(pool):
    return {entry["interface"] for entry in pool.get_property("poolPaths")}


def observe(member, rate, rtt):
    member.connection_context.record_performance_observation(
        member.local_endpoint.address, (member.remote_endpoint.address, member.remote_endpoint.port),
        member.protocol, network_id=member._performance_network_id(), rtt=rtt, send_throughput_bps=rate,
    )


@pytest.fixture
def loopback(monkeypatch):
    bind = network_views.bind_socket

    def on_loopback(sock, scope):
        bind(sock, scope._replace(interface=LO) if scope else None)

    monkeypatch.setattr(network_views, "bind_socket", on_loopback)


@HOSTS
@ALL_PROTOCOLS
@pytest.mark.parametrize("initial", ["Handover", "Aggregate", "Interactive"])
async def test_cloned_pools_reconcile_live_group_policy(loopback, host, protocol, initial):
    async with service(protocol, host) as (pre, _, stack):
        configure(pre, initial)
        pre.set_property("isolateSession", True)
        update(pre, (host, host))
        parent = await pre.initiate(pool_size=2, timeout=4)
        stack.push_async_callback(parent.close)
        parent.set_property("connPriority", 50)
        child = await parent.clone(connection_properties={"multipathPolicy": "Aggregate", "connPriority": 9})
        stack.push_async_callback(child.close)
        await child.wait_ready(timeout=4)
        pools = (parent, child)
        if initial != "Handover":
            assert paths(child) == {"alpha", "beta"}
        assert parent.get_property("multipathPolicy") == "Aggregate"
        await _wait_until(lambda: all(paths(p) == {"alpha", "beta"} for p in pools))
        if protocol == "quic":
            def associations(pool):
                return {m.local_endpoint.interface: m.quic_association for m in pool._pool._live}

            assert len(set(associations(parent).values())) == 2
            assert associations(parent) == associations(child)
        parent.set_property("multipathPolicy", "Interactive")
        assert child.get_property("propertyEffects")["multipathPolicy"] == "enforced-interactive"
        update(pre, (host, host), network="unrelated")
        await _wait_until(lambda: all(paths(p) == {"alpha"} and p.get_property("poolSize") == 2 for p in pools))
        update(pre, (host, host))
        await _wait_until(lambda: all(paths(p) == {"alpha", "beta"} for p in pools))
        if protocol == "quic":
            assert associations(parent) == associations(child)
        assert all(m.get_property("connPriority") == 9 for m in child._pool._members)
        assert all(m.get_property("connPriority") == 50 for m in parent._pool._members)
        child.default_property("multipathPolicy")
        await _wait_until(lambda: all(paths(p) == {"alpha"} and p.get_property("poolSize") == 2 for p in pools))
        await parent.close_group()
        assert not pre.connection_context._policy_dependents


@HOSTS
@ALL_PROTOCOLS
async def test_live_pool_policies_loss_recovery_and_vpn(loopback, host, protocol):
    async with service(protocol, host) as (pre, accept, stack):
        configure(pre)
        pre.set_property("isolateSession", True)
        update(pre, (host, host))
        pool = await pre.initiate(pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        assert paths(pool) == {"alpha", "beta"}
        assert pool.get_property("propertyEffects")["multipathPolicy"] == "enforced-aggregate"
        peers = []
        for data in (b"one", b"two"):
            await pool.send(data)
            peer = await accept()
            assert (await peer.receive(timeout=2)).data == data
            peers.append(peer)
        first, second = pool._pool._members
        assert [p.remote_endpoint.port for p in peers] == [first.local_endpoint.port, second.local_endpoint.port]
        pool.set_property("multipathPolicy", "Interactive")
        update(pre, (host, host), expensive=True)
        await pool.send(b"cheap")
        assert (await peers[1].receive(timeout=2)).data == b"cheap"
        pending = asyncio.create_task(pool.receive(timeout=3))
        update(pre, (host, host), devices=("beta",))
        await _wait_until(lambda: paths(pool) == {"beta"})
        assert first._is_terminal() and pool.local_endpoint.interface == "beta"
        await peers[1].send(b"survived")
        assert (await pending).data == b"survived"
        await _wait_until(lambda: pool.get_property("poolSize") == 2)
        update(pre, (host, host))
        await _wait_until(lambda: paths(pool) == {"alpha", "beta"})
        pool.set_property("multipathPolicy", "Handover")
        await _wait_until(lambda: pool.get_property("poolSize") == 2 and paths(pool) == {"beta"})
        pool.set_property("multipathPolicy", "Aggregate")
        await _wait_until(lambda: paths(pool) == {"alpha", "beta"})
        update(pre, (host, host), network="unrelated")
        await _wait_until(lambda: paths(pool) == {"alpha"} and pool.get_property("poolSize") == 2)
        assert all(m.local_endpoint._attachment.pvd == "vpn" for m in pool._pool._members)
        assert sum(e["name"] == "ready" for e in pool.get_event_history()) == 1
        await pool.close()
        assert not pool._pool._readers and not pool._pool._reapers and not pool._pool._repair
        assert not pool._pool._members and not pool._send_calls and not pre.connection_context._policy_dependents


@HOSTS
async def test_weighted_bytes_latency_and_cost(loopback, host):
    async with service("udp", host) as (pre, accept, stack):
        configure(pre)
        update(pre, (host, host))
        pool = await pre.initiate(pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        alpha, beta = pool._pool._members
        observe(alpha, 4_000_000, .004)
        observe(beta, 12_000_000, .025)
        peers = {}
        for batch in range(5):
            for index in range(8):
                await pool.send(bytes([8 * batch + index]) * 100)
            await _wait_until(lambda: not pool._send_calls)
        for _ in range(2):
            peer = await accept()
            peers[peer.remote_endpoint.port] = peer
        slow, fast = (peers[m.local_endpoint.port] for m in (alpha, beta))
        payloads = [(await peer.receive(timeout=1)).data for peer, n in [(slow, 10), (fast, 30)] for _ in range(n)]
        assert sorted(data[0] for data in payloads) == list(range(40))
        pool.set_property("multipathPolicy", "Interactive")
        await pool.send(b"quick")
        assert (await slow.receive(timeout=1)).data == b"quick"
        update(pre, (host, host), expensive=True)
        await pool.send(b"cheap")
        assert (await fast.receive(timeout=1)).data == b"cheap"


@ALL_PROTOCOLS
async def test_path_group_caps_and_rollback(loopback, protocol, monkeypatch):
    async with service(protocol) as (pre, accept, stack):
        configure(pre)
        update(pre, (V4, V4))
        pool = await pre.initiate(pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        pool.set_property("maxSendRate", 32)
        pool.set_property("maxRecvRate", 32)
        first, second = pool._pool._members
        assert first.connection_group is not second.connection_group
        with monkeypatch.context() as patch:
            change = second.connection_group.set_property

            def reject(prop, value, **kw):
                if value == 64:
                    raise OSError("second path rejected")
                change(prop, value, **kw)

            patch.setattr(second.connection_group, "set_property", reject)
            with pytest.raises(OSError, match="second path"):
                pool.set_property("maxSendRate", 64)
        assert all(m.get_property("maxSendRate") == 32 for m in (first, second, pool))
        assert pool._pool._send_window.byte_limit == 4
        now = asyncio.get_running_loop().time
        start = now()
        await pool.send(b"1111")
        a = await accept()
        assert (await a.receive(timeout=2)).data == b"1111"
        await pool.send(b"2222")
        b = await accept()
        assert (await b.receive(timeout=2)).data == b"2222"
        assert now() - start >= .99
        await a.send(b"aaaa")
        start = now()
        assert (await pool.receive(timeout=2)).data == b"aaaa"
        pool.set_property("multipathPolicy", "Interactive")
        await b.send(b"bbbb")
        assert (await pool.receive(timeout=2)).data == b"bbbb"
        assert now() - start >= .99


@HOSTS
async def test_concurrent_modes_require_a_pool_for_quic(loopback, host):
    async with service("quic", host) as (pre, accept, stack):
        configure(pre, "Handover")
        update(pre, (host, host))
        stream = await pre.initiate(timeout=4)
        stack.push_async_callback(stream.close)
        for mode in ("Aggregate", "Interactive"):
            with pytest.raises(NotImplementedError):
                stream.set_property("multipathPolicy", mode)
            assert stream.get_property("multipathPolicy") == "Handover"


@pytest.mark.parametrize("stop", ["abort", "finish"])
async def test_live_handover_keeps_assigned_work_abortable(loopback, stop):
    entered, release = asyncio.Event(), asyncio.Event()
    attempts = []

    class Gate(LengthPrefixFramer):
        async def new_sent_message(self, connection, data, context, end_of_message):
            attempts.append((connection.local_endpoint.interface, data))
            if data == b"pending":
                entered.set()
                await release.wait()
            return await super().new_sent_message(connection, data, context, end_of_message)

    async with service("tcp") as (pre, accept, stack):
        configure(pre)
        update(pre, (V4, V4))
        pre.framers = [Gate()]
        pool = await pre.initiate(pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        a, b = await accept(), await accept()
        await pool.send(b"one")
        await pool.send(b"pending")
        await asyncio.wait_for(entered.wait(), 2)
        assert (await a.receive(timeout=1)).data == b"one"
        pool.set_property("multipathPolicy", "Handover")
        await pool.send(b"primary")
        assert (await a.receive(timeout=1)).data == b"primary"
        if stop == "abort":
            pool.abort()
        else:
            release.set()
            assert (await b.receive(timeout=2)).data == b"pending"
            await _wait_until(lambda: paths(pool) == {"alpha"})
            await pool.close()
        await pool.wait_closed(timeout=2)
        assert attempts == [("alpha", b"one"), ("beta", b"pending"), ("alpha", b"primary")]
        assert not pool._send_calls and not pool._pool._reapers


@pytest.mark.parametrize("stop", ["close", "abort", "network", "policy"])
@pytest.mark.parametrize("protocol", ["tls-tcp", "quic"])
async def test_pending_secondary_open_is_cancelled(loopback, stop, protocol):
    entered, cancelled = asyncio.Event(), asyncio.Event()

    class Gate(LengthPrefixFramer):
        async def start(self, connection):
            if connection.local_endpoint.interface == "beta":
                entered.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()

    async with service(protocol) as (pre, _, stack):
        configure(pre)
        update(pre, (V4, V4), devices=("alpha",))
        pre.framers = [Gate()]
        pool = await pre.initiate(pool_size=2, timeout=4)
        stack.push_async_callback(pool.close)
        update(pre, (V4, V4))
        await asyncio.wait_for(entered.wait(), 2)
        if stop == "network":
            update(pre, (V4, V4), network="unrelated")
        elif stop == "policy":
            pool.set_property("multipathPolicy", "Handover")
        elif stop == "abort":
            pool.abort()
        else:
            await pool.close()
        await asyncio.wait_for(cancelled.wait(), 2)
        if stop in {"network", "policy"}:
            assert paths(pool) == {"alpha"} and pool.get_property("poolSize") == 2
            await pool.close()
        await pool.wait_closed(timeout=2)
        assert not pool._pool._joining and not pool._pool._reapers and not pool._pool._repair
