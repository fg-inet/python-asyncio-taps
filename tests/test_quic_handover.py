"""Validated QUIC attachment changes and peer rebinding on real UDP sockets."""
import asyncio
import os
import socket
import sys
from contextlib import asynccontextmanager

import pytest
from test_quic_integration import _close_connections, _quic_properties, _quic_security, _wait_for_path

import pytaps as taps


pytest.importorskip("aioquic")
pytestmark = [pytest.mark.asyncio, pytest.mark.skipif(sys.platform not in ("darwin", "linux"),
                                                      reason="requires interface-bound sockets")]
LO = "lo0" if sys.platform == "darwin" else "lo"
FAMILIES = pytest.mark.parametrize("host", ["127.0.0.1", "::1"])


class Relay(asyncio.DatagramProtocol):
    """Keep the client-facing address fixed while replacing the server-facing socket."""

    def __init__(self, server):
        self.server = server
        self.client = None
        self.outgoing = None
        self.sockets = []
        self.sources = []

    def datagram_received(self, data, addr):
        self.sources.append(addr[:2])
        self.client = addr
        self.outgoing.sendto(data, self.server)

    async def rebind(self):
        relay = self

        class ReturnPath(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                relay.front.sendto(data, relay.client)

        self.outgoing, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            ReturnPath, local_addr=(self.server[0], 0))
        self.sockets.append(self.outgoing)
        return self.outgoing.get_extra_info("sockname")[1]

    async def start(self, sock):
        await self.rebind()
        options = {"sock": sock} if sock else {"local_addr": (self.server[0], 0)}
        self.front, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: self, **options)
        self.sockets.append(self.front)
        return self.front.get_extra_info("sockname")[:2]

    def close(self):
        for transport in self.sockets:
            transport.close()


def link(address, **work):
    return {"views": {
        "work": {"addresses": [address], "networkId": "corp", "pvdId": "vpn", **work},
        "outside": {"addresses": [address], "networkId": "corp", "pvdId": "public"},
    }}


@asynccontextmanager
async def mixed(host, *, interfaces=None, relay=False, sock=None, temporary=False, local=None):
    listener = await taps.Preconnection(
        local_endpoint=taps.LocalEndpoint().with_address(host).with_port(0),
        transport_properties=_quic_properties(), security_parameters=_quic_security(server=True),
    ).listen(timeout=3)
    target = host, listener.quic_association.bound_port()
    proxy = Relay(target) if relay else None
    connections = []
    try:
        if proxy:
            target = await proxy.start(sock)
        props = _quic_properties(multipath="Active")
        props.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
        if temporary:
            props.require("useTemporaryLocalAddress")
        pre = taps.Preconnection(
            local_endpoint=local,
            remote_endpoint=taps.RemoteEndpoint().with_address(target[0]).with_port(target[1]).with_protocol("quic"),
            transport_properties=props, security_parameters=_quic_security(server=False),
        )
        pre.connection_context.apply_system_policy({"interfaces": interfaces or {LO: link(host)}})
        tx = await pre.initiate_with_send(b"stream", timeout=4)
        connections.append(tx)
        rx = await listener.accept(timeout=3)
        connections.append(rx)
        assert (await rx.receive(min_incomplete_length=1, timeout=3)).data == b"stream"
        dg = await tx.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        connections.append(dg)
        await dg.send(b"dg")
        peer = await listener.accept(timeout=3)
        connections.append(peer)
        assert (await peer.receive(timeout=3)).data == b"dg"
        yield tx, dg, rx, peer, proxy
    finally:
        await _close_connections(*connections)
        if proxy:
            proxy.close()
        await listener.stop()


async def exchange(tx, dg, rx, peer):
    await tx.send(b"after")
    assert (await rx.receive(min_incomplete_length=1, timeout=3)).data == b"after"
    await dg.send(b"after-dg")
    assert (await peer.receive(timeout=3)).data == b"after-dg"
    await peer.send(b"reply")
    assert (await dg.receive(timeout=3)).data == b"reply"


def track(*members):
    changes = []

    async def changed(previous, current, connection):
        changes.append((connection, previous, current, connection.local_endpoint._attachment))

    for member in members:
        member.on_path_change(changed)
    return changes


@FAMILIES
async def test_renewed_attachment_updates_whole_group(host):
    async with mixed(host) as (tx, dg, rx, peer, _):
        ctx = tx.connection_context
        assoc = tx.quic_association
        before = assoc.current_path.copy()
        stale = tx.local_endpoint.clone().with_port(0)
        changes = track(tx, dg)
        ctx.apply_system_policy({"interfaces": {LO: link(host, dnsDomains=["corp.test"])}})
        with pytest.raises(ValueError, match="network view"):
            await tx.migrate_path(stale)
        request = taps.LocalEndpoint().with_interface(LO).with_network_view("work").with_address(host)
        path = await dg.migrate_path(request, timeout=3)
        assert path["local"] != before["local"] and path["local"][0] == host
        assert path["remote"] == before["remote"]
        await _wait_for_path(rx, remote_port=path["local"][1])
        await exchange(tx, dg, rx, peer)
        assert assoc.resource_snapshot()["lastPathChangeReason"] == "local_migration"
        assert rx.quic_association.resource_snapshot()["lastPathChangeReason"] == "peer_migration"
        assert assoc.path_change_count == tx.connection_group.path_change_count == 1
        scope = tx.local_endpoint._attachment
        assert scope != stale._attachment and scope.pvd == "vpn"
        assert request._attachment is None
        assert len(changes) == 2 and {c[0] for c in changes} == {tx, dg}
        assert all(c[1:] == (before, path, scope) for c in changes)
        for member in (tx, dg):
            assert member.local_endpoint._attachment == member.remote_endpoint._attachment == scope
            assert member._performance_network_id() == scope
            assert member.transports[0].local_endpoint._attachment == scope
        assert ctx.get_performance_metrics(path["local"], path["remote"], "quic", network_id=scope)["rttSamples"]
        clone = await dg.clone(connection_properties={"_pytaps.quicTransportMode": "Stream"})
        try:
            assert clone.local_endpoint._attachment == clone.remote_endpoint._attachment == scope
        finally:
            await _close_connections(clone)


@FAMILIES
async def test_policy_withdrawn_during_validation_rolls_back(host, monkeypatch):
    async with mixed(host) as (tx, dg, rx, peer, _):
        ctx = tx.connection_context
        assoc = tx.quic_association
        before = assoc.current_path.copy()
        old_socket = assoc.protocol._transport
        changes = track(tx, dg)
        original = assoc._await_migration_validation

        async def withdraw(timeout):
            await original(timeout)
            ctx.apply_system_policy({"interfaces": {LO: link(host, networkId="different")}})

        monkeypatch.setattr(assoc, "_await_migration_validation", withdraw)
        with pytest.raises(ValueError, match="network view"):
            await dg.migrate_path(tx.local_endpoint.clone().with_port(0), timeout=3)
        await asyncio.sleep(0)
        assert tx._system_policy_migration_candidate(allow_current_path=True) is None
        assert tx._system_policy_adaptation_task is None
        for endpoint in [None, *ctx.get_system_local_endpoints()]:
            with pytest.raises(ValueError, match="network views"):
                await tx.migrate_path(endpoint)
        assert assoc.protocol._transport is old_socket and not old_socket.is_closing()
        assert assoc.path_validation_failures == 1 and not assoc.migration_in_progress
        assert assoc._client_transports == {old_socket}
        await exchange(tx, dg, rx, peer)
        assert not changes and assoc.current_path == before and not assoc.path_change_count


@FAMILIES
async def test_relay_port_rebinding_is_validated_once(host):
    async with mixed(host, relay=True) as (tx, dg, rx, peer, relay):
        assoc = rx.quic_association
        old = assoc.current_path.copy()
        changes = track(rx, peer)
        port = await relay.rebind()
        assert port != old["remote"][1]
        await tx.send(b"rebind")
        assert (await rx.receive(min_incomplete_length=1, timeout=3)).data == b"rebind"
        path = await _wait_for_path(rx, remote_port=port)
        await exchange(tx, dg, rx, peer)
        assert path["remote"] == (host, port) and path["local"] == old["local"]
        assert len(changes) == 2 and {c[0] for c in changes} == {rx, peer}
        assert all(c[1:3] == (old, path) for c in changes)
        assert assoc.path_validation_successes == assoc.path_change_count == 1
        assert assoc.resource_snapshot()["lastPathChangeReason"] == "possible_nat_rebinding"
        assert tx.quic_association.path_change_count == 0
        assert len(set(relay.sources)) == 1


@FAMILIES
@pytest.mark.parametrize("pinned", [False, True])
async def test_handover_respects_initial_constraints_after_anchor_closes(host, pinned):
    local = taps.LocalEndpoint().with_interface(LO).with_network_view("work") if pinned else None
    async with mixed(host, local=local) as (tx, dg, rx, peer, _):
        assoc = dg.quic_association
        await _close_connections(tx)
        assert assoc.anchor_connection is dg
        ctx = dg.connection_context
        ctx.apply_system_policy({"interfaces": {
            LO: link(host), "backup": link(host), "other": link(host, networkId="other"),
        }})
        candidate = dg._system_policy_migration_candidate()
        if pinned:
            assert candidate is None
            with pytest.raises(ValueError, match="Local Endpoint"):
                await dg.migrate_path(taps.LocalEndpoint().with_address(host).with_interface("backup")
                                      .with_network_view("work"))
        else:
            assert candidate.interface == "backup" and candidate.port == 0
        ctx.apply_system_policy({"interfaces": {LO: link(host), "other": link(host, networkId="other")}})
        assert dg._system_policy_migration_candidate() is None
        await dg.send(b"original")
        assert (await peer.receive(timeout=3)).data == b"original"
        assert assoc.path_change_count == 0


@FAMILIES
@pytest.mark.skipif("PYTAPS_HANDOVER_4" not in os.environ, reason="requires linux_quic_handover.sh")
async def test_isolated_links_rotate_then_change_device(host):
    ipv6 = ":" in host
    sock = socket.socket(fileno=int(os.environ["PYTAPS_HANDOVER_6" if ipv6 else "PYTAPS_HANDOVER_4"]))
    ips = ["2001:db8:1::2", "2001:db8:1::3", "2001:db8:2::2"] if ipv6 else [
        "192.0.2.2", "192.0.2.3", "198.51.100.2"]

    def policy(index):
        source = {"address": ips[index], "temporary": True} if ipv6 else ips[index]
        interface = "alpha" if index < 2 else "beta"
        return {interface: link(source), "alternative": link(source, networkId="not-corp")}

    async with mixed(host, interfaces=policy(0), relay=True, sock=sock, temporary=ipv6) as (tx, dg, rx, peer, relay):
        assert relay.sources[-1][0] == ips[0]
        changes = track(tx, dg)
        for index, device in [(1, "alpha"), (2, "beta")]:
            tx.connection_context.apply_system_policy({"interfaces": policy(index)})
            await asyncio.sleep(0)
            path = await asyncio.wait_for(asyncio.shield(tx._system_policy_adaptation_task), 4)
            assert path and path["local"][0] == ips[index]
            await exchange(tx, dg, rx, peer)
            assert relay.sources[-1] == path["local"]
            assert len(changes) == 2 * index
            assert tx.quic_association.path_change_count == index
            for member in (tx, dg):
                scope = member.local_endpoint._attachment
                assert scope.interface == device and scope.pvd == "vpn"
                assert scope == member.remote_endpoint._attachment
                if ipv6:
                    assert member._temporary_source
