import asyncio
import errno
import socket
import sys
from contextlib import AsyncExitStack

import pytest

import pytaps as taps
from test_quic_integration import _quic_properties, _quic_security, _stop_and_drain_listener


class Wire:
    """Relay encrypted UDP packets and observe their IP headers at ingress."""

    def __init__(self, stack, host, port):
        if host == "::1":
            family = socket.AF_INET6
            self.level, self.option = socket.IPPROTO_IPV6, socket.IPV6_TCLASS
            receive = getattr(socket, "IPV6_RECVTCLASS", None)
        else:
            family = socket.AF_INET
            self.level, self.option = socket.IPPROTO_IP, socket.IP_TOS
            receive = getattr(socket, "IP_RECVTOS", None)
        if receive is None or not hasattr(socket.socket, "recvmsg"):
            pytest.skip("receiver cannot inspect traffic class")
        relay = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        relay.setsockopt(self.level, receive, 1)
        relay.bind((host, 0))
        relay.setblocking(False)
        self.port = relay.getsockname()[1]
        self.server_port = port
        self.client = None
        self.packets = []
        self.drop_new_path = False
        self.dropped = asyncio.Event()

        def forward():
            try:
                data, ancillary, _, source = relay.recvmsg(65535, 256)
            except BlockingIOError:
                return
            traffic_class = next((int.from_bytes(value, sys.byteorder)
                                  for level, kind, value in ancillary
                                  if level == self.level and kind in (self.option, receive)), None)
            self.packets.append((source[1], len(data), traffic_class))
            if source[1] == port:
                relay.sendto(data, self.client)
            elif self.drop_new_path and source != self.client:
                self.dropped.set()
            else:
                self.client = source
                relay.sendto(data, (host, port))

        loop = asyncio.get_running_loop()
        loop.add_reader(relay.fileno(), forward)
        stack.callback(loop.remove_reader, relay.fileno())

    async def transfer(self, sender, receiver, dscp, *, reply=False, ecn=0):
        # Ignore short ACKs. Only count packets large enough to carry the payload.
        payload = bytes([dscp]) * 700
        self.packets.clear()
        await sender.send(payload, taps.MessageContext(capacity_profile="Scavenger"))
        message = await receiver.receive(min_incomplete_length=1, timeout=3)
        assert message.data == payload
        port = self.server_port if reply else self.client[1]
        classes = [tc for src, size, tc in self.packets if src == port and size >= len(payload)]
        assert set(classes) == {(dscp << 2) | ecn}, self.packets


async def start_listener(stack, host, profile="Capacity-Seeking"):
    pytest.importorskip("aioquic")
    listener = await taps.Preconnection(
        local_endpoint=taps.LocalEndpoint().with_address(host).with_port(0).with_protocol("quic"),
        transport_properties=_quic_properties().set_property("connCapacityProfile", profile),
        security_parameters=_quic_security(server=True),
    ).listen(timeout=3)
    stack.push_async_callback(_stop_and_drain_listener, listener)
    return listener


async def connect(stack, listener, host, server_dscp=10):
    wire = Wire(stack, host, listener.quic_association.bound_port())
    client = await taps.Preconnection(
        remote_endpoint=taps.RemoteEndpoint().with_address(host).with_port(wire.port).with_protocol("quic"),
        transport_properties=_quic_properties(multipath="Active").set_property(
            "connCapacityProfile", "Low Latency/Interactive"
        ),
        security_parameters=_quic_security(server=False),
    ).initiate(timeout=3)
    stack.push_async_callback(client.quic_association.abort_association, "DSCP test cleanup")
    assert wire.packets[0][2] == 34 << 2
    assert next(tc for src, _, tc in wire.packets if src == wire.server_port) == server_dscp << 2
    return wire, client


async def accept(listener, client):
    await client.send(b"open")
    server = await listener.accept(timeout=3)
    assert (await server.receive(min_incomplete_length=1, timeout=3)).data == b"open"
    return server


@pytest.mark.asyncio
@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
async def test_quic_capacity_profile_on_wire(host):
    async with AsyncExitStack() as stack:
        listener = await start_listener(stack, host)
        wire, first = await connect(stack, listener, host)
        peer = await accept(listener, first)
        peer.set_property("connCapacityProfile", "Low Latency/Non-Interactive")
        second = await first.clone()
        channel = await first.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        clients = [first, second, channel]
        servers = [peer, await accept(listener, second), await accept(listener, channel)]
        assert all(c.quic_association is first.quic_association for c in clients)
        assert all(s.quic_association is peer.quic_association for s in servers)
        for client, server in zip(clients, servers):
            support = client.get_property("propertySupport")
            assert support["connection"]["connCapacityProfile"] == "advisory:dscp"
            assert support["message"]["msgCapacityProfile"] == "advisory"
            await wire.transfer(client, server, 34)
            await wire.transfer(server, client, 18, reply=True)

        servers[2].set_property("connCapacityProfile", "Constant-Rate Streaming")
        for client, server in zip(clients, servers):
            assert server.get_property("connCapacityProfile") == "Constant-Rate Streaming"
            await wire.transfer(server, client, 26, reply=True)

        sock = first.quic_association.protocol._transport.get_extra_info("socket")
        sock.setsockopt(wire.level, wire.option, (34 << 2) | 2)
        for member, profile, dscp in [
            (second, "Scavenger", 1),
            (channel, "Constant-Rate Streaming", 26),
            (first, "Default", 0),
        ]:
            if profile == "Default":
                member.default_property("connCapacityProfile")
            else:
                member.set_property("connCapacityProfile", profile)
            for client, server in zip(clients, servers):
                assert client.get_property("connCapacityProfile") == profile
                assert client.get_property("propertyEffects")["connCapacityProfile"].endswith(f":DSCP={dscp}")
                await wire.transfer(client, server, dscp, ecn=2)

        channel.set_property("connCapacityProfile", "Capacity-Seeking")
        before = wire.client[1]
        migrated = await first.migrate_path(taps.LocalEndpoint().with_address(host).with_port(0), timeout=3)
        assert migrated["local"][1] != before
        await wire.transfer(channel, servers[2], 10)
        assert wire.client[1] == migrated["local"][1]


@pytest.mark.asyncio
@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
async def test_listener_quic_dscp_is_per_association(host):
    async with AsyncExitStack() as stack:
        listener = await start_listener(stack, host)
        a, first = await connect(stack, listener, host)
        left = await accept(listener, first)
        sender = listener.quic_association._listener_sender
        b, second = await connect(stack, listener, host)
        right = await accept(listener, second)
        assert left.quic_association is not right.quic_association
        assert listener.quic_association._listener_sender is sender
        sock = listener.quic_association.server._transport.get_extra_info("socket")
        sock.setsockopt(a.level, a.option, 1)
        left.set_property("connCapacityProfile", "Low Latency/Interactive")
        right.set_property("connCapacityProfile", "Scavenger")
        await a.transfer(left, first, 34, reply=True, ecn=1)
        await b.transfer(right, second, 1, reply=True, ecn=1)
        left.default_property("connCapacityProfile")
        await b.transfer(right, second, 1, reply=True, ecn=1)
        await a.transfer(left, first, 0, reply=True, ecn=1)
        assert sock.getsockopt(a.level, a.option) == 1
    assert sender.fileno() == -1


@pytest.mark.asyncio
async def test_quic_live_profile_change_survives_failed_migration():
    async with AsyncExitStack() as stack:
        listener = await start_listener(stack, "127.0.0.1", profile="Default")
        wire, first = await connect(stack, listener, "127.0.0.1", server_dscp=0)
        peer = await accept(listener, first)
        assert listener.quic_association._listener_sender is None
        original_port = wire.client[1]

        wire.drop_new_path = True
        candidate = taps.LocalEndpoint().with_address("127.0.0.1").with_port(0)
        migration = asyncio.create_task(first.migrate_path(candidate, timeout=0.5))
        try:
            await asyncio.wait_for(wire.dropped.wait(), 3)
            assert not migration.done()
            first.set_property("connCapacityProfile", "Scavenger")
            with pytest.raises(asyncio.TimeoutError):
                await migration
        finally:
            migration.cancel()
            await asyncio.gather(migration, return_exceptions=True)
        await wire.transfer(first, peer, 1)
        assert wire.client[1] == original_port
        peer.set_property("connCapacityProfile", "Low Latency/Interactive")
        await wire.transfer(peer, first, 34, reply=True)


@pytest.mark.asyncio
async def test_quic_unsupported_marking_keeps_delivering(monkeypatch):
    async with AsyncExitStack() as stack:
        listener = await start_listener(stack, "127.0.0.1")
        wire, first = await connect(stack, listener, "127.0.0.1")
        peer = await accept(listener, first)
        channel = await first.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        other = await accept(listener, channel)
        first.default_property("connCapacityProfile")

        def unsupported(*args):
            raise OSError(errno.ENOPROTOOPT, "no traffic class control")

        sock = first.quic_association.protocol._transport.get_extra_info("socket")
        with monkeypatch.context() as patch:
            patch.setattr(type(sock), "setsockopt", unsupported)
            patch.setattr(socket.socket, "sendmsg", unsupported)
            channel.set_property("connCapacityProfile", "Scavenger")
            await wire.transfer(first, peer, 0)
            await wire.transfer(other, channel, 0, reply=True)
            for member in first, channel, peer, other:
                assert member.get_property("propertyEffects")["connCapacityProfile"] == "unsupported"

        # A later profile change retries the option on both sides.
        first.set_property("connCapacityProfile", "Low Latency/Interactive")
        peer.set_property("connCapacityProfile", "Scavenger")
        await wire.transfer(channel, other, 34)
        await wire.transfer(peer, first, 1, reply=True)
