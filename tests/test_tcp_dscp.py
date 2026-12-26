"""RFC 9622 Section 8.1.6: independent DSCP observations on each TCP socket."""
import asyncio
import socket
from contextlib import asynccontextmanager

import pytest
from loopback_capture import capture_loopback, tcp_segments
from test_tcp_metrics import tcp_pair, tcp_pair_with_listener

import pytaps as taps


# Deliberately independent of the implementation's mapping.
PROFILES = {
    "Scavenger": 1,
    "Low Latency/Non-Interactive": 18,
    "Capacity-Seeking": 10,
    "Constant-Rate Streaming": 26,
    "Low Latency/Interactive": 34,
    "Default": 0,
}


@asynccontextmanager
async def packets(host, port, wire):
    if not wire:
        yield None
        return
    async with capture_loopback(
        "tcp", port, "--immediate-mode", "-s", "128", "-U", "-w", "-", host=host, bidirectional=True,
    ) as capture:
        yield tcp_segments(capture.stdout, 6 if ":" in host else 4)


async def transfer(sender, receiver, profile, segments):
    sock = sender.transports[0]._transport_socket()
    level, name = ((socket.IPPROTO_IPV6, "IPV6_TCLASS") if sock.family == socket.AF_INET6
                   else (socket.IPPROTO_IP, "IP_TOS"))
    expected = PROFILES[profile]
    assert sender.get_property("connCapacityProfile") == profile
    assert sender.get_property("propertyEffects")["connCapacityProfile"] == f"applied:{name}:DSCP={expected}"
    assert sock.getsockopt(level, getattr(socket, name)) >> 2 == expected
    assert sender.get_property("propertySupport")["message"]["msgCapacityProfile"] == "advisory"
    # A per-Message preference must not relabel a reliable byte stream.
    override = "Scavenger" if profile == "Default" else "Default"
    payload = bytes([expected]) * 700
    await sender.send(payload, taps.MessageContext(capacity_profile=override))
    assert (await receiver.receive(len(payload), len(payload), timeout=3)).data == payload
    if segments is not None:
        ports = sock.getsockname()[1], sock.getpeername()[1]
        observed = 0
        async with asyncio.timeout(4):
            while observed < len(payload):
                segment = await anext(segments)
                if (segment.source, segment.destination) != ports or not segment.payload_size:
                    continue
                assert segment.traffic_class >> 2 == expected, (profile, ports, segment)
                observed += segment.payload_size


def select(conn, profile):
    if profile == "Default":
        conn.default_property("connCapacityProfile")
    else:
        conn.set_property("connCapacityProfile", profile)


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp"])
@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
@pytest.mark.parametrize("wire", [False, True], ids=["socket", "capture"])
async def test_tcp_capacity_profiles(protocol, host, wire):
    initial = "Low Latency/Interactive"
    incoming = "Capacity-Seeking"
    async with tcp_pair_with_listener(
        protocol, host=host,
        properties=taps.TransportProperties().set_property("connCapacityProfile", initial),
        listener_properties=taps.TransportProperties().set_property("connCapacityProfile", incoming),
    ) as (client, peer, listener):
        port = listener.local_endpoint.port
        async with packets(host, port, wire) as segments:
            await transfer(client, peer, initial, segments)
            await transfer(peer, client, incoming, segments)

        # A clone inherits the live client setting. A new accepted socket
        # inherits the Listener's profile, not the first accepted socket's.
        select(client, "Scavenger")
        select(peer, "Constant-Rate Streaming")
        clone = await client.clone()
        await clone.wait_ready(timeout=3)
        other = await listener.accept(timeout=3)
        try:
            assert client.connection_group is clone.connection_group
            assert peer.connection_group is not other.connection_group
            assert client.local_endpoint.port != clone.local_endpoint.port
            async with packets(host, port, wire) as segments:
                await transfer(clone, other, "Scavenger", segments)
                await transfer(other, clone, incoming, segments)
                await transfer(peer, client, "Constant-Rate Streaming", segments)
                # Some kernels mask user-supplied TCP ECN bits. Preserve
                # whichever bits the socket actually reports.
                sock = clone.transports[0]._transport_socket()
                option = ((socket.IPPROTO_IPV6, socket.IPV6_TCLASS) if ":" in host
                          else (socket.IPPROTO_IP, socket.IP_TOS))
                sock.setsockopt(*option, (1 << 2) | 2)
                ecn = sock.getsockopt(*option) & 3
                profiles = list(PROFILES)
                for i, current in enumerate(profiles):
                    select((client, clone)[i % 2], current)
                    assert sock.getsockopt(*option) & 3 == ecn
                    select(peer, profiles[i - 1])
                    select(other, profiles[i - 2])
                    await transfer(client, peer, current, segments)
                    await transfer(clone, other, current, segments)
                    await transfer(peer, client, profiles[i - 1], segments)
                    await transfer(other, clone, profiles[i - 2], segments)
        finally:
            clone.abort()
            other.abort()
        if wire:
            print(f"TCP DSCP: {protocol} {host} initiating+clone and two accepted, "
                  f"verified {sorted(PROFILES.values())} in both directions")


@pytest.mark.asyncio
async def test_mapped_ipv4_marking(monkeypatch):
    async with tcp_pair("tcp") as (client, peer):
        tx = client.transports[0]
        sock = tx._transport_socket()

        class MappedSocket:
            family = socket.AF_INET6
            getsockopt = staticmethod(sock.getsockopt)
            setsockopt = staticmethod(sock.setsockopt)

            def getpeername(self):
                return ("::ffff:127.0.0.1", sock.getpeername()[1], 0, 0)

        with monkeypatch.context() as patch:
            patch.setattr(tx, "_transport_socket", MappedSocket)
            select(client, "Scavenger")
        await transfer(client, peer, "Scavenger", None)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["refused", "ignored", "unreadable"])
async def test_tcp_marking_unavailable_does_not_break_delivery(monkeypatch, failure):
    async with tcp_pair("tcp") as (client, peer):
        tx = client.transports[0]
        sock = tx._transport_socket()

        class OptionSocket:
            family = sock.family

            def getsockopt(self, level, option):
                if failure == "unreadable":
                    raise OSError("no traffic class")
                return sock.getsockopt(level, option)

            def setsockopt(self, level, option, value):
                if failure == "refused":
                    raise OSError("unavailable")

        with monkeypatch.context() as patch:
            patch.setattr(tx, "_transport_socket", OptionSocket)
            select(client, "Scavenger")
            assert client.get_property("propertyEffects")["connCapacityProfile"] == "unsupported"
            await client.send(b"ok")
            assert (await peer.receive(2, 2, timeout=3)).data == b"ok"
        select(client, "Capacity-Seeking")
        await transfer(client, peer, "Capacity-Seeking", None)
