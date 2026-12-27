"""RFC 9622 Sections 8.1.6 and 9.1.3.8, checked outside the sending socket."""
import asyncio
import errno
import socket
import struct
import sys
from contextlib import AsyncExitStack
from itertools import count

import pytest
from loopback_capture import capture_loopback, ip_packets
from test_udp_fragmentation import _receive_class, submit, udp_pair

import pytaps as taps


PROFILES = {
    "Scavenger": 1,
    "Capacity-Seeking": 10,
    "Low Latency/Non-Interactive": 18,
    "Constant-Rate Streaming": 26,
    "Low Latency/Interactive": 34,
    "Default": 0,
}

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6], ids=["ipv4", "ipv6"]),
    pytest.mark.parametrize("listen", [False, True], ids=["initiator", "listener"]),
]


def options(family):
    if family == socket.AF_INET:
        return socket.IPPROTO_IP, "IP_TOS", getattr(socket, "IP_RECVTOS", None)
    return socket.IPPROTO_IPV6, "IPV6_TCLASS", getattr(socket, "IPV6_RECVTCLASS", None)


def enable_class(peer):
    level, _, rxopt = options(peer.family)
    if rxopt is None or not hasattr(peer, "recvmsg"):
        pytest.skip("receiver cannot inspect traffic class")
    peer.setsockopt(level, rxopt, 1)


async def received_class(peer, payload):
    level, name, rxopt = options(peer.family)
    data, ancillary, flags, _ = await asyncio.to_thread(_receive_class, peer)
    assert data == payload and not flags & socket.MSG_CTRUNC
    value, = [int.from_bytes(v, sys.byteorder) for lvl, kind, v in ancillary
              if lvl == level and kind in (getattr(socket, name), rxopt)]
    return value


async def test_missing_socket_does_not_claim_marking(monkeypatch, family, listen):
    async with udp_pair(listen, family) as (conn, peer, _, events):
        enable_class(peer)
        raw = conn.transports[0].transport
        if listen:
            raw = raw.handler.transport
        with monkeypatch.context() as patch:
            patch.setattr(raw, "get_extra_info", lambda name, default=None: default)
            conn.set_property("connCapacityProfile", "Scavenger")
            assert conn.get_property("propertyEffects")["connCapacityProfile"] == "unsupported"
        conn.set_property("connCapacityProfile", "Capacity-Seeking")
        assert await submit(conn, events, b"ok", 1) == ("sent", None)
        assert await received_class(peer, b"ok") >> 2 == 10


@pytest.mark.parametrize("explicit", [True, False], ids=["override", "inherited"])
async def test_profile_snapshot_survives_rate_wait(monkeypatch, family, listen, explicit):
    async with udp_pair(listen, family) as (conn, peer, _, events):
        enable_class(peer)
        conn.set_property("connCapacityProfile", "Capacity-Seeking")
        conn.set_property("maxSendRate", 8)
        assert await submit(conn, events, b"a", 1) == ("sent", None)
        assert await received_class(peer, b"a") >> 2 == 10

        waiting = asyncio.Event()
        transport = conn.transports[0]
        wait = transport._wait_for_send_change

        async def observe_wait(delay, context):
            waiting.set()
            await wait(delay, context)

        monkeypatch.setattr(transport, "_wait_for_send_change", observe_wait)
        props = {"capacity_profile": "Capacity-Seeking"} if explicit else {}
        async with asyncio.TaskGroup() as tasks:
            pending = tasks.create_task(submit(conn, events, b"b", 2, **props))
            await asyncio.wait_for(waiting.wait(), 2)
            conn.set_property("connCapacityProfile", "Scavenger")
            conn.set_property("maxSendRate", "Unlimited")
        assert pending.result() == ("sent", None)
        assert await received_class(peer, b"b") >> 2 == 10
        assert await submit(conn, events, b"c", 3) == ("sent", None)
        assert await received_class(peer, b"c") >> 2 == 1


async def reject_after_validation(monkeypatch, pair, msg_id):
    # Force a real kernel EMSGSIZE after normal Send size validation so the
    # failure happens with the temporary traffic class already installed.
    conn, _, _, events = pair
    tx = conn.transports[0]
    write = tx._write_raw

    async def oversize(data, **kwargs):
        assert kwargs["dscp"] == 34
        await write(bytes(65536), **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(tx, "_write_raw", oversize)
        kind, error = await submit(conn, events, b"reject", msg_id, capacity_profile="Low Latency/Interactive")
    assert kind == "error" and error.errno == errno.EMSGSIZE
    assert conn.get_property("canSend") and events.empty()


async def check_packets(packets, port, expected):
    async with asyncio.timeout(3):
        while expected:
            ip, offset, total, traffic, _ = await anext(packets)
            src, dst, length = struct.unpack_from("!HHH", ip, offset)
            assert src == port and total == offset + length
            assert traffic == expected.pop((dst, ip[offset + 8:total]))


@pytest.mark.parametrize("wire", [False, True], ids=["receiver", "capture"])
async def test_udp_profiles_and_peer_isolation(monkeypatch, family, listen, wire):
    host = "127.0.0.1" if family == socket.AF_INET else "::1"
    level, name, _ = options(family)
    opt = getattr(socket, name)
    profiles = list(PROFILES)
    async with AsyncExitStack() as stack:
        listener = None
        if listen:
            local = taps.LocalEndpoint().with_address(host).with_port(0).with_protocol("udp")
            pre = taps.Preconnection(
                local_endpoint=local, security_parameters=taps.SecurityParameters.disabled(),
                transport_properties=taps.TransportProperties().unreliable_datagram().allow_unchecked_receive(),
            )
            listener = await pre.listen(timeout=3)
            stack.push_async_callback(listener.stop)
        pairs = [await stack.enter_async_context(udp_pair(family=family, listener=listener))
                 for _ in range(2 if listen else 1)]
        sock = pairs[0][2]
        port = sock.getsockname()[1]
        sequences = [count(1) for _ in pairs]
        if wire:
            capture = await stack.enter_async_context(capture_loopback(
                "udp", port, "--immediate-mode", "-s", "128", "-U", "-w", "-", host=host, bidirectional=True,
            ))
            packets = ip_packets(capture.stdout, 6 if family == socket.AF_INET6 else 4, socket.IPPROTO_UDP)
        else:
            for _, peer, _, _ in pairs:
                enable_class(peer)

        async def exchange(index, override=None):
            conn, peer, _, events = pairs[index]
            msg_id = next(sequences[index])
            payload = bytes([index, msg_id])
            props = {"capacity_profile": override} if override else {}
            assert await submit(conn, events, payload, msg_id, **props) == ("sent", None)
            expected = (PROFILES[override or current[index]] << 2) | ecn
            if wire:
                data = await asyncio.wait_for(asyncio.get_running_loop().sock_recv(peer, 128), 2)
                assert data == payload
            else:
                assert await received_class(peer, payload) == expected
            return (peer.getsockname()[1], payload), expected

        for i in range(len(profiles)):
            # Start the shared socket at Default; seed ECN independently of DSCP.
            ecn = i % 4
            sock.setsockopt(level, opt, (sock.getsockopt(level, opt) & ~3) | ecn)
            current = [profiles[i - j] for j in range(len(pairs))]
            for (conn, _, _, _), profile in zip(pairs, current):
                if profile == "Default":
                    conn.default_property("connCapacityProfile")
                else:
                    conn.set_property("connCapacityProfile", profile)
                mode = "per-packet" if listen else "applied"
                assert conn.get_property("propertyEffects")["connCapacityProfile"] == (
                    f"{mode}:{name}:DSCP={PROFILES[profile]}"
                )
            baseline = ecn if listen else (PROFILES[current[0]] << 2) | ecn
            assert sock.getsockopt(level, opt) == baseline
            for step in range(3):
                # Both peers send concurrently: default, one override, default again.
                expected = dict(await asyncio.gather(*(
                    exchange(j, profiles[i - j - 1] if step == 1 else None)
                    for j in range(len(pairs))
                )))
                if wire:
                    await check_packets(packets, port, expected)
                assert sock.getsockopt(level, opt) == baseline

                if i == 2 and step == 1:
                    await reject_after_validation(monkeypatch, pairs[0], next(sequences[0]))
                    assert sock.getsockopt(level, opt) == baseline
        if wire:
            role = "two concurrent Listener peers" if listen else "initiator"
            print(f"UDP DSCP: {host} {role}, verified {sorted(PROFILES.values())}, ECN and recovery")
