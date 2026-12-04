"""Wildcard receive history is evidence about a datagram, not a bind address."""
import asyncio
import os
import socket
import sys
from contextlib import AsyncExitStack, asynccontextmanager
import time
from types import SimpleNamespace

import pytest

import pytaps as taps
from pytaps import transports, udp


FAMILIES = [pytest.param(socket.AF_INET, id="ipv4"), pytest.param(socket.AF_INET6, id="ipv6")]


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.skipif(sys.platform not in {"darwin", "linux"}, reason="needs native packet info and timestamps")
def test_native_wildcard_metadata(family):
    host, wildcard = ("127.0.0.1", "0.0.0.0") if family == socket.AF_INET else ("::1", "::")
    with socket.socket(family, socket.SOCK_DGRAM) as receiver, socket.socket(family, socket.SOCK_DGRAM) as sender:
        receiver.bind((wildcard, 0))
        receiver.settimeout(2)
        path = udp._enable_receive_path(receiver)
        timestamp = udp._enable_receive_time(receiver)
        sender.sendto(b"probe", (host, receiver.getsockname()[1]))
        data, control, flags, _ = receiver.recvmsg(16, 512)
    meta = [(level, kind, value.hex()) for level, kind, value in control]
    decoded = udp._received_path(control, flags, path)
    arrival = udp._received_time(control, flags, timestamp)
    print(f"Native wildcard UDP: family={family.name} options={path and path[:2]} flags={flags} "
          f"ancillary={meta} local={decoded} age={time.time()-arrival if arrival else None}")
    assert data == b"probe" and decoded == (host, "lo0" if sys.platform == "darwin" else "lo")
    assert arrival is not None


@pytest.mark.parametrize("family", FAMILIES)
def test_packet_info_requires_one_complete_unicast_destination_and_interface(monkeypatch, family):
    ipv4 = family == socket.AF_INET
    expected = "192.0.2.9" if ipv4 else "2001:db8::9"
    layout = udp._IN_PKTINFO if ipv4 else udp._IN6_PKTINFO
    level, kind = (socket.IPPROTO_IP, 8) if ipv4 else (socket.IPPROTO_IPV6, 50)
    spec = level, kind, layout

    def cmsg(ip, index=7):
        raw = socket.inet_pton(family, ip)
        return level, kind, layout.pack(index, bytes(4), raw) if ipv4 else layout.pack(raw, index)

    def name(index):
        if index != 7:
            raise OSError("interface disappeared")
        return "wire"

    monkeypatch.setattr(socket, "if_indextoname", name)
    valid = cmsg(expected)
    assert udp._received_path([valid], 0, spec) == (expected, "wire")
    for controls in ([], [valid, valid], [(level, kind + 1, valid[2])],
                     [(level, kind, valid[2][:-1])], [cmsg(expected, 0)], [cmsg(expected, 8)],
                     [cmsg("0.0.0.0" if ipv4 else "::")], [cmsg("224.0.0.1" if ipv4 else "ff02::1")]):
        assert udp._received_path(controls, 0, spec) is None
    for flag in (socket.MSG_TRUNC, socket.MSG_CTRUNC):
        assert udp._received_path([valid], flag, spec) is None
    if ipv4:
        assert udp._received_path([cmsg("255.255.255.255")], 0, spec) is None
    else:
        assert udp._received_path([cmsg("::ffff:192.0.2.1")], 0, spec) is None
        assert udp._received_path([cmsg("fe80::a")], 0, spec) == ("fe80::a%wire", "wire")


@asynccontextmanager
async def wildcard_listener(family, interfaces):
    local = taps.LocalEndpoint().with_address("0.0.0.0" if family == socket.AF_INET else "::").with_port(0).with_protocol("udp")
    ctx = taps.ConnectionContext()
    ctx.apply_system_policy(taps.SystemPolicySnapshot(interfaces={
        name: {"networkId": f"net-{name}"} for name in interfaces
    }))
    pre = taps.Preconnection(local_endpoint=local, connection_context=ctx,
                             transport_properties=taps.TransportProperties().unreliable_datagram().allow_unchecked_receive(),
                             security_parameters=taps.SecurityParameters.disabled())
    listener = await pre.listen(timeout=3)
    try:
        yield listener, ctx
    finally:
        await listener.stop()


def sources(stack, family, *, two_links=False):
    if two_links:
        v4 = family == socket.AF_INET
        fds = os.environ["PYTAPS_WILDCARD4_FDS" if v4 else "PYTAPS_WILDCARD6_FDS"]
        peers = [stack.enter_context(socket.fromfd(int(fd), family, socket.SOCK_DGRAM)) for fd in fds.split(",")]
        return peers, [("192.0.2.1" if v4 else "2001:db8:1::1", "rx1"),
                       ("198.51.100.1" if v4 else "2001:db8:2::1", "rx2")]
    host = "127.0.0.1" if family == socket.AF_INET else "::1"
    peers = []
    for _ in range(2):
        peer = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        peer.bind((host, 0))
        peers.append(peer)
    return peers, [(host, "lo0" if sys.platform == "darwin" else "lo")]


def peaks(ctx):
    return {(r["remoteAddress"], r["remotePort"], r["localAddress"], r["network"]):
            (r["recvThroughputSamples"], r["maxRecvThroughputBps"])
            for r in ctx.get_performance_cache_snapshot() if r["recvThroughputSamples"]}


async def check_listener(monkeypatch, family, *, two_links=False):
    async with AsyncExitStack() as stack:
        peers, paths = sources(stack, family, two_links=two_links)
        listener, ctx = await stack.enter_async_context(wildcard_listener(family, [name for _, name in paths]))
        port = listener.local_endpoint.port
        conns = []
        for peer, (host, _) in zip(peers, (paths[0], paths[-1]), strict=True):
            peer.sendto(b"open", (host, port))
            conn = await listener.accept(timeout=3)
            stack.callback(conn.abort)
            assert (await conn.receive(timeout=2)).data == b"open"
            conns.append(conn)

        # Two peers share the socket. On the veth topology the first peer
        # also interleaves a second destination from the exact same tuple.
        flows = [(0, paths[0], b"a", 8000), (1, paths[-1], b"b", 2000)]  # payload bytes/s
        if two_links:
            flows.append((0, paths[1], b"c", 4000))
        expected = {(*peers[i].getsockname()[:2], host, f"net-{iface}"): 8 * rate
                    for i, (host, iface), _, rate in flows}
        loop = asyncio.get_running_loop()
        start = loop.time()
        last = [start - .025] * len(flows)
        rounds = 0
        while True:
            for idx, (i, (host, _), marker, rate) in enumerate(flows):
                now = loop.time()
                # Generate a known rate in each active window, independently
                # of the receiver. Don't catch up with a burst after a stall.
                data = marker * max(1, round(rate * min(.1, now - last[idx])))
                last[idx] = now
                peers[i].sendto(data, (host, port))
                assert (await conns[i].receive(timeout=2)).data == data
            await asyncio.sleep(.2 if rounds == 30 else .025)
            rounds += 1
            # A >100ms scheduler stall legitimately restarts a peer's meter.
            # Give it time to collect two new samples, but fail if it never does.
            if rounds >= 75:
                samples = peaks(ctx)
                if all(samples.get(key, (0, None))[0] >= 2 for key in expected) or loop.time() - start >= 8:
                    break
        assert samples.keys() == expected.keys()
        for key, app_rate in expected.items():
            count, peak = samples[key]
            assert count >= 2 and .85 * app_rate < peak < 1.15 * app_rate
            print(f"Wildcard UDP: peer={key[:2]} local={key[2]} network={key[3]} "
                  f"estimate={peak:.0f} offered={app_rate:.0f} samples={count}")

        monkeypatch.setattr(udp, "_received_path", lambda *args: None)
        for _ in range(48):
            peers[0].sendto(b"unattributed", (paths[-1][0], port))
            assert (await conns[0].receive(timeout=2)).data == b"unattributed"
            await asyncio.sleep(.03)
        assert peaks(ctx) == samples  # no new peak and no refresh of old history


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform not in {"darwin", "linux"}, reason="needs native packet info and timestamps")
@pytest.mark.parametrize("family", FAMILIES)
async def test_wildcard_loopback_peers(monkeypatch, family):
    await check_listener(monkeypatch, family)


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_WILDCARD4_FDS"), reason="requires isolated veth paths")
@pytest.mark.parametrize("family", FAMILIES)
async def test_wildcard_two_ingress_interfaces(monkeypatch, family):
    await check_listener(monkeypatch, family, two_links=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", FAMILIES)
async def test_wildcard_without_packet_info_still_delivers(monkeypatch, family):
    monkeypatch.setattr(udp, "_enable_receive_path", lambda sock: None)
    async with AsyncExitStack() as stack:
        peers, [(host, iface)] = sources(stack, family)
        listener, ctx = await stack.enter_async_context(wildcard_listener(family, [iface]))
        dest = (host, listener.local_endpoint.port)
        peers[0].sendto(b"open", dest)
        conn = await listener.accept(timeout=3)
        stack.callback(conn.abort)
        assert (await conn.receive(timeout=2)).data == b"open"
        for _ in range(48):
            peers[0].sendto(b"unknown", dest)
            assert (await conn.receive(timeout=2)).data == b"unknown"
            await asyncio.sleep(.03)
        assert not peaks(ctx)


@pytest.mark.asyncio
async def test_unknown_datagram_breaks_warmup_and_wildcard_windows_are_bounded(monkeypatch):
    family = socket.AF_INET
    async with AsyncExitStack() as stack:
        peers, [(host, iface)] = sources(stack, family)
        listener, ctx = await stack.enter_async_context(wildcard_listener(family, [iface]))
        peers[0].sendto(b"open", (host, listener.local_endpoint.port))
        conn = await listener.accept(timeout=3)
        stack.callback(conn.abort)
        assert (await conn.receive(timeout=2)).data == b"open"
        transport = conn.transports[0]
        now = transports.time.time()
        monkeypatch.setattr(transports, "time", SimpleNamespace(time=lambda: now))
        addr = peers[0].getsockname()

        def observe(path, ticks):
            nonlocal now
            for _ in range(ticks):
                now += .05
                transport._sample_ingress(200, addr, now, path)

        observe((host, iface), 16)
        observe(None, 1)
        observe((host, iface), 16)
        assert not peaks(ctx)
        observe((host, iface), 12)
        assert len(peaks(ctx)) == 1
        for i in range(transport.MAX_INGRESS_PATHS):
            observe((f"192.0.2.{i+1}", iface), 1)
        assert len(transport._wildcard_ingress) == transport.MAX_INGRESS_PATHS
        assert (host, iface) not in transport._wildcard_ingress
