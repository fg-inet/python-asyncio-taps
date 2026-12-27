"""Multicast ingress is scoped to the publisher, group and receiving network."""
import asyncio
import os
import socket
import sys
from collections import Counter
from contextlib import AsyncExitStack
from types import SimpleNamespace

import pytest
from test_udp_recv_rate import multicast_receiver
from test_udp_throughput import numbered_transfer, open_peer, shaped_negative_controls
from test_udp_wildcard_throughput import peaks

import pytaps as taps
from pytaps import transports, udp
from pytaps.listener import Listener
from pytaps.throughput import SustainedReceiveRate
from pytaps.utility import _profile_cost


@pytest.mark.parametrize("group,source", [("239.1.1.1", "192.0.2.2"), ("ff3e::1234", "2001:db8::2")])
def test_multicast_peak_is_not_unicast_racing_evidence(group, source):
    ctx = taps.ConnectionContext()
    peer = source, 6000
    props = taps.TransportProperties().set_property("direction", "Unidirectional Receive")
    props.set_property("minRecvRate", 8_000_000)
    props.set_property("connCapacityProfile", "Capacity-Seeking")

    def cost(local):
        return _profile_cost(props, ctx, local, peer, "udp", "rx1")

    ctx.record_performance_observation(None, peer, "udp", network_id="rx1", recv_throughput_bps=4_000_000)
    assert cost(group) == (0, 0, 0)
    ctx.record_performance_observation(group, peer, "udp", network_id="rx1", recv_throughput_bps=12_000_000)
    assert cost(group) == (-1, -12_000_000, 0)
    assert cost(None) == (1, -4_000_000, 0)


@pytest.mark.asyncio
async def test_multicast_requires_fresh_arrivals_and_identified_paths(monkeypatch):
    group, source = "239.1.1.1", "192.0.2.2"
    local = taps.LocalEndpoint().with_any_source_multicast_group_ip(group).with_port(5000)
    props = taps.TransportProperties().unreliable_datagram().allow_unchecked_receive()
    pre = taps.Preconnection(local_endpoint=local, transport_properties=props)
    listener = Listener(pre)
    listener._mark_listening()
    now = transports.time.time()
    monkeypatch.setattr(transports, "time", SimpleNamespace(time=lambda: now))

    def feed(ticks, *, path=(group, "rx1"), age=0, size=100):
        nonlocal now
        for _ in range(ticks):
            now += 0.05
            pre.got_mc(listener, bytes(size), 6000, source_address=source,
                       arrival=now - age if age is not None else None, ingress_path=path)

    try:
        feed(16)
        conn = await listener.accept(timeout=1)
        ctx = conn.connection_context
        feed(30, path=None)
        feed(16)
        feed(30, age=None)
        feed(16)
        feed(30, age=0.25)
        feed(16)
        assert not peaks(ctx)
        conn.set_property("maxRecvRate", 10_000_000)
        feed(30)
        conn.default_property("maxRecvRate")
        feed(16)
        assert not peaks(ctx)
        feed(12)
        feed(28, path=(group, "rx2"), size=200)
        rates = peaks(ctx)
        assert set(rates) == {(source, 6000, group, nic) for nic in ("rx1", "rx2")}
        for nic, expected in (("rx1", 16_000), ("rx2", 32_000)):
            assert rates[source, 6000, group, nic][1] == pytest.approx(expected, rel=0.001)
        assert (await conn.receive(timeout=1)).data == bytes(100)
    finally:
        await listener.stop()


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform not in {"darwin", "linux"}, reason="needs kernel RX timestamps")
@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6], ids=["ipv4", "ipv6"])
@pytest.mark.parametrize("ssm", [False, True], ids=["asm", "ssm"])
async def test_multicast_shared_cap_and_independent_publisher_rates(family, ssm):
    async with multicast_receiver("Unlimited", family=family, ssm=ssm) as (listener, peer, other, addr, stack):
        first = await open_peer(listener, peer, addr)
        stack.callback(first.abort)
        second = await open_peer(listener, other, addr)
        stack.callback(second.abort)
        assert first.connection_group is second.connection_group
        ctx = first.connection_context
        first.set_property("maxRecvRate", 8000)
        assert second.get_property("maxRecvRate") == 8000
        for _ in range(48):
            peer.sendto(bytes(100), addr)
            other.sendto(bytes(200), addr)
            await asyncio.sleep(0.03)
        assert not peaks(ctx)
        first.default_property("maxRecvRate")
        assert second.get_property("maxRecvRate") == "Unlimited"
        for _ in range(48):
            assert (await first.receive(timeout=1)).data == bytes(100)
            assert (await second.receive(timeout=1)).data == bytes(200)
        assert not peaks(ctx)
        for _ in range(48):
            peer.sendto(bytes(100), addr)
            other.sendto(bytes(200), addr)
            assert (await first.receive(timeout=1)).data == bytes(100)
            assert (await second.receive(timeout=1)).data == bytes(200)
            await asyncio.sleep(0.03)
        interface = "lo0" if sys.platform == "darwin" else "lo"
        rates = peaks(ctx)
        slow, fast = [rates[(*sock.getsockname()[:2], addr[0], interface)][1] for sock in (peer, other)]
        assert len(rates) == 2 and fast == pytest.approx(2 * slow, rel=0.1)


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", ["time", "interface", "ecn"])
async def test_multicast_metadata_is_independently_optional(monkeypatch, missing):
    def unsupported(sock):
        raise OSError("no traffic class")

    if missing == "time":
        monkeypatch.setattr(udp, "_enable_receive_time", lambda sock: None)
    elif missing == "interface":
        monkeypatch.setattr(udp, "_ingress_interface", lambda index: None)
    else:
        monkeypatch.setattr(udp, "_enable_receive_ecn", unsupported)
    async with multicast_receiver("Unlimited") as (listener, peer, _, addr, stack):
        conn = await open_peer(listener, peer, addr)
        stack.callback(conn.abort)
        for _ in range(48):
            peer.sendto(b"payload", addr)
            message = await conn.receive(timeout=1)
            assert message.data == b"payload"
            if missing == "ecn":
                assert message.get("ecn") is None
            await asyncio.sleep(0.03)
        assert bool(peaks(conn.connection_context)) == (missing == "ecn" and sys.platform in {"darwin", "linux"})


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_MC_SCENARIO"), reason="requires isolated Linux shaped publishers")
@pytest.mark.parametrize("ipv6", [False, True], ids=["ipv4", "ipv6"])
@pytest.mark.parametrize("ssm", [False, True], ids=["asm", "ssm"])
async def test_multicast_receive_on_shaped_links(monkeypatch, ipv6, ssm):
    loss = os.environ["PYTAPS_MC_SCENARIO"] == "loss"
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    asm_group, ssm_group = ("ff15::114", "ff3e::8000:1234") if ipv6 else ("239.255.42.17", "232.1.2.3")
    group = ssm_group if ssm else asm_group
    host = "2001:db8:1::1" if ipv6 else "192.0.2.1"
    addr = group, 5000
    links = (4_000_000, 12_000_000)
    async with AsyncExitStack() as stack:
        fds = os.environ["PYTAPS_MC6_FDS" if ipv6 else "PYTAPS_MC4_FDS"]
        peers = [stack.enter_context(socket.fromfd(int(fd), family, socket.SOCK_DGRAM)) for fd in fds.split(",")]
        source = peers[0].getsockname()[0]
        assert [peer.getsockname()[:2] for peer in peers] == [(source, 19771), (source, 19772)]
        local = taps.LocalEndpoint().with_port(addr[1]).with_protocol("udp")
        if ssm:
            local.with_single_source_multicast_group_ip(group, source)
        else:
            local.with_any_source_multicast_group_ip(group)
        props = taps.TransportProperties().unreliable_datagram().set_property("direction", "Unidirectional Receive")
        if not ipv6:
            props.allow_unchecked_receive()
        ctx = taps.ConnectionContext()
        ctx.apply_system_policy(taps.SystemPolicySnapshot(interfaces={"rx1": {"networkId": "net-rx1"}}))
        pre = taps.Preconnection(local_endpoint=local, connection_context=ctx, transport_properties=props,
                                 security_parameters=taps.SecurityParameters.disabled())
        pre.multicast_interface_address = host
        listener = await pre.listen(timeout=3)
        stack.push_async_callback(listener.stop)
        conns = []
        for peer in peers:
            conn = await open_peer(listener, peer, addr)
            stack.callback(conn.abort)
            assert conn.connection_context is ctx and conn.remote_endpoint.port == peer.getsockname()[1]
            conns.append(conn)
        assert conns[0].connection_group is conns[1].connection_group
        async with asyncio.TaskGroup() as tasks:
            for conn, peer in zip(conns, peers, strict=True):
                tasks.create_task(shaped_negative_controls(conn, peer, addr))
        assert not peaks(ctx)

        # Leave one clone of each publisher unread. Its private queue must
        # overflow without affecting the active consumer or counting ingress twice.
        slow_clones = []
        for conn in conns:
            clone = await conn.clone()
            stack.push_async_callback(clone.close)
            slow_clones.append(clone)

        # Compare actual meter input to independently received sequence numbers,
        # including the publisher port: neither offered nor lost bytes count.
        counted = Counter()
        observe = SustainedReceiveRate.observe

        def audit(self, scope, size, now):
            counted[scope] += size
            return observe(self, scope, size, now)

        monkeypatch.setattr(SustainedReceiveRate, "observe", audit)
        flows = list(zip(conns, peers, links, strict=True))
        async with asyncio.TaskGroup() as tasks:
            transfers = [tasks.create_task(numbered_transfer(conn, peer, addr, link // 2048))
                         for conn, peer, link in flows]
        rates = peaks(ctx)
        assert all(clone.get_property("udpReceiveQueueDrops") > 0 for clone in slow_clones)
        assert len(rates) == len(counted) == 2
        estimates = []
        for (conn, peer, link), task in zip(flows, transfers, strict=True):
            delivered, size, goodput = task.result()
            remote = peer.getsockname()[:2]
            total = link // 2048
            missing = total - delivered
            samples, peak = rates[(*remote, group, "net-rx1")]
            print(f"{group} port={remote[1]} link={link} loss={loss} estimate={peak:.0f} "
                  f"app={goodput:.0f} missing={missing}/{total} samples={samples}")
            assert counted[addr, remote, "net-rx1"] == delivered * size
            assert conn.get_property("udpReceiveQueueDrops") == 0
            # Each ingress filter drops every 97th datagram. Openers and
            # control traffic can change the starting phase by one packet.
            if loss:
                assert total // 97 <= missing <= (total + 96) // 97
            else:
                assert missing == 0
            assert samples >= 2 and 0.8 * link < goodput < 1.05 * link
            assert 0.90 * goodput < peak < 1.10 * goodput
            estimates.append(peak)
        assert estimates[1] > 2 * estimates[0]
