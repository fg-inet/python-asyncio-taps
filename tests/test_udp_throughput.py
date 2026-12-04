"""Ordinary UDP ingress: independent numbered socket traffic, not Receive timing."""
import asyncio
import os
import socket
import struct
import sys
from contextlib import AsyncExitStack, asynccontextmanager

import pytest

import pytaps as taps
from pytaps import udp


@asynccontextmanager
async def udp_sink(listen=False, port=0):
    host = "127.0.0.1"
    async with AsyncExitStack() as stack:
        def publisher():
            peer = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            peer.bind((host, 0))
            return peer

        peer = publisher()
        local = taps.LocalEndpoint().with_address(host).with_port(port).with_protocol("udp")
        config = dict(transport_properties=taps.TransportProperties().unreliable_datagram().allow_unchecked_receive(),
                      security_parameters=taps.SecurityParameters.disabled(), local_endpoint=local)
        listener = None
        if listen:
            listener = await taps.Preconnection(**config).listen(timeout=3)
            stack.push_async_callback(listener.stop)
            addr = (host, listener.local_endpoint.port)
            conn = await open_peer(listener, peer, addr)
        else:
            remote = taps.RemoteEndpoint().with_address(host).with_port(peer.getsockname()[1]).with_protocol("udp")
            conn = await taps.Preconnection(remote_endpoint=remote, **config).initiate(timeout=3)
            addr = conn.transports[0].transport.get_extra_info("sockname")
        stack.callback(conn.abort)
        assert not port or addr[1] == port  # tc classifies the receiver's destination port
        yield conn, peer, addr, listener, publisher, stack


async def open_peer(listener, peer, addr):
    # The opener itself is subject to the same ingress loss filter.
    for _ in range(3):
        peer.sendto(b"open", addr)
        try:
            conn = await listener.accept(timeout=0.25)
        except asyncio.TimeoutError:
            continue
        assert (await conn.receive(timeout=1)).data == b"open"
        return conn
    pytest.fail("listener did not receive any of the peer openers")


def metrics(conn):
    remote = (conn.remote_endpoint.effective_address(), conn.remote_endpoint.port)
    sample = conn.connection_context.get_performance_metrics(conn.local_endpoint.effective_address(), remote, "udp",
                                                            network_id=conn._performance_network_id())
    return (sample or {}).get("maxRecvThroughputBps"), (sample or {}).get("recvThroughputSamples", 0)


def test_timestamp_metadata_requires_a_complete_kernel_time():
    spec = (64, struct.Struct("=qq"), 10**9)
    cmsg = (socket.SOL_SOCKET, 64, spec[1].pack(123, 500_000_000))
    assert udp._received_time([cmsg], 0, spec) == 123.5
    for controls, flags in (([], 0), ([cmsg], socket.MSG_CTRUNC), ([cmsg], socket.MSG_TRUNC),
                            ([(socket.SOL_SOCKET, 64, bytes(8))], 0),
                            ([(socket.SOL_SOCKET, 64, spec[1].pack(123, 10**9))], 0)):
        assert udp._received_time(controls, flags, spec) is None


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform not in {"darwin", "linux"}, reason="needs kernel RX timestamps")
async def test_udp_ingress_cap_sparse_and_buffered_reads(monkeypatch):
    async with udp_sink() as (conn, peer, dst, *_):
        tx = conn.transports[0]
        for _ in range(9):
            peer.sendto(b"s", dst)
            assert (await conn.receive(timeout=1)).data == b"s"
            await asyncio.sleep(0.14)
        assert metrics(conn) == (None, 0)

        conn.set_property("maxRecvRate", 10_000_000)  # finite but nonbinding
        for _ in range(48):
            peer.sendto(b"c", dst)
            assert (await conn.receive(timeout=1)).data == b"c"
            await asyncio.sleep(0.03)
        assert metrics(conn) == (None, 0)
        conn.default_property("maxRecvRate")
        for _ in range(48):
            peer.sendto(b"b", dst)
        for _ in range(48):
            assert (await conn.receive(timeout=1)).data == b"b"
            await asyncio.sleep(0.03)
        assert metrics(conn) == (None, 0)
        # Replay one burst of real kernel-stamped datagrams as late callbacks.
        captured = []
        complete = asyncio.Event()

        def hold(data, addr, **metadata):
            captured.append((data, addr, metadata))
            if len(captured) == 40:
                complete.set()

        with monkeypatch.context() as patch:
            patch.setattr(tx, "datagram_received", hold)
            for _ in range(40):
                peer.sendto(b"x", dst)
            await asyncio.wait_for(complete.wait(), 2)
        arrivals = [metadata["arrival"] for _, _, metadata in captured]
        assert all(t is not None for t in arrivals) and max(arrivals) - min(arrivals) < 0.1
        for data, addr, metadata in captured:
            tx.datagram_received(data, addr, **metadata)
            assert (await conn.receive(timeout=1)).data == b"x"
            await asyncio.sleep(0.03)
        assert metrics(conn) == (None, 0)

        # Genuinely sustained ingress still counts before local queue drops.
        monkeypatch.setattr(tx, "RECEIVE_QUEUE_DATAGRAMS", 2)
        for _ in range(48):
            peer.sendto(b"fresh", dst)
            await asyncio.sleep(0.03)
        assert metrics(conn)[1] > 0
        assert conn.get_property("udpReceiveQueueDrops") == 46


@pytest.mark.asyncio
async def test_udp_without_timestamps_still_delivers_but_does_not_estimate(monkeypatch):
    monkeypatch.setattr(udp, "_enable_receive_time", lambda sock: None)
    async with udp_sink() as (conn, peer, dst, *_):
        for _ in range(48):
            peer.sendto(b"ordinary", dst)
            assert (await conn.receive(timeout=1)).data == b"ordinary"
            await asyncio.sleep(0.03)
        assert metrics(conn) == (None, 0)


async def numbered_transfer(conn, peer, addr, total):
    # Keep at most 40 packets in flight: enough to saturate either TBF, but
    # below its queue bound. Progress is a high-water mark, not a loss retry.
    size = 1024
    tail = bytes(size - 4)
    ids = set()
    highest = -1
    progress, finished = asyncio.Event(), asyncio.Event()
    loop = asyncio.get_running_loop()
    first = last = None

    async def send():
        for seq in range(total):
            while seq - highest > 40:
                progress.clear()
                await asyncio.wait_for(progress.wait(), 2)
            peer.sendto(seq.to_bytes(4, "big") + tail, addr)
        while not finished.is_set():
            peer.sendto(b"", addr)  # zero payload; end marker may itself be lost
            try:
                await asyncio.wait_for(finished.wait(), 0.12)
            except asyncio.TimeoutError:
                pass

    async def consume():
        nonlocal highest, first, last
        while True:
            data = (await conn.receive(timeout=2)).data
            if not data:
                finished.set()
                return
            seq = int.from_bytes(data[:4], "big")
            assert seq < total and seq not in ids and data[4:] == tail
            ids.add(seq)
            last = loop.time()
            if first is None:
                first = last
            highest = max(highest, seq)
            progress.set()

    async with asyncio.timeout(12), asyncio.TaskGroup() as tasks:
        tasks.create_task(send())
        tasks.create_task(consume())
    return len(ids), size, 8 * (len(ids) - 1) * size / (last - first)


async def shaped_negative_controls(conn, peer, addr):
    async def drain(payload, delay=0):
        count = 0
        while True:
            try:
                message = await conn.receive(timeout=0.25)
            except asyncio.TimeoutError:
                return count
            assert message.data == payload
            count += 1
            await asyncio.sleep(delay)

    for _ in range(10):
        peer.sendto(b"sparse", addr)
        await asyncio.sleep(0.15)
    assert 8 <= await drain(b"sparse") <= 10
    assert metrics(conn) == (None, 0)

    conn.set_property("maxRecvRate", 20_000_000)  # even a nonbinding cap excludes the interval
    for _ in range(50):
        peer.sendto(b"capped", addr)
        await asyncio.sleep(0.03)
    assert 48 <= await drain(b"capped") <= 50
    assert metrics(conn) == (None, 0)
    conn.default_property("maxRecvRate")

    for _ in range(48):
        peer.sendto(b"burst", addr)
    assert 46 <= await drain(b"burst", delay=0.03) <= 48
    assert metrics(conn) == (None, 0)


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_UDP_RECV_PORTS"), reason="requires isolated Linux shaped paths")
@pytest.mark.parametrize("listen", [False, True], ids=["initiator", "listener"])
async def test_udp_receive_estimate_on_shaped_links(monkeypatch, listen):
    loss = os.environ["PYTAPS_UDP_SCENARIO"] == "loss"
    estimates = []
    ports = map(int, os.environ["PYTAPS_UDP_RECV_PORTS"].split(","))
    for port, link in zip(ports, (4_000_000, 12_000_000), strict=True):
        async with udp_sink(listen, port) as (conn, peer, dst, listener, publisher, stack):
            await shaped_negative_controls(conn, peer, dst)
            if listen:
                other = publisher()
                sparse = await open_peer(listener, other, dst)
                stack.callback(sparse.abort)
                assert sparse.connection_context is conn.connection_context

            async def trickle():
                for _ in range(12):
                    other.sendto(b"s", dst)
                    await asyncio.sleep(0.17)

            # Audit the estimator's actual input against independent application
            # sequence numbers; no offered bytes or missing datagrams count.
            ingress = conn.transports[0]._ingress
            observe = ingress.observe
            counted = 0

            def audit(scope, size, now):
                nonlocal counted
                assert scope[1][:2] == peer.getsockname()
                counted += size
                return observe(scope, size, now)

            monkeypatch.setattr(ingress, "observe", audit)
            total = link // (2 * 1024)  # about four seconds of full-rate payload
            async with asyncio.TaskGroup() as tasks:
                if listen:
                    tasks.create_task(trickle())
                bulk = tasks.create_task(numbered_transfer(conn, peer, dst, total))
            delivered, size, goodput = bulk.result()
            assert counted == delivered * size
            assert conn.get_property("udpReceiveQueueDrops") == 0
            if listen:
                assert sparse.transports[0]._queued_receive_bytes >= 10 and metrics(sparse) == (None, 0)
            missing = total - delivered
            peak, samples = metrics(conn)
            print(f"UDP receive: {'listener' if listen else 'initiator'} link={link} loss={loss} "
                  f"estimate={peak} app={goodput:.0f} missing={missing}/{total} ingress={counted} samples={samples}")
            assert missing == 0 if not loss else 0 < missing <= total * 0.03
            assert samples >= 2 and 0.8 * link < goodput < 1.05 * link
            assert 0.90 * goodput < peak < 1.10 * goodput
            estimates.append(peak)
    assert estimates[1] > 2 * estimates[0]
