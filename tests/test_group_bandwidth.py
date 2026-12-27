"""Receiver goodput of two backlogged TAPS group members on one loopback link."""
import asyncio
import hashlib
import logging
import os
import socket
import subprocess
from collections import deque
from contextlib import AsyncExitStack
from pathlib import Path

import pytest

import pytaps as taps


LOCAL = ("127.0.0.1", 0)
KEYS = Path(__file__).parent / "keys"


@pytest.mark.asyncio
async def test_independent_tcp_group_receiver_goodput(caplog):
    """Report, but do not promise, WFQ shares across two kernel TCP sockets."""
    loop = asyncio.get_running_loop()
    caplog.set_level(logging.WARNING, logger="pytaps.transports")
    connected = asyncio.Queue()
    path_ports = os.environ.get("PYTAPS_TCP_PATH_PORTS")
    offered = 2 * 1024 * 1024
    chunk = 32768
    receiver = Receiver(offered)

    async def drain(member, reader):
        while receiver.totals[member] < offered:
            data = await reader.read(16384)
            assert data, f"early EOF on member {member}"
            receiver.record(member, data)

    async with AsyncExitStack() as stack:
        async def connect(port):
            server = await asyncio.start_server(lambda r, w: connected.put_nowait((r, w)), LOCAL[0], port)
            await stack.enter_async_context(server)
            remote = (taps.RemoteEndpoint().with_address(LOCAL[0]).with_protocol("tcp")
                      .with_port(server.sockets[0].getsockname()[1]))
            pre = taps.Preconnection(remote_endpoint=remote, security_parameters=taps.SecurityParameters.disabled())
            return await pre.initiate(timeout=3)

        port_a, port_b = map(int, path_ports.split(",")) if path_ports else (0, 0)
        a = await connect(port_a)
        stack.push_async_callback(a.close_group)
        if path_ports:
            # Separate server ports let tc impair one flow without changing
            # either socket's scheduler priority or inspecting its payload.
            b = await connect(port_b)
            a.connection_group.add_connection(b)
        else:
            b = await a.clone()
            await b.wait_ready(timeout=3)
        peer_ports = set()
        readers = []
        for member in (0, 1):
            reader, writer = await asyncio.wait_for(connected.get(), 3)
            peer_ports.add(writer.get_extra_info("peername")[1])
            stack.push_async_callback(writer.wait_closed)
            stack.callback(writer.close)
            readers.append(reader)
            if path_ports:
                assert writer.get_extra_info("sockname")[1] == (port_a, port_b)[member]
        assert len(peer_ports) == 2
        a.set_property("connScheduler", "Weighted Fair Queueing")
        expected = []
        for member, conn in enumerate((a, b)):
            conn.set_property("connPriority", member)
            digest = hashlib.sha256()
            for seq in range(offered // chunk):
                data = seq.to_bytes(4, "big") + bytes([member]) * (chunk - 4)
                conn.enqueue_message(data)
                digest.update(data)
            expected.append(digest.digest())

        tasks = [asyncio.create_task(drain(i, r)) for i, r in enumerate(readers)]
        try:
            await asyncio.sleep(0)  # Both readers are awaiting data before the flush.
            start = loop.time()
            tasks.append(asyncio.create_task(a.flush_group_messages()))
            await asyncio.wait_for(asyncio.gather(*tasks), 45)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        assert receiver.totals == [offered, offered]
        assert [h.digest() for h in receiver.digests] == expected
        elapsed = receiver.arrivals[-1][0] - start
        counts, duration = receiver.concurrent_window()
        print(f"TCP {os.getenv('PYTAPS_TCP_SCENARIO', 'unshaped')}: aggregate "
              f"{16 * offered / elapsed / 1e6:.2f} Mbit/s; overlap {duration:.3f}s, A/B bytes={counts}")
        if duration and sum(counts):
            rates = [round(n * 8 / duration / 1e6, 3) for n in counts]
            print(f"Overlap A/B Mbit/s={rates}, A share={counts[0] / sum(counts):.1%}")
        link_bps = os.environ.get("PYTAPS_TCP_LINK_BPS")
        if link_bps:
            assert min(counts) > 0, "both members must make progress during overlap"
            assert elapsed >= (16 * offered / int(link_bps)) * 0.8
            if path_ports:
                # Per-flow kernel RTT/retransmission observations alongside goodput.
                result = subprocess.run(
                    ["ss", "-tin", f"( dport = :{port_a} or dport = :{port_b} )"],
                    check=True, capture_output=True, text=True, timeout=3,
                )
                print(result.stdout)


class FifoLink(asyncio.DatagramProtocol):
    """One byte clock for all forward packets. No flow IDs, weights or quotas."""

    def __init__(self, target, rate):
        self.target, self.rate = target, rate
        self.loop = asyncio.get_running_loop()
        self.queue = deque()
        self.timer = None
        self.peak = 0
        self.client = None
        self.sources = set()
        self.drop_every = 0
        self.forwarded_or_dropped = self.dropped = 0

    def connection_made(self, transport):
        self.transport = transport
        transport.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)

    def datagram_received(self, data, addr):
        if addr == self.target:  # The QUIC association's ACK path is unshaped.
            self.transport.sendto(data, self.client)
            return
        self.client = addr
        self.sources.add(addr)
        self.forwarded_or_dropped += 1
        if self.drop_every and self.forwarded_or_dropped % self.drop_every == 0:
            self.dropped += 1
            return
        self.queue.append(data)
        self.peak = max(self.peak, len(self.queue))
        if self.timer is None:
            self.schedule()

    def schedule(self):
        self.timer = self.loop.call_later(len(self.queue[0]) / self.rate, self.depart)

    def depart(self):
        self.timer = None
        self.transport.sendto(self.queue.popleft(), self.target)
        if self.queue:
            self.schedule()

    def close(self):
        if self.timer is not None:
            self.timer.cancel()
        self.queue.clear()
        self.transport.close()


class Receiver(asyncio.DatagramProtocol):
    def __init__(self, offered):
        self.offered = offered
        self.totals = [0, 0]
        self.digests = [hashlib.sha256(), hashlib.sha256()]
        self.arrivals = []
        self.done = asyncio.Event()

    def datagram_received(self, data, addr):
        self.record(data[0], data)

    def record(self, member, data):
        self.digests[member].update(data)
        self.totals[member] += len(data)
        self.arrivals.append((asyncio.get_running_loop().time(), member, len(data)))
        if min(self.totals) >= self.offered:
            self.done.set()

    def window(self, start, stop):
        """Count only overlapping bytes, even for coalesced QUIC STREAM frames."""
        counts, times, offset = [0, 0], [], 0
        for now, member, size in self.arrivals:
            overlap = min(offset + size, stop) - max(offset, start)
            if overlap > 0:
                counts[member] += overlap
                times.append(now)
            offset += size
        assert sum(counts) == stop - start
        return counts, times[-1] - times[0]

    def concurrent_window(self):
        """Count reads in (later first read, earlier final read], not startup or tail."""
        times = [[t for t, m, _ in self.arrivals if m == member] for member in (0, 1)]
        start, stop = max(t[0] for t in times), min(t[-1] for t in times)
        counts = [0, 0]
        for t, member, size in self.arrivals:
            if start < t <= stop:
                counts[member] += size
        return counts, max(0, stop - start)


@pytest.mark.parametrize(("arrivals", "expected"), [
    ([(0, 0, 100), (1, 1, 200), (2, 1, 11), (3, 0, 23), (4, 1, 300)], ([23, 11], 2)),
    ([(0, 0, 100), (1, 0, 100), (2, 1, 100), (3, 1, 100)], ([0, 0], 0)),
])
def test_tcp_concurrent_window(arrivals, expected):
    receiver = Receiver(0)
    receiver.arrivals = arrivals
    assert receiver.concurrent_window() == expected


async def quic_sink(receiver, *, datagrams=False, port=0):
    pytest.importorskip("aioquic")
    from aioquic.asyncio import serve
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import DatagramFrameReceived, StreamDataReceived

    class Peer(QuicConnectionProtocol):
        def quic_event_received(self, event):
            if isinstance(event, StreamDataReceived):
                if event.data:
                    receiver.record(event.stream_id // 4, event.data)
            elif isinstance(event, DatagramFrameReceived):
                receiver.record(1, event.data)
            else:
                super().quic_event_received(event)

    config = QuicConfiguration(is_client=False, alpn_protocols=["group-load"])
    if datagrams:
        config.max_datagram_frame_size = 65535
    config.load_cert_chain(KEYS / "localhost.pem", KEYS / "localhost.pem")
    server = await serve(LOCAL[0], port, configuration=config, create_protocol=Peer)
    return server, server._transport.get_extra_info("sockname")


async def cloned_stream_estimate(link_bps, port=0):
    loop = asyncio.get_running_loop()
    bulk = link_bps // 4  # four seconds total, split across the two streams
    sparse = b"x" * 7
    capped = b"c" * 2048
    receiver = Receiver(6 * len(sparse) + len(capped) + bulk)
    async with AsyncExitStack() as stack:
        server, address = await quic_sink(receiver, port=port)
        stack.callback(server.close)
        if not port:
            proxy, link = await loop.create_datagram_endpoint(
                lambda: FifoLink(address, link_bps / 8), local_addr=LOCAL,
            )
            stack.callback(link.close)
            port = proxy.get_extra_info("sockname")[1]
        remote = taps.RemoteEndpoint().with_address(LOCAL[0]).with_port(port).with_protocol("quic")
        security = taps.SecurityParameters()
        security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
        security.with_server_name("localhost")
        security.set_alpn_protocols(["group-load"])
        client = await taps.Preconnection(remote_endpoint=remote, security_parameters=security).initiate(timeout=5)
        stack.push_async_callback(client.close_group)
        clone = await client.clone()
        members = (client, clone)
        assert clone.quic_association is client.quic_association

        def estimated_entries(conn):
            return [entry for entry in conn.connection_context.get_performance_cache_snapshot()
                    if entry["sendThroughputSamples"]]

        for _ in range(6):
            for conn in members:
                await conn.send(sparse)
            await asyncio.sleep(0.25)
        client.set_property("maxSendRate", 8192)
        for conn in members:
            await conn.send(capped)

        async def warmup_done():
            while min(receiver.totals) < receiver.offered - bulk:
                await asyncio.sleep(0.01)

        await asyncio.wait_for(warmup_done(), 4)
        assert estimated_entries(client) == []
        client.default_property("maxSendRate")
        receiver.arrivals.clear()
        start = loop.time()
        for i, conn in enumerate(members):
            await conn.send(bytes([i]) * bulk)
        await asyncio.wait_for(receiver.done.wait(), 18)
        duration = receiver.arrivals[-1][0] - start
        assert receiver.totals == [receiver.offered] * 2
        overlapping, overlap_duration = receiver.concurrent_window()
        assert overlap_duration > duration / 2 and min(overlapping) > bulk / 3
        assert [d.digest() for d in receiver.digests] == [
            hashlib.sha256(sparse * 6 + capped + bytes([i]) * bulk).digest() for i in range(2)
        ]
        [entry] = estimated_entries(client)
        assert estimated_entries(clone) == [entry]
        assert (entry["protocol"], entry["remotePort"]) == ("quic", port)
        count = entry["sendThroughputSamples"]
        for conn in members:
            assert conn.get_properties()["readOnly"]["quicAssociation"]["sendThroughputSamplesRecorded"] == count
        assert 2 <= count <= 1 + duration / 0.5
        rate = entry["maxSendThroughputBps"]
        received_bps = 2 * bulk * 8 / duration
        print(f"QUIC two streams: link={link_bps} received={received_bps:.0f} estimate={rate:.0f} bit/s, samples={count}")
        assert received_bps * 0.75 <= rate <= received_bps * 1.30
        for _ in range(6):
            await clone.send(sparse)
            await asyncio.sleep(0.25)
        assert estimated_entries(client)[0]["sendThroughputSamples"] == count
        return received_bps, rate


@pytest.mark.asyncio
async def test_quic_cloned_stream_send_estimate_on_fifo_link():
    await cloned_stream_estimate(2_000_000)


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_QUIC_RATE_PORTS"), reason="requires isolated Linux shaped paths")
async def test_quic_cloned_stream_send_estimate_on_shaped_links():
    rates = []
    for port, bps in zip(map(int, os.environ["PYTAPS_QUIC_RATE_PORTS"].split(",")), (4_000_000, 12_000_000), strict=True):
        received, estimate = await cloned_stream_estimate(bps, port)
        assert 0.6 * bps <= received <= 1.15 * bps
        rates.append(estimate)
    assert rates[1] > 2 * rates[0]


@pytest.mark.asyncio
async def test_mixed_quic_load_survives_shared_link_loss():
    payload = bytes(range(256)) * 512
    packets = [i.to_bytes(2, "big") + b"d" * 510 for i in range(48)]
    delivered = []
    stream = bytearray()
    ready = asyncio.Event()

    class Sink:
        def record(self, member, data):
            if member:
                delivered.append(data)
            else:
                stream.extend(data)
            if len(stream) >= len(payload) and delivered:
                ready.set()

    async with AsyncExitStack() as stack:
        server, address = await quic_sink(Sink(), datagrams=True)
        stack.callback(server.close)
        proxy, link = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: FifoLink(address, 384 * 1024), local_addr=LOCAL,
        )
        stack.callback(link.close)
        remote = (taps.RemoteEndpoint().with_address(LOCAL[0])
                  .with_port(proxy.get_extra_info("sockname")[1]).with_protocol("quic"))
        security = taps.SecurityParameters()
        security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
        security.with_server_name("localhost")
        security.set_alpn_protocols(["group-load"])
        a = await taps.Preconnection(remote_endpoint=remote, security_parameters=security).initiate(timeout=5)
        stack.push_async_callback(a.close_group)
        b = await a.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        assert b.quic_association is a.quic_association
        link.drop_every = 17
        await a.send(payload)
        for packet in packets:
            await b.send(packet)
        await asyncio.wait_for(ready.wait(), 10)
        assert stream == payload
        assert 0 < len(delivered) <= len(packets)
        assert set(delivered) <= set(packets)
        assert link.dropped and link.peak > 1


@pytest.mark.asyncio
async def test_quic_datagram_acked_after_loss_on_wire():
    """Deliver a real 1-RTT packet only after recovery has declared it lost."""
    received = Receiver(0)
    payload = b"d" * 800

    class ReorderingLink(FifoLink):
        armed = False
        held = None

        def datagram_received(self, data, addr):
            # Only the test payload fits this band, not ACKs, PINGs or MTU probes.
            if self.armed and addr != self.target and len(payload) < len(data) < 1200:
                self.held = data
                self.armed = False
                return
            super().datagram_received(data, addr)

    async with AsyncExitStack() as stack, asyncio.timeout(10):
        server, address = await quic_sink(received, datagrams=True)
        stack.callback(server.close)
        proxy, link = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: ReorderingLink(address, 1_000_000), local_addr=LOCAL,
        )
        stack.callback(link.close)
        remote = taps.RemoteEndpoint().with_address(LOCAL[0]).with_protocol("quic")
        remote.with_port(proxy.get_extra_info("sockname")[1])
        security = taps.SecurityParameters()
        security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
        security.with_server_name("localhost")
        security.set_alpn_protocols(["group-load"])
        stream = await taps.Preconnection(remote_endpoint=remote, security_parameters=security).initiate(timeout=5)
        stack.push_async_callback(stream.close_group)
        channel = await stream.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        protocol = stream.quic_association.protocol
        delivery = protocol.datagram_delivery
        link.armed = True
        await channel.send(payload)
        while delivery.lost_frames == 0:
            await protocol.ping()
        assert link.held and received.totals[1] == delivery.acked_bytes == 0
        assert delivery.lost_bytes == len(payload)
        proxy.sendto(link.held, address)
        await protocol.ping()
        await protocol.ping()
        assert received.totals[1] == len(payload)
        assert delivery.acked_bytes == delivery.eligible_acked_bytes == len(payload)
        assert delivery.acked_frames == delivery.packetized_frames == 1
        assert delivery.lost_bytes == delivery.lost_frames == 0


async def datagram_delivery_estimate(link_bps, port, *, mixed=True):
    loop = asyncio.get_running_loop()
    count = link_bps // 2000
    packets = [i.to_bytes(4, "big") + bytes(680 + i % 47) for i in range(count)]
    stream_payload = bytes(range(250)) * (2 * count) if mixed else b""
    received_ids = []
    receiver = Receiver(0)

    class Sink:
        def record(self, member, data):
            receiver.record(member, data)
            if member:
                received_ids.append(int.from_bytes(data[:4], "big"))

    async with AsyncExitStack() as stack:
        server, address = await quic_sink(Sink(), datagrams=True, port=port)
        stack.callback(server.close)
        if not port:
            proxy, link = await loop.create_datagram_endpoint(
                lambda: FifoLink(address, link_bps / 8), local_addr=LOCAL,
            )
            stack.callback(link.close)
            link.drop_every = 97
            port = proxy.get_extra_info("sockname")[1]
        remote = taps.RemoteEndpoint().with_address(LOCAL[0]).with_port(port).with_protocol("quic")
        security = taps.SecurityParameters()
        security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
        security.with_server_name("localhost")
        security.set_alpn_protocols(["group-load"])
        stream = await taps.Preconnection(remote_endpoint=remote, security_parameters=security).initiate(timeout=5)
        stack.push_async_callback(stream.close_group)
        channel = await stream.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        assoc = stream.quic_association
        assert channel.quic_association is assoc
        delivery = assoc.protocol.datagram_delivery
        slots = asyncio.Semaphore(8)

        async def admitted(ref, conn):
            slots.release()

        channel.on_sent(admitted)
        start = loop.time()
        async with asyncio.timeout(35):
            if mixed:
                await stream.send(stream_payload)
            for packet in packets:
                await slots.acquire()
                await channel.send(packet)
            # Elicit ACKs beyond the final data packet so even a tail loss can resolve.
            while (delivery.acked_frames + delivery.lost_frames < count
                   or receiver.totals[0] < len(stream_payload)):
                await assoc.protocol.ping()
                await asyncio.sleep(0.025)

        ids = set(received_ids)
        assert len(received_ids) == len(ids) and ids < set(range(count))
        observed = sum(len(packets[i]) for i in ids)
        offered = sum(map(len, packets))
        assert receiver.totals == [len(stream_payload), observed]
        assert receiver.digests[0].digest() == hashlib.sha256(stream_payload).digest()
        assert delivery.snapshot() == {
            "packetizedFrames": count, "packetizedBytes": offered,
            "ackedFrames": len(ids), "ackedBytes": observed,
            "declaredLostFrames": count - len(ids), "declaredLostBytes": offered - observed,
        }
        if mixed:
            counts, duration = receiver.concurrent_window()
            assert duration > 1 and min(counts) > 0.25 * min(receiver.totals)
        else:
            counts, duration = receiver.totals, receiver.arrivals[-1][0] - start
        received_bps = sum(counts) * 8 / duration
        [entry] = [e for e in stream.connection_context.get_performance_cache_snapshot() if e["sendThroughputSamples"]]
        samples = entry["sendThroughputSamples"]
        for conn in (stream, channel):
            snapshot = conn.get_properties()["readOnly"]["quicAssociation"]
            assert snapshot["sendThroughputSamplesRecorded"] == samples
            assert snapshot["datagramDelivery"] == delivery.snapshot()
        rate = entry["maxSendThroughputBps"]
        print(f"QUIC {'mixed' if mixed else 'DATAGRAM only'}: link={link_bps} "
              f"received={received_bps:.0f} estimate={rate:.0f} bit/s, "
              f"samples={samples}, DATAGRAM acked={observed} lost={offered - observed} bytes ({count-len(ids)} frames)")
        assert samples >= 2
        assert 0.7 * received_bps <= rate <= 1.4 * received_bps
        # Sparse traffic still has genuine packet ACKs, but not saturated demand.
        for _ in range(6):
            await channel.send(packets[0])
            await asyncio.sleep(0.25)
        assert assoc._delivery_samples_recorded == samples


@pytest.mark.asyncio
@pytest.mark.parametrize(("bps", "index"), [(4_000_000, 0), (12_000_000, 1)])
async def test_mixed_quic_delivery_estimate_under_loss(bps, index, caplog):
    caplog.set_level(logging.WARNING, logger="pytaps.transports")
    ports = os.getenv("PYTAPS_QUIC_LOSS_PORTS")
    await datagram_delivery_estimate(bps, int(ports.split(",")[index]) if ports else 0)


@pytest.mark.asyncio
async def test_datagram_only_send_estimate_without_stream_demand(caplog):
    caplog.set_level(logging.WARNING, logger="pytaps.transports")
    await datagram_delivery_estimate(4_000_000, 0, mixed=False)


async def receive_test_listener(port):
    endpoint = taps.LocalEndpoint().with_address(LOCAL[0]).with_port(port).with_protocol("quic")
    security = taps.SecurityParameters()
    security.add_identity(str(KEYS / "localhost.pem"))
    security.set_alpn_protocols(["group-load"])
    return await taps.Preconnection(local_endpoint=endpoint, security_parameters=security).listen(timeout=4)


@pytest.mark.asyncio
@pytest.mark.parametrize("loss", [0, 97], ids=["clear", "loss"])
@pytest.mark.parametrize(("bps", "index"), [(4_000_000, 0), (12_000_000, 1)], ids=["4mbit", "12mbit"])
async def test_mixed_quic_receive_estimate(bps, index, loss, caplog):
    pytest.importorskip("aioquic")
    from aioquic.asyncio import connect
    from aioquic.quic.configuration import QuicConfiguration

    caplog.set_level(logging.WARNING, logger="pytaps.transports")
    loop = asyncio.get_running_loop()
    ports = os.getenv("PYTAPS_QUIC_RECV_PORTS")
    count = bps // 2000
    stream_payloads = [bytes([i + 1]) * (count * 250) for i in range(2)]
    packets = [i.to_bytes(4, "big") + bytes(680 + i % 47) for i in range(count)]
    async with AsyncExitStack() as stack, asyncio.timeout(35):
        listener = await receive_test_listener(int(ports.split(",")[index]) if ports else 0)
        stack.push_async_callback(listener.stop)
        port = listener.quic_association.bound_port()
        if not ports:
            proxy, link = await loop.create_datagram_endpoint(
                lambda: FifoLink((LOCAL[0], port), bps / 8), local_addr=LOCAL,
            )
            stack.callback(link.close)
            link.drop_every = loss
            port = proxy.get_extra_info("sockname")[1]
        config = QuicConfiguration(is_client=True, alpn_protocols=["group-load"], server_name="localhost",
                                   max_datagram_frame_size=65535, cafile=str(KEYS / "MyRootCA.pem"))
        peer = await stack.enter_async_context(connect(LOCAL[0], port, configuration=config))
        streams = []
        writers = []
        for _ in range(2):
            _, writer = await peer.create_stream()
            writer.write(b"S")
            peer.transmit()
            conn = await listener.accept(timeout=4)
            if not streams:
                stack.push_async_callback(conn.close_group)
            stack.callback(writer.close)
            writers.append(writer)
            assert (await conn.receive(min_incomplete_length=1, timeout=4)).data == b"S"
            streams.append(conn)
        channel = await streams[0].clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
        assoc = channel.quic_association
        assert all(c.quic_association is assoc for c in streams)
        before = assoc.resource_snapshot()["receivedPayload"]
        received = Receiver(0)
        ids = []

        async def read_stream(i):
            size = 0
            digest = hashlib.sha256()
            while size < len(stream_payloads[i]):
                block = (await streams[i].receive(min_incomplete_length=1)).data
                size += len(block)
                digest.update(block)
                received.record(0, block)
            assert size == len(stream_payloads[i]) and digest.digest() == hashlib.sha256(stream_payloads[i]).digest()

        async def read_packets():
            while True:
                data = (await channel.receive()).data
                seq = int.from_bytes(data[:4], "big")
                assert data == packets[seq]
                ids.append(seq)
                received.record(1, data)

        async with asyncio.TaskGroup() as tasks:
            readers = [tasks.create_task(read_stream(i)) for i in range(2)]
            datagrams = tasks.create_task(read_packets())
            for writer, payload in zip(writers, stream_payloads, strict=True):
                writer.write(payload)
            for packet in packets:
                while len(peer._quic._datagrams_pending) >= 32:
                    await asyncio.sleep(0.001)
                peer._quic.send_datagram_frame(packet)
                peer.transmit()
            while peer._quic._datagrams_pending:
                await asyncio.sleep(0.005)
            await peer.ping()  # Forward FIFO has passed the last DATAGRAM.
            await asyncio.gather(*readers)
            await asyncio.sleep(0.05)
            datagrams.cancel()

        missing = count - len(ids)
        snapshot = assoc.resource_snapshot()
        observed = snapshot["receivedPayload"]
        print(f"QUIC receive: link={bps}, drop_every={loss}, stream bytes={received.totals[0]}, "
              f"datagrams={len(ids)}/{count}, samples={snapshot['recvThroughputSamplesRecorded']}, "
              f"timed streams={len(assoc._timed_streams)}")
        assert not assoc._timed_streams
        assert len(set(ids)) == len(ids)
        assert (missing > 0) if loss else (missing == 0)
        assert observed["streamBytes"] - before["streamBytes"] == sum(map(len, stream_payloads))
        assert observed["datagramBytes"] - before["datagramBytes"] == sum(len(packets[i]) for i in ids)
        counts, duration = received.concurrent_window()
        assert duration > 1 and min(counts) > min(received.totals) / 4
        goodput = sum(counts) * 8 / duration
        [entry] = [e for e in channel.connection_context.get_performance_cache_snapshot() if e["recvThroughputSamples"]]
        rate = entry["maxRecvThroughputBps"]
        print(f"QUIC receive: link={bps}, drop_every={loss}, estimate={rate:.0f}, app={goodput:.0f} bit/s, "
              f"missing={missing}/{count}, samples={entry['recvThroughputSamples']}")
        assert 0.75 * goodput <= rate <= 1.35 * goodput
        assert entry["maxSendThroughputBps"] is None
        assert 2 <= entry["recvThroughputSamples"] <= 1 + (received.arrivals[-1][0] - received.arrivals[0][0]) / 0.5
        for member in (*streams, channel):
            assert member.get_properties()["readOnly"]["quicAssociation"]["recvThroughputSamplesRecorded"] == entry["recvThroughputSamples"]


@pytest.mark.asyncio
@pytest.mark.parametrize(("protocol", "batch"), [
    pytest.param("udp", True, id="udp-batch"),
    pytest.param("quic", True, id="quic-batch"),
    pytest.param("quic", False, id="quic-direct"),
])
@pytest.mark.parametrize(("scheduler", "priorities", "target"), [
    pytest.param("Fair Capacity", (0, 1), 1/2, id="equal"),
    pytest.param("Weighted Fair Queueing", (0, 1), 2/3, id="favor-A"),
    pytest.param("Weighted Fair Queueing", (1, 0), 1/3, id="favor-B"),
])
async def test_receiver_bandwidth_share(protocol, batch, scheduler, priorities, target):
    loop = asyncio.get_running_loop()
    unit = (8 if protocol == "udp" else 32) * 1024
    offered = 6 * unit  # per member, enough to cover every measured window alone
    rate = 12 * unit     # nominal forward-link bytes/s
    receiver = Receiver(offered)
    async with AsyncExitStack() as stack:
        props = taps.TransportProperties()
        if protocol == "quic":
            server, address = await quic_sink(receiver)
            stack.callback(server.close)
            props.require("multistreaming")
            security = taps.SecurityParameters()
            security.with_server_name("localhost")
            security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
            security.set_alpn_protocols(["group-load"])
        else:
            sock, _ = await loop.create_datagram_endpoint(lambda: receiver, local_addr=LOCAL)
            address = sock.get_extra_info("sockname")
            stack.callback(sock.close)
            props.apply_profile("unreliable-datagram")
            props.set_property("direction", "Unidirectional Send")
            security = taps.SecurityParameters.disabled()

        transport, link = await loop.create_datagram_endpoint(
            lambda: FifoLink(address, rate), local_addr=LOCAL,
        )
        stack.callback(link.close)
        port = transport.get_extra_info("sockname")[1]
        remote = taps.RemoteEndpoint().with_address(LOCAL[0]).with_port(port).with_protocol(protocol)
        pre = taps.Preconnection(remote_endpoint=remote, transport_properties=props, security_parameters=security)
        a = await pre.initiate(timeout=5)
        stack.push_async_callback(a.close_group)
        if protocol == "quic":
            b = await a.clone()
            assert b.quic_association is a.quic_association
            assert [c.transports[0].stream_id for c in (a, b)] == [0, 4]
        else:
            b = await pre.initiate(timeout=5)
            a.connection_group.add_connection(b)
        a.set_property("connScheduler", scheduler)
        expected = []
        link.peak = 0
        for member, (conn, size) in enumerate(((a, 1024), (b, 512))):
            conn.set_property("connPriority", priorities[member])
            digest = hashlib.sha256()
            for seq in range(offered // size):
                data = bytes([member]) * (size - 4) + seq.to_bytes(4, "big")
                digest.update(data)
                if batch:
                    conn.enqueue_message(data)
                else:
                    await conn.send(data)
            expected.append(digest.digest())

        if batch:
            await a.flush_group_messages()
        await asyncio.wait_for(receiver.done.wait(), 10)
        assert receiver.totals == [offered, offered]
        assert [h.digest() for h in receiver.digests] == expected
        assert link.peak >= 4, "the senders never queued competing packets"
        assert len(link.sources) == (2 if protocol == "udp" else 1)

        # Exclude startup and the tail where the faster sender has drained.
        counts, seconds = receiver.window(unit, 4 * unit)
        assert seconds > (3 * unit / rate) * 0.5, "did not observe sustained contention"
        share = counts[0] / sum(counts)
        speeds = [round(n / seconds / 1024, 1) for n in counts]
        print(f"{protocol} {'batch' if batch else 'direct'} {scheduler} {priorities}: "
              f"A/B={counts} payload bytes in {seconds:.3f}s ({speeds} KiB/s), "
              f"A share={share:.1%}, target={target:.1%}")
        assert share == pytest.approx(target, abs=0.06)
        for n in (1, 2, 3):
            subwindow, _ = receiver.window(n * unit, (n + 1) * unit)
            assert subwindow[0] / unit == pytest.approx(target, abs=0.15), subwindow
