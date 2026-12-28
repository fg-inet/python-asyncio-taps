"""Receiver evidence on two independent, shaped routes to the same IP."""

import asyncio
import logging
import os
import socket
import ssl
from collections import Counter
from contextlib import asynccontextmanager

import pytest
from test_listener_views import HOSTS, KEYS, PROTOCOLS, V4, template
from test_pool_handover import link_state
from test_pool_multipath import configure, loopback as loopback, observe, paths, update
from test_quic_integration import _wait_until

import pytaps as taps
from examples.framer_example.lengthPrefixFramer import LengthPrefixFramer as Frame

SCENARIO = os.getenv("PYTAPS_POOL_SCENARIO")
pytestmark = pytest.mark.asyncio


@asynccontextmanager
async def receiver(sock, protocol, record):
    if protocol == "quic":
        from aioquic.asyncio import QuicConnectionProtocol
        from aioquic.asyncio.server import QuicServer
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.quic.events import StreamDataReceived

        class Peer(QuicConnectionProtocol):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.buffers = {}

            def datagram_received(self, data, addr):
                self.source = addr[0]
                super().datagram_received(data, addr)

            def quic_event_received(self, event):
                if not isinstance(event, StreamDataReceived):
                    return
                buf = self.buffers.setdefault(event.stream_id, bytearray())
                buf.extend(event.data)
                while len(buf) >= Frame.HEADER_LENGTH:
                    size, _, _ = Frame.HEADER.unpack_from(buf)
                    end = Frame.HEADER_LENGTH + size
                    if len(buf) < end:
                        break
                    if record(self.source, bytes(buf[Frame.HEADER_LENGTH:end])):
                        self._quic.send_stream_data(event.stream_id, bytes(buf[:end]))
                    del buf[:end]
                if event.end_stream:
                    self._quic.send_stream_data(event.stream_id, b"", end_stream=True)
                    self.buffers.pop(event.stream_id)

        config = QuicConfiguration(is_client=False, alpn_protocols=["taps-test"])
        config.load_cert_chain(KEYS / "localhost.pem", KEYS / "localhost.pem")
        server = QuicServer(configuration=config, create_protocol=Peer)
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: server, sock=sock)
        try:
            yield
        finally:
            server.close()
            transport.close()
            await asyncio.sleep(0)
        return

    if protocol == "udp":
        class Peer(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                if record(addr[0], data):
                    transport.sendto(data, addr)

        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(Peer, sock=sock)
        try:
            yield
        finally:
            transport.close()
        return

    writers = set()

    async def accept(reader, writer):
        source = writer.get_extra_info("peername")[0]
        writers.add(writer)
        try:
            while True:
                header = await reader.readexactly(Frame.HEADER_LENGTH)
                size, _, _ = Frame.HEADER.unpack(header)
                data = await reader.readexactly(size)
                if record(source, data):
                    writer.write(header + data)
                    await writer.drain()
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            writers.discard(writer)
            writer.close()

    tls = None
    if protocol == "tls-tcp":
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(KEYS / "localhost.pem")
        tls.set_alpn_protocols(["taps-test"])
    async with await asyncio.start_server(accept, sock=sock, ssl=tls):
        try:
            yield
        finally:
            for writer in tuple(writers):
                writer.transport.abort()


async def check_shared_limits(pool, probes, addresses):
    # Charge one full window on each socket in turn. Measure each
    # direction separately so one cap cannot hide a missing second cap.
    now = asyncio.get_running_loop().time
    for prop in ("maxSendRate", "maxRecvRate"):
        pool.set_property("multipathPolicy", "Interactive")
        pool.set_property("multipathPolicy", "Aggregate")
        pool.set_property(prop, 8 * len(b"probe-1"))
        start = now()
        for data in (b"probe-1", b"probe-2"):
            await pool.send(data)
            assert (await pool.receive(timeout=3)).data == data
        assert set(probes[-2:]) == set(addresses)
        assert now() - start >= .99
        pool.default_property(prop)


async def interrupt_quic_send(pool, child, deliveries):
    """Cut the selected association after an acknowledged frame prefix."""
    completions = []

    async def failed(context, error, connection):
        completions.append((context.message_id, error.bytes_sent))

    async def sent(context, connection):
        completions.append((context.message_id, "sent"))

    # Interactive uses live measurements, so don't assume it will pick
    # alpha after a bulk transfer. Gate both low-volume clone streams,
    # not the bulk streams which may still receive MAX_STREAM_DATA.
    gates = {}
    for member in pool._pool._live:
        assoc = member.quic_association
        stream = assoc.protocol._quic._streams[member.transports[0].stream_id]
        offset = stream.sender._buffer_stop
        gates[assoc] = stream, offset, stream.max_stream_data_remote, assoc.stream_write_buffer_high_water
        assoc.stream_write_buffer_high_water = 16
        stream.max_stream_data_remote = offset + 8
    assert len(gates) == 2
    before = len(deliveries)
    pool.on_send_error(failed)
    pool.on_sent(sent)
    try:
        interrupted = await pool.send(b"interrupted" * 100, taps.MessageContext(safely_replayable=True))
        await _wait_until(lambda: any(s.sender._buffer_stop > start for s, start, _, _ in gates.values()))
        lost, = [a for a, (s, start, _, _) in gates.items() if s.sender._buffer_stop > start]
        stream, offset, _, _ = gates[lost]
        await _wait_until(lambda: stream.sender._buffer_start >= offset + 8
                          and stream.sender._buffer_stop >= offset + 24)
        assert stream.sender._buffer_start == offset + 8
        assert stream.sender._buffer_stop == offset + 24
        await lost.abort_association("lost after prefix")
    finally:
        for assoc, (stream, _, limit, high_water) in gates.items():
            stream.max_stream_data_remote = limit
            assoc.stream_write_buffer_high_water = high_water
    await _wait_until(lambda: bool(completions))
    assert completions == [(interrupted, 24)]
    fresh = await pool.send(b"probe-after-loss")
    assert (await pool.receive(timeout=3)).data == b"probe-after-loss"
    await _wait_until(lambda: all(paths(c) == {"alpha", "beta"} and
                                  all(m.quic_association is not lost for m in c._pool._live)
                                  for c in (pool, child)))
    restored = {m.quic_association for m in pool._pool._live}
    assert lost not in restored and restored == {m.quic_association for m in child._pool._live}
    assert completions == [(interrupted, 24), (fresh, "sent")]
    assert len(deliveries) == before


@HOSTS
@pytest.mark.skipif(SCENARIO is not None, reason="separate loopback control")
async def test_quic_prefix_loss_on_one_of_two_associations(host, loopback):
    observed = []

    def record(source, data):
        if data.startswith(b"probe"):
            return True
        observed.append(data)
        return False

    with socket.socket(socket.AF_INET if host == V4 else socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        sock.bind((host, 0))
        pre = template("quic", server=False, host=host, port=sock.getsockname()[1])
        pre.transport_properties.ignore("preserveOrder")
        pre.add_framer(Frame())
        configure(pre)
        update(pre, (host, host))
        async with receiver(sock, "quic", record):
            pool = await pre.initiate(pool_size=2, timeout=4)
            try:
                child = await pool.clone()
                for i in range(2):
                    await pool.send(b"probe")
                    assert (await pool.receive(timeout=2)).data == b"probe"
                for m in pool._pool._live:
                    observe(m, 4_000_000, .001 if m.local_endpoint.interface == "alpha" else .4)
                child.set_property("multipathPolicy", "Interactive")
                await interrupt_quic_send(pool, child, observed)
                await child.send(b"probe-child")
                assert (await child.receive(timeout=2)).data == b"probe-child"
            finally:
                await pool.close_group()
        assert not observed and not pool._send_calls and not pool._pool._members


@pytest.mark.skipif(SCENARIO not in {"clear", "loss"}, reason="requires linux_quic_handover.sh clear or loss")
@PROTOCOLS
@pytest.mark.parametrize("version,addresses", [
    (4, ("192.0.2.2", "198.51.100.2")), (6, ("2001:db8:1::2", "2001:db8:2::2")),
])
async def test_two_links(protocol, version, addresses, caplog):
    # Alpha has lower latency; beta has three times its capacity and, in
    # the loss scenario, a deterministic drop on every 67th ingress packet.
    # The CI runner streams stderr synchronously. Two INFO writes per
    # packet can block the same event loop that drains the peer socket.
    caplog.set_level(logging.WARNING, logger="pytaps.transports")
    now = asyncio.get_running_loop().time
    probes, deliveries = [], []
    udp = protocol == "udp"
    size, count = (1380, 2600) if udp else (8192, 480)

    def record(source, data):
        if data.startswith(b"probe"):
            probes.append(source)
            return True
        deliveries.append((now(), source, int.from_bytes(data[:4], "big"), len(data)))
        return False

    with socket.socket(fileno=int(os.environ[f"PYTAPS_POOL_{protocol}_{version}"])) as sock:
        if udp:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        target, port = sock.getsockname()[:2]
        pre = template(protocol, server=False, host=target, port=port)
        pre.transport_properties.ignore("preserveOrder")
        if not udp:
            pre.add_framer(Frame())
        configure(pre)
        update(pre, addresses)
        async with receiver(sock, protocol, record):
            pool = await pre.initiate(pool_size=2, timeout=6)
            try:
                assert paths(pool) == {"alpha", "beta"}
                # Time independent echo probes. UDP has no kernel RTT; use
                # application measurements, never infer delay from a Send.
                # The relay's drop counter spans protocols, so the first
                # beta probe can itself be packet 67. Allow one more turn
                # on each path only for a drop confirmed by the receiver.
                lossy_udp = udp and SCENARIO == "loss"
                dropped = False
                for i in range(4 if lossy_udp else 2):
                    msg = b"probe" + bytes([i])
                    before = len(probes)
                    start = now()
                    await pool.send(msg)
                    try:
                        echo = await pool.receive(timeout=3)
                    except asyncio.TimeoutError:
                        if not lossy_udp or dropped or len(probes) != before:
                            raise
                        dropped = True
                        continue
                    assert echo.data == msg
                    if udp:
                        member = next(m for m in pool._pool._members if m.local_endpoint.address == probes[-1])
                        member.connection_context.record_performance_observation(
                            probes[-1], (target, port), protocol, network_id=member._performance_network_id(),
                            rtt=now() - start)
                    if set(probes) == set(addresses):
                        break
                    if i == 1 and not dropped:
                        break
                assert set(probes) == set(addresses)
                pool.set_property("multipathPolicy", "Interactive")
                for _ in range(4):
                    await pool.send(b"probe-fast")
                    assert (await pool.receive(timeout=2)).data == b"probe-fast"
                    assert probes[-1] == addresses[0], probes
                pool.set_property("multipathPolicy", "Aggregate")
                if udp:
                    # Measure delivery at the independent peer before the
                    # trial. UDP is not provided any transport-level ACKs.
                    for seq in range(300):
                        await pool.send(seq.to_bytes(4, "big") + bytes(size - 4))
                    await _wait_until(lambda: not pool._send_calls)
                    await asyncio.sleep(.8)
                    for member in pool._pool._members:
                        address = member.local_endpoint.address
                        arrivals = [t for t, source, _, _ in deliveries if source == address]
                        assert len(arrivals) > 50
                        rate = (len(arrivals) - 1) * size * 8 / (arrivals[-1] - arrivals[0])
                        member.connection_context.record_performance_observation(
                            address, (target, port), protocol, network_id=member._performance_network_id(),
                            send_throughput_bps=rate)
                    deliveries.clear()
                next_batch = start = now()
                max_lag = 0
                async with asyncio.timeout(16):
                    for seq in range(count):
                        if udp:
                            # Offer 16 Mbit/s, but do not dump a backlog into
                            # the shapers after a scheduling pause. Allow one
                            # batch of catch-up for normal timer jitter.
                            if seq % 8 == 0:
                                await asyncio.sleep(max(0, next_batch - now()))
                                tick = now()
                                max_lag = max(max_lag, tick - next_batch)
                                next_batch = max(tick, next_batch + 8 * size * 8 / 16_000_000)
                        else:
                            while (seq - len(deliveries)) * size >= 320 * 1024:
                                await asyncio.sleep(.002)
                        await pool.send(seq.to_bytes(4, "big") + bytes(size - 4))
                    if udp:
                        await _wait_until(lambda: not pool._send_calls)
                        await asyncio.sleep(.8)
                    else:
                        while len(deliveries) < count:
                            await asyncio.sleep(.005)
                totals = Counter(x[1] for x in deliveries)
                goodput = len(deliveries) * size * 8 / (deliveries[-1][0] - start) / 1e6
                print(f"Pool wire: IPv{version} {protocol} {SCENARIO} {goodput:.2f} Mbit/s, "
                      f"delivered={dict(totals)}, interactive={probes[-4:]}, "
                      f"max batch lag={max_lag * 1000:.1f} ms", flush=True)
                assert set(totals) == set(addresses)
                assert all(n == size and 0 <= seq < count for _, _, seq, n in deliveries)
                assert len({x[2] for x in deliveries}) == len(deliveries)
                if not udp:
                    assert len(deliveries) == count
                else:
                    assert len(deliveries) > .6 * count
                    if SCENARIO == "loss":
                        assert len(deliveries) < count
                if SCENARIO == "clear":
                    assert goodput > 12
                if SCENARIO == "clear" or protocol == "quic":
                    await check_shared_limits(pool, probes, addresses)
                    child = await pool.clone()
                    await child.wait_ready(timeout=5)
                    assert paths(child) == {"alpha", "beta"}
                    if protocol == "quic":
                        associations = {m.quic_association for m in pool._pool._live}
                        assert len(associations) == 2
                        assert associations == {m.quic_association for m in child._pool._live}
                    for msg in (b"probe-child-1", b"probe-child-2"):
                        await child.send(msg)
                        assert (await child.receive(timeout=2)).data == msg
                    assert set(probes[-2:]) == set(addresses)
                    child.set_property("multipathPolicy", "Interactive")
                    assert pool.get_property("multipathPolicy") == "Interactive"
                    if protocol == "quic":
                        await interrupt_quic_send(child, pool, deliveries)
                    # The link stays up and the IP is unchanged. Withdrawing
                    # the VPN identity alone must stop traffic on beta.
                    update(pre, addresses, network="unrelated")
                    await _wait_until(lambda: all(paths(p) == {"alpha"} and p.get_property("poolSize") == 2
                                                  for p in (pool, child)))
                    for p in (pool, child):
                        await p.send(b"probe-private")
                        assert (await p.receive(timeout=2)).data == b"probe-private"
                    assert probes[-2:] == [addresses[0], addresses[0]]
                    update(pre, addresses)
                    await _wait_until(lambda: all(paths(p) == {"alpha", "beta"} for p in (pool, child)))
                    link_state(False)
                    update(pre, addresses, devices=("beta",))
                    await _wait_until(lambda: all(paths(p) == {"beta"} for p in (pool, child)))
                    await pool.send(b"probe-parent")
                    await child.send(b"probe-child")
                    assert (await child.receive(timeout=3)).data == b"probe-child"
                    assert (await pool.receive(timeout=3)).data == b"probe-parent"
                    assert probes[-2:] == [addresses[1], addresses[1]]
                    link_state(True)
                    update(pre, addresses)
                    await _wait_until(lambda: all(paths(p) == {"alpha", "beta"} for p in (pool, child)))
                    if protocol == "quic":
                        assert len(deliveries) == count
                        print(f"Pool wire: IPv{version} quic {SCENARIO} shared clones, VPN withdrawal, "
                              "link restoration and interrupted Send without replay passed", flush=True)
            finally:
                if SCENARIO == "clear" or protocol == "quic":
                    link_state(True)
                await pool.close_group()
            assert not pool._pool._readers and not pool._pool._reapers and not pool._pool._members
