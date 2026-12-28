"""Receiver evidence on two independent, shaped routes to the same IP."""

import asyncio
import logging
import os
import socket
import ssl
from collections import Counter
from contextlib import asynccontextmanager

import pytest
from test_listener_views import KEYS, template
from test_pool_handover import link_state
from test_pool_multipath import PROTOCOLS, configure, paths, update
from test_quic_integration import _wait_until

from examples.framer_example.lengthPrefixFramer import LengthPrefixFramer as Frame

SCENARIO = os.getenv("PYTAPS_POOL_SCENARIO")
pytestmark = [pytest.mark.asyncio, pytest.mark.skipif(
    SCENARIO not in {"clear", "loss"}, reason="requires linux_quic_handover.sh clear or loss")]


@asynccontextmanager
async def receiver(sock, protocol, record):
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
                for i in range(2):
                    msg = b"probe" + bytes([i])
                    start = now()
                    await pool.send(msg)
                    assert (await pool.receive(timeout=3)).data == msg
                    if udp:
                        member = next(m for m in pool._pool._members if m.local_endpoint.address == probes[-1])
                        member.connection_context.record_performance_observation(
                            probes[-1], (target, port), protocol, network_id=member._performance_network_id(),
                            rtt=now() - start)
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
                    await check_shared_limits(pool, probes, addresses)
                    child = await pool.clone()
                    await child.wait_ready(timeout=5)
                    assert paths(child) == {"alpha", "beta"}
                    for msg in (b"probe-child-1", b"probe-child-2"):
                        await child.send(msg)
                        assert (await child.receive(timeout=2)).data == msg
                    assert set(probes[-2:]) == set(addresses)
                    child.set_property("multipathPolicy", "Interactive")
                    assert pool.get_property("multipathPolicy") == "Interactive"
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
            finally:
                if SCENARIO == "clear":
                    link_state(True)
                await pool.close_group()
            assert not pool._pool._readers and not pool._pool._reapers and not pool._pool._members
