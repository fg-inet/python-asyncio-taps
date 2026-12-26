import asyncio
import os
import re
import socket
import struct
import sys
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from loopback_capture import capture_loopback
from tcp_stream_peer import receive_peers

import pytaps as taps
from pytaps import tcp_metrics, transports


@pytest.mark.parametrize(("platform", "offset", "values", "expected"), [
    ("linux", 68, (75_000, 12_500), (0.075, 0.0125, "linux-tcp-info")),
    ("darwin", 40, (33, 75, 0), (0.075, 0, "darwin-tcp-connection-info")),
    ("linux", 68, (0, 1000), None),
    ("darwin", 40, (0, 75, 5), None),
    ("darwin", 40, (1, 0, 5), None),
])
def test_native_rtt_layouts(monkeypatch, platform, offset, values, expected):
    monkeypatch.setattr(tcp_metrics, "sys", SimpleNamespace(platform=platform))
    data = bytes(offset) + struct.pack("=" + "I" * len(values), *values)
    sock = Mock()
    sock.getsockopt.return_value = data
    assert tcp_metrics.read_tcp_rtt(sock) == expected
    sock.getsockopt.assert_called_once_with(socket.IPPROTO_TCP, 11 if platform == "linux" else 0x106, 256)
    sock.getsockopt.return_value = data[:-1]
    assert tcp_metrics.read_tcp_rtt(sock) is None
    sock.getsockopt.side_effect = OSError("not available")
    assert tcp_metrics.read_tcp_rtt(sock) is None


def test_unknown_platform_never_probes_another_kernels_option(monkeypatch):
    monkeypatch.setattr(tcp_metrics, "sys", SimpleNamespace(platform="freebsd"))
    sock = Mock()
    assert tcp_metrics.read_tcp_rtt(sock) is None
    assert tcp_metrics.read_delivery_counters(sock) is None
    assert tcp_metrics.read_received_bytes(sock) is None
    sock.getsockopt.assert_not_called()


@pytest.mark.parametrize(("platform", "offset", "option"), [("linux", 128, 11), ("darwin", 88, 0x106)])
def test_received_counter_requires_complete_native_prefix(monkeypatch, platform, offset, option):
    monkeypatch.setattr(tcp_metrics, "sys", SimpleNamespace(platform=platform))
    sock = Mock()
    data = bytes(offset) + struct.pack("=Q", 2**40 + 42)
    sock.getsockopt.return_value = data
    assert tcp_metrics.read_received_bytes(sock) == 2**40 + 42
    sock.getsockopt.assert_called_once_with(socket.IPPROTO_TCP, option, 256)
    sock.getsockopt.return_value = bytes(len(data))
    assert tcp_metrics.read_received_bytes(sock) == 0
    sock.getsockopt.return_value = data[:-1]
    assert tcp_metrics.read_received_bytes(sock) is None
    sock.getsockopt.side_effect = OSError()
    assert tcp_metrics.read_received_bytes(sock) is None


def test_receive_estimate_requires_continuous_socket_progress_in_one_scope():
    meter = tcp_metrics.ReceiveRateEstimator(bound_by_payload=False)
    for i in range(40):
        assert meter.observe("A", i * 1000, i / 4) is None  # sparse
    rates = [meter.observe("A", 50000 + i * 100, 10 + i / 16) for i in range(26)]
    assert [r for r in rates if r is not None] == [12800, 12800]
    for i in range(16):
        assert meter.observe("B", 53000 + i * 100, 12 + i / 16) is None
    for i, count in enumerate([None, 42, 41, 41] * 8):
        assert meter.observe("B", count, 13 + i / 16) is None


@pytest.mark.parametrize(("raw", "unique", "expected"), [
    (300, 100, 12800), (100, 300, 12800), (300, 0, None), (0, 100, None), (None, 100, None),
])
def test_darwin_peaks_need_both_kernel_progress_and_new_stream_payload(raw, unique, expected):
    meter = tcp_metrics.ReceiveRateEstimator(bound_by_payload=True)
    rates = []
    for i in range(49):
        now = i / 16
        if meter.should_poll(unique, now):
            rate = meter.observe("wifi", i * raw if raw is not None else None, now)
            if rate is not None:
                rates.append(rate)
    assert set(rates) == ({expected} if expected else set())


def test_linux_delivery_counters_require_complete_native_prefix(monkeypatch):
    monkeypatch.setattr(tcp_metrics, "sys", SimpleNamespace(platform="linux"))
    data = bytearray(184)
    for offset, fmt, value in [(120, "=Q", 2**40), (144, "=I", 50), (168, "=Q", 700), (176, "=Q", 42)]:
        struct.pack_into(fmt, data, offset, value)
    sock = Mock()
    sock.getsockopt.return_value = data
    assert tcp_metrics.read_delivery_counters(sock) == (2**40, 50, 700, 42, False)
    data[7] = 1 if sys.byteorder == "little" else 128
    assert tcp_metrics.read_delivery_counters(sock).app_limited
    sock.getsockopt.return_value = data[:-1]
    assert tcp_metrics.read_delivery_counters(sock) is None
    sock.getsockopt.side_effect = OSError()
    assert tcp_metrics.read_delivery_counters(sock) is None


def test_only_backlogged_kernel_ack_progress_estimates_send_capacity():
    before = tcp_metrics.DeliveryCounters(1000, 100, 8000, 200, False)
    after = tcp_metrics.DeliveryCounters(101000, 200, 1_008_000, 200, False)
    rate = tcp_metrics.backlogged_send_bps
    assert rate(before, after, 1) == 800_000
    assert rate(before, after, 0.1) is None
    assert rate(before._replace(notsent=0), after, 1) is None
    for field in ({"app_limited": True}, {"notsent": 0}, {"acked": 1000}, {"acked": 2}, {"busy_us": 50_000},
                  {"rwnd_limited_us": 600_000}, {"rwnd_limited_us": 0}):
        assert rate(before, after._replace(**field), 1) is None


def test_isolated_ack_bursts_or_network_changes_cannot_set_a_peak():
    estimator = tcp_metrics.SendRateEstimator()

    def sample(t, acked, network="wifi", limited=False):
        counters = tcp_metrics.DeliveryCounters(acked, 1024, t * 1_000_000, 0, limited)
        return estimator.observe(network, counters, t)

    assert sample(0, 0) is None
    assert sample(1, 1000) is None
    assert sample(2, 4000) == 8000  # one burst, not sustained 24 kbit/s
    assert sample(3, 5000, "cell") is None
    assert sample(4, 6000, "cell", limited=True) is None
    assert sample(5, 7000, "cell") is None
    assert sample(6, 8000, "cell") is None
    assert sample(7, 9000, "cell") == 8000


@asynccontextmanager
async def tcp_pair(protocol, port=0, **kwargs):
    async with tcp_pair_with_listener(protocol, port, **kwargs) as (client, accepted, _):
        yield client, accepted


@asynccontextmanager
async def tcp_pair_with_listener(protocol, port=0, *, properties=None, host="127.0.0.1", framer_factory=None,
                                 listener_properties=None):
    server_tls = client_tls = taps.SecurityParameters.disabled()
    if protocol == "tls-tcp":
        keys = Path(__file__).parent / "keys"
        server_tls, client_tls = taps.SecurityParameters(), taps.SecurityParameters()
        server_tls.add_identity(str(keys / "localhost.pem"))
        client_tls.add_trust_ca(str(keys / "MyRootCA.pem"))
    local = taps.LocalEndpoint().with_address(host).with_port(port).with_protocol(protocol)
    server = taps.Preconnection(local_endpoint=local, security_parameters=server_tls,
                                transport_properties=listener_properties)
    if framer_factory:
        server.add_framer(framer_factory())
    listener = await server.listen(timeout=3)
    client = accepted = None
    try:
        remote = taps.RemoteEndpoint().with_address(host).with_port(listener.local_endpoint.port).with_protocol(protocol)
        if protocol == "tls-tcp":
            remote.with_hostname("localhost")
        # Give the socket's actual source address an identifiable attachment.
        context = taps.ConnectionContext()
        context.apply_system_policy(taps.SystemPolicySnapshot(interfaces={
            "loopback": {"addresses": [{"address": host, "family": "ipv6" if ":" in host else "ipv4"}],
                         "networkId": "test-net"},
        }))
        pre = taps.Preconnection(
            local_endpoint=taps.LocalEndpoint().with_address(host), remote_endpoint=remote,
            security_parameters=client_tls, connection_context=context, transport_properties=properties,
        )
        if framer_factory:
            pre.add_framer(framer_factory())
        client = await pre.initiate(timeout=3)
        accepted = await listener.accept(timeout=3)
        yield client, accepted, listener
    finally:
        for conn in (client, accepted):
            if conn is not None:
                conn.close()
                await conn.wait_closed(timeout=3)
        await listener.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp"])
async def test_live_keep_alive_socket_options(protocol):
    idle = getattr(socket, "TCP_KEEPIDLE", getattr(socket, "TCP_KEEPALIVE", None))
    if idle is None:
        pytest.skip("platform has no TCP idle option")
    props = taps.TransportProperties().require("keepAlive")
    async with tcp_pair(protocol, properties=props) as (client, accepted):
        for conn in (client, accepted):
            sock = conn.transports[0]._transport_socket()
            default = sock.getsockopt(socket.IPPROTO_TCP, idle)
            assert bool(sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)) == (conn is client)
            conn.set_property("keepAliveTimeout", 7)
            assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
            assert sock.getsockopt(socket.IPPROTO_TCP, idle) == 7
            conn.set_property("keepAliveTimeout", "Disabled")
            assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) == 0
            conn.default_property("keepAliveTimeout")
            assert bool(sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)) == (conn is client)
            if conn is client:
                assert sock.getsockopt(socket.IPPROTO_TCP, idle) == default
        await exchange(client, accepted)


async def _next_segment(capture, pattern):
    while True:
        line = await capture.stdout.readline()
        assert line, "tcpdump exited during TCP probe capture"
        match = re.search(pattern, line)
        if match:
            return int(match.group(1))


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp"])
async def test_tcp_keep_alive_on_wire(protocol):
    props = taps.TransportProperties().set_property("connTimeout", 2).set_property("keepAliveTimeout", 1)
    async with tcp_pair(protocol, properties=props) as (client, accepted):
        sock = client.transports[0]._transport_socket()
        port = sock.getpeername()[1]
        async with capture_loopback("tcp", port, "-S", "-vv", "--immediate-mode") as capture:
            async def mark():
                await client.send(b"mark")
                assert (await accepted.receive(4, 4, timeout=2)).data == b"mark"
                return await asyncio.wait_for(_next_segment(capture, rb"seq \d+:(\d+),"), 3)

            async def probe(end, timeout=4):
                # A keep-alive has no payload and probes SND.NXT - 1.
                seq = await asyncio.wait_for(_next_segment(capture, rb"Flags \[\.\].*seq (\d+), .*length 0\b"), timeout)
                assert seq == (end - 1) % (1 << 32)

            end = await mark()
            await probe(end)
            client.set_property("keepAliveTimeout", 2)  # equal to connTimeout
            end = await mark()
            with pytest.raises(asyncio.TimeoutError):
                await probe(end, 1.4)
            await probe(end)
            client.set_property("keepAliveTimeout", 4)  # exceeds connTimeout
            assert not sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
            end = await mark()
            with pytest.raises(asyncio.TimeoutError):
                await probe(end, 1.4)
            client.set_property("keepAliveTimeout", 1)
            await probe(end)
            if hasattr(socket, "TCP_USER_TIMEOUT"):
                client.set_property("connTimeout", 0.5)
                assert not sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
                end = await mark()
                with pytest.raises(asyncio.TimeoutError):
                    await probe(end, 1.4)
                client.set_property("connTimeout", 1)
                await probe(end)
            client.set_property("keepAliveTimeout", "Disabled")
            end = await mark()
            with pytest.raises(asyncio.TimeoutError):
                await probe(end, 1.4)
            await exchange(client, accepted)


async def exchange(client, accepted):
    await client.send(b"ping")
    assert (await accepted.receive(4, 4, timeout=2)).data == b"ping"
    await accepted.send(b"pong")
    assert (await client.receive(4, 4, timeout=2)).data == b"pong"


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform not in {"linux", "darwin"}, reason="no kernel TCP RTT reader")
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp"])
async def test_live_rtt_for_client_and_accepted_socket(protocol):
    source = "linux-tcp-info" if sys.platform == "linux" else "darwin-tcp-connection-info"
    async with tcp_pair(protocol) as (client, accepted):
        await exchange(client, accepted)
        await asyncio.sleep(1.05)  # exercise a second poll after data has been ACKed
        await exchange(client, accepted)
        for conn, peer, network in ((client, accepted, "test-net"), (accepted, client, "default")):
            context = conn.connection_context
            [entry] = context.get_performance_cache_snapshot()
            remote = ("127.0.0.1", peer.local_endpoint.port)
            assert (entry["network"], entry["localAddress"], entry["remoteAddress"],
                    entry["remotePort"], entry["protocol"]) == (network, "127.0.0.1", *remote, protocol)
            assert entry["lastSource"] == source and entry["latestRtt"] > 0
            assert entry["rttVariation"] >= 0 and entry["rttSamples"] >= 1
            assert entry["maxSendThroughputBps"] is None and entry["sendThroughputSamples"] == 0
            assert context.get_performance_metrics(None, remote, protocol, network_id="unrelated") is None
            assert context.get_performance_metrics(None, (remote[0], 0), protocol, network_id=network) is None
            other = "tcp" if protocol == "tls-tcp" else "tls-tcp"
            assert context.get_performance_metrics(None, remote, other, network_id=network) is None


@pytest.mark.asyncio
async def test_unavailable_rtt_is_not_establishment_time_and_polls_are_bounded(monkeypatch):
    reader = Mock(return_value=None)
    monkeypatch.setattr(transports, "read_tcp_rtt", reader)
    async with tcp_pair("tcp") as (client, accepted):
        assert reader.call_count == 2  # one on Ready, one on acceptance
        await exchange(client, accepted)
        [entry] = client.connection_context.get_performance_cache_snapshot()
        assert entry["establishmentSamples"] == 1
        assert entry["rttSamples"] == 0 and entry["latestRtt"] is None
        assert reader.call_count == 2
        reader.return_value = (0.03, 0, "test-sample")
        client.transports[0]._next_rtt_poll = 0
        await exchange(client, accepted)
        [entry] = client.connection_context.get_performance_cache_snapshot()
        assert entry["rttSamples"] == 1 and entry["latestRtt"] == 0.03
        assert entry["establishmentSamples"] == 1 and reader.call_count == 3


@pytest.mark.asyncio
async def test_application_cap_and_close_discard_pending_delivery_interval(monkeypatch):
    monkeypatch.setattr(transports, "SEND_POLL_INTERVAL", 0.5)
    async with tcp_pair("tcp") as (client, accepted):
        tx = client.transports[0]
        tx.pause_writing()
        timer = tx._delivery_timer
        client.set_property("maxSendRate", 8)
        assert timer.cancelled() and tx._delivery_timer is None
        client.default_property("maxSendRate")
        timer = tx._delivery_timer
        tx.resume_writing()
        await exchange(client, accepted)
    assert timer.cancelled() and tx._delivery_estimator is None


@pytest.mark.asyncio
async def test_empty_send_queue_restarts_warmup_while_writer_is_paused(monkeypatch):
    async with tcp_pair("tcp") as (client, _):
        tx = client.transports[0]
        timer = Mock()
        clock = Mock()
        with monkeypatch.context() as patch:
            patch.setattr(tx, "loop", SimpleNamespace(call_later=timer, time=clock))
            patch.setattr(transports, "SEND_POLL_INTERVAL", 0.5)
            read = Mock()
            patch.setattr(transports, "read_delivery_counters", read)
            tx.pause_writing()
            # Fire just the armed callbacks. A zero must neither publish a
            # rate nor bridge two intervals across a gap in kernel evidence.
            for tick, unsent in enumerate((4096, 4096, 0, 4096, 4096, 4096, 0)):
                assert tx._delivery_timer is not None, f"polling stopped before tick {tick}"
                if tick == 6:
                    tx.resume_writing()
                now = tick / 2
                clock.return_value = now
                read.return_value = tcp_metrics.DeliveryCounters(tick * 10000, unsent, tick * 500000, 0, False)
                delay, poll = timer.call_args.args
                assert delay == 0.5
                poll()
                metrics = client.connection_context.get_performance_metrics()
                assert metrics["sendThroughputSamples"] == int(tick >= 5)
        assert tx._delivery_timer is None and tx._delivery_estimator is None


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_TCP_RTT_PORTS"), reason="requires isolated Linux netem paths")
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp"])
async def test_netem_delay_visible_in_kernel_rtt(protocol):
    # The runner delays packets from the first listener port by 40ms, not
    # application replies. The unmodified second port is a simultaneous control.
    slow_port, fast_port = map(int, os.environ["PYTAPS_TCP_RTT_PORTS"].split(","))
    async with tcp_pair(protocol, slow_port) as slow, tcp_pair(protocol, fast_port) as fast:
        for _ in range(6):
            await asyncio.gather(exchange(*fast), exchange(*slow))
        await asyncio.sleep(1.05)
        await asyncio.gather(exchange(*fast), exchange(*slow))

        def latest(pair):
            [entry] = pair[0].connection_context.get_performance_cache_snapshot()
            assert entry["lastSource"] == "linux-tcp-info"
            return entry["latestRtt"]

        control, delayed = latest(fast), latest(slow)
        print(f"{protocol} kernel SRTT: control={control:.6f}s delayed={delayed:.6f}s")
        assert delayed - control >= 0.025


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_TCP_RATE_PORTS"), reason="requires isolated Linux shaped paths")
@pytest.mark.parametrize("protocol", ["tcp", "tls-tcp"])
async def test_backlogged_send_estimate_tracks_receiver_goodput(protocol, monkeypatch):
    estimates = []
    receive_estimates = []
    for port, link_bps in zip(map(int, os.environ["PYTAPS_TCP_RATE_PORTS"].split(",")), (4_000_000, 12_000_000), strict=True):
        async with tcp_pair(protocol, port) as (client, accepted):
            sock = client.transports[0]._transport_socket()
            # The fast TBF can queue 300 kB (12 Mbit/s for 200 ms). Bytes
            # already handed to it are in flight, not TCP_INFO.notsent_bytes.
            # Leave space for unsent data behind the bottleneck as well.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 512 * 1024)
            # A deliberately sparse sender on the same link is NOT a capacity sample.
            for _ in range(3):
                await exchange(client, accepted)
                await asyncio.sleep(0.25)
            [entry] = client.connection_context.get_performance_cache_snapshot()
            assert entry["maxSendThroughputBps"] is None
            receiver = accepted.transports[0]._transport_socket()
            before = tcp_metrics.read_received_bytes(receiver)
            assert before is not None
            polls = []
            loop = asyncio.get_running_loop()

            def trace_poll(probed):
                counters = tcp_metrics.read_delivery_counters(probed)
                if probed.fileno() == sock.fileno():
                    polls.append((loop.time(), counters))
                return counters

            monkeypatch.setattr(transports, "read_delivery_counters", trace_poll)
            payload = b"x" * 65536
            # Give consecutive backlogged windows room on a shared runner;
            # startup, receiver stalls and the drained tail are not samples.
            blocks = link_bps // len(payload)  # eight seconds at the shaped rate
            start = asyncio.get_running_loop().time()
            for _ in range(blocks):
                await client.send(payload)
            received = 0
            while received < blocks * len(payload):
                msg = await accepted.receive(1, len(payload), timeout=5)
                assert msg.data and msg.data == payload[:len(msg.data)]
                received += len(msg.data)
            elapsed = asyncio.get_running_loop().time() - start
            assert received == blocks * len(payload)
            peer_bps = received * 8 / elapsed
            [entry] = client.connection_context.get_performance_cache_snapshot()
            estimate = entry["maxSendThroughputBps"]
            print(f"TCP send: {protocol} link={link_bps} peer={peer_bps:.0f} estimate={estimate} "
                  f"samples={entry['sendThroughputSamples']} sndbuf={sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)} "
                  f"polls(notsent,app_limited,span_ms,ack_bytes,busy_ms,rwnd_ms)={delivery_trace(polls)}")
            assert entry["sendThroughputSamples"] >= 2
            assert 0.6 * link_bps <= peer_bps <= 1.15 * link_bps
            assert peer_bps * 0.75 <= estimate <= peer_bps * 1.30
            assert not accepted.connection_context.get_performance_metrics()["sendThroughputSamples"]
            receive_estimates.append(check_receive_estimate(
                accepted, receiver, before, received, peer_bps, link_bps, "accepted",
            ))
            estimates.append(estimate)
    assert estimates[1] > 2 * estimates[0]
    assert receive_estimates[1] > 2 * receive_estimates[0]


def delivery_trace(polls):
    rows = []
    previous = None
    for now, counters in polls:
        if counters is None:
            rows.append(None)
        else:
            delta = () if previous is None else (
                round(1000 * (now - previous[0])), counters.acked - previous[1].acked,
                (counters.busy_us - previous[1].busy_us) // 1000,
                (counters.rwnd_limited_us - previous[1].rwnd_limited_us) // 1000,
            )
            rows.append((counters.notsent, int(counters.app_limited), *delta))
        previous = (now, counters) if counters is not None else None
    return rows


def check_receive_estimate(conn, sock, before, size, app_bps, link_bps, role, *, tolerance=0.30, app_peak=None):
    tcp_bytes = tcp_metrics.read_received_bytes(sock) - before
    if conn.protocol == "tls-tcp":
        assert tcp_bytes > size  # includes TLS record overhead
    elif sys.platform == "darwin":
        # XNU's tcpi_rxbytes includes duplicate segments. send_and_count
        # independently checked exactly size bytes of application payload.
        assert tcp_bytes >= size
    else:
        assert tcp_bytes == size
    metrics = conn.connection_context.get_performance_metrics(
        sock.getsockname(), sock.getpeername(), conn.protocol, network_id=conn._performance_network_id(),
    )
    peak = metrics["maxRecvThroughputBps"]
    print(f"TCP receive: {conn.protocol} {role} link={link_bps} plaintext={size} tcp={tcp_bytes} "
          f"app={app_bps:.0f} app_peak={app_peak} estimate={peak} samples={metrics['recvThroughputSamples']}")
    assert metrics["recvThroughputSamples"] >= 2
    assert 0.6 * link_bps <= app_bps <= 1.15 * link_bps
    reference = app_bps
    if app_peak is not None:
        assert 0 < app_peak <= 1.15 * link_bps
        reference = app_peak
    assert (1 - min(0.25, tolerance)) * reference <= peak <= (1 + tolerance) * reference
    return peak


def peak_read_bps(arrivals):
    """Fastest full second of cumulative application reads, excluding startup."""
    first = 0
    peak = 0
    for now, count in arrivals:
        while now - arrivals[first][0] >= 1:
            start, before = arrivals[first]
            peak = max(peak, 8 * (count - before) / (now - start))
            first += 1
    return peak


def test_peak_read_bps_excludes_startup_and_short_bursts():
    reads = [(0, 1000), (1, 1500), (1.5, 2000), (2, 2500), (2.1, 2510)]
    assert peak_read_bps(reads) == 8000
    assert peak_read_bps([(0, 0), (0.01, 10000)]) == 0


async def send_and_count(conn, writer, size, pace=None, *, arrivals=None):
    payload = b"r" * (pace // 800 if pace else 32768)  # 10ms writes for the unprivileged control
    loop = asyncio.get_running_loop()

    async def send():
        for offset in range(0, size, len(payload)):
            if pace:
                await asyncio.sleep(max(0, start + 8 * offset / pace - loop.time()))
            writer.write(payload[:size - offset])
            await writer.drain()

    async def consume():
        count = 0
        while count < size:
            chunk = (await conn.receive(1, len(payload), timeout=5)).data
            assert chunk and chunk == payload[:len(chunk)]
            count += len(chunk)
            if arrivals is not None:
                arrivals.append((loop.time(), count))
        assert count == size

    start = loop.time()
    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(send())
        tasks.create_task(consume())
    return 8 * size / (asyncio.get_running_loop().time() - start)


@asynccontextmanager
async def rate_peer(accepted, ports, context, minimums=None):
    host = "127.0.0.1"
    pre = taps.Preconnection(
        local_endpoint=taps.LocalEndpoint().with_address(host),
        remote_endpoints=[taps.RemoteEndpoint().with_address(host).with_port(p).with_protocol("tcp") for p in ports],
        connection_context=context, security_parameters=taps.SecurityParameters.disabled(),
    )
    if minimums:
        pre.set_property("minSendRate", minimums[0])
        pre.set_property("minRecvRate", minimums[1])
    client = await pre.initiate(timeout=3)
    try:
        reader, writer = await asyncio.wait_for(accepted.get(), 3)
        try:
            yield client, reader, writer
        finally:
            writer.close()
            await writer.wait_closed()
    finally:
        client.close()
        await client.wait_closed(timeout=3)


async def measure_rate_path(accepted, port, upload, download):
    context = taps.ConnectionContext()
    async with rate_peer(accepted, [port], context) as (client, reader, writer):
        sock = client.transports[0]._transport_socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 512 * 1024)
        block = b"u" * 65536
        blocks = upload // len(block)  # eight seconds of backlogged traffic

        async def send():
            for _ in range(blocks):
                await client.send(block)

        loop = asyncio.get_running_loop()
        start = loop.time()
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(send())
            for _ in range(blocks):
                assert await asyncio.wait_for(reader.readexactly(len(block)), 5) == block
        sent = 8 * blocks * len(block) / (loop.time() - start)
        received = await send_and_count(client, writer, download // 2)
        metrics = context.get_performance_metrics(sock.getsockname(), sock.getpeername(), "tcp")
        peaks = metrics["maxSendThroughputBps"], metrics["maxRecvThroughputBps"]
        print(f"Minimum rate: port={port} app_send_recv={sent:.0f},{received:.0f} cached_send_recv={peaks}")
        for link, goodput, peak in zip((upload, download), (sent, received), peaks, strict=True):
            assert 0.6 * link <= goodput <= 1.15 * link
            assert peak is not None and 0.75 * goodput <= peak <= 1.30 * goodput
        return peaks


@pytest.mark.asyncio
async def test_minimum_rate_selection_on_asymmetric_paths():
    # The portable run uses known peaks. In the network namespace obtain
    # both directions from the TCP estimators on these very same sockets.
    configured = os.getenv("PYTAPS_MIN_RATE_PORTS")
    ports = map(int, configured.split(",")) if configured else (0, 0)
    accepted = asyncio.Queue()

    def accept(reader, writer):
        accepted.put_nowait((reader, writer))

    async with AsyncExitStack() as stack:
        rates = {}
        for port, link in zip(ports, ((4_000_000, 12_000_000), (12_000_000, 4_000_000)), strict=True):
            server = await stack.enter_async_context(await asyncio.start_server(accept, "127.0.0.1", port))
            port = server.sockets[0].getsockname()[1]
            rates[port] = await measure_rate_path(accepted, port, *link) if configured else link
        down, up = rates

        async def race(label, order, minimums, expected):
            # Isolate each race from prior connection outcomes and RTTs.
            context = taps.ConnectionContext()
            for port, (upload, download) in rates.items():
                peer = ("127.0.0.1", port)
                context.record_performance_observation(peer[0], peer, "tcp", recv_throughput_bps=download)
                if label == "missing" and port == down:
                    continue
                ttl = 0.01 if label == "expired" and port == up else None
                context.record_performance_observation(peer[0], peer, "tcp", send_throughput_bps=upload,
                                                       throughput_lifetime=ttl)
            if label == "expired":
                await asyncio.sleep(0.03)
            async with rate_peer(accepted, order, context, minimums) as (client, reader, writer):
                await client.send(b"selected")
                assert await asyncio.wait_for(reader.readexactly(8), 3) == b"selected"
                winner = writer.get_extra_info("sockname")[1]
                print(f"Minimum rate: {label} minimums={minimums} order={order} selected={winner}")
                assert winner == expected

        await race("upload", [down, up], (8e6, 2e6), up)
        await race("download", [up, down], (2e6, 8e6), down)
        await race("missing", [down, up], (8e6, 2e6), down)
        await race("expired", [down, up], (8e6, 2e6), down)
        await race("neither", [up, down], (8e6, 8e6), up)
        await race("both", [down, up], (2e6, 2e6), down)


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("PYTAPS_TCP_SOURCE_PORTS"), reason="requires isolated Linux shaped paths")
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
async def test_active_clone_receive_estimate_on_shaped_links(monkeypatch, tls):
    ports = map(int, os.environ["PYTAPS_TCP_SOURCE_PORTS"].split(","))
    await compare_receiver_links(monkeypatch, tls, False, ports, paced=False)


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform != "darwin", reason="requires Darwin TCP_CONNECTION_INFO")
@pytest.mark.parametrize("tls", [False, True], ids=["tcp", "tls-tcp"])
@pytest.mark.parametrize("passive", [False, True], ids=["initiating-clone", "accepted"])
async def test_darwin_receive_estimate(monkeypatch, tls, passive):
    configured = os.getenv("PYTAPS_DARWIN_TCP_SINK_PORTS" if passive else "PYTAPS_DARWIN_TCP_SOURCE_PORTS")
    ports = map(int, configured.split(",")) if configured else (0, 0)
    await compare_receiver_links(monkeypatch, tls, passive, ports, paced=not configured)


async def compare_receiver_links(monkeypatch, tls, passive, ports, *, paced):
    peaks = []
    for port, link in zip(ports, (4_000_000, 12_000_000), strict=True):
        pace = link if paced else None
        async with receive_peers(tls, port, passive) as (hot, anchor, writer, sparse):
            writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
            context = hot.connection_context
            assert context is anchor.connection_context
            observed = Mock(wraps=context.record_performance_observation)
            monkeypatch.setattr(context, "record_performance_observation", observed)

            hot.set_property("maxRecvRate", 64_000_000)
            await send_and_count(hot, writer, link // 4, pace)  # two seconds, even with a nonbinding cap
            hot.default_property("maxRecvRate")
            # One arrival, then >1s of active reads with no new peer data.
            writer.write(b"b" * 16384)
            await writer.drain()
            for _ in range(32):
                assert (await hot.receive(512, 512, timeout=3)).data == b"b" * 512
                await asyncio.sleep(0.04)
            assert not any(c.kwargs.get("recv_throughput_bps") is not None for c in observed.call_args_list)

            async def trickle():
                for _ in range(12):
                    sparse.write(b"s")
                    await sparse.drain()
                    assert (await anchor.receive(1, 1, timeout=3)).data == b"s"
                    await asyncio.sleep(0.25)

            sock = hot.transports[0]._transport_socket()
            before = tcp_metrics.read_received_bytes(sock)
            assert before is not None
            size = link // 2  # four seconds of bulk traffic
            arrivals = [] if sys.platform == "darwin" else None
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(trickle())
                bulk = tasks.create_task(send_and_count(hot, writer, size, pace, arrivals=arrivals))
            role = "accepted" if passive else "initiating clone"
            # Compare a peak with a peer measurement over the same time
            # scale, not a transfer average that includes recovery stalls.
            peaks.append(check_receive_estimate(
                hot, sock, before, size, bulk.result(), link, role,
                tolerance=0.12 if arrivals is not None else 0.30,
                app_peak=peak_read_bps(arrivals) if arrivals is not None else None,
            ))
            # Cache entries are shared by path, but only the bulk socket may publish a sample.
            samples = [c for c in observed.call_args_list if c.kwargs.get("recv_throughput_bps")]
            assert {c.args[:2] for c in samples} == {(sock.getsockname(), sock.getpeername())}
            assert {c.kwargs["source"] for c in samples} == {tcp_metrics.TCP_RECEIVE_SOURCE}
            assert context.get_performance_metrics()["sendThroughputSamples"] == 0
    assert peaks[1] > 2 * peaks[0]
