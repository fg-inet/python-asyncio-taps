import asyncio
import os
import socket
import struct
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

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
    sock.getsockopt.assert_not_called()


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
async def tcp_pair(protocol, port=0):
    host = "127.0.0.1"
    server_tls = client_tls = taps.SecurityParameters.disabled()
    if protocol == "tls-tcp":
        keys = Path(__file__).parent / "keys"
        server_tls, client_tls = taps.SecurityParameters(), taps.SecurityParameters()
        server_tls.add_identity(str(keys / "localhost.pem"))
        client_tls.add_trust_ca(str(keys / "MyRootCA.pem"))
    local = taps.LocalEndpoint().with_address(host).with_port(port).with_protocol(protocol)
    listener = await taps.Preconnection(local_endpoint=local, security_parameters=server_tls).listen(timeout=3)
    client = accepted = None
    try:
        remote = taps.RemoteEndpoint().with_address(host).with_port(listener.local_endpoint.port).with_protocol(protocol)
        if protocol == "tls-tcp":
            remote.with_hostname("localhost")
        # Give the socket's actual source address an identifiable attachment.
        context = taps.ConnectionContext()
        context.apply_system_policy(taps.SystemPolicySnapshot(interfaces={
            "loopback": {"addresses": [{"address": host, "family": "ipv4"}], "networkId": "test-net"},
        }))
        pre = taps.Preconnection(
            local_endpoint=taps.LocalEndpoint().with_address(host), remote_endpoint=remote,
            security_parameters=client_tls, connection_context=context,
        )
        client = await pre.initiate(timeout=3)
        accepted = await listener.accept(timeout=3)
        yield client, accepted
    finally:
        for conn in (client, accepted):
            if conn is not None:
                conn.close()
                await conn.wait_closed(timeout=3)
        await listener.stop()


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
    monkeypatch.setattr(transports, "LINUX_DELIVERY_INFO", True)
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
async def test_backlogged_send_estimate_tracks_receiver_goodput(protocol):
    estimates = []
    for port, link_bps in zip(map(int, os.environ["PYTAPS_TCP_RATE_PORTS"].split(",")), (4_000_000, 12_000_000), strict=True):
        async with tcp_pair(protocol, port) as (client, accepted):
            sock = client.transports[0]._transport_socket()
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
            # A deliberately sparse sender on the same link is NOT a capacity sample.
            for _ in range(3):
                await exchange(client, accepted)
                await asyncio.sleep(0.25)
            [entry] = client.connection_context.get_performance_cache_snapshot()
            assert entry["maxSendThroughputBps"] is None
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
            print(f"{protocol} link={link_bps} peer={peer_bps:.0f} kernel-estimate={estimate} bit/s")
            assert entry["sendThroughputSamples"] >= 2
            assert 0.6 * link_bps <= peer_bps <= 1.15 * link_bps
            assert peer_bps * 0.75 <= estimate <= peer_bps * 1.30
            assert not accepted.connection_context.get_performance_metrics()["sendThroughputSamples"]
            estimates.append(estimate)
    assert estimates[1] > 2 * estimates[0]
