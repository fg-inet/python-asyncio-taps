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
    sock.getsockopt.assert_not_called()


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
