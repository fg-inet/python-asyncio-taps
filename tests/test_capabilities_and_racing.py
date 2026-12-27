import asyncio
import socket
from types import SimpleNamespace

import pytest

import pytaps as taps
import pytaps.connection as connection_module
import pytaps.connection_context as connection_context_module
import pytaps.transports as transports_module
from pytaps.transportProperties import get_protocol_capabilities
from pytaps.transports import TcpTransport, UdpTransport
from pytaps.utility import (
    Candidate,
    CandidateBranch,
    build_protocol_candidates,
    order_candidates_for_racing,
)


def _remote(address, port, protocol=None):
    endpoint = taps.RemoteEndpoint().with_address(address).with_port(port)
    if protocol is not None:
        endpoint.with_protocol(protocol)
    return endpoint


def _candidate(protocol, address, port=443):
    remote = _remote(address, port, protocol)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return Candidate(
        protocol=protocol,
        remote_address=address,
        address_family=family,
        remote_endpoint=remote,
    )


def _branches_for(candidates):
    return [
        CandidateBranch(
            protocol=candidate.protocol,
            path=candidate.path,
            local_endpoint=candidate.local_endpoint,
            remote_endpoint=candidate.remote_endpoint,
            branch_id=f"branch-{index}",
        )
        for index, candidate in enumerate(candidates)
    ]


def test_protocol_ranking_filters_backends_before_candidate_creation():
    properties = taps.TransportProperties()

    assert build_protocol_candidates(
        properties,
        available_protocols={"tcp", "udp"},
    ) == ["tcp"]


def test_performance_cache_is_bounded_averaged_expiring_and_isolated(
    monkeypatch,
):
    now = [100.0]
    monkeypatch.setattr(
        connection_context_module.time,
        "time",
        lambda: now[0],
    )
    context = taps.ConnectionContext()
    local_path = ("192.0.2.10", 50000)
    remote_path = ("198.51.100.10", 443)

    assert context.record_performance_observation(
        local_path,
        remote_path,
        "quic",
        network_id="wifi",
        rtt=0.1,
        rtt_variation=0.02,
        establishment_latency=0.4,
        success=True,
        capacity=2,
    )
    now[0] += 1
    assert context.record_performance_observation(
        local_path,
        remote_path,
        "quic",
        network_id="wifi",
        rtt=0.05,
        rtt_variation=0.01,
        success=False,
        capacity=2,
    )

    metrics = context.get_performance_metrics(
        local_path,
        remote_path,
        "quic",
        network_id="wifi",
    )
    assert metrics["latestRtt"] == pytest.approx(0.05)
    assert metrics["smoothedRtt"] == pytest.approx(0.0875)
    assert metrics["minimumRtt"] == pytest.approx(0.05)
    assert metrics["rttVariation"] == pytest.approx(0.0175)
    assert metrics["rttSamples"] == 2
    assert metrics["establishmentLatency"] == pytest.approx(0.4)
    assert metrics["successRate"] == pytest.approx(0.5)

    isolated = context.clone()
    assert isolated.get_performance_cache_snapshot() == []

    for index in range(2):
        context.record_performance_observation(
            None,
            (f"203.0.113.{index + 1}", 443),
            "tcp",
            network_id="cellular",
            rtt=0.2 + index,
            capacity=2,
        )
    assert {
        entry["remoteAddress"]
        for entry in context.get_performance_cache_snapshot()
    } == {"203.0.113.1", "203.0.113.2"}

    expiring = taps.ConnectionContext()
    expiring.record_performance_observation(
        local_path,
        remote_path,
        "quic",
        network_id="wifi",
        rtt=0.1,
        establishment_latency=0.2,
        success=True,
        rtt_lifetime=2,
        establishment_lifetime=3,
        success_lifetime=4,
    )
    now[0] += 2
    expired_rtt = expiring.get_performance_metrics(
        local_path,
        remote_path,
        "quic",
        network_id="wifi",
    )
    assert expired_rtt["smoothedRtt"] is None
    assert expired_rtt["establishmentLatency"] == pytest.approx(0.2)
    now[0] += 2
    assert expiring.get_performance_cache_snapshot() == []


@pytest.mark.asyncio
async def test_performance_history_orders_equivalent_endpoints_and_paths():
    context = taps.ConnectionContext()
    context.record_performance_observation(
        None,
        ("192.0.2.20", 443),
        "tcp",
        network_id="default",
        rtt=0.8,
        establishment_latency=0.8,
        success=True,
    )
    context.record_performance_observation(
        None,
        ("198.51.100.20", 443),
        "tcp",
        network_id="default",
        rtt=0.02,
        establishment_latency=0.05,
        success=True,
    )
    connection = taps.Connection(
        taps.Preconnection(
            remote_endpoint=_remote("192.0.2.20", 443),
            connection_context=context,
        )
    )
    candidates = [
        _candidate("tcp", "192.0.2.20"),
        _candidate("tcp", "198.51.100.20"),
    ]

    ordered = order_candidates_for_racing(connection, candidates)

    assert ordered[0].remote_address == "198.51.100.20"

    context.record_performance_observation(
        ("192.0.2.30", 0),
        ("203.0.113.30", 443),
        "tcp",
        network_id="cellular",
        rtt=0.7,
    )
    context.record_performance_observation(
        ("198.51.100.30", 0),
        ("203.0.113.30", 443),
        "tcp",
        network_id="wifi",
        rtt=0.03,
    )
    path_connection = taps.Connection(
        taps.Preconnection(
            security_parameters=taps.SecurityParameters.disabled(),
            local_endpoints=[
                (
                    taps.LocalEndpoint()
                    .with_address("192.0.2.30")
                    .with_interface("cellular")
                ),
                (
                    taps.LocalEndpoint()
                    .with_address("198.51.100.30")
                    .with_interface("wifi")
                ),
            ],
            remote_endpoint=_remote("203.0.113.30", 443, "tcp"),
            connection_context=context,
        )
    )

    branches = path_connection._candidate_branches_for_racing()

    assert branches[0].path == "wifi"
    connection._fail_initiate(RuntimeError("test cleanup"))
    path_connection._fail_initiate(RuntimeError("test cleanup"))


def test_unknown_rtt_variation_is_not_a_zero_observation(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(connection_context_module.time, "time", lambda: now[0])
    ctx = taps.ConnectionContext()
    peer = ("203.0.113.1", 443)
    a, b = "192.0.2.1", "192.0.2.2"

    def observe(local, rtt, variation=None):
        ctx.record_performance_observation(local, peer, "tcp", rtt=rtt, rtt_variation=variation,
                                           rtt_lifetime=2, success=True)

    def variation(local):
        metrics = ctx.get_performance_metrics(local, peer, "tcp")
        return metrics["rttVariation"], metrics["rttVariationSamples"]

    observe(a, 0.025)
    assert variation(a) == (None, 0)
    assert ctx.get_performance_cache_snapshot()[0]["rttVariation"] is None
    observe(b, 0.025, 0.010)
    assert variation(None) == (0.010, 1)  # A doesn't dilute B's measurement
    observe(a, 0.025, 0.0)
    assert variation(a) == (0.0, 1)
    assert variation(None) == (0.005, 2)
    now[0] += 2
    assert variation(None) == (None, 0)
    observe(a, 0.030)
    assert variation(a) == (None, 0)  # don't derive a delta from an expired sample
    observe(a, 0.050)
    assert variation(a) == (pytest.approx(0.020), 1)


@pytest.mark.asyncio
@pytest.mark.parametrize(("profile", "first", "second", "reverse"), [
    ("Default", (45, 0), (15, 5), False),
    ("Low Latency/Interactive", (45, 0), (15, None), True),
    ("Low Latency/Non-Interactive", (45, 0), (15, None), True),
    ("Low Latency/Interactive", (25, 10), (25, 2), False),
    ("Low Latency/Non-Interactive", (25, 10), (25, 2), True),
    ("Low Latency/Non-Interactive", (25, 10), (25, 0), True),
    ("Low Latency/Non-Interactive", (25, 10), (25, None), False),
    ("Low Latency/Non-Interactive", (25, None), (25, 0), False),
])
async def test_low_latency_ranking_of_resolved_addresses(profile, first, second, reverse):
    ctx = taps.ConnectionContext()
    candidates = [_candidate("quic", ip) for ip in ("192.0.2.1", "192.0.2.2")]
    conn = taps.Connection(taps.Preconnection(remote_endpoint=candidates[0].remote_endpoint, connection_context=ctx))
    conn.transport_properties.set_property("connCapacityProfile", profile)
    for candidate, (rtt, variation) in zip(candidates, (first, second), strict=True):
        ctx.record_performance_observation(None, (candidate.remote_address, 443), "quic", rtt=rtt / 1000,
                                           rtt_variation=None if variation is None else variation / 1000)
    assert order_candidates_for_racing(conn, candidates) == (candidates[::-1] if reverse else candidates)
    conn._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.asyncio
async def test_unknown_variation_only_disables_the_tiebreak_among_equal_rtts():
    ctx = taps.ConnectionContext()
    a, b, c = [_candidate("quic", f"192.0.2.{i}") for i in range(1, 4)]
    conn = taps.Connection(taps.Preconnection(remote_endpoint=a.remote_endpoint, connection_context=ctx))
    conn.transport_properties.set_property("connCapacityProfile", "Low Latency/Non-Interactive")
    for candidate, rtt, variation in ((a, 0.020, None), (b, 0.025, 0.010), (c, 0.025, 0.0)):
        ctx.record_performance_observation(None, (candidate.remote_address, 443), "quic", rtt=rtt, rtt_variation=variation)
    assert order_candidates_for_racing(conn, [b, a, c]) == [a, c, b]
    conn._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.asyncio
@pytest.mark.parametrize(("profile", "first_rtt"), [("Low Latency/Interactive", 0.045),
                                                    ("Low Latency/Non-Interactive", 0.015)])
async def test_low_latency_path_branches_respect_scope_expiry_and_policy(monkeypatch, profile, first_rtt):
    now = [100.0]
    monkeypatch.setattr(connection_context_module.time, "time", lambda: now[0])
    ctx = taps.ConnectionContext()
    peer = ("203.0.113.1", 443)
    locals_ = []
    for path, ip, rtt, var in (("cell", "192.0.2.1", first_rtt, 0.010), ("wifi", "192.0.2.2", 0.015, 0.0)):
        locals_.append(taps.LocalEndpoint().with_address(ip).with_interface(path))
        ctx.record_performance_observation(ip, peer, "tls-tcp", network_id=path, rtt=rtt, rtt_variation=var,
                                           rtt_lifetime=2)
    ctx.apply_system_policy(taps.SystemPolicySnapshot(interfaces={
        ep.interface: {"addresses": [{"address": ep.address, "family": "ipv4"}], "networkId": ep.interface}
        for ep in locals_
    }))
    pre = taps.Preconnection(local_endpoints=locals_, remote_endpoints=[_remote(*peer, "tcp"), _remote(*peer, "tls-tcp")],
                             connection_context=ctx)
    pre.set_property("connCapacityProfile", profile)
    conn = taps.Connection(pre)

    def branches():
        return [(b.path, b.protocol) for b in conn._candidate_branches_for_racing()]

    for remote, proto, network in ((peer, "tcp", "cell"), (peer, "tls-tcp", "previous"),
                                   ((peer[0], 8443), "tls-tcp", "cell")):
        ctx.record_performance_observation("192.0.2.1", remote, proto, network_id=network, rtt=0.001, rtt_variation=0)
    assert branches() == [("wifi", "tls-tcp"), ("cell", "tls-tcp")]
    now[0] += 2
    assert branches() == [("cell", "tls-tcp"), ("wifi", "tls-tcp")]
    ctx.record_performance_observation("192.0.2.2", peer, "tls-tcp", network_id="wifi", rtt=0.001)
    conn.transport_properties.add_interface_preference("cell", taps.PreferenceLevel.REQUIRE)
    assert branches() == [("cell", "tls-tcp")]
    conn._fail_initiate(RuntimeError("test cleanup"))


def test_wall_clock_jump_does_not_expire_throughput(monkeypatch):
    wall = [1000.0]
    monkeypatch.setattr(connection_context_module.time, "time", lambda: wall[0])
    ctx = taps.ConnectionContext()
    key = ("192.0.2.1", ("198.51.100.1", 443), "quic")
    ctx.record_performance_observation(*key, recv_throughput_bps=12000, send_throughput_bps=8000)
    wall[0] += 3600
    ctx.record_performance_observation(*key, send_throughput_bps=4000)
    [metrics] = ctx.get_performance_cache_snapshot()
    assert metrics["sendThroughputSamples"] == 2
    assert metrics["maxSendThroughputBps"] == 8000
    assert metrics["maxRecvThroughputBps"] == 12000


@pytest.fixture
def throughput_clock(monkeypatch):
    # Advance only the cache clock, not the asyncio loop's deadlines.
    now = [100.0]
    clock = SimpleNamespace(time=connection_context_module.time.time, monotonic=lambda: now[0])
    monkeypatch.setattr(connection_context_module, "time", clock)
    return now


def test_send_capacity_peaks_age_independently_and_stay_scoped(throughput_clock):
    now = throughput_clock
    ctx = taps.ConnectionContext()
    key = ("192.0.2.1", ("198.51.100.1", 443), "tcp")
    def observe(rate, lifetime):
        return ctx.record_performance_observation(*key, network_id="wifi", send_throughput_bps=rate,
                                                  throughput_lifetime=lifetime)

    assert not observe(300, 0)
    for invalid in [0, -1, True, float("nan"), float("inf")]:
        with pytest.raises(ValueError):
            observe(invalid, 10)
    assert observe(1000, 10)
    now[0] += 5
    assert observe(100, 20)
    metrics = ctx.get_performance_metrics(*key, network_id="wifi")
    assert (metrics["maxSendThroughputBps"], metrics["sendThroughputSamples"]) == (1000, 2)
    assert ctx.get_performance_metrics(*key, network_id="cell") is None
    assert ctx.get_performance_metrics(key[0], (key[1][0], 80), "tcp") is None
    assert ctx.get_performance_metrics(*key[:2], "tls-tcp") is None
    assert ctx.isolated().get_performance_cache_snapshot() == []
    now[0] += 5
    assert ctx.get_performance_metrics(*key)["maxSendThroughputBps"] == 100
    now[0] += 15
    assert ctx.get_performance_cache_snapshot() == []
    for rate in range(1000, 900, -1):
        observe(rate, 30)
    assert ctx.get_performance_metrics(*key)["sendThroughputSamples"] == connection_context_module.PERFORMANCE_SAMPLE_LIMIT
    assert ctx.get_performance_metrics(*key)["maxSendThroughputBps"] < 1000


def test_receive_peak_expires_independently_of_send_observations(throughput_clock):
    now = throughput_clock
    ctx = taps.ConnectionContext()
    key = ("192.0.2.1", ("198.51.100.1", 443), "quic")
    assert ctx.record_performance_observation(*key, recv_throughput_bps=12000, throughput_lifetime=10)
    assert ctx.get_performance_metrics(*key)["sendThroughputSamples"] == 0
    now[0] += 5
    assert ctx.record_performance_observation(*key, recv_throughput_bps=4000, send_throughput_bps=8000, throughput_lifetime=20)
    assert ctx.get_performance_metrics(*key)["recvThroughputSamples"] == 2
    now[0] += 5
    [entry] = ctx.get_performance_cache_snapshot()
    assert (entry["maxRecvThroughputBps"], entry["maxSendThroughputBps"]) == (4000, 8000)
    now[0] += 20
    assert ctx.get_performance_cache_snapshot() == []


@pytest.mark.asyncio
async def test_send_throughput_only_breaks_ties_for_send_capacity_seeking():
    ctx = taps.ConnectionContext()
    slow, fast = (_candidate("tcp", addr) for addr in ("192.0.2.1", "198.51.100.1"))
    conn = taps.Connection(taps.Preconnection(remote_endpoint=slow.remote_endpoint, connection_context=ctx))
    for c, rate in ((slow, 4e6), (fast, 12e6)):
        ctx.record_performance_observation(None, (c.remote_address, 443), "tcp", send_throughput_bps=rate)
    assert order_candidates_for_racing(conn, [slow, fast]) == [slow, fast]
    conn.transport_properties.set_property("connCapacityProfile", "Capacity-Seeking")
    assert order_candidates_for_racing(conn, [slow, fast]) == [fast, slow]
    conn.transport_properties.set_property("direction", "Unidirectional Receive")
    assert order_candidates_for_racing(conn, [slow, fast]) == [slow, fast]
    conn._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.asyncio
@pytest.mark.parametrize(("direction", "expected"), [
    ("Unidirectional Send", "uplink"),
    ("Unidirectional Receive", "downlink"),
    ("Bidirectional", "uplink"),
])
async def test_capacity_seeking_races_the_path_for_the_requested_direction(monkeypatch, direction, expected):
    ctx = taps.ConnectionContext()
    peer = ("203.0.113.1", 443)
    locals_ = []
    for path, address, send, recv in [
        ("uplink", "192.0.2.1", 12e6, 4e6), ("downlink", "192.0.2.2", 4e6, 12e6),
    ]:
        locals_.append(taps.LocalEndpoint().with_address(address).with_interface(path))
        ctx.record_performance_observation(address, peer, "tls-tcp", network_id=path,
                                           send_throughput_bps=send, recv_throughput_bps=recv)
    # Even better history for a plaintext path cannot affect a secure race.
    ctx.record_performance_observation("192.0.2.1", peer, "tcp", network_id="uplink", recv_throughput_bps=100e6)
    if expected == "uplink":
        locals_.reverse()
    conn = taps.Connection(taps.Preconnection(local_endpoints=locals_, connection_context=ctx,
                                              remote_endpoints=[_remote(*peer, "tcp"), _remote(*peer, "tls-tcp")]))
    props = conn.transport_properties
    props.set_property("direction", direction)
    other = "downlink" if expected == "uplink" else "uplink"
    assert [b.path for b in conn._candidate_branches_for_racing()] == [other, expected]
    props.set_property("connCapacityProfile", "Capacity-Seeking")
    assert [(b.path, b.protocol) for b in conn._candidate_branches_for_racing()] == [
        (expected, "tls-tcp"), (other, "tls-tcp")
    ]
    attempts = []

    async def open_candidate(candidate):
        attempts.append(candidate.path)
        conn.protocol = candidate.protocol
        conn._mark_ready()

    monkeypatch.setattr(conn, "_open_candidate", open_candidate)
    await conn.race()
    assert attempts == [expected]
    conn._mark_closed()


@pytest.mark.asyncio
async def test_receive_capacity_preserves_leaf_order_without_comparable_fresh_history(throughput_clock):
    now = throughput_clock
    a, b = [_candidate("quic", ip) for ip in ("192.0.2.1", "192.0.2.2")]
    ctx = taps.ConnectionContext()
    conn = taps.Connection(taps.Preconnection(remote_endpoint=a.remote_endpoint, connection_context=ctx))
    conn.transport_properties.set_property("direction", "Unidirectional Receive")
    conn.transport_properties.set_property("connCapacityProfile", "Capacity-Seeking")

    def order():
        return order_candidates_for_racing(conn, [a, b])

    def observe(candidate, **kwargs):
        ctx.record_performance_observation(None, (candidate.remote_address, 443), "quic", **kwargs)

    observe(a, send_throughput_bps=12e6)
    observe(b, recv_throughput_bps=12e6, send_throughput_bps=4e6)
    assert order() == [a, b]  # A has no receive sample.
    observe(a, recv_throughput_bps=4e6, throughput_lifetime=2)
    assert order() == [b, a]
    now[0] += 2
    assert order() == [a, b]  # Only A's receive peak expired.
    observe(a, recv_throughput_bps=12e6)
    assert order() == [a, b]  # Equal peaks preserve input order.
    conn._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", ["Default", "Scavenger", "Constant-Rate Streaming"])
@pytest.mark.parametrize(("direction", "send", "recv", "initial", "expected"), [
    ("Unidirectional Send", 8, 20, "ab", "ba"),
    ("Unidirectional Receive", 20, 8, "ba", "ab"),
    ("Bidirectional", 12, 4, "ab", "ba"),  # both thresholds, inclusive
    ("Bidirectional", 4, 8, "ba", "ab"),
    ("Bidirectional", None, 8, "ba", "ab"),
    ("Bidirectional", 8, None, "ab", "ba"),
    ("Bidirectional", 3, 3, "ab", "ab"),  # no bonus for exceeding the target
    ("Bidirectional", 8, 8, "ba", "ba"),  # neither path meets both targets
    ("Bidirectional", None, None, "ab", "ab"),
    ("Unidirectional Send", None, 8, "ba", "ba"),
])
async def test_minimum_rates_rank_resolved_addresses(profile, direction, send, recv, initial, expected):
    ctx = taps.ConnectionContext()
    a, b = [_candidate("quic", ip) for ip in ("192.0.2.1", "192.0.2.2")]
    conn = taps.Connection(taps.Preconnection(remote_endpoint=a.remote_endpoint, connection_context=ctx))
    for candidate, upload, download in ((a, 4e6, 12e6), (b, 12e6, 4e6)):
        ctx.record_performance_observation(None, (candidate.remote_address, 443), "quic",
                                           send_throughput_bps=upload, recv_throughput_bps=download)
    props = conn.transport_properties
    props.set_property("direction", direction)
    props.set_property("connCapacityProfile", profile)
    props.set_property("maxSendRate", 20e6)  # a cap is not a minimum target
    paths = {"a": a, "b": b}
    original = [paths[key] for key in initial]
    assert order_candidates_for_racing(conn, original) == original
    for prop, mbps in (("minSendRate", send), ("minRecvRate", recv)):
        if mbps is not None:
            props.set_property(prop, mbps * 1_000_000)
    assert order_candidates_for_racing(conn, original) == [paths[key] for key in expected]
    conn._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", ["Capacity-Seeking", "Low Latency/Interactive", "Low Latency/Non-Interactive"])
async def test_minimum_rates_break_ties_before_profile_metrics_and_follow_group_updates(profile):
    ctx = taps.ConnectionContext()
    a, b = [_candidate("quic", ip) for ip in ("192.0.2.1", "192.0.2.2")]
    pre = taps.Preconnection(remote_endpoint=a.remote_endpoint, connection_context=ctx)
    pre.set_property("connCapacityProfile", profile)
    first, second = taps.Connection(pre), taps.Connection(pre)
    first.connection_group.add_connection(second)
    for candidate, upload, download, rtt in ((a, 4e6, 12e6, 0.045), (b, 12e6, None, 0.015)):
        ctx.record_performance_observation(None, (candidate.remote_address, 443), "quic", rtt=rtt,
                                           send_throughput_bps=upload, recv_throughput_bps=download)

    def order():
        return order_candidates_for_racing(second, [a, b])

    first.set_property("minRecvRate", 8e6)
    assert order() == [b, a]  # missing receive evidence: preserve the profile's choice
    ctx.record_performance_observation(None, (b.remote_address, 443), "quic", recv_throughput_bps=4e6)
    assert order() == [a, b]
    first.set_property("minSendRate", 8e6)
    assert order() == [b, a]  # neither qualifies
    first.default_property("minSendRate")
    assert order() == [a, b]
    first.set_property("minRecvRate", 3e6)
    assert order() == [b, a]  # both qualify
    first.default_property("minRecvRate")
    assert order() == [b, a]
    for conn in (first, second):
        conn._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", ["Default", "Constant-Rate Streaming"])
async def test_minimum_rates_compare_complete_unexpired_samples_from_one_path(throughput_clock, profile):
    now = throughput_clock
    a, b = [_candidate("quic", ip) for ip in ("192.0.2.1", "192.0.2.2")]
    ctx = taps.ConnectionContext()
    conn = taps.Connection(taps.Preconnection(remote_endpoint=a.remote_endpoint, connection_context=ctx))
    for prop, value in (("connCapacityProfile", profile), ("minSendRate", 8e6), ("minRecvRate", 4e6)):
        conn.transport_properties.set_property(prop, value)
    peer = (a.remote_address, 443)
    ctx.record_performance_observation(None, (b.remote_address, 443), "quic", send_throughput_bps=9e6, recv_throughput_bps=5e6)
    ctx.record_performance_observation("192.0.2.10", peer, "quic", send_throughput_bps=4e6)
    ctx.record_performance_observation("192.0.2.11", peer, "quic", recv_throughput_bps=12e6)

    def order():
        return order_candidates_for_racing(conn, [a, b])

    assert order() == [a, b]  # do not splice directional samples from different sources
    for source in ("192.0.2.10", "192.0.2.11"):
        ctx.record_performance_observation(source, peer, "quic", send_throughput_bps=4e6, recv_throughput_bps=12e6,
                                           throughput_lifetime=2)
    assert order() == [b, a]
    ctx.record_performance_observation("192.0.2.10", peer, "quic", send_throughput_bps=10e6, throughput_lifetime=1)
    assert order() == [a, b]  # possible source addresses now disagree
    now[0] += 1
    assert order() == [b, a]
    now[0] += 1
    assert order() == [a, b]
    conn._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", ["Default", "Constant-Rate Streaming"])
async def test_minimum_rate_race_keeps_secure_fallback_and_required_interface(monkeypatch, profile):
    ctx = taps.ConnectionContext()
    peer = ("203.0.113.1", 443)
    locals_ = []
    for path, ip, rate in (("slow", "192.0.2.10", 4e6), ("fast", "192.0.2.11", 12e6)):
        locals_.append(taps.LocalEndpoint().with_address(ip).with_interface(path))
        ctx.record_performance_observation(ip, peer, "tls-tcp", network_id=path, recv_throughput_bps=rate)
    ctx.apply_system_policy(taps.SystemPolicySnapshot(interfaces={
        ep.interface: {"addresses": [{"address": ep.address, "family": "ipv4"}], "networkId": ep.interface}
        for ep in locals_
    }))
    ctx.record_performance_observation("192.0.2.10", peer, "tcp", network_id="slow", recv_throughput_bps=100e6)
    pre = taps.Preconnection(local_endpoints=locals_, remote_endpoints=[_remote(*peer, "tcp"), _remote(*peer, "tls-tcp")],
                             connection_context=ctx)
    pre.set_property("direction", "Unidirectional Receive")
    pre.set_property("connCapacityProfile", profile)
    pre.set_property("minRecvRate", 8e6)
    constrained = taps.Connection(pre)
    constrained.transport_properties.add_interface_preference("slow", taps.PreferenceLevel.REQUIRE)
    assert [(b.path, b.protocol) for b in constrained._candidate_branches_for_racing()] == [("slow", "tls-tcp")]
    constrained._fail_initiate(RuntimeError("test cleanup"))

    conn = taps.Connection(pre)
    attempts = []

    async def open_candidate(candidate):
        attempts.append((candidate.path, candidate.protocol))
        if candidate.path == "fast":
            raise ConnectionRefusedError("preferred path unavailable")
        conn.protocol = candidate.protocol
        conn._mark_ready()

    monkeypatch.setattr(conn, "_open_candidate", open_candidate)
    await conn.race()
    assert attempts == [("fast", "tls-tcp"), ("slow", "tls-tcp")]
    conn._mark_closed()


@pytest.mark.asyncio
async def test_ready_records_establishment_performance_once():
    context = taps.ConnectionContext()
    connection = taps.Connection(
        taps.Preconnection(
            remote_endpoint=_remote("198.51.100.40", 443, "tcp"),
            connection_context=context,
        )
    )
    connection.protocol = "tcp"
    connection.note_path_change(
        local_address="192.0.2.40",
        local_port=50000,
        remote_address="198.51.100.40",
        remote_port=443,
    )
    connection._establishment_started_at = connection.loop.time() - 0.25

    connection._mark_ready()

    metrics = context.get_performance_metrics(
        ("192.0.2.40", 50000),
        ("198.51.100.40", 443),
        "tcp",
        network_id="default",
    )
    assert metrics["establishmentLatency"] >= 0.25
    assert metrics["establishmentSamples"] == 1
    assert metrics["successRate"] == 1
    connection._record_establishment_performance()
    assert context.get_performance_metrics(
        ("192.0.2.40", 50000),
        ("198.51.100.40", 443),
        "tcp",
        network_id="default",
    )["establishmentSamples"] == 1
    connection._mark_closed()


@pytest.mark.parametrize(
    ("feature", "available_protocols"),
    [
        ("softErrorNotify", None),
        ("keepAlive", {"udp"}),
    ],
)
def test_unimplemented_capabilities_cannot_satisfy_require(
    feature,
    available_protocols,
):
    properties = taps.TransportProperties()
    properties.require(feature)

    assert build_protocol_candidates(
        properties,
        available_protocols=available_protocols,
    ) == []


def test_quic_keep_alive_is_optional_for_streams_and_datagrams():
    for mode in ("Stream", "Datagram"):
        props = taps.TransportProperties().set_property("_pytaps.quicTransportMode", mode)
        for preference in (props.require, props.prohibit):
            preference("keepAlive")
            assert build_protocol_candidates(props, available_protocols={"quic"}) == ["quic"]


def test_zero_rtt_requirement_tracks_fast_open_support(monkeypatch):
    properties = taps.TransportProperties()
    properties.require("zeroRttMsg")

    monkeypatch.setattr("pytaps.tcp_fastopen.available", lambda *, listener: False)
    assert build_protocol_candidates(properties) == ["quic"]
    monkeypatch.setattr("pytaps.tcp_fastopen.available", lambda *, listener: not listener)
    assert set(build_protocol_candidates(properties)) == {"tcp", "quic"}
    assert build_protocol_candidates(properties.for_action("listen")) == ["quic"]
    properties.set_property("isolateSession", True)
    assert build_protocol_candidates(properties) == ["quic"]


def test_unimplemented_alternate_address_advertising_is_not_selected():
    properties = taps.TransportProperties()
    properties.set_property("advertisesAltaddr", True)

    assert build_protocol_candidates(properties) == []


def test_unimplemented_active_multipath_falls_back_to_non_multipath_protocols():
    properties = taps.TransportProperties()
    properties.set_property("multipath", "Active")

    assert build_protocol_candidates(properties) == [
        "quic",
        "tcp",
        "tls-tcp",
    ]


def test_property_names_are_case_insensitive_and_extensions_are_namespaced():
    properties = taps.TransportProperties()
    properties.set_property("CONNTIMEOUT", 2)
    properties.set_property("_PYTAPS.QUICSTREAMTYPE", "unidirectional")
    message = taps.MessageContext()
    message.set_property("MSGLIFETIME", 3)

    assert properties.get("conntimeout") == 2
    assert (
        properties.get("_pytaps.quicstreamtype")
        == "Unidirectional"
    )
    assert message.get("msglifetime") == 3
    with pytest.raises(KeyError, match="Unknown Transport Property"):
        properties.set_property("quic.streamType", "Bidirectional")


@pytest.mark.asyncio
async def test_quic_datagram_capabilities_and_property_support_are_truthful():
    properties = taps.TransportProperties()
    properties.set_property("_pytaps.quicTransportMode", "Datagram")
    connection = taps.Connection(
        taps.Preconnection(
            remote_endpoint=_remote("2001:db8::1", 443, "quic"),
            transport_properties=properties,
        )
    )
    connection.protocol = "quic"
    connection.state = taps.ConnectionState.ESTABLISHED

    read_only = connection.get_properties()["readOnly"]

    assert read_only["securityAvailable"] is True
    assert read_only["backendCapabilities"]["reliability"] is False
    assert read_only["backendCapabilities"]["preserveMsgBoundaries"] is True
    assert read_only["backendCapabilities"]["preserveOrder"] is False
    assert read_only["backendCapabilities"]["zeroRttMsg"] is True
    assert (
        read_only["propertySupport"]["connection"]["connTimeout"]
        == "not-applicable"
    )
    assert read_only["propertySupport"]["message"]["msgLifetime"] == "enforced"
    assert (
        read_only["propertySupport"]["message"]["safelyReplayable"]
        == "enforced-for-0rtt"
    )

    connection._mark_closed()


@pytest.mark.asyncio
async def test_protocol_specific_connection_property_rejects_wrong_protocol():
    connection = taps.Connection(
        taps.Preconnection(
            remote_endpoint=_remote("192.0.2.1", 443, "udp"),
        )
    )
    connection.protocol = "udp"
    connection.state = taps.ConnectionState.ESTABLISHED

    with pytest.raises(ValueError, match="TCP-specific"):
        connection.set_property("tcp.userTimeoutValue", 5)

    connection._mark_closed()


@pytest.mark.asyncio
async def test_tcp_connection_properties_apply_available_socket_options(
    monkeypatch,
):
    keep_idle_option = 0x7F01
    user_timeout_option = 0x7F02
    monkeypatch.setattr(
        transports_module.socket,
        "TCP_KEEPIDLE",
        keep_idle_option,
        raising=False,
    )
    monkeypatch.setattr(
        transports_module.socket,
        "TCP_USER_TIMEOUT",
        user_timeout_option,
        raising=False,
    )

    properties = taps.TransportProperties()
    properties.require("keepAlive")
    properties.set_property("keepAliveTimeout", 9)
    properties.set_property("connTimeout", 2)
    connection = taps.Connection(
        taps.Preconnection(
            remote_endpoint=_remote("192.0.2.2", 443, "tcp"),
            transport_properties=properties,
        )
    )
    connection.protocol = "tcp"

    class FakeSocket:
        def __init__(self):
            self.options = []

        def setsockopt(self, level, option, value):
            self.options.append((level, option, value))

    class FakeRawTransport:
        def __init__(self):
            self.socket = FakeSocket()

        def get_extra_info(self, name):
            return self.socket if name == "socket" else None

    transport = TcpTransport(
        connection,
        remote_endpoint=connection.remote_endpoint,
    )
    transport.transport = FakeRawTransport()

    connection._apply_connection_properties()

    options = transport.transport.socket.options
    def enabled():
        return [v for level, opt, v in options if (level, opt) == (socket.SOL_SOCKET, socket.SO_KEEPALIVE)][-1]

    assert enabled() == 0
    assert connection.get_property("propertyEffects")["keepAliveTimeout"] == "disabled:connTimeout"
    assert (
        socket.IPPROTO_TCP,
        user_timeout_option,
        2000,
    ) in transport.transport.socket.options
    connection.set_property("keepAliveTimeout", 2)
    assert enabled() == 1 and (socket.IPPROTO_TCP, keep_idle_option, 2) in options
    effects = connection.get_properties()["readOnly"]["propertyEffects"]
    assert effects["keepAlive"] == "applied:SO_KEEPALIVE"
    assert effects["keepAliveTimeout"] == "applied:TCP_KEEPIDLE"
    assert effects["connTimeout"] == "applied:TCP_USER_TIMEOUT"
    assert effects["tcp.userTimeoutValue"] == "unsupported:RFC5482"
    connection.set_property("connTimeout", 1)
    assert enabled() == 0
    connection.set_property("connTimeout", "Disabled")
    assert enabled() == 1
    connection.set_property("keepAliveTimeout", "Disabled")
    assert enabled() == 0

    connection._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.asyncio
async def test_system_lookup_runs_per_path_without_inventing_a_ttl(monkeypatch):
    context = taps.ConnectionContext()
    remote = taps.RemoteEndpoint().with_hostname("example.test").with_port(443)
    remote.with_protocol("tcp")
    context.apply_system_policy({"interfaces": {
        "wifi": {"addresses": ["192.0.2.10"]}, "cellular": {"addresses": ["198.51.100.10"]},
    }})
    preconnection = taps.Preconnection(
        security_parameters=taps.SecurityParameters.disabled(),
        remote_endpoint=remote,
        connection_context=context,
    )
    connection = taps.Connection(preconnection)
    calls = []

    async def fake_getaddrinfo(host, port, *, family, type):
        calls.append((host, port, family, type))
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("203.0.113.20", port),
            )
        ]

    monkeypatch.setattr(connection.loop, "getaddrinfo", fake_getaddrinfo)

    candidates = await connection._gather_candidate_leaves()

    assert {candidate.path for candidate in candidates} == {"wifi", "cellular"}
    assert {candidate.resolution_source for candidate in candidates} == {"dns"}
    assert len(calls) == 2
    assert not context.get_snapshot()["resolutionCache"]

    cached_connection = taps.Connection(preconnection)
    monkeypatch.setattr(
        cached_connection.loop,
        "getaddrinfo",
        fake_getaddrinfo,
    )
    cached_candidates = await cached_connection._gather_candidate_leaves()

    assert len(calls) == 4
    assert {
        candidate.resolution_source for candidate in cached_candidates
    } == {"dns"}

    connection._fail_initiate(RuntimeError("test cleanup"))
    cached_connection._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.asyncio
async def test_candidate_resolution_cancellation_reaps_branch_tasks(monkeypatch):
    remote = (
        taps.RemoteEndpoint()
        .with_hostname("slow.example")
        .with_port(443)
        .with_protocol("tcp")
    )
    connection = taps.Connection(taps.Preconnection(
        remote_endpoint=remote, security_parameters=taps.SecurityParameters.disabled()
    ))
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def blocked_getaddrinfo(host, port, *, family, type):
        started.set()
        try:
            await asyncio.Future()
        finally:
            cancelled.set()

    monkeypatch.setattr(
        connection.loop,
        "getaddrinfo",
        blocked_getaddrinfo,
    )

    resolution = asyncio.create_task(connection._gather_candidate_leaves())
    await asyncio.wait_for(started.wait(), 1)
    resolution.cancel()
    with pytest.raises(asyncio.CancelledError):
        await resolution

    assert cancelled.is_set()
    assert connection._resolution_tasks == []
    connection._fail_initiate(RuntimeError("test cleanup"))


@pytest.mark.asyncio
async def test_failed_datagram_candidate_falls_back_to_stream(monkeypatch):
    connection = taps.Connection(
        taps.Preconnection(
            remote_endpoint=_remote("192.0.2.30", 443),
        )
    )
    candidates = [
        _candidate("udp", "192.0.2.30"),
        _candidate("tcp", "192.0.2.30"),
    ]
    attempts = []
    branches = _branches_for(candidates)

    async def resolve_branch(branch):
        index = int(branch.branch_id.rsplit("-", 1)[1])
        return [candidates[index]]

    async def open_candidate(candidate):
        attempts.append(candidate.protocol)
        if candidate.protocol == "udp":
            raise OSError("UDP path failed")
        connection.protocol = candidate.protocol
        connection.remote_endpoint = candidate.remote_endpoint.clone()
        connection._protocol_capabilities = get_protocol_capabilities(
            candidate.protocol,
            connection.transport_properties,
        )
        connection._mark_ready()

    monkeypatch.setattr(
        connection,
        "_candidate_branches_for_racing",
        lambda: branches,
    )
    monkeypatch.setattr(
        connection,
        "_resolve_candidate_branch",
        resolve_branch,
    )
    monkeypatch.setattr(
        connection,
        "_candidate_racing_delay",
        lambda candidate: 0,
    )
    monkeypatch.setattr(connection, "_open_candidate", open_candidate)

    await connection.race()
    await asyncio.sleep(0)

    assert attempts == ["udp", "tcp"]
    assert connection.state is taps.ConnectionState.ESTABLISHED
    assert connection.protocol == "tcp"
    assert connection.last_error is None
    assert connection.pending == []

    connection._mark_closed()


@pytest.mark.asyncio
async def test_successful_candidate_cancels_delayed_siblings(monkeypatch):
    connection = taps.Connection(
        taps.Preconnection(
            remote_endpoint=_remote("192.0.2.40", 443),
        )
    )
    candidates = [
        _candidate("tcp", "192.0.2.40"),
        _candidate("udp", "192.0.2.40"),
    ]
    attempts = []
    branches = _branches_for(candidates)

    async def resolve_branch(branch):
        index = int(branch.branch_id.rsplit("-", 1)[1])
        return [candidates[index]]

    async def open_candidate(candidate):
        attempts.append(candidate.protocol)
        connection.protocol = candidate.protocol
        connection.remote_endpoint = candidate.remote_endpoint.clone()
        connection._protocol_capabilities = get_protocol_capabilities(
            candidate.protocol,
            connection.transport_properties,
        )
        connection._mark_ready()

    monkeypatch.setattr(
        connection,
        "_candidate_branches_for_racing",
        lambda: branches,
    )
    monkeypatch.setattr(
        connection,
        "_resolve_candidate_branch",
        resolve_branch,
    )
    monkeypatch.setattr(
        connection,
        "_candidate_racing_delay",
        lambda candidate: 60,
    )
    monkeypatch.setattr(connection, "_open_candidate", open_candidate)

    await connection.race()
    await asyncio.sleep(0)

    assert attempts == ["tcp"]
    assert connection.pending == []
    connection._mark_closed()


@pytest.mark.asyncio
async def test_resolved_branch_can_win_while_sibling_resolution_is_blocked(
    monkeypatch,
):
    connection = taps.Connection(
        taps.Preconnection(
            remote_endpoint=_remote("192.0.2.45", 443),
        )
    )
    candidates = [
        _candidate("tcp", "192.0.2.45"),
        _candidate("tcp", "198.51.100.45"),
    ]
    branches = _branches_for(candidates)
    slow_started = asyncio.Event()
    slow_cancelled = asyncio.Event()

    async def resolve_branch(branch):
        if branch.branch_id == "branch-0":
            slow_started.set()
            try:
                await asyncio.Future()
            finally:
                slow_cancelled.set()
        return [candidates[1]]

    async def open_candidate(candidate):
        connection.protocol = candidate.protocol
        connection.remote_endpoint = candidate.remote_endpoint.clone()
        connection._protocol_capabilities = get_protocol_capabilities(
            candidate.protocol,
            connection.transport_properties,
        )
        connection._mark_ready()

    monkeypatch.setattr(
        connection,
        "_candidate_branches_for_racing",
        lambda: branches,
    )
    monkeypatch.setattr(
        connection,
        "_resolve_candidate_branch",
        resolve_branch,
    )
    monkeypatch.setattr(
        connection,
        "_candidate_racing_delay",
        lambda candidate: 0,
    )
    monkeypatch.setattr(connection, "_open_candidate", open_candidate)

    await asyncio.wait_for(connection.race(), 1)

    assert slow_started.is_set()
    assert slow_cancelled.is_set()
    assert connection.remote_endpoint.address == "198.51.100.45"
    assert connection._resolution_tasks == []
    connection._mark_closed()


@pytest.mark.asyncio
async def test_late_transport_cannot_overwrite_candidate_winner():
    connection = taps.Connection(
        taps.Preconnection(
            remote_endpoint=_remote("192.0.2.50", 443),
        )
    )

    class FakeRawTransport:
        def __init__(self, sockname):
            self.sockname = sockname
            self.closed = False

        def get_extra_info(self, name):
            if name == "sockname":
                return self.sockname
            return None

        def close(self):
            self.closed = True

    udp_remote = _remote("192.0.2.50", 443, "udp")
    connection.active = True
    tcp_remote = _remote("198.51.100.50", 443, "tcp")
    udp = UdpTransport(connection, remote_endpoint=udp_remote)
    tcp = TcpTransport(connection, remote_endpoint=tcp_remote)
    udp.transport = FakeRawTransport(("192.0.2.60", 50000))
    tcp.transport = FakeRawTransport(("198.51.100.60", 50001))

    assert await udp._activate_candidate() is True
    connection._mark_ready()
    assert await tcp._activate_candidate() is False

    assert connection.protocol == "udp"
    assert connection.local_endpoint.address == "192.0.2.60"
    assert connection.remote_endpoint.address == "192.0.2.50"
    assert connection.transports[0] is udp
    assert tcp.transport.closed is True
    tcp.error_received(ConnectionRefusedError())
    tcp.connection_lost(None)
    assert connection.state is taps.ConnectionState.ESTABLISHED

    connection._mark_closed()


def test_rfc8305_section_5_racing_delay_stays_within_bounds():
    """Section 4.3.2 of RFC 9623 points at the RFC 8305 Connection Attempt Delay.

    The delay here is derived from cached path history, which is exactly the
    case Section 5 of RFC 8305 bounds: a subsequent attempt must never start
    within 10 ms of the previous one, with a recommended minimum of 100 ms and
    a recommended maximum of 2 s.
    """
    loop = asyncio.new_event_loop()
    remote = taps.RemoteEndpoint().with_address("192.0.2.10").with_port(443)
    connection = taps.Connection(
        taps.Preconnection(remote_endpoint=remote, event_loop=loop)
    )
    candidate = SimpleNamespace(
        protocol="tcp",
        path="default",
        local_address=None,
        local_endpoint=None,
        remote_address="192.0.2.10",
        remote_endpoint=remote,
    )

    observed = []
    for score in (-5, -3, -1, 0, 1, 3, 5):
        connection.connection_context.get_path_score = (
            lambda *args, _score=score, **kwargs: _score
        )
        observed.append(connection._candidate_racing_delay(candidate))

    assert min(observed) >= 0.01, "RFC 8305 forbids attempts within 10 ms"
    assert min(observed) >= connection_module.MINIMUM_RACING_DELAY
    assert max(observed) <= connection_module.MAXIMUM_RACING_DELAY
    assert connection_module.MAXIMUM_RACING_DELAY <= 2.0

    # A better path still races sooner than a worse one.
    assert observed[0] > observed[3] > observed[-1]
    loop.close()


@pytest.mark.asyncio
async def test_rfc9623_section_4_3_2_failure_starts_the_next_child_immediately(
    monkeypatch,
):
    """A failed child must not make the next one sit out its stagger.

    Section 4.3.2 of RFC 9623: if a child node fails to establish connectivity
    before the delay time has expired for the next child, the next child should
    be started immediately.
    """
    connection = taps.Connection(
        taps.Preconnection(remote_endpoint=_remote("192.0.2.40", 443))
    )
    candidates = [
        _candidate("tcp", "192.0.2.40"),
        _candidate("tcp", "192.0.2.41"),
        _candidate("tcp", "192.0.2.42"),
    ]
    branches = _branches_for(candidates)
    stagger = 30.0
    attempts = []
    loop = asyncio.get_running_loop()
    started = loop.time()

    async def resolve_branch(branch):
        index = int(branch.branch_id.rsplit("-", 1)[1])
        return [candidates[index]]

    async def open_candidate(candidate):
        attempts.append((candidate.remote_address, loop.time() - started))
        if len(attempts) < len(candidates):
            raise ConnectionRefusedError("candidate refused")
        connection.protocol = candidate.protocol
        connection.remote_endpoint = candidate.remote_endpoint.clone()
        connection._protocol_capabilities = get_protocol_capabilities(
            candidate.protocol,
            connection.transport_properties,
        )
        connection._mark_ready()

    monkeypatch.setattr(
        connection, "_candidate_branches_for_racing", lambda: branches
    )
    monkeypatch.setattr(connection, "_resolve_candidate_branch", resolve_branch)
    monkeypatch.setattr(
        connection, "_candidate_racing_delay", lambda candidate: stagger
    )
    monkeypatch.setattr(connection, "_open_candidate", open_candidate)

    await connection.race()
    await asyncio.sleep(0)

    assert [address for address, _at in attempts] == [
        "192.0.2.40",
        "192.0.2.41",
        "192.0.2.42",
    ]
    # Without acceleration the last attempt could not start before 2 staggers.
    assert attempts[-1][1] < stagger, (
        f"last candidate waited {attempts[-1][1]:.1f}s of a {stagger}s stagger"
    )
    assert connection.state is taps.ConnectionState.ESTABLISHED


@pytest.mark.asyncio
async def test_rfc9623_section_4_3_2_one_failure_releases_only_one_child(
    monkeypatch,
):
    """Acceleration must not collapse the race into simultaneous racing.

    Sections 4.3.1 and 4.3.3 of RFC 9623 both rely on the race staying
    staggered, so a single failure releases exactly one waiting child.
    """
    connection = taps.Connection(
        taps.Preconnection(remote_endpoint=_remote("192.0.2.40", 443))
    )
    candidates = [
        _candidate("tcp", "192.0.2.40"),
        _candidate("tcp", "192.0.2.41"),
        _candidate("tcp", "192.0.2.42"),
    ]
    branches = _branches_for(candidates)
    in_flight = []
    peak = []

    async def resolve_branch(branch):
        index = int(branch.branch_id.rsplit("-", 1)[1])
        return [candidates[index]]

    async def open_candidate(candidate):
        in_flight.append(candidate)
        peak.append(len(in_flight))
        try:
            await asyncio.sleep(0.05)
            if len(peak) < len(candidates):
                raise ConnectionRefusedError("candidate refused")
            connection.protocol = candidate.protocol
            connection.remote_endpoint = candidate.remote_endpoint.clone()
            connection._protocol_capabilities = get_protocol_capabilities(
                candidate.protocol,
                connection.transport_properties,
            )
            connection._mark_ready()
        finally:
            in_flight.remove(candidate)

    monkeypatch.setattr(
        connection, "_candidate_branches_for_racing", lambda: branches
    )
    monkeypatch.setattr(connection, "_resolve_candidate_branch", resolve_branch)
    monkeypatch.setattr(
        connection, "_candidate_racing_delay", lambda candidate: 10.0
    )
    monkeypatch.setattr(connection, "_open_candidate", open_candidate)

    await connection.race()
    await asyncio.sleep(0)

    assert max(peak) == 1, "a single failure released more than one child"
