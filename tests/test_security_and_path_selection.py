"""Regression tests for RFC 9621 3.3 and RFC 9622 6.2.11-13, 6.3.1."""

import asyncio
import ssl
from pathlib import Path

import pytest

import pytaps as taps
from pytaps import transports
from pytaps.utility import build_protocol_candidates


def remote(port=443):
    return taps.RemoteEndpoint().with_address("127.0.0.1").with_port(port)


@pytest.mark.asyncio
async def test_plaintext_peer_never_receives_default_application_data():
    data = []

    async def read_once(reader, writer):
        try:
            data.append(await reader.read(4096))
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(read_once, "127.0.0.1", 0) as server:
        peer = remote(server.sockets[0].getsockname()[1])
        marker = b"must not appear in cleartext"
        pre = taps.Preconnection(remote_endpoint=peer)
        assert pre._available_protocols().isdisjoint({"tcp", "udp"})
        pre.connection_context.set_protocol_policy("quic", available=False)
        with pytest.raises((ConnectionError, ssl.SSLError)):
            await pre.initiate_with_send(marker, timeout=2)
        assert data and all(marker not in packet for packet in data)

        plain = taps.Preconnection(
            remote_endpoint=peer, security_parameters=taps.SecurityParameters.disabled()
        )
        connection = await plain.initiate_with_send(marker, timeout=2)
        await connection.close()
        assert connection.protocol == "tcp" and marker in data


@pytest.mark.asyncio
async def test_tls_versions_are_template_local_even_with_isolation(monkeypatch):
    monkeypatch.setattr(transports, "aioquic_connect", object())
    monkeypatch.setattr(transports, "aioquic_serve", object())
    context = taps.ConnectionContext()
    specs = []
    for version in ("TLS1.2", "tls_1_3"):
        security = taps.SecurityParameters()
        security.set_allowed_security_protocols([version])
        security.add_identity(str(Path(__file__).parent / "keys" / "localhost.pem"))
        pre = taps.Preconnection(
            remote_endpoint=remote(),
            security_parameters=security,
            connection_context=context,
        )
        pre.set_property("isolateSession", True)
        specs.append(pre)
    assert context.protocol_policy == {}

    async def inspect_race(connection):
        connection.branches = {
            b.protocol for b in connection._candidate_branches_for_racing()
        }
        connection._fail_initiate(RuntimeError("inspection complete"))

    monkeypatch.setattr(taps.Connection, "race", inspect_race)
    for pre, expected in zip(specs, ({"tls-tcp"}, {"quic", "tls-tcp"})):
        connection = await pre.initiate()
        await connection.race_task
        with pytest.raises(RuntimeError, match="inspection complete"):
            await connection.wait_ready()
        assert connection.connection_context is not context
        assert (
            connection.branches == pre._available_protocols(listener=True) == expected
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("versions", [["TLS1.1"], ["TLS1.2", "unknown"]])
async def test_unsupported_tls_allowlist_does_not_widen(versions):
    security = taps.SecurityParameters()
    security.set_allowed_security_protocols(versions)
    with pytest.raises(ValueError, match="Unsupported allowed security protocol"):
        taps.Preconnection(security_parameters=security)


@pytest.mark.asyncio
async def test_tls12_only_client_cannot_connect_to_tls13_only_peer():
    keys = Path(__file__).parent / "keys"
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(keys / "localhost.pem")
    tls.minimum_version = tls.maximum_version = ssl.TLSVersion.TLSv1_3
    negotiated = []

    async def accepted(reader, writer):
        negotiated.append(writer.get_extra_info("ssl_object").version())
        await reader.read()
        writer.close()
        await writer.wait_closed()

    async with await asyncio.start_server(accepted, "127.0.0.1", 0, ssl=tls) as server:
        endpoint = remote(server.sockets[0].getsockname()[1]).with_hostname("localhost")
        for version in ("TLS1.2", "TLS1.3"):
            security = taps.SecurityParameters()
            security.add_trust_ca(str(keys / "MyRootCA.pem"))
            security.set_allowed_security_protocols([version])
            pre = taps.Preconnection(
                remote_endpoint=endpoint.with_protocol("tls-tcp"),
                security_parameters=security,
            )
            if version == "TLS1.2":
                with pytest.raises((ConnectionError, ssl.SSLError)):
                    await pre.initiate(timeout=2)
                assert not negotiated
            else:
                connection = await pre.initiate_with_send(b"hello", timeout=2)
                await connection.close()
                assert negotiated == ["TLSv1.3"]


@pytest.mark.asyncio
async def test_opportunistic_security_is_explicit_and_prefers_tls():
    params = taps.SecurityParameters.opportunistic()
    pre = taps.Preconnection(security_parameters=params)
    assert pre.security_context.verify_mode == ssl.CERT_NONE
    assert build_protocol_candidates(
        pre.transport_properties,
        available_protocols=params.eligible_protocols(quic_available=False),
    ) == ["tls-tcp", "tcp"]


@pytest.mark.asyncio
@pytest.mark.parametrize("key", ["interface", "pvd"])
async def test_unknown_default_route_never_satisfies_a_hard_path_preference(key):
    context = taps.ConnectionContext()
    context.apply_system_policy({"source": "audit", "interfaces": {}})
    for level in (taps.PreferenceLevel.REQUIRE, taps.PreferenceLevel.PROHIBIT):
        pre = taps.Preconnection(remote_endpoint=remote(), connection_context=context)
        pre.transport_properties.set_property(key, {(level, "unknown")})
        assert not taps.Connection(pre)._candidate_branches_for_racing()


def policy():
    context = taps.ConnectionContext()
    context.apply_system_policy(
        {
            "interfaces": {
                "wifi": {
                    "pvdId": "home",
                    "addresses": [
                        "127.0.0.1",
                        {"address": "2001:db8::1", "temporary": False},
                        {"address": "2001:db8::2", "temporary": True},
                        {"address": "2001:db8::3"},
                    ],
                },
                "cell": {"pvdId": "mobile", "addresses": ["192.0.2.10"]},
            }
        }
    )
    return context


@pytest.mark.asyncio
@pytest.mark.parametrize("key,known", [("interface", "wifi"), ("pvd", "home")])
async def test_hard_path_constraints_on_active_and_passive_binds(key, known):
    context = policy()
    properties = taps.TransportProperties()
    properties.set_property(key, {(taps.PreferenceLevel.REQUIRE, known)})
    wildcard = taps.LocalEndpoint().with_address("0.0.0.0").with_port(0)
    pre = taps.Preconnection(
        local_endpoint=wildcard,
        remote_endpoint=remote(),
        connection_context=context,
        security_parameters=taps.SecurityParameters.disabled(),
        transport_properties=properties,
    )
    connection = taps.Connection(pre)
    assert {
        b.local_endpoint.address for b in connection._candidate_branches_for_racing()
    } == {"127.0.0.1"}
    listener_pre = pre.clone()
    listener_pre.remote_endpoint = None
    listener = await listener_pre.listen(timeout=2)
    try:
        assert {
            sock.getsockname()[0]
            for server in listener._servers
            for sock in server.sockets
        } == {"127.0.0.1"}
        pre.remote_endpoint = remote(listener._servers[0].sockets[0].getsockname()[1])
        active = await pre.initiate(timeout=2)
        passive = await listener.accept(timeout=2)
        try:
            await active.send(b"path")
            assert (
                bytes((await passive.receive(min_incomplete_length=4, timeout=2)).data)
                == b"path"
            )
        finally:
            await active.close()
            await passive.close()
        context.apply_system_policy(
            {"interfaces": {"cell": {"pvdId": "mobile", "addresses": ["192.0.2.10"]}}}
        )
        await asyncio.sleep(0)
        if listener._policy_reconcile_task is not None:
            await asyncio.wait_for(listener._policy_reconcile_task, 2)
        assert not listener._binding_records
    finally:
        await listener.stop()

    pre.transport_properties.set_property(
        key, {(taps.PreferenceLevel.REQUIRE, "missing")}
    )
    for local in (None, wildcard, taps.LocalEndpoint().with_address("127.0.0.1")):
        pre.local_endpoint = local
        assert not taps.Connection(pre)._candidate_branches_for_racing()
    pre.local_endpoint = wildcard
    with pytest.raises(RuntimeError):
        await pre.listen(timeout=2)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "preference,expected",
    [
        (taps.PreferenceLevel.REQUIRE, {"2001:db8::2"}),
        (taps.PreferenceLevel.PROHIBIT, {"127.0.0.1", "192.0.2.10", "2001:db8::1"}),
    ],
)
async def test_temporary_address_requires_per_address_evidence(preference, expected):
    properties = taps.TransportProperties()
    properties.set_property("useTemporaryLocalAddress", preference)
    pre = taps.Preconnection(
        remote_endpoint=remote(),
        connection_context=policy(),
        transport_properties=properties,
    )
    connection = taps.Connection(pre)
    branches = connection._candidate_branches_for_racing()
    assert {branch.local_endpoint.address for branch in branches} == expected
    if preference is taps.PreferenceLevel.REQUIRE:
        assert await connection._gather_candidate_leaves() == []  # IPv4-only peer
