"""Wire interoperability with a test-only quic-go peer (both QUIC roles)."""
import asyncio
import os
from contextlib import AsyncExitStack
from pathlib import Path

import pytest

import pytaps as taps
from pytaps.transports import QuicStreamError


KEYS = Path(__file__).parent / "keys"
TIMEOUT = 5
DATAGRAM = {"_pytaps.quicTransportMode": "Datagram"}
UNI = {"_pytaps.quicStreamType": "Unidirectional"}


@pytest.fixture(scope="module")
def go_peer():
    path = os.environ.get("PYTAPS_QUIC_GO_PEER")
    if not path:
        pytest.skip("set PYTAPS_QUIC_GO_PEER to the compiled tests/interop/quicgo peer")
    if not Path(path).is_file() or not os.access(path, os.X_OK):
        pytest.fail(f"PYTAPS_QUIC_GO_PEER is not executable: {path}")
    return str(Path(path).resolve())


def _preconnection(*, listen=False, port=0, migration=False, context=None, datagram=False):
    properties = taps.TransportProperties()
    properties.require("multistreaming")
    if migration:
        properties.set_property("multipath", "Active")
    if datagram:
        properties.apply_profile("unreliable-datagram")
        properties.set_property("_pytaps.quicTransportMode", "Datagram")
    security = taps.SecurityParameters()
    security.set_alpn_protocols(["pytaps-interop"])
    if listen:
        security.add_identity(str(KEYS / "localhost.pem"))
        endpoint = taps.LocalEndpoint().with_address("127.0.0.1").with_port(0)
        return taps.Preconnection(local_endpoint=endpoint, transport_properties=properties,
                                  security_parameters=security)
    security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
    security.with_server_name("localhost")
    endpoint = taps.RemoteEndpoint().with_address("127.0.0.1").with_port(port)
    return taps.Preconnection(remote_endpoint=endpoint, transport_properties=properties,
                              security_parameters=security, connection_context=context)


async def _expect(connection, payload):
    message = await connection.receive(min_incomplete_length=len(payload),
                                       max_length=len(payload), timeout=TIMEOUT)
    assert message.data == payload


async def _stop_peer(peer):
    if peer.returncode is None:
        try:
            peer.kill()
        except ProcessLookupError:
            pass
    await peer.wait()


async def _close_member(connection):
    closing = connection.close()
    if closing is not None:
        await asyncio.wait_for(closing, TIMEOUT)


@pytest.mark.asyncio
@pytest.mark.parametrize("listen", [False, True], ids=["pytaps-client", "pytaps-listener"])
@pytest.mark.parametrize("datagrams", [True, False], ids=["datagrams", "no-datagrams"])
async def test_quic_go_mixed_members_and_reset(go_peer, listen, datagrams):
    await _exercise(go_peer, listen, datagrams, "reset")


@pytest.mark.asyncio
@pytest.mark.parametrize("datagram", [False, True], ids=["stream", "datagram"])
async def test_quic_go_rejected_zero_rtt_delivered_once(go_peer, datagram):
    mode = "datagram" if datagram else "stream"
    context = taps.ConnectionContext()
    async with AsyncExitStack() as stack:
        peer = await asyncio.create_subprocess_exec(
            go_peer, "-keys", str(KEYS), "-scenario", f"reject-{mode}",
            stdout=asyncio.subprocess.PIPE,
        )
        stack.push_async_callback(_stop_peer, peer)
        line = await asyncio.wait_for(peer.stdout.readline(), TIMEOUT)
        assert line.startswith(b"PORT "), line
        port = int(line.split()[1])
        warm = await _preconnection(port=port, context=context).initiate(timeout=TIMEOUT)
        try:
            await warm.send(b"ticket")
            await _expect(warm, b"ready")
            async def wait_for_ticket():
                while not context.get_quic_session_cache_snapshot()["clientTickets"]:
                    await asyncio.sleep(0.01)
            await asyncio.wait_for(wait_for_ticket(), TIMEOUT)
        finally:
            await _close_member(warm)

        pre = _preconnection(port=port, context=context, datagram=datagram)
        conn = await pre.initiate_with_send(
            b"replay-safe\n", taps.MessageContext(safely_replayable=True), timeout=TIMEOUT,
        )
        try:
            await _expect(conn, b"receipt\n")
            assoc = conn.quic_association
            assert assoc.early_data_attempted and assoc.early_data_rejected
            assert not assoc.early_data_accepted
            assert [e["name"] for e in conn.get_event_history()
                    if e["name"] in {"sent", "send_error", "expired"}] == ["sent"]
            await conn.send(b"finish\n")
            await _expect(conn, b"finished\n")
        finally:
            await _close_member(conn)
        output, _ = await asyncio.wait_for(peer.communicate(), TIMEOUT)
        assert peer.returncode == 0
        assert output.splitlines() == [b"REJECTED 0 FALLBACK 1"]


@pytest.mark.asyncio
@pytest.mark.parametrize(("listen", "scenario"), [
    pytest.param(False, "handover", id="pytaps-migrates"),
    pytest.param(True, "handover", id="go-migrates"),
    pytest.param(False, "rollback", id="unreachable-new-path"),
])
async def test_quic_go_mixed_members_survive_migration(go_peer, listen, scenario):
    await _exercise(go_peer, listen, True, scenario)


async def _handover(anchor, members, *, listen, rollback):
    group = anchor.connection_group
    before = group.current_path.copy()
    count = group.path_change_count
    changes = []
    delivered = asyncio.Event()

    async def changed(previous, current, member):
        changes.append((previous, current, member))
        if len(changes) == len(members):
            delivered.set()

    for member in members:
        member.on_path_change(changed)
    await anchor.send(b"handover")
    if listen:
        await _expect(anchor, b"probed")
        assert group.current_path == before and group.path_change_count == count
        assert not changes
        await anchor.send(b"switch")
        await _expect(anchor, b"switched")
    else:
        endpoint = taps.LocalEndpoint().with_address("127.0.0.1").with_port(0)
        if rollback:
            with pytest.raises(asyncio.TimeoutError):
                await anchor.migrate_path(endpoint, timeout=0.4)
        else:
            await anchor.migrate_path(endpoint, timeout=TIMEOUT)

    if not rollback:
        await asyncio.wait_for(delivered.wait(), TIMEOUT)
    after = group.current_path.copy()
    key = "remote" if listen else "local"
    assert (before[key] != after[key]) == (not rollback)
    assert group.path_change_count == count + (not rollback)
    assert len(changes) == (0 if rollback else len(members))
    if not rollback:
        assert {c for _, _, c in changes} == set(members)
        assert all(old == before and new == after for old, new, _ in changes)
    return before[key][1], after[key][1], changes


async def _exercise(go_peer, listen, datagrams, scenario):
    migration = scenario != "reset"
    async with AsyncExitStack() as stack:
        async def member(awaitable):
            conn = await asyncio.wait_for(awaitable, TIMEOUT)
            stack.push_async_callback(_close_member, conn)
            return conn

        args = [go_peer, "-keys", str(KEYS), "-scenario", scenario, f"-datagrams={str(datagrams).lower()}"]
        if listen:
            listener = await _preconnection(listen=True, migration=migration).listen(timeout=TIMEOUT)
            stack.push_async_callback(listener.stop)
            args += ["-dial", str(listener.quic_association.bound_port())]

        # Inherit stderr: pytest includes the Go call site in its failure report.
        peer = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE)
        stack.push_async_callback(_stop_peer, peer)
        if listen:
            anchor = await member(listener.accept())
            await _expect(anchor, b"open")
        else:
            port_line = await asyncio.wait_for(peer.stdout.readline(), TIMEOUT)
            assert port_line.startswith(b"PORT "), port_line
            pre = _preconnection(port=int(port_line.split()[1]), migration=migration)
            anchor = await member(pre.initiate(timeout=TIMEOUT))
        assert anchor.protocol == "quic"
        assert anchor.get_property("direction") == "Bidirectional"
        await anchor.send(b"bidi-py")
        await _expect(anchor, b"bidi-go")

        def same_association(conn):
            assert conn.quic_association is anchor.quic_association
            assert conn.connection_group is anchor.connection_group

        if listen:
            uni = await member(listener.accept())
            assert uni.get_property("direction") == "Unidirectional Receive"
        else:
            uni = await member(anchor.clone(connection_properties=UNI))
            assert uni.get_property("direction") == "Unidirectional Send"
        same_association(uni)

        async def transfer_uni(phase):
            if listen:
                await _expect(uni, b"uni-go-" + phase)
            else:
                await uni.send(b"uni-py-" + phase)

        await transfer_uni(b"before")
        await anchor.send(b"uni-ok")

        async def exchange_datagram(channel, phase):
            if not listen:
                await channel.send(b"py-dgram-" + phase)
            message = await channel.receive(timeout=TIMEOUT)
            assert message.data == b"go-dgram-" + phase
            assert message.get("msgReliable") is False
            if listen:
                await channel.send(b"py-dgram-" + phase)

        if datagrams:
            channel = await member(listener.accept() if listen else anchor.clone(connection_properties=DATAGRAM))
            same_association(channel)
            await exchange_datagram(channel, b"before")
        else:
            before = list(anchor.connection_group)
            with pytest.raises(RuntimeError, match="did not negotiate RFC 9221 DATAGRAM"):
                await asyncio.wait_for(anchor.clone(connection_properties=DATAGRAM), TIMEOUT)
            assert list(anchor.connection_group) == before
            await anchor.send(b"no-datagram")

        if migration:
            members = (anchor, uni, channel)
            change_count = anchor.connection_group.path_change_count
            old_port, new_port, changes = await _handover(
                anchor, members, listen=listen, rollback=scenario == "rollback"
            )
        else:
            victim = await member(listener.accept() if listen else anchor.clone())
            same_association(victim)
            if listen:
                await _expect(victim, b"reset-me")
                victim.abort("interop reset")
            else:
                await victim.send(b"reset-me")
                await victim.wait_closed(timeout=TIMEOUT)
                assert isinstance(victim.last_error, QuicStreamError)
                assert victim.last_error.operation == "reset"
                assert victim.last_error.error_code == 0x51

        await anchor.send(b"alive-py")
        await _expect(anchor, b"alive-go")
        await transfer_uni(b"after")
        if datagrams:
            await exchange_datagram(channel, b"after")
        if migration:
            transitioned = scenario == "handover"
            assert anchor.connection_group.path_change_count == change_count + int(transitioned)
            assert len(changes) == (len(members) if transitioned else 0)
            assert set(anchor.connection_group) == set(members)
            assert all(c.get_properties()["readOnly"]["currentPath"] == anchor.connection_group.current_path
                       for c in members)
            if listen:
                assert not listener._accepted_connections
        await anchor.send(b"ack")
        output, _ = await asyncio.wait_for(peer.communicate(), TIMEOUT)
        assert peer.returncode == 0
        lines = output.splitlines()
        if migration:
            tag, old, new, dropped, drop_count = lines.pop(0).split()
            assert tag == b"PATH"
            assert (int(old), int(new)) == (old_port, new_port)
            if scenario == "rollback":
                assert int(dropped) > 0 and int(dropped) != old_port
                assert int(drop_count) > 0
            else:
                assert int(dropped) == int(drop_count) == 0
        assert lines == [b"PASS"]  # Go also checked exactly one TLS handshake.
