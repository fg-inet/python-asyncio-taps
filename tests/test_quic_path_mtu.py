"""One live association across a small path, probe loss and recovery."""
import asyncio
import errno
import os
from contextlib import AsyncExitStack

import pytest

import pytaps as taps
from loopback_capture import capture_loopback
from test_quic_fragmentation import PacketHeaders, check_budget, failed_send, mixed_group, transfer
from test_quic_integration import _wait_for_path


def check_kernel_mtu(group, destination, mtu):
    sock = group[0].quic_association.protocol._transport.get_extra_info("socket")
    overhead = 48 if ":" in destination[0] else 28
    with sock.dup() as probe, pytest.raises(OSError) as exc:
        probe.sendto(bytes(mtu - overhead + 1), destination)
    assert exc.value.errno == errno.EMSGSIZE


async def exercise_group(group, peers, budget, headers):
    limit = await check_budget(group, budget)
    src = group[0].quic_association.current_path["local"][1]
    dst = peers[0].quic_association.current_path["local"][1]
    assert "sendMsgMaxLen" in str(await failed_send(group[2], bytes(limit + 1)))
    sizes = []
    for sender, peer in zip(group, peers, strict=True):
        packets = 1 if sender is group[2] else 3
        size = limit if packets == 1 else packets * budget
        await transfer(sender, peer, b"p" * size, no_fragmentation=True)
        if headers:
            # Consume all full packets of each stream before looking for
            # the next member. A small STREAM tail cannot meet this minimum.
            observed = [await asyncio.wait_for(headers.until_payload(src, dst, limit, budget), 4)
                        for _ in range(packets)]
            sizes.append(max(observed))
    return sizes


@pytest.mark.asyncio
@pytest.mark.parametrize("ipv6", [False, True], ids=["ipv4", "ipv6"])
async def test_quic_path_mtu_handover_and_lost_probe(ipv6, monkeypatch):
    # In the isolated Linux job the second source selects a kernel route
    # with MTU 1280. Elsewhere simulate the narrow hop by discarding large
    # packets at the receiving UDP socket, before QUIC can acknowledge them.
    wire = os.getenv("PYTAPS_QUIC_MTU_ROUTES") == "1"
    host = "::1" if ipv6 else "127.0.0.1"
    narrow = host
    if wire:
        host, narrow = ("2001:db8::1", "2001:db8::2") if ipv6 else ("192.0.2.1", "192.0.2.2")

    async with AsyncExitStack() as stack:
        clients, servers, port = await mixed_group(stack, host, bind=True)
        association = clients[0].quic_association
        if not association.path_mtu_discovery:
            assert not wire, "wire job requires native discovery and protected sockets"
            for group in clients, servers:
                await check_budget(group, 1200)
            return
        for group in clients, servers:
            await check_budget(group, 1452)
        receive_limit = clients[2].get_property("recvMsgMaxLen")
        original_limit = clients[2].get_property("sendMsgMaxLen")
        headers = None
        if wire:
            capture = await stack.enter_async_context(capture_loopback(
                "udp", port, "--immediate-mode", "-s", "96", "-U", "-w", "-", host=host, bidirectional=True,
            ))
            headers = PacketHeaders(capture, host)

        # A PING + PADDING probe is the only traffic over 1200 until
        # check_budget observes a successful probe. Never forge an ACK.
        probes = []
        returning = False
        server = servers[0].quic_association.protocol
        receive = server._receive_datagram

        def filter_probes(data, addr, token):
            if len(data) > 1200:
                # The old socket can still deliver a delayed probe while
                # migrate_path is opening the replacement socket.
                if returning and addr[1] == narrow_port:
                    return
                probes.append((len(data), association.max_udp_payload))
                if not returning or len(probes) == 1:
                    return
            receive(data, addr, token)

        monkeypatch.setattr(server, "_receive_datagram", filter_probes)
        client = association.protocol
        client_receive = client._receive_datagram

        def narrow_return(data, addr, token):
            if len(data) <= 1200 or (returning and token is not narrow_token):
                client_receive(data, addr, token)

        monkeypatch.setattr(client, "_receive_datagram", narrow_return)

        async def migrate(member, address):
            path = await member.migrate_path(taps.LocalEndpoint().with_address(address).with_port(0), timeout=3)
            await _wait_for_path(servers[0], remote_port=path["local"][1])
            assert clients[2].get_property("recvMsgMaxLen") == receive_limit
            return path["local"]

        local = await migrate(clients[1], narrow)
        narrow_port = local[1]
        narrow_token = association._active_client_transport_token
        if wire:
            check_kernel_mtu(clients, (host, port), 1280)
            check_kernel_mtu(servers, local, 1280)
        small = await exercise_group(clients, servers, 1200, headers)
        await exercise_group(servers, clients, 1200, headers)
        assert clients[2].get_property("sendMsgMaxLen") < original_limit
        if wire:
            assert not probes  # oversized probes never passed the local route
        else:
            assert probes and all(size == 1200 for _, size in probes)

        probes.clear()
        returning = True
        local = await migrate(clients[2], host)
        await check_budget(clients, 1452)
        assert probes[:2] == [(1452, 1200), (1452, 1200)]
        if headers:
            for _ in range(2):
                await asyncio.wait_for(headers.until_payload(local[1], port, 1452, 1452), 4)
        assert clients[2].get_property("sendMsgMaxLen") == original_limit
        large = await exercise_group(clients, servers, 1452, headers)
        await exercise_group(servers, clients, 1452, headers)
        assert association.path_change_count == 2
        if wire:
            print(f"QUIC MTU: {host} 1500->1280->1500 probe/retry={probes[:2]} "
                  f"stream,clone,DATAGRAM UDP sizes={small}->{large}")


@pytest.mark.asyncio
async def test_quic_repeated_probe_loss_finds_smaller_size(monkeypatch):
    async with AsyncExitStack() as stack:
        clients, servers, _ = await mixed_group(stack, "127.0.0.1")
        association = clients[0].quic_association
        if not association.path_mtu_discovery:
            pytest.skip("requires native QUIC DPLPMTUD")
        await check_budget(clients, 1452)
        server = servers[0].quic_association.protocol
        receive = server._receive_datagram
        attempts = []

        def drop_large(data, addr, token):
            if len(data) > 1200:
                attempts.append((len(data), association.max_udp_payload))
            if len(data) <= 1400:
                receive(data, addr, token)

        monkeypatch.setattr(server, "_receive_datagram", drop_large)
        await clients[0].migrate_path(taps.LocalEndpoint().with_address("127.0.0.1").with_port(0))
        limit = await check_budget(clients, 1400)
        assert attempts[-1] == (1400, 1200)
        assert attempts.count((1452, 1200)) >= 2
        assert "sendMsgMaxLen" in str(await failed_send(clients[2], bytes(limit + 1)))
        await transfer(clients[2], servers[2], bytes(limit))


@pytest.mark.asyncio
async def test_quic_path_mtu_rollback(monkeypatch):
    async with AsyncExitStack() as stack:
        clients, servers, _ = await mixed_group(stack, "127.0.0.1")
        association = clients[0].quic_association
        budget = 1452 if association.path_mtu_discovery else 1200
        limit = await check_budget(clients, budget)
        original = association.current_path.copy()

        async def fail_validation(_timeout):
            assert association.max_udp_payload == 1200
            raise TimeoutError("validation failed")

        monkeypatch.setattr(association, "_await_migration_validation", fail_validation)
        with pytest.raises(TimeoutError, match="validation failed"):
            await clients[0].migrate_path(taps.LocalEndpoint().with_address("127.0.0.1").with_port(0))
        assert association.current_path == original
        assert association.max_udp_payload == budget
        await transfer(clients[2], servers[2], bytes(limit))
