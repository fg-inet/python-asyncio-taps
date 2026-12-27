"""RFC 9622 Sections 6.1.1 and 6.1.5: multicast establishment and source lifetime."""
import asyncio
import errno
import os
import socket
from contextlib import AsyncExitStack
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

import pytaps as taps
from pytaps import multicast, transports


pytestmark = pytest.mark.asyncio
IPV4 = ("127.0.0.1", "239.255.42.19")
IPV6 = ("::1", "ff02::114")


def asm(host, group, port):
    local = taps.LocalEndpoint().with_any_source_multicast_group_ip(group).with_port(port).with_address(host)
    remote = taps.RemoteEndpoint().with_multicast_group_ip(group).with_port(port).with_hop_limit(0)
    props = taps.TransportProperties().unreliable_datagram()
    if host == "127.0.0.1":
        props.allow_unchecked_receive()
    return taps.Preconnection(local_endpoint=local, remote_endpoint=remote, transport_properties=props,
                              security_parameters=taps.SecurityParameters.disabled())


async def check_native_rollback(pre, monkeypatch):
    """Fail after both sockets are allocated, then reuse the same Preconnection."""
    handles, fds = [], []
    add_reader = multicast._add_reader

    def observe_reader(listener, sub):
        fds.append(sub.fileno())
        handle = add_reader(listener, sub)
        if isinstance(handle, multicast._MulticastReader):
            fds.append(handle.sock.fileno())
        handles.append(handle)
        return handle

    def interrupt_publication(publication, **kwargs):
        fds.append(publication.fileno())
        raise OSError("interrupted publication")

    with monkeypatch.context() as patch:
        patch.setattr(multicast, "_add_reader", observe_reader)
        patch.setattr(transports.mctx_core, "AsyncPublication", interrupt_publication)
        with pytest.raises(OSError, match="interrupted publication"):
            await pre.rendezvous(timeout=2)
    assert len(handles) == 1 and handles[0].closed
    assert len(set(fds)) == len(fds) >= 2
    for fd in fds:
        with pytest.raises(OSError) as exc:
            os.fstat(fd)
        assert exc.value.errno == errno.EBADF


@pytest.mark.parametrize("host,group", [IPV4, IPV6])
async def test_native_asm_rendezvous_and_concurrent_publishers(host, group, monkeypatch):
    pytest.importorskip("mcrx_core")
    pytest.importorskip("mctx_core")
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    loopback = next(name for _, name in socket.if_nameindex() if name in {"lo", "lo0"})
    async with AsyncExitStack() as stack:
        peer = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
        peer.bind((host, 0))
        peer_port = peer.getsockname()[1]
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            # mcrx binds the wildcard address. A port free on loopback alone
            # can still be taken on another local address.
            if family == socket.AF_INET6:
                probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            probe.bind(("", 0))
            port = probe.getsockname()[1]
        if family == socket.AF_INET6:
            index = socket.if_nametoindex(loopback)
            peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
            peer.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 0)
            destination = (group, port, 0, index)
            try:
                peer.sendto(b"probe", destination)
            except OSError as error:
                if error.errno == errno.ENETUNREACH:
                    pytest.skip("No IPv6 multicast route on loopback")
                raise
        else:
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(host))
            peer.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 0)
            destination = (group, port)

        pre = asm(host, group, port)
        pre.local_endpoint.with_interface(loopback)
        pre.transport_properties.set_property("maxRecvRate", 8000).set_property("maxSendRate", 16000)
        await check_native_rollback(pre, monkeypatch)
        done, ready, received = AsyncMock(), AsyncMock(), AsyncMock()
        pre.on_rendezvous_done(done)
        pre.on_ready(ready)
        pre.on_connection_received(received)
        sender, listener = await pre.rendezvous(timeout=2)
        stack.push_async_callback(sender.close)
        stack.push_async_callback(listener.stop)
        await asyncio.sleep(0)
        done.assert_awaited_once_with(sender, listener)
        ready.assert_not_called()
        received.assert_not_called()
        assert sender.get_property("canSend") and not sender.get_property("canReceive")
        assert sender.get_property("maxSendRate") == 16000
        assert pre.local_endpoint.multicast_group == group and pre.local_endpoint.port == port
        assert pre.transport_properties.get("direction") == "Bidirectional"

        async def publish(prefix):
            for suffix in (b"1", b"2"):
                if prefix == b"native":
                    peer.sendto(prefix + suffix, destination)
                else:
                    await sender.send(prefix + suffix)
                await asyncio.sleep(0)

        await asyncio.gather(publish(b"native"), publish(b"taps"))
        first, second = await asyncio.gather(listener.accept(timeout=2), listener.accept(timeout=2))
        stack.push_async_callback(first.close)
        stack.push_async_callback(second.close)
        assert first.connection_group is second.connection_group is not sender.connection_group
        assert first.get_property("groupSize") == 2
        assert received.await_count == 2
        sources = {c.remote_endpoint.port: c for c in (first, second)}
        assert len(sources) == 2 and peer_port in sources
        for source_port, connection in sources.items():
            assert connection.get_property("canReceive") and not connection.get_property("canSend")
            assert connection.local_endpoint.multicast_group == group
            assert connection.remote_endpoint.address == host
            assert connection.get_property("maxRecvRate") == 8000
            prefix = b"native" if source_port == peer_port else b"taps"
            assert [(await connection.receive(timeout=1)).data for _ in range(2)] == [prefix + b"1", prefix + b"2"]

        old = sources.pop(peer_port)
        other, = sources.values()
        other.set_property("maxRecvRate", 32000)
        assert old.get_property("maxRecvRate") == 32000
        await old.close()
        peer.sendto(b"again", destination)
        replacement = await listener.accept(timeout=2)
        stack.push_async_callback(replacement.close)
        assert replacement is not old and replacement.connection_group is other.connection_group
        assert replacement.get_property("maxRecvRate") == 32000
        assert replacement.get_property("groupSize") == 2
        assert (await replacement.receive(timeout=1)).data == b"again"
        await other.close_group()
        assert not listener.active_ports and not replacement.get_property("canReceive")

        await sender.send(b"still joined")
        last = await listener.accept(timeout=2)
        stack.push_async_callback(last.close)
        assert (await last.receive(timeout=1)).data == b"still joined"
        assert last.get_property("groupSize") == 1
        await last.abort_group()
        await listener.stop()
        assert not listener.active_ports and not listener.get_property("multicastSubscriptions")
        assert sender.get_property("canSend")
    assert pre.connection_context.get_snapshot()["connectionGroups"] == 0


@pytest.mark.parametrize("host,group", [("127.0.0.1", "232.1.2.3"), ("::1", "ff3e::1234")])
async def test_ssm_rejected_before_establishment(host, group, monkeypatch):
    pre = asm(host, group, 5000)
    pre.local_endpoint.with_single_source_multicast_group_ip(group, host)
    failure, success = AsyncMock(), AsyncMock()
    pre.on_establishment_error(failure)
    pre.on_rendezvous_done(success)
    listen, initiate = AsyncMock(), AsyncMock()
    monkeypatch.setattr(taps.Preconnection, "listen", listen)
    monkeypatch.setattr(taps.Preconnection, "initiate", initiate)
    with pytest.raises(ValueError, match="SSM") as exc:
        await pre.rendezvous()
    await asyncio.sleep(0)
    failure.assert_awaited_once_with(exc.value, pre)
    success.assert_not_called()
    listen.assert_not_called()
    initiate.assert_not_called()


@pytest.fixture
def bindings(monkeypatch):
    rx, tx = Mock(), Mock()
    monkeypatch.setattr(multicast, "mcrx_core", rx)
    monkeypatch.setattr(transports, "mctx_core", tx)
    publication = tx.Context.return_value.add_publication.return_value
    publication.local_addr.return_value = ("127.0.0.1", 5001)
    return rx, tx


def packet(rx, payload=b"early", port=6000):
    deliver = rx.add_reader.call_args.args[1]
    deliver(SimpleNamespace(source_addr="127.0.0.1", source_port=port, payload=payload))


@pytest.mark.parametrize("stage", ["reader", "publication", "timeout", "cancel"])
async def test_partial_establishment_releases_both_halves_and_early_sources(bindings, monkeypatch, stage):
    rx, tx = bindings
    pre = asm(*IPV4, 5000)
    failure, success, received, stopped = AsyncMock(), AsyncMock(), AsyncMock(), AsyncMock()
    pre.on_establishment_error(failure)
    pre.on_rendezvous_done(success)
    pre.on_connection_received(received)
    pre.on_stopped(stopped)
    started = asyncio.Event()

    async def stalled_open(transport):
        packet(rx)
        started.set()
        await asyncio.Event().wait()

    if stage == "reader":
        rx.add_reader.side_effect = OSError("reader failed")
    elif stage == "publication":
        def fail_publication(*args, **kwargs):
            packet(rx)
            raise OSError("publication failed")

        tx.Context.return_value.add_publication.side_effect = fail_publication
    else:
        monkeypatch.setattr(transports.MulticastSendTransport, "_activate_candidate", stalled_open)
    task = asyncio.create_task(pre.rendezvous(timeout=0.1 if stage == "timeout" else 2))
    if stage == "cancel":
        await asyncio.wait_for(started.wait(), 1)
        task.cancel()
    expected = {"timeout": asyncio.TimeoutError, "cancel": asyncio.CancelledError}.get(stage, OSError)
    with pytest.raises(expected) as exc:
        await task
    await asyncio.sleep(0)
    if stage == "cancel":
        failure.assert_not_called()
    else:
        failure.assert_awaited_once_with(exc.value, pre)
    success.assert_not_called()
    received.assert_not_called()
    stopped.assert_not_called()
    subscription = rx.Context.return_value.add_subscription.return_value
    subscription.join.assert_called_once()
    subscription.leave.assert_called_once()
    subscription.remove.assert_called_once()
    if stage == "reader":
        tx.Context.assert_not_called()
    else:
        rx.add_reader.return_value.close.assert_called_once()
    if stage in {"timeout", "cancel"}:
        assert started.is_set()
        tx.Context.return_value.add_publication.return_value.remove.assert_called_once()
    context = pre.connection_context.get_snapshot()
    assert context["listenerCounts"]["active"] == context["connectionCounts"]["active"] == 0
    assert context["connectionGroups"] == 0


async def test_remote_only_asm_buffers_early_sources_and_releases_peer_slots(bindings):
    rx, tx = bindings
    pre = asm(*IPV4, 5000)
    pre.local_endpoints = []
    pre.transport_properties.set_property("groupConnLimit", 2)
    events = []

    async def done(sender, listener):
        events.append((sender, listener))

    async def received(connection):
        events.append(connection)

    pre.on_rendezvous_done(done)
    pre.on_connection_received(received)
    tx.AsyncPublication.side_effect = lambda *a, **kw: packet(rx)
    sender, listener = await pre.rendezvous(timeout=1)
    try:
        first = await listener.accept(timeout=1)
        assert (await first.receive(timeout=1)).data == b"early"
        await asyncio.sleep(0)
        assert events == [(sender, listener), first]
        assert listener.local_endpoint.multicast_group == IPV4[1]
        packet(rx, b"second", 6001)
        second = await listener.accept(timeout=1)
        assert first.connection_group is second.connection_group
        assert first.connection_context is second.connection_context is listener.connection_context
        packet(rx, b"over limit", 6002)
        assert len(listener.active_ports) == 2
        assert not listener._accepted_connections
        first.abort()
        # Reuse the slot immediately, before the old close callback runs.
        packet(rx, b"rejoined")
        replacement = await listener.accept(timeout=1)
        await asyncio.sleep(0)
        assert replacement is not first and replacement.connection_group is second.connection_group
        assert listener.active_ports[("127.0.0.1", 6000)] is replacement
        assert (await replacement.receive(timeout=1)).data == b"rejoined"
        assert events == [(sender, listener), first, second, replacement]
        await second.abort_group()
        assert not listener.active_ports
    finally:
        await listener.stop()
        await sender.close()
