"""RFC 9622 sections 6.2.8 and 8.1.1: checksum policy precedes UDP delivery."""
import asyncio
import socket
import sys
from contextlib import AsyncExitStack

import pytest

import pytaps as taps
from pytaps import udp


def properties():
    return taps.TransportProperties().unreliable_datagram()


def template(host, port, props, *, listener):
    endpoint = (taps.LocalEndpoint() if listener else taps.RemoteEndpoint())
    endpoint.with_address(host).with_port(port).with_protocol("udp")
    return taps.Preconnection(
        **{"local_endpoint" if listener else "remote_endpoint": endpoint},
        transport_properties=props, security_parameters=taps.SecurityParameters.disabled(),
    )


def omit_checksum(peer, enabled):
    if sys.platform == "linux" and socket.SOL_SOCKET == 1:
        level, opt = socket.SOL_SOCKET, getattr(socket, "SO_NO_CHECK", 11)
    elif sys.platform == "darwin":
        level, opt = socket.IPPROTO_UDP, getattr(socket, "UDP_NOCKSUM", 1)
    else:
        pytest.skip("no known unprivileged IPv4 UDP checksum sender option")
    peer.setsockopt(level, opt, int(enabled))
    assert bool(peer.getsockopt(level, opt)) is enabled


@pytest.mark.asyncio
@pytest.mark.parametrize("listener", [False, True], ids=["initiator", "listener"])
@pytest.mark.parametrize("policy", ["strict", "positive-minimum", "unchecked-permitted"])
async def test_ipv4_checksum_delivery(listener, policy):
    async with AsyncExitStack() as stack:
        peer = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        peer.bind(("127.0.0.1", 0))
        props = properties()
        relaxed = policy == "unchecked-permitted"
        if relaxed:
            props.allow_unchecked_receive()
        elif policy == "positive-minimum":
            props.ignore("fullChecksumRecv").set_property("recvChecksumLen", 1)
        pre = template("127.0.0.1", 0 if listener else peer.getsockname()[1], props, listener=listener)
        open_endpoint = pre.listen if listener else pre.initiate
        if not relaxed and sys.platform != "linux":
            with pytest.raises(OSError, match="receive checksum coverage"):
                await open_endpoint(timeout=2)
            return
        obj = await open_endpoint(timeout=2)
        if listener:
            stack.push_async_callback(obj.stop)
            destination = ("127.0.0.1", obj.local_endpoint.port)
        else:
            stack.callback(obj.abort)
            destination = ("127.0.0.1", obj.local_endpoint.port)
        omit_checksum(peer, True)
        peer.sendto(b"unchecked-first", destination)
        if not relaxed:
            with pytest.raises(asyncio.TimeoutError):
                if listener:
                    await obj.accept(timeout=0.08)
                else:
                    await obj.receive(timeout=0.08)
        omit_checksum(peer, False)
        peer.sendto(b"checked", destination)
        conn = await obj.accept(timeout=2) if listener else obj
        if listener:
            stack.callback(conn.abort)
        assert conn.get_property("fullChecksumRecv") is (not relaxed)
        if relaxed:
            assert (await conn.receive(timeout=2)).data == b"unchecked-first"
            with pytest.raises(NotImplementedError, match="checksum coverage"):
                conn.set_property("recvChecksumLen", 1)
            assert conn.get_property("recvChecksumLen") == 0
        assert (await conn.receive(timeout=2)).data == b"checked"
        omit_checksum(peer, True)
        peer.sendto(b"unchecked-next", destination)
        omit_checksum(peer, False)
        peer.sendto(b"checked-next", destination)
        if relaxed:
            assert (await conn.receive(timeout=2)).data == b"unchecked-next"
        assert (await conn.receive(timeout=2)).data == b"checked-next"


@pytest.mark.asyncio
async def test_ipv6_wildcard_listener_never_accepts_mapped_ipv4_as_checked():
    async with AsyncExitStack() as stack:
        listener = await template("::", 0, properties(), listener=True).listen(timeout=2)
        stack.push_async_callback(listener.stop)
        port = listener.local_endpoint.port
        v4 = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        v4.sendto(b"not-native-v6", ("127.0.0.1", port))
        v6 = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
        v6.sendto(b"native", ("::1", port))
        conn = await listener.accept(timeout=2)
        stack.callback(conn.abort)
        assert conn.remote_endpoint.address == "::1"
        assert conn.get_property("fullChecksumRecv") is True
        assert (await conn.receive(timeout=2)).data == b"native"


@pytest.mark.asyncio
async def test_unchecked_socket_cannot_join_group_requiring_full_coverage():
    async with AsyncExitStack() as stack:
        strict = await template("::1", 9, properties(), listener=False).initiate(timeout=2)
        stack.callback(strict.abort)
        relaxed = await template("127.0.0.1", 9, properties().allow_unchecked_receive(),
                                 listener=False).initiate(timeout=2)
        stack.callback(relaxed.abort)
        original = relaxed.connection_group
        with pytest.raises(NotImplementedError, match="checksum coverage"):
            strict.connection_group.add_connection(relaxed)
        assert relaxed.connection_group is original
        assert relaxed.get_property("recvChecksumLen") == 0


@pytest.mark.parametrize("host", ["192.0.2.1", "::ffff:192.0.2.1"])
def test_mapped_and_native_ipv4_require_both_opt_outs(host):
    for props in (properties(), properties().set_property("recvChecksumLen", 0),
                  properties().ignore("fullChecksumRecv").set_property("recvChecksumLen", 1)):
        if sys.platform == "linux":
            assert udp.checksum_mode(host, props) == "kernel-filter"
        else:
            with pytest.raises(OSError, match="checksum coverage"):
                udp.checksum_mode(host, props)
        with pytest.raises(OSError, match="checksum coverage"):
            udp.checksum_mode(host, props, native_multicast=True, listener=True)
    assert udp.checksum_mode(host, properties().allow_unchecked_receive()) == "unchecked-permitted"


@pytest.mark.asyncio
async def test_filter_install_failure_never_binds_or_registers_a_receiver(monkeypatch):
    def unavailable(sock):
        assert sock.getsockname()[1] == 0
        raise PermissionError("filter denied")

    monkeypatch.setattr(udp, "_require_udp_checksum", unavailable)
    with pytest.raises(PermissionError, match="filter denied"):
        await udp.open_udp_endpoint(asyncio.get_running_loop(), lambda: pytest.fail("registered a reader"),
                                    "kernel-filter", local_addr=("127.0.0.1", 0))
