"""Receiver-side shares for competing STREAM and DATAGRAM traffic."""
import asyncio
import hashlib
import logging
import os
from contextlib import AsyncExitStack
from types import SimpleNamespace

import pytest

import pytaps as taps
from pytaps.connection_group import ConnectionGroup
from test_group_bandwidth import FifoLink, KEYS, LOCAL, Receiver, quic_sink


class MixedReceiver(Receiver):
    def __init__(self):
        super().__init__(0)
        self.ids = []

    def record(self, member, data):
        super().record(member, data)
        if member:
            self.ids.append(int.from_bytes(data[:4], "big"))


def test_tiny_datagrams_and_intermittent_sibling():
    """Changing credit on one stream must not reset the other two members."""
    pytest.importorskip("aioquic")
    from aioquic.quic.packet import QuicPacketType
    from aioquic.quic.packet_builder import QuicPacketBuilderStop
    from aioquic.quic.stream import QuicStream
    from pytaps.quic_scheduler import MixedScheduler

    group = ConnectionGroup()

    def member(priority):
        conn = SimpleNamespace(connection_group=group, transport_properties={"connPriority": priority})
        return SimpleNamespace(connection=conn, raw_closed=False)

    def write_stream(builder, space, stream, max_offset):
        before = stream.sender.highest_offset
        stream.sender.get_frame(1200, max_offset)
        return stream.sender.highest_offset - before

    streams = {sid: QuicStream(stream_id=sid, max_stream_data_remote=10000) for sid in (0, 4)}
    for stream in streams.values():
        stream.sender.write(bytes(10000))
    association = SimpleNamespace(handshake_complete=True, datagram_transport=member(0),
                                  streams_by_id={0: member(100), 4: member(0)})
    provider = SimpleNamespace(_streams=streams, _remote_max_data=10000, _remote_max_data_used=0,
                               _datagrams_pending=[b"x"], _write_stream_frame=write_stream,
                               _write_datagram_frame=lambda *args: True)
    MixedScheduler(provider, association)
    builder = SimpleNamespace(_packet=SimpleNamespace(packet_type=QuicPacketType.ONE_RTT))
    packets = 0
    for turn in range(500):
        streams[4].is_blocked = turn % 2 == 0
        try:
            while provider._write_datagram_frame(builder, b"x", 0x31):
                packets += 1
                assert packets <= 10000, "stream starved"
        except QuicPacketBuilderStop:
            pass
        for stream in streams.values():
            if not stream.is_blocked:
                provider._write_stream_frame(builder, None, stream, stream.max_stream_data_remote)
        if packets >= 1200:
            break
    assert packets >= 1200
    assert abs(streams[0].sender.highest_offset * 101 - packets) <= 101
    assert streams[4].sender.highest_offset > 0


async def mixed_pair(stack, receiver, bps, port, loss):
    server, address = await quic_sink(receiver, datagrams=True, port=port)
    stack.callback(server.close)
    if not port:
        proxy, link = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: FifoLink(address, bps / 8), local_addr=LOCAL,
        )
        stack.callback(link.close)
        link.drop_every = 97 if loss else 0
        port = proxy.get_extra_info("sockname")[1]
    remote = taps.RemoteEndpoint().with_address(LOCAL[0]).with_port(port).with_protocol("quic")
    security = taps.SecurityParameters()
    security.add_trust_ca(str(KEYS / "MyRootCA.pem"))
    security.with_server_name("localhost")
    security.set_alpn_protocols(["group-load"])
    stream = await taps.Preconnection(remote_endpoint=remote, security_parameters=security).initiate(timeout=5)
    stack.push_async_callback(stream.quic_association.abort_association, "test cleanup")
    channel = await stream.clone(connection_properties={"_pytaps.quicTransportMode": "Datagram"})
    assert stream.quic_association is channel.quic_association
    return stream, channel


@pytest.mark.asyncio
@pytest.mark.parametrize(("bps", "index"), [(4_000_000, 0), (12_000_000, 1)])
@pytest.mark.parametrize("loss", [False, True], ids=["clear", "loss"])
async def test_mixed_quic_scheduler(bps, index, loss, caplog):
    caplog.set_level(logging.WARNING, logger="pytaps.transports")
    ports = os.getenv("PYTAPS_QUIC_SCHEDULER_PORTS")
    port = int(ports.split(",")[index]) if ports else 0
    receiver = MixedReceiver()
    packets = []
    digest = hashlib.sha256()
    stream_bytes = 0
    running = True

    async def feed(conn, datagram):
        nonlocal stream_bytes
        slots = asyncio.Semaphore(8)

        async def admitted(ref, connection):
            slots.release()

        conn.on_sent(admitted)
        while running:
            await slots.acquire()
            if datagram:
                seq = len(packets)
                data = seq.to_bytes(4, "big") + bytes(680 + seq % 357)
                packets.append(len(data))
            else:
                data = stream_bytes.to_bytes(8, "big") + bytes(16384 - 8)
                stream_bytes += len(data)
                digest.update(data)
            await conn.send(data)

    async with AsyncExitStack() as stack, asyncio.timeout(45):
        stream, channel = await mixed_pair(stack, receiver, bps, port, loss)
        protocol = stream.quic_association.protocol
        delivery = protocol.datagram_delivery
        # Withhold the provider's stream credit while both writers are
        # backlogged. DATAGRAMs do not depend on MAX_STREAM_DATA.
        wire_stream = protocol._quic._streams[stream.transports[0].stream_id]
        credit = wire_stream.max_stream_data_remote
        wire_stream.max_stream_data_remote = 0
        tasks = [asyncio.create_task(feed(stream, False)), asyncio.create_task(feed(channel, True))]
        shares = []
        try:
            while receiver.totals[1] < 64 * 1024:
                await asyncio.sleep(0.01)
            assert receiver.totals[0] == 0 and wire_stream.sender._buffer_stop > 0
            wire_stream.max_stream_data_remote = credit
            protocol.transmit()
            for scheduler, priorities, target in [
                ("Fair Capacity", (0, 1), 1 / 2),
                ("Fair Capacity", (1, 0), 1 / 2),
                ("Weighted Fair Queueing", (0, 1), 2 / 3),
                ("Weighted Fair Queueing", (1, 0), 1 / 3),
                ("Weighted Fair Queueing", (0, 9), 10 / 11),
                ("Weighted Fair Queueing", (9, 0), 1 / 11),
            ]:
                stream.set_property("connScheduler", scheduler)
                for conn, priority in zip((stream, channel), priorities):
                    conn.set_property("connPriority", priority)
                # Exclude in-flight packets from the previous policy. Neither
                # producer is stopped or drained during a live reversal.
                unit = bps // 48
                start = sum(receiver.totals) + 2 * unit
                stop = start + 3 * unit
                while sum(receiver.totals) < stop:
                    await asyncio.sleep(0.01)
                counts, duration = receiver.window(start, stop)
                share = counts[0] / sum(counts)
                shares.append(round(share, 3))
                assert duration >= 0.35
                tolerance = 0.045 if 9 in priorities else 0.065
                assert share == pytest.approx(target, abs=tolerance), (scheduler, priorities, counts)
                for offset in range(start, stop, unit):
                    progress, _ = receiver.window(offset, offset + unit)
                    assert min(progress) > unit * min(target, 1 - target) / 4, (scheduler, priorities, progress)
            running = False
            await asyncio.gather(*tasks)
            while (delivery.acked_frames + delivery.lost_frames < len(packets)
                   or receiver.totals[0] < stream_bytes):
                await protocol.ping()
                await asyncio.sleep(0.025)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        assert receiver.totals[0] == stream_bytes
        assert receiver.digests[0].digest() == digest.digest()
        assert len(set(receiver.ids)) == len(receiver.ids)
        assert receiver.totals[1] == sum(packets[i] for i in receiver.ids) == delivery.acked_bytes
        missing = len(packets) - len(receiver.ids)
        assert missing == delivery.lost_frames
        assert (missing > 0) if loss else (missing == 0)
        print(f"Mixed QUIC: link={bps}, loss={loss}, stream share fair/reversed/2:1/1:2/10:1/1:10={shares}, "
              f"missing DATAGRAMs={missing}/{len(packets)}")
        # The lower priority stream gets all available capacity when the
        # channel is idle, even though its group priority is unchanged.
        await stream.send(bytes(128 * 1024))
        while receiver.totals[0] < stream_bytes + 128 * 1024:
            await asyncio.sleep(0.01)
        assert receiver.totals[1] == delivery.acked_bytes
        await stream.close_group()
