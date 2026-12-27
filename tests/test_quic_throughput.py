import asyncio
from types import SimpleNamespace

import pytest

from pytaps.throughput import AssociationSendRate, stream_acked_bytes
from pytaps.transports import QuicAssociationManager
from pytaps.utility import ConnectionState


def test_out_of_order_stream_offsets_are_counted_on_arrival_not_gap_fill():
    stream = pytest.importorskip("aioquic.quic.stream")
    from pytaps.quic_receive_metrics import new_stream_bytes

    rx = stream.QuicStreamReceiver(0, True)
    for offset, size, expected in [(40, 20, 20), (80, 20, 20), (50, 40, 20), (80, 20, 0), (0, 60, 40), (0, 100, 0)]:
        frame = stream.QuicStreamFrame(offset=offset, data=bytes(size))
        assert new_stream_bytes(rx, frame) == expected
        event = rx.handle_frame(frame)
        if offset == 0 and expected:
            assert len(event.data) == 100  # Only 40 new bytes in this packet.


def test_receive_windows_ignore_bursts_sparse_arrivals_and_previous_paths():
    from pytaps.throughput import SustainedReceiveRate

    meter = SustainedReceiveRate()
    for i in range(10):
        assert meter.observe("A", 50000, i / 5) is None
    rates = [meter.observe("A", 100, 2 + i / 32) for i in range(49)]
    assert [r for r in rates if r is not None] == [25600, 25600]
    for i in range(32):
        assert meter.observe("B", 50, 3.5 + i / 32) is None
    assert meter.observe("B", 50, 4.5) == 12800


def test_only_unique_acked_stream_bytes_count():
    stream = pytest.importorskip("aioquic.quic.stream")
    sender = stream.QuicStreamSender(0, True)
    ack, lost = stream.QuicDeliveryState.ACKED, stream.QuicDeliveryState.LOST
    sender.write(b"x" * 100, end_stream=True)
    sender.get_frame(100)
    sender.on_data_delivery(lost, 0, 100, True)
    sender.get_frame(100)
    assert stream_acked_bytes(sender) == 0
    sender.on_data_delivery(ack, 70, 100, True)
    sender.on_data_delivery(ack, 70, 100, True)
    assert stream_acked_bytes(sender) == 30
    sender.on_data_delivery(ack, 0, 70, False)
    assert stream_acked_bytes(sender) == 100
    assert stream_acked_bytes(object()) is None


def test_overlapping_partial_demand_is_not_a_full_busy_interval():
    meter = AssociationSendRate()
    assert meter.observe("wifi", 0, 0) is None
    for i in range(2):
        meter.enter(i)
        meter.enter(i)
        meter.leave(i + 0.6)
        meter.leave(i + 0.6)
        # Two writers each waiting for 60% of the same interval is still 60%.
        assert meter.observe("wifi", (i + 1) * 1000, i + 1) is None
    meter.enter(2)
    assert meter.observe("wifi", 3000, 3) is None
    assert meter.observe("wifi", 4000, 4) == 8000
    assert meter.observe("cell", 5000, 5) is None
    assert meter.observe("cell", 6000, 6) is None
    assert meter.observe("cell", 7000, 7) == 8000
    meter.leave(7)
    assert meter.observe("cell", 7100, 8) is None


@pytest.mark.asyncio
async def test_rate_and_peer_credit_stalls_are_not_backlogged_time():
    manager = QuicAssociationManager(loop=asyncio.get_running_loop())
    manager.handshake_complete = True
    sender = SimpleNamespace(highest_offset=5)
    stream = SimpleNamespace(sender=sender, max_stream_data_remote=10, is_blocked=False)
    quic = SimpleNamespace(_streams={0: stream}, _remote_max_data=10, _remote_max_data_used=0)
    manager.protocol = SimpleNamespace(_quic=quic)
    tx = SimpleNamespace(stream_id=0, _send_window=SimpleNamespace(byte_limit=1024),
                         connection=SimpleNamespace(state=ConnectionState.ESTABLISHED))
    assert not manager._begin_delivery_wait(tx, 0)
    tx._send_window.byte_limit = None
    stream.is_blocked = True
    assert not manager._begin_delivery_wait(tx, 1)
    stream.is_blocked = False
    sender.highest_offset = stream.max_stream_data_remote
    assert not manager._begin_delivery_wait(tx, 2)
    sender.highest_offset = 5
    quic._remote_max_data_used = quic._remote_max_data
    assert not manager._begin_delivery_wait(tx, 3)
    assert manager._delivery.writers == 0 and manager._delivery.busy == 0
    assert manager._begin_delivery_wait(tx, 4, datagram=True)
    manager._delivery.leave(5)
    assert manager._delivery.busy == 1


def test_datagram_accounting_follows_packet_outcomes_not_queue_admission():
    pytest.importorskip("aioquic")
    from aioquic.quic.packet import QuicPacketType
    from aioquic.quic.packet_builder import QuicDeliveryState
    from pytaps.quic_datagram_metrics import DatagramDelivery

    encoded = []

    def write(builder, data, frame_type):
        if not builder.room:
            return False
        encoded.append(bytes(data))
        return True

    provider = SimpleNamespace(_write_datagram_frame=write, _loss=SimpleNamespace(on_ack_received=lambda **kw: None))
    delivery = DatagramDelivery(provider)
    packet = SimpleNamespace(packet_type=QuicPacketType.ZERO_RTT, packet_number=1, delivery_handlers=[])
    builder = SimpleNamespace(room=True, _packet=packet)
    assert provider._write_datagram_frame(builder, b"early", 0x31)
    assert not packet.delivery_handlers
    packet.packet_type = QuicPacketType.ONE_RTT
    builder.room = False
    assert not provider._write_datagram_frame(builder, b"no room", 0x31)
    assert not packet.delivery_handlers and delivery.packetized_frames == 0

    builder.room = True
    old = delivery.eligible_payload(b"old")
    delivery.new_epoch()
    for data in (old, b"capped", delivery.eligible_payload(b"fresh")):
        assert provider._write_datagram_frame(builder, data, 0x31)
    assert encoded == [b"early", b"old", b"capped", b"fresh"]
    assert delivery.acked_bytes == delivery.eligible_acked_bytes == 0
    for notify, args in packet.delivery_handlers:
        notify(QuicDeliveryState.ACKED, *args)
    packet.delivery_handlers.clear()
    provider._write_datagram_frame(builder, delivery.eligible_payload(b"lost"), 0x31)
    notify, args = packet.delivery_handlers.pop()
    notify(QuicDeliveryState.LOST, *args)
    assert delivery.eligible_acked_bytes == 5
    assert delivery.snapshot() == {
        "packetizedFrames": 4, "packetizedBytes": 18, "ackedFrames": 3,
        "ackedBytes": 14, "declaredLostFrames": 1, "declaredLostBytes": 4,
    }


def test_late_datagram_acks_are_bounded_idempotent_and_epoch_scoped():
    pytest.importorskip("aioquic")
    from aioquic.quic.packet import QuicPacketType
    from aioquic.quic.packet_builder import QuicDeliveryState
    from aioquic.quic.rangeset import RangeSet
    from aioquic.tls import Epoch
    from pytaps.quic_datagram_metrics import DatagramDelivery

    space = object()
    recovery_calls = []
    provider = SimpleNamespace(
        _spaces={Epoch.ONE_RTT: space},
        _loss=SimpleNamespace(on_ack_received=lambda **kw: recovery_calls.append(kw)),
        _write_datagram_frame=lambda *args: True,
    )
    delivery = DatagramDelivery(provider)
    delivery.MAX_RECENT_LOSSES = 4

    def lose(number, *payloads):
        packet = SimpleNamespace(packet_number=number, packet_type=QuicPacketType.ONE_RTT, delivery_handlers=[])
        for data in payloads:
            provider._write_datagram_frame(SimpleNamespace(_packet=packet), data, 0x31)
        for handler, args in packet.delivery_handlers:
            handler(QuicDeliveryState.LOST, *args)

    lose(1, b"x")
    lose(10, delivery.eligible_payload(b"old"))
    delivery.new_epoch()
    lose(15, delivery.eligible_payload(b"fresh"), b"capped")
    lose(12, delivery.eligible_payload(b"lost"))
    assert len(delivery._recent_losses) == 4
    ranges = RangeSet([range(1, 11), range(15, 2**40)])
    provider._loss.on_ack_received(space=object(), ack_rangeset=ranges)
    assert delivery.lost_frames == 5  # same packet numbers, different packet number space
    for _ in range(2):
        provider._loss.on_ack_received(space=space, ack_rangeset=ranges)
        assert delivery.eligible_acked_bytes == 5
        assert delivery.snapshot() == {
            "packetizedFrames": 5, "packetizedBytes": 19, "ackedFrames": 3,
            "ackedBytes": 14, "declaredLostFrames": 2, "declaredLostBytes": 5,
        }
    assert len(recovery_calls) == 3


@pytest.mark.asyncio
async def test_mixed_rate_uses_only_unique_stream_and_eligible_datagram_ack_deltas(monkeypatch):
    manager = QuicAssociationManager(loop=asyncio.get_running_loop())
    path = {"local": ("127.0.0.1", 1), "remote": ("127.0.0.1", 2)}
    manager.current_path = path
    stream = SimpleNamespace(_buffer_start=0, _acked=[], _reset_error_code=None)
    quic = SimpleNamespace(_streams={0: SimpleNamespace(sender=stream)})
    meter = SimpleNamespace(eligible_acked_bytes=0, acked_bytes=9000, lost_bytes=6000, packetized_bytes=40000)
    manager.protocol = SimpleNamespace(_quic=quic, datagram_delivery=meter)
    manager.streams_by_id[0] = SimpleNamespace(can_send=True, raw_closed=False, _send_window=SimpleNamespace(byte_limit=None))
    rates = []

    def observe(local, remote, protocol, *, network_id, send_throughput_bps, source):
        assert (local, remote, protocol) == (path["local"], path["remote"], "quic")
        rates.append(send_throughput_bps)
        return True

    monkeypatch.setattr(manager, "_active_network_path_is_validated", lambda: True)
    monkeypatch.setattr(manager, "_association_context", lambda: SimpleNamespace(record_performance_observation=observe))
    monkeypatch.setattr(manager, "_performance_network_id", lambda: None)
    manager._delivery.enter(0)
    for now in range(3):
        stream._buffer_start = now * 200
        meter.eligible_acked_bytes = now * 300
        meter.lost_bytes += 500
        meter.acked_bytes += 700
        meter.packetized_bytes += 1500
        manager._sample_delivery(quic, now)
    manager._delivery.leave(2)
    assert rates == [8 * (200 + 300)]
    assert manager._delivery_samples_recorded == 1
