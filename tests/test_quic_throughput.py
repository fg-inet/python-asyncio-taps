import asyncio
from types import SimpleNamespace

import pytest

from pytaps.throughput import AssociationSendRate, stream_acked_bytes
from pytaps.transports import QuicAssociationManager
from pytaps.utility import ConnectionState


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
