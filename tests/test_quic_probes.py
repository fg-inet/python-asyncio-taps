from collections import deque
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


@pytest.mark.parametrize(("received", "sent", "cwnd", "expected"), [
    (1200, 0, 1200, 1200),  # A padded response.
    (80, 200, 1200, 40),    # Remaining amplification allowance, no padding.
    (80, 0, 40, 40),        # An unpadded response still fits the flight budget.
    (80, 240, 1200, 0),     # No amplification credit.
    (1200, 0, 1199, 0),     # Wait for flight space rather than under-padding.
])
def test_standby_probe_budget_and_payload(received, sent, cwnd, expected):
    pytest.importorskip("aioquic")
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import (
        QuicConnection, QuicConnectionId, QuicConnectionState, QuicNetworkPath,
    )
    from aioquic.quic.crypto import CryptoPair
    from aioquic.quic.packet import QuicFrameType
    from aioquic.tls import CipherSuite, Epoch
    from pytaps.quic_probes import send_standby_responses

    quic = QuicConnection(configuration=QuicConfiguration(is_client=True))
    quic.connect(("127.0.0.1", 1), now=0)
    quic._handshake_confirmed = True
    quic._state = QuicConnectionState.CONNECTED
    crypto = CryptoPair()
    for side in (crypto.send, crypto.recv):
        side.setup(cipher_suite=CipherSuite.AES_128_GCM_SHA256, secret=bytes(32), version=1)
    quic._cryptos[Epoch.ONE_RTT] = crypto
    cid = QuicConnectionId(cid=b"standby!", sequence_number=1)
    quic._peer_cid_available.append(cid)
    quic._loss = Mock(congestion_window=cwnd, bytes_in_flight=0)
    standby = QuicNetworkPath(("127.0.0.1", 2))
    standby.remote_challenges.append(b"12345678")
    standby.bytes_received, standby.bytes_sent = received, sent
    active = quic._network_paths[0]
    quic._network_paths.append(standby)
    quic._remote_max_datagram_frame_size = 1200
    quic.send_datagram_frame(b"only on active path")
    transport = Mock()

    send_standby_responses(quic, transport, now=1)
    assert quic._network_paths == [active, standby]
    assert list(quic._datagrams_pending) == [b"only on active path"]
    if not expected:
        transport.sendto.assert_not_called()
        assert list(standby.remote_challenges) == [b"12345678"]
        assert standby.bytes_sent == sent and quic._packet_number == 0
        return

    packet, addr = transport.sendto.call_args.args
    assert addr == standby.addr
    assert len(packet) <= expected
    if expected == 1200:
        assert len(packet) == 1200
    assert standby.bytes_sent == sent + len(packet)
    header, plain, number = crypto.decrypt_packet(packet, 1 + len(cid.cid), 0)
    assert header[1:1 + len(cid.cid)] == cid.cid
    assert plain[:9] == bytes([QuicFrameType.PATH_RESPONSE]) + b"12345678"
    assert not any(plain[9:])  # Only PADDING may accompany the response.
    assert number == 0 and quic._packet_number == 1
    quic._loss.on_packet_sent.assert_called_once()
    tracked = quic._loss.on_packet_sent.call_args.kwargs["packet"]
    assert tracked.sent_bytes == len(packet)
    assert cid not in quic._peer_cid_available and not quic._retire_connection_ids
    for callback, args in tracked.delivery_handlers:
        callback(None, *args)
    assert quic._retire_connection_ids == [cid.sequence_number]
    assert not standby.remote_challenges
    send_standby_responses(quic, transport, now=2)
    transport.sendto.assert_called_once()


@pytest.mark.parametrize("per_path", [False, True])
def test_rollback_restores_only_previous_challenges_on_the_rebound_path(per_path):
    pytest.importorskip("aioquic")
    from pytaps.quic_probes import restore_path_challenges, take_path_challenges

    path, other, quic = SimpleNamespace(), SimpleNamespace(), SimpleNamespace()
    if per_path:
        path.local_challenges = deque([b"old"], maxlen=5)
        other.local_challenges = deque([b"other"], maxlen=5)
    else:
        quic._local_challenges = {b"old": path, b"other": other}
    old = take_path_challenges(quic, path)
    assert old == (b"old",)
    if per_path:
        path.local_challenges.append(b"candidate")
        other.local_challenges.append(b"later")
    else:
        quic._local_challenges.update({b"candidate": path, b"later": other})
    restore_path_challenges(quic, path, old)
    assert take_path_challenges(quic, path) == (b"old",)
    assert take_path_challenges(quic, other) == (b"other", b"later")
