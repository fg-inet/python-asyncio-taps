"""Adapt aioquic path validation and MTU discovery to PyTAPS socket handover."""

from aioquic.quic.configuration import SMALLEST_MAX_DATAGRAM_SIZE
from aioquic.quic.connection import QuicConnectionState
from aioquic.quic.packet import QuicFrameType, QuicPacketType
from aioquic.quic.packet_builder import QuicPacketBuilder, QuicPacketBuilderStop
from aioquic.tls import Epoch


def supports_mtu_discovery(quic):
    # Local socket replacement isn't visible to aioquic. Only opt in if
    # we can also perform the reset it does on remote path promotion.
    return (callable(getattr(quic, "enable_path_mtu_discovery", None))
            and callable(getattr(quic, "_set_max_datagram_size", None)))


def reset_path_mtu(quic):
    """Detach outstanding probes before the first packet on a replacement socket."""
    discovery = quic._loss.path_mtu_discovery
    size = quic._max_datagram_size
    quic._loss.path_mtu_discovery = None
    # Update packetization, congestion control, pacing and queued DATAGRAMs
    # together, just as aioquic does when the remote address changes.
    quic._set_max_datagram_size(SMALLEST_MAX_DATAGRAM_SIZE)
    return discovery, size


def restore_path_mtu(quic, saved):
    discovery, size = saved
    # A probe in flight on the old path may have been resolved while
    # detached. Restart an unfinished search rather than waiting forever.
    quic._loss.path_mtu_discovery = discovery if size > SMALLEST_MAX_DATAGRAM_SIZE else None
    quic._set_max_datagram_size(size)


def take_path_challenges(quic, path):
    """Detach only this path's outstanding challenges for local rebinding."""
    if hasattr(path, "local_challenges"):
        saved = tuple(path.local_challenges)
        path.local_challenges.clear()
    else:
        saved = tuple(key for key, owner in quic._local_challenges.items() if owner is path)
        for key in saved:
            del quic._local_challenges[key]
    return saved


def restore_path_challenges(quic, path, saved):
    take_path_challenges(quic, path)
    if hasattr(path, "local_challenges"):
        path.local_challenges.extend(saved)
    else:
        quic._local_challenges.update((key, path) for key in saved)


def send_standby_responses(quic, transport, now):
    # aioquic's normal writer drains only the active path. A probe alone must
    # not promote a path or move pending STREAM / DATAGRAM frames onto it.
    if not quic._handshake_confirmed or quic._state != QuicConnectionState.CONNECTED:
        return
    for path in quic._network_paths[1:]:
        if path.remote_challenges:
            _respond(quic, path, transport, now)


def _respond(quic, path, transport, now):
    size = SMALLEST_MAX_DATAGRAM_SIZE
    if not path.is_validated:
        size = min(size, 3 * path.bytes_received - path.bytes_sent)
    if size <= 0:
        return
    flight = quic._loss.congestion_window - quic._loss.bytes_in_flight
    if size == SMALLEST_MAX_DATAGRAM_SIZE and flight < size:
        return

    # Keep the primary path's destination CID off the standby path. The
    # ordinary writer remains responsible for transmitting CID retirements.
    if quic._peer_cid.cid and not quic._peer_cid_available:
        return
    cid = quic._peer_cid_available[0] if quic._peer_cid.cid else quic._peer_cid
    builder = QuicPacketBuilder(
        host_cid=quic.host_cid, peer_cid=cid.cid, version=quic._version,
        is_client=False, max_datagram_size=size, packet_number=quic._packet_number,
        quic_logger=quic._quic_logger, spin_bit=quic._spin_bit,
    )
    builder.max_flight_bytes = max(0, flight)
    count = 0
    try:
        builder.start_packet(QuicPacketType.ONE_RTT, quic._cryptos[Epoch.ONE_RTT])
        for challenge in path.remote_challenges:
            quic._write_path_response_frame(builder=builder, challenge=challenge)
            count += 1
    except QuicPacketBuilderStop:
        if not count:
            return
    if size == SMALLEST_MAX_DATAGRAM_SIZE and (padding := builder.remaining_buffer_space):
        builder.start_frame(QuicFrameType.PADDING).push_bytes(bytes(padding - 1))
    (datagram,), (packet,) = builder.flush()
    quic._packet_number = builder.packet_number
    packet.sent_time = now
    if cid is not quic._peer_cid:
        quic._peer_cid_available.pop(0)
        # Don't race the response with a CID retirement sent on the old path.
        packet.delivery_handlers.append((_retire_probe_cid, (quic, cid)))
    quic._loss.on_packet_sent(packet=packet, space=quic._spaces[packet.epoch])
    path.bytes_sent += len(datagram)
    for _ in range(count):
        path.remote_challenges.popleft()
    transport.sendto(datagram, path.addr)


def _retire_probe_cid(delivery, quic, cid):
    # Whether acknowledged or declared lost, PATH_RESPONSE is never retransmitted.
    quic._retire_peer_cid(cid)
