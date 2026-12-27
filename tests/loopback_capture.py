"""Packet capture for one loopback test receiver, required in the wire job."""
import asyncio
import os
import shutil
import socket
import struct
import sys
from contextlib import asynccontextmanager
from typing import NamedTuple

import pytest


@asynccontextmanager
async def capture_loopback(protocol, port, *options, host="127.0.0.1", bidirectional=False):
    required = os.environ.get(f"PYTAPS_REQUIRE_{protocol.upper()}_CAPTURE") == "1"
    tcpdump = shutil.which("tcpdump")
    if not tcpdump or sys.platform not in {"linux", "darwin"}:
        if required:
            pytest.fail("required loopback capture is unavailable")
        pytest.skip("wire check requires tcpdump on Linux or macOS")
    family = "ip6" if ":" in host else "ip"
    direction = "" if bidirectional else "dst "
    packet_filter = f"{family} and {protocol} and {direction}host {host} and {direction}port {port}"
    if family == "ip6" and bidirectional and protocol in {"udp", "tcp"}:
        # A port filter alone misses the first IPv6 fragment. Include it
        # explicitly so a fragmented send cannot escape the header assertions.
        next_header = socket.IPPROTO_TCP if protocol == "tcp" else socket.IPPROTO_UDP
        packet_filter += (f" or (ip6 and host {host} and ip6[6] == 44 and ip6[40] == {next_header}"
                          f" and ip6[42:2] & 0xfff8 == 0 and (ip6[48:2] == {port} or ip6[50:2] == {port}))")
    command = [tcpdump]
    if sys.platform == "darwin" and required and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted":
        # Only the capture process needs access to BPF on the disposable VM.
        command = ["sudo", "-n", "/usr/sbin/tcpdump"]
    capture = await asyncio.create_subprocess_exec(
        *command, "-p", "-i", "lo0" if sys.platform == "darwin" else "lo",
        "-nn", "-l", *options, packet_filter,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "LC_ALL": "C"},
    )
    try:
        while True:
            line = await asyncio.wait_for(capture.stderr.readline(), 5)
            if b"listening on" in line:
                break
            if any(reason in line.lower() for reason in (b"permission", b"operation not permitted")):
                if required:
                    pytest.fail(line.decode().strip())
                pytest.skip(f"capture permission unavailable: {line.decode().strip()}")
            assert line, "tcpdump exited before capture started"
        yield capture
    finally:
        if capture.returncode is None:
            try:
                capture.terminate()
            except ProcessLookupError:
                pass
        await capture.wait()


class TcpSegment(NamedTuple):
    source: int
    destination: int
    traffic_class: int
    ip_size: int
    payload_size: int
    ipv4_flags_offset: int | None
    fin: bool


async def ip_packets(reader, version, protocol, *, snaplen=128):
    """Decode tcpdump's native-endian pcap on Darwin lo0 or Linux lo."""
    magic, link = struct.unpack("=I16xI", await reader.readexactly(24))
    assert magic in (0xA1B2C3D4, 0xA1B23C4D)
    assert link in (0, 1), f"unexpected loopback pcap link type {link}"
    header = 4 if link == 0 else 14  # DLT_NULL or Ethernet
    while True:
        size, = struct.unpack("=8xI4x", await reader.readexactly(16))
        assert 0 < size <= snaplen
        ip = (await reader.readexactly(size))[header:]
        assert ip[0] >> 4 == version
        if version == 4:
            assert ip[9] == protocol
            total, flags = struct.unpack_from("!H2xH", ip, 2)
            offset = (ip[0] & 15) * 4
            traffic_class = ip[1]
        else:
            assert ip[6] == protocol, "IPv6 fragment or unexpected extension header"
            offset = 40
            total = offset + int.from_bytes(ip[4:6], "big")
            flags = None
            traffic_class = ((ip[0] & 15) << 4) | (ip[1] >> 4)
        yield ip, offset, total, traffic_class, flags


async def tcp_segments(reader, version):
    async for ip, offset, total, traffic_class, flags in ip_packets(reader, version, socket.IPPROTO_TCP):
        src, dst = struct.unpack_from("!HH", ip, offset)
        payload = total - offset - (ip[offset + 12] >> 4) * 4
        assert payload >= 0
        yield TcpSegment(src, dst, traffic_class, total, payload, flags, bool(ip[offset + 13] & 1))
