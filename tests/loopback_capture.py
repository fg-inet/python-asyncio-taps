"""Packet capture for one loopback test receiver, required in the wire job."""
import asyncio
import os
import shutil
import socket
import sys
from contextlib import asynccontextmanager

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
    capture = await asyncio.create_subprocess_exec(
        tcpdump, "-p", "-i", "lo0" if sys.platform == "darwin" else "lo",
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
