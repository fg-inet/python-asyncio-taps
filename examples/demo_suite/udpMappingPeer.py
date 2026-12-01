"""One-shot IPv4 peer for udpMappingCheck; stdin/stdout are the signaling channel."""
import json
import select
import socket
import struct
import sys
import time
from contextlib import ExitStack


def discover(sock, token, deadline):
    cookie = 0x2112A442
    while time.monotonic() < deadline:
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        request, source = sock.recvfrom(1024)
        # The demo puts the one-use USERNAME first in its Binding request.
        if (len(request) >= 24 and request[:2] == b"\x00\x01"
                and request[4:8] == struct.pack("!I", cookie)
                and request[20:24] == struct.pack("!HH", 6, len(token))
                and request[24:24 + len(token)] == token):
            ip = int.from_bytes(socket.inet_aton(source[0]), "big")
            attr = struct.pack("!HHBBHI", 0x20, 8, 0, 1, source[1] ^ (cookie >> 16), ip ^ cookie)
            sock.sendto(struct.pack("!HHI", 0x101, len(attr), cookie) + request[8:20] + attr, source)
            return source
    raise TimeoutError("no matching discovery request")


def run(port, token, role):
    deadline = time.monotonic() + 20
    with ExitStack() as resources:
        sock = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sock.bind(("0.0.0.0", port))
        app = sock
        if role == "separate-port":
            app = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            app.bind(("0.0.0.0", 0))
        print(json.dumps({"port": sock.getsockname()[1], "peerPort": app.getsockname()[1]}), flush=True)
        source = None if role == "application" else discover(sock, token, deadline)
        if role == "discovery":
            print(json.dumps(source), flush=True)
            return
        if not select.select([sys.stdin], [], [], max(0, deadline - time.monotonic()))[0]:
            raise TimeoutError("no signaled address")
        advertised = tuple(json.loads(sys.stdin.readline()))
        if source is not None and advertised != source:
            raise ValueError("signaled endpoint differs from STUN source")
        # In split mode the SSH controller checks the discovery host's report
        # before sending us any destination. Never take a target from UDP.
        app.connect(advertised)
        app.settimeout(max(0.001, deadline - time.monotonic()))
        app.send(b"peer:" + token)
        if app.recv(1024) != b"reply:" + token:
            raise ValueError("missing application reply from advertised source")
        print("verified", flush=True)


if __name__ == "__main__":
    run(int(sys.argv[1]), sys.argv[2].encode("ascii"), sys.argv[3])
