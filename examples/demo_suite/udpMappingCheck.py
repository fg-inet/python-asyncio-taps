"""Verify STUN binding continuity with temporary peers on SSH-accessible hosts."""
import argparse
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
from ipaddress import IPv4Address
import json
import logging
from pathlib import Path
import secrets
import shlex

import pytaps as taps


async def _start_peer(ssh_destination, port, token, role):
    source = Path(__file__).with_name("udpMappingPeer.py").read_text(encoding="ascii")
    command = ["python3", "-u", "-c", source, str(port), token, role]
    return await asyncio.create_subprocess_exec(
        "ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=5", "--", ssh_destination,
        shlex.join(command),
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
    )


@asynccontextmanager
async def _peer(ssh_destination, port, token, role):
    peer = await _start_peer(ssh_destination, port, token, role)
    try:
        ready = await asyncio.wait_for(peer.stdout.readline(), 8)
        if not ready:
            raise RuntimeError("SSH peer could not bind the UDP port (see stderr)")
        yield peer, json.loads(ready)
    finally:
        peer.stdin.close()
        try:
            await asyncio.wait_for(peer.wait(), 1)
        except TimeoutError:
            peer.kill()
            await peer.wait()


async def check(ssh_destination, address, port, *, separate_peer_port=False,
                application_peer=None, allow_unchecked_udp=False):
    token = secrets.token_hex(16)
    async with AsyncExitStack() as stack:
        role = "discovery" if application_peer else ("separate-port" if separate_peer_port else "combined")
        discovery, ports = await stack.enter_async_context(_peer(ssh_destination, port, token, role))
        if application_peer:
            peer_ssh, peer_address, peer_port = application_peer
            peer, peer_ports = await stack.enter_async_context(_peer(peer_ssh, peer_port, token, "application"))
        else:
            peer, peer_address, peer_ports = discovery, address, ports
        peer_port = peer_ports["peerPort"]
        properties = taps.TransportProperties().unreliable_datagram()
        if allow_unchecked_udp:
            properties.allow_unchecked_receive()
        pre = taps.Preconnection(
            local_endpoint=taps.LocalEndpoint().with_stun_server(address, ports["port"], (token, None)),
            transport_properties=properties,
            security_parameters=taps.SecurityParameters.disabled(),
        )
        stack.callback(pre.release_resolved_bindings)
        candidates, _ = await pre.resolve()
        if not candidates:
            raise RuntimeError("No STUN candidate; check local IPv4 UDP checksum support and UDP reachability")
        candidate, = candidates
        advertised = (candidate.address, candidate.port)
        if application_peer:
            observed = json.loads(await asyncio.wait_for(discovery.stdout.readline(), 5))
            if tuple(observed) != advertised:
                raise ValueError("signaled endpoint differs from discovery host's observation")
        peer.stdin.write(json.dumps(advertised).encode("ascii") + b"\n")
        await peer.stdin.drain()
        pre.add_remote_endpoint(taps.RemoteEndpoint().with_address(peer_address).with_port(peer_port).with_protocol("udp"))
        connection = await pre.rendezvous(timeout=5)
        stack.push_async_callback(connection.close)
        remote = connection.remote_endpoint
        if (remote.address, remote.port) != (peer_address, peer_port):
            raise ValueError("first application datagram did not come from the configured peer")
        message = await connection.receive(timeout=5)
        if message.data != b"peer:" + token.encode("ascii"):
            raise ValueError("incorrect first application payload")
        await connection.send(b"reply:" + token.encode("ascii"))
        if await asyncio.wait_for(peer.stdout.readline(), 5) != b"verified\n":
            raise RuntimeError("peer did not verify reply from the signaled endpoint")
        local = (connection.local_endpoint.address, connection.local_endpoint.port)
        print(f"PASS: two-way UDP; bound {local[0]}:{local[1]}, observed {advertised[0]}:{advertised[1]}; "
              f"STUN {address}:{ports['port']}, application {peer_address}:{peer_port}; "
              f"translation observed: {'yes' if local != advertised else 'no'}")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", required=True, help="SSH destination with a known host key")
    parser.add_argument("--address", required=True, type=IPv4Address, help="public IPv4 address of that host")
    parser.add_argument("--port", type=int, required=True, help="unused, already-open UDP port")
    parser.add_argument("--separate-peer-port", action="store_true",
                        help="send application data from a different UDP source port on the same host")
    parser.add_argument("--peer-ssh", help="second SSH destination for the application peer")
    parser.add_argument("--peer-address", type=IPv4Address, help="second host's distinct public IPv4 address")
    parser.add_argument("--peer-port", type=int, help="unused, already-open application UDP port on that host")
    parser.add_argument("--verbose", action="store_true", help="show transport logs")
    parser.add_argument("--allow-unchecked-udp", action="store_true",
                        help="permit receiving IPv4 UDP datagrams without a checksum")
    args = parser.parse_args(argv)
    values = (args.peer_ssh, args.peer_address, args.peer_port)
    if any(value is not None for value in values):
        if None in values or args.separate_peer_port:
            parser.error("specify all three --peer-* options, without --separate-peer-port")
        if args.peer_address == args.address:
            parser.error("distinct-host mode requires different IPv4 addresses")
    if any(not 1 <= p <= 65535 for p in (args.port, args.peer_port) if p is not None):
        parser.error("UDP ports must be between 1 and 65535")
    return args


if __name__ == "__main__":
    args = parse_args()
    if not args.verbose:
        logging.disable(logging.INFO)
    app = (args.peer_ssh, str(args.peer_address), args.peer_port) if args.peer_ssh else None
    asyncio.run(check(args.ssh, str(args.address), args.port, separate_peer_port=args.separate_peer_port,
                      application_peer=app,
                      allow_unchecked_udp=args.allow_unchecked_udp))
