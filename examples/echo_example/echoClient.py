import asyncio
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytaps as taps  # noqa: E402

color = "yellow"


def endpoint_address(endpoint):
    address = endpoint.address
    if isinstance(address, list):
        return address[0] if address else None
    return address


class TestClient():
    def __init__(self):
        self.connection = None
        self.preconnection = None
        self.loop = None

    async def handle_received_partial(self, data, context, end_of_message,
                                      connection):
        taps.print_time(
            "Received partial message "
            + str(data)
            + " (end_of_message="
            + str(context.end_of_message)
            + ").",
            color,
        )
        # self.loop.stop()

    async def handle_received(self, data, context, connection):
        taps.print_time(
            "Received message "
            + str(data)
            + " from "
            + str(context.remote_address)
            + ".",
            color,
        )
        # self.loop.stop()

    async def handle_sent(self, message_ref, connection):
        taps.print_time("Sent cb received, message " + str(message_ref) +
                        " has been sent.", color)
        await self.connection.receive(min_incomplete_length=1)

    async def handle_send_error(self, msg, connection):
        taps.print_time("SendError cb received.", color)
        print("Error sending message")

    async def handle_initiate_error(self, connection):
        taps.print_time("InitiateError cb received.", color)
        print("Error init")
        self.loop.stop()

    async def handle_closed(self, connection):
        taps.print_time("Connection closed, stopping event loop.", color)
        # self.loop.stop()

    async def handle_ready(self, connection):
        taps.print_time("Ready cb received from connection to " +
                        str(endpoint_address(connection.remote_endpoint)) + ":" +
                        str(connection.remote_endpoint.port) +
                        " (hostname: " +
                        str(connection.remote_endpoint.host_name) +
                        ")", color)

        # Set connection callbacks
        self.connection.on_sent(self.handle_sent)
        self.connection.on_send_error(self.handle_send_error)
        self.connection.on_closed(self.handle_closed)
        self.connection.on_received_partial(self.handle_received_partial)
        self.connection.on_received(self.handle_received)
        taps.print_time("Connection cbs set.", color)

        # Send messages
        async def send_message(data):
            send_context = None
            if self.connection.protocol == "udp":
                send_context = self.connection.new_message_context(
                    safelyReplayable=True,
                    final=False,
                )
            await self.connection.send(data, send_context)

        await send_message("Hello\n")
        await send_message("There")
        await send_message("Friend")
        await send_message("How")
        await send_message("Are")
        await send_message("You\n")
        await send_message("Today?\n")
        await send_message("343536")
        taps.print_time("send called.", color)

    async def main(self, args):
        self.loop = asyncio.get_running_loop()

        # Create endpoint objects
        ep = taps.RemoteEndpoint()
        if args.remote_address:
            ep.with_address(args.remote_address)
        elif args.remote_host:
            ep.with_hostname(args.remote_host)
        if args.remote_port:
            ep.with_port(args.remote_port)
        lp = None
        sp = taps.SecurityParameters.disabled()
        if args.interface or args.local_address or args.local_port:
            lp = taps.LocalEndpoint()
            if args.interface:
                lp.with_interface(args.interface)
            if args.local_address:
                lp.with_address(args.local_address)
            if args.local_port:
                lp.with_port(args.local_port)

        taps.print_time("Created endpoint objects.", color)

        if args.secure or args.trust_ca or args.local_identity:
            # Use TLS
            sp = taps.SecurityParameters()
            if args.trust_ca:
                sp.add_trust_ca(args.trust_ca)
            if args.local_identity:
                sp.add_identity(args.local_identity)
            taps.print_time("Created SecurityParameters.", color)

        # Create transportProperties Object and set properties
        # Does nothing yet
        if args.reliable in ["yes", "true"]:
            tp = taps.TransportProperties().reliable_inorder_stream()
        else:
            tp = taps.TransportProperties().unreliable_datagram()
            if args.allow_unchecked_udp:
                tp.allow_unchecked_receive()

        # Create the preconnection object with the two prev created EPs
        self.preconnection = taps.Preconnection(
            remote_endpoints=[ep],
            local_endpoints=[lp] if lp is not None else [],
            transport_properties=tp,
            security_parameters=sp,
        )
        # Set callbacks
        self.preconnection.on_initiate_error(self.handle_initiate_error)
        self.preconnection.on_ready(self.handle_ready)
        taps.print_time("Created preconnection object and set cbs.", color)
        # Initiate the connection
        self.connection = await self.preconnection.initiate()
        # msgref = await self.connection.send_message("Hello\n")
        taps.print_time("Called initiate, connection object created.", color)


if __name__ == "__main__":
    # Parse arguments
    ap = argparse.ArgumentParser(description='pytaps test client.')
    ap.add_argument("--allow-unchecked-udp", action="store_true",
                    help="permit receiving IPv4 UDP datagrams without a checksum")
    ap.add_argument('--remote-host', '--host', nargs='?', default="localhost")
    ap.add_argument('--remote-address')
    ap.add_argument('--remote-port', '--port', type=int, default=6666)
    ap.add_argument('--interface', '-i', default=None)
    ap.add_argument('--local-address', default=None)
    ap.add_argument('--local-port', '-l', type=int, default=None)
    ap.add_argument('--local-identity', type=str, default=None)
    ap.add_argument('--trust-ca', type=str, default=None)
    ap.add_argument('--secure', '-s', nargs='?', const=True,
                    type=bool, default=False)
    ap.add_argument('--reliable', '-r', type=str, default="yes")
    args = ap.parse_args()
    print(args)
    # Start testclient
    client = TestClient()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    client.loop = loop
    loop.create_task(client.main(args))
    loop.run_forever()
