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

        # Send message
        """
        msgref = await self.connection.send_message("Hello\n")
        msgref = await self.connection.send_message("There")
        msgref = await self.connection.send_message("Friend")
        msgref = await self.connection.send_message("How")
        msgref = await self.connection.send_message("Are")
        msgref = await self.connection.send_message("Youuuuu\n")
        msgref = await self.connection.send_message("Today?\n")
        msgref = await self.connection.send_message("343536")"""

        await self.connection.send("Hello\n")
        taps.print_time("send called.", color)

    async def main(self, args):
        self.loop = asyncio.get_running_loop()
        fname = args.file
        try:
            self.preconnection = taps.Preconnection(
                security_parameters=taps.SecurityParameters.disabled()
            ).from_yangfile(fname)
        except ImportError as exc:
            print(exc)
            self.loop.stop()
            return
        taps.print_time("Loaded YANG file: %s." % fname, color)

        self.preconnection.on_initiate_error(self.handle_initiate_error)
        self.preconnection.on_ready(self.handle_ready)
        taps.print_time("Created preconnection object and set cbs.", color)

        # Initiate the connection
        self.connection = await self.preconnection.initiate()
        taps.print_time("Called initiate, connection object created.", color)


if __name__ == "__main__":
    # Parse arguments
    ap = argparse.ArgumentParser(description='PyTAPS test client.')
    ap.add_argument('--file', '-f', default=None)
    args = ap.parse_args()
    print(args)
    # Start testclient
    client = TestClient()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    client.loop = loop
    loop.create_task(client.main(args))
    loop.run_forever()
