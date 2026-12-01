import asyncio
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytaps as taps  # noqa: E402

color = "blue"


class TestServer():
    def __init__(self):
        self.preconnection = None
        self.loop = None
        self.connection = None

    async def handle_connection_received(self, connection):
        taps.print_time("Received new Connection.", color)
        self.connection = connection
        self.connection.on_received_partial(self.handle_received_partial)
        self.connection.on_received(self.handle_received)
        self.connection.on_sent(self.handle_sent)
        await self.connection.receive()
        # await self.connection.receive(min_incomplete_length=4, max_length=3)
        # self.connection.on_sent(handle_sent)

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
        self.loop.create_task(
            self.connection.receive(min_incomplete_length=1, max_length=5)
        )
        await self.connection.send(str(data))

    async def handle_received(self, data, context, connection):
        taps.print_time(
            "Received message "
            + str(data)
            + " from "
            + str(context.remote_address)
            + ".",
            color,
        )
        self.loop.create_task(
            self.connection.receive(min_incomplete_length=1, max_length=5)
        )
        await self.connection.send(data)

    async def handle_listen_error(self):
        taps.print_time("Listen Error occured.", color)
        self.loop.stop()

    async def handle_sent(self, message_ref, connection):
        taps.print_time("Sent cb received, message " + str(message_ref) +
                        " has been sent.", color)
        # self.connection.close()

    async def handle_stopped(self):
        taps.print_time("Listener has been stopped")

    async def main(self, fname):
        try:
            self.preconnection = taps.Preconnection(
                security_parameters=taps.SecurityParameters.disabled()
            ).from_yangfile(fname)
        except ImportError as exc:
            print(exc)
            self.loop.stop()
            return
        taps.print_time("Loaded YANG file: %s." % fname, color)
        self.preconnection.on_connection_received(
                                            self.handle_connection_received)
        self.preconnection.on_listen_error(self.handle_listen_error)
        self.preconnection.on_stopped(self.handle_stopped)
        await self.preconnection.listen()


if __name__ == "__main__":
    # Parse arguments
    ap = argparse.ArgumentParser(description='PyTAPS test server.')
    ap.add_argument('--file', '-f', default=None)
    args = ap.parse_args()
    print(args)
    if not args.file:
        print("\tExiting -- Please specify a YANG file using -f FILE")
        exit()
    # Start testserver
    server = TestServer()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    server.loop = loop
    loop.create_task(server.main(args.file))
    loop.run_forever()
