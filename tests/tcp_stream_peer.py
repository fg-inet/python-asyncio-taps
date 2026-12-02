"""An independent asyncio TCP or TLS peer for PyTAPS stream tests."""
import asyncio
import ssl
from contextlib import asynccontextmanager
from pathlib import Path

import pytaps as taps


@asynccontextmanager
async def stream_peer(rate, tls=False, *, receive=False, framer=None, port=0):
    peers = asyncio.Queue()
    writers = []
    connections = []

    def accepted(reader, writer):
        writers.append(writer)
        peers.put_nowait(writer if receive else reader)

    ctx = None
    security = taps.SecurityParameters.disabled()
    if tls:
        keys = Path(__file__).parent / "keys"
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(keys / "localhost.pem")
        security = taps.SecurityParameters()
        security.add_trust_ca(str(keys / "MyRootCA.pem"))
    async with await asyncio.start_server(accepted, "127.0.0.1", port, ssl=ctx) as server:
        port = server.sockets[0].getsockname()[1]
        remote = taps.RemoteEndpoint().with_address("127.0.0.1").with_port(port)
        remote.with_protocol("tls-tcp" if tls else "tcp")
        if tls:
            remote.with_hostname("localhost")
        pre = taps.Preconnection(remote_endpoint=remote, security_parameters=security)
        if framer is not None:
            pre.add_framer(framer)
        pre.set_property("maxRecvRate" if receive else "maxSendRate", rate)
        try:
            connections.append(await pre.initiate(timeout=3))
            yield connections, peers
        finally:
            for conn in connections:
                conn.abort()
            for writer in writers:
                writer.close()
            await asyncio.gather(*(w.wait_closed() for w in writers), return_exceptions=True)
