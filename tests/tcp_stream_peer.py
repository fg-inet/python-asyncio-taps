"""An independent asyncio TCP or TLS peer for PyTAPS stream tests."""
import asyncio
import socket
import ssl
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

import pytaps as taps


@asynccontextmanager
async def stream_peer(rate, tls=False, *, receive=False, framer=None, port=0, recvbuf=None, duplex=False,
                      host="127.0.0.1", conn_timeout=None):
    peers = asyncio.Queue()
    writers = []
    connections = []

    def accepted(reader, writer):
        if recvbuf is not None:
            writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, recvbuf)
        writers.append(writer)
        peers.put_nowait((reader, writer) if duplex else (writer if receive else reader))

    ctx = None
    security = taps.SecurityParameters.disabled()
    if tls:
        keys = Path(__file__).parent / "keys"
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(keys / "localhost.pem")
        security = taps.SecurityParameters()
        security.add_trust_ca(str(keys / "MyRootCA.pem"))
    async with await asyncio.start_server(accepted, host, port, ssl=ctx) as server:
        port = server.sockets[0].getsockname()[1]
        remote = taps.RemoteEndpoint().with_address(host).with_port(port)
        remote.with_protocol("tls-tcp" if tls else "tcp")
        if tls:
            remote.with_hostname("localhost")
        pre = taps.Preconnection(remote_endpoint=remote, security_parameters=security)
        if framer is not None:
            pre.add_framer(framer)
        pre.set_property("maxRecvRate" if receive else "maxSendRate", rate)
        if conn_timeout is not None:
            pre.set_property("connTimeout", conn_timeout)
        try:
            connections.append(await pre.initiate(timeout=3))
            yield connections, peers
        finally:
            for conn in connections:
                conn.abort()
            for writer in writers:
                writer.close()
            await asyncio.gather(*(w.wait_closed() for w in writers), return_exceptions=True)


@asynccontextmanager
async def receive_peers(tls, port, passive):
    """Provide one bulk and one sparse socket in a shared PyTAPS context."""
    if not passive:
        async with stream_peer("Unlimited", tls, receive=True, port=port) as (members, peers):
            anchor, = members
            sparse = await asyncio.wait_for(peers.get(), 3)
            hot = await anchor.clone()
            members.append(hot)
            await hot.wait_ready(timeout=3)
            yield hot, anchor, await asyncio.wait_for(peers.get(), 3), sparse
        return

    host = "127.0.0.1"
    local = taps.LocalEndpoint().with_address(host).with_port(port).with_protocol("tls-tcp" if tls else "tcp")
    security = taps.SecurityParameters.disabled()
    ctx = None
    if tls:
        keys = Path(__file__).parent / "keys"
        security = taps.SecurityParameters()
        security.add_identity(str(keys / "localhost.pem"))
        ctx = ssl.create_default_context(cafile=str(keys / "MyRootCA.pem"))
    async with AsyncExitStack() as stack:
        listener = await taps.Preconnection(local_endpoint=local, security_parameters=security).listen(timeout=3)
        stack.push_async_callback(listener.stop)

        async def open_peer():
            _, writer = await asyncio.open_connection(host, listener.local_endpoint.port, ssl=ctx,
                                                      server_hostname="localhost" if tls else None)
            stack.push_async_callback(writer.wait_closed)
            stack.callback(writer.close)
            conn = await listener.accept(timeout=3)
            stack.callback(conn.close)
            return conn, writer

        anchor, sparse = await open_peer()
        hot, writer = await open_peer()
        yield hot, anchor, writer, sparse
