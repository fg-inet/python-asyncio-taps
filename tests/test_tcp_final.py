"""RFC 9622 sections 8.1.11, 9.1.3.5, and 9.2.3."""
import asyncio
from contextlib import AsyncExitStack

import pytest

import pytaps as taps


@pytest.mark.asyncio
@pytest.mark.parametrize("passive", [False, True], ids=["initiator", "listener"])
async def test_partial_final_fin_and_independent_halves(passive):
    async with AsyncExitStack() as stack:
        security = taps.SecurityParameters.disabled()
        if passive:
            local = taps.LocalEndpoint().with_address("127.0.0.1").with_port(0).with_protocol("tcp")
            listener = await taps.Preconnection(local_endpoint=local, security_parameters=security).listen(timeout=3)
            stack.push_async_callback(listener.stop)
            reader, writer = await asyncio.open_connection("127.0.0.1", listener.local_endpoint.port)
            conn = await listener.accept(timeout=3)
        else:
            peer = asyncio.get_running_loop().create_future()
            server = await asyncio.start_server(lambda r, w: peer.set_result((r, w)), "127.0.0.1", 0)
            await stack.enter_async_context(server)
            remote = taps.RemoteEndpoint().with_address("127.0.0.1").with_protocol("tcp")
            remote.with_port(server.sockets[0].getsockname()[1])
            conn = await taps.Preconnection(remote_endpoint=remote, security_parameters=security).initiate(timeout=3)
            reader, writer = await asyncio.wait_for(peer, 3)
        stack.push_async_callback(writer.wait_closed)
        stack.callback(writer.close)
        stack.callback(conn.abort)

        # The peer's FIN is not a full Close. Drain its buffered data before
        # observing recvMsgMaxLen == 0, then reply using the other half.
        writer.write(b"request")
        writer.write_eof()
        req = await conn.receive(timeout=3)
        assert req.data == b"request" and req.context.final
        assert not conn.get_property("canReceive") and conn.get_property("recvMsgMaxLen") == 0
        assert conn.get_property("canSend") and conn.get_property("sendMsgMaxLen") > 0

        final = taps.MessageContext(final=True)
        await conn.send(b"first", final, end_of_message=False)
        assert await asyncio.wait_for(reader.readexactly(5), 3) == b"first"
        assert conn.get_property("canSend")  # the continuation is still legal
        await conn.send(b"unrelated")
        await conn.send(b"last", final)
        await conn.send(b"too late")
        assert await asyncio.wait_for(reader.read(), 3) == b"last"
        assert not conn.get_property("canSend") and conn.get_property("sendMsgMaxLen") == 0
        events = [e for e in conn.get_event_history() if e["name"] in ("sent", "send_error")]
        assert [e["name"] for e in events] == ["sent", "send_error", "sent", "send_error"]
        assert events[0]["details"]["message_id"] == events[2]["details"]["message_id"]
        await conn.close()
        assert conn.get_property("sendMsgMaxLen") == conn.get_property("recvMsgMaxLen") == 0
