"""Local DNS-over-HTTPS test peer. One POST per authenticated connection."""
import h2.config
import h2.connection
import h2.events


async def read_post(reader, writer, alpn):
    if alpn == "http/1.1":
        head = await reader.readuntil(b"\r\n\r\n")
        first, *lines = head.decode("ascii").strip().split("\r\n")
        method, path, version = first.split()
        assert version == "HTTP/1.1"
        headers = {k.lower(): v.strip() for k, v in (line.split(":", 1) for line in lines)}
        headers.update({":method": method, ":path": path, ":authority": headers["host"]})
        body = await reader.readexactly(int(headers["content-length"]))

        def respond(status, fields, data):
            writer.write(f"HTTP/1.1 {status} Response\r\n".encode())
            for name, value in fields:
                writer.write(f"{name}: {value}\r\n".encode())
            writer.write(b"\r\n" + data)

        return headers, body, respond

    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False, header_encoding="ascii"))
    conn.initiate_connection()
    writer.write(conn.data_to_send())
    body = bytearray()
    while data := await reader.read(16384):
        for event in conn.receive_data(data):
            if isinstance(event, h2.events.RequestReceived):
                headers = dict(event.headers)
                assert headers[":scheme"] == "https"
            elif isinstance(event, h2.events.DataReceived):
                body.extend(event.data)
            elif isinstance(event, h2.events.StreamEnded):
                stream_id = event.stream_id

                def respond(status, fields, data):
                    conn.send_headers(stream_id, [(":status", str(status)), *fields])
                    conn.send_data(stream_id, data, end_stream=True)
                    writer.write(conn.data_to_send())

                return headers, bytes(body), respond
        writer.write(conn.data_to_send())
    raise ConnectionResetError("Client cancelled before POST")
