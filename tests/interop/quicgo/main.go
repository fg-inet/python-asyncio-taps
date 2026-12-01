// Loopback-only wire peer for test_interop_quic_go.py.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func must[T any](v T, err error) T {
	check(err)
	return v
}

func expect(r io.Reader, want string) {
	b := make([]byte, len(want))
	_, err := io.ReadFull(r, b)
	check(err)
	if string(b) != want {
		panic(fmt.Sprintf("got %q, want %q", b, want))
	}
}

func datagram(ctx context.Context, conn *quic.Conn, client bool, phase string) {
	send := func() { check(conn.SendDatagram([]byte("go-dgram-" + phase))) }
	if client {
		send()
	}
	if b := must(conn.ReceiveDatagram(ctx)); string(b) != "py-dgram-"+phase {
		panic(fmt.Sprintf("unexpected %s datagram: %q", phase, b))
	}
	if !client {
		send()
	}
}

func exercise(ctx context.Context, conn *quic.Conn, client, datagrams bool, scenario string, next *quic.Transport) {
	support := conn.ConnectionState().SupportsDatagrams
	if support.Local != datagrams || !support.Remote {
		panic(fmt.Sprintf("unexpected RFC 9221 transport parameters: %+v", support))
	}
	deadline, _ := ctx.Deadline()
	stream := func() *quic.Stream {
		var s *quic.Stream
		if client {
			s = must(conn.OpenStreamSync(ctx))
		} else {
			s = must(conn.AcceptStream(ctx))
		}
		check(s.SetDeadline(deadline))
		return s
	}
	anchor := stream()
	if client {
		must(io.WriteString(anchor, "open"))
	}
	expect(anchor, "bidi-py")
	must(io.WriteString(anchor, "bidi-go"))

	var transferUni func(string)
	if client {
		uni := must(conn.OpenUniStreamSync(ctx))
		check(uni.SetWriteDeadline(deadline))
		transferUni = func(phase string) { must(io.WriteString(uni, "uni-go-"+phase)) }
	} else {
		uni := must(conn.AcceptUniStream(ctx))
		check(uni.SetReadDeadline(deadline))
		transferUni = func(phase string) { expect(uni, "uni-py-"+phase) }
	}
	transferUni("before")
	expect(anchor, "uni-ok")
	if datagrams {
		datagram(ctx, conn, client, "before")
	} else {
		expect(anchor, "no-datagram")
	}

	switch scenario {
	case "reset":
		victim := stream()
		if client {
			must(io.WriteString(victim, "reset-me"))
			var b [1]byte
			_, err := victim.Read(b[:])
			var reset *quic.StreamError
			if !errors.As(err, &reset) || !reset.Remote || reset.StreamID != victim.StreamID() || reset.ErrorCode != 0x100 {
				panic(fmt.Sprintf("expected PyTAPS RESET_STREAM (0x100), got %v", err))
			}
		} else {
			expect(victim, "reset-me")
			victim.CancelWrite(0x51)
		}
	case "handover", "rollback":
		expect(anchor, "handover")
		if client {
			path := must(conn.AddPath(next))
			check(path.Probe(ctx))
			// Probing alone must not move the application off the old path.
			must(io.WriteString(anchor, "probed"))
			expect(anchor, "switch")
			check(path.Switch())
			must(io.WriteString(anchor, "switched"))
		}
	default:
		panic("unknown scenario: " + scenario)
	}
	expect(anchor, "alive-py")
	must(io.WriteString(anchor, "alive-go"))
	transferUni("after")
	if datagrams {
		datagram(ctx, conn, client, "after")
	}
	// Don't close the association until PyTAPS has received the last payload.
	expect(anchor, "ack")
}

// A real UDP endpoint with a receive-side loss rule for the rollback case.
// Keep the original port reachable; never pass a probe from a new port to QUIC.
type oldPathOnly struct {
	net.PacketConn
	first   int
	dropped atomic.Int32
	count   atomic.Int32
}

func (p *oldPathOnly) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := p.PacketConn.ReadFrom(b)
		if err != nil {
			return n, addr, err
		}
		port := addr.(*net.UDPAddr).Port
		if p.first == 0 {
			p.first = port
		}
		if port == p.first {
			return n, addr, nil
		}
		p.dropped.Store(int32(port))
		p.count.Add(1)
	}
}

func main() {
	clientPort := flag.Int("dial", 0, "dial this localhost UDP port; otherwise listen")
	datagrams := flag.Bool("datagrams", false, "advertise RFC 9221 support")
	keys := flag.String("keys", "", "directory containing the test CA and identity")
	scenario := flag.String("scenario", "reset", "reset, handover, rollback, reject-stream, or reject-datagram")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var handshakes atomic.Int32
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"pytaps-interop"},
		VerifyConnection: func(tls.ConnectionState) error {
			handshakes.Add(1)
			return nil
		},
	}
	qconf := &quic.Config{EnableDatagrams: *datagrams}
	client := *clientPort != 0
	var conn *quic.Conn
	var filter *oldPathOnly
	socket := must(net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}))
	defer socket.Close()
	tr := &quic.Transport{Conn: socket, ConnectionIDLength: 8}
	if *scenario == "rollback" && !client {
		filter = &oldPathOnly{PacketConn: socket}
		tr.Conn = filter
	}
	defer tr.Close()
	var next *quic.Transport
	if client {
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(must(os.ReadFile(filepath.Join(*keys, "MyRootCA.pem")))) {
			panic("could not load test CA")
		}
		config.ServerName = "localhost"
		conn = must(tr.Dial(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: *clientPort}, config, qconf))
		if *scenario == "handover" {
			second := must(net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}))
			defer second.Close()
			next = &quic.Transport{Conn: second, ConnectionIDLength: tr.ConnectionIDLength}
			defer next.Close()
		}
	} else {
		identity := filepath.Join(*keys, "localhost.pem")
		config.Certificates = []tls.Certificate{must(tls.LoadX509KeyPair(identity, identity))}
		if *scenario == "reject-stream" || *scenario == "reject-datagram" {
			rejectEarlyData(ctx, tr, config, *scenario == "reject-datagram")
			return
		}
		listener := must(tr.Listen(config, qconf))
		defer listener.Close()
		fmt.Printf("PORT %d\n", listener.Addr().(*net.UDPAddr).Port)
		conn = must(listener.Accept(ctx))
	}
	defer conn.CloseWithError(0, "test complete")
	port := func() int {
		if client {
			return conn.LocalAddr().(*net.UDPAddr).Port
		}
		return conn.RemoteAddr().(*net.UDPAddr).Port
	}
	before := port()
	exercise(ctx, conn, client, *datagrams, *scenario, next)
	if *scenario != "reset" {
		var dropped, count int32
		if filter != nil {
			dropped = filter.dropped.Load()
			count = filter.count.Load()
		}
		fmt.Printf("PATH %d %d %d %d\n", before, port(), dropped, count)
	}
	if n := handshakes.Load(); n != 1 {
		panic(fmt.Sprintf("expected one TLS handshake, observed %d", n))
	}
	fmt.Println("PASS")
}
