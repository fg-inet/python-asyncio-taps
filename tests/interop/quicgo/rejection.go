package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// A rejected association can disappear before AcceptStream returns. Observe
// this leg at the receiver's packet decoder as well as at the application.
type rejectedTrace struct {
	sawEarly      atomic.Bool
	payloadFrames atomic.Int32
}

func (t *rejectedTrace) AddProducer() qlogwriter.Recorder { return t }
func (t *rejectedTrace) Close() error                     { return nil }
func (t *rejectedTrace) RecordEvent(event qlogwriter.Event) {
	switch e := event.(type) {
	case qlog.PacketBuffered:
		if e.Header.PacketType == qlog.PacketType0RTT {
			t.sawEarly.Store(true)
		}
	case qlog.PacketDropped:
		if e.Header.PacketType == qlog.PacketType0RTT {
			t.sawEarly.Store(true)
		}
	case qlog.PacketReceived:
		for _, frame := range e.Frames {
			switch f := frame.Frame.(type) {
			case *qlog.StreamFrame:
				if f.Length != 0 {
					t.payloadFrames.Add(1)
				}
			case *qlog.DatagramFrame:
				t.payloadFrames.Add(1)
			}
		}
	}
}

func rejectEarlyData(ctx context.Context, tr *quic.Transport, config *tls.Config, datagram bool) {
	var attempts, resumptions atomic.Int32
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if state.DidResume {
			resumptions.Add(1)
		}
		return nil
	}
	trace := new(rejectedTrace)
	listener := must(tr.ListenEarly(config, &quic.Config{
		GetConfigForClient: func(*quic.ClientInfo) (*quic.Config, error) {
			n := attempts.Add(1)
			// Keep the ticket keys and transport parameters unchanged. Only the
			// first association issues a ticket permitting early application data.
			conf := &quic.Config{EnableDatagrams: true, Allow0RTT: n == 1}
			if n == 2 {
				conf.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace }
			}
			return conf, nil
		},
	}))
	defer listener.Close()
	fmt.Printf("PORT %d\n", listener.Addr().(*net.UDPAddr).Port)
	warm := must(listener.Accept(ctx))
	s := must(warm.AcceptStream(ctx))
	deadline, _ := ctx.Deadline()
	check(s.SetDeadline(deadline))
	expect(s, "ticket")
	must(io.WriteString(s, "ready"))

	rejected := must(listener.Accept(ctx))
	select {
	case <-rejected.Context().Done():
	case <-ctx.Done():
		panic(ctx.Err())
	}
	if resumptions.Load() != 1 || rejected.ConnectionState().Used0RTT || !trace.sawEarly.Load() {
		panic(fmt.Sprintf("missing wire rejection: resumed=%d used0RTT=%v earlyPacket=%v",
			resumptions.Load(), rejected.ConnectionState().Used0RTT, trace.sawEarly.Load()))
	}

	fallback := must(listener.Accept(ctx))
	defer fallback.CloseWithError(0, "test complete")
	count := countReplayDeliveries(ctx, fallback, datagram)
	state := fallback.ConnectionState()
	if !state.TLS.HandshakeComplete || state.TLS.DidResume || state.Used0RTT {
		panic("expected fresh 1-RTT fallback")
	}
	if attempts.Load() != 3 || trace.payloadFrames.Load() != 0 || count != 1 {
		panic(fmt.Sprintf("attempts=%d rejected payload frames=%d fallback deliveries=%d",
			attempts.Load(), trace.payloadFrames.Load(), count))
	}
	fmt.Printf("REJECTED %d FALLBACK %d\n", trace.payloadFrames.Load(), count)
}

func countReplayDeliveries(ctx context.Context, conn *quic.Conn, datagram bool) int32 {
	var count atomic.Int32
	observe := func(record string, reply func(string)) {
		switch record {
		case "replay-safe\n":
			if count.Add(1) != 1 {
				panic("duplicate replay-safe message")
			}
			reply("receipt\n")
		case "finish\n":
			if count.Load() != 1 {
				panic("missing replay-safe message")
			}
			reply("finished\n")
		default:
			panic(fmt.Sprintf("unexpected record %q", record))
		}
	}
	// Read through peer close, not just to the first matching payload. A
	// stream read is not a message boundary; DATAGRAMs already have one.
	if datagram {
		for {
			b, err := conn.ReceiveDatagram(ctx)
			if err != nil {
				expectPeerClose(err)
				break
			}
			observe(string(b), func(reply string) { check(conn.SendDatagram([]byte(reply))) })
		}
	} else {
		var readers sync.WaitGroup
		deadline, _ := ctx.Deadline()
		for {
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				expectPeerClose(err)
				break
			}
			readers.Go(func() {
				check(stream.SetDeadline(deadline))
				r := bufio.NewReader(stream)
				for {
					line, err := r.ReadString('\n')
					if len(line) > 0 {
						observe(line, func(reply string) { must(io.WriteString(stream, reply)) })
					}
					if err != nil {
						if !errors.Is(err, io.EOF) {
							expectPeerClose(err)
						}
						return
					}
				}
			})
		}
		readers.Wait()
	}
	return count.Load()
}

func expectPeerClose(err error) {
	var appErr *quic.ApplicationError
	if !errors.As(err, &appErr) || !appErr.Remote || appErr.ErrorCode != 0 {
		panic(err)
	}
}
