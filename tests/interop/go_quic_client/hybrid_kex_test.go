package interop

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

type dropSecondServerInitial struct {
	net.PacketConn
	initials atomic.Int32
}

func (conn *dropSecondServerInitial) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, peer, err := conn.PacketConn.ReadFrom(p)
		// QUIC v1 Initial has a long header with type bits 00.
		if err == nil && n > 0 && p[0]&0xf0 == 0xc0 && conn.initials.Add(1) == 2 {
			continue
		}
		return n, peer, err
	}
}

func TestHybridOnlyKeyExchange(t *testing.T) {
	if os.Getenv("SPARK_HYBRID_KEX_TEST") != "1" {
		t.Skip("requires a server started with --require-hybrid-kex")
	}

	for _, version := range []quic.Version{quic.Version1, quic.Version2} {
		t.Run(version.String(), func(t *testing.T) {
			cfg := makeTLSConfig(t, defaultALPN)
			cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
			quicCfg := makeQUICConfig()
			quicCfg.Versions = []quic.Version{version}
			quicCfg.InitialPacketSize = 1200
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := quic.DialAddr(ctx, serverAddrV4(), cfg, quicCfg)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseWithError(0, "done")

			if got := roundTripStream(t, conn, []byte("hybrid handshake")); string(got) != echoPrefix+"hybrid handshake" {
				t.Fatalf("unexpected echo %q", got)
			}
		})
	}

	t.Run("retransmit_second_initial", func(t *testing.T) {
		sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer sock.Close()
		wrapped := &dropSecondServerInitial{PacketConn: sock}
		transport := &quic.Transport{Conn: wrapped}
		defer transport.Close()
		peer, err := net.ResolveUDPAddr("udp4", serverAddrV4())
		if err != nil {
			t.Fatal(err)
		}
		cfg := makeTLSConfig(t, defaultALPN)
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		quicCfg := makeQUICConfig()
		quicCfg.Versions = []quic.Version{quic.Version1}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := transport.Dial(ctx, peer, cfg, quicCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.CloseWithError(0, "done")
		if wrapped.initials.Load() < 3 {
			t.Fatal("handshake completed without retransmitting the second Initial")
		}
	})

	t.Run("classical_only", func(t *testing.T) {
		cfg := makeTLSConfig(t, defaultALPN)
		cfg.CurvePreferences = []tls.CurveID{tls.X25519}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(ctx, serverAddrV4(), cfg, makeQUICConfig())
		if err == nil {
			_ = conn.CloseWithError(0, "unexpected classical negotiation")
			t.Fatal("hybrid-only server accepted classical-only client")
		}
		var transportErr *quic.TransportError
		if !errors.As(err, &transportErr) || transportErr.ErrorCode != 0x128 {
			t.Fatalf("expected TLS handshake_failure (QUIC 0x128), got %v", err)
		}
	})
}
