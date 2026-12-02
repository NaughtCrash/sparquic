package interop

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func benchTLSConfig(tb testing.TB) *tls.Config {
	tb.Helper()
	certFile := "server_cert.pem"
	var ciphers []uint16
	if os.Getenv("SPARK_QUIC_TEST_P256") != "" {
		certFile = "server_p256_cert.pem"
		ciphers = []uint16{tls.TLS_CHACHA20_POLY1305_SHA256}
	}
	pemPath := filepath.Join("..", certFile)
	if envCA := os.Getenv("SPARK_QUIC_CA_PEM"); envCA != "" {
		pemPath = envCA
	}
	pemBytes, err := os.ReadFile(pemPath)
	if err != nil {
		tb.Fatalf("failed to read %s: %v", pemPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		tb.Fatalf("failed to parse PEM certificate from %s", pemPath)
	}
	return &tls.Config{
		RootCAs:          pool,
		ServerName:       "localhost",
		NextProtos:       []string{defaultALPN},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		CipherSuites:     ciphers,
	}
}

type benchConn struct {
	quic.Connection
	tr *quic.Transport
	pc net.PacketConn
}

func (bc *benchConn) closeBench(reason string) {
	_ = bc.Connection.CloseWithError(0, reason)
	_ = bc.tr.Close()
	_ = bc.pc.Close()
}

func benchDial(tb testing.TB, tlsCfg *tls.Config) *benchConn {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Bind an explicit IPv4 loopback socket so macOS cannot assign a dual-stack
	// udp6 ephemeral port that collides with an existing udp4 listener (e.g. syslogd).
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		tb.Fatalf("ListenUDP(udp4) failed: %v", err)
	}
	raddr, err := net.ResolveUDPAddr("udp4", serverAddrV4())
	if err != nil {
		_ = pc.Close()
		tb.Fatalf("ResolveUDPAddr(%s) failed: %v", serverAddrV4(), err)
	}
	tr := &quic.Transport{Conn: pc}
	conn, err := tr.Dial(ctx, raddr, tlsCfg, makeQUICConfig())
	if err != nil {
		_ = tr.Close()
		_ = pc.Close()
		tb.Fatalf("quic.Dial(%s) failed: %v", serverAddrV4(), err)
	}
	return &benchConn{Connection: conn, tr: tr, pc: pc}
}

func benchEchoOnce(conn quic.Connection, payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if _, err := st.Write(payload); err != nil {
		return err
	}
	if err := st.Close(); err != nil {
		return err
	}
	resp, err := io.ReadAll(st)
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(resp, []byte(echoPrefix)) || len(resp) != len(echoPrefix)+len(payload) {
		return fmt.Errorf("unexpected echo response length %d", len(resp))
	}
	return nil
}

func benchStreamEcho(b *testing.B, payloadSize int) {
	tlsCfg := benchTLSConfig(b)
	payload := bytes.Repeat([]byte("A"), payloadSize)
	conn := benchDial(b, tlsCfg)
	defer conn.closeBench("bench-done")

	streamsOnConn := 0
	b.SetBytes(int64(payloadSize*2 + len(echoPrefix)))
	b.ResetTimer()
	for b.Loop() {
		if streamsOnConn >= 90 {
			conn.closeBench("rotate")
			conn = benchDial(b, tlsCfg)
			streamsOnConn = 0
		}
		if err := benchEchoOnce(conn, payload); err != nil {
			b.Fatalf("echoOnce failed: %v", err)
		}
		streamsOnConn++
	}
	b.StopTimer()
}

func BenchmarkHandshakesSequential(b *testing.B) {
	tlsCfg := benchTLSConfig(b)
	b.ResetTimer()
	for b.Loop() {
		c := benchDial(b, tlsCfg)
		c.closeBench("bench")
	}
	b.StopTimer()
}

func BenchmarkHandshakesConcurrent(b *testing.B) {
	tlsCfg := benchTLSConfig(b)
	b.SetParallelism(4)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			c := benchDial(b, tlsCfg)
			c.closeBench("bench")
		}
	})
	b.StopTimer()
}

func BenchmarkStreamEcho64B(b *testing.B) {
	benchStreamEcho(b, 64)
}

func BenchmarkStreamEcho1100B(b *testing.B) {
	benchStreamEcho(b, 1100)
}

func BenchmarkStreamEcho64KB(b *testing.B) {
	benchStreamEcho(b, 64*1024)
}

func BenchmarkStreamEchoConcurrent1100B(b *testing.B) {
	tlsCfg := benchTLSConfig(b)
	payload := bytes.Repeat([]byte("B"), 1100)
	b.SetBytes(int64(len(payload)*2 + len(echoPrefix)))
	b.SetParallelism(4)

	var mu sync.Mutex
	var openConns []*benchConn
	b.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range openConns {
			c.closeBench("cleanup")
		}
	})

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		conn := benchDial(b, tlsCfg)
		mu.Lock()
		openConns = append(openConns, conn)
		mu.Unlock()

		streamsOnConn := 0
		for pb.Next() {
			if streamsOnConn >= 90 {
				conn.closeBench("rotate")
				conn = benchDial(b, tlsCfg)
				mu.Lock()
				openConns = append(openConns, conn)
				mu.Unlock()
				streamsOnConn = 0
			}
			if err := benchEchoOnce(conn, payload); err != nil {
				b.Errorf("concurrent echoOnce failed: %v", err)
				return
			}
			streamsOnConn++
		}
	})
	b.StopTimer()
}
