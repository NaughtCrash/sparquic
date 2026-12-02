package interop

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/interop/http09"
	"golang.org/x/sync/errgroup"
)

// Tests using quic-go's unmodified upstream IETF interop/http09.RoundTripper
// (ALPN "hq-interop") with DEFAULT Go 1.27 tls.Config (including post-quantum
// X25519MLKEM768 + X25519 2-packet fragmented ClientHello!).

func newUpstreamHTTP09RoundTripper(t *testing.T) *http09.RoundTripper {
	t.Helper()
	return &http09.RoundTripper{
		TLSClientConfig: &tls.Config{
			RootCAs:    loadCertPool(t),
			ServerName: "localhost",
			// Note: NO CurvePreferences override — tests Go 1.27's default
			// X25519MLKEM768 + X25519 multi-packet fragmented ClientHello!
		},
		QuicConfig: makeQUICConfig(),
	}
}

func http09Get(t *testing.T, rt *http09.RoundTripper, url string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("http.NewRequest(%s): %v", url, err)
	}
	rsp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("upstream http09.RoundTrip(%s) failed: %v", url, err)
	}
	defer rsp.Body.Close()
	body, err := io.ReadAll(rsp.Body)
	if err != nil {
		t.Fatalf("read body(%s): %v", url, err)
	}
	return string(body)
}

func TestUpstreamQuicGoHTTP09_Handshake(t *testing.T) {
	rt := newUpstreamHTTP09RoundTripper(t)
	defer rt.Close()

	got := http09Get(t, rt, "https://"+serverAddrV4()+"/handshake.txt")
	want := "QUIC ECHO: GET /handshake.txt\r\n"
	if got != want {
		t.Fatalf("handshake response mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestUpstreamQuicGoHTTP09_Transfer(t *testing.T) {
	rt := newUpstreamHTTP09RoundTripper(t)
	defer rt.Close()

	paths := []string{"/file1.bin", "/file2.bin", "/file3.bin", "/file4.bin", "/file5.bin"}
	var g errgroup.Group
	for _, p := range paths {
		path := p
		g.Go(func() error {
			req, err := http.NewRequest(http.MethodGet, "https://"+serverAddrV4()+path, nil)
			if err != nil {
				return err
			}
			rsp, err := rt.RoundTrip(req)
			if err != nil {
				return err
			}
			defer rsp.Body.Close()
			body, err := io.ReadAll(rsp.Body)
			if err != nil {
				return err
			}
			want := "QUIC ECHO: GET " + path + "\r\n"
			if string(body) != want {
				t.Errorf("transfer %s mismatch: got %q, want %q", path, string(body), want)
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		t.Fatalf("upstream http09 transfer failed: %v", err)
	}
}

func TestUpstreamQuicGoHTTP09_MultiConnect(t *testing.T) {
	rt := newUpstreamHTTP09RoundTripper(t)
	defer rt.Close()

	for _, path := range []string{"/mc1", "/mc2", "/mc3"} {
		got := http09Get(t, rt, "https://"+serverAddrV4()+path)
		if !strings.Contains(got, "GET "+path) {
			t.Fatalf("multiconnect %s unexpected response: %q", path, got)
		}
		if err := rt.Close(); err != nil {
			t.Fatalf("rt.Close(): %v", err)
		}
	}
}

func TestUpstreamQuicGoHTTP09_IPv6(t *testing.T) {
	if os.Getenv("SPARK_QUIC_TEST_IPV6") != "1" {
		t.Skip("set SPARK_QUIC_TEST_IPV6=1 to run IPv6 test")
	}
	rt := newUpstreamHTTP09RoundTripper(t)
	defer rt.Close()

	got := http09Get(t, rt, "https://"+serverAddrV6()+"/ipv6-http09")
	want := "QUIC ECHO: GET /ipv6-http09\r\n"
	if got != want {
		t.Fatalf("IPv6 http09 mismatch: got %q, want %q", got, want)
	}
}

func TestVersionNegotiationIPv4(t *testing.T) {
	conn, err := net.DialTimeout("udp", serverAddrV4(), 2*time.Second)
	if err != nil {
		t.Fatalf("udp dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	// Build a 1200-byte Long Header packet with unsupported version 0x1a2a3a4a
	pkt := make([]byte, 1200)
	pkt[0] = 0xC0 // Form=1, Fixed=1, Initial
	binary.BigEndian.PutUint32(pkt[1:5], 0x1a2a3a4a)
	pkt[5] = 8 // DCID len
	copy(pkt[6:14], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	pkt[14] = 8 // SCID len
	copy(pkt[15:23], []byte{9, 10, 11, 12, 13, 14, 15, 16})

	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("udp write: %v", err)
	}

	resp := make([]byte, 1500)
	n, err := conn.Read(resp)
	if err != nil {
		t.Fatalf("expected Version Negotiation packet, got error: %v", err)
	}
	if n < 27 {
		t.Fatalf("VN packet too short: %d bytes", n)
	}
	if (resp[0] & 0x80) == 0 {
		t.Fatalf("expected Long Header form bit=1, got 0x%02x", resp[0])
	}
	if ver := binary.BigEndian.Uint32(resp[1:5]); ver != 0 {
		t.Fatalf("expected Version=0x00000000 (VN), got 0x%08x", ver)
	}
	// Supported version advertised at end must be QUIC v1 (0x00000001)
	if sv := binary.BigEndian.Uint32(resp[n-4 : n]); sv != 1 {
		t.Fatalf("expected supported version 0x00000001, got 0x%08x", sv)
	}
}

func TestStatelessResetIPv4(t *testing.T) {
	conn, err := net.DialTimeout("udp", serverAddrV4(), 2*time.Second)
	if err != nil {
		t.Fatalf("udp dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	// Send a 44-byte Short Header packet with an unknown 8-byte DCID
	pkt := make([]byte, 44)
	pkt[0] = 0x40 // Form=0, Fixed=1 (Short Header)
	copy(pkt[1:9], []byte{0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE})

	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("udp write: %v", err)
	}

	resp := make([]byte, 1500)
	n, err := conn.Read(resp)
	if err != nil {
		t.Fatalf("expected Stateless Reset packet, got error: %v", err)
	}
	if n != 39 {
		t.Fatalf("expected 39-byte Stateless Reset, got %d bytes", n)
	}
	if (resp[0] & 0xC0) != 0x40 {
		t.Fatalf("expected Short Header fixed bits 0x40, got 0x%02x", resp[0])
	}
}
