package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

type BenchResult struct {
	Mode      string  `json:"mode"`
	Ops       int64   `json:"ops"`
	Errors    int64   `json:"errors"`
	BytesRx   int64   `json:"bytes_rx"`
	BytesTx   int64   `json:"bytes_tx"`
	WallMs    float64 `json:"wall_ms"`
	OpsPerSec float64 `json:"ops_per_sec"`
	MiBPerSec float64 `json:"mib_per_sec"`
	P50Us     float64 `json:"p50_us"`
	P95Us     float64 `json:"p95_us"`
	P99Us     float64 `json:"p99_us"`
}

func appendVarInt(b []byte, v uint64) []byte {
	switch {
	case v < 64:
		return append(b, byte(v))
	case v < 16384:
		return append(b, byte(0x40|(v>>8)), byte(v))
	case v < 1073741824:
		return append(b, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b,
			byte(0xC0|(v>>56)), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func readVarInt(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	prefix := b[0] >> 6
	length := 1 << prefix
	if len(b) < length {
		return 0, 0, io.ErrUnexpectedEOF
	}
	val := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		val = (val << 8) | uint64(b[i])
	}
	return val, length, nil
}

func decodeH3DataLen(raw []byte) (int, error) {
	pos := 0
	totalData := 0
	sawHeaders := false
	for pos < len(raw) {
		fType, n1, err := readVarInt(raw[pos:])
		if err != nil {
			return 0, err
		}
		pos += n1
		fLen, n2, err := readVarInt(raw[pos:])
		if err != nil {
			return 0, err
		}
		pos += n2
		if uint64(len(raw)-pos) < fLen {
			return 0, io.ErrUnexpectedEOF
		}
		if fType == 0x01 {
			sawHeaders = true
		} else if fType == 0x00 {
			totalData += int(fLen)
		}
		pos += int(fLen)
	}
	if !sawHeaders {
		return 0, fmt.Errorf("missing H3 HEADERS frame")
	}
	return totalData, nil
}

func buildH3GetFrame(path string) []byte {
	var qpack []byte
	qpack = append(qpack, 0x00, 0x00, 0xD1, 0xD7)
	qpack = append(qpack, 0x50, 0x09)
	qpack = append(qpack, []byte("localhost")...)
	qpack = append(qpack, 0x51, byte(len(path)))
	qpack = append(qpack, []byte(path)...)

	var frame []byte
	frame = appendVarInt(frame, 0x01)
	frame = appendVarInt(frame, uint64(len(qpack)))
	frame = append(frame, qpack...)
	return frame
}

func percentileUs(samplesNs []int64, pct float64) float64 {
	if len(samplesNs) == 0 {
		return 0
	}
	idx := int(float64(len(samplesNs)-1) * pct)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(samplesNs) {
		idx = len(samplesNs) - 1
	}
	return float64(samplesNs[idx]) / 1000.0
}

func dialFast(ctx context.Context, addr string, tlsCfg *tls.Config, qcfg *quic.Config) (quic.Connection, *net.UDPConn, error) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, nil, err
	}
	_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
	_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)
	raddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		_ = udpConn.Close()
		return nil, nil, err
	}
	conn, err := quic.Dial(ctx, udpConn, raddr, tlsCfg, qcfg)
	if err != nil {
		_ = udpConn.Close()
		return nil, nil, err
	}
	return conn, udpConn, nil
}

func main() {
	addr := flag.String("addr", "127.0.0.1:4450", "target host:port")
	mode := flag.String("mode", "handshake_churn", "benchmark mode")
	caPath := flag.String("ca", "", "root CA PEM path")
	cliCertPath := flag.String("cert", "", "optional client fullchain PEM")
	cliKeyPath := flag.String("key", "", "optional client key PEM")
	conns := flag.Int("conns", 32, "concurrency / persistent connections")
	opsPerConn := flag.Int("ops", 500, "operations per worker/connection")
	h3ResponseBeforeFIN := flag.Bool("h3-response-before-fin", false, "require HTTP/3 response bytes before closing the request stream")
	sockets := flag.Int("sockets", 0, "optional multiplexed client UDP sockets for hold_conns (0 = 1 UDP socket/conn)")
	holdReadyFile := flag.String("ready-file", "", "ready marker file for hold_conns")
	holdStopFile := flag.String("stop-file", "", "stop marker file for hold_conns")
	flag.Parse()
	if *h3ResponseBeforeFIN && *mode != "h3_static_128k" {
		fmt.Fprintln(os.Stderr, "-h3-response-before-fin requires h3_static_128k")
		os.Exit(2)
	}

	caPEM, err := os.ReadFile(*caPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read CA: %v\n", err)
		os.Exit(1)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		fmt.Fprintln(os.Stderr, "failed to parse CA PEM")
		os.Exit(1)
	}

	var cliCerts []tls.Certificate
	if *cliCertPath != "" && *cliKeyPath != "" {
		kp, kErr := tls.LoadX509KeyPair(*cliCertPath, *cliKeyPath)
		if kErr != nil {
			fmt.Fprintf(os.Stderr, "load client keypair: %v\n", kErr)
			os.Exit(1)
		}
		cliCerts = []tls.Certificate{kp}
	}

	alpn := "spark-quic"
	if *mode == "h3_healthz" || *mode == "h3_static_128k" || *mode == "hold_conns" {
		alpn = "h3"
	}

	makeTLS := func() *tls.Config {
		return &tls.Config{
			RootCAs:      roots,
			Certificates: cliCerts,
			ServerName:   "localhost",
			NextProtos:   []string{alpn},
			MinVersion:   tls.VersionTLS13,
		}
	}
	idleTimeout := 20 * time.Second
	if *mode == "hold_conns" {
		idleTimeout = 90 * time.Second
	}
	qcfg := &quic.Config{
		MaxIdleTimeout:        idleTimeout,
		MaxIncomingStreams:    100,
		MaxIncomingUniStreams: 100,
	}

	if *mode == "hold_conns" {
		type held struct {
			c quic.Connection
			u *net.UDPConn
		}
		var trs []*quic.Transport
		if *sockets > 0 {
			trs = make([]*quic.Transport, *sockets)
			for sIdx := 0; sIdx < *sockets; sIdx++ {
				uc, uErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
				if uErr != nil {
					fmt.Fprintf(os.Stderr, "hold_conns listen %d: %v\n", sIdx, uErr)
					os.Exit(1)
				}
				_ = uc.SetReadBuffer(4 * 1024 * 1024)
				_ = uc.SetWriteBuffer(4 * 1024 * 1024)
				trs[sIdx] = &quic.Transport{Conn: uc}
			}
		}
		raddr, rErr := net.ResolveUDPAddr("udp4", *addr)
		if rErr != nil {
			fmt.Fprintf(os.Stderr, "resolve %s: %v\n", *addr, rErr)
			os.Exit(1)
		}

		var mu sync.Mutex
		opened := make([]held, 0, *conns)
		var wg sync.WaitGroup
		semCap := 16
		if *sockets > 0 {
			semCap = 64
		}
		sem := make(chan struct{}, semCap)
		var errCnt atomic.Int64

		t0 := time.Now()
		for i := 0; i < *conns; i++ {
			wg.Add(1)
			sem <- struct{}{}
			go func(idx int) {
				defer wg.Done()
				defer func() { <-sem }()
				var c quic.Connection
				var u *net.UDPConn
				var dErr error
				for attempt := 0; attempt < 2; attempt++ {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					if len(trs) > 0 {
						c, dErr = trs[idx%len(trs)].Dial(ctx, raddr, makeTLS(), qcfg)
					} else {
						c, u, dErr = dialFast(ctx, *addr, makeTLS(), qcfg)
					}
					cancel()
					if dErr == nil {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if dErr != nil {
					if errCnt.Add(1) == 1 {
						fmt.Fprintf(os.Stderr, "[hold_conns] dial err: %v\n", dErr)
					}
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				ctrl, sErr := c.OpenUniStreamSync(ctx)
				if sErr == nil {
					_, _ = ctrl.Write([]byte{0x00, 0x04, 0x00})
				}
				s, sErr := c.OpenStreamSync(ctx)
				if sErr != nil {
					_ = c.CloseWithError(0, "err")
					if u != nil {
						_ = u.Close()
					}
					errCnt.Add(1)
					return
				}
				req := buildH3GetFrame("/healthz")
				_, _ = s.Write(req)
				_ = s.Close()
				_, _ = io.ReadAll(s)

				mu.Lock()
				opened = append(opened, held{c: c, u: u})
				mu.Unlock()
			}(i)
		}
		wg.Wait()
		wallMs := float64(time.Since(t0).Nanoseconds()) / 1e6

		if *holdReadyFile != "" {
			_ = os.WriteFile(*holdReadyFile, []byte(fmt.Sprintf("%d", len(opened))), 0644)
		}
		if *holdStopFile != "" {
			for {
				if _, stErr := os.Stat(*holdStopFile); stErr == nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
		for _, h := range opened {
			_ = h.c.CloseWithError(0, "done")
			if h.u != nil {
				_ = h.u.Close()
			}
		}
		for _, tr := range trs {
			_ = tr.Close()
		}
		out, _ := json.Marshal(BenchResult{
			Mode:   *mode,
			Ops:    int64(len(opened)),
			Errors: errCnt.Load(),
			WallMs: wallMs,
		})
		fmt.Println(string(out))
		return
	}

	totalOps := (*conns) * (*opsPerConn)
	latencies := make([]int64, totalOps)
	var okOps atomic.Int64
	var errOps atomic.Int64
	var bytesRx atomic.Int64
	var bytesTx atomic.Int64

	isChurn := (*mode == "handshake_churn" || *mode == "retry_churn" || *mode == "mtls_churn")

	startWall := time.Now()
	var wg sync.WaitGroup

	if isChurn {
		probe := []byte("hello-bench-1rtt")
		want := append([]byte("QUIC ECHO: "), probe...)
		for w := 0; w < *conns; w++ {
			wg.Add(1)
			go func(wid int) {
				defer wg.Done()
				base := wid * (*opsPerConn)
				buf := make([]byte, 256)
				for k := 0; k < *opsPerConn; k++ {
					opStart := time.Now()
					ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
					c, u, dErr := dialFast(ctx, *addr, makeTLS(), qcfg)
					if dErr != nil {
						cancel()
						errOps.Add(1)
						continue
					}
					s, sErr := c.OpenStreamSync(ctx)
					if sErr != nil {
						_ = c.CloseWithError(0, "err")
						_ = u.Close()
						cancel()
						errOps.Add(1)
						continue
					}
					_, _ = s.Write(probe)
					_ = s.Close()
					n, rErr := io.ReadFull(s, buf[:len(want)])
					_ = c.CloseWithError(0, "done")
					_ = u.Close()
					cancel()
					if rErr != nil || n != len(want) || !bytes.Equal(buf[:n], want) {
						errOps.Add(1)
						continue
					}
					latencies[base+k] = time.Since(opStart).Nanoseconds()
					bytesTx.Add(int64(len(probe)))
					bytesRx.Add(int64(n))
					okOps.Add(1)
				}
			}(w)
		}
	} else {
		var payload []byte
		var wantRaw []byte
		var h3Req []byte
		var wantH3Bytes int

		switch *mode {
		case "stream_echo_64b":
			payload = bytes.Repeat([]byte("S"), 64)
			wantRaw = append([]byte("QUIC ECHO: "), payload...)
		case "stream_echo_4k":
			payload = bytes.Repeat([]byte("K"), 4096)
			wantRaw = append([]byte("QUIC ECHO: "), payload...)
		case "h3_healthz":
			h3Req = buildH3GetFrame("/healthz")
			wantH3Bytes = 40
		case "h3_static_128k":
			h3Req = buildH3GetFrame("/asset.bin")
			wantH3Bytes = 131072
		default:
			fmt.Fprintf(os.Stderr, "unknown mode: %s\n", *mode)
			os.Exit(1)
		}

		// Establish persistent connections first, then measure steady-state multiplexed stream load
		connsList := make([]quic.Connection, *conns)
		udpList := make([]*net.UDPConn, *conns)
		for i := 0; i < *conns; i++ {
			var c quic.Connection
			var u *net.UDPConn
			var dErr error
			for attempt := 0; attempt < 3; attempt++ {
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				c, u, dErr = dialFast(ctx, *addr, makeTLS(), qcfg)
				cancel()
				if dErr == nil {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if dErr != nil {
				fmt.Fprintf(os.Stderr, "persistent dial %d failed: %v\n", i, dErr)
				os.Exit(1)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			if alpn == "h3" {
				ctrl, cErr := c.OpenUniStreamSync(ctx)
				if cErr == nil {
					_, _ = ctrl.Write([]byte{0x00, 0x04, 0x00})
				}
			}
			cancel()
			connsList[i] = c
			udpList[i] = u
		}

		startWall = time.Now()
		for w := 0; w < *conns; w++ {
			wg.Add(1)
			go func(wid int) {
				defer wg.Done()
				c := connsList[wid]
				base := wid * (*opsPerConn)
				// Pipeline up to 4 concurrent streams per connection (128 in-flight across 32 connections)
				const pipe = 4
				var inner sync.WaitGroup
				workCh := make(chan int, *opsPerConn)
				for k := 0; k < *opsPerConn; k++ {
					workCh <- k
				}
				close(workCh)

				for p := 0; p < pipe; p++ {
					inner.Add(1)
					go func() {
						defer inner.Done()
						for k := range workCh {
							opStart := time.Now()
							ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
							s, sErr := c.OpenStreamSync(ctx)
							if sErr != nil {
								cancel()
								if errOps.Add(1) == 1 {
									fmt.Fprintf(os.Stderr, "[bench_loadgen %s] OpenStreamSync err: %v\n", *mode, sErr)
								}
								continue
							}
							if alpn == "h3" {
								if _, wErr := s.Write(h3Req); wErr != nil {
									_ = s.Close()
									cancel()
									if errOps.Add(1) == 1 {
										fmt.Fprintf(os.Stderr, "[bench_loadgen %s] Write err: %v\n", *mode, wErr)
									}
									continue
								}
								var prefix []byte
								if *h3ResponseBeforeFIN {
									_ = s.SetReadDeadline(time.Now().Add(8 * time.Second))
									var first [1]byte
									if _, err := io.ReadFull(s, first[:]); err != nil {
										s.CancelRead(0)
										s.CancelWrite(0)
										cancel()
										if errOps.Add(1) == 1 {
											fmt.Fprintf(os.Stderr, "[bench_loadgen %s] no response before request FIN: %v\n", *mode, err)
										}
										continue
									}
									prefix = first[:]
								}
								_ = s.Close()
								raw, rErr := io.ReadAll(s)
								cancel()
								if rErr != nil {
									if errOps.Add(1) == 1 {
										fmt.Fprintf(os.Stderr, "[bench_loadgen %s] ReadAll err: %v\n", *mode, rErr)
									}
									continue
								}
								if len(prefix) != 0 {
									raw = append(prefix, raw...)
								}
								dLen, dErr := decodeH3DataLen(raw)
								if dErr != nil || dLen != wantH3Bytes {
									if errOps.Add(1) == 1 {
										fmt.Fprintf(os.Stderr, "[bench_loadgen %s] stream=%d decode err=%v dLen=%d want=%d rawLen=%d rawPrefix=%x\n",
											*mode, s.StreamID(), dErr, dLen, wantH3Bytes, len(raw), raw[:min(len(raw), 32)])
									}
									continue
								}
								latencies[base+k] = time.Since(opStart).Nanoseconds()
								bytesTx.Add(int64(len(h3Req)))
								bytesRx.Add(int64(dLen))
								okOps.Add(1)
							} else {
								if _, wErr := s.Write(payload); wErr != nil {
									_ = s.Close()
									cancel()
									errOps.Add(1)
									continue
								}
								_ = s.Close()
								raw, rErr := io.ReadAll(s)
								cancel()
								if rErr != nil || !bytes.Equal(raw, wantRaw) {
									errOps.Add(1)
									continue
								}
								latencies[base+k] = time.Since(opStart).Nanoseconds()
								bytesTx.Add(int64(len(payload)))
								bytesRx.Add(int64(len(raw)))
								okOps.Add(1)
							}
						}
					}()
				}
				inner.Wait()
			}(w)
		}
		wg.Wait()
		elapsed := time.Since(startWall)

		for i := 0; i < *conns; i++ {
			_ = connsList[i].CloseWithError(0, "done")
			_ = udpList[i].Close()
		}

		valid := make([]int64, 0, okOps.Load())
		for _, v := range latencies {
			if v > 0 {
				valid = append(valid, v)
			}
		}
		sort.Slice(valid, func(i, j int) bool { return valid[i] < valid[j] })
		wallSec := elapsed.Seconds()
		res := BenchResult{
			Mode:      *mode,
			Ops:       okOps.Load(),
			Errors:    errOps.Load(),
			BytesRx:   bytesRx.Load(),
			BytesTx:   bytesTx.Load(),
			WallMs:    wallSec * 1000.0,
			OpsPerSec: float64(okOps.Load()) / wallSec,
			MiBPerSec: (float64(bytesRx.Load()+bytesTx.Load()) / (1024.0 * 1024.0)) / wallSec,
			P50Us:     percentileUs(valid, 0.50),
			P95Us:     percentileUs(valid, 0.95),
			P99Us:     percentileUs(valid, 0.99),
		}
		out, _ := json.Marshal(res)
		fmt.Println(string(out))
		return
	}

	wg.Wait()
	elapsed := time.Since(startWall)
	valid := make([]int64, 0, okOps.Load())
	for _, v := range latencies {
		if v > 0 {
			valid = append(valid, v)
		}
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i] < valid[j] })
	wallSec := elapsed.Seconds()
	res := BenchResult{
		Mode:      *mode,
		Ops:       okOps.Load(),
		Errors:    errOps.Load(),
		BytesRx:   bytesRx.Load(),
		BytesTx:   bytesTx.Load(),
		WallMs:    wallSec * 1000.0,
		OpsPerSec: float64(okOps.Load()) / wallSec,
		MiBPerSec: (float64(bytesRx.Load()+bytesTx.Load()) / (1024.0 * 1024.0)) / wallSec,
		P50Us:     percentileUs(valid, 0.50),
		P95Us:     percentileUs(valid, 0.95),
		P99Us:     percentileUs(valid, 0.99),
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}
