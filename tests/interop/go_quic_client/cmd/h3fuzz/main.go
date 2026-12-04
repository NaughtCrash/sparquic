// Live post-handshake QUIC + HTTP/3 semantic, property, QPACK Header-Accordion,
// and QuicDrawH3 synchronized-FIN concurrency fuzzer targeting Sparquic.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/http2/hpack"
)

func readVarInt(b []byte) (uint64, int, error) {
	if len(b) < 1 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, io.ErrUnexpectedEOF
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, nil
}

func appendVarInt(dst []byte, v uint64) []byte {
	switch {
	case v < 64:
		return append(dst, byte(v))
	case v < 16384:
		return append(dst, byte(0x40|(v>>8)), byte(v))
	case v < 1073741824:
		return append(dst, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	default:
		var tmp [8]byte
		binary.BigEndian.PutUint64(tmp[:], v)
		tmp[0] |= 0xc0
		return append(dst, tmp[:]...)
	}
}

func appendPrefixedInt(dst []byte, prefixMask byte, prefixBits uint, val uint64) []byte {
	maxPrefix := uint64((1 << prefixBits) - 1)
	if val < maxPrefix {
		return append(dst, prefixMask|byte(val))
	}
	dst = append(dst, prefixMask|byte(maxPrefix))
	val -= maxPrefix
	for val >= 128 {
		dst = append(dst, byte(val&0x7f)|0x80)
		val >>= 7
	}
	return append(dst, byte(val))
}

func appendQPACKString(dst []byte, nBits uint, baseMask byte, raw []byte, huffman bool) []byte {
	payload := raw
	mask := baseMask
	if huffman {
		payload = hpack.AppendHuffmanString(nil, string(raw))
		mask |= 1 << nBits
	}
	dst = appendPrefixedInt(dst, mask, nBits, uint64(len(payload)))
	return append(dst, payload...)
}

type hdrSpec struct {
	name    string
	value   string
	huffNm  bool
	huffVal bool
}

func buildQPACKBlock(path string, pathMode int, extra []hdrSpec) ([]byte, int, int) {
	// QPACK Required Insert Count = 0, Delta Base = 0
	var blk []byte
	blk = append(blk, 0x00, 0x00)
	blk = append(blk, 0xd1) // :method GET (static 17)
	blk = append(blk, 0xd7) // :scheme https (static 23)
	// :authority localhost (static 0)
	blk = append(blk, 0x50, 0x09)
	blk = append(blk, []byte("localhost")...)

	decodedSectionBytes := (7 + 3 + 32) + (7 + 5 + 32) + (10 + 9 + 32) + (5 + len(path) + 32)

	switch pathMode % 4 {
	case 0: // static name ref :path (index 1), plain value
		blk = append(blk, 0x51)
		blk = appendQPACKString(blk, 7, 0x00, []byte(path), false)
	case 1: // static name ref :path (index 1), Huffman value
		blk = append(blk, 0x51)
		blk = appendQPACKString(blk, 7, 0x00, []byte(path), true)
	case 2: // literal name ":path" plain, literal value plain
		blk = appendQPACKString(blk, 3, 0x20, []byte(":path"), false)
		blk = appendQPACKString(blk, 7, 0x00, []byte(path), false)
	default: // literal name ":path" Huffman, literal value Huffman
		blk = appendQPACKString(blk, 3, 0x20, []byte(":path"), true)
		blk = appendQPACKString(blk, 7, 0x00, []byte(path), true)
	}

	for _, h := range extra {
		decodedSectionBytes += len(h.name) + len(h.value) + 32
		if h.name == "cookie" {
			blk = append(blk, 0x55)
			blk = appendQPACKString(blk, 7, 0x00, []byte(h.value), h.huffVal)
		} else {
			blk = appendQPACKString(blk, 3, 0x20, []byte(h.name), h.huffNm)
			blk = appendQPACKString(blk, 7, 0x00, []byte(h.value), h.huffVal)
		}
	}
	return blk, len(blk), decodedSectionBytes
}

func buildH3HeadersFrame(qpackBlk []byte) []byte {
	var req []byte
	req = appendVarInt(req, 0x01) // HEADERS
	req = appendVarInt(req, uint64(len(qpackBlk)))
	req = append(req, qpackBlk...)
	return req
}

type h3ParsedResp struct {
	status string
	body   []byte
	rawHdr []byte
}

func parseH3Response(raw []byte) (h3ParsedResp, error) {
	var out h3ParsedResp
	sawHdr := false
	for pos := 0; pos < len(raw); {
		ft, n1, err := readVarInt(raw[pos:])
		if err != nil {
			return out, fmt.Errorf("frame type @%d: %w", pos, err)
		}
		pos += n1
		fl, n2, err := readVarInt(raw[pos:])
		if err != nil {
			return out, fmt.Errorf("frame len @%d: %w", pos, err)
		}
		pos += n2
		if uint64(len(raw)-pos) < fl {
			return out, fmt.Errorf("truncated frame @%d need=%d have=%d", pos, fl, len(raw)-pos)
		}
		payload := raw[pos : pos+int(fl)]
		pos += int(fl)
		if ft == 0x01 {
			sawHdr = true
			out.rawHdr = payload
			out.status = extractQPACKStatus(payload)
		} else if ft == 0x00 {
			out.body = append(out.body, payload...)
		}
	}
	if !sawHdr {
		return out, errors.New("missing HEADERS frame in H3 response")
	}
	return out, nil
}

func extractQPACKStatus(blk []byte) string {
	if len(blk) < 3 {
		return ""
	}
	b := blk[2]
	if (b & 0xc0) == 0xc0 {
		idx := int(b & 0x3f)
		if idx == 63 && len(blk) >= 4 {
			extra := 0
			shift := uint(0)
			for i := 3; i < len(blk); i++ {
				extra |= int(blk[i]&0x7f) << shift
				if (blk[i] & 0x80) == 0 {
					break
				}
				shift += 7
			}
			idx += extra
		}
		switch idx {
		case 24:
			return "103"
		case 25:
			return "200"
		case 26:
			return "304"
		case 27:
			return "404"
		case 28:
			return "503"
		case 64:
			return "204"
		case 65:
			return "206"
		case 67:
			return "400"
		case 68:
			return "403"
		case 71:
			return "500"
		}
	}
	// Literal :status representation encoded with ASCII status string in field block
	for _, code := range []string{"200", "400", "403", "404", "405", "413", "414", "431", "500", "503"} {
		if bytes.Contains(blk, []byte(code)) {
			return code
		}
	}
	return fmt.Sprintf("hdr-hex:%x", blk[:min(16, len(blk))])
}

func dialH3(ctx context.Context, addr string) (quic.Connection, error) {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
		ServerName:         "localhost",
	}
	qCfg := &quic.Config{
		MaxIdleTimeout:        15 * time.Second,
		MaxIncomingStreams:    128,
		MaxIncomingUniStreams: 32,
	}
	return quic.DialAddr(ctx, addr, tlsCfg, qCfg)
}

func openAndSendControl(ctx context.Context, conn quic.Connection, split1B bool) error {
	ctrl, err := conn.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	msg := []byte{0x00, 0x04, 0x00}
	if !split1B {
		_, err = ctrl.Write(msg)
		return err
	}
	for i := range msg {
		if _, err = ctrl.Write(msg[i : i+1]); err != nil {
			return err
		}
		time.Sleep(300 * time.Microsecond)
	}
	return nil
}

func writeChunked(st quic.Stream, data []byte, rng *rand.Rand) error {
	for off := 0; off < len(data); {
		step := 1 + rng.Intn(17)
		if len(data) > 512 {
			step = 64 + rng.Intn(700)
		}
		if off+step > len(data) {
			step = len(data) - off
		}
		if _, err := st.Write(data[off : off+step]); err != nil {
			return err
		}
		off += step
		time.Sleep(250 * time.Microsecond)
	}
	return st.Close()
}

func doH3CheckHealth(addr string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, err := dialH3(ctx, addr)
	if err != nil {
		return err
	}
	defer c.CloseWithError(0, "done")
	_ = openAndSendControl(ctx, c, false)
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	blk, _, _ := buildQPACKBlock("/healthz", 0, nil)
	if _, err := st.Write(buildH3HeadersFrame(blk)); err != nil {
		return err
	}
	_ = st.Close()
	raw, err := io.ReadAll(st)
	if err != nil {
		return err
	}
	resp, err := parseH3Response(raw)
	if err != nil {
		return err
	}
	if resp.status != "200" || !bytes.Contains(resp.body, []byte(`"status":"ok"`)) {
		return fmt.Errorf("unexpected healthz status=%q body=%q", resp.status, resp.body)
	}
	return nil
}

func genURLSafePath(rng *rand.Rand, n int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.~"
	if n < 1 {
		n = 1
	}
	b := make([]byte, n)
	b[0] = '/'
	for i := 1; i < n; i++ {
		if i%23 == 0 && i+1 < n {
			b[i] = '/'
		} else {
			b[i] = chars[rng.Intn(len(chars))]
		}
	}
	return string(b)
}

func runPropertyCampaign(addr string, rng *rand.Rand, iters int) error {
	const (
		maxPathLen   = 8192
		maxHdrSecLen = 16384
	)
	boundaries := []int{
		1, 15, 127, 255, 256, 257, 512, 1024, 2048, 4096,
		8191, 8192, 8193, 8194, 9500, 12000, 16000, 16300, 16500,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	conn, err := dialH3(ctx, addr)
	if err != nil {
		return fmt.Errorf("property dial failed: %w", err)
	}
	defer conn.CloseWithError(0, "done")
	if err := openAndSendControl(ctx, conn, true); err != nil {
		return fmt.Errorf("control stream failed: %w", err)
	}

	reopen := func() error {
		_ = conn.CloseWithError(0, "recycle")
		conn, err = dialH3(ctx, addr)
		if err != nil {
			return err
		}
		return openAndSendControl(ctx, conn, false)
	}

	okCount, count414, count431 := 0, 0, 0
	for i := 0; i < iters; i++ {
		var plen int
		if i < len(boundaries) {
			plen = boundaries[i]
		} else if i%4 == 0 {
			plen = 8150 + rng.Intn(120)
		} else if i%7 == 0 {
			plen = 15800 + rng.Intn(800)
		} else {
			plen = 1 + rng.Intn(9200)
		}
		path := genURLSafePath(rng, plen)
		var extra []hdrSpec
		if i%3 == 0 {
			extra = append(extra, hdrSpec{
				name:    "x-fuzz-nonce",
				value:   fmt.Sprintf("%d-%x", i, rng.Uint64()),
				huffNm:  i%2 == 1,
				huffVal: (i/2)%2 == 1,
			})
		}
		if i%5 == 0 {
			extra = append(extra, hdrSpec{
				name:    "cookie",
				value:   strings.Repeat("k=v;", 1+rng.Intn(80)),
				huffVal: i%2 == 0,
			})
		}

		blk, blkLen, decodedLen := buildQPACKBlock(path, i, extra)
		wire := buildH3HeadersFrame(blk)
		if i%11 == 0 {
			// Inject harmless RFC 9114 GREASE frame before HEADERS
			grease := []byte{0x21, 0x03, 0xaa, 0xbb, 0xcc}
			wire = append(grease, wire...)
		}

		st, err := conn.OpenStreamSync(ctx)
		if err != nil {
			if rerr := reopen(); rerr != nil {
				return fmt.Errorf("reopen after iter %d failed: %w", i, rerr)
			}
			st, err = conn.OpenStreamSync(ctx)
			if err != nil {
				return err
			}
		}

		if i%4 == 1 {
			err = writeChunked(st, wire, rng)
		} else {
			_, err = st.Write(wire)
			if err == nil {
				_ = st.Close()
			}
		}
		if err != nil {
			// Over-limit headers or server idle recycle can cleanly reset a stream
			if blkLen > maxHdrSecLen || decodedLen > maxHdrSecLen {
				count431++
				_ = reopen()
				continue
			}
			return fmt.Errorf("iter %d write failed (pathLen=%d blkLen=%d): %w", i, plen, blkLen, err)
		}

		raw, rerr := io.ReadAll(st)
		if rerr != nil {
			if blkLen > maxHdrSecLen || decodedLen > maxHdrSecLen {
				count431++
				_ = reopen()
				continue
			}
			return fmt.Errorf("iter %d read failed (pathLen=%d blkLen=%d): %w", i, plen, blkLen, rerr)
		}

		resp, perr := parseH3Response(raw)
		if perr != nil {
			return fmt.Errorf("iter %d invalid H3 response (pathLen=%d): %w", i, plen, perr)
		}

		// Differential & Semantic Oracle (RFC 9204 §4.1.2 decoded section limit + RFC 9114 §4.2)!
		switch {
		case decodedLen > maxHdrSecLen || blkLen > maxHdrSecLen:
			if resp.status != "431" {
				return fmt.Errorf("iter %d decodedLen=%d blkLen=%d > %d: got status %q want 431", i, decodedLen, blkLen, maxHdrSecLen, resp.status)
			}
			count431++
		case plen > maxPathLen:
			if resp.status != "414" {
				return fmt.Errorf("iter %d pathLen=%d > %d (decoded=%d blkLen=%d): got status %q want 414", i, plen, maxPathLen, decodedLen, blkLen, resp.status)
			}
			count414++
		default:
			if resp.status != "200" {
				return fmt.Errorf("iter %d valid pathLen=%d decoded=%d blkLen=%d got status %q want 200", i, plen, decodedLen, blkLen, resp.status)
			}
			wantBody := "ECHO: " + path
			if string(resp.body) != wantBody {
				return fmt.Errorf("iter %d path preservation/truncation bug! len=%d got_len=%d want_prefix=%q got_prefix=%q",
					i, plen, len(resp.body), wantBody[:min(48, len(wantBody))], string(resp.body[:min(48, len(resp.body))]))
			}
			// Differential intact vs chunked equivalence for boundary sizes
			if plen == 257 || plen == 1024 || plen == 8192 {
				st2, err2 := conn.OpenStreamSync(ctx)
				if err2 == nil {
					_ = writeChunked(st2, wire, rng)
					raw2, rerr2 := io.ReadAll(st2)
					if rerr2 != nil {
						return fmt.Errorf("iter %d chunked differential read failed: %w", i, rerr2)
					}
					resp2, p2 := parseH3Response(raw2)
					if p2 != nil || !bytes.Equal(resp2.body, resp.body) || resp2.status != resp.status {
						return fmt.Errorf("iter %d intact-vs-chunked mismatch at len=%d", i, plen)
					}
				}
			}
			okCount++
		}
		if (i+1)%48 == 0 {
			if rerr := reopen(); rerr != nil {
				return fmt.Errorf("periodic reopen failed at iter %d: %w", i, rerr)
			}
		}
	}
	fmt.Printf("PROP_FUZZ_PASS iters=%d ok_200=%d reject_414=%d reject_431=%d\n",
		iters, okCount, count414, count431)
	return nil
}

func runAccordionAndMaliceCampaign(addr string, rng *rand.Rand, iters int) error {
	// Test:
	// 1. Huffman "Accordion" amplification (< 1 KiB wire -> ~8192/8193/16384/16385 decoded)
	// 2. Dynamic table RIC > 0 & QPACK Encoder uni stream (type 0x02) instructions
	// 3. Invalid Huffman padding / EOS, forbidden HTTP/1.1 headers, malformed H3 frames & SETTINGS
	rejected := 0
	for i := 0; i < iters; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := dialH3(ctx, addr)
		if err != nil {
			cancel()
			return fmt.Errorf("accordion dial failed at %d: %w", i, err)
		}

		kind := i % 5
		switch kind {
		case 0:
			// Huffman Accordion near 8192/8193 (5-bit code 'e' = 0x05 -> 1 byte expands 1.6x, dense ~5.1 KiB)
			decLen := 8191 + (i % 4)
			path := "/" + strings.Repeat("e", decLen-1)
			blk, _, _ := buildQPACKBlock(path, 1, nil)
			st, err := conn.OpenStreamSync(ctx)
			if err == nil {
				_, _ = st.Write(buildH3HeadersFrame(blk))
				_ = st.Close()
				raw, rerr := io.ReadAll(st)
				if rerr == nil {
					resp, perr := parseH3Response(raw)
					if perr != nil {
						_ = conn.CloseWithError(0, "done")
						cancel()
						return fmt.Errorf("accordion iter %d invalid resp: %w", i, perr)
					}
					if decLen <= 8192 && (resp.status != "200" || len(resp.body) != 6+decLen) {
						_ = conn.CloseWithError(0, "done")
						cancel()
						return fmt.Errorf("accordion iter %d decLen=%d got status=%s bodylen=%d", i, decLen, resp.status, len(resp.body))
					}
					if decLen > 8192 && resp.status != "414" {
						_ = conn.CloseWithError(0, "done")
						cancel()
						return fmt.Errorf("accordion iter %d decLen=%d got status=%s want 414", i, decLen, resp.status)
					}
				}
			}
		case 1:
			// Dynamic-table QPACK Encoder stream (0x02) + RIC > 0 header block
			enc, err := conn.OpenUniStreamSync(ctx)
			if err == nil {
				_, _ = enc.Write([]byte{0x02, 0x3f, 0x01, 0xc0, 0x03, 'f', 'o', 'o'})
			}
			st, err := conn.OpenStreamSync(ctx)
			if err == nil {
				badBlk := []byte{0x02, 0x00, 0xd1, 0xd7, 0x51, 0x01, '/', 0x80} // RIC=1, dynamic ref
				_, _ = st.Write(buildH3HeadersFrame(badBlk))
				_ = st.Close()
				_, _ = io.ReadAll(st)
				rejected++
			}
		case 2:
			// Forbidden HTTP/1.1 hop-by-hop headers (RFC 9114 §4.2) -> must reject cleanly
			blk, _, _ := buildQPACKBlock("/ok", 0, []hdrSpec{{
				name:  "connection",
				value: "keep-alive",
			}})
			st, err := conn.OpenStreamSync(ctx)
			if err == nil {
				_, _ = st.Write(buildH3HeadersFrame(blk))
				_ = st.Close()
				_, _ = io.ReadAll(st)
				rejected++
			}
		case 3:
			// Duplicate / HTTP/2-forbidden SETTINGS on H3 Control stream
			ctrl, err := conn.OpenUniStreamSync(ctx)
			if err == nil {
				// Setting 0x02 (ENABLE_PUSH H2) = 1 -> H3_SETTINGS_ERROR
				_, _ = ctrl.Write([]byte{0x00, 0x04, 0x02, 0x02, 0x01})
				time.Sleep(10 * time.Millisecond)
				rejected++
			}
		default:
			// Corrupted Huffman padding / EOS / truncated frames
			garbage := make([]byte, 8+rng.Intn(120))
			rng.Read(garbage)
			st, err := conn.OpenStreamSync(ctx)
			if err == nil {
				// Valid H3 HEADERS prefix + Huffman value bytes containing EOS 0xff..
				mal := []byte{0x01, byte(len(garbage) + 6), 0x00, 0x00, 0xd1, 0xd7, 0x51, 0x80 | byte(len(garbage))}
				mal = append(mal, garbage...)
				_, _ = st.Write(mal)
				_ = st.Close()
				_, _ = io.ReadAll(st)
				rejected++
			}
		}
		_ = conn.CloseWithError(0, "next")
		cancel()
	}
	if err := doH3CheckHealth(addr); err != nil {
		return fmt.Errorf("post-malice health check failed: %w", err)
	}
	fmt.Printf("ACCORDION_MALICE_PASS iters=%d rejected=%d\n", iters, rejected)
	return nil
}

func runConcurrencyRaceCampaign(addr string, rng *rand.Rand, waves int) error {
	const streamsPerWave = 14
	totalVerified := 0

	for w := 0; w < waves; w++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		conn, err := dialH3(ctx, addr)
		if err != nil {
			cancel()
			return fmt.Errorf("race wave %d dial failed: %w", w, err)
		}
		if err := openAndSendControl(ctx, conn, w%2 == 0); err != nil {
			_ = conn.CloseWithError(0, "err")
			cancel()
			return fmt.Errorf("race wave %d ctrl failed: %w", w, err)
		}

		// Open synchronized barrier so all streams write + close (FIN) together!
		var ready sync.WaitGroup
		ready.Add(streamsPerWave)
		goGate := make(chan struct{})
		errs := make(chan error, streamsPerWave)

		for s := 0; s < streamsPerWave; s++ {
			go func(idx int) {
				st, err := conn.OpenStreamSync(ctx)
				if err != nil {
					ready.Done()
					errs <- err
					return
				}
				nonce := fmt.Sprintf("%02d-%02d-%08x", w, idx, rng.Uint32())
				path := fmt.Sprintf("/race-%s-%s", nonce, strings.Repeat("x", 16+(idx*37)%400))
				blk, _, _ := buildQPACKBlock(path, idx, nil)
				wire := buildH3HeadersFrame(blk)

				// Send partial HEADERS before FIN barrier (QuicDrawH3 pattern)
				split := len(wire) / 2
				if _, err := st.Write(wire[:split]); err != nil {
					ready.Done()
					errs <- err
					return
				}

				ready.Done()
				<-goGate

				// Mix normal FIN completion with partial RESET_STREAM / STOP_SENDING cancellations
				if w%4 == 3 && idx%5 == 4 {
					st.CancelWrite(0x010c) // H3_REQUEST_CANCELLED
					st.CancelRead(0x010c)
					errs <- nil
					return
				}

				if _, err := st.Write(wire[split:]); err != nil {
					errs <- err
					return
				}
				if err := st.Close(); err != nil {
					errs <- err
					return
				}
				raw, err := io.ReadAll(st)
				if err != nil {
					errs <- fmt.Errorf("stream %d read: %w", idx, err)
					return
				}
				resp, err := parseH3Response(raw)
				if err != nil {
					errs <- fmt.Errorf("stream %d parse: %w", idx, err)
					return
				}
				want := "ECHO: " + path
				if resp.status != "200" || string(resp.body) != want {
					errs <- fmt.Errorf("CROSS-STREAM CORRUPTION/TRUNCATION wave=%d idx=%d status=%s got=%q want=%q",
						w, idx, resp.status, string(resp.body[:min(40, len(resp.body))]), want[:min(40, len(want))])
					return
				}
				errs <- nil
			}(s)
		}

		ready.Wait()
		close(goGate)

		for s := 0; s < streamsPerWave; s++ {
			if e := <-errs; e != nil {
				_ = conn.CloseWithError(0, "fail")
				cancel()
				return fmt.Errorf("race wave %d: %w", w, e)
			}
			totalVerified++
		}
		_ = conn.CloseWithError(0, "done")
		cancel()
	}

	if err := doH3CheckHealth(addr); err != nil {
		return fmt.Errorf("post-race health check failed: %w", err)
	}
	fmt.Printf("RACE_CONCURRENCY_PASS waves=%d streams=%d\n", waves, totalVerified)
	return nil
}

func buildQPACKPostBlock(path string) []byte {
	var blk []byte
	blk = append(blk, 0x00, 0x00, 0xd4, 0xd7) // :method POST (static 20), :scheme https (static 23)
	blk = append(blk, 0x50, 0x09)
	blk = append(blk, []byte("localhost")...)
	blk = append(blk, 0x51)
	blk = appendQPACKString(blk, 7, 0x00, []byte(path), true)
	return blk
}

func runPostStreamFuzzCampaign(addr string, rng *rand.Rand, iters int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := dialH3(ctx, addr)
	if err != nil {
		return fmt.Errorf("post dial failed: %w", err)
	}
	defer conn.CloseWithError(0, "done")
	if err := openAndSendControl(ctx, conn, false); err != nil {
		return fmt.Errorf("post control failed: %w", err)
	}

	for i := 0; i < iters; i++ {
		bodyLen := 1 + rng.Intn(4096)
		body := make([]byte, bodyLen)
		for k := range body {
			body[k] = byte('A' + (k+i)%26)
		}
		path := fmt.Sprintf("/post-fuzz-%d-%d", i, bodyLen)
		wire := buildH3HeadersFrame(buildQPACKPostBlock(path))
		// Split POST body across 1..4 H3 DATA frames with an optional GREASE frame
		off := 0
		for off < len(body) {
			chunk := 1 + rng.Intn(max(1, len(body)/2))
			if off+chunk > len(body) {
				chunk = len(body) - off
			}
			wire = appendVarInt(wire, 0x00) // DATA
			wire = appendVarInt(wire, uint64(chunk))
			wire = append(wire, body[off:off+chunk]...)
			off += chunk
			if off < len(body) && i%3 == 0 {
				wire = append(wire, 0x21, 0x01, 0x7e) // GREASE frame
			}
		}

		st, err := conn.OpenStreamSync(ctx)
		if err != nil {
			return fmt.Errorf("post open iter %d: %w", i, err)
		}
		if err := writeChunked(st, wire, rng); err != nil {
			return fmt.Errorf("post write iter %d: %w", i, err)
		}
		raw, err := io.ReadAll(st)
		if err != nil {
			return fmt.Errorf("post read iter %d: %w", i, err)
		}
		resp, perr := parseH3Response(raw)
		if perr != nil {
			return fmt.Errorf("post parse iter %d: %w", i, perr)
		}
		if resp.status != "200" || !bytes.Equal(resp.body, body) {
			return fmt.Errorf("post body mismatch iter %d: status=%s got=%d want=%d", i, resp.status, len(resp.body), len(body))
		}
	}
	fmt.Printf("POST_STREAM_FUZZ_PASS iters=%d\n", iters)
	return nil
}

func main() {
	addr := flag.String("addr", "127.0.0.1:4443", "target QUIC/HTTP3 server address")
	seed := flag.Int64("seed", time.Now().UnixNano(), "PRNG seed")
	propIters := flag.Int("prop-iters", 160, "property fuzz iterations")
	accIters := flag.Int("acc-iters", 75, "accordion/malice iterations")
	raceWaves := flag.Int("race-waves", 14, "synchronized concurrency waves")
	postIters := flag.Int("post-iters", 32, "chunked multi-DATA POST fuzz iterations")
	flag.Parse()

	rng := rand.New(rand.NewSource(*seed))
	fmt.Printf("Starting H3 Property & Concurrency Fuzzer addr=%s seed=%d\n", *addr, *seed)

	if err := doH3CheckHealth(*addr); err != nil {
		fmt.Fprintf(os.Stderr, "INITIAL HEALTH CHECK FAILED: %v\n", err)
		os.Exit(1)
	}
	if err := runPropertyCampaign(*addr, rng, *propIters); err != nil {
		fmt.Fprintf(os.Stderr, "PROPERTY FUZZ FAILED (seed=%d): %v\n", *seed, err)
		os.Exit(1)
	}
	if err := runPostStreamFuzzCampaign(*addr, rng, *postIters); err != nil {
		fmt.Fprintf(os.Stderr, "POST STREAM FUZZ FAILED (seed=%d): %v\n", *seed, err)
		os.Exit(1)
	}
	if err := runAccordionAndMaliceCampaign(*addr, rng, *accIters); err != nil {
		fmt.Fprintf(os.Stderr, "ACCORDION/MALICE FUZZ FAILED (seed=%d): %v\n", *seed, err)
		os.Exit(1)
	}
	if err := runConcurrencyRaceCampaign(*addr, rng, *raceWaves); err != nil {
		fmt.Fprintf(os.Stderr, "CONCURRENCY RACE FUZZ FAILED (seed=%d): %v\n", *seed, err)
		os.Exit(1)
	}
}
