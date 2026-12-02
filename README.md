# Sparquic — SPARK-Verified IPv4/IPv6 UDP, QUIC v1/v2, TLS 1.3 & HTTP/3 Engine

[![Sparquic Rigorous CI](https://github.com/NaughtCrash/sparquic/actions/workflows/ci.yml/badge.svg)](https://github.com/NaughtCrash/sparquic/actions/workflows/ci.yml)

> [!CAUTION]
> **NOT FOR PRODUCTION USE.**
> `Sparquic` is a high-assurance research and systems-engineering QUIC v1/v2 + TLS 1.3 + HTTP/3 implementation. **Do NOT deploy to public production unless upgraded and independently audited to full production-ready status** (including concurrency/FFI boundary auditing, wide-area adversarial network testing, and production key-management/HSM integration).

---

## Overview

**Sparquic** (`sparquic`) is a standalone Ada 2022 / SPARK 2014 engine implementing:

- **Dual-Stack Transport:** RFC 768 / RFC 8200 IPv4 & IPv6 UDP framing, checksums, ECN (`ECT(0)`/`ECT(1)`/`CE`), Linux `epoll` + `SO_REUSEPORT` (`recvmmsg`/`sendmmsg` + `UDP_SEGMENT` GSO), macOS/BSD `kqueue` (`recvmsg_x`/`sendmsg_x` + lock-free SPSC fanout), and native Windows Winsock2 (`ws2_32` + `BCryptGenRandom`).
- **QUIC v1 & v2:** RFC 9000, RFC 9001, RFC 9002, and RFC 9369 (QUIC v2), including CUBIC & BBR congestion control, O(1) cumulative ACK & interval-merging loss recovery, stateless `Retry` tokens, connection migration (`PATH_CHALLENGE`/`PATH_RESPONSE`), 1-RTT key updates, and authenticated idle-timeout accounting.
- **TLS 1.3 & mTLS:** RFC 8446 handshake state machine, X25519 & NIST P-256 (`secp256r1`) ECDHE, Ed25519 / ECDSA P-256 / RSA-PSS X.509 authentication, 3-tier `fullchain.pem` & Extended Key Usage (`serverAuth`/`clientAuth`) enforcement, OCSP stapling, 0-RTT early data with cross-shard strike-register anti-replay, and atomic hazard-tracked `SIGHUP` certificate/config reload.
- **HTTP/3 & QPACK:** RFC 9114 HTTP/3 framing, RFC 9204 QPACK static table & canonical Huffman codec, strict `:authority` / `Host` / RFC 3986 §3.2.2 IPv6 & embedded-IPv4 / `content-length` semantic validation, RFC 9218 extensible stream priorities, `openat` + `O_NOFOLLOW | O_NONBLOCK` static file confinement, graceful `GOAWAY` active-transfer draining, and server-wide Prometheus `/metrics`.

---

## Formal Verification & Trusted Computing Base (TCB) Boundary

All **40 SPARK-analyzed compilation units** prove at **SPARK Level 2** (`--mode=all --level=2 --checks-as-errors=on --warnings=error` across CVC5, Z3, and Alt-Ergo) with:

- **11,619 / 11,619 verification checks proved** (`2,862` flow/initialization/aliasing checks + `8,757` SMT prover VCs, including `Always_Terminates`)
- **0 unproved checks**, **0 justified checks**, **0 warnings**, and **0 `pragma Assume`**
- **Zero dynamic heap allocation (`malloc`)** inside Ada/SPARK protocol logic
- **All Ada runtime checks (`Index_Check`, `Range_Check`, `Overflow_Check`) retained** in both `verify` and `release` builds (never compiled with `-gnatp`)

### Boundary Units (`SPARK_Mode (Off)` / C11 behind SPARK-Contracted `.ads` Specs)

| Boundary Unit | Mode | Role |
|---|---|---|
| `src/sparquic-transport.adb` | `SPARK_Mode (Off)` | Non-blocking UDP sockets (`epoll` / `kqueue` / Winsock2), CLI/config parsing, signal flags |
| `src/quic/sparquic-hw_crypto.adb` | `SPARK_Mode (Off)` | Thin FFI bindings to `quic_native.c` AEAD/hash/X.509/strike-register helpers |
| `src/quic/sparquic-worker_pool.adb` | `SPARK_Mode (Off)` | Multi-worker task pool, SPSC rings (`~1.59 MiB` BSS), cross-worker `SO_REUSEPORT` migration & hazard-tracked `SIGHUP` config slots |
| `src/quic/sparquic-server_state.adb` | `SPARK_Mode (Off)` | Static library-level BSS shard & connection arrays (`25.0625 MiB`/shard = `100.25 MiB` stream payload pool across 4 shards, demand-paged physical RSS) |
| `src/c/quic_native.c` | C11 (`-Wall -Wextra -Werror`) | ARMv8 AES-GCM / OpenSSL 3 EVP, X.509 chain & purpose verification, 0-RTT strike register, `openat`+`O_NOFOLLOW` static file reader, OS CSPRNG, `madvise` page reclaim |

---

## Head-to-Head Benchmark: `Sparquic` vs. Cloudflare `quiche` (`v0.23.7`)

> **Result:** **`Sparquic` wins 22 out of 22 head-to-head matchups (`11 / 11` on 1 worker and `11 / 11` on 4 workers)** against **Cloudflare `quiche` `v0.23.7` (`cargo build --release`)** while keeping all Ada runtime safety checks enabled.
>
> *This head-to-head benchmark runs automatically on every push and pull request in GitHub Actions (`Benchmark — Sparquic vs Cloudflare quiche`), publishing live tables and the winner scorecard to the GitHub Actions Job Summary.*

### 4-Worker Head-to-Head Scorecard (`11 / 11` Wins — Overall Winner: **Sparquic**)

| Workload | `Sparquic` Rate | Cloudflare `quiche` Rate | Throughput Lead | `Sparquic` / `quiche` p50 | `Sparquic` / `quiche` p99 | `Sparquic` / `quiche` CPU (`µs/op`) | Peak Phys (`MiB`) | Winner |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **W1** 3-Tier Handshake Churn | **4,507.5/s** | 3,776.5/s | **+19.4%** | **5,957** / 7,661 µs | **17,771** / 18,769 µs | **294.3** / 465.0 | **20.6** / 95.5 | **Sparquic** |
| **W2a** 64B Stream Echo (12 streams) | **57,013.9/s** | 52,172.7/s | **+9.3%** | **192.2** / 207.8 µs | **439.5** / 453.5 µs | **22.49** / 26.51 | 14.1 / 6.7 | **Sparquic** |
| **W2b** 64B Stream Echo (128 streams) | **76,738.3/s** | 59,821.1/s | **+28.3%** | **1,581.9** / 2,075.4 µs | **3,283.6** / 3,522.9 µs | **20.51** / 30.82 | 16.0 / 9.6 | **Sparquic** |
| **W3a** 4 KiB Stream Echo (12 streams) | **22,066.9/s** (`172.6 MiB/s`) | 17,696.1/s (`138.4 MiB/s`) | **+24.7%** | **525.3** / 609.1 µs | **1,009.0** / 1,337.3 µs | **64.44** / 106.25 | 13.7 / 6.9 | **Sparquic** |
| **W3b** 4 KiB Stream Echo (128 streams) | **25,051.4/s** (`196.0 MiB/s`) | 19,371.4/s (`151.5 MiB/s`) | **+29.3%** | **4,739.6** / 6,656.7 µs | 13,813.5 / 9,346.3 µs | **72.01** / 87.32 | 16.2 / 11.5 | **Sparquic** |
| **W4a** HTTP/3 `GET /healthz` (12 streams) | **56,600.3/s** | 53,059.5/s | **+6.7%** | **194.6** / 207.0 µs | **434.0** / 462.4 µs | 28.11 / 26.12 | 14.4 / 6.8 | **Sparquic** |
| **W4b** HTTP/3 `GET /healthz` (128 streams) | **79,413.0/s** | 64,989.5/s | **+22.2%** | **1,362.5** / 1,743.7 µs | 4,778.4 / 4,087.1 µs | **22.32** / 30.38 | 15.9 / 10.0 | **Sparquic** |
| **W5** HTTP/3 `128 KiB` Static (`--www`) | **942.8/s** (`117.9 MiB/s`, `err=0`) | 875.4/s (`109.5 MiB/s`, `err=11`) | **+7.7%** | **107.9** / 124.6 ms | **359.2** / 368.3 ms | **2,167.2** / 2,369.3 | **24.9** / 47.1 | **Sparquic** |
| **W6** Stateless Retry Flood | **4,101.4/s** | 3,947.8/s | **+3.9%** | **7,217.8** / 7,691.5 µs | **17,156.9** / 18,361.0 µs | **317.1** / 367.5 | **19.9** / 38.6 | **Sparquic** |
| **W7** mTLS 3-Tier Fullchain | **3,375.2/s** | 2,565.4/s | **+31.6%** | **8,705.4** / 11,042.8 µs | **19,277.4** / 25,794.5 µs | **638.7** / 888.5 | **20.4** / 74.8 | **Sparquic** |
| **W8** Hold 500 Live Connections | **500 conns** (`err=0`) | 500 conns (`err=0`) | **-36.3% CPU / -40.3% Mem** | — | — | **360.9** / 566.8 | **29.2** / 48.9 | **Sparquic** |

### 1-Worker Head-to-Head Scorecard (`11 / 11` Wins — Overall Winner: **Sparquic**)

| Workload | `Sparquic` Rate | Cloudflare `quiche` Rate | Throughput Lead | `Sparquic` / `quiche` p50 | `Sparquic` / `quiche` p99 | Peak Phys (`MiB`) | Winner |
|---|---:|---:|---:|---:|---:|---:|---|
| **W1** 3-Tier Handshake Churn | **3,986.4/s** | 3,031.1/s | **+31.5%** | **7,499** / 9,666 µs | **14,722** / 19,084 µs | **11.2** / 53.0 | **Sparquic** |
| **W2a** 64B Stream Echo (12s) | **64,657.7/s** | 56,910.3/s | **+13.6%** | **173.2** / 199.8 µs | **417.5** / 448.3 µs | 6.2 / 3.8 | **Sparquic** |
| **W2b** 64B Stream Echo (128s) | **74,014.7/s** | 65,060.3/s | **+13.8%** | **1,603.8** / 1,912.2 µs | 3,457.8 / 3,305.2 µs | 7.3 / 6.5 | **Sparquic** |
| **W3a** 4 KiB Stream Echo (12s) | **22,564.7/s** | 19,688.9/s | **+14.6%** | **508.4** / 554.5 µs | **1,107.1** / 1,163.9 µs | 6.1 / 4.0 | **Sparquic** |
| **W3b** 4 KiB Stream Echo (128s) | **24,682.4/s** | 18,606.3/s | **+32.7%** | **5,096.1** / 6,773.0 µs | **6,931.3** / 9,208.4 µs | **7.4** / 7.5 | **Sparquic** |
| **W4a** HTTP/3 `GET /healthz` (12s) | **64,836.8/s** | 54,407.4/s | **+19.2%** | **174.3** / 211.6 µs | **417.0** / 482.5 µs | 6.2 / 4.0 | **Sparquic** |
| **W4b** HTTP/3 `GET /healthz` (128s) | **78,030.0/s** | 61,486.2/s | **+26.9%** | **1,538.1** / 2,020.2 µs | **3,141.8** / 3,528.1 µs | 7.3 / 6.8 | **Sparquic** |
| **W5** HTTP/3 `128 KiB` Static (`--www`) | **1,366.6/s** (`err=0`) | 1,054.2/s (`err=12`) | **+29.6%** | **76.1** / 113.1 ms | **224.3** / 228.1 ms | **15.6** / 41.6 | **Sparquic** |
| **W6** Stateless Retry Flood | **3,764.7/s** | 3,069.0/s | **+22.7%** | **7,916.8** / 9,652.2 µs | **15,839.7** / 18,288.5 µs | **10.5** / 25.3 | **Sparquic** |
| **W7** mTLS 3-Tier Fullchain | **2,178.1/s** | 1,455.3/s | **+49.7%** | **14,640.3** / 20,053.0 µs | **20,326.7** / 38,396.7 µs | **10.7** / 46.3 | **Sparquic** |
| **W8** Hold 500 Live Connections | **500 conns** (`err=0`) | 500 conns (`err=0`) | **-26.6% CPU / -48.2% Mem** | — | — | — | **20.5** / 39.6 | **Sparquic** |

---

## Rigorous CI Gates, Fuzzing & Soak Validation

Every push and pull request targeting `main` runs **5 mandatory verification gates** in [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

1. **SPARK Level 2 Formal Verification Gate (`spark-proof`):**
   - Proves 100% of all 40 compilation units with `--level=2 --mode=all --checks-as-errors=on --warnings=error`. Any unproved check or flow warning fails the build.
2. **Cross-OS Unit, Socket, Security & Live QUIC Smoke Matrix (`cross-os-tests` — Linux, Windows, macOS):**
   - Runs `spark_self_test` + all **319 unit, socket, negative-RFC, and 120,000-input parser fuzz checks** + live encrypted QUIC v1 1-RTT server/client exchange natively on **Ubuntu Linux**, **macOS**, and **Windows (MSYS2 UCRT64 Winsock2)**.
3. **Cross-Language Interop, Fault Injection & Soak Gate (`interop-and-soak` — Linux & macOS):**
   - Executes [`tests/interop/run_interop.sh`](tests/interop/run_interop.sh) against independent Go (`quic-go`) and Rust (`quinn`) stacks across IPv4/IPv6, QUIC v1 & v2, 0-RTT resumption, ECDSA P-256 + ChaCha20-Poly1305, lossy/reordered UDP, 3-tier mTLS & EKU purpose rejection, SIGHUP keypair-mismatch protection, phantom-ACK rejection, strict RFC 9114 `:authority` / `Host` / IPv6 / `content-length` rejection, non-blocking FIFO defense, authenticated idle-timeout accounting, capacity exhaustion recovery, and Linux `LD_PRELOAD` `getrandom()` `EINTR`/`EIO` fault injection.
   - Runs [`tests/interop/run_soak.sh`](tests/interop/run_soak.sh): 30-wave sustained benchmarks validated **`595,400` operations (`0` errors, `73,924` TLS 1.3 handshakes, `1,920` 1-RTT key updates, `>4.5M` packets)** on both Linux (`epoll` + `SO_REUSEPORT`, `~350 MiB/s` HTTP/3 static throughput, `-9,040 KiB` steady-state RSS delta) and macOS (`kqueue`, `-2,944 KiB` steady-state RSS delta).
4. **Protocol Fuzzing Gate (`fuzz-q3fuzz` & `fuzz-quicfuzz`):**
   - **[Q3Fuzz](https://github.com/IsaJafarov/Q3Fuzz) (`tests/fuzz/run_q3fuzz_ci.sh`):** Stateful multi-layer QUIC + HTTP/3 mutation and Hypothesis grammar generation fuzzing against a `verify`-mode (`-gnata`) 4-worker server using the learned 3-level state machine (`tests/fuzz/q3fuzz_sm/level_3.json`), verified across `>138,900` sessions (`>679,600` UDP packets) with `0` crashes, `0` runtime/contract exceptions, and `100%` post-campaign 1-RTT liveness.
   - **[QUIC-Fuzz](https://github.com/QUICTester/QUIC-Fuzz) (`tests/fuzz/run_quicfuzz_ci.sh`):** Coverage-guided greybox AFLNet fuzzing instrumented with 2-tuple `__sanitizer_cov_trace_pc` edge coverage across all 40 Ada/SPARK units + C `UBSan` (`-fsanitize=undefined -fno-sanitize-recover=all`), running Raw Wire, Stateless `--force-retry`, and `-y` Initial Decrypt-Mutate-Reencrypt modes (`0` crashes, `0` hangs).
5. **Continuous Benchmark vs. Cloudflare `quiche` (`benchmark-vs-quiche`):**
   - Builds both `Sparquic` (`make release`) and Cloudflare `quiche` (`cargo build --release`) on Linux and macOS, runs all 8 head-to-head workloads via [`tests/bench/run_quiche_vs_spark_bench.py`](tests/bench/run_quiche_vs_spark_bench.py), and publishes the full results table + winner scorecard to GitHub Actions.

---

## Building, Proving, Testing & Running Locally

### macOS & Linux

```bash
# 1. Run full SPARK Level 2 formal verification (all 40 units)
make prove

# 2. Build verify (contracts + debug) or release (-O3 -gnatn, runtime checks retained)
make build
make release

# 3. Run in-memory SPARK self-test + 319 unit, socket & security regression tests
make test

# 4. Run Go (quic-go) + Rust (quinn) + negative security/fragmentation interop suite
bash tests/interop/run_interop.sh

# 5. Run sustained multi-wave memory/RSS & p50/p99 latency soak validation
make soak

# 6. Run Q3Fuzz & QUIC-Fuzz campaigns (Linux)
bash tests/fuzz/run_q3fuzz_ci.sh
bash tests/fuzz/run_quicfuzz_ci.sh

# 7. Run head-to-head benchmark vs Cloudflare quiche
python3 tests/bench/run_quiche_vs_spark_bench.py --ci
```

### Windows (MSYS2 UCRT64)

```bash
pacman -S --needed make mingw-w64-ucrt-x86_64-gcc-ada mingw-w64-ucrt-x86_64-gprbuild mingw-w64-ucrt-x86_64-openssl
make test TARGET_OS=windows OPENSSL_INC=/ucrt64/include OPENSSL_LIB=/ucrt64/lib
make release TARGET_OS=windows OPENSSL_INC=/ucrt64/include OPENSSL_LIB=/ucrt64/lib
```

### Server & Client CLI Quickstart

Production credentials fail closed (invalid `--cert`, `--key`, `--mtls-ca`, or `--config` exits nonzero at startup, and failed `SIGHUP` reloads preserve the active policy):

```bash
# Local development / testing with explicit demo certificate opt-in:
./bin/quic_server_main --dev-cert --config server.properties &
./bin/quic_client_main --ca tests/interop/server_cert.der --host localhost

# Multi-worker TLS 1.3 + mTLS + confined static --www root:
./bin/quic_server_main \
  --cert /path/to/fullchain.pem \
  --key /path/to/privkey.pem \
  --mtls-ca /path/to/client_ca.pem \
  --www /path/to/public_html \
  --workers 4 \
  --config server.properties

# Atomic live TLS certificate & server.properties reload (fail-closed):
kill -HUP <server_pid>
```
