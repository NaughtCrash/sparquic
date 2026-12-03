#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
QF_RAW_SEC="${QF_RAW_SEC:-45}"
QF_RETRY_SEC="${QF_RETRY_SEC:-30}"
QF_INIT_SEC="${QF_INIT_SEC:-45}"

if [ "$(uname -s)" != "Linux" ]; then
  echo "ERROR: QUIC-Fuzz (AFLNet forkserver + trace-pc) requires Linux." >&2
  exit 1
fi

WORK_TMP="$(mktemp -d /tmp/sparquic_quicfuzz.XXXXXX)"
cleanup() {
  rm -rf "$WORK_TMP"
}
trap cleanup EXIT

UNAME_M="$(uname -m)"
if [ "$UNAME_M" = "aarch64" ] || [ "$UNAME_M" = "arm64" ]; then
  C_ARCH="-march=armv8-a+crypto"
else
  C_ARCH="-O3"
fi
OSSL_INC="$(pkg-config --variable=includedir openssl 2>/dev/null || echo /usr/include)"
OSSL_LIB="$(pkg-config --variable=libdir openssl 2>/dev/null || echo /usr/lib)"

# 1. Build QUIC-Fuzz (AFLNet + trace-pc 2-tuple edge runtime) if not pre-installed in /opt/quic-fuzz
if [ -x "/opt/quic-fuzz/aflnet/afl-fuzz" ] && [ -f "/opt/quic-fuzz/aflnet/afl-trace-pc-rt.o" ]; then
  QF_DIR="/opt/quic-fuzz"
else
  echo "=== Building QUIC-Fuzz (AFLNet + trace-pc runtime) ==="
  git clone --depth 1 https://github.com/QUICTester/QUIC-Fuzz.git "$WORK_TMP/QUIC-Fuzz"
  QF_DIR="$WORK_TMP/QUIC-Fuzz"
  cp "$ROOT_DIR/tests/fuzz/trace_pc_extra.c" "$QF_DIR/aflnet/llvm_mode/trace_pc_extra.c"
  (
    cd "$QF_DIR/aflnet"
    sed -i 's|-Iopenssl-3.0.2/include||g' Makefile
    sed -i 's|-Bstatic -Lopenssl-3.0.2/ -lcrypto -lssl|-lssl -lcrypto|g' Makefile
    sed -i 's|openssl-3.0.2/libcrypto.a openssl-3.0.2/libssl.a||g' Makefile
    sed -i 's|char  buf\[80\];|char  buf[80] = {0};|' aflnet.c
    sed -i '1i #include <stdbool.h>\n#ifndef TRUE\n#define TRUE 1\n#endif\n#ifndef FALSE\n#define FALSE 0\n#endif' afl-fuzz.c
    sed -i 's/\bboolean\b/bool/g' afl-fuzz.c
    AFL_NO_X86=1 CFLAGS="-O2 -fsigned-char -funroll-loops -std=gnu11 -Wno-implicit-int -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-implicit-function-declaration" \
      make clean all -j"$(nproc)"
    gcc -O3 -fPIC -fsigned-char -I"$QF_DIR/aflnet" -c llvm_mode/afl-llvm-rt.o.c -o "$WORK_TMP/afl-rt1.o"
    gcc -O3 -fPIC -fsigned-char -I"$QF_DIR/aflnet" -c llvm_mode/trace_pc_extra.c -o "$WORK_TMP/afl-rt2.o"
    ld -r "$WORK_TMP/afl-rt1.o" "$WORK_TMP/afl-rt2.o" -o "$QF_DIR/aflnet/afl-trace-pc-rt.o"
  )
fi

# 2. Instrument isolated copy of Sparquic with deferred forkserver + trace-pc + C UBSan + Ada contract checks
mkdir -p "$WORK_TMP/target" "$WORK_TMP/www"
printf '<html><body>Sparquic Greybox Target</body></html>\n' > "$WORK_TMP/www/index.html"

(
  cd "$ROOT_DIR"
  tar --exclude='./obj' --exclude='./obj_release' --exclude='./bin' \
      --exclude='./tests/obj' --exclude='./tests/bin' --exclude='./.why3_cache' \
      --exclude='./.git' --exclude='./tests/interop/rust_quinn_client/target' \
      --exclude='./tests/bench/quiche_bench_server/target' -cf - .
) | tar -C "$WORK_TMP/target" -xf -

cat >> "$WORK_TMP/target/src/c/quic_native.c" <<'EOF'
extern void __afl_manual_init(void);
__attribute__((used)) static const char quic_afl_defer_sig[] = "##SIG_AFL_DEFER_FORKSRV##";
void quic_afl_defer_init(void) {
  __afl_manual_init();
  uint8_t tmp[2048];
  for (int fd = 3; fd <= 6; fd++) {
    while (recv(fd, tmp, sizeof(tmp), MSG_DONTWAIT) > 0) {}
  }
}
EOF

python3 - "$WORK_TMP/target/src/quic/quic_server_main.adb" "$WORK_TMP/target/spark.adc" "$WORK_TMP/target/src/quic/sparquic-worker_pool.ads" <<'PY'
import sys
p, adc_p, wp_p = sys.argv[1], sys.argv[2], sys.argv[3]
adc = (
    open(adc_p)
    .read()
    .replace("pragma Profile (Jorvik);\n", "")
    .replace("pragma Partition_Elaboration_Policy (Sequential);\n", "")
)
open(adc_p, "w").write(adc)
wp = open(wp_p).read()
assert "pragma Elaborate_All (Sparquic.OS_FFI);\n" in wp, "Worker_Pool Elaborate_All anchor not found"
wp = wp.replace(
    "pragma Elaborate_All (Sparquic.OS_FFI);\n",
    "pragma Elaborate_All (Sparquic.OS_FFI);\npragma Elaborate_All (Sparquic.Server_State);\n",
    1,
)
open(wp_p, "w").write(wp)
s = open(p).read()
s = s.replace("pragma SPARK_Mode (On);", "pragma SPARK_Mode (Off);", 1)
s = s.replace(
    "procedure QUIC_Server_Main is\n",
    "procedure QUIC_Server_Main is\n"
    "   procedure C_AFL_Defer_Init with Import, Convention => C, External_Name => \"quic_afl_defer_init\";\n"
    "   procedure C_Abort with Import, Convention => C, External_Name => \"abort\", No_Return;\n",
    1,
)
s = s.replace("   Install_Signal_Handlers;\n", "   --  Install_Signal_Handlers disabled for AFL -K\n", 1)
assert "   begin\n      while not Shutdown_Req loop" in s, "Run_Single_Worker loop anchor not found"
s = s.replace(
    "   begin\n      while not Shutdown_Req loop",
    "   begin\n      C_AFL_Defer_Init;\n      while not Shutdown_Req loop",
    1,
)
assert "   Print_Metrics (Total_Metrics);\n   OS_Exit (0);\nend QUIC_Server_Main;" in s, "Main exit anchor not found"
s = s.replace(
    "   Print_Metrics (Total_Metrics);\n   OS_Exit (0);\nend QUIC_Server_Main;",
    "   Print_Metrics (Total_Metrics);\n   OS_Exit (0);\nexception\n   when others =>\n      C_Abort;\nend QUIC_Server_Main;",
    1,
)
open(p, "w").write(s)
PY

echo "=== Compiling instrumented Sparquic (verify + trace-pc + C UBSan) ==="
(
  cd "$WORK_TMP/target"
  gprbuild -p -P sparquic.gpr \
    -XTARGET_OS=linux -XBUILD_MODE=verify \
    -XQUIC_C_ARCH="$C_ARCH" \
    -XOPENSSL_INC="$OSSL_INC" -XOPENSSL_LIB="$OSSL_LIB" \
    quic_server_main.adb quic_client_main.adb \
    -cargs:Ada -fsanitize-coverage=trace-pc -gnatwn \
    -cargs:C -fsanitize-coverage=trace-pc -fsanitize=undefined -fno-sanitize-recover=all \
    -largs "$QF_DIR/aflnet/afl-trace-pc-rt.o" -fsanitize=undefined
)

# 3. Assemble multi-implementation QUIC v1 seed corpus + live Sparquic handshake seed
mkdir -p "$WORK_TMP/seeds" "$WORK_TMP/seeds_y"
for impl in picoquic ngtcp2 google_quiche quicly xquic lsquic; do
  if compgen -G "$QF_DIR/seed/${impl}_seed/*.raw" >/dev/null; then
    cp "$QF_DIR/seed/${impl}_seed/"*.raw "$WORK_TMP/seeds/${impl}.raw"
  fi
done

"$WORK_TMP/target/bin/quic_server_main" --workers 1 --port 4444 --dev-cert --www "$WORK_TMP/www" >/dev/null 2>&1 &
SPID=$!
sleep 0.2
python3 - "$WORK_TMP/seeds/sparquic_client.raw" <<'PY' &
import socket, select, sys, time
out_path = sys.argv[1]
c_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
c_sock.bind(("127.0.0.1", 4445))
s_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client_addr = None
raw_pkts = bytearray()
c_sock.setblocking(False)
s_sock.setblocking(False)
deadline = time.time() + 1.2
while time.time() < deadline:
    r, _, _ = select.select([c_sock, s_sock], [], [], 0.05)
    for fd in r:
        if fd is c_sock:
            d, a = c_sock.recvfrom(4096)
            client_addr = a
            raw_pkts.extend(d)
            s_sock.sendto(d, ("127.0.0.1", 4444))
        else:
            d, _ = s_sock.recvfrom(4096)
            if client_addr:
                c_sock.sendto(d, client_addr)
open(out_path, "wb").write(raw_pkts)
PY
PPID1=$!
sleep 0.1
"$WORK_TMP/target/bin/quic_client_main" --port 4445 --dev-cert --host localhost >/dev/null
wait "$PPID1"
kill -TERM "$SPID" 2>/dev/null || true
wait "$SPID" 2>/dev/null || true

cp "$WORK_TMP/seeds/sparquic_client.raw" "$WORK_TMP/seeds_y/"
[ -f "$WORK_TMP/seeds/picoquic.raw" ] && cp "$WORK_TMP/seeds/picoquic.raw" "$WORK_TMP/seeds_y/"

export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1 AFL_NO_UI=1

run_campaign() {
  local label="$1"
  local dur="$2"
  local seed_dir="$3"
  local out_dir="$4"
  local port="$5"
  local extra_afl="$6"
  local extra_srv="$7"

  echo "=== Running QUIC-Fuzz Campaign: $label (${dur}s) ==="
  # shellcheck disable=SC2086
  timeout --preserve-status "${dur}s" "$QF_DIR/aflnet/afl-fuzz" \
    -d -t 5000+ -i "$seed_dir" -o "$out_dir" \
    -N "udp://127.0.0.1/$port" -m none $extra_afl -P QUIC -D 200 -W 5 -q 3 -s 3 -E -K -R \
    -- "$WORK_TMP/target/bin/quic_server_main" --workers 1 --port "$port" --dev-cert $extra_srv --www "$WORK_TMP/www" || true

  if [ ! -f "$out_dir/fuzzer_stats" ]; then
    echo "FAIL: $label did not produce fuzzer_stats!" >&2
    exit 1
  fi
  grep -E "execs_done|execs_per_sec|paths_total|bitmap_cvg|unique_crashes|unique_hangs" "$out_dir/fuzzer_stats"
}

run_campaign "Raw Wire Stateful" "$QF_RAW_SEC" "$WORK_TMP/seeds" "$WORK_TMP/out_raw" 4433 "" ""
run_campaign "Stateless Retry (--force-retry)" "$QF_RETRY_SEC" "$WORK_TMP/seeds" "$WORK_TMP/out_retry" 4434 "" "--force-retry"
run_campaign "Initial Decrypt-Mutate-Reencrypt (-y)" "$QF_INIT_SEC" "$WORK_TMP/seeds_y" "$WORK_TMP/out_init" 4435 "-y" ""

# 4. Strict Gate: assert 0 crashes, 0 hangs, and >0 executions across all 3 campaigns
extract_stat() {
  awk -F: -v k="$2" '$1 ~ k { gsub(/[ \t%]/, "", $2); print $2 }' "$1/fuzzer_stats"
}

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### QUIC-Fuzz Greybox Coverage-Guided Fuzzing Summary"
    echo ""
    echo "| Campaign | Executions | Greybox Paths | Edge Bitmap | Unique Crashes | Unique Hangs |"
    echo "|---|---:|---:|---:|---:|---:|"
  } >> "$GITHUB_STEP_SUMMARY"
fi

for pair in "Raw Wire Stateful:$WORK_TMP/out_raw" \
            "Stateless Retry (--force-retry):$WORK_TMP/out_retry" \
            "Initial Decrypt-Mutate-Reencrypt (-y):$WORK_TMP/out_init"; do
  NAME="${pair%%:*}"
  DIR="${pair#*:}"
  EXECS="$(extract_stat "$DIR" "execs_done")"
  PATHS="$(extract_stat "$DIR" "paths_total")"
  CVG="$(extract_stat "$DIR" "bitmap_cvg")"
  CRASHES="$(extract_stat "$DIR" "unique_crashes")"
  HANGS="$(extract_stat "$DIR" "unique_hangs")"

  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    echo "| $NAME | \`$EXECS\` | \`$PATHS\` | \`${CVG}%\` | **$CRASHES** | **$HANGS** |" >> "$GITHUB_STEP_SUMMARY"
  fi

  if [ "${EXECS:-0}" -le 0 ] || [ "${CRASHES:-1}" -ne 0 ] || [ "${HANGS:-1}" -ne 0 ]; then
    echo "FAIL: QUIC-Fuzz gate failed for '$NAME' (execs=$EXECS crashes=$CRASHES hangs=$HANGS)" >&2
    exit 1
  fi
done

echo "=== QUIC-FUZZ GREYBOX FUZZING GATE PASSED (0 crashes, 0 hangs) ==="
