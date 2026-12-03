#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SERVER_BIN="${SERVER_BIN:-$ROOT_DIR/bin/quic_server_main}"
SOAK_WAVES="${SOAK_WAVES:-6}"
SOAK_PORT="${SOAK_PORT:-4455}"

if [ ! -x "$SERVER_BIN" ]; then
  echo "ERROR: server binary not found at $SERVER_BIN (run 'make release' first)" >&2
  exit 1
fi

SOAK_TMP="$(mktemp -d /tmp/spark_quic_soak.XXXXXX)"
SERVER_PID=""
SUPERVISOR_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill -TERM "$SERVER_PID" 2>/dev/null || true
  fi
  if [ -n "$SUPERVISOR_PID" ] && kill -0 "$SUPERVISOR_PID" 2>/dev/null; then
    wait "$SUPERVISOR_PID" 2>/dev/null || true
  fi
  rm -rf "$SOAK_TMP"
}
trap cleanup EXIT

get_rss_kib() {
  local pid="$1"
  if [ -r "/proc/$pid/status" ]; then
    awk '/^VmRSS:/ { print $2 }' "/proc/$pid/status"
  else
    ps -o rss= -p "$pid" | tr -d ' '
  fi
}

get_linux_vmhwm_kib() {
  local pid="$1"
  if [ -r "/proc/$pid/status" ]; then
    awk '/^VmHWM:/ { print $2 }' "/proc/$pid/status"
  else
    echo 0
  fi
}

update_max_rss() {
  local val="$1"
  if [ -n "$val" ] && [ "$val" -gt "$MAX_SAMPLED_RSS" ]; then
    MAX_SAMPLED_RSS="$val"
  fi
}

# 1. Generate ephemeral CA + server certificate/key + 128 KiB static asset
OPENSSL_BIN="openssl"
if [ -x "/opt/homebrew/opt/openssl@3/bin/openssl" ]; then
  OPENSSL_BIN="/opt/homebrew/opt/openssl@3/bin/openssl"
fi

cat > "$SOAK_TMP/pki_ext.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = SparkSoakCA
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[srv_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1,IP:::1
EOF

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$SOAK_TMP/ca.key" >/dev/null 2>&1
"$OPENSSL_BIN" req -x509 -new -key "$SOAK_TMP/ca.key" -out "$SOAK_TMP/ca.pem" \
  -days 2 -subj "/CN=SPARK Soak Root CA" -config "$SOAK_TMP/pki_ext.cnf" -extensions ca_ext >/dev/null 2>&1

"$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$SOAK_TMP/srv.key" >/dev/null 2>&1
"$OPENSSL_BIN" req -new -key "$SOAK_TMP/srv.key" -subj "/CN=localhost" -out "$SOAK_TMP/srv.csr" >/dev/null 2>&1
"$OPENSSL_BIN" x509 -req -in "$SOAK_TMP/srv.csr" -CA "$SOAK_TMP/ca.pem" -CAkey "$SOAK_TMP/ca.key" \
  -CAcreateserial -days 2 -extfile "$SOAK_TMP/pki_ext.cnf" -extensions srv_ext -out "$SOAK_TMP/srv.pem" >/dev/null 2>&1

mkdir -p "$SOAK_TMP/www"
dd if=/dev/zero bs=1024 count=128 2>/dev/null | tr '\0' 'S' > "$SOAK_TMP/www/asset.bin"
printf 'ok\n' > "$SOAK_TMP/www/health.txt"

cp "$ROOT_DIR/server.properties" "$SOAK_TMP/soak.properties"
sed -i.bak 's/^idle_timeout_ms.*/idle_timeout_ms = 4000/' "$SOAK_TMP/soak.properties"
sed -i.bak 's/^drain_period_ms.*/drain_period_ms = 250/' "$SOAK_TMP/soak.properties"

# 2. Pre-compile Go load generator once so build time does not skew soak timing
echo "=== Building bench_loadgen ==="
(cd "$ROOT_DIR/tests/interop/go_quic_client" && go build -o "$SOAK_TMP/bench_loadgen" ./cmd/bench_loadgen)

# 3. Launch 4-worker release server via wait4() supervisor to capture true kernel ru_maxrss HWM
OS_NAME="$(uname -s)-$(uname -m)"
USE_REUSEPORT=""
if [ "$(uname -s)" = "Linux" ]; then
  USE_REUSEPORT="--reuseport"
fi

python3 - "$SOAK_TMP/server.pid" "$SOAK_TMP/hwm_kib.txt" "$SOAK_TMP/server.log" \
  "$SERVER_BIN" --workers 4 $USE_REUSEPORT \
  --cert "$SOAK_TMP/srv.pem" --key "$SOAK_TMP/srv.key" \
  --www "$SOAK_TMP/www" --config "$SOAK_TMP/soak.properties" \
  --port "$SOAK_PORT" <<'PY' &
import os, subprocess, sys

pid_file, hwm_file, log_file = sys.argv[1], sys.argv[2], sys.argv[3]
cmd = sys.argv[4:]
with open(log_file, "wb") as lf:
    proc = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT)
with open(pid_file, "w", encoding="utf-8") as pf:
    pf.write(f"{proc.pid}\n")
_, status, ru = os.wait4(proc.pid, 0)
# macOS XNU ru_maxrss is bytes; Linux/BSD ru_maxrss is KiB
hwm_kib = ru.ru_maxrss // 1024 if sys.platform == "darwin" else ru.ru_maxrss
with open(hwm_file, "w", encoding="utf-8") as hf:
    hf.write(f"{hwm_kib}\n")
sys.exit(os.waitstatus_to_exitcode(status))
PY
SUPERVISOR_PID=$!

for _ in $(seq 1 30); do
  [ -s "$SOAK_TMP/server.pid" ] && break
  sleep 0.05
done
SERVER_PID="$(tr -d ' \n' < "$SOAK_TMP/server.pid")"
sleep 0.45

if [ -z "$SERVER_PID" ] || ! kill -0 "$SERVER_PID" 2>/dev/null; then
  echo "ERROR: server exited prematurely" >&2
  cat "$SOAK_TMP/server.log" >&2
  exit 1
fi

IDLE_START_RSS="$(get_rss_kib "$SERVER_PID")"
MAX_SAMPLED_RSS="$IDLE_START_RSS"
echo "=== Sustained Soak Test ($OS_NAME, pid=$SERVER_PID, workers=4, waves=$SOAK_WAVES) ==="
echo "Initial idle RSS: ${IDLE_START_RSS} KiB"
printf "%-6s | %-10s | %-18s | %-18s | %-18s | %-18s\n" \
  "Wave" "RSS (KiB)" "HS Churn p50/p99" "H3 Health p50/p99" "Echo 4K p50/p99" "H3 128K MiB/s&p99"
echo "------------------------------------------------------------------------------------------------------------"

SOAK_T0="$(date +%s)"
TOTAL_OPS=0
TOTAL_ERRS=0
W2_RSS=0
LAST_RSS=0
MID_WAVE=$(( SOAK_WAVES / 2 ))

extract_json() {
  local json="$1"
  local key="$2"
  printf '%s' "$json" | sed -n "s/.*\"$key\":\([0-9.]*\).*/\1/p"
}

for w in $(seq 1 "$SOAK_WAVES"); do
  if [ "$w" -eq $(( MID_WAVE + 1 )) ]; then
    kill -HUP "$SERVER_PID"
  fi

  J_HS=$("$SOAK_TMP/bench_loadgen" -addr "127.0.0.1:$SOAK_PORT" -ca "$SOAK_TMP/ca.pem" -mode handshake_churn -conns 16 -ops 150)
  update_max_rss "$(get_rss_kib "$SERVER_PID")"
  J_H3=$("$SOAK_TMP/bench_loadgen" -addr "127.0.0.1:$SOAK_PORT" -ca "$SOAK_TMP/ca.pem" -mode h3_healthz     -conns 32 -ops 400)
  update_max_rss "$(get_rss_kib "$SERVER_PID")"
  J_EC=$("$SOAK_TMP/bench_loadgen" -addr "127.0.0.1:$SOAK_PORT" -ca "$SOAK_TMP/ca.pem" -mode stream_echo_4k -conns 16 -ops 250)
  update_max_rss "$(get_rss_kib "$SERVER_PID")"
  J_ST=$("$SOAK_TMP/bench_loadgen" -addr "127.0.0.1:$SOAK_PORT" -ca "$SOAK_TMP/ca.pem" -mode h3_static_128k -conns 16 -ops 40)
  update_max_rss "$(get_rss_kib "$SERVER_PID")"

  for J in "$J_HS" "$J_H3" "$J_EC" "$J_ST"; do
    OPS_I=$(extract_json "$J" "ops")
    ERR_I=$(extract_json "$J" "errors")
    TOTAL_OPS=$(( TOTAL_OPS + OPS_I ))
    TOTAL_ERRS=$(( TOTAL_ERRS + ERR_I ))
    if [ "$ERR_I" -ne 0 ]; then
      echo "FAIL: wave $w reported nonzero errors: $J" >&2
      exit 1
    fi
  done

  HS_P50=$(printf "%.0f" "$(extract_json "$J_HS" "p50_us")")
  HS_P99=$(printf "%.0f" "$(extract_json "$J_HS" "p99_us")")
  H3_P50=$(printf "%.0f" "$(extract_json "$J_H3" "p50_us")")
  H3_P99=$(printf "%.0f" "$(extract_json "$J_H3" "p99_us")")
  EC_P50=$(printf "%.0f" "$(extract_json "$J_EC" "p50_us")")
  EC_P99=$(printf "%.0f" "$(extract_json "$J_EC" "p99_us")")
  ST_MIB=$(printf "%.1f" "$(extract_json "$J_ST" "mib_per_sec")")
  ST_P99=$(printf "%.0f" "$(extract_json "$J_ST" "p99_us")")

  CUR_RSS="$(get_rss_kib "$SERVER_PID")"
  update_max_rss "$CUR_RSS"
  if [ "$w" -le 3 ] && [ "$CUR_RSS" -gt "$W2_RSS" ]; then
    W2_RSS="$CUR_RSS"
  fi
  LAST_RSS="$CUR_RSS"

  printf "W%-5d | %10s | %6s / %-7s us | %6s / %-7s us | %6s / %-7s us | %6s MiB/s %5sus\n" \
    "$w" "$CUR_RSS" "$HS_P50" "$HS_P99" "$H3_P50" "$H3_P99" "$EC_P50" "$EC_P99" "$ST_MIB" "$ST_P99"
done

SOAK_ELAPSED=$(( $(date +%s) - SOAK_T0 ))
LINUX_HWM="$(get_linux_vmhwm_kib "$SERVER_PID")"

# 4. Let idle_timeout_ms + drain_period_ms expire all connections, then verify post-idle RSS & liveness
sleep 4.6
POST_IDLE_RSS="$(get_rss_kib "$SERVER_PID")"
update_max_rss "$POST_IDLE_RSS"
J_POST=$("$SOAK_TMP/bench_loadgen" -addr "127.0.0.1:$SOAK_PORT" -ca "$SOAK_TMP/ca.pem" -mode h3_healthz -conns 4 -ops 50)
POST_ERR=$(extract_json "$J_POST" "errors")
if [ "$POST_ERR" -ne 0 ]; then
  echo "FAIL: post-idle liveness probe failed: $J_POST" >&2
  exit 1
fi

LINUX_HWM_END="$(get_linux_vmhwm_kib "$SERVER_PID")"
if [ "$LINUX_HWM_END" -gt "$LINUX_HWM" ]; then
  LINUX_HWM="$LINUX_HWM_END"
fi

# Stop server first so wait4() captures kernel ru_maxrss (macOS resident_size_max / Linux VmHWM)
kill -TERM "$SERVER_PID"
wait "$SUPERVISOR_PID"
SERVER_PID=""
SUPERVISOR_PID=""

RUSAGE_HWM=0
if [ -s "$SOAK_TMP/hwm_kib.txt" ]; then
  RUSAGE_HWM="$(tr -d ' \n' < "$SOAK_TMP/hwm_kib.txt")"
fi

PEAK_HWM="$MAX_SAMPLED_RSS"
if [ "$LINUX_HWM" -gt "$PEAK_HWM" ]; then
  PEAK_HWM="$LINUX_HWM"
fi
if [ "$RUSAGE_HWM" -gt "$PEAK_HWM" ]; then
  PEAK_HWM="$RUSAGE_HWM"
fi

echo "------------------------------------------------------------------------------------------------------------"
echo "Elapsed wall time   : ${SOAK_ELAPSED}s"
echo "Total operations    : $(( TOTAL_OPS + 200 )) (errors: $TOTAL_ERRS)"
echo "RSS trajectory (KiB): start=${IDLE_START_RSS} -> W2_warm=${W2_RSS} -> W${SOAK_WAVES}=${LAST_RSS} -> post_idle=${POST_IDLE_RSS} (HWM=${PEAK_HWM}, max_sampled=${MAX_SAMPLED_RSS})"

if [ "$W2_RSS" -gt 0 ]; then
  DRIFT_KIB=$(( LAST_RSS - W2_RSS ))
  echo "Steady-state RSS delta (W${SOAK_WAVES} - W2): ${DRIFT_KIB} KiB"
  # Fail if steady-state RSS grows by > 8 MiB across W2..WN after warm-up
  if [ "$DRIFT_KIB" -gt 8192 ]; then
    echo "FAIL: excessive steady-state RSS growth (${DRIFT_KIB} KiB > 8192 KiB)!" >&2
    exit 1
  fi
fi

grep "SPARK QUIC metrics:" "$SOAK_TMP/server.log" || true
echo "=== SOAK VALIDATION PASSED ($OS_NAME) ==="
