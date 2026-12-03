#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
Q3_PORT="${Q3_PORT:-4443}"
Q3_MUTATIONS="${Q3_MUTATIONS:-25}"
Q3_GENERATIONS="${Q3_GENERATIONS:-5}"
Q3_GEN_MUTATIONS="${Q3_GEN_MUTATIONS:-10}"
Q3_PARALLEL="${Q3_PARALLEL:-4}"

WORK_TMP="$(mktemp -d /tmp/sparquic_q3fuzz.XXXXXX)"
SRV_PID=""
cleanup() {
  if [ -n "$SRV_PID" ] && kill -0 "$SRV_PID" 2>/dev/null; then
    kill -TERM "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_TMP"
}
trap cleanup EXIT

# 1. Set up Python venv & Q3Fuzz dependencies if not pre-installed in /opt/q3venv
if [ -x "/opt/q3venv/bin/python" ]; then
  PY_BIN="/opt/q3venv/bin/python"
else
  python3 -m venv "$WORK_TMP/venv"
  "$WORK_TMP/venv/bin/pip" install --quiet --upgrade pip setuptools wheel
  "$WORK_TMP/venv/bin/pip" install --quiet \
    "pyshark==0.6" \
    "aioquic==1.2.0" \
    "networkx==3.1" \
    "hypothesis==6.113.0" \
    rich transitions paramiko termcolor legacy-cgi
  PY_BIN="$WORK_TMP/venv/bin/python"
fi

# 2. Clone upstream Q3Fuzz and apply deterministic non-blocking harness patch
git clone --depth 1 https://github.com/IsaJafarov/Q3Fuzz.git "$WORK_TMP/Q3Fuzz"
git -C "$WORK_TMP/Q3Fuzz" apply --whitespace=nowarn "$ROOT_DIR/tests/fuzz/q3fuzz_compat.patch"
mkdir -p "$WORK_TMP/hypothesis-db" "$WORK_TMP/www"
python3 - "$WORK_TMP/Q3Fuzz" "$WORK_TMP/hypothesis-db" <<'PY'
import pathlib, sys
q3_root = pathlib.Path(sys.argv[1])
hyp_db = sys.argv[2]
for pyf in q3_root.rglob("*.py"):
    txt = pyf.read_text(encoding="utf-8", errors="replace")
    if "/home/ubuntu/hypothesis-db" in txt:
        pyf.write_text(txt.replace("/home/ubuntu/hypothesis-db", hyp_db), encoding="utf-8")
PY
printf '<html><body>Sparquic HTTP/3 Fuzz Target</body></html>\n' > "$WORK_TMP/www/index.html"

# 3. Build verify-mode Sparquic server & client (all SPARK contracts & Ada runtime checks ON)
cd "$ROOT_DIR"
make build

cp "$ROOT_DIR/server.properties" "$WORK_TMP/q3.properties"
sed -i.bak 's/^idle_timeout_ms.*/idle_timeout_ms = 2000/' "$WORK_TMP/q3.properties"

REUSEPORT_ARG=""
if [ "$(uname -s)" = "Linux" ]; then
  REUSEPORT_ARG="--reuseport"
fi

"$ROOT_DIR/bin/quic_server_main" \
  --config "$WORK_TMP/q3.properties" \
  --workers 4 \
  $REUSEPORT_ARG \
  --port "$Q3_PORT" \
  --dev-cert \
  --www "$WORK_TMP/www" > "$WORK_TMP/srv.log" 2>&1 &
SRV_PID=$!

for _ in $(seq 1 30); do
  grep -q "listening on" "$WORK_TMP/srv.log" && break
  sleep 0.1
done
kill -0 "$SRV_PID"

# 4. Run Q3Fuzz Stateful Mutation Fuzzer + Hypothesis Generation Fuzzer
cd "$WORK_TMP/Q3Fuzz/main"
echo "=== [Q3Fuzz 1/2] Stateful QUIC + HTTP/3 Mutation Fuzzing (-m $Q3_MUTATIONS -p $Q3_PARALLEL) ==="
"$PY_BIN" mutation_fuzzer.py \
  "https://127.0.0.1:$Q3_PORT" \
  "$WORK_TMP/Q3Fuzz/sample_traffics/ff_quicgo.pcapng" \
  "$ROOT_DIR/tests/fuzz/q3fuzz_sm/level_3.json" \
  -dk "$WORK_TMP/Q3Fuzz/sample_traffics/secrets.keylog" \
  -m "$Q3_MUTATIONS" -p "$Q3_PARALLEL" -i 0 -d 0.05

echo "=== [Q3Fuzz 2/2] Stateful QUIC + HTTP/3 Generation Fuzzing (-g $Q3_GENERATIONS -m $Q3_GEN_MUTATIONS -p $Q3_PARALLEL) ==="
"$PY_BIN" generation_fuzzer.py \
  "https://127.0.0.1:$Q3_PORT" \
  "$WORK_TMP/Q3Fuzz/sample_traffics/ff_quicgo.pcapng" \
  "$ROOT_DIR/tests/fuzz/q3fuzz_sm/level_3.json" \
  -dk "$WORK_TMP/Q3Fuzz/sample_traffics/secrets.keylog" \
  -g "$Q3_GENERATIONS" -m "$Q3_GEN_MUTATIONS" -p "$Q3_PARALLEL" -i 0 -d 0.05

# 5. Strict Post-Fuzz Liveness, Exception, and 1-RTT Handshake Gate
if ! kill -0 "$SRV_PID" 2>/dev/null; then
  echo "FAIL: Sparquic server crashed during Q3Fuzz campaign!" >&2
  cat "$WORK_TMP/srv.log" >&2
  exit 1
fi

if grep -Eq "CONSTRAINT_ERROR|PROGRAM_ERROR|STORAGE_ERROR|TASKING_ERROR|ASSERT_FAILURE|raised " "$WORK_TMP/srv.log"; then
  echo "FAIL: Unhandled Ada runtime/contract exception detected in server log!" >&2
  cat "$WORK_TMP/srv.log" >&2
  exit 1
fi

"$ROOT_DIR/bin/quic_client_main" --port "$Q3_PORT" --dev-cert --host localhost

kill -TERM "$SRV_PID"
wait "$SRV_PID"
SRV_PID=""
METRICS_LINE="$(grep 'SPARK QUIC metrics:' "$WORK_TMP/srv.log" | tail -n 1 || true)"
echo "$METRICS_LINE"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Q3Fuzz Stateful QUIC + HTTP/3 Fuzzing Summary"
    echo ""
    echo "| Campaign | Build Mode | Target Config | Crash / Exception / Liveness |"
    echo "|---|---|---|---|"
    echo "| \`mutation_fuzzer.py\` (\`-m $Q3_MUTATIONS -p $Q3_PARALLEL\`) | \`verify\` (\`-gnata\` contracts + runtime checks ON) | 4 workers, \`level_3.json\` SM | **0 crashes, 0 exceptions, 100% live** |"
    echo "| \`generation_fuzzer.py\` (\`-g $Q3_GENERATIONS -m $Q3_GEN_MUTATIONS -p $Q3_PARALLEL\`) | \`verify\` (\`-gnata\` contracts + runtime checks ON) | 4 workers, \`level_3.json\` SM | **0 crashes, 0 exceptions, 100% live** |"
    echo ""
    echo "- Post-campaign metrics: \`${METRICS_LINE}\`"
  } >> "$GITHUB_STEP_SUMMARY"
fi

echo "=== Q3FUZZ STATEFUL FUZZING GATE PASSED ==="
