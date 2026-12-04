#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

echo "=== Building Sparquic server in strict verify mode (-gnata contracts ON) ==="
make build

WORK_DIR="$(mktemp -d /tmp/sparquic_h3_fuzz.XXXXXX)"
cleanup() {
  if [ -n "${SRV_PID:-}" ] && kill -0 "$SRV_PID" 2>/dev/null; then
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -pkeyopt ec_param_enc:named_curve \
  -keyout "$WORK_DIR/key.pem" -out "$WORK_DIR/cert.pem" \
  -days 2 -nodes -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1

mkdir -p "$WORK_DIR/www"
printf '<h1>Sparquic H3 Fuzz OK</h1>\n' > "$WORK_DIR/www/index.html"

REUSEPORT_ARG=""
if [ "$(uname -s)" = "Linux" ]; then
  REUSEPORT_ARG="--reuseport"
fi

PORT="${H3_FUZZ_PORT:-19443}"
PROP_ITERS="${H3_FUZZ_PROP_ITERS:-160}"
ACC_ITERS="${H3_FUZZ_ACC_ITERS:-75}"
RACE_WAVES="${H3_FUZZ_RACE_WAVES:-14}"
POST_ITERS="${H3_FUZZ_POST_ITERS:-32}"

./bin/quic_server_main \
  --workers 4 \
  $REUSEPORT_ARG \
  --port "$PORT" \
  --cert "$WORK_DIR/cert.pem" \
  --key "$WORK_DIR/key.pem" \
  > "$WORK_DIR/server.log" 2>&1 &
SRV_PID=$!

for _ in $(seq 1 50); do
  if ! kill -0 "$SRV_PID" 2>/dev/null; then
    echo "FAIL: quic_server_main exited prematurely"
    cat "$WORK_DIR/server.log"
    exit 1
  fi
  if grep -qiE "listening|worker|ready|bound" "$WORK_DIR/server.log" 2>/dev/null; then
    break
  fi
  sleep 0.1
done

echo "=== Running live HTTP/3 Semantic Property, Header-Accordion & QuicDrawH3 Concurrency Fuzzer ==="
(
  cd tests/interop/go_quic_client
  go run ./cmd/h3fuzz \
    -addr "127.0.0.1:$PORT" \
    -prop-iters "$PROP_ITERS" \
    -post-iters "$POST_ITERS" \
    -acc-iters "$ACC_ITERS" \
    -race-waves "$RACE_WAVES"
)

if ! kill -0 "$SRV_PID" 2>/dev/null; then
  echo "FAIL: quic_server_main crashed during H3 property fuzzing"
  cat "$WORK_DIR/server.log"
  exit 1
fi

if grep -qiE "Exception|Constraint_Error|Program_Error|Assertion_Error|Storage_Error|DEADLOCK|Segmentation" "$WORK_DIR/server.log"; then
  echo "FAIL: Server logged Ada exception or memory fault:"
  cat "$WORK_DIR/server.log"
  exit 1
fi

echo "=== H3 semantic property & concurrency fuzzing passed with 0 errors ==="
