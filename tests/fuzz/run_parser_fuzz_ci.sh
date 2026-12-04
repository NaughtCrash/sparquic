#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

GNAT_DIR="${GNAT_DIR:-$(dirname "$(ls -d "$HOME"/.local/share/alire/toolchains/gnat_native_*/bin/gnatmake 2>/dev/null | head -n 1 || true)")}"
GPR_DIR="${GPR_DIR:-$(dirname "$(ls -d "$HOME"/.local/share/alire/toolchains/gprbuild_*/bin/gprbuild 2>/dev/null | head -n 1 || true)")}"
if [ -n "${GNAT_DIR:-}" ] && [ -d "$GNAT_DIR" ]; then
  export PATH="$GNAT_DIR:$GPR_DIR:$PATH"
fi

UNAME_S="$(uname -s)"
UNAME_M="$(uname -m)"
if [ "$UNAME_S" = "Darwin" ]; then
  TARGET_OS="darwin"
  MACOSX_DEPLOYMENT_TARGET="$(sw_vers -productVersion 2>/dev/null | cut -d. -f1).0"
  export MACOSX_DEPLOYMENT_TARGET
  OPENSSL_INC="/opt/homebrew/opt/openssl@3/include"
  OPENSSL_LIB="/opt/homebrew/opt/openssl@3/lib"
else
  TARGET_OS="linux"
  OPENSSL_INC="$(pkg-config --variable=includedir openssl 2>/dev/null || echo /usr/include)"
  OPENSSL_LIB="$(pkg-config --variable=libdir openssl 2>/dev/null || echo /usr/lib)"
fi

if [ "$UNAME_M" = "arm64" ] || [ "$UNAME_M" = "aarch64" ]; then
  QUIC_C_ARCH="-march=armv8-a+crypto"
else
  QUIC_C_ARCH="-O2"
fi

PARSER_SEC="${PARSER_FUZZ_SEC:-20}"
CFFI_SEC="${CFFI_FUZZ_SEC:-15}"
WORK_DIR="$(mktemp -d /tmp/sparquic_parser_fuzz.XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT

EXTRA_C="-fsanitize-coverage=trace-pc"
EXTRA_LD="-O2"
if [ "$TARGET_OS" = "linux" ]; then
  # Probe whether GCC links -fsanitize=undefined cleanly for Ada+C binary on Linux CI
  echo 'int main(void){return 0;}' > "$WORK_DIR/u.c"
  if gcc -fsanitize=undefined "$WORK_DIR/u.c" -o "$WORK_DIR/u" >/dev/null 2>&1; then
    EXTRA_C="-fsanitize=undefined"
    EXTRA_LD="-fsanitize=undefined"
  fi
fi

echo "=== [1/2] Building & running coverage-guided Ada+C parser fuzzer (-gnata + trace-pc${EXTRA_C:+ + $EXTRA_C}) ==="
gprbuild -p -P tests/fuzz/fuzz_parsers.gpr \
  -XTARGET_OS="$TARGET_OS" \
  -XQUIC_C_ARCH="$QUIC_C_ARCH" \
  -XOPENSSL_INC="$OPENSSL_INC" \
  -XOPENSSL_LIB="$OPENSSL_LIB" \
  -XFUZZ_EXTRA_C="$EXTRA_C" \
  -XFUZZ_EXTRA_LD="$EXTRA_LD"

./tests/fuzz/bin_parser/parser_fuzz_main "$PARSER_SEC" "$WORK_DIR/crashes"
if [ -d "$WORK_DIR/crashes" ] && [ -n "$(ls -A "$WORK_DIR/crashes" 2>/dev/null || true)" ]; then
  echo "FAIL: parser_fuzzer recorded crash reproducer(s)"
  exit 1
fi

echo "=== [2/2] Building & running C FFI X.509/PEM/www/replay fuzzer (Clang ASan + UBSan + trace-pc) ==="
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -pkeyopt ec_param_enc:named_curve \
  -keyout "$WORK_DIR/key.pem" -out "$WORK_DIR/cert.pem" \
  -days 2 -nodes -subj "/CN=localhost" >/dev/null 2>&1

CLANG_FLAGS="-O2 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra"
clang $CLANG_FLAGS -fsanitize-coverage=trace-pc \
  -I"$OPENSSL_INC" -c src/c/quic_native.c -o "$WORK_DIR/quic_native_asan.o"
clang $CLANG_FLAGS \
  -I"$OPENSSL_INC" -c tests/fuzz/c_ffi_fuzzer.c -o "$WORK_DIR/c_ffi_fuzzer.o"

EXTRA_LIBS="-lcrypto -lpthread"
if [ "$TARGET_OS" = "darwin" ]; then
  EXTRA_LIBS="-L$OPENSSL_LIB -lcrypto"
else
  EXTRA_LIBS="-L$OPENSSL_LIB -lcrypto -lpthread -ldl"
fi
clang $CLANG_FLAGS \
  "$WORK_DIR/c_ffi_fuzzer.o" "$WORK_DIR/quic_native_asan.o" \
  $EXTRA_LIBS -o "$WORK_DIR/c_ffi_fuzzer"

"$WORK_DIR/c_ffi_fuzzer" "$CFFI_SEC" "$WORK_DIR/cert.pem" "$WORK_DIR/key.pem"
echo "=== Parser + C FFI ASan/UBSan fuzz campaigns completed cleanly ==="
