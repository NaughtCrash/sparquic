UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

GNATPROVE ?= $(or $(shell command -v gnatprove 2>/dev/null),$(firstword $(wildcard $(HOME)/.local/share/alire/releases/gnatprove_*/bin/gnatprove)))
GPRBUILD  ?= $(or $(shell command -v gprbuild 2>/dev/null),$(firstword $(wildcard $(HOME)/.local/share/alire/toolchains/gprbuild_*/bin/gprbuild)))
GNAT_BIN  ?= $(dir $(or $(shell command -v gnatmake 2>/dev/null),$(firstword $(wildcard $(HOME)/.local/share/alire/toolchains/gnat_native_*/bin/gnatmake))))

PATH := $(GNAT_BIN):$(dir $(GPRBUILD)):$(dir $(GNATPROVE)):$(PATH)
export PATH

ifeq ($(UNAME_S),Darwin)
  TARGET_OS ?= darwin
  HOST_MACOS_MAJOR := $(shell sw_vers -productVersion 2>/dev/null | cut -d. -f1)
  MACOSX_DEPLOYMENT_TARGET ?= $(if $(HOST_MACOS_MAJOR),$(HOST_MACOS_MAJOR).0,15.0)
  export MACOSX_DEPLOYMENT_TARGET
else ifneq ($(filter MINGW% MSYS% CYGWIN% Windows_NT,$(UNAME_S)),)
  TARGET_OS ?= windows
else
  TARGET_OS ?= linux
endif

CC_MACHINE := $(shell $(GNAT_BIN)gcc -dumpmachine 2>/dev/null)
ifneq ($(filter arm64% aarch64%,$(if $(CC_MACHINE),$(CC_MACHINE),$(UNAME_M))),)
  QUIC_C_ARCH ?= -march=armv8-a+crypto
else
  QUIC_C_ARCH ?= -O3
endif

ifeq ($(OPENSSL_INC),)
  ifneq ($(wildcard /opt/homebrew/opt/openssl@3/include),)
    OPENSSL_INC := /opt/homebrew/opt/openssl@3/include
    OPENSSL_LIB := /opt/homebrew/opt/openssl@3/lib
  else ifneq ($(wildcard /ucrt64/include/openssl),)
    OPENSSL_INC := /ucrt64/include
    OPENSSL_LIB := /ucrt64/lib
  else
    OPENSSL_PC_INC := $(shell pkg-config --variable=includedir openssl 2>/dev/null)
    OPENSSL_PC_LIB := $(shell pkg-config --variable=libdir openssl 2>/dev/null)
    OPENSSL_INC := $(if $(OPENSSL_PC_INC),$(OPENSSL_PC_INC),/usr/include)
    OPENSSL_LIB := $(if $(OPENSSL_PC_LIB),$(OPENSSL_PC_LIB),/usr/lib)
  endif
endif

GPR_EXT := -XTARGET_OS=$(TARGET_OS) -XQUIC_C_ARCH=$(QUIC_C_ARCH) -XOPENSSL_INC=$(OPENSSL_INC) -XOPENSSL_LIB=$(OPENSSL_LIB)

.PHONY: all build release prove prove-core prove-unit test soak clean clean-cache

all: prove build test

build:
	@if [ -f bin/.build_mode ] && [ "$$(cat bin/.build_mode)" != "verify" ]; then \
	  rm -f bin/udp_server_main* bin/udp_client_main* bin/spark_self_test* bin/quic_server_main* bin/quic_client_main*; \
	fi
	$(GPRBUILD) -p -P sparquic.gpr $(GPR_EXT)
	@mkdir -p bin && printf "verify" > bin/.build_mode

release:
	@if [ ! -f bin/.build_mode ] || [ "$$(cat bin/.build_mode)" != "release" ]; then \
	  rm -f bin/udp_server_main* bin/udp_client_main* bin/spark_self_test* bin/quic_server_main* bin/quic_client_main*; \
	fi
	$(GPRBUILD) -p -P sparquic.gpr -XBUILD_MODE=release $(GPR_EXT)
	@mkdir -p bin && printf "release" > bin/.build_mode

WHY3_CACHE_DIR := $(CURDIR)/.why3_cache
PROVE_JOBS ?= 4
PROVE_TIMEOUT ?= 30
PROVE_FLAGS := --no-subprojects --level=2 --timeout=$(PROVE_TIMEOUT) --prover=cvc5,z3,altergo --memlimit=0 --mode=all --counterexamples=off --checks-as-errors=on --warnings=error --report=statistics -j$(PROVE_JOBS)

prove:
	@ulimit -n 8192 2>/dev/null || true; \
	CACHE_ARG=""; \
	if mkdir -p "$(WHY3_CACHE_DIR)" 2>/dev/null && [ -w "$(WHY3_CACHE_DIR)" ]; then \
	  CACHE_ARG="--memcached-server=file:$(WHY3_CACHE_DIR)"; \
	fi; \
	for u in sparquic-tls13.adb sparquic-qpack.adb sparquic-http3.adb sparquic-connection.adb sparquic-server_engine.adb sparquic-worker_pool.adb quic_server_main.adb; do \
	  stem="$${u%.*}"; \
	  if [ ! -f "obj/gnatprove/$$stem.spark" ]; then \
	    $(GNATPROVE) -P sparquic.gpr $(GPR_EXT) $(PROVE_FLAGS) $$CACHE_ARG -u "$$u" || exit $$?; \
	  fi; \
	done; \
	$(GNATPROVE) -P sparquic.gpr $(GPR_EXT) $(PROVE_FLAGS) $$CACHE_ARG

prove-core:
	@ulimit -n 8192 2>/dev/null || true; \
	CACHE_ARG=""; \
	if mkdir -p "$(WHY3_CACHE_DIR)" 2>/dev/null && [ -w "$(WHY3_CACHE_DIR)" ]; then \
	  CACHE_ARG="--memcached-server=file:$(WHY3_CACHE_DIR)"; \
	fi; \
	$(GNATPROVE) -P sparquic.gpr $(GPR_EXT) $(PROVE_FLAGS) $$CACHE_ARG -u sparquic.ads sparquic-types.ads sparquic-packet.ads sparquic-packet.adb sparquic-session.ads sparquic-session.adb sparquic-server.ads sparquic-server.adb sparquic-client.ads sparquic-client.adb spark_self_test.adb

prove-unit:
	@ulimit -n 8192 2>/dev/null || true; \
	CACHE_ARG=""; \
	if mkdir -p "$(WHY3_CACHE_DIR)" 2>/dev/null && [ -w "$(WHY3_CACHE_DIR)" ]; then \
	  CACHE_ARG="--memcached-server=file:$(WHY3_CACHE_DIR)"; \
	fi; \
	$(GNATPROVE) -P sparquic.gpr $(GPR_EXT) $(PROVE_FLAGS) $$CACHE_ARG -u $(UNIT)

test: build
	./bin/spark_self_test
	$(GPRBUILD) -p -P tests/tests.gpr $(GPR_EXT)
	./tests/bin/run_all_tests

soak: release
	bash tests/interop/run_soak.sh

clean:
	rm -f obj/*.o obj/*.ali obj/*.bexch obj/*.d obj/*.stderr obj/*.stdout
	rm -rf obj/libsparkcrypto obj/sparklib obj/hmac_ada obj/hkdf_ada obj/sparknacl
	rm -rf obj_release bin tests/obj tests/bin

clean-cache:
	rm -rf obj/gnatprove .why3_cache
