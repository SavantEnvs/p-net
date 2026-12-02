#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# p-net's public tree is an "evaluation version": stack sources, headers and the gtest suite, but no
# build system, port layer (pnal) or OS abstraction. So the build is spelled out here:
#   * the headers upstream's CMake would configure (mayhem/gen_headers.sh),
#   * the stack (every src/common + src/device file; pf_snmp.c needs the SNMP agent of the absent
#     port layer and does not compile with PNET_OPTION_SNMP=0, src/drivers/lan9662 is a hardware
#     driver), instrumented, + the fuzzing port (mayhem/harness/fuzz_port.c, pnal_buf.c),
#   * upstream's unit-test suite, as upstream builds it (-DUNIT_TEST, its mocks, real osal).
# Everything lands under build-mayhem/ (gitignored by upstream's `build*/`).
OSAL=/opt/toolchains/deps/osal
B="$SRC/build-mayhem"
mkdir -p "$B/gen" "$B/fuzz" "$B/test"
bash "$SRC/mayhem/gen_headers.sh" "$B/gen"

STACK_SRCS=()
for f in "$SRC"/src/common/*.c "$SRC"/src/device/*.c; do
  [ "$(basename "$f")" = pf_snmp.c ] && continue
  STACK_SRCS+=("$f")
done
INC=(-I"$SRC/include" -I"$SRC/src" -I"$SRC/src/common" -I"$SRC/src/device" -I"$B/gen" -I"$OSAL/include")

# compile_all <objdir> <compiler> <flags...> -- <sources...>
compile_all() {
  local out="$1" cc="$2"; shift 2
  local flags=()
  while [ "$1" != "--" ]; do flags+=("$1"); shift; done; shift
  mkdir -p "$out"
  printf '%s\n' "$@" | xargs -P "$MAYHEM_JOBS" -I{} sh -c \
    'f="$1"; shift; o="$0/$(basename "${f%.*}").o"; exec "$@" -c "$f" -o "$o"' \
    "$out" {} "$cc" "${flags[@]}"
}

# 1) The stack + fuzzing port, instrumented (ASan+UBSan from $SANITIZER_FLAGS, SanCov, DWARF 3).
FUZZ_CFLAGS=($SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link "${INC[@]}" -I"$SRC/mayhem/harness")
rm -f "$B/fuzz/obj/"*.o
compile_all "$B/fuzz/obj" "$CC" "${FUZZ_CFLAGS[@]}" -- "${STACK_SRCS[@]}" \
  "$SRC/mayhem/harness/pnal_buf.c" "$SRC/mayhem/harness/fuzz_port.c"
rm -f "$B/fuzz/libpnet_fuzz.a"
ar rcs "$B/fuzz/libpnet_fuzz.a" "$B/fuzz/obj/"*.o
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"

# 2) Each harness twice: libFuzzer binary + run-once standalone reproducer.
for h in fuzz_eth fuzz_rpc fuzz_session fuzz_file; do
  $CC "${FUZZ_CFLAGS[@]}" -c "$SRC/mayhem/harness/$h.c" -o "$B/fuzz/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/fuzz/$h.o" "$B/fuzz/libpnet_fuzz.a" \
    "$B/fuzz/lsan_off.o" -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/fuzz/standalone_main.o" "$B/fuzz/$h.o" \
    "$B/fuzz/libpnet_fuzz.a" "$B/fuzz/lsan_off.o" -o "$SRC/$h-standalone"
done

# 3) Upstream's gtest suite, with normal flags (no sanitizers), as upstream builds it: -DUNIT_TEST
#    maps the port functions to test/mocks.cpp; frame buffers come from mayhem/harness/pnal_buf.c
#    (the absent port's job), osal is the real one.
TEST_FLAGS=(-O1 -g -DUNIT_TEST $COVERAGE_FLAGS "${INC[@]}" -I"$SRC/test")
TEST_SRCS=()
for f in "$SRC"/test/*.cpp; do
  [ "$(basename "$f")" = test_snmp.cpp ] && continue   # needs PNET_OPTION_SNMP
  TEST_SRCS+=("$f")
done
rm -f "$B/test/obj/"*.o
compile_all "$B/test/obj" "$CC" "${TEST_FLAGS[@]}" -w -- "${STACK_SRCS[@]}" \
  "$SRC/mayhem/harness/pnal_buf.c" "$SRC/mayhem/harness/unittest_pnal.c"
compile_all "$B/test/obj" "$CXX" "${TEST_FLAGS[@]}" -w -- "${TEST_SRCS[@]}"
$CXX $COVERAGE_FLAGS "$B/test/obj/"*.o "$OSAL/lib/libosal.a" -lgtest -lpthread -o "$B/test/pf_test"

echo "build.sh: built fuzz_eth fuzz_rpc fuzz_session fuzz_file (+ -standalone) and build-mayhem/test/pf_test"
