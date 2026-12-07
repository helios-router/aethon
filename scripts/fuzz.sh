#!/usr/bin/env bash
# Coverage-guided LLVM libFuzzer using the locked production dependency graph.
set -euo pipefail
cd "$(dirname "$0")/.."
seconds=${1:-60}
[[ "$seconds" =~ ^[0-9]+$ ]] && (( seconds > 0 && seconds <= 3600 ))
output="$PWD/build/fuzz"
mkdir -p "$output/corpus" "$output/crashes"
cp fuzz/corpus/* "$output/corpus/"
flags='-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-inline-8bit-counters -C llvm-args=-sanitizer-coverage-pc-table -C llvm-args=-sanitizer-coverage-trace-compares'
# CI uses nightly Rust ASan and clang's external runtime. Stable can run
# coverage-guided fuzzing locally without instrumenting Rust memory accesses.
if [[ ${AETHON_FUZZ_ASAN:-0} == 1 ]]; then
    flags+=' -Zsanitizer=address -Zexternal-clangrt'
fi
# Set target-specific flags so build scripts/proc macros are not instrumented.
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$flags"
export CARGO_PROFILE_DEV_OPT_LEVEL=1
cargo rustc --locked --lib --features fuzzing --crate-type staticlib \
    --target x86_64-unknown-linux-gnu --target-dir "$output/target"
"${CC:-clang}" -fsanitize=fuzzer,address \
    "$output/target/x86_64-unknown-linux-gnu/debug/libaethon.a" \
    -lpthread -ldl -lm -o "$output/aethon-fuzz"
"$output/aethon-fuzz" "$output/corpus" -max_len=8192 -timeout=5 \
    -rss_limit_mb=2048 "-max_total_time=$seconds" "-artifact_prefix=$output/crashes/"
