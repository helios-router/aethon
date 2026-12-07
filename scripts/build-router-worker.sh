#!/usr/bin/env bash
set -euo pipefail
: "${AETHON_ZIG:?Zig path required}" "${AETHON_OUTPUT:?Output directory required}"
export AETHON_ZIG
# Isolate the Zig cache from the host's read-only home and keep it reusable.
export ZIG_GLOBAL_CACHE_DIR=${ZIG_GLOBAL_CACHE_DIR:-$PWD/zig-cache}
export CARGO_TARGET_DIR="$PWD/target"
host=$(rustc -vV | sed -n 's/^host: //p')
linker="$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld"
test -x "$linker"

for target in "$@"; do
  case "$target" in
    aarch64-unknown-linux-musl) zig_target=aarch64-linux-musl; machine=AArch64; elf_class=ELF64; cpu= ;;
    armv7-unknown-linux-musleabi) zig_target=arm-linux-musleabi; machine=ARM; elf_class=ELF32; cpu=-mcpu=cortex_a9 ;;
    armv7-unknown-linux-musleabihf) zig_target=arm-linux-musleabihf; machine=ARM; elf_class=ELF32; cpu=-mcpu=cortex_a9 ;;
    x86_64-unknown-linux-musl) zig_target=x86_64-linux-musl; machine='Advanced Micro Devices X86-64'; elf_class=ELF64; cpu= ;;
    *) echo "Unsupported build target: $target" >&2; exit 2 ;;
  esac
  export AETHON_RUST_TARGET="$target" AETHON_ZIG_TARGET="$zig_target" AETHON_CPU="$cpu"
  wrapper="$PWD/router-cc"
  cat > "$wrapper" <<'COMPILER'
#!/usr/bin/env bash
set -eu
args=()
if [[ -n "$AETHON_CPU" ]]; then args+=("$AETHON_CPU"); fi
for arg in "$@"; do
  # cc-rs uses Rust's triple; Zig needs the target spelling selected above.
  case "$arg" in
    "--target=$AETHON_RUST_TARGET") continue ;;
    --target=arm-unknown-linux-musleabihf)
      [[ "$AETHON_RUST_TARGET" != armv7-unknown-linux-musleabihf ]] || continue ;;
    -march=armv7-a) [[ -z "$AETHON_CPU" ]] || continue ;;
  esac
  args+=("$arg")
done
exec "$AETHON_ZIG" cc -target "$AETHON_ZIG_TARGET" "${args[@]}"
COMPILER
  chmod +x "$wrapper"
  cc_variable=CC_${target//-/_}
  cargo_prefix=CARGO_TARGET_${target//-/_}
  cargo_prefix=${cargo_prefix^^}
  env "$cc_variable=$wrapper" "${cargo_prefix}_LINKER=$linker" \
    "${cargo_prefix}_RUSTFLAGS=-C linker-flavor=ld.lld -C target-feature=+crt-static" \
    cargo build --locked --release --target "$target"
  binary="target/$target/release/aethon"
  readelf -h "$binary" | grep -F "Machine:" | grep -F "$machine"
  readelf -h "$binary" | grep -F "Class:" | grep -F "$elf_class"
  if readelf -lW "$binary" | grep INTERP >/dev/null || readelf -dW "$binary" | grep NEEDED >/dev/null; then
    echo "Expected a static executable: $target" >&2
    exit 1
  fi
  if [[ "$target" == armv7-unknown-linux-musleabihf ]]; then
    readelf -h "$binary" | grep -F 'hard-float ABI'
  elif [[ "$target" == armv7-unknown-linux-musleabi ]]; then
    readelf -h "$binary" | grep -F 'soft-float ABI'
  fi
  mkdir -p "$AETHON_OUTPUT/$target"
  cp "$binary" "$AETHON_OUTPUT/$target/aethon"
done
