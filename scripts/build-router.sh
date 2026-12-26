#!/usr/bin/env bash
# Build static router binaries; use --local with installed Rust targets and Zig.
set -euo pipefail
cd "$(dirname "$0")/.."
local_build=false
if [[ ${1:-} == --local ]]; then
  local_build=true
  shift
fi
if (( $# == 0 )); then
  set -- aarch64-unknown-linux-musl armv7-unknown-linux-musleabi armv7-unknown-linux-musleabihf x86_64-unknown-linux-musl
fi
for target in "$@"; do
  case "$target" in
    aarch64-unknown-linux-musl|armv7-unknown-linux-musleabi|armv7-unknown-linux-musleabihf|x86_64-unknown-linux-musl) ;;
    *) echo "Unsupported build target: $target" >&2; exit 2 ;;
  esac
done

# Reuse the cross-compiler and build cache established by the ARM smoke test.
work=$PWD/build/openwrt-smoke
mkdir -p "$work/source" "$work/binaries" "$work/cargo"
cp Cargo.toml Cargo.lock "$work/source/"
cp -R src tests "$work/source/"
cp scripts/build-router-worker.sh scripts/zig-requirements.txt "$work/source/"

if "$local_build"; then
  zig=${AETHON_ZIG:-$work/zig/ziglang/zig}
  if [[ ! -x "$zig" ]]; then
    zig=$(command -v zig) || { echo 'Zig is required for --local' >&2; exit 1; }
  fi
  for target in "$@"; do
    if ! rustup target list --installed | grep -Fxq "$target"; then
      echo "Rust target is not installed: $target" >&2
      exit 1
    fi
  done
  (
    cd "$work/source"
    AETHON_ZIG="$zig" AETHON_OUTPUT="$work/binaries" bash build-router-worker.sh "$@"
  )
else
  podman run --rm --platform linux/amd64 -v "$work:/work:Z" -w /work/source docker.io/library/rust:bookworm bash -ec '
    rustup target add "$@"
    if [ ! -x /work/zig/ziglang/zig ]; then
      apt-get update -qq
      apt-get install -y -qq python3-pip
      python3 -m pip install --no-deps --require-hashes --target /work/zig -r zig-requirements.txt
    fi
    export AETHON_ZIG=/work/zig/ziglang/zig AETHON_OUTPUT=/work/binaries CARGO_HOME=/work/cargo
    bash build-router-worker.sh "$@"
  ' -- "$@"
fi
mkdir -p build/router-binaries
for target in "$@"; do
  mkdir -p "build/router-binaries/$target"
  cp "$work/binaries/$target/aethon" "build/router-binaries/$target/aethon"
  (cd "build/router-binaries/$target" && sha256sum aethon > aethon.sha256)
  printf 'Built build/router-binaries/%s/aethon\n' "$target"
done
