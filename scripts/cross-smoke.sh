#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
target=${1:?target required}
case "$target" in
  aarch64-unknown-linux-musl) emulator=(qemu-aarch64) ;;
  armv7-unknown-linux-musleabi|armv7-unknown-linux-musleabihf) emulator=(qemu-arm) ;;
  x86_64-unknown-linux-musl) emulator=() ;;
  *) exit 2 ;;
esac
binary="$PWD/build/router-binaries/$target/aethon"
(cd "$(dirname "$binary")" && sha256sum -c aethon.sha256)
run() { "${emulator[@]}" "$binary" "$@"; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
run keygen "$tmp/keys"
[[ $(stat -c %a "$tmp/keys") == 700 ]]
[[ $(stat -c %a "$tmp/keys/token") == 600 ]]
[[ $(stat -c %a "$tmp/keys/token.sha256") == 600 ]]
[[ $(printf '%s' "$(cat "$tmp/keys/token")" | sha256sum | cut -d ' ' -f 1) == "$(cat "$tmp/keys/token.sha256")" ]]
if run keygen "$tmp/keys"; then exit 1; fi
fixture=tests/fixtures
run simulate-ssid "$fixture/ax88u-inventory.json" "$fixture/ax88u-policy.json" wl0.1 50 | grep -F '"timeoutRollback":true'
if run plan-ssid "$fixture/ax88u-inventory.json" "$fixture/ax88u-policy.json" wl0.1 30; then exit 1; fi
if run lab-trial "$tmp/state" 60; then exit 1; fi
echo "PASS: $target production binary"
