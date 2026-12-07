#!/usr/bin/env bash
# Fetch only immutable, checksum-pinned assets; never trust a cache hit blindly.
set -euo pipefail
case "${1:-}" in
  zig)
    url=https://ziglang.org/download/0.13.0/zig-linux-x86_64-0.13.0.tar.xz
    digest=d45312e61ebcc48032b77bc4cf7fd6915c11fa16e4aad116b66c9468211230ea
    ;;
  openwrt)
    url=https://downloads.openwrt.org/releases/24.10.2/targets/armsr/armv8/openwrt-24.10.2-armsr-armv8-generic-initramfs-kernel.bin
    digest=402e9147fdec6fed3d4d6bc9ac8655236cbd781f7c6270a0aedfbb9e8c2b7bfc
    ;;
  *) echo 'Expected zig or openwrt' >&2; exit 2 ;;
esac
destination=${2:?destination required}
mkdir -p "$(dirname "$destination")"
verify() { printf '%s  %s\n' "$digest" "$1" | sha256sum -c -; }
if [[ -e "$destination" ]]; then
  verify "$destination"
  exit
fi
tmp=$(mktemp "${destination}.XXXXXX")
trap 'rm -f "$tmp"' EXIT
curl --fail --location --retry 3 --retry-max-time 120 --connect-timeout 20 --max-time 180 -o "$tmp" "$url"
verify "$tmp"
mv -f "$tmp" "$destination"
