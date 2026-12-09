#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=build/openwrt-smoke
mkdir -p "$work/share"
if [[ ${1:-} != --ci ]]; then
  ./scripts/build-router.sh aarch64-unknown-linux-musl
fi
cp build/router-binaries/aarch64-unknown-linux-musl/aethon "$work/share/aethon"
cp tests/fixtures/ax88u-*.json "$work/share/"
cat > "$work/share/nvram" <<'NVRAM'
#!/bin/sh
[ "$1" = get ] || exit 1
case "$2" in
  sw_mode) cat /tmp/aethon-mode ;;
  firmver) echo 3.0.0.4 ;;
  buildno) echo 388.13 ;;
  productid) echo RT-AX88U ;;
  3rd-party) echo merlin ;;
  extendno) echo 0 ;;
  wl0_ifname) echo eth1 ;;
  wl0_ssid) echo FixtureWiFi ;;
  wl0_bss_enabled) echo 1 ;;
  wl0_auth_mode_x) echo psk2 ;;
  wl_ifnames) echo 'eth1 eth2' ;;
  lan_ifnames) echo 'eth1 eth2 eth3' ;;
  *) exit 1 ;;
esac
NVRAM
cat > "$work/share/wl" <<'WL'
#!/bin/sh
[ "$1" = -i ] || exit 1
case "$2:$3" in
  eth1:assoclist) echo 'assoclist 02:00:00:00:00:01' ;;
  eth2:assoclist) ;;
  eth1:ap_isolate|eth2:ap_isolate) echo 1 ;;
  *) exit 1 ;;
esac
WL
cat > "$work/share/test.sh" <<'GUEST'
#!/bin/sh
set -eu
cp /mnt/nvram /bin/nvram
cp /mnt/wl /usr/sbin/wl
cp /mnt/aethon /tmp/aethon
chmod 755 /bin/nvram /usr/sbin/wl /tmp/aethon
echo 3 >/tmp/aethon-mode
pair=$(mktemp -d)
/tmp/aethon keygen "$pair/keys"
[ "$(wc -c <"$pair/keys/token")" -eq 65 ]
[ "$(printf "%s" "$(cat "$pair/keys/token")" | sha256sum | cut -d " " -f 1)" = "$(cat "$pair/keys/token.sha256")" ]
rm -r "$pair"
native=$(/tmp/aethon self-test)
echo "$native"
for entry in '"platform":"openwrt"' '"qualified":false' '"model":"linux,dummy-virt"' '"complete":true'; do
  echo "$native" | grep -Fq "$entry"
done
echo 'PASS: native OpenWrt survey, reported unqualified'
# From here on the stubs stand in for a Merlin AP; hide the OpenWrt marker so detection picks Merlin.
mv /etc/openwrt_release /tmp/openwrt_release
inventory=$(/tmp/aethon self-test)
echo "$inventory"
for entry in '"platform":"asuswrt-merlin"' '"qualified":true' '"mode":"ap"' '"mac":"02:00:00:00:00:01"' '"apIsolate":true' '"complete":true' '"firmwareBuild":"388.13"' '"ssid":"FixtureWiFi"' '"model":"RT-AX88U"' '"radios":["eth1","eth2"]' '"lanMembers":["eth1","eth2","eth3"]'; do
  echo "$inventory" | grep -Fq "$entry"
done
plan=$(/tmp/aethon plan-ssid /mnt/ax88u-inventory.json /mnt/ax88u-policy.json wl0.1 50)
echo "$plan" | grep -Fq '"previewOnly":true'
echo "$plan" | grep -Fq '"kind":"createTaggedInterface"'
if /tmp/aethon plan-ssid /mnt/ax88u-inventory.json /mnt/ax88u-policy.json wl0.1 30 >/tmp/aethon-error 2>&1; then exit 1; fi
grep -F 'invalid or protected VLAN' /tmp/aethon-error
echo 'PASS: VLAN preview and protected management VLAN refusal'
simulation=$(/tmp/aethon simulate-ssid /mnt/ax88u-inventory.json /mnt/ax88u-policy.json wl0.1 50)
echo "$simulation"
for entry in '"failureCases":7' '"timeoutRollback":true' '"expiredConfirmationRejected":true' '"revocationRollback":true' '"concurrentStageRejected":true' '"confirmed":true'; do
  echo "$simulation" | grep -Fq "$entry"
done
echo 'PASS: VLAN transaction simulation and rollback'
echo 1 >/tmp/aethon-mode
router=$(/tmp/aethon self-test)
echo "$router"
for entry in '"platform":"asuswrt-merlin"' '"qualified":false' '"mode":"router"'; do
  echo "$router" | grep -Fq "$entry"
done
echo 'PASS: Merlin AP inventory, router mode reported unqualified'
GUEST
if [[ ${1:-} == --ci ]]; then
  scripts/fetch-ci-assets.sh openwrt "$work/openwrt.bin"
  cd "$work"
  truncate -s 32M smoke.ext4
  mkfs.ext4 -q -F -d share smoke.ext4
  exec python3 ../../tests/openwrt_boot.py
fi
vm_image=localhost/aethon-openwrt-smoke:alpine-3.22-v1
if ! podman image exists "$vm_image"; then
  mkdir -p "$work/container-context"
  podman build --platform linux/amd64 --pull=missing --tag "$vm_image" --file - "$work/container-context" <<'CONTAINERFILE'
FROM docker.io/library/alpine:3.22
RUN apk add --no-cache qemu-system-aarch64 curl e2fsprogs
CONTAINERFILE
fi
podman run --rm -it --pull=never --platform linux/amd64 -v "$PWD/$work:/work:Z" "$vm_image" sh -ec '
  cd /work
  if [ ! -f openwrt.bin ]; then
    curl -fL -o openwrt.tmp https://downloads.openwrt.org/releases/24.10.2/targets/armsr/armv8/openwrt-24.10.2-armsr-armv8-generic-initramfs-kernel.bin
    mv openwrt.tmp openwrt.bin
  fi
  echo "402e9147fdec6fed3d4d6bc9ac8655236cbd781f7c6270a0aedfbb9e8c2b7bfc  openwrt.bin" | sha256sum -c -
  truncate -s 32M smoke.ext4
  mkfs.ext4 -q -F -d /work/share smoke.ext4
  exec qemu-system-aarch64 -machine virt -accel tcg -cpu cortex-a53 -m 512 -nographic -nic none -kernel openwrt.bin -append console=ttyAMA0 -drive file=smoke.ext4,format=raw,if=virtio,readonly=on
'
