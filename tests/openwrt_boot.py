#!/usr/bin/env python3
"""Boot the pinned ARM64 OpenWrt kernel without a NIC and run smoke assertions."""
import os
import re
import selectors
import subprocess
import sys
import time

process = subprocess.Popen([
    "qemu-system-aarch64", "-machine", "virt", "-accel", "tcg", "-cpu",
    "cortex-a53", "-m", "512", "-nographic", "-nic", "none", "-no-reboot",
    "-kernel", "openwrt.bin", "-append", "console=ttyAMA0",
    "-drive", "file=smoke.ext4,format=raw,if=virtio,readonly=on",
], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
try:
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + 240
        output = b""
        entered = False
        started = False
        while time.monotonic() < deadline:
            for key, _ in selector.select(timeout=1):
                chunk = os.read(key.fd, 4096)
                if not chunk:
                    raise RuntimeError("OpenWrt exited before smoke result")
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
                output = (output + chunk)[-32768:]
                if not entered and b"Please press Enter" in output:
                    process.stdin.write(b"\n")
                    process.stdin.flush()
                    entered = True
                if not started and re.search(rb"root@[^:\r\n]+:[^#\r\n]*#", output):
                    process.stdin.write(b"mount -o ro /dev/vda /mnt && sh /mnt/test.sh; echo AETHON_SMOKE_RESULT=$?\n")
                    process.stdin.flush()
                    started = True
                match = re.search(rb"[\r\n]AETHON_SMOKE_RESULT=(\d+)[\r\n]", output)
                if match:
                    sys.exit(int(match[1]))
        raise TimeoutError("OpenWrt smoke test timed out")
finally:
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
