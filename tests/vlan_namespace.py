#!/usr/bin/env python3
"""Exercise the guest VLAN plan on disposable Linux interfaces.

Run as a regular user on a Linux host with iproute2 and user namespaces.
The test enters a fresh network namespace before any network operation.
"""
import ctypes
import os
import signal
import json
import pathlib
import socket
import struct
import tempfile
import time
import subprocess
import sys

# These checks are asserts, many of which also run the agent: never skip them.
if not __debug__:
    raise SystemExit("run without python -O: these tests rely on assert")

ROOT = pathlib.Path(__file__).resolve().parents[1]
ETHERTYPE = 0x88B5
VLAN = int(os.environ.get("AETHON_LAB_VLAN", "50"))
assert VLAN in (40, 50)
SWITCH_VLAN = f"switch0.{VLAN}"


def ip(*args):
    return subprocess.check_output(["ip", *args], text=True)


def links():
    return {link["ifname"]: link for link in json.loads(ip("-j", "link", "show"))}


def packet_socket(interface, ethertype):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ethertype))
    sock.bind((interface, ethertype))
    sock.settimeout(0.1)
    return sock


def matching_packet(sock, payload, timeout=0.8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            frame = sock.recv(4096)
        except TimeoutError:
            continue
        offset = 14
        # Detect leaked 802.1Q/802.1ad frames as well as untagged ones.
        while frame[offset - 2:offset] in (b"\x81\x00", b"\x88\xa8"):
            offset += 4
        if frame[offset:offset + len(payload)] == payload:
            return True
    return False


def check_traffic(source, target, blocked, payload, ethertype=ETHERTYPE, destination=b"\xff" * 6):
    with packet_socket(source, ethertype) as sender, packet_socket(target, ethertype) as receiver, packet_socket(blocked, 3) as isolated:
        source_mac = bytes.fromhex(links()[source]["address"].replace(":", ""))
        frame = destination + source_mac + ethertype.to_bytes(2, "big") + payload.ljust(46, b"\0")
        sender.send(frame)
        assert matching_packet(receiver, payload), f"No expected traffic on {target}"
        assert not matching_packet(isolated, payload), f"Traffic leaked to {blocked}"


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def arp(source, source_ip, destination_ip, reply=False, peer=None):
    mac = bytes.fromhex(links()[source]["address"].replace(":", ""))
    target_mac = bytes.fromhex(links()[peer]["address"].replace(":", "")) if peer else b"\0" * 6
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2 if reply else 1,
                       mac, socket.inet_aton(source_ip), target_mac, socket.inet_aton(destination_ip))


def dhcp(source, offer=False):
    mac = bytes.fromhex(links()["client0" if offer else source]["address"].replace(":", ""))
    bootp = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 2 if offer else 1, 1, 6, 0,
                        0xa37e0050, 0, 0x8000, b"\0" * 4,
                        socket.inet_aton(f"10.{VLAN}.0.100") if offer else b"\0" * 4,
                        socket.inet_aton(f"10.{VLAN}.0.1") if offer else b"\0" * 4,
                        b"\0" * 4, mac.ljust(16, b"\0"), b"\0" * 64, b"\0" * 128)
    bootp += b"\x63\x82\x53\x63\x35\x01" + bytes([2 if offer else 1]) + b"\xff"
    udp = struct.pack("!HHHH", 67 if offer else 68, 68 if offer else 67, 8 + len(bootp), 0) + bootp
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 50, 0, 64, 17, 0,
                         socket.inet_aton(f"10.{VLAN}.0.1" if offer else "0.0.0.0"), b"\xff" * 4)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + udp


def neighbor_discovery(source, reply=False):
    src = socket.inet_pton(socket.AF_INET6, "fe80::50" if reply else "fe80::100")
    dst = socket.inet_pton(socket.AF_INET6, "ff02::1" if reply else "ff02::1:ff00:50")
    target = socket.inet_pton(socket.AF_INET6, "fe80::50")
    mac = bytes.fromhex(links()[source]["address"].replace(":", ""))
    icmp = struct.pack("!BBHI16sBB6s", 136 if reply else 135, 0, 0,
                       0x20000000 if reply else 0, target, 2 if reply else 1, 1, mac)
    pseudo = src + dst + struct.pack("!I3xB", len(icmp), 58)
    icmp = icmp[:2] + struct.pack("!H", checksum(pseudo + icmp)) + icmp[4:]
    header = struct.pack("!IHBB16s16s", 6 << 28, len(icmp), 58, 255, src, dst)
    return header + icmp, b"\x33\x33" + dst[-4:]


def test():
    if set(links()) != {"lo"}:
        raise RuntimeError("Refusing to run outside a fresh network namespace")
    binary = ROOT / "build/lab/release/aethon"
    # Mount a namespace-local sysfs so the Rust executor observes the same
    # virtual interfaces as iproute2.
    if {entry.name for entry in pathlib.Path("/sys/class/net").glob("*")} != {"lo"}:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.mount(b"sysfs", b"/sys", b"sysfs", 0, None) != 0:
            raise OSError(ctypes.get_errno(), "cannot mount namespace-local sysfs")
    ip("link", "add", "dev", "br0", "type", "bridge")
    for left, right in (("eth0", "switch0"), ("wl0.1", "client0"), ("native0", "nativepeer")):
        ip("link", "add", "dev", left, "type", "veth", "peer", "name", right)
        ip("link", "set", "dev", left, "master", "br0")
        ip("link", "set", "dev", left, "up")
        ip("link", "set", "dev", right, "up")
    ip("link", "set", "dev", "br0", "up")
    ip("link", "add", "link", "switch0", "name", SWITCH_VLAN, "type", "vlan", "id", str(VLAN))
    ip("link", "set", "dev", SWITCH_VLAN, "up")
    original = set(links())
    with tempfile.TemporaryDirectory(prefix="aethon-lab-") as directory:
        state = pathlib.Path(directory) / "trial"
        try:
            subprocess.run([str(binary), "lab-trial", str(state), "30", str(VLAN)], check=True)
            journal = json.loads((state / "journal.json").read_text())
            status = json.loads(subprocess.check_output([str(binary), "trial-status", str(state)]))
            assert status["pending"] and status["watchdogRunning"]
            os.kill(status["watchdog"]["pid"], signal.SIGHUP)
            status = json.loads(subprocess.check_output([str(binary), "trial-status", str(state)]))
            assert status["watchdogRunning"]
            assert links()["eth0"]["master"] == "br0"
            check_traffic("client0", SWITCH_VLAN, "nativepeer", b"aethon-guest-out")
            check_traffic(SWITCH_VLAN, "client0", "nativepeer", b"aethon-guest-in")
            check_traffic("switch0", "nativepeer", "client0", b"aethon-native")
            check_traffic("client0", SWITCH_VLAN, "nativepeer", dhcp("client0"), 0x0800)
            check_traffic(SWITCH_VLAN, "client0", "nativepeer", dhcp(SWITCH_VLAN, True), 0x0800)
            check_traffic("client0", SWITCH_VLAN, "nativepeer",
                          arp("client0", f"10.{VLAN}.0.100", f"10.{VLAN}.0.1"), 0x0806)
            check_traffic(SWITCH_VLAN, "client0", "nativepeer",
                          arp(SWITCH_VLAN, f"10.{VLAN}.0.1", f"10.{VLAN}.0.100", True, "client0"), 0x0806,
                          bytes.fromhex(links()["client0"]["address"].replace(":", "")))
            for source, target, reply in (("client0", SWITCH_VLAN, False), (SWITCH_VLAN, "client0", True)):
                payload, destination = neighbor_discovery(source, reply)
                check_traffic(source, target, "nativepeer", payload, 0x86DD, destination)
            print("PASS: tagged forwarding, native isolation, DHCP/ARP/IPv6 packets in both directions", flush=True)
            # The staging process has exited. The detached worker must restore
            # the network without another command from this test process.
            deadline = time.monotonic() + 40
            while (state / "journal.json").exists() and time.monotonic() < deadline:
                time.sleep(0.25)
            assert not (state / "journal.json").exists(), "watchdog failed"
            status = json.loads(subprocess.check_output([str(binary), "trial-status", str(state)]))
            assert status["watchdog"]["phase"] == "recovered"
            assert set(links()) == original
            assert links()["wl0.1"]["master"] == "br0"
            check_traffic("client0", "nativepeer", SWITCH_VLAN, b"aethon-restored")
            print("PASS: independent timeout restored original bridge and forwarding", flush=True)
            subprocess.run([str(binary), "lab-trial", str(state), "300", str(VLAN)], check=True)
            subprocess.run([str(binary), "recover-ssid", str(state)], check=True)
            subprocess.run([str(binary), "recover-ssid", str(state)], check=True)
            assert set(links()) == original
            print("PASS: manual recovery is repeatable", flush=True)
            # Recreate the journaled crash boundary: link creation succeeded
            # but the alias command never ran. It must remain safe to recover.
            bridge = "aeb" + journal["marker"][7:19]
            journal["phase"] = "staging"
            (state / "journal.json").write_text(json.dumps(journal))
            (state / "journal.json").chmod(0o600)
            ip("link", "add", "name", bridge, "type", "bridge")
            ip("link", "set", "dev", bridge, "alias", "foreign-owner")
            result = subprocess.run([str(binary), "recover-ssid", str(state)])
            assert result.returncode != 0 and bridge in links()
            ip("link", "set", "dev", bridge, "alias", "")
            subprocess.run([str(binary), "recover-ssid", str(state)], check=True)
            assert set(links()) == original
            print("PASS: pre-alias crash recovery and foreign ownership refusal", flush=True)
            assignment_lab(binary, pathlib.Path(directory), original)
        finally:
            for pending in (state, pathlib.Path(directory) / "ap" / "state"):
                if pending.exists():
                    subprocess.run([str(binary), "recover-ssid", str(pending)], check=True)


def assignment_lab(binary, directory, original):
    """A granted assignment: stage, confirm, then survive restarts and reboots."""
    ap = directory / "ap"
    ap.mkdir(mode=0o700)
    wl = directory / "wl.log"
    env = {**os.environ, "AETHON_LAB_WL_LOG": str(wl)}

    def aethon(*args, check=True):
        result = subprocess.run([str(binary), *map(str, args)], env=env, capture_output=True, text=True)
        assert result.returncode == 0 or not check, result.stderr
        return result

    def reconcile():
        return json.loads(aethon("reconcile", ap).stdout)["assignments"][0]

    def reconcile_all():
        return json.loads(aethon("reconcile", ap).stdout)["assignments"]

    def switches():
        lines = wl.read_text().splitlines() if wl.exists() else []
        wl.unlink(missing_ok=True)
        return lines

    def forwarding(tag):
        check_traffic("client0", SWITCH_VLAN, "nativepeer", tag + b"-out")
        check_traffic(SWITCH_VLAN, "client0", "nativepeer", tag + b"-in")
        check_traffic("switch0", "nativepeer", "client0", tag + b"-native")

    aethon("grant", ap, "--uplink", "eth0", "--management-vlan", "30", "wl0.1", VLAN)
    staged = json.loads(aethon("lab-assign", ap, "30", VLAN).stdout)
    marker = staged["marker"]
    bridge, tagged = "aeb" + marker[7:19], "aev" + marker[7:19]
    assert switches() == ["wl0.1 down", "wl0.1 up"]
    forwarding(b"aethon-staged")
    assert aethon("lab-confirm", ap, "aethon-" + "0" * 32, check=False).returncode != 0
    confirmed = json.loads(aethon("lab-confirm", ap, marker).stdout)
    assert confirmed["confirmed"] and not (ap / "state" / "journal.json").exists()
    saved = json.loads((ap / "assignments.json").read_text())["assignments"]
    assert saved == [{"slot": "wl0.1", "vlan": VLAN, "uplink": "eth0", "marker": marker}]
    # Confirming again is harmless; the watchdog stands down without rolling back.
    aethon("lab-confirm", ap, marker)
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        status = json.loads(aethon("trial-status", ap / "state").stdout)
        if (status.get("watchdog") or {}).get("phase") == "journal-cleared":
            break
        time.sleep(0.25)
    else:
        raise AssertionError("watchdog did not stand down after confirm")
    # Wait out the original rollback deadline.
    time.sleep(staged["rollbackAfterSeconds"] + 2)
    assert links()["wl0.1"]["master"] == bridge and switches() == []
    forwarding(b"aethon-confirmed")
    assert reconcile()["state"] == "active" and switches() == []
    print("PASS: confirmed assignment outlives its rollback deadline", flush=True)

    # Firmware wireless restart: the guest is put back into br0, Aethon's links remain.
    ip("link", "set", "dev", "wl0.1", "nomaster")
    ip("link", "set", "dev", "wl0.1", "master", "br0")
    assert reconcile()["state"] == "repaired" and switches() == ["wl0.1 down", "wl0.1 up"]
    assert links()["wl0.1"]["master"] == bridge
    assert reconcile()["state"] == "active"
    forwarding(b"aethon-restart")
    # Reboot: the owned links are gone and the guest is in br0.
    ip("link", "del", "dev", tagged)
    ip("link", "del", "dev", bridge)
    ip("link", "set", "dev", "wl0.1", "master", "br0")
    assert reconcile()["state"] == "repaired" and switches() == ["wl0.1 down", "wl0.1 up"]
    assert links()["wl0.1"]["master"] == bridge and links()[tagged]["master"] == bridge
    forwarding(b"aethon-reboot")
    print("PASS: reconcile restores the assignment after a wireless restart and a reboot", flush=True)

    # Something Aethon does not own holds the guest: report it, change nothing.
    ip("link", "add", "name", "brmanual", "type", "bridge")
    ip("link", "set", "dev", "wl0.1", "master", "brmanual")
    result = reconcile()
    assert result["state"] == "error" and "brmanual" in result["error"], result
    assert links()["wl0.1"]["master"] == "brmanual" and switches() == []
    # A guest stranded in br0 without its grant is kept off the air.
    ip("link", "set", "dev", "wl0.1", "master", "br0")
    ip("link", "del", "dev", "brmanual")
    grants = (ap / "grants.json").read_text()
    (ap / "grants.json").write_text(grants.replace(f'"vlan":{VLAN}', '"vlan":99'))
    result = reconcile()
    assert result["state"] == "error" and links()["wl0.1"]["master"] == "br0"
    assert switches() == ["wl0.1 down"]
    (ap / "grants.json").write_text(grants)
    assert reconcile()["state"] == "repaired" and links()["wl0.1"]["master"] == bridge
    switches()
    print("PASS: foreign owners are left alone and an ungranted guest is kept down", flush=True)

    # A second guest (the other band's copy of the network) joins the same VLAN.
    ip("link", "add", "dev", "wl1.1", "type", "veth", "peer", "name", "client1")
    ip("link", "set", "dev", "wl1.1", "master", "br0")
    ip("link", "set", "dev", "wl1.1", "up")
    ip("link", "set", "dev", "client1", "up")
    aethon("grant", ap, "wl1.1", VLAN)
    joined = json.loads(aethon("lab-assign", ap, "30", VLAN, "wl1.1").stdout)
    second = joined["marker"]
    assert switches() == ["wl1.1 down", "wl1.1 up"]
    assert links()["wl1.1"]["master"] == bridge and links()["wl0.1"]["master"] == bridge
    assert not any(name.endswith(second[7:19]) for name in links()), "a join created links"
    aethon("lab-confirm", ap, second)
    saved = json.loads((ap / "assignments.json").read_text())["assignments"]
    assert saved == [{"slot": "wl0.1", "vlan": VLAN, "uplink": "eth0", "marker": marker},
                     {"slot": "wl1.1", "vlan": VLAN, "uplink": "eth0", "marker": second, "links": marker}]
    check_traffic("client1", SWITCH_VLAN, "nativepeer", b"aethon-shared-out")
    check_traffic(SWITCH_VLAN, "client1", "nativepeer", b"aethon-shared-in")
    # Reboot with both: the links are rebuilt once and both guests return.
    ip("link", "del", "dev", tagged)
    ip("link", "del", "dev", bridge)
    for slot in ("wl0.1", "wl1.1"):
        ip("link", "set", "dev", slot, "master", "br0")
    states = [entry["state"] for entry in reconcile_all()]
    assert states == ["repaired", "repaired"], states
    assert switches() == ["wl0.1 down", "wl0.1 up", "wl1.1 down", "wl1.1 up"]
    assert links()["wl0.1"]["master"] == bridge and links()["wl1.1"]["master"] == bridge
    forwarding(b"aethon-shared-reboot")
    check_traffic("client1", SWITCH_VLAN, "nativepeer", b"aethon-shared-reboot")
    print("PASS: a second guest joins the VLAN's links and both survive a reboot", flush=True)

    assert aethon("revoke", ap, "wl0.1", VLAN, check=False).returncode != 0
    # The guest whose stage created the links leaves; they stay for the other.
    aethon("unassign", ap, "wl0.1")
    assert links()["wl0.1"]["master"] == "br0" and links()["wl1.1"]["master"] == bridge
    assert links()[tagged]["master"] == bridge
    check_traffic("client0", "nativepeer", SWITCH_VLAN, b"aethon-unassigned")
    check_traffic("client1", SWITCH_VLAN, "nativepeer", b"aethon-shared-left")
    assert [entry["state"] for entry in reconcile_all()] == ["active"]
    switches()
    aethon("unassign", ap, "wl1.1")
    assert set(links()) == original | {"wl1.1", "client1"} and links()["wl1.1"]["master"] == "br0"
    assert json.loads((ap / "assignments.json").read_text())["assignments"] == []
    check_traffic("client1", "nativepeer", SWITCH_VLAN, b"aethon-unassigned")
    aethon("revoke", ap, "wl0.1", VLAN)
    aethon("revoke", ap, "wl1.1", VLAN)
    assert not (ap / "grants.json").exists()
    ip("link", "del", "dev", "wl1.1")
    assert set(links()) == original
    print("PASS: local unassign keeps shared links until the last guest leaves", flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--inside"]:
        test()
    else:
        subprocess.run(["unshare", "--user", "--map-root-user", "--net", "--mount",
                        sys.executable, str(pathlib.Path(__file__).resolve()), "--inside"],
                       check=True)
