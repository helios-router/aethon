#!/usr/bin/env python3
"""Exercise `aethon setup` end to end: provisioning, pinned pairing, replacement."""
import hashlib
import json
import os
import pathlib
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

# These checks are asserts, many of which also run the agent: never skip them.
if not __debug__:
    raise SystemExit("run without python -O: these tests rely on assert")

binary = pathlib.Path(sys.argv[1]).resolve()


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def setup(*args):
    return subprocess.run([binary, "setup", *map(str, args)], capture_output=True, text=True, timeout=30)


def run_aethon(*args):
    return subprocess.run([binary, *map(str, args)], capture_output=True, text=True, timeout=30)


def fingerprint_from(output):
    found = re.findall(r"^\s*(?:Certificate SHA-256:\s*)?([0-9a-f]{64})$", output, re.M)
    assert len(found) == 1, output
    return found[0]


def get(port, token):
    """GET /v1/capabilities without CA trust, returning (status, served pin)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # trust is the pinned fingerprint, as in HeliOS
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with context.wrap_socket(raw) as tls:
            pin = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            tls.sendall(f"GET /v1/capabilities HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n".encode())
            response = b""
            while chunk := tls.recv(4096):
                response += chunk
    status = int(response.split(b" ", 2)[1])
    body = json.loads(response.split(b"\r\n\r\n", 1)[1]) if status == 200 else None
    assert body is None or isinstance(body["writeSupported"], bool)
    return status, pin, body


def wait_for(port):
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise AssertionError("listener did not start")


def stop(directory):
    pid = int((directory / "serve.pid").read_text())
    os.killpg(pid, signal.SIGTERM)


with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    ap = root / "aethon"
    port = free_port()
    bind = f"127.0.0.1:{port}"
    token = secrets.token_hex(32)
    verifier = hashlib.sha256(token.encode()).hexdigest()
    started = []
    try:
        # Controller-held token: the AP only gets the verifier and prints the pin.
        result = setup("--verifier", verifier, "--start", ap, "127.0.0.1", bind)
        assert result.returncode == 0, result.stderr
        assert token not in result.stdout
        started.append(ap)
        pin = fingerprint_from(result.stdout)
        assert (root / "aethon" / "token.sha256").read_text().strip() == verifier
        for name, mode in [("", 0o700), ("key.pem", 0o600), ("token.sha256", 0o600), ("aethon", 0o700), ("serve.sh", 0o700)]:
            assert (ap / name).stat().st_mode & 0o777 == mode, name
        subprocess.run(["openssl", "x509", "-in", ap / "cert.pem", "-noout"], check=True)
        wait_for(port)
        assert get(port, token)[:2] == (200, pin)
        assert get(port, "0" * 64)[0] == 401

        # An existing setup is never overwritten implicitly.
        assert setup("--verifier", verifier, ap, "127.0.0.1", bind).returncode != 0
        # A taken port fails before anything is written.
        other = root / "other"
        busy = setup(other, "127.0.0.1", bind)
        assert busy.returncode != 0 and not other.exists(), busy.stdout + busy.stderr
        # A directory that is not an aethon setup is never replaced.
        foreign = root / "foreign"
        foreign.mkdir()
        assert setup("--replace", foreign, "127.0.0.1", f"127.0.0.1:{free_port()}").returncode != 0
        assert foreign.is_dir()

        # Owner grants survive re-pairing; a pending VLAN change blocks it.
        granted = run_aethon("grant", ap, "--uplink", "eth0", "--management-vlan", "30", "wl0.1", "40")
        assert granted.returncode == 0, granted.stderr
        grants = (ap / "grants.json").read_text()
        assert (ap / "grants.json").stat().st_mode & 0o777 == 0o600
        assert run_aethon("grant", ap, "--uplink", "eth1", "wl0.1", "50").returncode != 0
        assert run_aethon("grant", ap, "wl0.1", "30").returncode != 0  # the management VLAN
        journal = ap / "state" / "journal.json"
        journal.write_text("{}")
        blocked = setup("--verifier", verifier, "--replace", ap, "127.0.0.1", bind)
        assert blocked.returncode != 0 and "pending" in blocked.stderr, blocked.stderr
        journal.unlink()
        wait_for(port)

        # Re-pairing replaces the keys and the running listener in place.
        token2 = secrets.token_hex(32)
        result = setup("--verifier", hashlib.sha256(token2.encode()).hexdigest(), "--replace", "--start",
                       ap, "127.0.0.1", bind)
        assert result.returncode == 0, result.stderr
        pin2 = fingerprint_from(result.stdout)
        assert pin2 != pin
        wait_for(port)
        assert get(port, token2)[:2] == (200, pin2)
        assert get(port, token2)[2]["grants"] == [{"slot": "wl0.1", "vlan": 40}]
        assert get(port, token)[0] == 401
        assert not (root / "aethon.new").exists() and not (root / "aethon.old").exists()
        assert (ap / "grants.json").read_text() == grants and (ap / "state").is_dir()
        assert run_aethon("grant", ap, "--ssid-name", "wl0.1").returncode == 0
        assert run_aethon("grant", ap, "--ssid-name", "eth0").returncode != 0
        assert get(port, token2)[2]["ssidRename"] == ["wl0.1"]
        assert run_aethon("revoke", ap, "wl0.1", "40").returncode == 0
        body = get(port, token2)[2]
        assert body["grants"] == [] and body["writeSupported"] is True
        assert run_aethon("revoke", ap, "--ssid-name", "wl0.1").returncode == 0
        assert not (ap / "grants.json").exists()
        assert get(port, token2)[2]["writeSupported"] is False

        # Without a verifier the AP generates the token and shows it once.
        manual = root / "manual"
        port3 = free_port()
        result = setup(manual, "127.0.0.1", f"127.0.0.1:{port3}")
        assert result.returncode == 0, result.stderr
        shown = re.search(r"AP bearer token:\s*([0-9a-f]{64})", result.stdout)[1]
        assert shown not in (manual / "token.sha256").read_text()
        subprocess.Popen(["/bin/sh", manual / "serve.sh"], start_new_session=True)
        started.append(manual)
        wait_for(port3)
        assert get(port3, shown)[:2] == (200, fingerprint_from(result.stdout))
        print("PASS: setup provisioning, pinned pairing, port and directory safety, replacement")
    finally:
        for directory in started:
            try:
                stop(directory)
            except (OSError, ValueError):
                pass  # Never started, or already stopped by --replace.
