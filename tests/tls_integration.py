#!/usr/bin/env python3
"""Exercise the production TCP/TLS listener using disposable local credentials."""
import json
import pathlib
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

# These checks are asserts, many of which also run the agent: never skip them.
if not __debug__:
    raise SystemExit("run without python -O: these tests rely on assert")

binary = pathlib.Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    keys = root / "keys"
    subprocess.run([binary, "keygen", keys], check=True)
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=localhost", "-addext",
                    "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert],
                   check=True, capture_output=True)
    key.chmod(0o600)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    args = [binary, "serve", f"127.0.0.1:{port}", "127.0.0.1", cert, key, keys / "token.sha256"]
    key.chmod(0o644)
    refused = subprocess.run(args, capture_output=True, timeout=5)
    assert refused.returncode != 0
    key.chmod(0o600)
    process = subprocess.Popen(args)
    try:
        for _ in range(100):
            assert process.poll() is None
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise AssertionError("listener failed to start")
        def client(cafile=None):
            # Aethon speaks TLS 1.2 and 1.3 only; never let the tests negotiate less.
            created = ssl.create_default_context(cafile=cafile)
            created.minimum_version = ssl.TLSVersion.TLSv1_2
            return created
        context = client(str(cert))
        token = (keys / "token").read_text().strip()
        auth = f"Authorization: Bearer {token}\r\n"
        def request(method, path, headers="", timeout=5, body=""):
            with socket.create_connection(("127.0.0.1", port), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname="localhost") as stream:
                    stream.sendall(f"{method} {path} HTTP/1.1\r\n{headers}\r\n{body}".encode())
                    with stream.makefile("rb") as response:
                        status = int(response.readline().split()[1])
                        fields = {}
                        while (line := response.readline()) != b"\r\n":
                            name, value = line.split(b":", 1)
                            fields[name.lower()] = value.strip()
                        return status, json.loads(response.read(int(fields[b"content-length"])))
        code, body = request("GET", "/v1/capabilities", auth)
        assert code == 200 and body["writeSupported"] is False
        assert request("GET", "/v1/inventory")[0] == 401
        assert request("GET", "/v1/capabilities", "Authorization: Bearer invalid-fixture\r\n")[0] == 401
        assert request("GET", "/v1/capabilities", auth + "Content-Length: 0\r\nContent-Length: 0\r\n")[0] == 400
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with client().wrap_socket(raw, server_hostname="localhost"):
                    raise AssertionError("untrusted certificate accepted")
        except ssl.SSLCertVerificationError:
            pass  # expected: the system trust store does not know Aethon's certificate
        assert request("GET", "/v1/capabilities", auth + auth)[0] == 401
        # Without owner grants the API stays read-only; write bodies are typed.
        stage = '{"slot":"wl0.1","vlan":40,"seconds":60}'
        sized = auth + f"Content-Length: {len(stage)}\r\n"
        assert request("POST", "/v1/assignments/stage", sized, body=stage)[0] == 403
        assert request("POST", "/v1/assignments/stage", auth)[0] == 400
        assert request("POST", "/v1/assignments/stage", sized, body=stage.replace("60", "61")[:-1] + ",")[0] == 400
        assert request("POST", "/v1/grants", sized, body=stage)[0] == 404
        # A body that never arrives times out without holding the listener.
        assert request("POST", "/v1/assignments/stage", auth + "Content-Length: 40\r\n", timeout=10)[0] == 400
        assert request("GET", "/v1/capabilities", auth + "Content-Length: 1\r\n")[0] == 400
        assert request("GET", "/v1/capabilities", auth + "Transfer-Encoding: chunked\r\n")[0] == 400
        # A different local IP must be rejected before the TLS handshake.
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5,
                                          source_address=("127.0.0.2", 0)) as raw:
                with context.wrap_socket(raw, server_hostname="localhost"):
                    raise AssertionError("unexpected peer admitted")
        except (ssl.SSLError, ConnectionResetError):
            pass  # expected: the listener refuses other peers before the handshake
        # A client that resets its connection immediately must not stop the listener.
        for _ in range(20):
            raw = socket.create_connection(("127.0.0.1", port), timeout=5)
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            raw.close()
        time.sleep(0.2)
        assert process.poll() is None, "listener exited after connection resets"
        assert request("GET", "/v1/capabilities", auth)[0] == 200
        # A client trickling a TLS record one byte at a time must be dropped at
        # the overall deadline, so the next client is still served.
        def trickle():
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=15) as raw:
                    raw.sendall(bytes([0x16, 0x03, 0x01, 0x3f, 0xff]))
                    for _ in range(12):
                        time.sleep(1)
                        raw.sendall(b"\0")
            except OSError:
                pass  # expected: the listener drops the trickling client at its deadline
        slow = threading.Thread(target=trickle, daemon=True)
        slow.start()
        time.sleep(0.5)
        started = time.monotonic()
        assert request("GET", "/v1/capabilities", auth, timeout=15)[0] == 200
        assert time.monotonic() - started < 8, "slow client held the listener past its deadline"
        print("PASS: TLS trust, peer restriction, bearer authentication, framing, read-only API and slow/reset clients")
    finally:
        process.terminate()
        process.wait(timeout=5)
