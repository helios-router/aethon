#!/usr/bin/env python3
"""Exercise the production TCP/TLS listener using disposable local credentials."""
import json
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import time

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
    assert subprocess.run(args, capture_output=True, timeout=5).returncode != 0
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
        context = ssl.create_default_context(cafile=str(cert))
        token = (keys / "token").read_text().strip()
        auth = f"Authorization: Bearer {token}\r\n"
        def request(method, path, headers=""):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname="localhost") as stream:
                    stream.sendall(f"{method} {path} HTTP/1.1\r\n{headers}\r\n".encode())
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
                with ssl.create_default_context().wrap_socket(raw, server_hostname="localhost"):
                    raise AssertionError("untrusted certificate accepted")
        except ssl.SSLCertVerificationError:
            pass
        assert request("GET", "/v1/capabilities", auth + auth)[0] == 401
        assert request("POST", "/v1/assignments/stage", auth)[0] == 404
        assert request("GET", "/v1/capabilities", auth + "Content-Length: 1\r\n")[0] == 400
        assert request("GET", "/v1/capabilities", auth + "Transfer-Encoding: chunked\r\n")[0] == 400
        # A different local IP must be rejected before the TLS handshake.
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5,
                                          source_address=("127.0.0.2", 0)) as raw:
                with context.wrap_socket(raw, server_hostname="localhost"):
                    raise AssertionError("unexpected peer admitted")
        except (ssl.SSLError, ConnectionResetError):
            pass
        print("PASS: TLS trust, peer restriction, bearer authentication, framing and read-only API")
    finally:
        process.terminate()
        process.wait(timeout=5)
