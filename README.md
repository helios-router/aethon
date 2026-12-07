# Aethon

A vendor-neutral, read-only HTTPS management agent for HeliOS on access points
and routers. The first supported hardware target is the original ASUS RT-AX88U
running Merlin 388 in AP mode, with broader AP and router platform support
planned.

## Build and test

    cargo test --locked
    cargo build --release --locked

Build static binaries for ARM64, ARMv7 soft-/hard-float and x86-64
with `./scripts/build-router.sh`. See [router build targets](docs/build-targets.md)
for per-target qualification and local build instructions.

## Development interface

    aethon self-test
    aethon keygen NEW_DIRECTORY
    aethon serve BIND_IP:PORT CONTROLLER_IP CERT_PEM KEY_PEM TOKEN_SHA256_FILE

Self-test reads the local firmware inventory. Serve accepts TLS on the
specified management address and checks the controller source IP. Both
GET /v1/capabilities and GET /v1/inventory require an Authorization header
with a Bearer token. Inventory checks AP mode and the 388 firmware family,
then reports model, revision, and interface lists.

For a development pairing, run `aethon keygen NEW_DIRECTORY` on the controller.
It generates a random 256-bit hex bearer token and its verifier in private
files named `token` and `token.sha256`. The target directory must be new.
Keep the token on the controller. On the AP supply the lowercase SHA-256
hex digest of the exact ASCII token, excluding the newline. Keep the verifier
and PEM private key owner-only. The controller must verify the server
certificate before sending its token. Restart the process to change credentials.
The development server expects a manually provisioned certificate and key.

The signed installer, single-use enrollment, boot integration, Photosphere
client and hardware qualification are future milestones.

See [management API design](docs/management-api.md) and [HeliOS handoff](docs/helios-handoff.md) for architecture and implementation status.

To preview an illustrative guest VLAN assignment locally:

    build/release/aethon plan-ssid tests/fixtures/ax88u-inventory.json tests/fixtures/ax88u-policy.json wl0.1 50

The preview emits JSON operations and rollback steps without applying them.

Run the transaction simulation and optional isolated Linux forwarding lab:

    build/release/aethon simulate-ssid tests/fixtures/ax88u-inventory.json tests/fixtures/ax88u-policy.json wl0.1 50
    cargo build --release --locked --features lab --target-dir build/lab
    python3 tests/vlan_namespace.py
    AETHON_LAB_VLAN=40 python3 tests/vlan_namespace.py

The first command exercises the in-memory transaction and rollback. The lab
build and script exercise the actual kernel backend on disposable virtual links
using Linux iproute2 and user namespaces (or a no-NIC Linux VM).

## Router compatibility contributions

See [router profiling instructions](docs/router-profiles.md) for the read-only
collector and the checksum-verified download command.

See [AX88U qualification](docs/ax88u-qualification.md) before any authorized
hardware trial. Remote writes remain disabled.

## Security and continuous integration

See [SECURITY.md](SECURITY.md) and [CI and security qualification](docs/ci-security.md)
for the build matrix, fuzzing, threat boundaries, and local test commands.
