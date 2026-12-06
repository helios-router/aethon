# Aethon

A read-only HTTPS management agent for HeliOS on ASUS access points. The
initial target is the original RT-AX88U running Merlin 388 in AP mode.

## Build and test

    cargo test --locked
    cargo build --release --locked

The first proposed device target is aarch64-unknown-linux-musl. An ARM musl
cross-linker, a matching C compiler for ring, and Rust target libraries are
required. Verify static linkage and test on firmware before installing.

## Development interface

    aethon self-test
    aethon serve BIND_IP:PORT CONTROLLER_IP CERT_PEM KEY_PEM TOKEN_SHA256_FILE

Self-test reads the local firmware inventory. Serve accepts TLS on the
specified management address and checks the controller source IP. Both
GET /v1/capabilities and GET /v1/inventory require an Authorization header
with a Bearer token. Inventory checks AP mode and the 388 firmware family,
then reports model, revision, and interface lists.

For a development pairing, generate 32 random bytes as a hex bearer token.
Keep the token on the controller. On the AP supply the lowercase SHA-256
hex digest of the exact ASCII token, excluding the newline. Keep the verifier
and PEM private key owner-only. The controller must verify the server
certificate before sending its token. Restart the process to change credentials.
The development server expects a manually provisioned certificate and key.

The signed installer, single-use enrollment, boot integration, Photosphere
client and hardware qualification are future milestones.
