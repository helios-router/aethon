# Security policy

Aethon is a privileged access-point agent. Its management API is currently
read-only, restricted to an explicitly configured controller address, authenticated
with TLS and a randomly generated bearer credential. Do not expose it to the
internet or grant arbitrary command execution. Hardware trials are local,
opt-in, time-limited operations, not remotely callable API endpoints.

Report suspected vulnerabilities privately through the repository's GitHub
Security advisory reporting feature if enabled, or contact a HeliOS maintainer
privately. Do not post credentials, network captures, exploit details or
private network inventories in public issues. Include affected versions,
reproduction steps with synthetic data, and expected versus observed behavior.

## Verification

See [CI and security qualification](docs/ci-security.md). Passing CI is necessary,
not sufficient, to enable remote mutation. In particular, generic Linux and
OpenWrt tests cannot prove Broadcom hardware isolation, firmware lifecycle
compatibility, or persistence after reboot. Keep remote writes disabled until
those requirements and the management API authorization model are qualified.
