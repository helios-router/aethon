# CI and security qualification

Aethon follows the defense-in-depth approach used by HeliOS: independent build
and behavioral checks, dependency and source scanning, supply-chain review, and
coverage-guided fuzzing. All automated network tests use disposable interfaces,
localhost, synthetic data, or a no-NIC VM. No job requires access to an actual AP.

## Required checks

| Workflow | Coverage |
| --- | --- |
| CI / rust | Pinned Rust 1.98.1, formatting, Clippy (warnings are errors), locked default and all-feature tests, release build, Python guard tests, genuine TCP/TLS integration |
| CI / namespace | Actual typed VLAN executor in a fresh network and mount namespace, VLANs 40 and 50 independently; bidirectional frames, DHCP, ARP, IPv6, broadcast isolation, watchdog and recovery; granted assignment stage, confirm, reconcile after simulated wireless restart and reboot, foreign-owner refusal and unassign; a second guest joining the same VLAN, both surviving a reboot, and shared links kept until the last guest leaves |
| CI / router | Static aarch64, armv7 soft-float, armv7 hard-float, x86_64 musl; ELF/ABI verification, checksum and QEMU user-mode smoke, production lab-command refusal; ARM64 also boots pinned OpenWrt 24.10.2 without a NIC |
| CodeQL | Rust, Python and GitHub Actions, security-and-quality queries |
| Security | RustSec advisory audit (including warnings), zizmor, actionlint, ShellCheck errors |
| PR guard | Base-branch diff review, suspicious payloads, private keys, symlinks/submodules and unpinned actions; dependency review fails at moderate severity |
| Fuzz | Coverage-guided libFuzzer with Rust AddressSanitizer on pinned nightly, five minutes per push/PR, one hour weekly |
| Scorecard | Repository security posture, scheduled and default-branch scan; SARIF kept in GitHub, no public publication |

Dependency updates are scheduled weekly by Dependabot for Cargo and GitHub
Actions. Dependabot branches run the pull-request checks once, rather than duplicating them on push. External actions use full commit hashes, checkout does not persist Git
credentials, and build/test jobs use read-only tokens. The privileged namespace
test is confined to an ephemeral GitHub-hosted runner and refuses a nonempty
network namespace. CI artifacts are test builds; CI does not deploy them.
Pushing a `v*` tag runs the full CI on the tagged commit; its release job then
checks that the tag matches the Cargo version, verifies each
binary's checksum and publishes GitHub build provenance, then creates a draft
release with the binaries and `SHA256SUMS` for a maintainer to review and
publish.

Enable GitHub Code Security and the dependency graph for a private repository
before relying on CodeQL, dependency review and Scorecard SARIF. Until then,
those jobs skip explicitly on private repositories; set the repository Actions
variable `AETHON_CODE_SECURITY=true` only after enabling the licensed features.
Public repositories run them automatically. RustSec, the PR diff guard, fuzzing,
and all build and isolation checks remain mandatory regardless of visibility
or PR author. Enable secret
scanning/push protection where available. On the default branch, require PRs,
review of security-sensitive paths, the CI matrix and security checks, and
dismiss stale approvals; do not give CI a bypass. The first PR introducing
the guard uses its new copy; subsequent PRs use the base branch's copy. The
guard is a heuristic, not a replacement for review or secret scanning.

## Fuzzer

The fuzz-only library entry point is behind the `fuzzing` feature and uses the
same locked dependencies as production. No AP calls, network access, or
filesystem writes occur in the fuzz target. It exercises:

- Raw HTTP framing, bearer authorization, endpoint routing, and that writes
  reach the agent only with valid framing and auth, and succeed only with grants;
- Valid-token generated requests with mutated paths and headers;
- Wireless association and kernel VLAN text parsing;
- Untrusted policy/inventory JSON, guest-only planner invariants and simulated
  transaction handling; and durable journal parsing and safe runtime names.

Seeds live in `fuzz/corpus/`; generated inputs and reproducers are under
ignored `build/fuzz/` and retained as CI artifacts. Add reduced failures to
the regression corpus after review. The ordinary test suite also mutates
seeds deterministically, even when a fuzz runner is unavailable.

Run locally:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
cargo test --locked --all-features
cargo build --release --locked
python3 -m unittest discover -s tests -p 'test_*.py'
python3 tests/tls_integration.py build/release/aethon
python3 tests/setup_integration.py build/release/aethon
scripts/fuzz.sh 60
# With the CI nightly and clang installed:
RUSTUP_TOOLCHAIN=nightly-2026-09-28 AETHON_FUZZ_ASAN=1 scripts/fuzz.sh 300
# Linux user namespaces + iproute2 required:
cargo build --locked --release --features lab --target-dir build/lab
AETHON_LAB_VLAN=40 python3 tests/vlan_namespace.py
AETHON_LAB_VLAN=50 python3 tests/vlan_namespace.py
```

The stable fuzz command instruments coverage but not Rust memory accesses with
ASan. CI uses nightly for the latter. The TLS test generates ephemeral
credentials and a localhost certificate; nothing is committed. The OpenWrt
test uses firmware-command fixtures, not a Broadcom wireless driver. Hardware
qualification remains a distinct gate: see [AX88U qualification](ax88u-qualification.md).

### VM and cross-toolchain download cache

GitHub Actions caches the pinned OpenWrt ARM64 initramfs kernel and Zig archive
using exact version/content keys. Restore runs before downloads, and save runs
after checksum verification, before VM boot or compiler execution, so a failed
test does not force another download. Cache hits are always SHA-256 checked;
invalid contents fail closed. No fallback keys, credentials, generated disks,
or compiled executables are cached. VM disks and guest fixtures are rebuilt on
every run. A cold cache, eviction, or concurrent initial matrix jobs can still
require upstream downloads.
