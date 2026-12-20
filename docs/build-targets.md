# Router build targets

Aethon builds as a stripped, statically linked Linux executable using Rust,
musl, aws-lc-rs, Zig as the cross C compiler and the Rust toolchain's bundled
LLD linker. The build uses the committed Cargo.lock. aws-lc-sys compiles AWS-LC
from source through cc-rs (Zig) with its pregenerated universal bindings, so no
CMake, NASM, Go or bindgen is needed. aws-lc-rs gives the setup listener
hybrid post-quantum key exchange (X25519MLKEM768); it adds roughly 0.4-0.8 MB
to each router binary compared with ring. A static executable removes
the runtime libc dependency; it still needs compatible CPU instructions,
kernel syscalls and firmware tools. The firmware backend separately checks
AP mode and supported Merlin versions.

## Build matrix

| Rust target | Candidate platforms | Qualification |
| --- | --- | --- |
| aarch64-unknown-linux-musl | 64-bit little-endian ARM routers, original RT-AX88U | Initial binary tested on Merlin 388.13 and ARM64 OpenWrt VM; latest build pending |
| armv7-unknown-linux-musleabi | 32-bit ARMv7-A, soft-float calling convention | Build target configured; full cross-build and hardware test pending |
| armv7-unknown-linux-musleabihf | 32-bit ARMv7-A with hard-float ABI | Build target configured; full cross-build and hardware test pending |
| x86_64-unknown-linux-musl | x86-64 Linux routers and test hosts | Static binary built and transaction simulation passed; router backend qualification pending |

MIPS (either endianness), ARMv5/v6 and other CPU families require separate
toolchain, crypto provider and kernel compatibility evaluation. Do not offer
artifacts for them until qualified. Router profile reports include the ELF
class, machine, byte order and flags to assist selection. For 32-bit ARM,
the calling convention alone does not prove hardware FPU capabilities.

## Build

On an x86-64 desktop with Podman:

    ./scripts/build-router.sh

Or select one or more targets:

    ./scripts/build-router.sh armv7-unknown-linux-musleabi armv7-unknown-linux-musleabihf

The script uses the same cached Zig installation and source build directory
as the existing OpenWrt smoke test. It downloads required Rust standard
libraries inside the build container and keeps Cargo downloads in the local
build cache. For users with matching Rust target libraries and Zig already
installed, omit Podman via:

    ./scripts/build-router.sh --local x86_64-unknown-linux-musl

An alternate Zig executable may be selected with AETHON_ZIG. Output lives in
build/router-binaries/<target>/aethon, with a matching aethon.sha256 file.
Each completed build is checked for expected ELF class, architecture, static
linkage and (for ARMv7) ELF float ABI. The ARM64 VM smoke script consumes this
same build path.

A binary for a new ISA is only a candidate until tested on the target
firmware. Use docs/router-profiles.md for device discovery. Never assume
OpenWrt, stock Asuswrt or another firmware shares the Merlin API just because
the CPU matches. Extend firmware read-only adapters independently from the
build matrix and advertise writes only after hardware qualification.

References:

- https://doc.rust-lang.org/rustc/platform-support.html
- https://doc.rust-lang.org/stable/rustc/platform-support/arm-linux.html
- https://aws.github.io/aws-lc-rs/requirements/linux.html

## Non-Linux and closed-network OS platforms

The management protocol and local authorization/transaction logic are portable
in principle. The Linux topology survey (/sys/class/net and /proc/net/vlan),
firmware commands and startup integration need OS-specific implementations.
A musl Linux ELF cannot serve as a native FreeBSD executable.

- FreeBSD, including OPNsense and pfSense: Rust distributes FreeBSD targets for
  x86-64 and AArch64. A native build would require a compatible FreeBSD
  toolchain/sysroot, BSD topology and interface discovery, an appropriate
  packaging/service mechanism and tests on the target system. Where supported,
  a native controller API is also an option; OPNsense documents an HTTPS API
  with resource-scoped privileges.
- Closed network operating systems: implement an optional HeliOS driver for
  the vendor's supported authenticated management API instead of requiring a
  resident Aethon binary. Examples include Junos NETCONF and MikroTik RouterOS
  REST (RouterOS uses Linux internally but exposes its own platform interface).
  Driver capabilities must distinguish access points, switches and routers.
- Platforms without a documented execution environment or supported management
  protocol remain manual until a safe integration becomes available.

Reuse HeliOS's Hardware driver capability model, read/plan/apply/verify/revert,
certificate verification, scoped credentials and transaction protections.
Never expose generic shell execution over the Aethon management interface.
No non-Linux builds or vendor drivers have been implemented or qualified yet.

References:

- https://doc.rust-lang.org/stable/rustc/platform-support/freebsd.html
- https://docs.opnsense.org/development/api.html
- https://docs.netgate.com/pfsense/en/latest/recipes/freebsd-pkg-repo.html
- https://www.juniper.net/documentation/us/en/software/junos/netconf/
- https://help.mikrotik.com/docs/spaces/ROS/pages/47579162/REST%2BAPI
