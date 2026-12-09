# Contributing a router compatibility profile

The profiler is a read-only POSIX shell script for Linux-based routers and
access points, including Asuswrt(-Merlin), OpenWrt and similar firmware with
an SSH shell. It works without Aethon or a Rust runtime. Availability of
individual diagnostics depends on the firmware.

Run this inside the router's SSH session once the script is published on the
initial-agent branch:

```sh
sh -c 'set -eu; umask 077; d=/tmp/aethon-profile.$$; mkdir "$d"; trap "rm -f \"$d/profile.sh\"; rmdir \"$d\"" 0; u=https://raw.githubusercontent.com/helios-router/aethon/v0.1.0-alpha.1/scripts/router-profile.sh; curl -fsSL "$u" -o "$d/profile.sh" || wget -q -O "$d/profile.sh" "$u"; printf "%s  %s\n" c32125a9a7bb8c708856eb3954d665847985207393412fe3e1b739f76029421d "$d/profile.sh" | sha256sum -c - >&2; sh "$d/profile.sh"'
```

This requires either curl or wget and sha256sum. The checksum is for the
exact script revision in this checkout. Update the documented checksum when
the script changes, or publish a versioned release URL with its digest.
The command removes the temporary script even on failure.

Review the output between AETHON_ROUTER_PROFILE_V1 and
END_AETHON_ROUTER_PROFILE_V1, then paste it into a new issue at
https://github.com/helios-router/aethon/issues/new. Include the router model,
whether it is currently operating in AP mode, and which labeled physical
port is connected upstream, if known. Do not unplug cables to discover this.

The profiler deliberately collects no Wi-Fi passphrases, RADIUS secrets,
API tokens, station lists, IP addresses, MAC addresses, SSID names, serial
numbers, full NVRAM dumps or raw configuration files. It does collect
interface names, model/firmware identifiers, the ELF header, available
tools, advertised wireless modes, known nonsecret authenticator fields,
bridges and VLANs. Custom interface names or model/firmware strings may
contain identifying information; review before submitting. No report is
uploaded automatically. Presence of firmware binaries and feature strings
is a compatibility hint and does not prove working VLAN forwarding.

Use incoming profiles to develop model-specific capability checks, never
to infer a physical uplink solely from an interface index or grant
write authority. Confirm actual VLAN forwarding, isolation and rollback
on the exact model and firmware before advertising a write capability.
