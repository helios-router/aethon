# HeliOS implementation handoff

Implement the controller side of Aethon in the HeliOS repository. Read
`~/Projects/aethon/docs/management-api.md` before implementing, including
the threat model and hardware qualification requirements. Inspect the current
HeliOS Hardware, Devices, network catalog, state persistence, validation, and
firewall layers. Follow its existing module and test conventions.

## Goal

One secured SSID, with the owner's selected network in Photosphere Devices
reflected in the AP's actual VLAN forwarding. The original RT-AX88U running
Merlin 388.13 in AP mode is our first hardware target. The static Aethon binary
has passed a read-only self-test on that hardware. Dynamic VLAN forwarding,
PPSK, and RADIUS VLAN enforcement on this hardware are still unverified.

Implement the optional FreeRADIUS service using the NixOS module/package,
disabled by default. Support EAP-TLS identity enrollment/revocation, trusted
server certificates, independent per-AP shared secrets, and an atomic validated
identity-to-network authorization snapshot derived from existing Devices and
network catalog state. Return RFC 3580 VLAN tunnel attributes for an enrolled
identity. Reject invalid and revoked credentials, unknown VLANs, and unauthorized
privilege escalation. MAC addresses are correlation aids only. Keep secrets
in private runtime storage outside git, state.json, logs, and the Nix store.
Restrict RADIUS input to enrolled management-facing AP addresses. Require
message authentication and maintained TLS settings.

Add a read-only Aethon controller client and Hardware pairing workflow with
certificate pin verification before sending the bearer token. Existing API v1
GET /v1/capabilities and GET /v1/inventory support authenticated reads.
The current development pairing uses a random 256-bit hex bearer token
and a SHA-256 verifier, with an explicit controller source IP and TLS.
Capabilities advertise writeSupported=false and an empty assignmentMethods
array. Missing capability fields on older v1 agents also mean read-only.
Inventory includes model, revision, radios, lanMembers, firmwareBuild and
ssidSlots (slot, interface, ssid, enabled, authentication; optional observations
may be null). Treat these as observations, not permission to use arbitrary
interface names. The future endpoints in management-api.md are proposals.

In Devices, distinguish requested network, observed network and pending,
unsupported or failed assignment. Preserve existing reservation and firewall
semantics. Do not send a write to an AP advertising no assignment capability.
Promotions to privileged networks require independently authorized credentials
and AP-local policy. Keep management VLANs off the dynamic-data trunk and
never conflate Wi-Fi authentication with WAN permission. Optional isolated
onboarding is disabled by default; unknown credentials are rejected; unknown
devices receive no internet entitlement. Guest/IoT, family, and trusted
passphrases are an optional PPSK feature when supported.

Aethon will own any Merlin forwarding backend; MerVLAN is an implementation
reference, not an automatic dependency. No need to install or enable MerVLAN
on any AP. Never implement arbitrary remote commands, NVRAM writes, or a
controller-only authorization bypass. Support eventual typed plan/stage/confirm
with independent rollback. Test controller code in a NixOS VM with fixtures
for several devices, revoked/unknown credentials, VLAN attribute mapping,
malformed/pin-mismatched responses, unsupported capabilities, rollback and
existing device operations. Keep the work local, do not deploy to the live
router/AP or change running Wi-Fi. Document the implementation and limitations
in HeliOS docs and preserve any existing work.

## Updated AX88U and switch integration status

The owner verified port 2 of the XikeStor SKS8300-8T trunks VLANs
10/20/30/40/50/99 to HeliOS. Port 3 is Family 30 untagged and Strict 50 tagged
(Hybrid, PVID 30). Switch-only MAC classification failed bidirectional ARP
and has been removed. Do not add MAC-based VLAN steering or multiple
untagged security-sensitive VLANs to the AP uplink.

Aethon has a local guest BSS-to-VLAN trial executor and independent timeout
recovery under development. The existing HTTP contract remains unchanged:
writeSupported=false and assignmentMethods=[]; inventory.topology reports
observed bridge/VLAN links and wirelessClients reports station observations.
Do not interpret a desired SSID mapping as applied merely because the
controller saved it. The future assignment status needs to show the exact
BSS, VLAN, tagged parent, observed bridge and transaction deadline; distinguish
pending, rolled back, recovery required, and verified. Do not infer a station
VLAN from MAC or from a DHCP reservation. See
[AX88U qualification](ax88u-qualification.md). Local CLI trial/recovery is
owner-only and must never be called via an arbitrary command endpoint.

Local Linux VM qualification passed for bidirectional VLAN 50 forwarding,
native isolation, timeout rollback and ownership recovery. This is not a
capability upgrade: Photosphere must continue to distinguish planned mappings
from verified AP state and must not enable remote write controls. The ASUS
firmware and ARM64/OpenWrt backend still require qualification.

Physical qualification on AX88U Merlin 388.13 demonstrated wl1.1 -> VLAN
50 via eth0, a full DHCP lease (10.50.0.100), gateway ping, bidirectional
ARP and IPv6 neighbor/RA traffic. Manual rollback passed; automatic
rollback did not. Do not promote write capability. The controller must
show verified forwarding separately from the watchdog/recovery status.
Owner's production intent is ExampleIoT -> IoT VLAN 40, with a site-specific
Strict Quad9 DNS profile; Strict VLAN 50 is a test destination only.

Updated watchdog ran successfully on hardware for a 60-second unloaded
trial with the management SSH session open. It reported recovered at
the exact deadline and pending=false. Still verify restored topology,
SSH disconnect survival, isolation and persistence before enabling
remote writes. Switch port 3 now has both VLAN 40 and 50 tagged, with
VLAN 30 native unchanged.

Hardware watchdog re-test also passed after initiating SSH logout.
VLAN 40 is now permitted by the owner-local test CLI only, with the same
explicit slot grant, conflict checks, protected management path, and
automatic rollback. The HTTP capability remains read-only.

Physical VLAN 40 test also passed DHCP (10.40.0.100), gateway ping,
reported blocked Family/AP access, and automatic rollback after 300
seconds. This is not full adversarial isolation or boot qualification.
Persistent production assignments must fail closed: do not present
managed SSIDs on the native bridge if reconciliation fails or firmware
restarts. Controller writes remain disabled until that is proven.
