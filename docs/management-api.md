# Aethon management API and VLAN assignment

## Target and responsibilities

The initial hardware target is the original RT-AX88U, Merlin 388.13, AP mode.
The installed binary has successfully read inventory on that unit. Its observed
wireless interfaces are eth6 and eth7, and wl0.1 is present in the LAN membership.
Those names are observations from one device, so discovery must establish the
mapping from firmware SSID slots to interfaces on each AP.

HeliOS owns networks, VLAN IDs, DHCP, IPv6 router advertisements, DNS and firewall
policy. Aethon owns the forwarding configuration on the AP. A network assignment
is effective only when frames arrive at HeliOS on the intended network. Changing
a DHCP reservation alone cannot move a station between broadcast domains.

The AP's existing management connection is protected, including its untagged
uplink if applicable. Tagged networks must be configured at both ends before
Aethon moves a wireless interface.

## Credential lifecycle

### Development pairing

The current server accepts a SHA-256 verifier file, an explicit controller IP,
and a TLS certificate/key. Generate a dedicated random 256-bit bearer credential
for each AP. The controller sends the ASCII hex credential over TLS using the
Authorization header. The AP stores its SHA-256 digest, checks it with a
constant-time comparison, and accepts requests only from the controller address.
Pin the AP certificate or its public key on the controller before sending the
credential. Store all usable credentials outside the HeliOS configuration repo.

### Enrollment and production pairing

- Photosphere creates a pending AP record with an expected address, controller
  public-key pin, and a random single-use enrollment code with a 10-minute
  lifetime. Regenerating the install command invalidates the prior unused code.
- The verified installer provisions the agent and generates an AP-local TLS
  private key. It exchanges the enrollment code over the pinned controller
  channel, never in a URL or log. The controller verifies the intended record
  and consumes the code atomically.
- The controller persists the AP identity and public-key pin, generates an
  independent API key, and returns it over the authenticated enrollment
  channel. The AP saves only its verifier and the owner-approved grants.
  Failed or interrupted enrollment requires an explicit recovery or re-pair.
- Production write requests require both a per-AP bearer credential and
  mutual TLS using a separately provisioned controller client certificate.
  The AP pins the controller's client identity and the controller pins the AP.
  Mutual TLS is not implemented yet. The alpha assignment API (below)
  accepts the bearer credential alone, bounded by AP-local grants; adding
  mutual TLS remains a requirement before calling writes production-ready. The
  owner may rotate or revoke it locally. Rotation invalidates the old verifier
  after the new key has been proven usable. Revocation cancels pending writes
  and rolls them back. Local grant changes and credential recovery never require
  permission from the paired controller.
- Use private files beneath /jffs/addons/aethon for identity, grants, verifier
  and transaction state. Update state atomically and protect it from concurrent
  changes. The API must never return a credential, Wi-Fi key or arbitrary NVRAM
  contents. Logs may identify the credential by a nonsecret ID.

### Permissions

| Permission | Operations |
| --- | --- |
| inventory:read | Capabilities, SSID slots, client associations, interfaces and current assignments |
| assignment:plan | Validate and preview a proposed change without writing |
| assignment:apply | Stage and confirm expressly authorized changes within AP-local grants |
| assignment:rollback | Cancel an owned pending transaction |

Pairing starts with inventory access. The owner grants specific VLAN IDs, SSID
slots, and assignment methods locally after qualification. A controller key must
never confer permission to change its own grants or management network. Reject
unsupported operations even when the credential has a matching grant.

### Compromised controller and API credentials

Assume an attacker can make authenticated requests with the API key, and also
consider the case where the entire paired controller is compromised. Neither
the controller's claimed intent nor its confirmation is a security decision.
Mutual TLS limits the damage of a stolen bearer key; AP-local authorization
must still contain a fully compromised controller.

The following constraints apply at the privileged operation boundary:

- Default deny. Pairing grants inventory only. Planning and applying require
  separate explicit grants. Authorize the exact resource and destination
  together; independent lists of allowed slots and VLANs would inadvertently
  authorize their cross-product.
- The owner binds each guest BSS group to a locally defined network profile
  (VLAN ID, security policy and permitted source identities). Aethon resolves
  that profile internally. The API may propose additional mappings but must
  obtain local owner approval for topology changes, including changing an
  existing SSID's VLAN. Approval covers the exact plan digest, inventory
  generation, and an expiry. It is single-use and cannot be issued by HTTP.
- An automatic station move, if supported, must match a locally approved
  transition for that authenticated station identity. Default automation may
  only restrict access, for example moving a client to quarantine. Moving a
  device into trusted or management networks, relaxing isolation, or returning
  a quarantined station to a privileged network requires an independent
  AP-local approval. A MAC address alone cannot authorize privilege elevation.
- Management interfaces, the native uplink, switch trunk membership, primary
  SSID, authentication settings, Wi-Fi credentials, firmware updates, boot
  hooks, and firewall policy are outside the remote write authority.
  A remote request cannot create an arbitrary bridge, add arbitrary ports,
  enable forwarding between networks, or flush existing firewall rules.
- Keep the network-facing TLS/parser process unprivileged where the firmware
  permits. A separate privileged local worker owns the narrowly scoped
  operations, reads root/owner-only policy and independently validates each
  plan and current state. The worker accepts only typed operations and
  resolves interface names from local discovery and policy. Until this
  separation and its IPC controls are qualified on hardware, writes stay
  alpha: the current agent runs the listener and the worker in one process.
- Bind only to the selected management address, restrict controller source
  addresses at the AP, and enforce bounded connections, requests, command
  timeouts, plan counts and a local write cooldown. An attacker must not be
  able to repeatedly stage/rollback writes to force continuous disconnections.
  An owner-local disable/revoke action stops writes and triggers rollback.
- Reject unknown fields, duplicate or ambiguous security-sensitive fields,
  overlong bodies, unsupported methods and stale/replayed plans. Audit
  allowed and denied writes locally without logging secrets.

The local policy remains authoritative for stage, confirm, reconcile and
rollback. Rollback restores only state captured by the worker for its own
transaction; the caller cannot choose arbitrary rollback values. A confirmed
configuration must remain within policy even after reboot or firmware events.
When the policy or observed topology is ambiguous, refuse to write and preserve
the management path.

Security reference: https://api-security.owasp.org/editions/2023/en/0x11-t10/
(object-level/function-level authorization and resource consumption).

## VLAN assignment methods

The primary product goal is one visible SSID, with HeliOS Devices selecting
each client's network independently. The client should retain its saved Wi-Fi
profile while changing networks. Reauthentication and DHCP renewal may still
be necessary; report that transition as pending until the new VLAN is observed.
The SSID-based backend is a fallback and a way to qualify tagged forwarding.

| Method | Semantics | Initial hardware status |
| --- | --- | --- |
| ssid | Move an entire BSS interface or a group of BSS interfaces to one VLAN | Candidate, hardware isolation and rollback unverified |
| port | Assign an owner-approved physical Ethernet access port to one VLAN | Candidate, switch port mapping and offload unverified |
| station | Select a VLAN for one associated station while retaining its SSID | Requires verified driver/RADIUS dynamic VLAN support or equivalent isolated bidirectional forwarding |

SSID-based forwarding uses a dedicated bridge for each isolated network and an
802.1Q link on the verified uplink. Do not move the primary SSID, the management
bridge, or the uplink itself in the first hardware write test. Do not infer a
physical port from an interface number. Check hardware switching/acceleration
and existing guest add-ons before planning.

The original AX88U has community examples of bridge-based SSID VLAN tagging.
ASUS's documented Guest Network Pro VLAN functionality applies to newer
hardware/firmware (including the AX88U Pro). Do not assume that API exists on
the original AX88U. Check per-station support separately on the exact firmware.

### Tagged forwarding qualification: Merlin guest SSID to VLAN

Use the firmware's existing guest BSS interfaces as the wireless access ports
of separate VLANs. Merlin continues to manage radio association and Wi-Fi
authentication. Aethon manages the bridges and tagged uplink interfaces for
owner-approved guest slots. Keep the default bridge and the management path
intact during the first implementation. This can provide distinct SSIDs for
HeliOS networks without requiring Guest Network Pro.

For example, an existing family SSID can continue on its current untagged
network, while a spare guest SSID is attached to an isolated bridge with a
tagged uplink for IoT. A guest network on both radio bands may use two BSS
interfaces in the same isolated bridge. The switch port connected to the AP
must preserve its current native VLAN and carry the approved tagged VLANs;
HeliOS must already have the associated VLAN interfaces and network services.
No interface or switch port numbers are hardcoded from another router model.

Discover current SSID slots, virtual interfaces, bridge membership, uplink
and installed guest-network add-ons first. Reject a move if the guest BSS or
uplink is ambiguous or owned by a conflicting add-on. The plan describes the
guest BSS interfaces, desired VLAN, bridge, uplink and affected clients. Test
the exact runtime bridge/VLAN commands in the VM before hardware qualification.
Verify bidirectional tagging on hardware, DHCP and IPv6, and isolation from
the untagged network; hardware acceleration and firmware restarts may change
forwarding behavior. Reapply only Aethon's owned settings after a confirmed
change and a relevant firmware lifecycle event. Avoid stock guest isolation
settings that conflict with the intended bridge behavior until qualified.

Photosphere maps each named network to an available guest SSID profile and
reports which clients are associated with it. A single requested device move
can be fulfilled by connecting that client to the target SSID. Other clients
on its original SSID keep their network. A future station backend could make
the move transparent to the station if the radio supports dynamic VLANs.

Merely matching source MACs and rewriting some outbound frames is insufficient:
ingress, DHCP, ARP, multicast/broadcast, IPv6, same-BSS forwarding, roaming and
hardware offload must all maintain isolation. No station operation is exposed as
supported until those paths have been tested. MAC identity is also spoofable;
authenticated client identities such as RADIUS or per-device credentials are
preferable when the driver supports them.

### Primary target: dynamic station VLAN on one SSID

Investigate the exact Merlin 388.13 Broadcom driver and authenticator before
selecting an implementation. Standard hostapd supports RADIUS-assigned VLAN
IDs and per-device passphrase VLAN mapping, but the presence of WPA-Enterprise
in a firmware UI alone does not prove it implements dynamic VLANs.
Inspect the available wl commands and authenticator, including driver support
for per-station forwarding context, broadcast/group-key isolation, and
reauthentication. Read-only capability discovery must not restart radios.
If native dynamic VLANs are available, HeliOS can supply assignments through
the supported authenticator or a typed Aethon operation. Authorization remains
bounded by AP-local grants. Shared PSK plus a spoofable MAC address cannot
authorize access to more privileged networks.

Exercise multiple associated stations on the same SSID with distinct VLANs,
including DHCP/ARP/IPv6 and two-way traffic. Verify no wireless hairpin traffic
or multicast/broadcast leakage between VLANs, roaming between bands, and
consistent forwarding after reconnect or reboot. An alternative Linux
software forwarding mechanism must pass these same tests, including hardware
offload bypass and station authentication; egress-only packet classification
is insufficient. Do not advertise this backend until hardware qualification.

Reference: https://wireless.docs.kernel.org/en/latest/en/users/documentation/hostapd.html

### Optional passphrase-based network selection (PPSK)

An alternative enrollment experience on supporting APs is multiple private
pre-shared keys (PPSK), with each recognized key mapped to a network on the
same secured SSID. A family passphrase could map to VLAN 30, an owner-only
passphrase to VLAN 20, and a guest passphrase to VLAN 50. Hostapd supports
per-key VLAN mapping; this is distinct from WPA-Enterprise/RADIUS
authentication and is not yet established on the original AX88U.

Require protected wireless authentication for all networks. An incorrect,
unrecognized, or absent passphrase must fail authentication; WPA/SAE needs
an accepted credential for its key exchange. Do not implement a catch-all
password or an open/OWE fallback. The owner may issue a valid, separately
revocable guest/IoT credential and share it only with authorized guests or
devices. An optional restricted onboarding mode for previously unseen
devices is disabled by default. If enabled, it requires an explicitly
issued low-privilege onboarding credential, with no privileges inferred
from a MAC address.

Enforce low bandwidth using HeliOS's configurable QoS policy, default-deny
LAN and management access, and client isolation at the AP. Also enforce
isolation between BSS/radios, across APs, and from wired peers on the same
VLAN. Routed firewall rules alone cannot isolate clients sharing an L2
broadcast domain. If complete isolation cannot be demonstrated on the
existing IoT VLAN, require a dedicated isolated onboarding VLAN. Internet
access defaults to denied for unknown/onboarding devices; the owner must
explicitly grant any internet access in HeliOS. Possession of a guest/IoT
credential grants only the locally authorized Wi-Fi access and never a
general internet entitlement. Allow only explicitly configured network
services and internet access policy.
If the restricted VLAN or isolation controls are unavailable, refuse
onboarding. Test IPv4/IPv6, multicast, same-SSID wireless traffic, upstream
switch forwarding and bandwidth policy before enabling it.

Treat the credential's locally authorized network as its maximum access.
HeliOS may further restrict a device within that grant; it cannot elevate a
device authenticated with a family/guest key into trusted solely by MAC.
Prefer individually revocable device keys where possible. Wi-Fi key
provisioning and key-to-network grants remain owner-controlled; the regular
Aethon API cannot create or read privileged passphrases.

References:

- https://android.googlesource.com/platform/external/wpa_supplicant_8/+/refs/heads/android16-s2-release/hostapd/hostapd.conf
- https://www.rfc-editor.org/rfc/rfc8110.html

### HeliOS RADIUS service

Run FreeRADIUS as an optional NixOS service on HeliOS. This is a core,
vendor-independent network access service rather than an AP-specific daemon.
The original RT-AX88U documents external RADIUS authentication with
WPA/WPA2-Enterprise; accepting VLAN attributes remains a separate capability
to verify on Merlin 388.13 in AP mode.

- HeliOS Devices remains the source of desired network assignments. Its
  existing device record references a named network, resolved against the
  configured network catalog to obtain the numeric VLAN ID. Associate each
  enrolled device with a unique authenticated identity, preferably an EAP-TLS
  client certificate. Use the observed MAC as an inventory correlation aid,
  never as sole proof of identity. Keep certificate keys and secrets outside
  state.json, the Nix store and git.
- FreeRADIUS authenticates the identity, then looks up the approved device
  network in a validated, atomically published authorization snapshot. Return
  Access-Reject for unknown/revoked identities or missing/invalid policy
  unless an explicitly enabled restricted onboarding policy authenticates a
  valid separate onboarding credential. Onboarding is disabled by default.
  When accepting an identity for VLAN 30, include standard RFC 3580 attributes
  Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, and
  Tunnel-Private-Group-Id = "30". Do not accept the client's requested VLAN as
  its authorization.
- Register each AP as a RADIUS client with an individual random shared secret.
  Use UDP 1812 on selected management-facing addresses, with HeliOS firewall
  rules permitting only the enrolled AP sources. Allow UDP 1813 only if
  accounting is enabled. Require Message-Authenticator for applicable requests
  and use a maintained server package. Protect RADIUS secrets separately from
  Aethon API keys. Verify the EAP server certificate on each station.
- Aethon remains responsible for AP inventory, capability checks, tagged
  forwarding qualification and observed assignment reporting. FreeRADIUS
  handles authentication and VLAN authorization. Changing a network in
  Devices updates the authorization snapshot and the DHCP reservation.
  The station applies the new assignment on reauthentication. A bounded,
  AP-local-authorized reauthentication operation may accelerate this if the
  driver supports it; never restart every radio to move one device.
  If a client retains an old IP, report pending until DHCP/IPv6 renewal and
  the observed VLAN match.
- Preserve independent AP-local security boundaries. The RADIUS VLAN reply
  is also untrusted authorization input if HeliOS is compromised. Restrict
  the physical switch trunk to locally approved data VLANs, excluding the
  management VLAN. Test whether the AP can independently enforce the
  per-identity allowed-VLAN policy. If native RADIUS enforcement cannot
  enforce it, do not expose higher-privilege networks to that dynamic SSID;
  a compromised RADIUS server could otherwise assign any carried VLAN.

Implementation belongs in the HeliOS repository: optional FreeRADIUS
module, secret provisioning, constrained firewall input, identity enrollment
and revocation, atomic policy generation after validated Devices changes,
and service health/status in Photosphere. Keep the service disabled by
default. Add offline NixOS VM tests for EAP and VLAN replies with multiple
identities, denied and revoked users, invalid/unknown network IDs, and policy
reload. Verify that a client cannot select its own VLAN.

First real AP experiment: create an isolated test enterprise SSID on a spare
guest slot during a maintenance window (only if supported by firmware).
Connect two enrolled test clients with different nonprivileged VLAN
assignments. Check that HeliOS receives the corresponding tagged DHCP and
IPv6 traffic. Change just one assignment in HeliOS, reauthenticate that
client and verify that only its VLAN changes. RADIUS Access-Accept alone
does not demonstrate tagged forwarding. Check isolation and rollback before
advertising support. Some consumer/IoT clients may lack enterprise Wi-Fi
support and require a separate PSK fallback SSID.

References:

- https://dlcdnets.asus.com/pub/ASUS/wireless/RT-AX88U/E15856_RT-AX88U_UM_v4_WEB.pdf
  (section 4.1.5, RADIUS Setting)
- https://www.rfc-editor.org/rfc/rfc3580.html#section-3.31
- https://mynixos.com/nixpkgs/option/services.freeradius.enable

If station assignment is unavailable, Photosphere can suggest joining the SSID
for the destination network, with a separate status for the user's desired and
observed network. It must not claim a device has moved just because HeliOS has
saved the requested network. Never use a station assignment to silently move
every other client on its current SSID.

References for a later hardware investigation:

- https://gist.github.com/chrisrink10/558d311e73934d0c9825c4bac557bf7a (original AX88U community bridge example)
- https://github.com/ttickell/asus-ap-vlans-tt (AP-mode VLAN scripts)
- https://github.com/r80xcore/mervlan (SSID and port VLAN add-on)
- https://www.asus.com/uk/support/faq/1049415/ (official model coverage)

## Proposed version 1 API

Existing paths and response fields stay compatible. New paths are proposed.

| Method and path | Purpose |
| --- | --- |
| GET /v1/capabilities | Protocol version, grants, supported assignment methods, reasons for unavailable methods |
| GET /v1/inventory | Model, firmware, radio/SSID mapping, bridges, uplinks and conflicts |
| GET /v1/clients | Associated station MAC, BSSID/slot, radio, and observed VLAN when known |
| GET /v1/assignments | Desired, effective and last verified assignments plus drift status |
| POST /v1/assignments/plan | Validate typed desired assignments against observed inventory and local grants |
| POST /v1/assignments/stage | Apply an approved plan temporarily with automatic rollback |
| GET /v1/transactions/{id} | Inspect progress and confirm deadline |
| POST /v1/transactions/{id}/confirm | Commit verified changes to owned persistent state |
| POST /v1/transactions/{id}/rollback | Restore preceding configuration |

A station request example (illustrative MAC):

```json
{
  "assignments": [
    {"kind": "station", "mac": "02:00:00:00:00:01", "vlan": 20}
  ]
}
```

An SSID plan request would instead use a typed slot selector, e.g. kind "ssid",
slot "wl0.1", vlan 30. A plan request is only a proposal. HeliOS resolves
network names to VLAN IDs from its current configured networks, and the worker
resolves a proposal to a locally approved mapping before allowing it to stage.
Validate VLAN ID range (1–4094), exact station MAC
format, known selector, allowlist and observed firmware. Never accept raw shell
commands, arbitrary interface names, arbitrary NVRAM keys, or path names from
a request. Report explicit unsupported capability or conflicts. The agent
accepts bounded JSON bodies with strict schemas and Content-Length limits.
The existing GET-only HTTP handler must be extended with body framing and
deadlines before these POST endpoints are introduced.

Plan responses include an opaque ID, observed configuration generation,
affected stations/SSIDs, expected disconnect, network validation requirements
and conflicts. Stage references a specific plan ID and generation, rejecting
drift. A plan changes only explicitly requested owned resources.

## Transaction and recovery

Only one write transaction may be pending per AP. Before staging, capture the
current owned state, verify the management route and uplink, and arm an
independent rollback process with a bounded deadline. Keep management reachable
throughout. Apply changes narrowly, avoiding global restart or NVRAM commit.
The controller checks that the target VLAN is reachable, affected clients
obtain the expected subnet (including IPv6 where enabled), and traffic cannot
leak into unauthorized segments. Confirmation requires the same credential,
successful independent readback, and the local policy and approval still being
valid. Persist only after confirmation, and reconcile owned
configuration on reboot without overwriting other add-ons. An unconfirmed
transaction on reboot or service failure restores the previous state. Recovery
must be accessible locally even when the controller is unreachable.

## Implementation and acceptance order

1. Exercise manual key provisioning and authenticated HTTPS in the OpenWrt VM.
   Verify certificate pin mismatch, incorrect key and source address rejection,
   rotation, revocation and private-file permissions.
2. Extend the read-only survey with SSID slots and association lists, actual
   bridges and VLAN links, uplink discovery, and add-on conflict detection.
   Reuse the fixed NVRAM key allowlist already designed in the HeliOS draft.
   Implement bounded execution and structured parsing for fixed firmware tools.
3. Build a pure planner with fixtures for supported and unsupported assignments,
   misconfigured trunks, management protection and concurrent requests. Add
   simulated transactions and test independent rollback in the VM. Test a fully
   authenticated malicious controller attempting out-of-grant resource moves,
   privileged VLAN assignment, arbitrary commands, stale-plan replay, denial of
   service through repeated staging, and confirmation after local revocation.
4. During a maintenance window, qualify actual SSID mapping and tagged
   forwarding on a spare guest slot, using a single consenting test client.
   Test DHCP, IPv6, L2 forwarding, offload, isolation, reboot and rollback.
5. Qualify the primary per-station VLAN backend using the read-only capability
   findings from step 2. Enable the station API only after both directions
   and same-SSID client isolation pass. If firmware lacks a qualifying
   implementation, expose only the guest SSID fallback on that AP.
6. Connect Photosphere's existing named-device network choice and Hardware AP
   settings to discovery, plan, stage, confirm and observed assignment status.
   Display unsupported or pending states and offer the SSID fallback.

All current development and VM tests can proceed while the live AP is carrying
traffic. Hardware configuration changes remain deferred until a maintenance
window.

## Implementation ownership and current status

Aethon will own a minimal Merlin-specific implementation of the required
forwarding operations, using MerVLAN and other community examples as research
references. Do not automatically install MerVLAN: its additional lifecycle,
privileges, and shared configuration would complicate independent grants,
ownership, conflict detection and rollback. An existing MerVLAN installation
is a potential conflict to discover; integration would require an explicit,
supported contract. Respect upstream licenses if reusing source.

Current development API supports only authenticated GET capabilities and
inventory, plus the guest SSID assignment API when the owner has granted
assignments (see below); without grants, capabilities indicate
writeSupported=false and empty assignmentMethods. Inventory includes firmwareBuild and nonsecret SSID slot
observations; missing metadata is null or omitted from the slot list. The
local keygen command creates a new private directory containing token and
token.sha256 for manual development pairing. Automatic enrollment, station
VLAN assignment, mTLS and privilege separation remain pending.

## Guest SSID assignments (alpha)

A paired controller can move a guest SSID onto a tagged VLAN and keep it
there, but only within grants the owner sets on the AP. Writes are limited to
the qualified original RT-AX88U on Merlin 388.13 in AP mode.

### Owner commands (on the AP)

```sh
aethon grant /jffs/aethon --uplink eth0 --management-vlan 30 wl0.1 40
aethon grant /jffs/aethon wl1.1 40     # the 5 GHz copy may share VLAN 40
aethon assignments /jffs/aethon        # grants, assignments, pending change
aethon revoke /jffs/aethon wl0.1 40    # also rolls back a pending change
aethon unassign /jffs/aethon wl0.1     # back to br0; local only
aethon grant /jffs/aethon --ssid-name wl0.1    # allow renaming this network
aethon revoke /jffs/aethon --ssid-name wl0.1
```

The first grant fixes the uplink and the protected management VLAN. The uplink
is the native management trunk port that `aethon uplink-proof CONTROLLER_IP`
shows. Each grant is one exact slot and VLAN pair, never a cross-product.
Grants live in `grants.json` beside the token, and no HTTP request can create
or change them. `aethon setup --replace` keeps grants and assignments, and
refuses to run while a change is pending.

### Controller API

| Method and path | Body | Result |
| --- | --- | --- |
| GET /v1/capabilities | | `writeSupported`, `assignmentMethods` (`["ssid"]` with grants), `sharedVlans`, `grants`, `managementVlan` |
| GET /v1/assignments | | Grants, confirmed assignments with live state (`active`, `drift`, `error`) and any pending transaction |
| POST /v1/assignments/plan | `{"slot":"wl0.1","vlan":40}` | Preview of the operations and rollback, `joinsExistingVlan`, associated clients, `apIsolate`, add-on conflicts |
| POST /v1/assignments/stage | `{"slot":"wl0.1","vlan":40,"seconds":120}` | `transaction` ID and `confirmWithinSeconds` (30–300) |
| GET /v1/transactions/{id} | | Phase, seconds left and watchdog state; `confirmed` afterwards |
| POST /v1/transactions/{id}/confirm | empty or `{}` | Makes the assignment permanent |
| POST /v1/transactions/{id}/rollback | empty or `{}` | Restores br0 now |
| POST /v1/ssids/rename | `{"slot":"wl0.1","ssid":"New name"}` | `{"slot","ssid","restartingWireless":true}` |

Capabilities also list `ssidRename`, the slots the owner allows renaming
(main networks `wl0`, `wl1` and guest slots), with the `ssid:rename`
permission. A rename sets only the fixed `{slot}_ssid` NVRAM key, commits
NVRAM and restarts wireless, as the web
interface does. Every radio on the AP drops for a while, devices must rejoin
the network by its new name, and reconcile moves assigned guests back onto
their VLANs afterwards. Renames share the change cooldown and are refused
while a VLAN change is pending.

An SSID must be 1–32 bytes of UTF-8 that shows as itself wherever it is
displayed or logged. Aethon and HeliOS refuse the same characters: controls
(C0, DEL, C1), invisible and direction formatting (zero-width characters,
U+200B–U+200F, U+2028–U+202F including the bidirectional overrides,
U+2060–U+206F, U+FEFF, U+00AD, U+034F, U+061C), spaces other than U+0020
(U+00A0, U+1680, U+2000–U+200A, U+202F, U+205F, U+3000), Hangul and
Mongolian fillers and selectors (U+115F, U+1160, U+3164, U+FFA0, U+17B4,
U+17B5, U+180B–U+180F), variation selectors other than the emoji one
(U+FE00–U+FE0E), all of plane 14 (U+E0000–U+E0FFF: tag characters and the
supplementary variation selectors), the
interlinear and shorthand formatting controls (U+FFF0–U+FFFB,
U+1BCA0–U+1BCA3, U+1D173–U+1D17A) and private use (U+E000–U+F8FF, planes
15 and 16). A name may not begin or end with a space. Accents, other scripts
and single emoji are allowed; emoji joined with U+200D are not.

Bodies are strict JSON objects of at most 1024 bytes; unknown or missing keys
are rejected. Errors are `{"error": "..."}`: 403 for anything not granted, 409
for state conflicts and 429 during the cooldown. Stage reruns every check
against live state: the grant, qualification, the planner, the uplink proof
against the controller's address and add-on conflicts. So there is no plan ID
to replay. Stage can take several seconds, so use a client timeout of at least
30 seconds.

### Lifecycle

1. Stage takes the guest BSS down, builds a marked bridge and a tagged link on
   the granted uplink, moves the guest into the bridge and brings the BSS back
   up. Stations then reassociate and renew on the new VLAN. The independent
   watchdog from local trials rolls the change back at the deadline unless it
   is confirmed.
2. The controller verifies the result, for example a station's DHCP lease on
   the target subnet, then confirms. Confirm requires the grant to still exist
   and the staged topology to read back exactly as staged. It records the
   assignment in `assignments.json`, and the watchdog stands down.
3. `serve` re-applies confirmed assignments every three seconds. After a reboot
   it rebuilds the owned links, and after a firmware wireless restart it moves
   the guest out of br0 again. If an assigned guest is in br0 and cannot be
   moved, its BSS is taken down rather than left on the management LAN. The
   same happens when the grants, the assignments or the interface state
   cannot be read; an unreadable grants file grants nothing. Stage, rollback
   and reconcile bring a BSS up only if its NVRAM `bss_enabled` is 1. A
   bridge or link that Aethon does not own is reported and never touched.
   Reconcile also clears a transaction left over from before a reboot.
   Re-applying only happens while `serve` runs: in the seconds after boot
   before it starts, or while its supervisor restarts it, an assigned guest
   can sit on br0.
4. Several guests may share one VLAN, for example the 2.4 GHz and 5 GHz
   copies of one network (`sharedVlans` in the capabilities). The first
   assignment to a VLAN creates its links; a later one only moves its guest
   from br0 into that bridge (`joinsExistingVlan` in the plan), and its
   rollback only moves that guest back. All guests on a VLAN share the links
   named after the transaction that created them; a joined record notes them
   as `links` in `assignments.json`. `aethon unassign` keeps the links while
   another guest still uses them and removes them with the last one, and
   waits while any change is pending. Versions before 0.1.0-alpha.5 cannot
   read a file with shared guests: unassign them before downgrading. From
   0.1.0-alpha.5 on, an `assignments.json` that cannot be read keeps every
   guest found in br0 off the air.
5. One slot belongs to at most one VLAN, and there is one transaction at a
   time, with a 60-second cooldown after each. To move an assigned guest to
   another VLAN, or back to br0, run `aethon unassign` on the AP first. Over
   HTTP, that would let a controller put a guest onto the management LAN.

Every write request is logged (`aethon: write "POST ..." -> code`) through the
setup's syslog pipe, without credentials.

### Still open before writes leave alpha

- Mutual TLS for write requests, so that a stolen bearer token alone cannot
  write.
- Privilege separation between the network-facing listener and the worker.
- Hardware qualification of reconcile after a reboot and after a wireless
  restart on the RT-AX88U. The namespace lab covers both on Linux bridges.
- Moving an assigned guest directly between two granted VLANs.
- Running `aethon reconcile` from the firmware's boot and wireless-restart
  hooks as well, to close the window before `serve` starts.
- Hardware qualification of SSID renaming, and of two guests sharing one VLAN
  on the RT-AX88U. The namespace lab covers sharing on Linux bridges.

See [HeliOS handoff](helios-handoff.md) for the controller-side implementation
contract. Keep the design and implementation status in this docs directory.

### Client discovery implementation

GET /v1/clients returns an object with api, complete, interfaces and clients.
Each interface has interface, associationAvailable and apIsolate (boolean or
null). Each client has mac (lowercase), interface and vlan (null until verified).
Inventory also includes the same object as wirelessClients. complete=false
indicates a partial or unavailable association survey, not an empty AP.
The capabilities response advertises clientDiscovery=true. The underlying
driver queries and their format are documented in [AX88U observations](ax88u-observations.md).
Firmware command deadlines and hardware verification of the expanded agent
remain pending.

### AX88U qualification result

Read-only inspection of the original AX88U on Merlin 388.13 found no
advertised AP/VLAN interface mode on either radio and no standard
dynamic_vlan/vlan_file parser strings in the active hostapd 2.9 binary.
See [hardware observations](ax88u-observations.md). Keep single-SSID
station assignment disabled for this firmware. The practical first backend
is the guest BSS-to-VLAN approach. The vendor-neutral RADIUS integration
remains useful for qualified hardware. Do not replace the wireless daemon
or attempt MAC-only forwarding as a security boundary.

### Guest VLAN preview implementation

The inventory now exposes topology.complete, topology.links (name, master,
carrier), topology.bridges (name, members), and topology.vlans (name, vlan,
parent). The Linux sysfs and /proc/net/vlan/config observations are read-only.
An unavailable or malformed VLAN inventory sets topology.complete=false.

Local development CLI:

    aethon plan-ssid INVENTORY_JSON POLICY_JSON SLOT VLAN

Synthetic fixtures are provided in tests/fixtures/ax88u-inventory.json and
tests/fixtures/ax88u-policy.json. The policy identifies the owner-selected
uplink, protected native/management VLAN, and exact authorized guest-slot to
VLAN pairs. The preview rejects unknown firmware, primary SSIDs, unapproved
pairs, management VLAN, unconfirmed uplink and existing destination links.
It returns typed proposed operations and inverse operations without executing
them. The tagged interface is a child of the currently connected Ethernet
uplink; no new cable is required. The switch must carry the tagged VLAN and
retain the existing native VLAN. The fixture's eth0 is illustrative; the
real uplink has not been selected.

This first preview only handles a single existing enabled guest slot from
br0, on an unused VLAN on the selected uplink. Multi-BSS grouping, existing
owned VLAN reconciliation, add-on discovery, actual privilege enforcement,
transaction execution, and independent rollback are future work. A JSON file
passed to the local development CLI is a preview input, not an AP authorization
credential. HTTP writes remain unsupported. Validate the proposed operations
in a disposable VM before qualifying forwarding on the physical AP.

### Transaction simulation and Linux forwarding lab

The planner now builds typed operations shared by the preview and simulator.
The preview returns the exact inverse sequence in reverse execution order.
`simulate-ssid INVENTORY POLICY SLOT VLAN` applies the generated plan to an
in-memory network, verifies the staged topology, and checks rollback after a
failure before each of the seven operations, deadline expiry, expired confirm,
and revoked local approval. It also rejects a second pending transaction.
This models atomic individual operations and does not constitute a production
watchdog, durable journal, or kernel readback implementation.

The OpenWrt smoke script exercises this command in the ARM64 guest. The
additional Linux forwarding lab (`python3 tests/vlan_namespace.py`, after
building with the lab feature) creates veths and bridges in a fresh user/network
namespace and exercises the actual typed executor, kernel readback and detached
rollback worker. It refuses a namespace containing existing interfaces.
This is a Linux bridge dataplane test; Broadcom offload, ASUS boot hooks,
configuration ownership and wireless isolation remain hardware qualification
items. The restricted host cannot open netlink sockets, so the lab was run
in a no-NIC QEMU Linux VM instead.
HTTP writes remain unavailable.

### Local guest VLAN execution (development)

The owner confirmed the XikeStor SKS8300-8T switch's port 3 has Family 30
untagged and Strict 50 tagged, while port 2 trunks all six configured VLANs.
Switch MAC-VLAN classification delivered ingress to Strict but failed
bidirectional ARP. The temporary entry was removed. See the hardware
observations and switch document.

A local-only `uplink-proof CONTROLLER_IP` uses cached route/neighbor/FDB
readback to identify the parent without relying on Ethernet numbering.
`trial-ssid STATE_DIR POLICY SLOT VLAN SECONDS` implements the first
actual guest bridge executor, constrained to the original AX88U on 388.13,
the native Family VLAN 30, approved IoT 40 or Strict 50 destination, and a private owner-approved policy.
It performs typed iproute2 operations, bounded firmware commands, kernel
identity/membership readback, journaled random link names, verified ownership
aliases and durable
journal writes before mutation. An independently detached watchdog
acknowledges the journal before stage and restores the original forwarding
on expiry. `recover-ssid STATE_DIR` invokes the same idempotent recovery.
The trial never commits persistent firmware settings. On reboot or
unexpected topology drift, recovery verifies identities and retains the
journal if manual intervention is required.

See [hardware qualification procedure](ax88u-qualification.md) for the
reversible first test. The lab-only build feature permits the same executor
against an exact synthetic veth topology inside a disposable Linux network
namespace/VM. The forwarding harness exercises tagged IPv4/IPv6 packets,
DHCP and ARP traffic, isolation from the native bridge and detached timeout
rollback. A complete DHCP lease/RA service, Broadcom offload, AP-local
management service isolation and actual wireless association remain
hardware verification items. Remote mutation routes remain unavailable.

### Isolated Linux qualification results (2026-12-06)

The actual x86_64-musl lab executable passed inside a QEMU TCG VM with
no physical network interfaces, Linux 7.3.7, iproute2 and synthetic veths.
The test moved one guest BSS surrogate to VLAN 50, checked bidirectional
Ethernet markers, DHCP Discover/Offer, ARP request/unicast reply and IPv6
Neighbor Solicitation/Advertisement. Native Family forwarding stayed up;
the blocked-port capture checked both untagged and tagged leakage. The
detached watchdog restored the original topology at expiry, and repeated
manual recovery succeeded. A simulated interruption after link creation but
before alias assignment was also recovered; a conflicting foreign alias
was refused. The initial test exposed a kernel behavior: a creation-time
alias was ignored. Random transaction-specific interface names are now
journaled before creation and aliases are set and verified separately.

These are L2 packet-forwarding tests, not a complete DHCP lease exchange,
IPv6 RA/DHCPv6 service or an ASUS hardware qualification. The OpenWrt ARM64
guest has not run the current transaction executor. The release API must
continue to report no remote write capability.

VLAN 40 lab qualification passed in the no-NIC Linux QEMU VM:
bidirectional DHCP/ARP/IPv6 packet forwarding, native isolation, automatic
timeout rollback after SIGHUP, repeatable manual recovery and foreign
ownership refusal. Fourteen Rust tests and the locked release build pass.
Physical VLAN 40 qualification is still pending.
