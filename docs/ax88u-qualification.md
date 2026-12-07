# Local AX88U guest VLAN qualification procedure

Status: development procedure, not permission to deploy. Run only after the
owner authorizes a maintenance window. The Family network must stay on its
current native VLAN 30; Strict uses tagged VLAN 50 over the same cable.
Refer to [hardware observations](ax88u-observations.md).

## Preparation

1. Build and exercise the Rust unit tests, transaction simulator and isolated
   Linux forwarding lab (see README). Test the ARM64 release in OpenWrt and
   verify its digest before staging a new binary on the AP. The normal API
   still reports writeSupported=false.
2. Verify the switch port 3 still has PVID 30, VLAN 30 untagged, VLAN 50
   tagged, and port 2 carries both tags to HeliOS. Confirm that the temporary
   MAC-VLAN assignment is absent. No switch configuration changes are needed
   for this experiment.
3. Identify a spare, encrypted guest SSID with a unique temporary credential
   known only to the owner, client isolation enabled, and no associated
   clients. Ensure no other add-on owns that SSID or the planned VLAN.
   Do not reuse the occupied Family or Jail SSID. Use a wired management
   session and retain local/out-of-band recovery access. Automatic rollback
   returns the test guest to its original Family bridge, so do not disclose
   the temporary credential to untrusted users. Disconnect the test client
   before ending the trial where possible.
4. Read the AP inventory and independently establish which AP interface
   reaches the HeliOS controller. With the controller address reachable from
   Family, run the new binary's read-only commands:

       /jffs/addons/aethon/aethon self-test
       /jffs/addons/aethon/aethon uplink-proof 10.30.0.1

   The latter uses the current route, neighbor cache, non-local bridge FDB
   entry and bridge port mapping. It emits an interface name, not a MAC.
   If the entry is absent, access HeliOS normally from the AP management
   session to populate it and repeat. Cross-check the result with switch
   port 3's MAC/port learning and physical topology. Do not select eth0 or
   eth5 simply because it has carrier. If proof is ambiguous, stop.

## Owner-local trial

The local trial is intentionally limited to this hardware and VLAN pair.
Create a private owner-owned policy file under the add-on directory
(mode 0600). Example schema, with the two placeholders replaced by the
verified interface and spare guest slot:

```json
{
  "qualificationApproved": true,
  "controllerIp": "10.30.0.1",
  "managementVlan": 30,
  "uplink": "REPLACE_WITH_PROVEN_UPLINK",
  "guestAssignments": [{"slot": "REPLACE_WITH_SPARE_GUEST_SLOT", "vlan": 50}]
}
```

After explicit owner authorization, run from the AP management session
(substitute the actual spare slot):

    /jffs/addons/aethon/aethon trial-ssid /jffs/addons/aethon/trial /jffs/addons/aethon/trial-policy.json SLOT 50 300

The CLI rechecks the exact firmware, AP mode, owner policy, observed uplink
proof, guest isolation and absence of clients, then writes a private
durable journal before starting the detached watchdog. It uses fixed
iproute2 operations with transaction-specific random interface names and
verified ownership aliases. Link creation assigns the name atomically; the
alias is set separately because Linux can ignore aliases supplied at creation.
Recovery of an unmarked name is restricted to a down, unattached, addressless
link of the expected type. If the vendor ip
utility rejects those operations or readback disagrees, stop and retain
the journal for diagnosis. Do not substitute broad NVRAM or bridge commands.

The hardware state directory is fixed at /jffs/addons/aethon/trial to
prevent independent concurrent hardware transactions. Preview link names
are illustrative; actual trial bridge and tagged interface names use aeb/aev
followed by the journaled random suffix.

The trial creates the new tagged subinterface of the proven Ethernet parent,
creates a dedicated bridge, and moves only the spare BSS. The original
br0 and untagged uplink remain intact. IPv6 local addressing is disabled on
the owned forwarding interfaces; client L2 IPv6 forwarding remains intact.
The trial expires within 30–300 seconds and always rolls back. This
development CLI has no persistent commit operation.

## Verify

- Keep a continuous management connection on Family. Confirm existing
  Family clients and HeliOS reachability continue working.
- Join only the authorized test client to the guest SSID. Verify it obtains
  its strict subnet lease, resolves the gateway via ARP, and can exchange
  permitted IPv4 traffic in both directions. Check tagged traffic and
  DHCP/ARP on HeliOS's strict interface.
- Verify IPv6 Router Advertisements, Neighbor Discovery, DHCPv6 where
  applicable, and permitted bidirectional IPv6 connectivity.
- Verify broadcast/multicast and unicast isolation from Family and other
  networks; test access to AP management IP and all management services
  from Strict. L2 separation alone does not prove local AP service
  isolation. Test cross-radio and offload paths before exposing the
  network to other clients. Ensure strict WAN policy remains in force.
- On any failure, stop the test and invoke immediate local recovery:

      /jffs/addons/aethon/aethon recover-ssid /jffs/addons/aethon/trial

- Verify independent rollback after the timer, and repeat explicit recovery
  (idempotent). Confirm the original bridge membership and no associated
  temporary VLAN/bridge links. The durable journal is removed only after
  recovery readback succeeds.

## Crash and reboot

A detached process watches the deadline while the AP is running. If stage
crashes, the journal describes the original topology and ownership marker,
allowing rollback based on current kernel readback. If the watchdog is also
killed, use recover-ssid locally. After reboot, run recovery before starting
any future reconciliation service. The trial never persists NVRAM or
creates firmware startup hooks. Recovery recognizes changed boot IDs and
refuses to alter unidentified links. If a competing add-on or firmware
restart replaces interface identities, recovery retains the journal and
requires manual review. Automated boot-hook installation and permanent
confirmed configuration reconciliation remain future work.

Do not expose remote assignment writes until these hardware checks, durable
rollback, authentication, privilege separation and local policy enforcement
are qualified.

## Follow-up after first physical forwarding success

Manual recovery succeeded, but automatic recovery did not complete by the
deadline. Do not start another hardware trial with the old binary. The
updated watchdog explicitly ignores SIGHUP and exposes a local
`trial-status STATE_DIR` command with remaining seconds, marker, PID,
process identity and last diagnostic state. This is diagnostic and
hardening work, not proof of a fixed hardware watchdog. Verify the new
binary on the AP before unattended deployment. Preflight now refuses
guest addresses, YazFi active/stale configuration and matching iptables
or ebtables rules across filter, nat and broute; it does not remove them.

The updated ARM64 watchdog passed both a 60-second hardware trial with
SSH open and a second trial with the initiating SSH session closed.
The original bridge was independently observed restored and no VLAN
links remained after the first test. The local qualification policy now
also permits explicitly approved VLAN 40 (IoT) alongside VLAN 50 (Strict);
management VLAN 30 and all other destination VLANs are refused.
Use the dedicated empty test guest for the IoT trial, not an occupied
production SSID. Verify IoT DHCP, gateway reachability, absence of
Family leakage and AP management isolation before production migration.
