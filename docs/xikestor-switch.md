# Candidate managed switch integration: XikeStor SKS8300-8T

The owner described an 8300-8T managed VLAN switch. This model designation
matches XikeStor SKS8300-8T; confirm the physical model and firmware before
choosing a driver. Do not assume MikroTik RouterOS.

The SKS8300 series has a managed switch CLI. The vendor confirms the 8T's
configuration interface is shared with the optical models and documents
local console access. SSH availability and exact command syntax on the
owner's firmware still need read-only verification. There is no established
supported execution environment for installing an Aethon binary.

## Integration

Implement a HeliOS Hardware switch driver using a dedicated, scoped
management account and pinned SSH host key, if the firmware supports them.
A serial-console transport can be an alternative when the switch is
connected to the HeliOS host by its console cable. Aethon remains the
AP-side agent; the switch driver uses the same typed read, plan, apply,
verify and revert conventions as HeliOS's existing Hardware subsystem.

Start with read-only firmware, physical port/link, VLAN membership and
PVID discovery. The 8300-8X CLI documentation has read-only show version
and show vlan commands. Confirm commands and output on the 8T before
implementing a parser. Do not collect full configuration dumps, passwords
or authentication secrets. Redact serial numbers and unrelated identifiers.

The eventual VLAN planner must distinguish tagged membership, untagged
membership, native/PVID and trunk roles. For the AP-facing port, keep the
existing untagged management path and add only explicitly approved tagged
data VLANs. Protect the uplink to HeliOS, management VLAN, unrelated ports
and current management session. Leave running changes uncommitted until
readback and an independent rollback strategy are verified. Never send
controller-supplied arbitrary CLI, and do not use Telnet for network
management. If the device has no verified independent rollback or
out-of-band recovery path, restrict it to read and plan.

No live switch changes or driver implementation have been performed.

References:

- https://www.xikestor.com/how-to-change-the-management-ip-address-of-xikestor-switches/
- https://tomocha.net/files/XikeStor_SKS8300-8X/SKS8300-8X_Command%20Line%20Manual%20EN/01-Command%20For%20Basic%20Switch%20Configuration.pdf
- https://tomocha.net/files/XikeStor_SKS8300-8X/SKS8300-8X_Command%20Line%20Manual%20EN/04-Commands%20for%20VLAN%20Configuration.pdf

## Owner-verified switch topology

Confirmed model SKS8300-8T, hardware V1.0, firmware V1.04.B11 Release.
Console 115200 baud, 8N1, no flow control, CRLF. Port 2 carries VLANs
10/20/30/40/50/99 tagged to HeliOS. Port 3 connects the AX88U at 1 Gbps,
Hybrid mode, PVID 30, Family 30 untagged and Strict 50 tagged. The latter
was added with `port hybrid tagged vlan 50`. Keep these memberships intact.
See [AX88U observations](ax88u-observations.md) for the failed MAC VLAN
experiment. The AP-side parent link still requires independent proof.

## IoT trunk membership (2026-12-06)

Owner configured and saved port 3 with PVID 30, untagged VLAN 30 and
tagged VLANs 40 and 50. Saved configuration from the serial console
showed `port hybrid tagged vlan 40,50`, with port 2 still carrying
10,20,30,40,50,99 tagged. This prepares the eventual ExampleIoT -> IoT
VLAN 40 migration without altering the native Family path. VLAN 50
remains the temporary qualification network. Aethon did not modify
the switch. AP uplink eth0 was independently proven by route/neighbor/FDB.
