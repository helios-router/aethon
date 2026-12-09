# RT-AX88U Merlin 388.13 AP observations

Read-only SSH probes supplied by the owner on 2026-12-06.

- Kernel 4.1.51; physical Wi-Fi radios eth6 and eth7; guest BSS wl0.1.
- All three BSS interfaces currently participate in br0, along with eth0–eth5.
- eth0 and eth5 report carrier. The actual uplink must be independently identified.
- /proc/net/vlan/config exists and contains no configured Linux VLAN devices.
- /usr/sbin/wl supports association listing and AP isolation queries on each
  active Wi-Fi interface. All three returned ap_isolate=1. This does not prove
  isolation across interfaces or across the wired network.
- Available utilities: /usr/sbin/wl, /bin/eapd, /usr/sbin/hostapd,
  /bin/vlanctl, /sbin/vconfig, /usr/sbin/ebtables, /bin/ethswctl,
  /usr/sbin/tc, /bin/fcctl. No nas path reported.
- The wl command inventory revealed no explicit VLAN or PPSK command.
- hostapd exists but its running state, driver, compiled features and handling
  of RADIUS VLAN attributes remain unknown. Probe version and process presence
  only; do not dump configs that may contain secrets.

Association format: `assoclist 02:00:00:00:00:01` (synthetic MAC).
Aethon now reads associations and isolation through fixed wl queries on known
radio and guest interfaces. Actual VLAN remains unknown (null). No firmware
or network writes have been authorized or performed.

Follow-up owner probe:

- /usr/sbin/hostapd reports v2.9. Two hostapd processes and one eapd process
  are running. /usr/sbin/hostapd_cli is available.
- The owner may have installed additional components using amtm. Record
  binary provenance, active control sockets and interface status before
  attributing capabilities to stock Merlin. A running hostapd is evidence of
  a potential control path, not proof of dynamic VLAN or PPSK support.
  Do not run configuration dumps or commands that modify associations.

Further owner probe:

- Both running hostapd processes resolve to /usr/sbin/hostapd.
- /var/run/hostapd has control sockets eth6, eth7 and wl0.1.
  hostapd_cli status succeeds on all three.
- phy0 (2412 MHz/channel 1) reports eth6 and wl0.1 as two BSSs;
  phy1 (5180 MHz/channel 36) reports eth7 as a single BSS.
  The guest socket reports the same radio-level BSS list as eth6.
- The BSS counts match the preceding wl association queries (3, 13, 1).
  Do not double-count a radio's BSS list when querying its guest socket.
- Hostapd is actively managing BSSs, but its supported driver and dynamic
  VLAN build options still need investigation. The reported
  ieee80211n/ac/ax flags alone cannot establish the actual radio modes
  for an ASUS/Broadcom vendor implementation.

Hostapd build inspection:

- The binary contains wpa_psk_file, vlanid, a per_sta_vif diagnostic,
  and an nl80211 set_sta_vlan diagnostic.
- The strings probe found no dynamic_vlan, vlan_file or
  vlan_tagged_interface configuration names.
- Upstream hostapd 2.9 guards dynamic_vlan, per_sta_vif and vlan_file
  configuration parsing with CONFIG_NO_VLAN; vlan_tagged_interface also
  needs CONFIG_FULL_DYNAMIC_VLAN. See
  https://sources.debian.org/src/wpa/2:2.9.0-21+deb11u2/hostapd/config_file.c/
  (search for dynamic_vlan).
- This is strong evidence that the ASUS binary may omit the standard
  dynamic VLAN configuration parser. PSK-file parsing and driver diagnostics
  alone do not qualify PPSK-to-VLAN or RADIUS VLAN enforcement. Inspect the
  active driver and exact firmware build configuration next. Keep per-station
  assignment unavailable pending proof; do not launch a second hostapd or
  replace the running authenticator for this read-only investigation.

Active hostapd configuration (owner's filtered read-only probe):

- /tmp/wl1_hapd.conf: driver=nl80211, interface=eth7, WPA-PSK.
- /tmp/wl0_hapd.conf: driver=nl80211, interface=eth6, WPA-PSK;
  guest BSS wl0.1 uses WPA-PSK SAE.
- No dynamic_vlan setting was reported. nl80211 is the configured interface
  to the kernel; it does not prove the vendor driver supports AP_VLAN,
  per-station VLAN binding, or safe group-key separation. Check advertised
  interface modes without creating any interfaces. A compatible alternative
  hostapd build would need to preserve ASUS-specific driver integration.

Driver capability probe:

- /usr/sbin/iw is present. Both radios advertise IBSS, managed, AP, WDS,
  P2P-client, P2P-GO and P2P-device; neither advertises AP/VLAN.
- Together with the absent hostapd dynamic VLAN parser strings, this is
  strong evidence against the standard nl80211 per-station VLAN path on
  this exact firmware. Rebuilding hostapd alone would not establish kernel
  driver support.
- Treat single-SSID RADIUS VLAN and PPSK-to-VLAN forwarding as unsupported
  for this firmware unless new evidence demonstrates actual isolation.
  An association MAC must not be used as an authentication substitute.
- Prioritize separate guest BSS-to-VLAN bridges over the single tagged
  uplink on this model. HeliOS can independently support standards-based
  RADIUS dynamic assignment on other qualified APs.
  Hardware forwarding tests remain deferred to a maintenance window.

## Upstream switch and failed MAC classification experiment

Owner-reported switch: XikeStor SKS8300-8T, hardware V1.0, firmware
V1.04.B11 Release. Serial console uses 115200 baud, 8N1, no flow control,
CRLF. Port 2 connects to HeliOS and carries tagged VLANs 10, 20, 30, 40,
50 and 99. Port 3 connects to the AX88U at 1 Gbps, Hybrid mode, PVID 30,
VLAN 30 untagged and VLAN 50 tagged. The owner successfully added VLAN 50
with `port hybrid tagged vlan 50`. The corresponding AP Ethernet
interface is not yet independently identified.

Switch-only MAC VLAN classification of a phone on Family moved ingress
traffic to VLAN 50; the phone obtained 10.50.0.100 and HeliOS captured
ARP requests and replies. It repeatedly requested the gateway MAC and
could not connect. Tagged return forwarding to the station apparently failed.
The temporary MAC-VLAN entry was removed. Do not use switch-only MAC
classification as an isolation boundary or make multiple security-sensitive
VLANs untagged on the AP uplink.

## Updated ARM64 binary and uplink proof (2026-12-06)

The owner cross-compiled the current static AArch64 musl binary and verified
its SHA-256 checksum. Installed alongside the previous agent as
`/jffs/addons/aethon/aethon-test`, it successfully completed self-test
on the RT-AX88U running Merlin 388.13. Topology inventory is complete and
no VLAN interfaces exist. Both main radios and wl0.1 are active; the other
guest slots are disabled. The owner ran the read-only uplink proof against
10.30.0.1 and obtained br0 / eth0 via route-neighbor-bridge-fdb. eth5 also
has carrier, so carrier alone would not have distinguished the uplink.
This is AP-side evidence; corroborate with switch port 3's forwarding
table/physical topology before the trial. No forwarding configuration
was changed. Tagged guest forwarding remains unqualified on hardware.

First owner-local ExampleIoT trial: phone could not remain connected and
subsequently did not see the SSID. After the trial/recovery, owner reported
wl0.1 back in br0, BSS up, NVRAM bss_enabled=1, runtime and NVRAM closed=1,
hostapd ENABLED with ExampleIoT present and one associated station, no kernel
VLANs, and only the lock file in the trial directory (no pending journal).
ExampleIoT is a hidden SSID. The trial's initial command output and packet
captures were not supplied, so neither successful staging nor tagged
forwarding is established by these observations.

### YazFi conflict during physical qualification

The phone completed WPA authentication on wl0.1 but no DHCP traffic was
observed for the guest station on HeliOS; only an LLC control frame arrived
on VLAN 30. The phone subsequently rejoined Family and received a lease.
Owner found YazFi OSR v4.4.12 configured on wl0.1 (a private /24, a local
address and a filtered DNS override). Even after wl01_ENABLED=false and
YazFi runnow, the stale local address, connected route, NAT/filter rules
and generated DHCP block remained. The owner backed up the generated
.dnsmasq file, removed only the wl0.1 block, deleted its old address and
six exact firewall rules, and confirmed no remaining wl0.1 IPv4 address
or iptables rules, no running dnsmasq and wl0.1 still in br0. No new
VLAN trial is established yet; baseline DHCP must be verified first.
Future trials must reject active conflicting guest add-on configuration
and stale runtime state, rather than rely solely on the configured flag.

Further baseline capture after the above cleanup: Entware tcpdump on
wl0.1 showed DHCP Discover from two authorized test clients, including
a Linux laptop. No matching DHCP packets appeared on eth0. The default
ebtables filter and nat tables were empty, but the broute BROUTING chain
contained three rules matching ARP, IPv6 and IPv4 ingress on wl0.1 with
DROP (broute semantics divert frames from bridging to routing). The owner
removed the three exact rules and confirmed BROUTING was empty. The
bridge-nf-call-iptables sysctl was absent. Baseline connectivity after
removal remains to be confirmed. Preflight must inspect all three
ebtables tables, not just filter, and reject conflicting rules.

Owner subsequently confirmed baseline ExampleIoT connectivity worked after
removing the three stale BROUTING rules. This establishes the old broute
configuration as a practical blocker; repeat the VLAN trial only with
all guest test clients disconnected at staging and all conflicting
configuration absent.

## Physical VLAN 50 forwarding success (2026-12-06)

ExampleIoT had an active unrelated IoT client, so the owner created a
dedicated WPA2 test SSID on wl1.1 (5 GHz), enabled runtime AP isolation,
confirmed empty associations, YazFi disabled, no matching iptables rules,
empty BROUTING chain and no guest IPv4 address. The local policy authorized
wl1.1 -> VLAN 50 via independently proven eth0. The 300-second trial
successfully staged. Kernel readback showed a dedicated bridge with wl1.1
and a VLAN 50 subinterface of eth0; br0 retained eth0, main radios and
wl0.1. Both bridges had the same bridge MAC; local management exposure
still needs testing. HeliOS strict capture showed the test laptop's
DHCP request/reply exchange, address 10.50.0.100, ARP request/reply in
both directions, IPv6 router solicitation/advertisement, and neighbor
solicitation/advertisement including a global IPv6 address. Bidirectional
tagged forwarding is demonstrated on original RT-AX88U Merlin 388.13.
End-to-end ping, cross-VLAN isolation, AP-local service isolation, rollback
and persistence still require independent verification. Remote writes
remain disabled.

Owner independently confirmed the laptop had IPv4 10.50.0.100 and could
ping 10.50.0.1 during the trial. This establishes end-to-end IPv4 gateway
reachability in addition to the DHCP/ARP/IPv6 captures.

Hardware automatic rollback did not complete by the journaled deadline.
The owner's BusyBox ps/grep did not show a watchdog (argument truncation
means that is not definitive proof of process death). Manual recover-ssid
succeeded: wl1.1 returned to br0, VLAN interface and temporary bridge were
removed, and the journal was cleared. Root cause of automatic recovery
failure is unknown. Do not qualify unattended writes until the new
diagnostic watchdog and automatic rollback pass on hardware.

The intended eventual mapping is ExampleIoT -> IoT VLAN 40; VLAN 50 Strict
was only the qualification target because switch port 3 already allowed
it tagged. The owner reports an IoT DNS profile override to Strict Quad9
rather than the default HeliOS filtered profile. Site-specific access
flags and DNS profile remain controller-owned.

Updated aethon-test2 hardware watchdog qualification: wl1.1 -> VLAN 50
was staged for 60 seconds with no guest clients. The owner polled
trial-status every five seconds. PID 6568 remained alive, the countdown
reached one second, and at the journaled deadline (uptime 563458)
status changed to pending=false, watchdog phase=recovered, error=null.
This demonstrates automatic recovery with the management SSH session
open. Independent topology readback after expiry and repetition with
the initiating SSH session closed are the next qualification checks.

Owner independently verified restored br0 membership (wl1.1 included)
and no VLAN links after the 60-second test. A second 60-second
trial was started with `&& exit` to close the initiating SSH session.
After reconnecting, trial-status reported pending=false, phase=recovered,
error=null at deadline uptime 563582. Automatic recovery survives
management logout on this physical firmware. Remote writes and persistent
reconciliation remain disabled pending isolation and restart qualification.

Physical VLAN 40 qualification: owner staged dedicated wl1.1 test SSID
using aethon-test3, approved IoT VLAN 40 and confirmed receipt of
10.40.0.100 and successful ping to 10.40.0.1. Owner also reported
ping and connection attempts to the Family/AP 10.30 address failed.
This establishes IoT DHCP and gateway reachability and basic routed
isolation for the observed destination; it does not by itself establish
all L2, IPv6, AP-local or spoofed-source isolation. VLAN 40 automatic
rollback and final kernel topology still to be independently verified.

VLAN 40 watchdog completed the 300-second physical trial: status showed
38 seconds remaining and watchdogRunning=true, then pending=false,
phase=recovered, error=null at uptime 564145 (one second after deadline).
IoT forwarding and automatic recovery have now both been observed.

Owner stopped further qualification when family returned home and requested
a temporary manual production mapping. Owner brought down test BSS wl1.1
(runtime only), checked wl0.1 had no IPv4 address, matching iptables rules
or BROUTING rules and had isolation enabled, then created br40 and eth0.40,
moved ExampleIoT wl0.1 into br40 and restarted just its BSS. Kernel readback
confirmed br40 contains eth0.40 and wl0.1, eth0.40 is VLAN 40 on eth0, and
br0 retains eth0 and both main radio interfaces. This is deliberately
manual, not an Aethon-owned persistent transaction. It has no automatic
rollback and can be lost on firmware restart/reboot; do not assume it is
fail-closed after those events. Test slot remains configured in NVRAM
but was brought down in runtime. Verify IoT client DHCP and BSS states.
