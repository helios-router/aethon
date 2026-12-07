#!/bin/sh
# Aethon compatibility profile. Read-only, no upload, no configuration changes.
# Use fixed executable search paths rather than router-specific shell aliases.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL

tool_path() {
    for directory in /usr/sbin /usr/bin /sbin /bin; do
        if [ -x "$directory/$1" ]; then
            printf '%s\n' "$directory/$1"
            return 0
        fi
    done
    return 1
}

# BusyBox builds vary; apply a deadline when the utility is available.
run_read() {
    if timeout_path=$(tool_path timeout); then
        "$timeout_path" 10 "$@"
    else
        "$@"
    fi
}

section() {
    printf '\n[%s]\n' "$1"
}

printf '%s\n' 'AETHON_ROUTER_PROFILE_V1'
section platform
printf 'kernel=%s\n' "$(uname -r)"
printf 'architecture=%s\n' "$(uname -m)"
if [ -r /proc/device-tree/model ]; then
    printf 'deviceTreeModel='
    tr -d '\000' </proc/device-tree/model
    printf '\n'
fi
for release in /etc/os-release /etc/openwrt_release; do
    if [ -r "$release" ]; then
        grep -E '^(ID|NAME|VERSION_ID|DISTRIB_ID|DISTRIB_RELEASE|DISTRIB_REVISION|DISTRIB_TARGET|DISTRIB_ARCH)=' "$release" 2>/dev/null
    fi
done
for board_file in /tmp/sysinfo/board_name /tmp/sysinfo/model; do
    if [ -r "$board_file" ]; then
        printf '%s=' "${board_file##*/}"
        cat "$board_file"
    fi
done
if nvram=$(tool_path nvram); then
    # Deliberate allowlist: never read a full NVRAM dump or credential fields.
    for key in productid odmpid model hardware_version boardtype boardrev firmver buildno extendno sw_mode wl_ifnames lan_ifname lan_ifnames wan_ifname; do
        if value=$(run_read "$nvram" get "$key" 2>/dev/null) && [ -n "$value" ]; then
            printf 'nvram.%s=%s\n' "$key" "$value"
        fi
    done
fi
section binary_abi
# ELF header class, byte order and machine are enough to select an initial ABI.
# Print only the first 64 bytes of a firmware executable, not its contents.
if od_path=$(tool_path od); then
    for binary in /bin/busybox /bin/sh; do
        if [ -r "$binary" ]; then
            printf '%s ELF header: ' "$binary"
            "$od_path" -An -tx1 -N 64 "$binary" 2>/dev/null | tr '\n' ' '
            printf '\n'
            break
        fi
    done
fi
if readelf=$(tool_path readelf); then
    "$readelf" -h /bin/sh 2>/dev/null | grep -E 'Class:|Data:|Machine:|Flags:'
    "$readelf" -l /bin/sh 2>/dev/null | grep -F 'Requesting program interpreter'
fi

section tools
for name in nvram wl iw hostapd hostapd_cli wpad eapd nas ip bridge brctl vlanctl vconfig ebtables ethswctl tc fcctl nft iptables timeout sha256sum; do
    if path=$(tool_path "$name"); then
        printf '%s=%s\n' "$name" "$path"
    else
        printf '%s=unavailable\n' "$name"
    fi
done

section interfaces
# sysfs provides topology without printing MAC addresses or IP addresses.
for path in /sys/class/net/*; do
    [ -d "$path" ] || continue
    interface=${path##*/}
    master=none
    if [ -L "$path/master" ]; then
        master_path=$(readlink "$path/master" 2>/dev/null)
        master=${master_path##*/}
    fi
    carrier=$(cat "$path/carrier" 2>/dev/null) || carrier=unknown
    case "$carrier" in 0|1) ;; *) carrier=unknown ;; esac
    kind=link
    [ ! -d "$path/bridge" ] || kind=bridge
    [ ! -d "$path/wireless" ] || kind=wireless
    [ ! -L "$path/phy80211" ] || kind=wireless
    printf 'interface=%s master=%s carrier=%s kind=%s\n' "$interface" "$master" "$carrier" "$kind"
done
section bridges
for path in /sys/class/net/*/bridge; do
    [ -d "$path" ] || continue
    bridge_dir=${path%/bridge}
    printf 'bridge=%s members=' "${bridge_dir##*/}"
    for member in "$bridge_dir"/brif/*; do
        [ -e "$member" ] || continue
        printf '%s ' "${member##*/}"
    done
    printf '\n'
done
section linux_vlans
if [ -r /proc/net/vlan/config ]; then
    cat /proc/net/vlan/config
else
    printf '%s\n' unavailable
fi

section wireless_modes
if iw=$(tool_path iw); then
    # Only PHY identifiers and advertised modes; no station or SSID data.
    run_read "$iw" list 2>/dev/null | awk '
        /^Wiphy / { print; modes=0 }
        /Supported interface modes:/ { print; modes=1; next }
        modes && /^[[:space:]]*\*/ { print; next }
        modes { modes=0 }
    '
else
    printf '%s\n' unavailable
fi
section broadcom_wl
if wl=$(tool_path wl); then
    run_read "$wl" cmds 2>/dev/null | tr ' \t' '\n' |
        grep -E '^(assoclist|sta_info|ap_isolate|authe_sta_list|autho_sta_list|deauthenticate|deauthorize|bss|bssmax|vlan|.*vlan.*|.*radius.*|.*psk.*)$' |
        sort -u
else
    printf '%s\n' unavailable
fi
section authenticator
if hostapd=$(tool_path hostapd); then
    run_read "$hostapd" -v 2>&1 | grep -E '^hostapd v'
    if strings_path=$(tool_path strings); then
        printf '%s\n' 'compiled key indicators (not proof of capability):'
        "$strings_path" "$hostapd" 2>/dev/null |
            grep -xE 'dynamic_vlan|vlan_file|vlan_tagged_interface|wpa_psk_file|vlanid|per_sta_vif|nl80211' |
            sort -u
    fi
else
    printf '%s\n' unavailable
fi
if pidof_path=$(tool_path pidof); then
    for name in hostapd wpad eapd nas; do
        if "$pidof_path" "$name" >/dev/null 2>&1; then
            printf '%s=running\n' "$name"
        fi
    done
fi
if [ -d /var/run/hostapd ]; then
    for control in /var/run/hostapd/*; do
        [ -S "$control" ] || continue
        printf 'hostapd.control=%s\n' "${control##*/}"
    done
fi

# Only fixed nonsecret settings from common firmware-generated config paths.
for config in /tmp/wl[0-9]_hapd.conf /var/run/hostapd-phy*.conf; do
    [ -r "$config" ] || continue
    printf 'hostapd.config=%s\n' "${config##*/}"
    grep -E '^(driver|interface|bss|wpa_key_mgmt|dynamic_vlan|per_sta_vif)=' "$config" 2>/dev/null
done

section addons
# Presence only: do not print hook contents, scripts, or addon configuration.
for path in /jffs/scripts/services-start /jffs/scripts/service-event-end /jffs/scripts/YazFi /jffs/addons/YazFi /jffs/addons/mervlan /jffs/addons/aethon; do
    if [ -e "$path" ]; then
        printf '%s=present\n' "$path"
    fi
done
printf '\n%s\n' 'END_AETHON_ROUTER_PROFILE_V1'
