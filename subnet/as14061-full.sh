#!/usr/bin/env bash
# as14061-full.sh — ban ALL of DigitalOcean (AS14061) on every port.
#
# Scale warning: AS14061 announces 876 IPv4 prefixes collapsing to 171
# networks / 3,159,040 addresses -- roughly 23x the address space of
# AS25369. Many legitimate sites and services live here, so this ban is
# deliberately separate from the rotating-subnet blacklist and can be
# lifted on its own (ipset destroy ss_as14061).
#
# Verified before enabling (2026-11-05):
#   * no overlap with the whitelist (116.237.9.0/24, 111.46.9.44,
#     61.171.243.177)
#   * none of the currently connected peers fall inside the AS
#   * the only attackers observed in 30 days cover 8 prefixes / 12 IPs;
#     the remaining 163 prefixes are blocked pre-emptively because the
#     operator asked for the whole AS.
#
# Implementation mirrors as25369-full.sh:
#   * dedicated ipset (ss_as14061), no timeout -- operator decision
#   * all-port DROP placed after the whitelist, before the other layers
#   * prefix list cached in /etc/shadowsocks-libev/as14061-prefixes.txt,
#     refreshed from RIPE when older than MAXAGE_DAYS
#   * idempotent, wired into ss-subnet-watch.timer, survives reboot
set -euo pipefail

SET_AS=ss_as14061
CACHE=/etc/shadowsocks-libev/as14061-prefixes.txt
MAXAGE_DAYS=7
ASN=14061

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

# ---- 1. refresh the prefix list, never fail closed -------------------
need_refresh=1
if [ -s "$CACHE" ]; then
    age=$(( ( $(date +%s) - $(stat -c %Y "$CACHE") ) / 86400 ))
    [ "$age" -lt "$MAXAGE_DAYS" ] && need_refresh=0
fi

if [ "$need_refresh" -eq 1 ] && command -v curl >/dev/null 2>&1; then
    tmp=$(mktemp)
    if curl -sf --max-time 30 \
        "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${ASN}" \
        >"$tmp" 2>/dev/null && [ -s "$tmp" ]; then
        if python3 - "$tmp" >"${CACHE}.new" 2>/dev/null <<'PY'
import json, sys, ipaddress
d = json.load(open(sys.argv[1]))
raw = [p["prefix"] if isinstance(p, dict) else p for p in d["data"]["prefixes"]]
nets = [ipaddress.ip_network(x) for x in raw if ":" not in x]
for n in ipaddress.collapse_addresses(nets):
    print(n)
PY
        then
            [ -s "${CACHE}.new" ] && mv "${CACHE}.new" "$CACHE"
        fi
    fi
    rm -f "$tmp" "${CACHE}.new"
fi

if [ ! -s "$CACHE" ]; then
    echo "no cached prefix list at $CACHE -- aborting (network down?)" >&2
    exit 1
fi

# ---- 2. build the set -----------------------------------------------
# hashsize sized for ~171 entries with headroom.
ipset create "$SET_AS" hash:net family inet hashsize 4096 maxelem 65536 -exist

applied=0
# Drop prefixes no longer announced, then add every listed one.
for net in $(ipset list "$SET_AS" 2>/dev/null | awk '/^Members:/{m=1;next} m&&NF{print $1}'); do
    grep -qxF "$net" "$CACHE" || ipset del "$SET_AS" "$net" 2>/dev/null || true
done
while read -r net; do
    [ -n "$net" ] || continue
    ipset add "$SET_AS" "$net" -exist 2>/dev/null && applied=$((applied + 1))
done <"$CACHE"

# ---- 3. rules --------------------------------------------------------
# Whitelist is all-port and first, so a whitelisted address is never
# caught by this ban on any service.
iptables -C INPUT -m set --match-set ss_subnet_white src -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -m set --match-set ss_subnet_white src -j ACCEPT
iptables -C INPUT -m set --match-set "$SET_AS" src -j DROP 2>/dev/null || \
    iptables -I INPUT 4 -m set --match-set "$SET_AS" src -j DROP

# ---- 4. cut live sessions from this AS ------------------------------
killed=0
conns=$(ss -tn state established 2>/dev/null | tail -n +2 | awk '{print $4}' | sed 's/:.*//' | sort -u)
for ip in $conns; do
    if ipset test "$SET_AS" "$ip" 2>/dev/null; then
        ss -K dst "$ip" >/dev/null 2>&1 || true
        killed=$((killed + 1))
    fi
done

count=$(ipset list "$SET_AS" 2>/dev/null | awk '/Number of entries/{print $NF}')
echo "$(date '+%F %T') [as14061] prefixes applied: $applied, set entries: ${count:-0}, sessions cut: $killed"
echo "note: DigitalOcean (AS14061) blocked on ALL ports."