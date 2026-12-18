#!/usr/bin/env bash
# as393406-full.sh — block DigitalOcean's overseas AS (AS393406) from the
# shadowsocks/18081 ports.
#
# Why this layer exists: AS14061 (already blocked) is only DO's main ASN.
# DO announces its UAE and other international allocations under AS393406,
# which slipped past the AS layer entirely: 151.245.151.24 (banned
# 2026-11-11) and 151.245.151.21 (banned 2026-11-18) are both
# 151.245.151.0/24 in AS393406 -- a rotating source inside one /24 that
# f2b kept catching one IP at a time.
#
# Scope decision (lesson from the 2026-11-14 tailscale incident):
# rules here are PORT-SCOPED to the service ports (tcp 50000/18081,
# udp 50000). An all-port inbound DROP would silently break any
# OUTBOUND session this host happens to open toward AS393406 space
# (reply packets are inbound from these very addresses). Tailscale DERP
# nodes live on assorted clouds; we will not gamble on that again. The
# attackers here only ever touch the service ports, so scoping costs
# nothing.
#
# Profile: AS393406 = 31 collapsed /24s / 8,192 addresses. Verified
# 2026-11-18: no overlap with the whitelist (116.237.9.0/24,
# 111.46.9.44, 61.171.243.177) or any current peer.
set -euo pipefail

ASN=393406
SET_AS=ss_as393406
CACHE=/etc/shadowsocks-libev/as393406-prefixes.txt
MAXAGE_DAYS=7
SERVICE_PORTS_TCP="${SERVICE_PORTS_TCP:-50000 18081}"
SERVICE_PORTS_UDP="${SERVICE_PORTS_UDP:-50000}"
SELF_IPS="111.46.9.44 61.171.243.177 116.237.9.43"

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

# ---- 1. refresh the prefix list (validated, never fail closed) --------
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
collapsed = list(ipaddress.collapse_addresses(nets))
# AS393406 is a stable small ASN (~31 /24s). A plausible minimum guards
# against an error response being accepted as data.
if len(collapsed) < 10:
    sys.exit(1)
for n in collapsed:
    print(n)
PY
        then
            [ -s "${CACHE}.new" ] && mv "${CACHE}.new" "$CACHE"
        else
            echo "RIPE payload implausible; keeping existing cache" >&2
        fi
    fi
    rm -f "$tmp" "${CACHE}.new"
fi

if [ ! -s "$CACHE" ]; then
    echo "no cached prefix list at $CACHE -- aborting (network down?)" >&2
    exit 1
fi

# ---- 2. self guard: refuse a list that would block our own clients ----
for ip in $SELF_IPS; do
    if python3 - "$CACHE" "$ip" <<'PY'
import ipaddress, sys
nets = [ipaddress.ip_network(l.strip()) for l in open(sys.argv[1]) if l.strip()]
a = ipaddress.ip_address(sys.argv[2])
sys.exit(0 if any(a in n for n in nets) else 1)
PY
    then
        echo "ABORT: operator address $ip is inside AS${ASN} -- not applying" >&2
        exit 1
    fi
done

# ---- 3. populate the set -----------------------------------------------
ipset create "$SET_AS" hash:net family inet hashsize 512 maxelem 4096 -exist

applied=0
for net in $(ipset list "$SET_AS" 2>/dev/null | awk '/^Members:/{m=1;next} m&&NF{print $1}'); do
    grep -qxF "$net" "$CACHE" || ipset del "$SET_AS" "$net" 2>/dev/null || true
done
while read -r net; do
    [ -n "$net" ] || continue
    ipset add "$SET_AS" "$net" -exist 2>/dev/null && applied=$((applied + 1))
done <"$CACHE"

# ---- 4. port-scoped rules ------------------------------------------------
# Whitelist first, always.
iptables -C INPUT -m set --match-set ss_subnet_white src -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -m set --match-set ss_subnet_white src -j ACCEPT

for p in $SERVICE_PORTS_TCP; do
    iptables -C INPUT -p tcp --dport "$p" -m set --match-set "$SET_AS" src -j DROP 2>/dev/null || \
        iptables -I INPUT 5 -p tcp --dport "$p" -m set --match-set "$SET_AS" src -j DROP
done
for p in $SERVICE_PORTS_UDP; do
    iptables -C INPUT -p udp --dport "$p" -m set --match-set "$SET_AS" src -j DROP 2>/dev/null || \
        iptables -I INPUT 5 -p udp --dport "$p" -m set --match-set "$SET_AS" src -j DROP
done

# ---- 5. cut inbound service sessions only (direction-aware) --------------
cut=0
for p in $SERVICE_PORTS_TCP; do
    while read -r ip; do
        [ -n "$ip" ] || continue
        if ipset test "$SET_AS" "$ip" 2>/dev/null; then
            ss -K dst "$ip" sport = ":$p" >/dev/null 2>&1 || true
            cut=$((cut + 1))
            echo "cut inbound session $ip (local port $p)"
        fi
    done < <(ss -tn state established "( sport = :$p )" 2>/dev/null \
             | tail -n +2 | awk '{print $4}' | sed 's/:.*//' | sort -u)
done

count=$(ipset list "$SET_AS" 2>/dev/null | awk '/Number of entries/{print $NF}')
echo "$(date '+%F %T') [as393406] prefixes applied: $applied, set entries: ${count:-0}, sessions cut: $cut"
echo "note: AS${ASN} (DO overseas) blocked on tcp[$SERVICE_PORTS_TCP] udp[$SERVICE_PORTS_UDP] only."