#!/usr/bin/env bash
# as42969-full.sh — block Alpha Strike Labs (AS42969) from the
# shadowsocks/18081 ports.
#
# Why this layer exists: Alpha Strike Labs is a threat-intelligence /
# internet-wide scanning company (like Censys/Shodan). Their probes are
# benign research traffic, but they hit this host's service ports
# repeatedly (observed 2026-11-22 and 2026-12-13: pairs of IPs from
# 194.187.179.0/24, e.g. .35/.132 and .63/.101). Banning the whole AS
# stops the recurring scanner chatter at the kernel level instead of
# letting each new probe IP through to the logs.
#
# Scope decision (lesson from the 2026-11-14 tailscale incident):
# rules here are PORT-SCOPED to the service ports (tcp 50000/18081,
# udp 50000). An all-port inbound DROP would silently break any
# OUTBOUND session this host happens to open toward AS42969 space
# (reply packets are inbound from these very addresses). The scanners
# only ever touch the service ports, so scoping costs nothing.
#
# Profile: 3 announced /24s / 768 addresses (158.94.187, 158.94.218,
# 194.187.179). Verified 2026-12-13: no overlap with whitelist or any
# current peer.
set -euo pipefail

ASN=42969
SET_AS=ss_as42969
CACHE=/etc/shadowsocks-libev/as42969-prefixes.txt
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
# AS42969 announces only 3 /24s -- a minimum of 1 still rejects an
# HTML error page (which yields 0 networks) without rejecting valid
# data. The earlier threshold of 10 was copied from the 31-prefix
# AS393406 script and wrongly rejected this AS's real payload on
# 2026-12-13 (first install attempt).
if len(collapsed) < 1:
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
    echo "no usable prefix list at $CACHE -- aborting (fetch failed or payload implausible)" >&2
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
echo "$(date '+%F %T') [as42969] prefixes applied: $applied, set entries: ${count:-0}, sessions cut: $cut"
echo "note: AS${ASN} (Alpha Strike) blocked on tcp[$SERVICE_PORTS_TCP] udp[$SERVICE_PORTS_UDP] only."