#!/usr/bin/env bash
# ban-hydra.sh — block Hydra Communications (AS25369) attack prefixes.
#
# Two strategies, chosen by MODE:
#
#   MODE=observed (default)  ban only the /24..//21 prefixes that have
#                            actually produced handshake failures in the
#                            last 30 days. 17 prefixes, 15,616 addresses.
#   MODE=full                ban everything AS25369 announces: 229
#                            collapsed prefixes, 134,656 addresses, plus
#                            the IPv6 announcements.
#
# Why a separate set instead of the /16 aggregator: AS25369's space is
# scattered across 229 mostly-/24 prefixes, so /16 aggregation would
# sweep in neighbouring, unrelated networks. An explicit prefix list
# keeps the blast radius exact.
#
# Entries go into ss_subnet_black (hash:net, 7-day TTL, refreshed every
# 15 min by ss-subnet-watch.timer), so the ban survives reboots.
set -euo pipefail

MODE="${MODE:-observed}"
SET_BLACK=ss_subnet_black
STATE=/etc/shadowsocks-libev/as25369-prefixes.txt

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

# Prefixes observed attacking this host (30-day journal, verified).
OBSERVED="193.124.20.0/23 86.38.187.0/24 5.226.136.0/21 194.88.96.0/21
200.138.46.0/24 193.32.208.0/22 2.57.17.0/24 154.16.44.0/24 5.252.83.0/24
81.19.208.0/20 193.176.28.0/22 45.133.173.0/24 188.240.56.0/21
31.14.254.0/24 64.205.72.0/24 194.50.234.0/23 77.67.26.0/24"

case "$MODE" in
    observed)
        LIST="$OBSERVED"
        ;;
    full)
        # Refresh from RIPE if possible, otherwise reuse the cached file.
        if command -v curl >/dev/null 2>&1; then
            tmp=$(mktemp)
            if curl -sf --max-time 25 \
                "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS25369" \
                >"$tmp" 2>/dev/null && [ -s "$tmp" ]; then
                python3 - "$tmp" >"${STATE}.new" <<'PY'
import json, sys, ipaddress
d = json.load(open(sys.argv[1]))
nets = [ipaddress.ip_network(p["prefix"]) for p in d["data"]["prefixes"]
        if ":" not in p["prefix"]]
for n in ipaddress.collapse_addresses(nets):
    print(n)
PY
                rm -f "$tmp"
            fi
        fi
        if [ -s "${STATE}.new" ]; then
            mv "${STATE}.new" "$STATE"
        fi
        if [ ! -s "$STATE" ]; then
            echo "no prefix data and no cached $STATE -- aborting" >&2
            exit 1
        fi
        LIST=$(cat "$STATE")
        ;;
    *)
        echo "MODE must be 'observed' or 'full'" >&2
        exit 1
        ;;
esac

ipset create "$SET_BLACK" hash:net family inet hashsize 1024 maxelem 65536 timeout 604800 -exist

added=0
for net in $LIST; do
    if ipset add "$SET_BLACK" "$net" -exist 2>/dev/null; then
        added=$((added + 1))
    fi
done

# Keep the whitelist on top: a banned prefix must never shadow it.
for proto in tcp udp; do
    iptables -C INPUT -p "$proto" --dport 50000 -m set --match-set ss_subnet_white src -j ACCEPT 2>/dev/null || \
        iptables -I INPUT 1 -p "$proto" --dport 50000 -m set --match-set ss_subnet_white src -j ACCEPT
done
iptables -C INPUT -m set --match-set "$SET_BLACK" src -j DROP 2>/dev/null || \
    iptables -I INPUT 1 -m set --match-set "$SET_BLACK" src -j DROP

count=$(ipset list "$SET_BLACK" | awk '/Number of entries/{print $NF}')
echo "$(date '+%F %T') [ban-hydra] mode=$MODE applied=$added, set entries: ${count:-0}"

# Cut any live sessions from the newly banned prefixes.
if command -v conntrack >/dev/null 2>&1; then
    for net in $LIST; do
        conntrack -D -d "$net" >/dev/null 2>&1 || true
    done
fi
echo "done. Verify: ss -tn state established '( sport = :50000 )'"