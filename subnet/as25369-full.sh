#!/usr/bin/env bash
# as25369-full.sh — ban ALL of Hydra Communications (AS25369) on EVERY
# port, for every service on this host.
#
# Operator decision (2026-11-05): the 18081 service is included in the
# ban, not just shadowsocks. Two hosts inside AS25369 (31.14.254.2 and
# 69.5.169.157) held live sessions on 18081; those are cut as well.
#
# Implementation notes:
#
#   * A dedicated ipset (ss_as25369) keeps this AS separately
#     administrable -- you can lift it without touching the rotating
#     subnet blacklist or the permanent per-IP list.
#   * The DROP rule is intentionally NOT port-scoped, so it covers 50000,
#     18081 and anything else listening.
#   * Rule placement: after the whitelist ACCEPTs and after
#     ss_perm_black, before ss_subnet_black and fail2ban. Whitelisted
#     clients therefore always win, even in the improbable case that one
#     of them sits inside AS25369.
#
# Persistence: this script is idempotent and is wired into the same
# systemd timer as the other maintainers, so the set and the rules are
# rebuilt on every tick and survive reboot. The prefix list is cached in
# /etc/shadowsocks-libev/as25369-prefixes.txt and refreshed from RIPE
# whenever the network allows.
set -euo pipefail

SET_AS=ss_as25369
PORT="${PORT:-50000}"
CACHE=/etc/shadowsocks-libev/as25369-prefixes.txt
MAXAGE_DAYS=7

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

# ---- 1. keep the prefix list fresh, but never fail closed ------------
need_refresh=1
if [ -s "$CACHE" ]; then
    age=$(( ( $(date +%s) - $(stat -c %Y "$CACHE") ) / 86400 ))
    [ "$age" -lt "$MAXAGE_DAYS" ] && need_refresh=0
fi

if [ "$need_refresh" -eq 1 ] && command -v curl >/dev/null 2>&1; then
    tmp=$(mktemp)
    if curl -sf --max-time 25 \
        "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS25369" \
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

# ---- 2. build the set ------------------------------------------------
# No timeout: this is an operator decision, not a transient detection.
ipset create "$SET_AS" hash:net family inet hashsize 4096 maxelem 65536 -exist

applied=0
# Sync: add every listed prefix, drop prefixes that are no longer announced.
for net in $(ipset list "$SET_AS" 2>/dev/null | awk '/^Members:/{m=1;next} m&&NF{print $1}'); do
    grep -qxF "$net" "$CACHE" || ipset del "$SET_AS" "$net" 2>/dev/null || true
done
while read -r net; do
    [ -n "$net" ] || continue
    ipset add "$SET_AS" "$net" -exist 2>/dev/null && applied=$((applied + 1))
done <"$CACHE"

# ---- 3. all-port DROP rules ------------------------------------------
# Order in INPUT must end up:  whitelist ACCEPT -> ss_perm_black ->
# ss_as25369 (this) -> ss_subnet_black -> f2b. The whitelist is checked
# first so a whitelisted client is never dropped even if its address
# (improbably) falls inside the AS.
#
# No -p/--dport here on purpose: this ban covers every service on the
# host (50000, 18081, ...), per the operator decision.
#
# Because the ban is all-port, the whitelist exemption must be all-port
# too. A whitelisted address gets an unconditional ACCEPT at the very
# top, ahead of every DROP, so it can never be caught by this rule on
# any service.
iptables -C INPUT -m set --match-set ss_subnet_white src -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -m set --match-set ss_subnet_white src -j ACCEPT
for proto in tcp udp; do
    iptables -C INPUT -p "$proto" --dport "$PORT" -m set --match-set ss_subnet_white src -j ACCEPT 2>/dev/null || \
        iptables -I INPUT 1 -p "$proto" --dport "$PORT" -m set --match-set ss_subnet_white src -j ACCEPT
done
# One protocol-agnostic DROP is enough; -C guards against duplicates.
iptables -C INPUT -m set --match-set "$SET_AS" src -j DROP 2>/dev/null || \
    iptables -I INPUT 4 -m set --match-set "$SET_AS" src -j DROP

# ---- 4. cut live sessions from this AS -------------------------------
# Every port, matching the rule above: shadowsocks and the 18081 service
# both lose their sessions to AS25369 peers immediately.
killed=0
conns=$(ss -tn state established 2>/dev/null | tail -n +2 | awk '{print $4}' | sed 's/:.*//' | sort -u)
for ip in $conns; do
    if ipset test "$SET_AS" "$ip" 2>/dev/null; then
        ss -K dst "$ip" >/dev/null 2>&1 || true
        killed=$((killed + 1))
    fi
done

count=$(ipset list "$SET_AS" 2>/dev/null | awk '/Number of entries/{print $NF}')
echo "$(date '+%F %T') [as25369] prefixes applied: $applied, set entries: ${count:-0}, sessions cut: $killed"
echo "note: all ports -- includes both $PORT and 18081."