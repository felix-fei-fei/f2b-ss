#!/usr/bin/env bash
# slow-brute-watch.sh — catch SLOW brute-forcers that escape the burst
# window of fail2ban.
#
# The failure mode it addresses: an attacker spreads attempts across time
# (e.g. 85.217.149.35, Modat France: 1 failure per hour, 9 in 12h).
# fail2ban counts failures inside a 10-minute window (findtime), so a
# patient attacker never accumulates 2 inside any window and is invisible
# to it -- observed live on 2026-12-17/18.
#
# This layer counts CUMULATIVELY instead: >= MIN_FAILS failures inside a
# WEEK of journal, regardless of spacing. 85.217.149.35's 9 failures
# would be caught on its 5th. Ordinary clients virtually never typo 5
# passwords in 7 days, so false-positive risk is negligible -- and
# whitelisted devices are skipped explicitly.
#
# Design notes:
#   * /32 granularity: one entry per attacking IP, no aggregation (the
#     /16 aggregation in ss-subnet-watch.sh is for rotating scanner
#     networks; this layer is for individual patient attackers).
#   * Entries go into ss_subnet_black with a 7-day TTL, same as the
#     dynamic subnet layer: they refresh while the attacker keeps
#     failing and expire after a week of silence. (ss-subnet-watch.sh
#     only ever ADDS to the set, so these coexist safely.)
#   * Session cutting is direction-aware and port-scoped (sport =
#     :50000), per the 2026-11-14 tailscale incident: only inbound
#     service sockets are selected, never outbound reply traffic.
set -euo pipefail

SET_BLACK=ss_subnet_black
PORT=50000
LOOKBACK="${LOOKBACK:-7d}"
MIN_FAILS="${MIN_FAILS:-5}"
WHITELIST_SET=ss_subnet_white
JOURNAL_UNIT=shadowsocks-libev.service

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

# Create the set ourselves: after a reboot every ipset is gone, and this
# layer runs BEFORE ss-subnet-watch.sh (which also creates it). Without
# this line the first post-reboot tick died silently at the final
# `count=$(ipset list ...)` (pipefail + set -e), and systemd then
# starved ss-subnet-watch -- deadlocking every tick and leaving the
# static /16s unrestored. Observed 2026-12-19..21 after the reboot.
ipset create "$SET_BLACK" hash:net family inet hashsize 1024 maxelem 65536 timeout 604800 -exist

# ---- 1. cumulative count over the window -------------------------------
hits=$(journalctl -u "$JOURNAL_UNIT" --since "-$LOOKBACK" --no-pager 2>/dev/null | \
python3 -c '
import re, sys, ipaddress
min_fails = int(sys.argv[1])
pat = re.compile(r"failed to handshake with ([0-9a-fA-F:.]+):")
per = {}
for line in sys.stdin:
    m = pat.search(line)
    if not m:
        continue
    try:
        ip = ipaddress.ip_address(m.group(1))
    except ValueError:
        continue
    if ip.version != 4 or ip.is_private or ip.is_loopback \
            or ip.is_link_local or ip.is_reserved or ip.is_multicast:
        continue          # never ban LAN/reserved space
    per[str(ip)] = per.get(str(ip), 0) + 1
for ip, fails in per.items():
    if fails >= min_fails:
        print(ip)
' "$MIN_FAILS")

# ---- 2. apply: add to the black set with TTL ----------------------------
applied=0
cut=0
if [ -n "$hits" ]; then
    while IFS= read -r ip; do
        [ -n "$ip" ] || continue
        # Whitelist guard: a whitelisted device must never be caught,
        # even if it somehow accumulates failures.
        if ipset test "$WHITELIST_SET" "$ip" 2>/dev/null; then
            echo "$(date '+%F %T') [slow-brute] skipped whitelisted $ip"
            continue
        fi
        if ipset add "$SET_BLACK" "$ip" timeout 604800 -exist 2>/dev/null; then
            applied=$((applied + 1))
            echo "$(date '+%F %T') [slow-brute] promoted $ip (TTL 604800s)"
        fi
        # Cut the inbound service session, direction-aware.
        if ss -tn state established "( dst $ip and sport = :$PORT )" 2>/dev/null \
                | tail -n +2 | grep -q .; then
            ss -K dst "$ip" sport = ":$PORT" >/dev/null 2>&1 || true
            cut=$((cut + 1))
            echo "$(date '+%F %T') [slow-brute] cut inbound session $ip"
        fi
    done <<< "$hits"
else
    echo "$(date '+%F %T') [slow-brute] no IP reached $MIN_FAILS failures in $LOOKBACK"
fi

count=$(ipset list "$SET_BLACK" 2>/dev/null | awk '/Number of entries/{print $NF}')
echo "$(date '+%F %T') [slow-brute] promoted: $applied, sessions cut: $cut, set entries: ${count:-0}"