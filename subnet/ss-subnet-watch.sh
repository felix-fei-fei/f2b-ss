#!/usr/bin/env bash
# ss-subnet-watch.sh — rotating-subnet blacklist for shadowsocks-libev.
#
# Problem it solves: scanners that rotate IPs inside one /24 (e.g.
# 69.5.169.0/24, 195.96.139.0/24 on this host) never hit fail2ban's
# per-IP threshold. This script aggregates "failed to handshake with
# <IP>" lines by /24 and bans the SUBNET when MIN_IPS distinct IPs
# caused MIN_FAILS failures within LOOKBACK.
#
# Self-healing: (re)creates ipset sets and iptables rules on every run,
# so everything comes back after reboot without extra persistence. Subnet
# bans expire after TTL; renewed automatically while the attack continues.
#
# IPv6: ss-server binds 0.0.0.0 only (per config.json), so a v4-only set
# is sufficient.

set -euo pipefail

# ---- tuning ----------------------------------------------------------
SET_BLACK=ss_subnet_black   # hash:net, timeout-based, attacker subnets
SET_WHITE=ss_subnet_white   # hash:net, permanent, your own subnets
PORT=50000                  # shadowsocks port (whitelist scope)
MIN_IPS=3                   # distinct attacking IPs in one PREFIX to trigger
MIN_FAILS=3                 # total failures in that PREFIX to trigger
PREFIX=16                   # aggregation granularity: /16
LOOKBACK="${LOOKBACK:-1h}"    # journal lookback window; env-overridable
TTL=604800                  # subnet ban TTL in seconds (7 days)

# Why /16 rather than /24 (measured on this host's 7-day journal):
# the 66.132.x.x attacker (Azure) rotates across .159/.172/.186/.195 --
# four different /24s -- keeping each /24 below the 3-IP threshold, so
# /24 aggregation never fired. At /16 the same data yields clean,
# well-separated offenders (66.132.0.0/16: 6 ips / 14 fails) with no
# sign of innocent hosts sharing those prefixes. Lower to /24 again by
# setting PREFIX=24 if false positives ever appear (whitelist first!).

JOURNAL_UNIT=shadowsocks-libev.service

# ---- ensure ipsets exist ---------------------------------------------
ipset create "$SET_BLACK" hash:net family inet hashsize 1024 maxelem 65536 timeout "$TTL" -exist
ipset create "$SET_WHITE" hash:net family inet hashsize 64 maxelem 1024 -exist

# ---- ensure firewall rules (idempotent) ------------------------------
# Desired INPUT order (top first): white/tcp, white/udp, black/drop.
# f2b may later insert its chain ref above these; that is by design and
# handled via ignoreip in the jail.
iptables -C INPUT -m set --match-set "$SET_BLACK" src -j DROP 2>/dev/null || \
    iptables -I INPUT 1 -m set --match-set "$SET_BLACK" src -j DROP
iptables -C INPUT -p udp --dport "$PORT" -m set --match-set "$SET_WHITE" src -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -p udp --dport "$PORT" -m set --match-set "$SET_WHITE" src -j ACCEPT
iptables -C INPUT -p tcp --dport "$PORT" -m set --match-set "$SET_WHITE" src -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -p tcp --dport "$PORT" -m set --match-set "$SET_WHITE" src -j ACCEPT

# ---- aggregate & ban --------------------------------------------------
hits=$(journalctl -u "$JOURNAL_UNIT" --since "-$LOOKBACK" --no-pager 2>/dev/null | \
python3 -c '
import re, sys, ipaddress
min_ips, min_fails, prefix = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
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
    if ip.version != 4:
        continue
    net = str(ipaddress.ip_network("{}/{}".format(ip, prefix), strict=False))
    d = per.setdefault(net, [set(), 0])
    d[0].add(str(ip))
    d[1] += 1
for net, (ips, fails) in per.items():
    if len(ips) >= min_ips and fails >= min_fails:
        print(net)
' "$MIN_IPS" "$MIN_FAILS" "$PREFIX")

now=$(date '+%F %T')

# ---- static subnets: re-applied on every tick -------------------------
# The aggregation above only sees the last LOOKBACK window, so a
# confirmed network would silently fall out of the set during any quiet
# hour (and after every reboot, when the set is empty). These come from
# a file instead, so they are restored unconditionally.
#
# No timeout: they are a standing decision, not a transient detection.
# Note that `ipset add -exist` is a no-op when the entry is already
# present, so an entry that was previously added by the aggregator (with
# a TTL) would keep its timeout and eventually expire. Timed entries are
# therefore converted explicitly: delete, then re-add without timeout.
# A network can legitimately appear in both paths (69.5.0.0/16 and
# 64.227.0.0/16 do), and the permanent treatment wins.
STATIC_SUBNETS=/etc/shadowsocks-libev/subnet-extra.txt
static_applied=0
if [ -f "$STATIC_SUBNETS" ]; then
    # Entries currently carrying a TTL, e.g. "185.247.0.0/16 timeout 604660"
    timed=$(ipset list "$SET_BLACK" 2>/dev/null \
        | awk '/^Members:/{m=1;next} m && $2=="timeout"{print $1}')
    while IFS= read -r net; do
        [ -n "$net" ] || continue
        if printf '%s\n' "$timed" | grep -qxF "$net"; then
            ipset del "$SET_BLACK" "$net" 2>/dev/null || true
        fi
        if ipset add "$SET_BLACK" "$net" -exist 2>/dev/null; then
            static_applied=$((static_applied + 1))
        fi
    done < <(grep -oP '^\s*\K[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}(?=\s*(#.*)?$)' "$STATIC_SUBNETS" 2>/dev/null || true)
fi

if [ -n "$hits" ] || [ "$static_applied" -gt 0 ]; then
    while IFS= read -r net; do
        [ -z "$net" ] && continue
        # A network that is both detector-hit and statically listed is
        # already permanent; adding it with a timeout here would be a
        # no-op (-exist) but would log a misleading TTL line.
        if [ -f "$STATIC_SUBNETS" ] && \
           grep -qP "^\s*\K$(printf '%s' "$net" | sed 's/\./\\./g')(?=\s*(#.*)?$)" "$STATIC_SUBNETS" 2>/dev/null; then
            echo "$now [ss-subnet-watch] banned subnet $net (permanent, static list)"
        else
            ipset add "$SET_BLACK" "$net" timeout "$TTL" -exist
            echo "$now [ss-subnet-watch] banned subnet $net (TTL ${TTL}s)"
        fi
    done <<< "$hits"
    [ "$static_applied" -gt 0 ] && \
        echo "$now [ss-subnet-watch] static subnets restored: $static_applied"
else
    echo "$now [ss-subnet-watch] no rotating subnets in last $LOOKBACK"
fi

count=$(ipset list "$SET_BLACK" | awk '/Number of entries/{print $NF}')
echo "$now [ss-subnet-watch] blacklist entries: $count"
