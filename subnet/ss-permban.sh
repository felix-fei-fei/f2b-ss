#!/usr/bin/env bash
# ss-permban.sh — permanent blacklist for shadowsocks-libev.
#
# Every IP that fail2ban has EVER banned gets moved into a non-expiring
# ipset (ss_perm_black), so repeat offenders never come back even after
# their f2b bantime runs out. LAN / reserved ranges are never banned.
#
# Idempotent + self-healing: re-creates the set and the iptables rule on
# every run, so a reboot restores everything within one timer tick.
#
# Rule priority (INPUT, top to bottom):
#   whitelist ACCEPT  >  perm_black DROP  >  subnet_black DROP  >  f2b
#
# Driven by ss-subnet-watch.timer (every 15 min).

set -euo pipefail

F2B_LOG=/var/log/fail2ban.log
SET_PERM=ss_perm_black
SET_WHITE=ss_subnet_white

# ---- 1. ensure the permanent set exists (NO timeout = forever) -------
ipset create "$SET_PERM" hash:ip family inet hashsize 4096 maxelem 262144 -exist
ipset create "$SET_WHITE" hash:net family inet hashsize 64 maxelem 1024 -exist

# ---- 2. collect every IP fail2ban has ever banned --------------------
# Private / reserved ranges are filtered out in python below, so a
# mis-detected LAN address can never end up permanently blocked.
# Permanent-ban sources:
#   (a) every IP fail2ban has ever banned (log-derived);
#   (b) manual static list, one IP per line, '#' comments allowed.
# (b) exists because some hostile hosts never trip the f2b threshold
#     (single-probe scanners, VPN/hosting egress). Storing them in a file
#     makes manual bans survive reboot, since the ipset is rebuilt fresh.
STATIC_LIST=/etc/shadowsocks-libev/permban-extra.txt
# Read the current log AND the rotated ones. logrotate keeps 4 weekly
# generations and compresses them, so:
#   - a plain $F2B_LOG-only grep loses every ban older than a week, and
#   - plain grep cannot read the *.gz generations at all (no auto-decompress).
# zgrep handles both plain and compressed inputs, so the whole history is
# covered. This matters because the ipset is rebuilt from scratch each
# tick: anything not re-discovered here silently falls off the ban list.
banned_log=$(zgrep -hoP '\[ss-server\] Ban \K[0-9a-fA-F:.]+(?=\s*$)' \
    "$F2B_LOG" "$F2B_LOG".* 2>/dev/null || true)
banned_static=$(grep -oP '^\s*\K[0-9a-fA-F:.]+(?=\s*(#.*)?$)' "$STATIC_LIST" 2>/dev/null || true)
banned=$(printf '%s\n%s\n' "$banned_log" "$banned_static" | sed '/^$/d' | sort -u)

added=0
if [ -n "$banned" ]; then
    # filter: drop private/reserved/loopback/link-local/CGNAT addresses
    keep=$(printf '%s\n' "$banned" | python3 -c '
import sys, ipaddress
skip = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
)]
for line in sys.stdin:
    s = line.strip()
    if not s:
        continue
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        continue
    if a.version != 4:
        continue
    if any(a in n for n in skip) or a.is_loopback or a.is_private or a.is_reserved:
        continue
    print(s)
')
    while IFS= read -r ip; do
        [ -z "$ip" ] && continue
        # only count as "added" if it was not already present
        if ! ipset test "$SET_PERM" "$ip" 2>/dev/null; then
            ipset add "$SET_PERM" "$ip" -exist
            added=$((added + 1))
        fi
    done <<< "$keep"
fi

# ---- 3. ensure the DROP rule, right after the whitelist --------------
# Position 3 = below the two whitelist ACCEPT rules installed by
# ss-subnet-watch.sh, above the subnet blacklist and fail2ban chains.
if ! iptables -C INPUT -m set --match-set "$SET_PERM" src -j DROP 2>/dev/null; then
    # make sure the whitelist rules are on top first
    iptables -C INPUT -p tcp --dport "${PORT:-50000}" -m set --match-set "$SET_WHITE" src -j ACCEPT 2>/dev/null || \
        iptables -I INPUT 1 -p tcp --dport "${PORT:-50000}" -m set --match-set "$SET_WHITE" src -j ACCEPT
    iptables -C INPUT -p udp --dport "${PORT:-50000}" -m set --match-set "$SET_WHITE" src -j ACCEPT 2>/dev/null || \
        iptables -I INPUT 1 -p udp --dport "${PORT:-50000}" -m set --match-set "$SET_WHITE" src -j ACCEPT
    iptables -I INPUT 3 -m set --match-set "$SET_PERM" src -j DROP
fi

# ---- 4. cut live connections of permanently banned IPs ---------------
# iptables only stops NEW packets. A banned IP that already holds a
# session keeps it until the ss-server timeout expires, which can be
# hours for an idle probe. Two mechanisms, used together:
#
#   a) conntrack -D  : remove the firewall's tracking entry.
#   b) ss -K         : actually reset the established socket. Needs
#                      CONFIG_INET_DIAG_DESTROY=y (verified on this host).
#
# (a) alone is NOT enough: it only affects future packets' classification,
# and depends on the ct state match being present in the rule set. (b) is
# what reliably tears down the live session.
killed=0
perm_ips=$(ipset list "$SET_PERM" 2>/dev/null | awk '/^Members:/{m=1;next} m&&NF{print $1}' || true)

if command -v conntrack >/dev/null 2>&1; then
    for ip in $perm_ips; do
        # conntrack exits 1 when no entry matches, and `set -o pipefail`
        # would turn that into a fatal error for the whole script.
        n=$(conntrack -D -s "$ip" 2>/dev/null | wc -l) || n=0
        if [ "${n:-0}" -gt 0 ]; then
            killed=$((killed + n))
        fi
    done
fi

# Reset established sockets belonging to banned peers. `ss -K` matches on
# the peer address, and the LOCAL port is `sport` from ss's point of view:
# our side is 192.168.3.110:50000, so the filter must be
#   ( dst <banned-ip> and sport = :50000 )
# Using dport here matches nothing and the connections survive -- verified
# on this host: sport=:50000 returns 1 row, dport=:50000 returns 0.
#
# This is the step that actually tears down live sessions; `conntrack -D`
# only drops the tracking entry and leaves the socket alive.
killed_sock=0
for ip in $perm_ips; do
    hit=$(ss -tn state established "( dst $ip and sport = :${PORT:-50000} )" 2>/dev/null \
          | tail -n +2 | wc -l) || hit=0
    if [ "${hit:-0}" -gt 0 ]; then
        ss -K dst "$ip" sport = :"${PORT:-50000}" >/dev/null 2>&1 || true
        killed_sock=$((killed_sock + hit))
    fi
done

# ---- 5. report --------------------------------------------------------
now=$(date '+%F %T')
count=$(ipset list "$SET_PERM" 2>/dev/null | awk '/Number of entries/{print $NF}')
echo "$now [ss-permban] permanent blacklist entries: ${count:-0}, newly added: $added, conntrack killed: $killed, sockets reset: $killed_sock"