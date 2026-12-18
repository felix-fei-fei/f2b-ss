#!/usr/bin/env bash
# uninstall-geo-us.sh — remove the US block completely, including any
# leftover rules from the old unscoped version (2026-11-14 v1), which
# are the dangerous ones.
#
# Order matters (lesson from 2026-11-12): the timer ExecStart is removed
# FIRST so nothing re-creates the rules after deletion.
set -euo pipefail

SERVICE=/etc/systemd/system/ss-subnet-watch.service
SET_US=ss_us_black
PORTS="50000 18081"

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

echo "==> 1/4 Unwiring from the timer"
if grep -q "geo-us-block.sh" "$SERVICE" 2>/dev/null; then
    cp "$SERVICE" "/root/ss-subnet-watch.service.bak.$(date +%s)"
    sed -i '\|^ExecStart=/usr/local/sbin/geo-us-block.sh$|d' "$SERVICE"
    systemctl daemon-reload
    echo "    - removed ExecStart line"
else
    echo "    = not wired"
fi

echo "==> 2/4 Removing DROP rules: unscoped leftovers first, then each port"
delete_rule() {
    # delete_rule <proto> [dport]
    local proto=$1 dport=${2:-}
    local spec=()
    [ -n "$dport" ] && spec=(--dport "$dport")
    while iptables -C INPUT -p "$proto" ${spec[@]+"${spec[@]}"} \
            -m set --match-set "$SET_US" src -j DROP 2>/dev/null; do
        # shellcheck disable=SC2086
        iptables -D INPUT -p "$proto" ${spec[@]+"${spec[@]}"} \
            -m set --match-set "$SET_US" src -j DROP
        echo "    - deleted $proto ${dport:-UNSCOPED leftover}"
    done
}
for proto in tcp udp; do
    delete_rule "$proto"                 # old unscoped variant
    for p in $PORTS; do
        delete_rule "$proto" "$p"
    done
done

echo "==> 3/4 Destroying the ipset (cache/seed kept for a later retry)"
ipset destroy "$SET_US" 2>/dev/null && echo "    - $SET_US destroyed" || echo "    = absent"

echo "==> 4/4 Restarting the timer for the remaining layers"
systemctl restart ss-subnet-watch.timer
systemctl start ss-subnet-watch.service || true

echo
echo "==> Remaining INPUT chain"
iptables -S INPUT | head -12
if iptables -S INPUT | grep -q "us_black"; then
    echo "WARNING: us_black still referenced above" >&2
else
    echo "clean: no us_black rules remain"
fi
echo
echo "Other layers (whitelist, 19 permanent IPs, 7 static /16s, AS25369,"
echo "AS14061, fail2ban) are untouched."