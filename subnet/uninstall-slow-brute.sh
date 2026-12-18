#!/usr/bin/env bash
# uninstall-slow-brute.sh — remove the slow-brute layer only.
# Timer line first, then this layer's /32 entries, then rules are
# untouched (the /32s live in ss_subnet_black alongside everything else).
set -euo pipefail

SERVICE=/etc/systemd/system/ss-subnet-watch.service
SET_BLACK=ss_subnet_black

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

echo "==> 1/2 Unwiring from the timer"
if grep -q "slow-brute-watch.sh" "$SERVICE" 2>/dev/null; then
    cp "$SERVICE" "/root/ss-subnet-watch.service.bak.$(date +%s)"
    sed -i '\|^ExecStart=-\?/usr/local/sbin/slow-brute-watch.sh$|d' "$SERVICE"
    systemctl daemon-reload
    echo "    - removed ExecStart line"
else
    echo "    = not wired"
fi

echo "==> 2/2 Removing this layer's /32 entries (TTL-carrying, /16s kept)"
# Only /32 entries carry the slow-brute TTL tag in the log; remove those
# that are not static networks. Static networks (/16s and bigger) are
# left alone -- removing them here would fight the static restore loop.
removed=0
while read -r net; do
    [ -n "$net" ] || continue
    case "$net" in
        */32)
            ipset del "$SET_BLACK" "$net" 2>/dev/null && {
                removed=$((removed + 1))
                echo "    - deleted $net"
            } ;;
    esac
done < <(ipset list "$SET_BLACK" 2>/dev/null | awk '/^Members:/{m=1;next} m&&NF{print $1}')

echo
if [ "$removed" -gt 0 ]; then
    echo "removed $removed slow-brute /32 entries; static networks untouched"
else
    echo "no /32 entries to remove (or none added yet)"
fi