#!/usr/bin/env bash
# uninstall-as393406.sh — remove the AS393406 layer only.
# Timer line first (with the '-' prefix form as well), then rules, then
# the set. Everything else stays untouched.
set -euo pipefail

SERVICE=/etc/systemd/system/ss-subnet-watch.service
SET_AS=ss_as393406

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

echo "==> 1/3 Unwiring from the timer"
if grep -q "as393406-full.sh" "$SERVICE" 2>/dev/null; then
    cp "$SERVICE" "/root/ss-subnet-watch.service.bak.$(date +%s)"
    sed -i '\|^ExecStart=-\?/usr/local/sbin/as393406-full.sh$|d' "$SERVICE"
    systemctl daemon-reload
    echo "    - removed"
else
    echo "    = not wired"
fi

echo "==> 2/3 Removing rules"
# Delete each known (proto, port) rule until -C stops matching.
for proto in tcp udp; do
    for p in 50000 18081; do
        while iptables -C INPUT -p "$proto" --dport "$p" -m set --match-set "$SET_AS" src -j DROP 2>/dev/null; do
            iptables -D INPUT -p "$proto" --dport "$p" -m set --match-set "$SET_AS" src -j DROP
            echo "    - deleted $proto dport $p"
        done
    done
done

echo "==> 3/3 Destroying the set"
ipset destroy "$SET_AS" 2>/dev/null && echo "    - $SET_AS destroyed" || echo "    = absent"

echo
if iptables -S INPUT | grep -q as393406; then
    echo "WARNING: as393406 rules remain above" >&2
else
    echo "clean: AS393406 layer fully removed, other layers untouched"
fi