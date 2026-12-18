#!/usr/bin/env bash
# uninstall-geo-cn.sh — remove the country filter completely.
#
# Priority: the systemd unit still lists geo-cn-only.sh, so the 15-minute
# timer keeps re-creating the DROP rules after they are cleared by hand.
# Removing the ExecStart line FIRST is what makes the rollback stick.
set -euo pipefail

SERVICE=/etc/systemd/system/ss-subnet-watch.service
SET_ALLOW=ss_cn_allow
SET_OK=ss_cn_ok
PORT=50000

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

echo "==> 1/5 Unwiring from the timer (this is what makes it stick)"
if grep -q "geo-cn-only.sh" "$SERVICE" 2>/dev/null; then
    cp "$SERVICE" "/root/ss-subnet-watch.service.bak.$(date +%s)"
    sed -i '\|^ExecStart=/usr/local/sbin/geo-cn-only.sh$|d' "$SERVICE"
    systemctl daemon-reload
    echo "    - removed ExecStart line"
else
    echo "    = not wired"
fi

echo "==> 2/5 Removing the DROP rules (both protocols, both scopes)"
# Loop because a previous --all-ports run may have left port-less rules.
for proto in tcp udp; do
    for dport in "--dport $PORT" ""; do
        while iptables -C INPUT -p "$proto" $dport \
                -m set ! --match-set "$SET_ALLOW" src \
                -m set ! --match-set "$SET_OK" src -j DROP 2>/dev/null; do
            # shellcheck disable=SC2086
            iptables -D INPUT -p "$proto" $dport \
                -m set ! --match-set "$SET_ALLOW" src \
                -m set ! --match-set "$SET_OK" src -j DROP
            echo "    - deleted $proto ${dport:-(all ports)} rule"
        done
    done
done

echo "==> 3/5 Destroying the ipsets"
ipset destroy "$SET_ALLOW" 2>/dev/null && echo "    - $SET_ALLOW destroyed" || echo "    = $SET_ALLOW absent"
ipset destroy "$SET_OK" 2>/dev/null && echo "    - $SET_OK destroyed" || echo "    = $SET_OK absent"

echo "==> 4/5 Removing the cached list"
rm -f /etc/shadowsocks-libev/cn-cidr.txt && echo "    - cn-cidr.txt removed"

echo "==> 5/5 Restarting the timer so the remaining layers keep running"
systemctl restart ss-subnet-watch.timer
systemctl start ss-subnet-watch.service || true

echo
echo "==> Remaining INPUT chain"
iptables -S INPUT | head -12

echo
echo "==> Confirm no geo rules remain"
if iptables -S INPUT | grep -q "cn_allow"; then
    echo "    WARNING: cn_allow still referenced above -- remove manually" >&2
else
    echo "    clean: no cn_allow rules"
fi

echo
echo "Other layers (permanent IPs, 7 static /16s, AS25369, AS14061, f2b)"
echo "are untouched and still active."