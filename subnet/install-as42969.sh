#!/usr/bin/env bash
# install-as42969.sh — deploy the Alpha Strike Labs (AS42969) layer.
#
# Wires in via sed so the existing unit (including geo-us-block) is
# preserved. Usage: sudo bash install-as42969.sh
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE=/etc/systemd/system/ss-subnet-watch.service

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

echo "==> 1/4 Installing script"
install -m 0750 "$DIR/as42969-full.sh" /usr/local/sbin/as42969-full.sh

echo "==> 2/4 Baseline (service-port sessions)"
ss -tn state established '( sport = :50000 or sport = :18081 )' 2>/dev/null \
    | tail -n +2 | awk '{print "    " $4}'

echo "==> 3/4 First run (fetch, validate, self-guard, apply)"
if ! /usr/local/sbin/as42969-full.sh; then
    echo "ERROR: as42969-full.sh failed; nothing was wired." >&2
    exit 1
fi

echo "==> 4/4 Wiring into the timer (sed insert, keeps all other lines)"
if ! grep -q "as42969-full.sh" "$SERVICE" 2>/dev/null; then
    cp "$SERVICE" "/root/ss-subnet-watch.service.bak.$(date +%s)"
    sed -i "s|^ExecStart=/usr/local/sbin/ss-subnet-watch.sh|ExecStart=-/usr/local/sbin/as42969-full.sh\nExecStart=/usr/local/sbin/ss-subnet-watch.sh|" "$SERVICE"
    systemctl daemon-reload
    echo "    + added"
else
    echo "    = already wired"
fi
systemctl restart ss-subnet-watch.timer

echo
echo "==> ExecStart list now:"
systemctl show ss-subnet-watch.service -p ExecStart --no-pager 2>/dev/null \
    | tr ';' '\n' | grep -o "/usr/local/sbin/[a-z0-9-]*\.sh" | sort -u | sed 's/^/    /'

echo
echo "Verify (needs root):"
echo "  sudo ipset list ss_as42969 | grep 'Number of entries'   # ~3"
echo "  sudo ipset test ss_as42969 194.187.179.63               # is in set"
echo "  sudo iptables -S INPUT | grep as42969                   # each line has --dport"
echo
echo "Roll back:  sudo bash $DIR/uninstall-as42969.sh"