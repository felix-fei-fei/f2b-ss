#!/usr/bin/env bash
# install-slow-brute.sh — deploy the cumulative slow-brute layer.
#
# Wires in via sed so existing unit lines are preserved. Usage:
#   sudo bash install-slow-brute.sh
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE=/etc/systemd/system/ss-subnet-watch.service

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

echo "==> 1/3 Installing script"
install -m 0750 "$DIR/slow-brute-watch.sh" /usr/local/sbin/slow-brute-watch.sh

echo "==> 2/3 First run (cumulative scan over 7d, whitelist guard, apply)"
if ! /usr/local/sbin/slow-brute-watch.sh; then
    echo "ERROR: slow-brute-watch.sh failed; nothing was wired." >&2
    exit 1
fi

echo "==> 3/3 Wiring into the timer (sed insert, keeps all other lines)"
if ! grep -q "slow-brute-watch.sh" "$SERVICE" 2>/dev/null; then
    cp "$SERVICE" "/root/ss-subnet-watch.service.bak.$(date +%s)"
    # '-' prefix: if this layer fails, later layers (notably
    # ss-subnet-watch.sh, which creates ss_subnet_black) still run.
    sed -i "s|^ExecStart=/usr/local/sbin/ss-subnet-watch.sh|ExecStart=-/usr/local/sbin/slow-brute-watch.sh\nExecStart=/usr/local/sbin/ss-subnet-watch.sh|" "$SERVICE"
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
echo "  sudo ipset list ss_subnet_black | grep -c timeout    # slow-brute /32s carry TTL"
echo "  journalctl -u ss-subnet-watch -n 30 | grep slow-brute"
echo
echo "Roll back:  sudo bash $DIR/uninstall-slow-brute.sh"