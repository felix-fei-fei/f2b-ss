#!/usr/bin/env bash
# Install script for the subnet blacklist layer.
# Usage: sudo bash install-subnet.sh
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Installing ipset (if missing)"
command -v ipset >/dev/null || apt-get install -y ipset

echo "==> Installing watcher to /usr/local/sbin"
install -m 0750 "$DIR/ss-subnet-watch.sh" /usr/local/sbin/ss-subnet-watch.sh

echo "==> Installing static subnet list"
# Seeded once; afterwards this file is the operator's to edit. Existing
# content is preserved so re-running the installer never discards bans
# that were added by hand later.
STATIC_SUBNETS=/etc/shadowsocks-libev/subnet-extra.txt
mkdir -p /etc/shadowsocks-libev
if [ ! -f "$STATIC_SUBNETS" ]; then
    install -m 0644 "$DIR/subnet-extra.txt" "$STATIC_SUBNETS"
    echo "    + seeded $STATIC_SUBNETS"
else
    echo "    = $STATIC_SUBNETS already exists, left untouched"
fi

echo "==> Seeding blacklist from 7 days of journal (subnets with >=3 attacking IPs)"
# Seed list generated on 2026-11-01 from this host's journal:
# 185.247.137.0/24 (9 ips), 195.96.139.0/24 (16), 69.5.169.0/24 (9),
# 87.236.176.0/24 (12), plus single-IP subnets already f2b-banned.
/usr/local/sbin/ss-subnet-watch.sh

# Run it once with 7d lookback as seed (script default is 1h):
LOOKBACK=7d /usr/local/sbin/ss-subnet-watch.sh 2>/dev/null || true

echo "==> Installing systemd timer (every 15 minutes)"
cat >/etc/systemd/system/ss-subnet-watch.service <<'EOF'
[Unit]
Description=Shadowsocks rotating-subnet blacklist (ipset aggregation)
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ss-subnet-watch.sh
EOF

cat >/etc/systemd/system/ss-subnet-watch.timer <<'EOF'
[Unit]
Description=Run ss-subnet-watch every 15 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
# Aggregation window is fixed at 1h in the script; the timer cadence
# only controls how quickly a new rotating subnet gets picked up.

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now ss-subnet-watch.timer

echo "==> Done. Manual controls:"
echo "    systemctl start ss-subnet-watch.service        # run once now"
echo "    ipset list ss_subnet_black                     # view blacklisted subnets"
echo "    ipset del ss_subnet_black 195.96.139.0/24      # remove an entry"
echo "    ipset add ss_subnet_white YOUR.HOME.IP/32 -exist   # whitelist yourself"
