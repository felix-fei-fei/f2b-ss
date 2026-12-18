#!/usr/bin/env bash
# Install the no-sudo daily report: script + optional 09:00 systemd timer
# running as the invoking user (not root), mail-less; output lands in
# journal + a text file under /var/tmp readable by all.
#
# Usage: sudo bash install-report.sh     (needs root only for the timer
#        and the output file; the script itself runs fine as plain user)

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
USER_NAME="${SUDO_USER:-$USER}"
OUT_FILE=/var/tmp/ss-ban-report.txt

echo "==> Installing report script to /usr/local/bin"
install -m 0755 "$DIR/ss-ban-report.sh" /usr/local/bin/ss-ban-report

echo "==> Output file (group/world readable): $OUT_FILE"
touch "$OUT_FILE"
chmod 644 "$OUT_FILE"

echo "==> Installing user timer (daily 09:00, runs as $USER_NAME)"
cat >/etc/systemd/system/ss-ban-report.service <<EOF
[Unit]
Description=Daily shadowsocks ban report (no-sudo digest)

[Service]
Type=oneshot
User=$USER_NAME
ExecStart=/bin/bash -c '/usr/local/bin/ss-ban-report > $OUT_FILE 2>&1'
EOF

cat >/etc/systemd/system/ss-ban-report.timer <<'EOF'
[Unit]
Description=Run ss-ban-report daily at 09:00

[Timer]
OnCalendar=*-*-* 09:00:00
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now ss-ban-report.timer

# fire one immediately so the file exists
systemctl start ss-ban-report.service

echo "==> Done."
echo "    Manual run:  ss-ban-report            (any user, no sudo)"
echo "    Daily file:  $OUT_FILE"
echo "    Timer:       systemctl list-timers ss-ban-report.timer"
