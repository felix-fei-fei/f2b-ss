#!/usr/bin/env bash
# Install fail2ban config for shadowsocks-libev ss-server (aggressive policy).
# Usage: sudo bash install.sh
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Installing filter: /etc/fail2ban/filter.d/ss-server.conf"
install -m 0644 "$DIR/filter.d/ss-server.conf" /etc/fail2ban/filter.d/ss-server.conf

echo "==> Installing jail: /etc/fail2ban/jail.d/ss-server.local"
install -m 0644 "$DIR/jail.d/ss-server.local" /etc/fail2ban/jail.d/ss-server.local

echo "==> Validating filter against the live journal (last 24h)"
fail2ban-regex systemd-journal \
  --journalmatch='_COMM=ss-server _SYSTEMD_UNIT=shadowsocks-libev.service' \
  "$DIR/filter.d/ss-server.conf" \
  || { echo "!! filter validation failed, aborting"; exit 1; }

echo "==> Reloading fail2ban"
fail2ban-client reload

echo "==> Status of the [ss-server] jail"
fail2ban-client status ss-server

cat <<'EOF'

Done. Useful follow-ups:

  journalctl -u shadowsocks-libev.service -f | grep --line-buffered handshake   # watch attempts live
  fail2ban-client status ss-server                                            # banned list
  fail2ban-client set ss-server unbanip 203.0.113.7                           # manual unban

Self-test (from a client with a WRONG password, run 3 times within 10 min):
  expect a "Ban 1.203.x.x" line in journalctl -u fail2ban -f,
  and the IP to disappear from 'ss -tn state established sport = :50000'.
EOF
