#!/usr/bin/env bash
# install-permban.sh — wire the permanent blacklist into the existing
# ss-subnet-watch schedule (one timer drives both jobs).
#
# Usage: sudo bash install-permban.sh
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Installing permban script to /usr/local/sbin"
install -m 0750 "$DIR/ss-permban.sh" /usr/local/sbin/ss-permban.sh

echo "==> Installing AS25369 (Hydra) blocker to /usr/local/sbin"
install -m 0750 "$DIR/as25369-full.sh" /usr/local/sbin/as25369-full.sh

echo "==> Installing AS14061 (DigitalOcean) blocker to /usr/local/sbin"
install -m 0750 "$DIR/as14061-full.sh" /usr/local/sbin/as14061-full.sh

STATIC=/etc/shadowsocks-libev/permban-extra.txt
echo "==> Static ban list: $STATIC"
if [ ! -f "$STATIC" ]; then
    cat >"$STATIC" <<'EOF'
# Permanent shadowsocks bans added by hand (one IP per line, # = comment).
# Survive reboots: ss-permban.sh re-adds them on every timer tick.
# Private/reserved ranges are filtered out automatically, never banned.
EOF
    chmod 0644 "$STATIC"
fi

# Idempotently ensure each known-hostile host is present. The file may
# already exist from an earlier run, so append only what is missing.
ensure_static() {
    local ip=$1 note=$2
    if ! grep -qxF "$ip" "$STATIC" 2>/dev/null; then
        printf '\n# %s\n%s\n' "$note" "$ip" >>"$STATIC"
        echo "    + added $ip"
    else
        echo "    = $ip already listed"
    fi
}

ensure_static 86.38.187.106 \
    "2026-11-03: UK London, Hydra Communications (flagged proxy), 1 auth failure + idle probe connection; never reached the f2b threshold."
ensure_static 95.214.53.216 \
    "2026-11-03: Poland Warsaw, MEVSPACE (hosting). Idle long-lived probe connection, zero payload. Banned on operator decision."

echo "==> conntrack CLI (needed to cut live sessions of banned IPs)"
command -v conntrack >/dev/null || apt-get install -y conntrack

echo "==> Extending ss-subnet-watch.service to run permban too"
cat >/etc/systemd/system/ss-subnet-watch.service <<'EOF'
[Unit]
Description=Shadowsocks blacklist maintenance (rotating subnets + permanent IPs)
After=network.target

[Service]
Type=oneshot
# Full current layer list. Keep in sync with the standalone installers:
# this heredoc REGENERATES the unit file, so omitting a layer here means
# re-running this installer silently drops it from the timer (that was
# nearly a regression for geo-us-block).
ExecStart=/usr/local/sbin/ss-permban.sh
ExecStart=/usr/local/sbin/as25369-full.sh
ExecStart=/usr/local/sbin/as14061-full.sh
# '-' prefix: if a layer is not installed on this host, skip it instead
# of aborting the whole oneshot (which would starve every later layer).
ExecStart=-/usr/local/sbin/as393406-full.sh
ExecStart=-/usr/local/sbin/as42969-full.sh
ExecStart=-/usr/local/sbin/geo-us-block.sh
ExecStart=-/usr/local/sbin/slow-brute-watch.sh
ExecStart=/usr/local/sbin/ss-subnet-watch.sh
EOF

systemctl daemon-reload

echo "==> Seeding: every historically banned IP -> permanent set"
/usr/local/sbin/ss-permban.sh

echo "==> Seeding: AS25369 (Hydra) port-scoped block"
/usr/local/sbin/as25369-full.sh

echo "==> Seeding: AS14061 (DigitalOcean) block"
/usr/local/sbin/as14061-full.sh

echo "==> Restarting timer"
systemctl restart ss-subnet-watch.timer

cat <<'EOF'

Done. Verify (needs root):

  sudo ipset list ss_perm_black          # permanent entries, no timeout column
  sudo iptables -S INPUT | head -6       # whitelist ACCEPT, then perm DROP
  journalctl -u ss-subnet-watch.service -n 10 -o cat

Manage permanent bans. The ipset is rebuilt from scratch on every tick,
so to make a manual ban survive a restart, record it in the static file
too:

  echo 1.2.3.4 | sudo tee -a /etc/shadowsocks-libev/permban-extra.txt
  sudo ipset add ss_perm_black 1.2.3.4     # immediate effect
  sudo ipset del ss_perm_black 1.2.3.4     # release now (and edit the file)
EOF