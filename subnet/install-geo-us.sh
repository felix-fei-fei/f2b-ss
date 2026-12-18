#!/usr/bin/env bash
# install-geo-us.sh — cut US-sourced INBOUND access to service ports.
#
# 2026-11-14 v2: rules are scoped to --dport of the ports this host
# listens on. The first version blocked all inbound from US sources and
# killed Tailscale's outbound control/DERP connections to US relays.
# This version cannot affect them (their reply packets land on ephemeral
# local ports). Verify anyway -- step 4 checks tailscale and step 5
# compares sessions before/after.
#
# Usage:
#   sudo bash install-geo-us.sh
#   sudo SERVICE_PORTS_TCP="50000 18081" bash install-geo-us.sh   # adjust
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_PORTS_TCP="${SERVICE_PORTS_TCP:-50000 18081}"
SERVICE_PORTS_UDP="${SERVICE_PORTS_UDP:-50000}"
SERVICE=/etc/systemd/system/ss-subnet-watch.service

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

echo "==> 1/6 Installing script + seed list"
install -m 0750 "$DIR/geo-us-block.sh" /usr/local/sbin/geo-us-block.sh
mkdir -p /etc/shadowsocks-libev
if [ -s "$DIR/us-cidr-seed.txt" ]; then
    install -m 0644 "$DIR/us-cidr-seed.txt" /etc/shadowsocks-libev/us-cidr-seed.txt
    echo "    + seed: $(wc -l < /etc/shadowsocks-libev/us-cidr-seed.txt) entries"
fi

echo "==> 2/6 Baseline: Tailscale and service sessions"
ts_before="unavailable"
if command -v tailscale >/dev/null 2>&1; then
    ts_before=$(timeout 10 tailscale status --peers=false 2>/dev/null | head -1)
fi
echo "    tailscale: $ts_before"
before=$(ss -tn state established 2>/dev/null | tail -n +2 | awk '{print $4}' | sort -u)
echo "    peers before: $(printf '%s' "$before" | tr '\n' ' ')"

echo "==> 3/6 Fetching + validating + applying"
if ! SERVICE_PORTS_TCP="$SERVICE_PORTS_TCP" SERVICE_PORTS_UDP="$SERVICE_PORTS_UDP" \
     /usr/local/sbin/geo-us-block.sh; then
    echo "ERROR: geo-us-block.sh failed; nothing was changed." >&2
    exit 1
fi

echo "==> 4/6 Tailscale must still be up"
if command -v tailscale >/dev/null 2>&1; then
    ts_after=$(timeout 10 tailscale status --peers=false 2>/dev/null | head -1)
    echo "    tailscale: $ts_after"
    if timeout 15 tailscale ping --c 2 100.72.1.3 2>/dev/null | tail -1; then
        echo "    tailscale peer reachable"
    else
        echo "    NOTE: tailscale ping failed (peer may simply be offline)." >&2
        echo "          If tailscale itself is broken, roll back NOW:" >&2
        echo "          sudo bash $DIR/uninstall-geo-us.sh" >&2
    fi
fi

echo "==> 5/6 Session diff (US inbound should be gone, everything else kept)"
after=$(ss -tn state established 2>/dev/null | tail -n +2 | awk '{print $4}' | sort -u)
echo "    peers after: $(printf '%s' "$after" | tr '\n' ' ')"
lost=$(comm -23 <(printf '%s\n' "$before" | sort -u) <(printf '%s\n' "$after" | sort -u) || true)
if [ -n "$lost" ]; then
    echo "    peers no longer connected:"
    printf '%s\n' "$lost" | sed 's/^/      /'
    echo "    (45.79.207.181 disappearing is the GOAL." >&2
    echo "     Any US peer on port 443 disappearing is NOT expected with" >&2
    echo "     port-scoped rules -- if you see one, check whether it was" >&2
    echo "     tailscale DERP traffic and roll back if it recurs.)" >&2
fi

echo "==> 6/6 Wiring into the 15-minute timer"
if ! grep -q "geo-us-block.sh" "$SERVICE" 2>/dev/null; then
    cp "$SERVICE" "/root/ss-subnet-watch.service.bak.$(date +%s)"
    sed -i "s|^ExecStart=/usr/local/sbin/ss-subnet-watch.sh|ExecStart=/usr/local/sbin/geo-us-block.sh\nExecStart=/usr/local/sbin/ss-subnet-watch.sh|" "$SERVICE"
    systemctl daemon-reload
    echo "    + added"
else
    echo "    = already wired"
fi
systemctl restart ss-subnet-watch.timer

cat <<'EOF'

Done. Verify (needs root):

  sudo ipset list ss_us_black | grep "Number of entries"   # ~29721
  sudo iptables -S INPUT | grep us_black                   # 3 rules, each with --dport

The rules MUST all carry --dport. An unscoped us_black rule means the
old broken version is still installed -- re-run this installer.

Roll back completely:

  sudo bash /home/hanfei/home/temp/f2b-ss/subnet/uninstall-geo-us.sh
EOF