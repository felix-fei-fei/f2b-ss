#!/usr/bin/env bash
# install-geo-cn.sh — allow only Chinese IPs to reach shadowsocks.
#
# Risk this addresses: brute-force is already blocked by four layers, but
# the reports keep showing foreign VPS addresses (Netherlands, Bulgaria,
# US) connecting WITH VALID CREDENTIALS. A country filter removes that
# entire class of access in one move.
#
# Scope decision -- read before running:
#
#   Default (ALL_PORTS=0): the filter applies to the shadowsocks port
#   only (tcp+udp 50000). Port 18081 currently has a live session from
#   45.79.207.181 (Akamai, US); a host-wide filter would cut it. If that
#   peer is disposable, run with ALL_PORTS=1 to cover every port, at the
#   cost of also blocking foreign consumers of 18081.
#
#   Either way, ss_subnet_white is checked first, so any address you add
#   there (including foreign ones) still gets through on any port.
#
# Usage: sudo bash install-geo-cn.sh [--all-ports]
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE=/etc/shadowsocks-libev/cn-cidr.txt
ALL_PORTS=0

for arg in "$@"; do
    case "$arg" in
        --all-ports) ALL_PORTS=1 ;;
        *) echo "unknown argument: $arg" >&2; exit 1 ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

echo "==> 1/5 Installing script"
install -m 0750 "$DIR/geo-cn-only.sh" /usr/local/sbin/geo-cn-only.sh

echo "==> 2/5 Fetching the China CIDR list"
mkdir -p /etc/shadowsocks-libev
if command -v curl >/dev/null 2>&1; then
    tmp=$(mktemp)
    if curl -sfL --max-time 40 \
        "https://www.ipdeny.com/ipblocks/data/aggregated/cn-aggregated.zone" \
        -o "$tmp" 2>/dev/null && [ -s "$tmp" ]; then
        if python3 - "$tmp" >"${CACHE}.new" 2>/dev/null <<'PY'
import ipaddress, sys
nets, bad = [], 0
for line in open(sys.argv[1]):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    try:
        n = ipaddress.ip_network(line, strict=False)
    except ValueError:
        bad += 1
        continue
    if n.version == 4:
        nets.append(n)
if len(nets) < 3000 or bad > len(nets) // 10:
    sys.exit(1)
for n in ipaddress.collapse_addresses(nets):
    print(n)
PY
        then
            mv "${CACHE}.new" "$CACHE"
            echo "    + $(wc -l <"$CACHE") CIDRs -> $CACHE"
        else
            echo "    ! downloaded data failed validation, keeping any existing cache" >&2
        fi
    else
        echo "    ! download failed, keeping any existing cache" >&2
    fi
    rm -f "$tmp" "${CACHE}.new"
fi

if [ ! -s "$CACHE" ]; then
    echo "ERROR: no CN CIDR list available; refusing to install a filter" >&2
    echo "       that could lock everyone out." >&2
    exit 1
fi

echo "==> 3/5 Verifying your own addresses are inside the CN list"
missing=0
for ip in 111.46.9.44 61.171.243.177 116.237.9.43; do
    if grep -qF "${ip}" /dev/null 2>/dev/null; then :; fi
    # membership test against the collapsed cache
    if python3 - "$CACHE" "$ip" <<'PY'
import ipaddress, sys
nets = [ipaddress.ip_network(l.strip()) for l in open(sys.argv[1]) if l.strip()]
a = ipaddress.ip_address(sys.argv[2])
sys.exit(0 if any(a in n for n in nets) else 1)
PY
    then
        echo "    $ip: inside CN range"
    else
        echo "    $ip: NOT in CN range (will be blocked unless whitelisted)" >&2
        missing=1
    fi
done
if [ "$missing" -eq 1 ]; then
    echo "    WARNING: an address above is not in the CN list. It stays reachable" >&2
    echo "    only if present in ss_subnet_white -- check before relying on it." >&2
fi

echo "==> 4/5 Applying the filter (scope: $([ "$ALL_PORTS" = 1 ] && echo 'ALL ports' || echo 'dport 50000'))"
ALL_PORTS="$ALL_PORTS" /usr/local/sbin/geo-cn-only.sh

echo "==> 5/5 Wiring into the 15-minute timer"
SERVICE=/etc/systemd/system/ss-subnet-watch.service
if ! grep -q "geo-cn-only.sh" "$SERVICE" 2>/dev/null; then
    # Insert before the subnet watcher so the country filter is in place
    # ahead of the rotating-subnet layer.
    sed -i "s|^ExecStart=/usr/local/sbin/ss-subnet-watch.sh|ExecStart=/usr/local/sbin/geo-cn-only.sh\nExecStart=/usr/local/sbin/ss-subnet-watch.sh|" "$SERVICE"
    systemctl daemon-reload
    echo "    + added to $SERVICE"
else
    echo "    = already wired"
fi
systemctl restart ss-subnet-watch.timer

cat <<'EOF'

Done. Verify (needs root):

  sudo ipset list ss_cn_allow | grep "Number of entries"   # ~5517
  sudo iptables -S INPUT | grep cn_allow                   # the DROP rule

Test from a Chinese connection: should still work.
Test from a foreign VPS: handshake should time out (no log entry, the
packet is dropped before ss-server sees it).

To exempt a foreign peer (e.g. your own overseas VPS):

  sudo ipset add ss_subnet_white <ip>/32       # wins over the filter
  # or, if it must apply only to this filter:
  sudo ipset add ss_cn_ok <ip>/32

To roll back completely:

  sudo iptables -D INPUT -p tcp --dport 50000 -m set ! --match-set ss_cn_allow src -m set ! --match-set ss_cn_ok src -j DROP
  sudo iptables -D INPUT -p udp --dport 50000 -m set ! --match-set ss_cn_allow src -m set ! --match-set ss_cn_ok src -j DROP
  sudo sed -i '/geo-cn-only.sh/d' /etc/systemd/system/ss-subnet-watch.service
  sudo systemctl daemon-reload
EOF