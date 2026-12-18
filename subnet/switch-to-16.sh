#!/usr/bin/env bash
# switch-to-16.sh — move subnet aggregation from /24 to /16 and optionally
# add a specific IP to the permanent blacklist.
#
# Usage: sudo bash switch-to-16.sh
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATIC=/etc/shadowsocks-libev/permban-extra.txt
SET_BLACK=ss_subnet_black

echo "==> 1/5 Adding 79.124.40.74 to the permanent blacklist"
if ! grep -qxF "79.124.40.74" "$STATIC" 2>/dev/null; then
    cat >>"$STATIC" <<'EOF'

# 2026-11-04: Bulgaria (Tamatiya EOOD). Passed authentication and held a
# live session with zero handshake failures -- i.e. not a brute-forcer but
# an accepted client we do not recognise. Operator decision: ban.
79.124.40.74
EOF
    echo "    + added to $STATIC"
else
    echo "    = already listed"
fi

echo "==> 2/5 Installing /16 aggregation watcher"
install -m 0750 "$DIR/ss-subnet-watch.sh" /usr/local/sbin/ss-subnet-watch.sh

echo "==> 3/5 Removing /24 entries now covered by /16"
# Every existing /24 lives inside a /16 that the new run will add, so the
# narrower entries are redundant. Removing them keeps the set readable.
for net in $(ipset list "$SET_BLACK" 2>/dev/null | awk '/^Members:/{m=1;next} m&&NF{print $1}'); do
    case "$net" in
        */24) ipset del "$SET_BLACK" "$net" 2>/dev/null && echo "    - $net" ;;
    esac
done

echo "==> 4/5 Seeding /16 bans from the last 7 days of journal"
LOOKBACK=7d /usr/local/sbin/ss-subnet-watch.sh

echo "==> 5/5 Applying permanent ban + cutting live sessions"
/usr/local/sbin/ss-permban.sh

echo
echo "==> Current state"
echo "subnet blacklist:"
ipset list "$SET_BLACK" 2>/dev/null | awk '/^Members:/{m=1;next} m&&NF{printf "    %s\n", $1}'
echo "permanent blacklist entries: $(ipset list ss_perm_black 2>/dev/null | awk '/Number of entries/{print $NF}')"
echo
echo "Established connections from blocked sources are gone if the socket"
echo "reset step reported non-zero. Verify with:"
echo "    ss -tn state established '( sport = :50000 )'"