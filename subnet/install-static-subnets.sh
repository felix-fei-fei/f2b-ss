#!/usr/bin/env bash
# install-static-subnets.sh — make confirmed subnet bans survive reboots.
#
# Problem being fixed: ss_subnet_black is rebuilt from scratch on every
# 15-minute tick from only the last LOOKBACK window of the journal. After
# the 2026-11-05 21:54 reboot the set came back with 0 entries, and the
# 7 confirmed attacker /16s were gone -- nothing re-triggered them
# because the AS-level blocks stop the attacks before they reach
# ss-server, so no new handshake failures appear in the journal.
#
# Fix: a static list (/etc/shadowsocks-libev/subnet-extra.txt) that the
# watcher re-applies unconditionally on every tick, exactly like the
# permanent per-IP list does.
#
# Usage: sudo bash install-static-subnets.sh
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATIC_SUBNETS=/etc/shadowsocks-libev/subnet-extra.txt
SET_BLACK=ss_subnet_black

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

echo "==> 1/4 Installing updated watcher"
install -m 0750 "$DIR/ss-subnet-watch.sh" /usr/local/sbin/ss-subnet-watch.sh

echo "==> 2/4 Installing static subnet list"
mkdir -p /etc/shadowsocks-libev
if [ ! -f "$STATIC_SUBNETS" ]; then
    install -m 0644 "$DIR/subnet-extra.txt" "$STATIC_SUBNETS"
    echo "    + seeded $STATIC_SUBNETS"
else
    echo "    = $STATIC_SUBNETS exists, preserved"
    # Make sure the known offenders are present without clobbering edits.
    while read -r net; do
        [ -n "$net" ] || continue
        grep -qxF "$net" "$STATIC_SUBNETS" || {
            printf '%s\n' "$net" >>"$STATIC_SUBNETS"
            echo "    + added $net"
        }
    done < <(grep -oP '^\s*\K[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}(?=\s*(#.*)?$)'
             "$DIR/subnet-extra.txt" 2>/dev/null || true)
fi

echo "==> 3/4 Converting any TTL entries to permanent"
# `ipset add -exist` will not clear an existing timeout, so timed entries
# that are now in the static list must be deleted before being re-added.
ipset create "$SET_BLACK" hash:net family inet hashsize 1024 maxelem 65536 timeout 604800 -exist
timed=$(ipset list "$SET_BLACK" 2>/dev/null \
    | awk '/^Members:/{m=1;next} m && $2=="timeout"{print $1}')
while read -r net; do
    [ -n "$net" ] || continue
    if printf '%s\n' "$timed" | grep -qxF "$net"; then
        ipset del "$SET_BLACK" "$net" 2>/dev/null || true
        echo "    - dropped timed entry $net"
    fi
done < <(grep -oP '^\s*\K[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}(?=\s*(#.*)?$)'
         "$STATIC_SUBNETS" 2>/dev/null || true)

echo "==> 4/4 Applying (re-run the watcher so the static list takes effect)"
/usr/local/sbin/ss-subnet-watch.sh

echo
echo "==> Result"
ipset list "$SET_BLACK" 2>/dev/null | awk '
  /Number of entries/{n=$NF}
  /^Members:/{m=1;next}
  m && NF {printf "    %-20s %s\n", $1, ($2=="timeout" ? "TTL "$3 : "permanent")}
  END{printf "\n    total entries: %s\n", n}'

echo
echo "Static list now drives these bans; edit $STATIC_SUBNETS to change"
echo "them. Entries there are re-applied on every 15-minute tick and"
echo "survive reboots."