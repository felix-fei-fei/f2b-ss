#!/usr/bin/env bash
# whitelist-ip.sh — make an IP immune to bans at BOTH enforcement layers.
#
# Shadowsocks banning is enforced by two independent systems, so a single
# whitelist entry is not enough:
#
#   layer 1  ipset ss_subnet_white   (kernel, consulted first in INPUT)
#            -> stops subnet/permanent DROP rules from ever matching
#   layer 2  fail2ban ignoreip       (userspace, before any ban decision)
#            -> stops fail2ban from counting/banning the IP at all
#
# Without layer 2, fail2ban still bans the IP; the kernel whitelist would
# save the connection, but the ban pollutes state, triggers notifications
# and would expose the IP if the whitelist rule were ever reordered.
#
# Usage: sudo bash whitelist-ip.sh 111.46.9.44
set -euo pipefail

IP="${1:?usage: whitelist-ip.sh <ip-or-cidr>}"
SET_WHITE=ss_subnet_white
F2B_JAIL_FILE=/etc/fail2ban/jail.d/ss-server.local
F2B_GLOBAL_FILE=/etc/fail2ban/jail.local

# Normalise a bare IP to /32 so hash:net holds it uniformly.
case "$IP" in
    */*) ENTRY="$IP" ;;
    *)   ENTRY="$IP/32" ;;
esac

echo "==> Layer 1: kernel whitelist ($SET_WHITE)"
if ipset test "$SET_WHITE" "${ENTRY%/*}" 2>/dev/null; then
    echo "    = already present"
else
    ipset add "$SET_WHITE" "$ENTRY" -exist
    echo "    + added $ENTRY"
fi

echo "==> Layer 2: fail2ban ignoreip"
# Idempotent edit: insert the address into the existing ignoreip line.
if grep -qF "$IP" "$F2B_JAIL_FILE" 2>/dev/null; then
    echo "    = already in $F2B_JAIL_FILE"
else
    cp "$F2B_JAIL_FILE" "/root/ss-server.local.bak.$(date +%s)"
    # append to the ignoreip line, keeping the existing entries
    if grep -q '^ignoreip' "$F2B_JAIL_FILE"; then
        sed -i "s|^ignoreip *=.*|& $IP|" "$F2B_JAIL_FILE"
    else
        printf 'ignoreip = 127.0.0.1/8 ::1 %s\n' "$IP" >>"$F2B_JAIL_FILE"
    fi
    echo "    + added $IP to ignoreip"
fi

echo "==> Reloading fail2ban"
fail2ban-client reload >/dev/null
echo "    done"

echo
echo "==> Verification"
printf '    ipset membership : '
ipset test "$SET_WHITE" "${ENTRY%/*}" 2>/dev/null && echo "" || echo "(check failed)"
printf '    f2b jail ignoreip: '
fail2ban-client get ss-server ignoreip 2>/dev/null || echo "(query needs the jail name)"

echo
echo "Both layers must accept traffic from this IP even when the password is"
echo "wrong. To test: enter a wrong password 5+ times from that host and"
echo "confirm no line appears in"
echo "    sudo fail2ban-client status ss-server"
echo "while ss-server still logs the handshake failures."