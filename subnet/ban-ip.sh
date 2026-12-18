#!/usr/bin/env bash
# ban-ip.sh — add an IP to the permanent blacklist and cut its live sessions.
#
# Why the static file matters here: ss-permban.sh rebuilds ss_perm_black
# from scratch on every tick using two sources -- the fail2ban log's Ban
# lines and permban-extra.txt. An IP that never reached the f2b threshold
# (3 failures) has no Ban line, so the static file is the ONLY thing that
# keeps it banned. Writing to the file is therefore what makes the ban
# permanent, not the ipset add.
#
# Usage: sudo bash ban-ip.sh 211.145.38.32 "reason text"
set -euo pipefail

IP="${1:?usage: ban-ip.sh <ip> [reason]}"
REASON="${2:-banned by operator}"
STATIC=/etc/shadowsocks-libev/permban-extra.txt
SET_PERM=ss_perm_black
PORT=50000

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

# ---- 1. refuse private/reserved targets ------------------------------
# Mirrors the filter inside ss-permban.sh so we fail loudly here instead
# of writing an entry that silently never takes effect.
if python3 - "$IP" <<'PY'
import ipaddress, sys
ip = ipaddress.ip_address(sys.argv[1])
bad = (ip.is_private or ip.is_loopback or ip.is_reserved
       or ip.is_link_local or ip.is_multicast)
sys.exit(0 if bad else 1)
PY
then
    echo "ERROR: $IP is a private/reserved address, refusing to ban" >&2
    exit 1
fi

# ---- 2. is it whitelisted? -------------------------------------------
# A whitelisted address wins over every DROP rule, so banning it would
# look successful while having no effect. Catch that up front.
if ipset test ss_subnet_white "$IP" 2>/dev/null; then
    echo "ERROR: $IP is in the whitelist (ss_subnet_white)." >&2
    echo "       Remove it from the whitelist first, or the ban will have no effect." >&2
    exit 1
fi

# ---- 3. record in the static list ------------------------------------
if grep -qxF "$IP" "$STATIC" 2>/dev/null; then
    echo "==> $IP already in $STATIC"
else
    cp "$STATIC" "/root/permban-extra.txt.bak.$(date +%s)"
    {
        echo
        echo "# $(date '+%F'): $REASON"
        echo "$IP"
    } >>"$STATIC"
    echo "==> Added $IP to $STATIC"
fi

# ---- 4. apply now ----------------------------------------------------
ipset create "$SET_PERM" hash:ip family inet hashsize 1024 maxelem 262144 -exist
ipset add "$SET_PERM" "$IP" -exist
echo "==> Added to ipset $SET_PERM"

# ---- 5. cut the live session ----------------------------------------
# iptables only affects NEW packets, so an established session from this
# peer survives the ban until ss-server's 300s timeout. ss -K resets it
# immediately; the local port is the source port from ss's perspective.
cut=0
if ss -tn state established "( dst $IP and sport = :$PORT )" 2>/dev/null | tail -n +2 | grep -q .; then
    ss -K dst "$IP" sport = ":$PORT" >/dev/null 2>&1 || true
    cut=1
    echo "==> Reset live session(s) on port $PORT"
else
    echo "==> No live session on port $PORT"
fi
# Any other port (e.g. 18081) is also covered by the blanket DROP rule.
conntrack -D -s "$IP" >/dev/null 2>&1 || true

echo
echo "==> Verify"
printf '    ipset: '
ipset test "$SET_PERM" "$IP" 2>/dev/null && echo "" || echo "(not present!)"
printf '    connections from %s: ' "$IP"
n=$(ss -tn state established "( dst $IP )" 2>/dev/null | tail -n +2 | wc -l)
echo "$n"
echo
echo "Permanent: re-applied every 15 min from $STATIC, survives reboot."