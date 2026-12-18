#!/usr/bin/env bash
# geo-cn-only.sh — allow only Chinese IPs to reach the shadowsocks port.
#
# Strategy: an "allowlist of a country" rather than a blocklist of the
# world. ipset cannot express "everything except CN" directly, so the
# rule set uses two sets:
#
#   ss_cn_allow   hash:net, ~5517 CIDRs covering China (34 crore addr)
#   ss_cn_ok      hash:net, manual exceptions (LAN, self, extra)
#
# and one DROP rule on the shadowsocks port that fires when the source is
# NOT in ss_cn_allow and NOT in ss_cn_ok:
#
#   iptables -A INPUT -p tcp --dport 50000 \
#        -m set ! --match-set ss_cn_allow src \
#        -m set ! --match-set ss_cn_ok src -j DROP
#
# Scope note: the rule is limited to the shadowsocks port on purpose.
# Port 18081 currently has a live session from 45.79.207.181 (Akamai,
# US) -- if that is a legitimate consumer of that service, a host-wide
# country filter would break it. Extend with ALL_PORTS=1 if wanted.
#
# The list is cached in /etc/shadowsocks-libev/cn-cidr.txt and refreshed
# weekly. If the download fails the cached copy is used, so a network
# outage never leaves the firewall unpopulated.
set -euo pipefail

PORT="${PORT:-50000}"
ALL_PORTS="${ALL_PORTS:-0}"
CACHE=/etc/shadowsocks-libev/cn-cidr.txt
SET_ALLOW=ss_cn_allow
SET_OK=ss_cn_ok
MAXAGE_DAYS=30
SRC="https://www.ipdeny.com/ipblocks/data/aggregated/cn-aggregated.zone"

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

# ---- 1. refresh the CN CIDR list -------------------------------------
need_refresh=1
if [ -s "$CACHE" ]; then
    age=$(( ( $(date +%s) - $(stat -c %Y "$CACHE") ) / 86400 ))
    [ "$age" -lt "$MAXAGE_DAYS" ] && need_refresh=0
fi

if [ "$need_refresh" -eq 1 ] && command -v curl >/dev/null 2>&1; then
    tmp=$(mktemp)
    if curl -sfL --max-time 30 "$SRC" -o "$tmp" 2>/dev/null && [ -s "$tmp" ]; then
        # Validate before installing: every line must parse as IPv4 CIDR
        # and the count must be plausible, so a truncated or HTML error
        # response never becomes the firewall.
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
    sys.exit(1)          # implausible: refuse to install
for n in ipaddress.collapse_addresses(nets):
    print(n)
PY
        then
            [ -s "${CACHE}.new" ] && mv "${CACHE}.new" "$CACHE"
        fi
    fi
    rm -f "$tmp" "${CACHE}.new"
fi

if [ ! -s "$CACHE" ]; then
    echo "no cached CN CIDR list at $CACHE -- aborting (network down?)" >&2
    exit 1
fi

# ---- 2. build the sets ----------------------------------------------
ipset create "$SET_ALLOW" hash:net family inet hashsize 8192 maxelem 65536 -exist
# Explicit exceptions; empty by default but always present so the rule
# below can reference it.
ipset create "$SET_OK" hash:net family inet hashsize 64 maxelem 1024 -exist

applied=0
# Sync with the cache: drop entries that disappeared, add new ones.
for net in $(ipset list "$SET_ALLOW" 2>/dev/null | awk '/^Members:/{m=1;next} m&&NF{print $1}'); do
    grep -qxF "$net" "$CACHE" || ipset del "$SET_ALLOW" "$net" 2>/dev/null || true
done
while read -r net; do
    [ -n "$net" ] || continue
    ipset add "$SET_ALLOW" "$net" -exist 2>/dev/null && applied=$((applied + 1))
done <"$CACHE"

# ---- 3. the rule -----------------------------------------------------
# Whitelist first (it wins over everything), then the country filter.
iptables -C INPUT -m set --match-set ss_subnet_white src -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -m set --match-set ss_subnet_white src -j ACCEPT

# One DROP per protocol. The rule fires when the source is in NEITHER
# set, which is how "everything except China" is expressed in ipset
# terms. Position 5 sits below the whitelist and the AS-level blocks, so
# an explicitly whitelisted client is never caught by it.
add_geo_rule() {
    local proto=$1
    local port_spec=()
    [ "$ALL_PORTS" = "1" ] || port_spec=(--dport "$PORT")

    if iptables -C INPUT -p "$proto" "${port_spec[@]}" \
            -m set ! --match-set "$SET_ALLOW" src \
            -m set ! --match-set "$SET_OK" src -j DROP 2>/dev/null; then
        return 0
    fi
    iptables -I INPUT 5 -p "$proto" "${port_spec[@]}" \
        -m set ! --match-set "$SET_ALLOW" src \
        -m set ! --match-set "$SET_OK" src -j DROP
}

add_geo_rule tcp
add_geo_rule udp

count=$(ipset list "$SET_ALLOW" 2>/dev/null | awk '/Number of entries/{print $NF}')
scope=$([ "$ALL_PORTS" = "1" ] && echo "all ports" || echo "dport $PORT only")
echo "$(date '+%F %T') [geo-cn] CN CIDRs: ${count:-0}, applied: $applied, scope: $scope"