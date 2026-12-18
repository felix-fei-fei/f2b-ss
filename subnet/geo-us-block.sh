#!/usr/bin/env bash
# geo-us-block.sh — block US-sourced INBOUND access to service ports.
#
# Incident post-mortem (2026-11-14): the first version of this script
# added an unscoped "any port" DROP on INPUT and killed sessions with a
# direction-blind `ss -K dst <ip>`. That broke Tailscale: tailscaled
# keeps OUTBOUND connections to US DERP relays/control plane (e.g.
# 192.73.240.121:443), whose REPLY packets are inbound from a US source
# -- the blanket rule dropped them, and ss -K tore the sockets down
# outright. Rolled back the same evening.
#
# The corrected design never touches outbound-originated traffic:
#   * every DROP rule is scoped with --dport to the ports this host
#     LISTENS ON (50000, 18081). Reply packets to our outbound
#     connections arrive at an ephemeral local port and can never match.
#   * the session cutter only matches sockets whose LOCAL port is a
#     service port (sport = :<p> from ss's point of view).
#
# Still carries over the 2026-11-12 lesson: this is a BLOCKLIST, so a
# missing/truncated entry merely lets some US traffic through -- it can
# never lock out domestic clients the way a CN allowlist did.
#
# Download note: ipdeny responses are truncated at ~160 KiB per
# connection on this path; fetch_list resumes with `curl -C -` until the
# size stops growing, and validate() rejects any list below 25000
# entries / 1.2e9 addresses (a truncated file has 10837 / 1.1e9).
set -euo pipefail

SET_US=ss_us_black
# Ports this host listens on that must reject US sources. Extend by
# passing SERVICE_PORTS_TCP/UDP. Do NOT add the tailscale UDP port or
# any port used by outbound flows -- the whole point is to scope.
SERVICE_PORTS_TCP="${SERVICE_PORTS_TCP:-50000 18081}"
SERVICE_PORTS_UDP="${SERVICE_PORTS_UDP:-50000}"
CACHE=/etc/shadowsocks-libev/us-cidr.txt
SEED=/etc/shadowsocks-libev/us-cidr-seed.txt
MAXAGE_DAYS=30
SRC="https://www.ipdeny.com/ipblocks/data/aggregated/us-aggregated.zone"
MIN_NETS=25000
MIN_ADDRS=1200000000
SELF_IPS="111.46.9.44 61.171.243.177 116.237.9.43"

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi

# ---- helpers ----------------------------------------------------------
validate() {
    python3 - "$1" "$MIN_NETS" "$MIN_ADDRS" <<'PY'
import ipaddress, sys
path, min_nets, min_addrs = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
nets, bad = [], 0
for line in open(path):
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
if len(nets) < min_nets:
    sys.exit(1)
if bad > len(nets) // 10:
    sys.exit(1)
collapsed = list(ipaddress.collapse_addresses(nets))
if sum(n.num_addresses for n in collapsed) < min_addrs:
    sys.exit(1)
for n in collapsed:
    print(n)
PY
}

fetch_list() {
    local raw=$1 url=$2 prev=-1 sz i
    rm -f "$raw"
    for i in 1 2 3 4 5 6 7 8 9 10; do
        curl -sL --max-time 40 -C - -o "$raw" "$url" 2>/dev/null || true
        sz=$(stat -c %s "$raw" 2>/dev/null || echo 0)
        [ "$sz" -eq "$prev" ] && break
        prev=$sz
    done
    [ -s "$raw" ] || return 1
    validate "$raw"
}

# ---- 1. ensure a complete, validated list ------------------------------
need_refresh=1
if [ -s "$CACHE" ]; then
    age=$(( ( $(date +%s) - $(stat -c %Y "$CACHE") ) / 86400 ))
    [ "$age" -lt "$MAXAGE_DAYS" ] && need_refresh=0
fi

if [ "$need_refresh" -eq 1 ]; then
    raw=$(mktemp)
    if fetch_list "$raw" "$SRC" >"${CACHE}.new" 2>/dev/null && [ -s "${CACHE}.new" ]; then
        mv "${CACHE}.new" "$CACHE"
        echo "fetched $(wc -l <"$CACHE") US CIDRs"
    else
        echo "fetch/validation failed; keeping any existing cache" >&2
        rm -f "${CACHE}.new"
    fi
    rm -f "$raw"
fi

if [ ! -s "$CACHE" ] && [ -s "$SEED" ]; then
    if validate "$SEED" >"${CACHE}.new" 2>/dev/null && [ -s "${CACHE}.new" ]; then
        mv "${CACHE}.new" "$CACHE"
        echo "using seed list ($(wc -l <"$CACHE") US CIDRs)"
    else
        rm -f "${CACHE}.new"
    fi
fi

if [ ! -s "$CACHE" ]; then
    echo "no usable US CIDR list at $CACHE -- nothing applied" >&2
    exit 1
fi

# ---- 2. never block ourselves -------------------------------------------
abort=0
for ip in $SELF_IPS; do
    if python3 - "$CACHE" "$ip" <<'PY'
import ipaddress, sys
nets = [ipaddress.ip_network(l.strip()) for l in open(sys.argv[1]) if l.strip()]
a = ipaddress.ip_address(sys.argv[2])
sys.exit(0 if any(a in n for n in nets) else 1)
PY
    then
        echo "ABORT: operator address $ip is inside the US list" >&2
        abort=1
    fi
done
if [ "$abort" -eq 1 ]; then
    echo "refusing to apply a block that would cut your own access" >&2
    exit 1
fi

# ---- 3. populate the set -------------------------------------------------
ipset create "$SET_US" hash:net family inet hashsize 32768 maxelem 262144 -exist

applied=0
for net in $(ipset list "$SET_US" 2>/dev/null | awk '/^Members:/{m=1;next} m&&NF{print $1}'); do
    grep -qxF "$net" "$CACHE" || ipset del "$SET_US" "$net" 2>/dev/null || true
done
while read -r net; do
    [ -n "$net" ] || continue
    ipset add "$SET_US" "$net" -exist 2>/dev/null && applied=$((applied + 1))
done <"$CACHE"

# ---- 4. PORT-SCOPED rules ------------------------------------------------
# Whitelist always wins.
iptables -C INPUT -m set --match-set ss_subnet_white src -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -m set --match-set ss_subnet_white src -j ACCEPT

# One DROP per (proto, listen-port). NO unscoped variant -- that is what
# broke tailscale on 2026-11-14. Reply traffic to our own outbound
# connections (Tailscale DERP/controlplane to US, HTTPS to US CDNs)
# arrives at ephemeral local ports and cannot match --dport 50000/18081.
for p in $SERVICE_PORTS_TCP; do
    iptables -C INPUT -p tcp --dport "$p" -m set --match-set "$SET_US" src -j DROP 2>/dev/null || \
        iptables -I INPUT 5 -p tcp --dport "$p" -m set --match-set "$SET_US" src -j DROP
done
for p in $SERVICE_PORTS_UDP; do
    iptables -C INPUT -p udp --dport "$p" -m set --match-set "$SET_US" src -j DROP 2>/dev/null || \
        iptables -I INPUT 5 -p udp --dport "$p" -m set --match-set "$SET_US" src -j DROP
done

# ---- 5. cut INBOUND service sessions only -------------------------------
# Match on the LOCAL service port (sport from ss's view) so an outbound
# socket we opened to a US peer is never selected.
cut=0
for p in $SERVICE_PORTS_TCP; do
    while read -r ip; do
        [ -n "$ip" ] || continue
        if ipset test "$SET_US" "$ip" 2>/dev/null; then
            ss -K dst "$ip" sport = ":$p" >/dev/null 2>&1 || true
            cut=$((cut + 1))
            echo "cut inbound session $ip (local port $p)"
        fi
    done < <(ss -tn state established "( sport = :$p )" 2>/dev/null \
             | tail -n +2 | awk '{print $4}' | sed 's/:.*//' | sort -u)
done

count=$(ipset list "$SET_US" 2>/dev/null | awk '/Number of entries/{print $NF}')
echo "$(date '+%F %T') [geo-us] US CIDRs: ${count:-0}, applied: $applied, scope: tcp[$SERVICE_PORTS_TCP] udp[$SERVICE_PORTS_UDP], inbound sessions cut: $cut"