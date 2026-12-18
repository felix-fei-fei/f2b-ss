#!/usr/bin/env bash
# ss-ban-report.sh — daily summary of shadowsocks bans, NO sudo needed.
#
# Data sources (all readable by non-root on this host, verified):
#   /var/log/fail2ban.log   : f2b Ban/Unban events (world-readable)
#   journalctl (ss-server)  : handshake failures (user is in no special
#                             group, but system journal allows read via
#                             systemd-journald socket on Ubuntu 20.04
#                             for units' logs; verified working)
#   /var/log/fail2ban.log   : also carries 'Found' lines for counting
#
# Output: one-screen digest of yesterday + today.

set -uo pipefail

F2B_LOG=/var/log/fail2ban.log
JOURNAL_UNIT=shadowsocks-libev.service

# ---- window ----------------------------------------------------------
today=$(date '+%F')
yesterday=$(date -d 'yesterday' '+%F' 2>/dev/null || date -v-1d '+%F')

# ---- fail2ban events --------------------------------------------------
ban_pattern="^\S+ (\S+) fail2ban\.actions.*NOTICE  \[ss-server\] (Ban|Unban) (\S+)"

f2b_events() {
    grep -E "\[ss-server\] (Ban|Unban)" "$F2B_LOG" 2>/dev/null || true
}

# ---- journal: handshake failures per day ------------------------------
fail_count() {
    local day=$1
    journalctl -u "$JOURNAL_UNIT" --since "$day 00:00:00" --until "$day 23:59:59" \
        --no-pager 2>/dev/null | grep -c "failed to handshake"
}

top_attackers() {
    local day=$1
    journalctl -u "$JOURNAL_UNIT" --since "$day 00:00:00" --until "$day 23:59:59" \
        --no-pager 2>/dev/null \
        | grep -oP 'failed to handshake with \K[0-9a-fA-F:.]+(?=:)' \
        | sort | uniq -c | sort -rn | head -5
}

# ---- subnet blacklist: read from watcher journal (no root needed) ----
# The watcher runs as root via systemd every 15 min and logs
# "banned subnet X (TTL ...)" / "blacklist entries: N" to the journal.
# Parse the most recent run from there; direct ipset access requires root.
subnet_list() {
    local entries bans lastrun
    # Anchor on the [ss-subnet-watch] tag: a plain "blacklist entries:"
    # also matches ss-permban's "permanent blacklist entries: N". When the
    # report runs mid-tick (between permban and subnet-watch log lines,
    # ~80s apart) tail -1 picked the PERMANENT IP count and mislabeled it
    # as the subnet count -- observed 2026-11-28 (showed "23 subnets"
    # while the true value was 7).
    entries=$(journalctl -u ss-subnet-watch.service -n 50 --no-pager -o cat 2>/dev/null \
        | grep -oP '\[ss-subnet-watch\] blacklist entries: \K[0-9]+' | tail -1)
    # subnets banned in the last 24h (from watcher "banned subnet" lines)
    bans=$(journalctl -u ss-subnet-watch.service --since "-24h" --no-pager -o cat 2>/dev/null \
        | grep -oP 'banned subnet \K[0-9./]+(?= )' | sort -u)
    # last watcher run timestamp (its own log line carries it)
    lastrun=$(journalctl -u ss-subnet-watch.service -n 50 --no-pager -o cat 2>/dev/null \
        | grep -oP '^\K[0-9-]+ [0-9:]+(?= \[ss-subnet-watch\])' | tail -1)

    if [ -n "${entries:-}" ]; then
        echo "  当前共 ${entries} 个网段在黑名单${lastrun:+（watcher 最近运行: $lastrun）}"
    else
        echo "  (watcher 尚无日志或未安装)"
    fi
    if [ -n "${bans:-}" ]; then
        echo "  近 24h 新增封禁网段:"
        echo "$bans" | sed 's/^/    /'
    else
        echo "  近 24h 无新增网段封禁"
    fi
}

# ---- AS-level blocks: read from watcher journal (no root needed) ------
# as25369-full.sh / as14061-full.sh log one line per tick:
#   [as25369] prefixes applied: 229, set entries: 229, sessions cut: 0
# Parsing the journal keeps this report sudo-free (ipset needs root).
as_block() {
    local tag=$1 label=$2 out n ts
    out=$(journalctl -u ss-subnet-watch.service -n 200 --no-pager -o cat 2>/dev/null)
    n=$(echo "$out" | grep -oP "\[${tag}\] prefixes applied: [0-9]+, set entries: \K[0-9]+" | tail -1)
    ts=$(echo "$out" | grep -oP "^\K[0-9-]+ [0-9:]+(?= \[${tag}\])" | tail -1)
    if [ -n "${n:-}" ]; then
        echo "  ${label}: ${n} 个前缀${ts:+（最近同步: $ts）}"
    else
        echo "  ${label}: (无日志记录)"
    fi
}

# Is the whole set still wired to the timer? A missing ExecStart means the
# ban exists now but will not survive the next reboot.
as_wired() {
    local script=$1
    if systemctl show ss-subnet-watch.service -p ExecStart --no-pager 2>/dev/null \
        | grep -q "/usr/local/sbin/${script}"; then
        return 0
    fi
    return 1
}

# ---- US geo block: parsed from the [geo-us] tick line -----------------
# Log format (geo-us-block.sh v2, port-scoped):
#   [geo-us] US CIDRs: 29721, applied: 29721, scope: tcp[50000 18081] udp[50000], ...
# The v1 line said "scope: all ports" -- that variant cut Tailscale's
# outbound replies on 2026-11-14, so the report flags it loudly.
geo_block() {
    local out n ts scope
    out=$(journalctl -u ss-subnet-watch.service -n 200 --no-pager -o cat 2>/dev/null)
    n=$(echo "$out" | grep -oP '\[geo-us\] US CIDRs: \K[0-9]+' | tail -1)
    ts=$(echo "$out" | grep -oP '^\K[0-9-]+ [0-9:]+(?= \[geo-us\])' | tail -1)
    scope=$(echo "$out" | grep -oP '\[geo-us\].*scope: \K.*?(?=, inbound)' | tail -1)
    if [ -n "${n:-}" ]; then
        echo "  美国 IP 封锁: ${n} 个网段${ts:+（最近同步: $ts）}"
        if [ -n "${scope:-}" ]; then
            echo "  生效范围: $scope"
        fi
        case "$scope" in
            *"all ports"*)
                echo "  ⚠⚠ 运行的是 v1 全端口版本！它会切断 Tailscale/出站回包，"
                echo "     立即回滚: sudo bash /home/hanfei/home/temp/f2b-ss/subnet/uninstall-geo-us.sh" ;;
        esac
    else
        if as_wired geo-us-block; then
            echo "  美国 IP 封锁: 已接入 timer 但无运行日志"
        else
            echo "  美国 IP 封锁: 未启用"
        fi
    fi
}

# ---- slow brute layer: cumulative /32 detections -----------------------
# Log format: [slow-brute] promoted <ip> (TTL ...) / no IP reached ...
slow_brute() {
    local out n ts
    out=$(journalctl -u ss-subnet-watch.service -n 200 --no-pager -o cat 2>/dev/null)
    n=$(echo "$out" | grep -oP '\[slow-brute\] promoted: \K[0-9]+' | tail -1)
    ts=$(echo "$out" | grep -oP '^\K[0-9-]+ [0-9:]+(?= \[slow-brute\])' | tail -1)
    if [ -n "${n:-}" ]; then
        echo "  慢速累计层: 本次新增 $n 个 IP${ts:+（最近运行: $ts）}"
    elif as_wired slow-brute-watch; then
        echo "  慢速累计层: 已接入 timer 但无运行日志"
    else
        echo "  慢速累计层: 未启用"
    fi
}

# ---- render ----------------------------------------------------------
fmt_section() {
    local title=$1 day=$2
    echo "── $title ($day) ──────────────────────────────"
    local bans unbans
    bans=$(f2b_events | grep "$day" | grep -c " Ban ")
    unbans=$(f2b_events | grep "$day" | grep -c " Unban ")
    echo "  fail2ban: $bans ban(s), $unbans unban(s)"
    echo "  handshake failures: $(fail_count "$day")"
    local top
    top=$(top_attackers "$day")
    if [ -n "$top" ]; then
        echo "  top attackers:"
        echo "$top" | sed 's/^/    /'
    else
        echo "  top attackers: (none)"
    fi
    echo
}

echo "╔══════════════════════════════════════════════════════════╗"
echo "║  Shadowsocks 封禁日报  $(date '+%F %T')            ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo

fmt_section "昨日" "$yesterday"
fmt_section "今日" "$today"

echo "── 网段黑名单当前状态 ───────────────────────────"
subnet_list
echo
echo "── AS 级封锁状态 ─────────────────────────────────"
as_block as25369 "AS25369 Hydra"
as_block as14061 "AS14061 DigitalOcean"
as_block as393406 "AS393406 DO 海外区"
as_block as42969 "AS42969 Alpha Strike"
for s in as25369-full as14061-full as393406-full as42969-full; do
    if ! as_wired "$s"; then
        echo "  ⚠ $s 未接入 timer —— 重启后不会被重建"
    fi
done
echo
echo "── 美国 IP 封锁状态 ─────────────────────────────"
geo_block
echo
echo "── 慢速累计层 ───────────────────────────────────"
slow_brute
echo
echo "── 当前活跃客户端连接 ───────────────────────────"
ss -tn state established '( sport = :50000 )' 2>/dev/null \
    | awk 'NR>1 {print "  " $4}' | sort | uniq -c | sort -rn | head -10
echo
echo "提示: sudo fail2ban-client status ss-server 查看完整封禁列表"
