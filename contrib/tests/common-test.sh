#!/bin/sh

# common.sh 里策略路由 rule/route 操作的等价性单测。
#
# 这些函数直接改本机路由，测试里不可能真跑 ip：把 ip_cmd 换成"记录参数 + 按
# 预设返回"的 stub，断言它发出什么命令、报什么警。重点锁住 v4/v6 共用实现之后
# 族参数（`-6`）有没有正确透传、告警文案里的族名有没有串 —— 这两处正是合并
# 掉重复实现时唯一会变的东西。
#
# 用法：sh contrib/tests/common-test.sh

. "$(dirname "$0")/../usr/libexec/xtp-rs/common.sh"

PASS=0
FAIL=0
TMPDIR_TEST=$(mktemp -d /tmp/common-test.XXXXXX) || exit 1
trap 'rm -rf "$TMPDIR_TEST"' EXIT

ok() {
    PASS=$((PASS + 1))
    printf 'ok   %s\n' "$1"
}

ng() {
    FAIL=$((FAIL + 1))
    printf 'FAIL %s\n' "$1"
    [ -n "${2:-}" ] && printf '     %s\n' "$2"
}

check_eq() {
    if [ "$2" = "$3" ]; then
        ok "$1"
    else
        ng "$1" "expected [$2] got [$3]"
    fi
}

IP_CALLS="$TMPDIR_TEST/ip.calls"
NFT_CALLS="$TMPDIR_TEST/nft.calls"
LOG_CALLS="$TMPDIR_TEST/log.calls"

reset_stub() {
    : > "$IP_CALLS"
    : > "$NFT_CALLS"
    : > "$LOG_CALLS"
    RULE_SHOW=""
    RULE6_SHOW=""
    ROUTE_SHOW=""
    ADD_RC=0        # 带 protocol kernel 的那次 `rule add`
    ADD_PLAIN_RC=0  # 老 iproute2 回退（不带 protocol kernel）
    DEL_RC=0
    NFT_RC=0        # `nft list table inet xtp-rs`：1 = 表不存在
    SHOW6_RC=0      # `ip -6 rule show`：非零模拟无 IPv6 栈的内核
}

# has_nft_table 走的是 nft_cmd（common.sh 里定义为 command nft），这里替掉。
nft_cmd() {
    printf '%s\n' "$*" >> "$NFT_CALLS"
    return "$NFT_RC"
}

# logger 既用于断言"补过规则要留痕"，也避免单测真往本机 syslog 写。
logger() {
    printf '%s\n' "$*" >> "$LOG_CALLS"
}

ip_cmd() {
    printf '%s\n' "$*" >> "$IP_CALLS"
    _fam=""
    case "$1" in
        -4|-6) _fam="$1"; shift ;;
    esac
    case "$1" in
        rule)
            shift
            case "$1" in
                show)
                    if [ "$_fam" = "-6" ]; then
                        [ "$SHOW6_RC" -ne 0 ] && return "$SHOW6_RC"
                        _snap="$RULE6_SHOW"
                    else
                        _snap="$RULE_SHOW"
                    fi
                    [ -n "$_snap" ] && printf '%s\n' "$_snap"
                    ;;
                add)
                    case " $* " in
                        *" protocol "*) return "$ADD_RC" ;;
                        *) return "$ADD_PLAIN_RC" ;;
                    esac
                    ;;
                del) return "$DEL_RC" ;;
            esac
            ;;
        route)
            shift
            case "$1" in
                show) [ -n "$ROUTE_SHOW" ] && printf '%s\n' "$ROUTE_SHOW" ;;
                add|del) return 0 ;;
            esac
            ;;
    esac
    return 0
}

run() {
    out=$("$@" 2>&1)
    rc=$?
}

calls() {
    cat "$IP_CALLS"
}

# 快照格式与 `ip rule show` 一致：pref 在前，冒号后跟规则正文。
SNAP_ONE='32765:	from all fwmark 0x1 lookup 100'
SNAP_DUP='32765:	from all fwmark 0x1 lookup 100
32765:	from all fwmark 0x2 lookup 200'
SNAP_OTHER='32765:	from all fwmark 0x2 lookup 200'

# ---------- add_ip_rule ----------
reset_stub
run add_ip_rule 1 100
check_eq 'add_ip_rule 先查存在性再带 protocol kernel 添加' \
    'rule show
rule add fwmark 1 table 100 protocol kernel' "$(calls)"
check_eq 'add_ip_rule 成功时静默' '' "$out"
check_eq 'add_ip_rule 成功时 rc=0' '0' "$rc"

# 老 iproute2 不认 protocol：降级添加，但必须喊出来（静默降级会让 networkd
# 重启后规则消失而服务看起来正常）。
reset_stub
ADD_RC=1
run add_ip_rule 1 100
check_eq 'add_ip_rule 回退时仍发出不带 protocol kernel 的命令' \
    'rule show
rule add fwmark 1 table 100 protocol kernel
rule add fwmark 1 table 100' "$(calls)"
check_eq 'add_ip_rule 降级告警带族名' \
    'warning: failed to add IPv4 rule with protocol kernel: 
warning: IPv4 rule added without protocol kernel; systemd-networkd may remove it' "$out"
check_eq 'add_ip_rule 降级成功时 rc=0' '0' "$rc"

reset_stub
ADD_RC=1
ADD_PLAIN_RC=1
run add_ip_rule 1 100
check_eq 'add_ip_rule 回退也失败时 rc 非零' 'nonzero' \
    "$([ "$rc" -ne 0 ] && echo nonzero || echo zero)"
check_eq 'add_ip_rule 回退失败时不再报告"已添加"' \
    'warning: failed to add IPv4 rule with protocol kernel: ' "$out"

# 规则已存在时不重复添加。
reset_stub
RULE_SHOW="$SNAP_ONE"
run add_ip_rule 1 100
check_eq 'add_ip_rule 已存在时只查不添' 'rule show' "$(calls)"
check_eq 'add_ip_rule 已存在时 rc=0' '0' "$rc"

# ---------- add_ip6_rule ----------
reset_stub
run add_ip6_rule 1 100
check_eq 'add_ip6_rule 透传 -6' \
    '-6 rule show
-6 rule add fwmark 1 table 100 protocol kernel' "$(calls)"

reset_stub
ADD_RC=1
run add_ip6_rule 1 100
check_eq 'add_ip6_rule 降级告警带 IPv6 族名' \
    'warning: failed to add IPv6 rule with protocol kernel: 
warning: IPv6 rule added without protocol kernel; systemd-networkd may remove it' "$out"

# ---------- del_ip_rule ----------
reset_stub
RULE_SHOW="$SNAP_ONE"
run del_ip_rule 1 100
check_eq 'del_ip_rule 唯一 pref 时按 pref+fwmark+table 精确删除' \
    'rule show
rule del pref 32765 fwmark 1 table 100' "$(calls)"
check_eq 'del_ip_rule 删除时静默' '' "$out"

# pref 被别的规则共享时宁可不删：`ip rule del pref N` 删的是该优先级最前面的
# 一条，可能不是我们的。
reset_stub
RULE_SHOW="$SNAP_DUP"
run del_ip_rule 1 100
check_eq 'del_ip_rule pref 不唯一时不删' 'rule show' "$(calls)"
check_eq 'del_ip_rule pref 不唯一的告警带族名与计数' \
    'xtp-rs: warning: 2 IPv4 policy rules share pref 32765; not deleting (remove the conflicting rule manually)' \
    "$out"
check_eq 'del_ip_rule pref 不唯一时 rc=0' '0' "$rc"

reset_stub
RULE_SHOW="$SNAP_OTHER"
run del_ip_rule 1 100
check_eq 'del_ip_rule 没有匹配规则时无动作' 'rule show' "$(calls)"
check_eq 'del_ip_rule 没有匹配规则时静默' '' "$out"

# ---------- del_ip6_rule ----------
reset_stub
RULE6_SHOW="$SNAP_DUP"
run del_ip6_rule 1 100
check_eq 'del_ip6_rule 查的是 -6 快照' '-6 rule show' "$(calls)"
check_eq 'del_ip6_rule pref 不唯一时告警带 IPv6 族名' \
    'xtp-rs: warning: 2 IPv6 policy rules share pref 32765; not deleting (remove the conflicting rule manually)' \
    "$out"

# v4 快照里的规则不能被 v6 删除逻辑当成存在：两族的快照必须各读各的。
reset_stub
RULE_SHOW="$SNAP_ONE"
run del_ip6_rule 1 100
check_eq 'del_ip6_rule 不受 IPv4 快照影响' '-6 rule show' "$(calls)"

reset_stub
RULE6_SHOW="$SNAP_ONE"
run del_ip6_rule 1 100
check_eq 'del_ip6_rule 唯一 pref 时透传 -6 删除' \
    '-6 rule show
-6 rule del pref 32765 fwmark 1 table 100' "$(calls)"

# ---------- route ----------
reset_stub
run add_ip_route 100
check_eq 'add_ip_route 查本地缺省路由后添加' \
    'route show table 100
route add local default dev lo table 100' "$(calls)"

reset_stub
ROUTE_SHOW='local default dev lo'
run add_ip_route 100
check_eq 'add_ip_route 已存在时只查不添' 'route show table 100' "$(calls)"

reset_stub
run add_ip6_route 100
check_eq 'add_ip6_route 透传 -6' \
    '-6 route show table 100
-6 route add local default dev lo table 100' "$(calls)"

reset_stub
ROUTE_SHOW='local default dev lo'
run del_ip_route 100
check_eq 'del_ip_route 存在时删除' \
    'route show table 100
route del local default dev lo table 100' "$(calls)"

reset_stub
run del_ip_route 100
check_eq 'del_ip_route 不存在时无动作' 'route show table 100' "$(calls)"

reset_stub
ROUTE_SHOW='local default dev lo'
run del_ip6_route 100
check_eq 'del_ip6_route 透传 -6' \
    '-6 route show table 100
-6 route del local default dev lo table 100' "$(calls)"

# ---------- restore_policy_routing（OpenWrt hotplug 补规则） ----------
# nft 表不在（服务已停 / unsetup 跑过）时一条 ip 命令都不该发：否则
# `service xtp-rs stop` 之后任何一次 ifup 都会凭空造出指向空表的规则。
reset_stub
NFT_RC=1
run restore_policy_routing
check_eq 'restore nft 表不在时不碰策略路由' '' "$(calls)"
check_eq 'restore nft 表不在时先查表' 'list table inet xtp-rs' "$(cat "$NFT_CALLS")"
check_eq 'restore nft 表不在时不写日志' '' "$(cat "$LOG_CALLS")"

# 表在、规则被 netifd 清掉：先 route 后 rule 补回来（顺序同 setup，中间状态
# 不会出现"规则存在而表里没路由"的丢包窗口）。
reset_stub
run restore_policy_routing
check_eq 'restore 补 route 再补 rule（v4/v6 各一遍）' \
    'rule show
route show table 100
route add local default dev lo table 100
rule show
rule add fwmark 1 table 100 protocol kernel
-6 rule show
-6 rule show
-6 route show table 100
-6 route add local default dev lo table 100
-6 rule show
-6 rule add fwmark 1 table 100 protocol kernel' "$(calls)"
check_eq 'restore 补过规则时留一条日志' \
    '-t xtp-rs policy routing rule restored after network event' "$(cat "$LOG_CALLS")"

# 规则仍在（普通 ifup / pppoe 重拨）时只查不添，也不写日志——否则每次 ifup
# 都会往 syslog 里灌一条"刚失效过"的误导信息。
reset_stub
RULE_SHOW="$SNAP_ONE"
RULE6_SHOW="$SNAP_ONE"
ROUTE_SHOW='local default dev lo'
run restore_policy_routing
check_eq 'restore 规则已在时不添加' '0' \
    "$(command grep -c ' add ' "$IP_CALLS" || true)"
check_eq 'restore 规则已在时不写日志' '' "$(cat "$LOG_CALLS")"

# 无 IPv6 栈的内核上 `ip -6 rule show` 就失败，IPv6 侧连探测都不该继续。
reset_stub
SHOW6_RC=1
run restore_policy_routing
check_eq 'restore 无 IPv6 栈时跳过 v6' \
    'rule show
route show table 100
route add local default dev lo table 100
rule show
rule add fwmark 1 table 100 protocol kernel
-6 rule show' "$(calls)"
check_eq 'restore 无 IPv6 栈时不产生 v6 告警' '' "$out"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
