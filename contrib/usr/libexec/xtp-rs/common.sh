#!/bin/sh
# vim: set sw=2 ts=2 et:

# XTP-RS 透明代理 —— 公共函数库
# 用法: . "$(dirname "$0")/common.sh"

# -------------------------------------------------------------------------
# 规避 alias 污染
# -------------------------------------------------------------------------
# OpenWrt 等系统常在 /etc/profile 中定义 alias ip='ip -c'。
# 当脚本被 source 执行时，alias 会污染当前 shell，导致 ip 输出带 ANSI
# 颜色码，进而使 grep 匹配失败。command 为 POSIX 内置命令，可绕过 alias
# 与函数，直接调用原始命令。
# -------------------------------------------------------------------------
ip_cmd()  { command ip "$@"; }
nft_cmd() { command nft "$@"; }

# 常量（如需调整透明代理参数，在此统一修改）
XTP_TABLE_ID=100
XTP_FWMARK=1
XTP_BYPASS_MARK=2
XTP_TABLE_NAME="xtp-rs"
XTP_TPROXY_PORT=10810

# -------------------------------------------------------------------------
# 配置值解析与校验辅助（setup 等脚本生成 nft 规则时复用）
# -------------------------------------------------------------------------

# 校验 IPv4 地址或 CIDR 网段：点分十进制 4 组八位组 + 可选 /0-32 前缀。
# 拒绝非法字符、越界值与前导零，杜绝任意内容注入 nft 规则。
# 仅应在已 set -f 的上下文中调用（见 normalize_ip_cidr_list）。
is_valid_ipv4_cidr() {
  _in="$1"
  # 字符白名单：仅数字、点、斜杠合法（空白、字母、符号一律拒绝）
  case "$_in" in
    *[!0-9./]*|'') return 1 ;;
  esac
  _addr="${_in%%/*}"
  _tail="${_in#*/}"
  # 不含 '/' 时 ${_in#*/} 原样返回（_tail == _in），视为无前缀；
  # 含多个 '/' 时 _tail 中仍有 '/'，非法
  case "$_tail" in
    */*) return 1 ;;
  esac
  [ -n "$_addr" ] || return 1
  # 恰好 3 个点：分词会吞掉连续/首尾点产生的空字段（如 1.2.3.4. /
  # .1.2.3.4 / 1..2.3.4 恰好也能分出 4 个合法数字），须先卡死点数
  [ "$(printf '%s' "$_addr" | tr -cd '.' | wc -c)" -eq 3 ] || return 1
  # 地址部分：恰好 4 个 0-255 的八位组，无前导零（"0" 合法，"01" 非法）
  _octets="$(printf '%s\n' "$_addr" | tr '.' ' ')"
  _n=0
  for _o in $_octets; do
    case "$_o" in
      *[!0-9]*|'') return 1 ;;
      [0-9]|[1-9][0-9]|[1-9][0-9][0-9]) ;;
      *) return 1 ;;
    esac
    [ "$_o" -le 255 ] || return 1
    _n=$((_n + 1))
  done
  [ "$_n" -eq 4 ] || return 1
  # 前缀部分（可选）：0-32
  if [ "$_tail" != "$_in" ]; then
    case "$_tail" in
      [0-9]|[12][0-9]|3[0-2]) ;;
      *) return 1 ;;
    esac
  fi
  return 0
}

# 归一化 IPv4 地址 / CIDR 列表：非法项告警并丢弃，去重后以空格分隔输出
normalize_ip_cidr_list() (
  # 在子 shell 中禁用 glob 并固定 IFS：防止用户输入的 '*' 等通配符在
  # for 展开时被替换成当前目录的文件名，且不污染调用方的 set -f / IFS 状态。
  set -f
  IFS=' '
  _raw="$1"
  [ -n "$_raw" ] || return 0
  # 空白、制表符、换行统一为空格；逗号、分号也是合法分隔符
  _raw="$(printf '%s\n' "$_raw" | tr ',;\t\r\n' '     ')"
  _out=""
  for _e in $_raw; do
    if ! is_valid_ipv4_cidr "$_e"; then
      echo "xtp-rs: warning: invalid IPv4 address/CIDR ignored: '$_e'" >&2
      continue
    fi
    # 去重（以冒号分隔暂存），保持首次出现的顺序
    case ":$_out:" in
      *":$_e:"*) continue ;;
    esac
    _out="$_out:$_e"
  done
  printf '%s\n' "${_out#:}" | tr ':' ' '
)

# 生成 nft set 元素串："      <item>," 每行一项（6 空格缩进）。
# 入参须为 normalize_* 归一化后的空格分隔列表。
set_elements_nft() {
  for _p in $1; do
    printf '      %s,\n' "$_p"
  done
}

# 生成源 IP 直连规则："    ip saddr <cidr> return" 每条一行（4 空格缩进）。
# 入参须为 normalize_ip_cidr_list 归一化后的空格分隔列表。
saddr_bypass_rules_nft() {
  for _s in $1; do
    printf '    ip saddr %s return\n' "$_s"
  done
}

# 判断端口列表是否被显式配置为"不代理"（none / off，大小写不敏感）。
# 只认这两个词：其它写法（含空串）一律按"端口列表"处理，避免把笔误当成关闭
# 代理——未安装 uci 且没设环境变量的系统，空值必须走内置默认值。
is_ports_none() {
  case "$1" in
    *[!NnOoFfEe]*) return 1 ;;
  esac
  case "$1" in
    [Nn][Oo][Nn][Ee]|[Oo][Ff][Ff]) return 0 ;;
  esac
  return 1
}

# 生成 nft set 的 elements 块（4 空格缩进，元素 6 空格缩进）；列表为空时输出
# 空串，由调用方省掉整个 elements 属性——nft 不接受空的 elements 块
# （elements = { } 直接加载失败）。调用方负责保证"空集合"的语义正确：对端口
# 集合等价于不代理该协议（引用它的规则永不命中），对 local_ip 等价于没有本机
# 地址需要放行。
nft_set_elements() {
  [ -n "$1" ] || return 0
  printf '    elements = {\n'
  set_elements_nft "$1"
  printf '    }\n'
}

# 归一化端口列表：非法/越界项告警并丢弃，去重后以空格分隔输出；
# 入参为空时使用默认列表 $_default。注意：入参非空但全部非法时返回
# 空串，须由调用方回退默认值（setup-xtp-rs.sh 已处理），本函数不单独
# 保证输出非空。
normalize_port_list() (
  # 在子 shell 中禁用 glob 并固定 IFS：防止用户输入的 '*' 等通配符被
  # 展开成当前目录的文件名（如 CWD 恰有名为 443 的文件时会被误当端口），
  # 且不污染调用方的 set -f / IFS 状态。
  set -f
  IFS=' '
  _raw="$1"
  _default="$2"
  [ -n "$_raw" ] || _raw="$_default"
  # 空白、制表符、换行统一为空格；逗号、分号也是合法分隔符
  _raw="$(printf '%s\n' "$_raw" | tr ',;\t\r\n' '     ')"
  _out=""
  for _p in $_raw; do
    case "$_p" in
      *[!0-9]*|'')
        echo "xtp-rs: warning: invalid port ignored: '$_p'" >&2
        continue
        ;;
    esac
    if [ "$_p" -lt 1 ] || [ "$_p" -gt 65535 ]; then
      echo "xtp-rs: warning: port out of range (1-65535) ignored: $_p" >&2
      continue
    fi
    # 去重（以冒号分隔暂存），保持首次出现的顺序
    case ":$_out:" in
      *":$_p:"*) continue ;;
    esac
    _out="$_out:$_p"
  done
  printf '%s\n' "${_out#:}" | tr ':' ' '
)

# -------------------------------------------------------------------------
# 存在性检查（用于幂等添加/删除）
# -------------------------------------------------------------------------

# 策略路由规则的匹配模式（ERE），对应 `ip rule show` 的规范输出：
#
#   32765:	from all fwmark 0x1 lookup 100
#
# 逐项收紧，每一处都堵住一种"不是我们的规则却被当成存在"的误判：
#   - ^[0-9]+: 行首锚定：`not from all fwmark 0x1 lookup 100` 语义相反，不能算；
#   - from all 必须紧邻 fwmark：带 from/iif/oif 等选择器的规则作用范围不同；
#   - 只认不带掩码的写法：`fwmark 0x1/0xff` 是部分掩码，与我们的全掩码规则不等价；
#   - 表号后只能有空白到行尾：不只防 "lookup 100" 匹到 "lookup 1000"，也排除
#     "lookup 100 suppress_prefixlength 0" 这类带额外属性的规则——它会抑制该表的
#     默认路由，与脚本需要的普通 lookup 不等价。
# 反向漏判的代价只是重复添加一条同样的规则（卸载时删掉其中一条，残留规则指向
# 已删除的表，查不到路由会继续走后面的规则，不影响转发）。
ip_rule_pattern() {
  printf '^[0-9]+:[[:space:]]+from all fwmark 0x%x lookup %s[[:space:]]*$' \
    "$1" "$2"
}

# 下面的 rule/route 操作按地址族参数化，v4/v6 共用同一份正文。
#
# 两族之间只有 ip 命令行上的 `-6` 和告警文案里的族名这两处不同，正文（快照、
# pref 唯一性校验、幂等判断）逐字相同。分开写两份的话，日后改一边漏掉另一边，
# v4/v6 行为就会漂移。约定：族参数对 IPv4 是空串、对 IPv6 是 -6；族名只进文案。
#
# $1: 族参数  其余参数原样交给 ip rule / ip route
_ip_rule() {
  local fam="$1"
  shift
  if [ -n "$fam" ]; then ip_cmd "$fam" rule "$@"; else ip_cmd rule "$@"; fi
}

_ip_route() {
  local fam="$1"
  shift
  if [ -n "$fam" ]; then ip_cmd "$fam" route "$@"; else ip_cmd route "$@"; fi
}

# 取出规范规则的 pref（首列），没有则输出空。
#
# 这只用于存在性判断。注意 pref 在 Linux RPDB 里**不是**唯一键：同族同表可以
# 有多条规则共享同一优先级，所以删除不能只靠它，见 _del_ip_rule。
# $1: 族参数  $2: fwmark  $3: table id
_ip_rule_pref() {
  _ip_rule "$1" show 2>/dev/null \
    | command grep -E "$(ip_rule_pattern "$2" "$3")" \
    | head -n 1 | cut -d: -f1
}

# $1: 族参数  $2: fwmark  $3: table id
_has_ip_rule() {
  [ -n "$(_ip_rule_pref "$1" "$2" "$3")" ]
}

# $1: 族参数  $2: table id
_has_ip_route() {
  _ip_route "$1" show table "$2" 2>/dev/null | command grep -q "local default dev lo"
}

# $1: table name
has_nft_table() {
  nft_cmd list table inet "$1" >/dev/null 2>&1
}

# -------------------------------------------------------------------------
# 幂等操作封装
# -------------------------------------------------------------------------

# 规则显式打上 protocol kernel。
# systemd-networkd 的 ManageForeignRoutingPolicyRules 默认为 yes，启动或重配时会
# 删除所有"不在 .network 文件里且 proto 不是 kernel"的规则。iproute2 默认把规则
# 标成 proto unspec，于是一旦 networkd 被重启（典型场景：apt 升级 systemd 后
# needrestart 重启服务），fwmark 规则会被静默删除——nft 仍在打 mark，但没有任何
# 规则把它导入表 XTP_TABLE_ID，被标记的包改走默认路由直连出网，透明代理失效而
# 服务本身看起来完全正常。proto kernel 在 networkd 的豁免名单里，可避免此问题。
#
# 老版本 iproute2 的 `ip rule add` 不认 protocol 关键字。此时回退到原命令保证规则
# 仍能建立，但必须把"保护未生效"喊出来：降级会静默丢失防护，只写一条日志等于下次
# 网络工具重启后故障重演。回退失败则返回非零，由调用方（set -e）中止 setup。
# 注意已有规则不会被自动迁移——早于本改动建立的规则 proto 仍是 unspec，需先
# `ip rule del` 再重跑 setup（或重启设备）才会带上新 proto。
# $1: 族参数  $2: 族名  $3: fwmark  $4: table id
_add_ip_rule() {
  local err
  if ! _has_ip_rule "$1" "$3" "$4"; then
    if err=$(_ip_rule "$1" add fwmark "$3" table "$4" protocol kernel 2>&1); then
      return 0
    fi

    printf 'warning: failed to add %s rule with protocol kernel: %s\n' "$2" "$err" >&2

    if _ip_rule "$1" add fwmark "$3" table "$4"; then
      printf 'warning: %s rule added without protocol kernel; systemd-networkd may remove it\n' \
        "$2" >&2
    else
      return 1
    fi
  fi
}

# 只删除由 ip_rule_pattern 精确定位到的那一条。
#
# 为什么不能只按 pref 删：Linux RPDB 的 pref 不是唯一键，同族同表允许多条规则
# 共享同一优先级（实测 iproute2 6.18 可以 `ip rule add pref 33000 ...` 两次），
# 而 `ip rule del pref N` 删的是该优先级里排在最前面的那条，未必是我们的。
#
# 所以：先取一次完整快照，定位规范规则 → 若该 pref 在快照里不唯一，告警并跳过
# （宁可不删，也不误删别人的规则）；唯一时才删，且删除命令同时带上 pref、
# fwmark 与 table，让内核再核对一遍它能核对的字段（快照之后若该 pref 被别的
# 规则顶替，这层核对会挡住）。快照与删除不是原子操作，不对"期间别的进程改
# 规则"做完整保证。
# $1: 族参数  $2: 族名  $3: fwmark  $4: table id
_del_ip_rule() {
  local snap line pref shared
  snap=$(_ip_rule "$1" show 2>/dev/null)
  line=$(printf '%s\n' "$snap" \
    | command grep -E "$(ip_rule_pattern "$3" "$4")" | head -n 1)
  [ -n "$line" ] || return 0
  pref=${line%%:*}
  shared=$(printf '%s\n' "$snap" | command grep -c "^${pref}:")
  if [ "$shared" -ne 1 ]; then
    printf 'xtp-rs: warning: %s %s policy rules share pref %s; not deleting (remove the conflicting rule manually)\n' \
      "$shared" "$2" "$pref" >&2
    return 0
  fi
  _ip_rule "$1" del pref "$pref" fwmark "$3" table "$4"
}

# $1: 族参数  $2: table id
_add_ip_route() {
  if ! _has_ip_route "$1" "$2"; then
    _ip_route "$1" add local default dev lo table "$2"
  fi
}

_del_ip_route() {
  if _has_ip_route "$1" "$2"; then
    _ip_route "$1" del local default dev lo table "$2"
  fi
}

# $1: fwmark  $2: table id
add_ip_rule()  { _add_ip_rule "" IPv4 "$1" "$2"; }
del_ip_rule()  { _del_ip_rule "" IPv4 "$1" "$2"; }
add_ip_route() { _add_ip_route "" "$1"; }
del_ip_route() { _del_ip_route "" "$1"; }

# 同 add_ip_rule，IPv6 侧同理（networkd 对 v4/v6 规则一视同仁地清理）
add_ip6_rule()  { _add_ip_rule -6 IPv6 "$1" "$2"; }
del_ip6_rule()  { _del_ip_rule -6 IPv6 "$1" "$2"; }
add_ip6_route() { _add_ip_route -6 "$1"; }
del_ip6_route() { _del_ip_route -6 "$1"; }

# -------------------------------------------------------------------------
# 网络事件后补回策略路由（OpenWrt hotplug 钩子调用，见 restore-rules.sh）
# -------------------------------------------------------------------------
# 为什么会被删：netifd 每次以新进程启动（`service network restart` = stop +
# start，新起一个 /sbin/netifd）都会在 config_init_rules() → iprule_update_start()
# 里调 system_flush_iprules()，dump 出 v4/v6 的 ip rule 逐条 RTM_DELRULE，再补回
# 0/local、32766/main、32767/default 三条。过滤函数 check_rule() 恒返回 true，
# 不看 proto 也不看 pref，所以 _add_ip_rule 打的 protocol kernel 在这里没有豁免
# （那是 systemd-networkd 的名单）。
#
# 表 XTP_TABLE_ID 里的 local 路由不受影响——netifd 清路由按设备 ifindex 走，lo
# 不会被拆——于是 nft 还在打标，包却回落到 main 表直连出网：代理静默失效而网络
# 看起来完全正常。补回时仍然先 route 后 rule，理由同 setup。
#
# 只在 nft 表还在时才补：unsetup 会删掉该表，拿它当哨兵，否则 `service xtp-rs
# stop` 之后任何一次 ifup 都会把规则加回一个已删的表，留下悬空规则。
restore_policy_routing() {
  local restored=0

  has_nft_table "$XTP_TABLE_NAME" || return 0

  _has_ip_rule "" "$XTP_FWMARK" "$XTP_TABLE_ID" || restored=1
  add_ip_route "$XTP_TABLE_ID"
  add_ip_rule "$XTP_FWMARK" "$XTP_TABLE_ID"

  # 无 IPv6 栈的内核（CONFIG_IPV6=n、ipv6.disable=1）上 `ip -6` 一律失败，跳过
  # 而不是每次 ifup 都刷告警。
  if _ip_rule -6 show >/dev/null 2>&1; then
    _has_ip_rule -6 "$XTP_FWMARK" "$XTP_TABLE_ID" || restored=1
    add_ip6_route "$XTP_TABLE_ID" || true
    add_ip6_rule "$XTP_FWMARK" "$XTP_TABLE_ID" || true
  fi

  # 只在真的补了东西时留痕：这条日志是"代理刚才静默失效过"的唯一现场。
  if [ "$restored" = 1 ] && command -v logger >/dev/null 2>&1; then
    logger -t xtp-rs "policy routing rule restored after network event"
  fi
}

# 加载 nft 规则（备份旧表 → 删旧表 → 从 stdin 读取新规则；失败则回滚旧表）
# 用法: load_nft_table "$XTP_TABLE_NAME" <<'EOF' ... EOF
#
# 为什么要备份：nft 的单个事务是原子的，但"先删旧表、再加载新表"是两个事务。
# 新规则里只要有内核不支持的表达式（典型：5.9 之前的内核不支持在 prerouting
# 用 reject，报 Operation not supported），删除已经提交、加载却整体失败，
# 结果是透明代理规则全部消失——表现为代理静默失效而服务看起来正常。
# 故加载失败时把删除前的表重新灌回去，把"规则消失"降级为"规则未更新 + 报错"。
load_nft_table() {
  local name="$1" tmp backup
  tmp="$(mktemp "${TMPDIR:-/tmp}/xtp-rs-nft.XXXXXX")" || return 1
  backup="${tmp}.bak"
  # 先把 stdin 落盘：后面要失败重试，且 nft 只接受一次 stdin
  if ! cat > "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  if has_nft_table "$name"; then
    # 备份失败不阻断（最坏情况是没有回滚能力），但要让调用方知道
    nft_cmd list table inet "$name" > "$backup" 2>/dev/null || rm -f "$backup"
    nft_cmd delete table inet "$name" 2>/dev/null || true
  fi
  if nft_cmd -f "$tmp"; then
    rm -f "$tmp" "$backup"
    return 0
  fi
  printf 'warning: failed to load nftables table %s, rolling back\n' "$name" >&2
  if [ -s "$backup" ] && ! nft_cmd -f "$backup"; then
    printf 'warning: rollback of table %s also failed, proxy rules are MISSING until setup re-runs successfully\n' "$name" >&2
  fi
  rm -f "$tmp" "$backup"
  return 1
}

del_nft_table() {
  if has_nft_table "$1"; then
    nft_cmd delete table inet "$1"
  fi
}
