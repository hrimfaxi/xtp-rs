#!/bin/sh
# vim: set sw=2 ts=2 et:

set -eu

# 加载同目录下的公共库
. "$(dirname "$0")/common.sh"

# -------------------------------------------------------------------------
# 0. 获取代理入口接口名和本机 IPv4 地址
# -------------------------------------------------------------------------
# TPROXY 仅应在指定入口接口上拦截流量，避免非预期接口（如 WAN、VPN、
# Docker bridge）的流量被误截获。可通过环境变量 XTP_PROXY_INGRESS_IFACES
# 指定多个接口（空格分隔），未设置时自动从 uci 获取 network.lan.device，
# 最终 fallback 到自动检测第一个物理网络接口。
# -------------------------------------------------------------------------
XTP_PROXY_INGRESS_IFACES="${XTP_PROXY_INGRESS_IFACES:-}"
if [ -z "$XTP_PROXY_INGRESS_IFACES" ] && command -v uci >/dev/null 2>&1; then
  XTP_PROXY_INGRESS_IFACES="$(uci -q get network.lan.device || true)"
fi
# 自动检测：排除回环、VPN、Docker、虚拟网桥等非物理接口
if [ -z "$XTP_PROXY_INGRESS_IFACES" ]; then
  XTP_PROXY_INGRESS_IFACES="$(
    ip_cmd -o link show up 2>/dev/null \
      | awk '{print $2}' | sed 's/://' \
      | grep -vE '^(lo|docker|virbr|br-|veth|tun|tap|wg|tailscale)' \
      | head -1
  )"
fi
: "${XTP_PROXY_INGRESS_IFACES:=br-lan}"

# 关闭 glob 展开，防止变量中的通配符被误展开为文件名
set -f

# 校验接口名称合法性，生成 nft 集合格式："br-lan", "br-guest"
XTP_PROXY_INGRESS_IFACES_NFT=""
for _iface in $XTP_PROXY_INGRESS_IFACES; do
  case "$_iface" in
    *[![:alnum:]_.:-]*|'')
      echo "xtp-rs: invalid ingress interface name: $_iface" >&2
      exit 1
      ;;
  esac
  # 接口可能尚未创建（VPN、动态 bridge 等），仅警告不阻断
  if ! ip_cmd link show dev "$_iface" >/dev/null 2>&1; then
    echo "xtp-rs: warning: ingress interface not present yet: $_iface" >&2
  fi
  if [ -n "$XTP_PROXY_INGRESS_IFACES_NFT" ]; then
    XTP_PROXY_INGRESS_IFACES_NFT="${XTP_PROXY_INGRESS_IFACES_NFT}, "
  fi
  XTP_PROXY_INGRESS_IFACES_NFT="${XTP_PROXY_INGRESS_IFACES_NFT}\"${_iface}\""
done

set +f

# 自动收集当前系统上所有非回环、非链路本地的 IPv4 地址，并将其加入
# local_ip，避免发往路由器本机服务的流量再次进入透明代理路径。
#
# 可能一个都没有：开机时 LAN 地址还没拿到（DHCP/PPPoE 仍在协商）、或 LAN 只有
# IPv6。此时必须省掉整个 elements 属性，空块会让整张表加载失败（nft 语法错），
# 表现为"服务在跑但一条规则都没有"。
LOCAL_IPV4_LIST="$(
  ip_cmd -4 -o addr show 2>/dev/null \
    | awk '
        {
          split($4, a, "/");
          ip = a[1];
          if (ip !~ /^127\./ && ip !~ /^169\.254\./) {
            print ip
          }
        }
      ' \
    | sort -u
)"
LOCAL_IPV4_SET_ELEMENTS="$(nft_set_elements "$LOCAL_IPV4_LIST")"

# -------------------------------------------------------------------------
# 额外保留 IP（追加进 reserved_ip 集合，强制直连）
# -------------------------------------------------------------------------
# 在下方内置保留网段之外，允许用户追加自定义直连地址（如上游 VPN IP、
# 内网服务器、指定公网 IP），这些目的地址不进入 TPROXY。
# 取值优先级与 tcp_ports / udp_ports 相同：环境变量 XTP_EXT_RESERVED_IP >
# uci 选项 xtp-rs.main.ext_reserved_ip（/etc/config/xtp-rs）> 默认为空。
# 格式：空白、逗号或分号分隔的 IPv4 地址或 CIDR 网段（如 192.168.9.0/24）；
# UCI 侧也可用 list 语法逐条定义（uci get 会以空格连接各条目，处理方式
# 相同）。非法项忽略并告警。改动后需重跑本脚本（或重启服务）才会生效。
# -------------------------------------------------------------------------
XTP_EXT_RESERVED_IP="${XTP_EXT_RESERVED_IP:-}"
if [ -z "$XTP_EXT_RESERVED_IP" ] && command -v uci >/dev/null 2>&1; then
  XTP_EXT_RESERVED_IP="$(uci -q get xtp-rs.main.ext_reserved_ip || true)"
fi

# 归一化与校验辅助函数（is_valid_ipv4_cidr / normalize_ip_cidr_list /
# set_elements_nft / normalize_port_list）已移至 common.sh。

# 构建 reserved_ip 元素列表（内置保留网段 + 用户追加的 ext_reserved_ip）
# ==============================================================
# 私有地址、保留地址、以及需要直连（不经过代理）的特定服务器 IP
# ==============================================================
RESERVED_IP_ELEMENTS="      10.0.0.0/8,
      100.64.0.0/10,
      127.0.0.0/8,
      169.254.0.0/16,
      172.16.0.0/12,
      192.0.0.0/24,
      224.0.0.0/4,
      240.0.0.0/4,"

EXT_RESERVED_IP_LIST="$(normalize_ip_cidr_list "$XTP_EXT_RESERVED_IP")"
if [ -n "$EXT_RESERVED_IP_LIST" ]; then
  RESERVED_IP_ELEMENTS="$RESERVED_IP_ELEMENTS
$(set_elements_nft "$EXT_RESERVED_IP_LIST")"
fi

# -------------------------------------------------------------------------
# 可选：源 IP 直连（根据源地址跳过 TPROXY，如内网管理段）
# -------------------------------------------------------------------------
# 在 prerouting / output 链中，源地址命中列表的流量提前 return，不进入
# TPROXY，保持正常转发路径（fw4 flowtable 软/硬 offload 得以生效）。
# 适用于整个网段不需要代理的场景（如管理网段、监控网段）。
# 取值优先级与 ext_reserved_ip 相同：环境变量 XTP_BYPASS_SADDR >
# uci 选项 xtp-rs.main.bypass_saddr（/etc/config/xtp-rs）> 默认为空。
# 格式与校验方式同 ext_reserved_ip：空白、逗号或分号分隔的 IPv4 地址或
# CIDR 网段（如 10.2.1.0/24）；UCI 侧也可用 list 语法逐条定义，uci get
# 会以空格连接各条目，处理方式相同。非法项忽略并告警。改动后需重跑本
# 脚本（或重启服务）才会生效。
# -------------------------------------------------------------------------
XTP_BYPASS_SADDR="${XTP_BYPASS_SADDR:-}"
if [ -z "$XTP_BYPASS_SADDR" ] && command -v uci >/dev/null 2>&1; then
  XTP_BYPASS_SADDR="$(uci -q get xtp-rs.main.bypass_saddr || true)"
fi

BYPASS_SADDR_LIST="$(normalize_ip_cidr_list "$XTP_BYPASS_SADDR")"

# 规则生成函数 saddr_bypass_rules_nft 见 common.sh（与 set_elements_nft 对称）。
BYPASS_SADDR_RULES=""
[ -z "$BYPASS_SADDR_LIST" ] || {
  BYPASS_SADDR_RULES="$(saddr_bypass_rules_nft "$BYPASS_SADDR_LIST")"
}

# -------------------------------------------------------------------------
# 可选：中国大陆 IP（IPv4 + IPv6）目的地址直连（不经过 TPROXY）
# -------------------------------------------------------------------------
# 开启 XTP_BYPASS_CHNROUTE=1 后，目的地址命中 china_ips（IPv4）/
# china_ip6s（IPv6）集合的流量在 prerouting / output 中提前 return，
# 保持正常转发路径：
#   - 国内流量不再被代理，延迟与 CPU 开销显著降低；
#   - 这些流重新走 FORWARD 路径，fw4 flowtable 软/硬 offload 得以生效。
#     （TPROXY 截走的流会被导入本机 input 路径，永远到不了 forward hook，
#      对这些流 nat offload 是无效的。）
# 列表由 update-chnroute.sh 下载生成（建议加入 cron 定期刷新），本脚本只
# 消费不下载，开机不依赖网络；文件缺失或不是以 set china_ips 开头时仅警告并
# 跳过对应规则。语法/类型损坏的文件要到 nft 加载阶段才会暴露，此时按下方
# load_nft_table 的回滚逻辑保留旧规则并报错。两个地址族相互独立：任一列表
# 缺失只跳过对应规则。更新列表后需重跑本脚本（或重启 xtp-rs 服务）才会生效。
#
# 开关取值优先级：环境变量 XTP_BYPASS_CHNROUTE > uci 选项
# xtp-rs.main.bypass_chnroute（/etc/config/xtp-rs）> 默认关闭。
# -------------------------------------------------------------------------
XTP_BYPASS_CHNROUTE="${XTP_BYPASS_CHNROUTE:-}"
if [ -z "$XTP_BYPASS_CHNROUTE" ] && command -v uci >/dev/null 2>&1; then
  XTP_BYPASS_CHNROUTE="$(uci -q get xtp-rs.main.bypass_chnroute || true)"
fi
# 归一化布尔值（兼容 true/yes/on 等写法），防止 uci 侧填入意外值
case "$XTP_BYPASS_CHNROUTE" in
  1|true|yes|on) XTP_BYPASS_CHNROUTE=1 ;;
  *) XTP_BYPASS_CHNROUTE=0 ;;
esac
CHNROUTE_NFT_FILE="${XTP_CHNROUTE_FILE:-/etc/xtp-rs/chnroute.nft}"
CHNROUTE6_NFT_FILE="${XTP_CHNROUTE6_FILE:-/etc/xtp-rs/chnroute6.nft}"

# -------------------------------------------------------------------------
# 可选：禁止发往境外地址的 QUIC（UDP/443）
# -------------------------------------------------------------------------
# 开启 XTP_BAN_FOREIGN_QUIC=1 后，prerouting / output 链中目的地址不在
# china_ips（IPv4）/ china_ip6s（IPv6）集合内的 UDP/443 包直接拒绝，回
# ICMP / ICMPv6 port-unreachable，迫使浏览器等客户端立刻回落 TCP
# （TCP/443 仍在代理范围内，境外站点因此统一走 TCP 代理）。
#
# 适用场景：客户端优先使用 QUIC（UDP/443）直连，导致境外流量绕过代理；
# 或 UDP 走代理不稳定，希望强制回落 TCP。
#
# 规则位置在 TPROXY 规则之前：即使 udp_ports 含 443，境外 QUIC 也会被拒绝
# 而不会进入代理。国内 QUIC 命中 china_ips / china_ip6s 故跳过；内网与保留
# 地址在更前面的规则里已 return；xtp-rs 自身出站（mark = XTP_BYPASS_MARK）
# 同样先 return，上游隧道不受影响。
#
# 依赖与 bypass_chnroute 相同：先跑 update-chnroute.sh 生成列表。两个地址族
# 相互独立，任一列表缺失只跳过对应规则并告警。
#
# 动作（XTP_BAN_FOREIGN_QUIC_ACTION / uci xtp-rs.main.ban_foreign_quic_action）：
#   auto（默认）reject 失败时自动降级为 drop —— 5.9 之前的内核不支持在
#               prerouting hook 使用 nftables reject（整表加载会失败），
#               自动降级让它在这类内核上仍可用，只是少了 ICMP 提示；
#   reject     强制 reject（回 ICMP / ICMPv6 port-unreachable，回落最快）；
#   drop       强制 drop（丢包，客户端要等 QUIC 握手超时才回落 TCP）。
# 注意：动作只影响命中规则的包，是否回落 TCP 由客户端实现决定；且规则匹配
# 的是所有 UDP/443（不只 QUIC），其它用 443 的 UDP 协议同样被拒。
#
# 开关取值优先级：环境变量 XTP_BAN_FOREIGN_QUIC > uci 选项
# xtp-rs.main.ban_foreign_quic（/etc/config/xtp-rs）> 默认关闭。
# -------------------------------------------------------------------------
XTP_BAN_FOREIGN_QUIC="${XTP_BAN_FOREIGN_QUIC:-}"
if [ -z "$XTP_BAN_FOREIGN_QUIC" ] && command -v uci >/dev/null 2>&1; then
  XTP_BAN_FOREIGN_QUIC="$(uci -q get xtp-rs.main.ban_foreign_quic || true)"
fi
case "$XTP_BAN_FOREIGN_QUIC" in
  1|true|yes|on) XTP_BAN_FOREIGN_QUIC=1 ;;
  *) XTP_BAN_FOREIGN_QUIC=0 ;;
esac

XTP_BAN_FOREIGN_QUIC_ACTION="${XTP_BAN_FOREIGN_QUIC_ACTION:-}"
if [ -z "$XTP_BAN_FOREIGN_QUIC_ACTION" ] && command -v uci >/dev/null 2>&1; then
  XTP_BAN_FOREIGN_QUIC_ACTION="$(uci -q get xtp-rs.main.ban_foreign_quic_action || true)"
fi
case "$XTP_BAN_FOREIGN_QUIC_ACTION" in
  ''|auto|AUTO) XTP_BAN_FOREIGN_QUIC_ACTION=auto ;;
  reject|drop) ;;
  *)
    echo "xtp-rs: warning: invalid ban_foreign_quic_action '$XTP_BAN_FOREIGN_QUIC_ACTION' (expect auto|reject|drop), falling back to auto" >&2
    XTP_BAN_FOREIGN_QUIC_ACTION=auto
    ;;
esac
# 生成的规则里实际使用的动作；auto 先按 reject 生成，加载失败再整体降级为 drop
BAN_QUIC_ACTION=reject
if [ "$XTP_BAN_FOREIGN_QUIC" = "1" ] && [ "$XTP_BAN_FOREIGN_QUIC_ACTION" = "drop" ]; then
  BAN_QUIC_ACTION=drop
fi

# china_ips / china_ip6s 集合的可用性单独判定：bypass_chnroute（直连）与
# ban_foreign_quic（拒绝境外 QUIC）都依赖它们，任一开关需要时只 include 一次
# ——同一张表里重复定义同名 set 会让整张表加载失败。
CHNROUTE_V4_OK=0
CHNROUTE_V6_OK=0
if [ -s "$CHNROUTE_NFT_FILE" ] && grep -q '^set china_ips' "$CHNROUTE_NFT_FILE"; then
  CHNROUTE_V4_OK=1
fi
if [ -s "$CHNROUTE6_NFT_FILE" ] && grep -q '^set china_ip6s' "$CHNROUTE6_NFT_FILE"; then
  CHNROUTE_V6_OK=1
fi

CHNROUTE_INCLUDE=""
CHNROUTE_RETURN=""
CHNROUTE6_INCLUDE=""
CHNROUTE6_RETURN=""
BAN_QUIC_V4_RULE=""
BAN_QUIC_V6_RULE=""
if [ "$XTP_BYPASS_CHNROUTE" = "1" ] || [ "$XTP_BAN_FOREIGN_QUIC" = "1" ]; then
  # 告警里只列真正开启的开关，避免只开 ban_foreign_quic 时被告知
  # bypass_chnroute 失效
  CHNROUTE_SWITCHES=""
  if [ "$XTP_BYPASS_CHNROUTE" = "1" ]; then
    CHNROUTE_SWITCHES="XTP_BYPASS_CHNROUTE=1"
  fi
  if [ "$XTP_BAN_FOREIGN_QUIC" = "1" ]; then
    CHNROUTE_SWITCHES="${CHNROUTE_SWITCHES:+${CHNROUTE_SWITCHES}, }XTP_BAN_FOREIGN_QUIC=1"
  fi

  if [ "$CHNROUTE_V4_OK" = "1" ]; then
    CHNROUTE_INCLUDE="include \"${CHNROUTE_NFT_FILE}\""
    if [ "$XTP_BYPASS_CHNROUTE" = "1" ]; then
      CHNROUTE_RETURN="ip daddr @china_ips counter return"
    fi
    if [ "$XTP_BAN_FOREIGN_QUIC" = "1" ]; then
      # 排除项复用 reserved_ip，另外必须显式排除 192.168.0.0/16：内网 UDP 走
      # 上面的 lan_udp_ports 子链，命中 udp_ports（默认含 443）后 return 回
      # 父链，正好落到本规则上，而 192.168/16 不在 reserved_ip 里（内网 UDP
      # 命中 proxied 端口时要能被代理，所以不能把它塞进 reserved_ip），
      # 不排除就会把内网 QUIC 误判成"境外"拒绝。
      # 保留网段与 local_ip 其实都在前面的 return 里已放行，这里再引用一次
      # reserved_ip 是为了让规则自身成立，避免以后调整规则顺序时静默误拒内网。
      if [ "$BAN_QUIC_ACTION" = "drop" ]; then
        BAN_QUIC_V4_RULE="ip daddr != @china_ips ip daddr != @reserved_ip ip daddr != 192.168.0.0/16 udp dport 443 counter drop"
      else
        BAN_QUIC_V4_RULE="ip daddr != @china_ips ip daddr != @reserved_ip ip daddr != 192.168.0.0/16 udp dport 443 counter reject with icmp port-unreachable"
      fi
    fi
  else
    echo "xtp-rs: warning: ${CHNROUTE_SWITCHES} but $CHNROUTE_NFT_FILE is missing or invalid, IPv4 rules disabled; run update-chnroute.sh first" >&2
  fi

  if [ "$CHNROUTE_V6_OK" = "1" ]; then
    CHNROUTE6_INCLUDE="include \"${CHNROUTE6_NFT_FILE}\""
    if [ "$XTP_BYPASS_CHNROUTE" = "1" ]; then
      CHNROUTE6_RETURN="ip6 daddr @china_ip6s counter return"
    fi
    if [ "$XTP_BAN_FOREIGN_QUIC" = "1" ]; then
      # 同 IPv4：复用 reserved_ip6 排除保留地址，并显式排除 fd00::/8（内网 ULA）：
      # fd00::/8 与 192.168.0.0/16 对称，刻意不在 reserved_ip6 里（以便内网 UDP 命中
      # xtp_udp_ports 时能走 lan_udp_ports 进入代理），不排除会把内网 QUIC 误判成"境外"拒绝。
      if [ "$BAN_QUIC_ACTION" = "drop" ]; then
        BAN_QUIC_V6_RULE="ip6 daddr != @china_ip6s ip6 daddr != @reserved_ip6 ip6 daddr != fd00::/8 udp dport 443 counter drop"
      else
        BAN_QUIC_V6_RULE="ip6 daddr != @china_ip6s ip6 daddr != @reserved_ip6 ip6 daddr != fd00::/8 udp dport 443 counter reject with icmpv6 port-unreachable"
      fi
    fi
  else
    echo "xtp-rs: warning: ${CHNROUTE_SWITCHES} but $CHNROUTE6_NFT_FILE is missing or invalid, IPv6 rules disabled; run update-chnroute.sh first" >&2
  fi
fi

# -------------------------------------------------------------------------
# 待代理端口配置（TCP / UDP 目的端口）
# -------------------------------------------------------------------------
# 默认拦截 TCP 80/443、UDP 53/443。端口列表可配置，取值优先级与
# bypass_chnroute 相同：环境变量 XTP_TCP_PORTS / XTP_UDP_PORTS >
# uci 选项 xtp-rs.main.tcp_ports / udp_ports（/etc/config/xtp-rs）>
# 内置默认值。未安装 uci 的系统自动使用环境变量或内置默认值。
# 列表为空白、逗号或分号分隔的端口号（1-65535）；非法项忽略并告警，
# 全部无效时回退默认值（归一化函数 normalize_port_list 见 common.sh）。
#
# 「不代理某协议」需显式写 none（大小写不敏感）：此时对应的 nft 集合不带
# elements，引用它的规则永不命中，等于该协议不进入 TPROXY。空值仍是"用
# 内置默认值"——否则未安装 uci 的系统在没设环境变量时会静默变成"什么都不
# 代理"，而表面上服务一切正常。
#   XTP_UDP_PORTS=none        → 完全不代理 UDP（内网 UDP 也随之全直连）
#   XTP_TCP_PORTS=none        → 完全不代理 TCP
# 注意 nft 不接受空的 elements 块（elements = { } 会加载失败），故只能用
# 省略 elements 的方式表达空集合。
# 改动后需重跑本脚本（或重启 xtp-rs 服务）才会生效。
# -------------------------------------------------------------------------
XTP_TCP_PORTS="${XTP_TCP_PORTS:-}"
if [ -z "$XTP_TCP_PORTS" ] && command -v uci >/dev/null 2>&1; then
  XTP_TCP_PORTS="$(uci -q get xtp-rs.main.tcp_ports || true)"
fi
XTP_UDP_PORTS="${XTP_UDP_PORTS:-}"
if [ -z "$XTP_UDP_PORTS" ] && command -v uci >/dev/null 2>&1; then
  XTP_UDP_PORTS="$(uci -q get xtp-rs.main.udp_ports || true)"
fi

XTP_TCP_PORT_LIST=""
XTP_UDP_PORT_LIST=""
if is_ports_none "$XTP_TCP_PORTS"; then
  echo "xtp-rs: info: tcp_ports=none, TCP transparent proxy disabled" >&2
else
  XTP_TCP_PORT_LIST="$(normalize_port_list "$XTP_TCP_PORTS" "80 443")"
  if [ -z "$XTP_TCP_PORT_LIST" ]; then
    echo "xtp-rs: warning: no valid TCP ports configured, falling back to defaults: 80 443" >&2
    XTP_TCP_PORT_LIST="80 443"
  fi
fi
if is_ports_none "$XTP_UDP_PORTS"; then
  echo "xtp-rs: info: udp_ports=none, UDP transparent proxy disabled" >&2
else
  XTP_UDP_PORT_LIST="$(normalize_port_list "$XTP_UDP_PORTS" "53 443")"
  if [ -z "$XTP_UDP_PORT_LIST" ]; then
    echo "xtp-rs: warning: no valid UDP ports configured, falling back to defaults: 53 443" >&2
    XTP_UDP_PORT_LIST="53 443"
  fi
fi

TCP_PORT_SET_ELEMENTS="$(nft_set_elements "$XTP_TCP_PORT_LIST")"
UDP_PORT_SET_ELEMENTS="$(nft_set_elements "$XTP_UDP_PORT_LIST")"

# ban_foreign_quic 把境外 QUIC 挡下后，客户端会改试 TCP/443 —— 若 TCP 443
# 不在代理端口内，回落的那条连接是直连出去的，等于"拦了 QUIC 又没接管 TCP"
if [ "$XTP_BAN_FOREIGN_QUIC" = "1" ]; then
  case " ${XTP_TCP_PORT_LIST} " in
    *" 443 "*) ;;
    *) echo "xtp-rs: warning: ban_foreign_quic=1 but TCP/443 is not in tcp_ports; clients falling back to TCP will connect directly, not through the proxy" >&2 ;;
  esac
fi

# -------------------------------------------------------------------------
# 可选：按进程属主（uid）跳过代理（防环路的替代方案）
# -------------------------------------------------------------------------
# output 链中，属主为指定用户/uid 的本机出站流量提前 return，不进入
# TPROXY。适用于让 xtp-rs 以专用用户运行、出站 socket 未设置
# XTP_BYPASS_MARK（config.toml 的 fwmark）的场景，同样可避免代理流量
# 被再次劫持形成环路。
# 取值优先级：环境变量 XTP_BYPASS_SKUID > uci 选项
# xtp-rs.main.bypass_skuid（/etc/config/xtp-rs）> 默认为空（关闭）。
# 取值为数字 uid 或用户名：用户名在应用规则时通过 id -u 解析为数字
# uid，用户不存在时告警并忽略。改动后需重跑本脚本（或重启服务）才会
# 生效。
# -------------------------------------------------------------------------
XTP_BYPASS_SKUID="${XTP_BYPASS_SKUID:-}"
if [ -z "$XTP_BYPASS_SKUID" ] && command -v uci >/dev/null 2>&1; then
  XTP_BYPASS_SKUID="$(uci -q get xtp-rs.main.bypass_skuid || true)"
fi

# 校验数字 uid：仅数字且不超过 2147483647（兼容 32 位平台的算术运算）
is_valid_uid() {
  _u="$1"
  case "$_u" in
    *[!0-9]*|'') return 1 ;;
  esac
  [ "$_u" -le 2147483647 ] || return 1
  return 0
}

# 将 bypass_skuid 解析为数字 uid：纯数字直接使用；用户名经 id -u 解析，
# 解析失败（用户不存在等）时告警并忽略。规则中一律写数字 uid，避免
# nft 加载时因名称解析失败导致整表加载失败。
SKUID_BYPASS_RULE=""
if [ -n "$XTP_BYPASS_SKUID" ]; then
  _skuid=""
  case "$XTP_BYPASS_SKUID" in
    *[!0-9]*)
      # 含非数字字符：视为用户名，先过字符白名单再解析
      case "$XTP_BYPASS_SKUID" in
        -*|.*|*[![:alnum:]_.-]*)
          echo "xtp-rs: warning: invalid bypass_skuid ignored: '$XTP_BYPASS_SKUID'" >&2
          ;;
        *)
          if command -v id >/dev/null 2>&1; then
            _skuid="$(id -u "$XTP_BYPASS_SKUID" 2>/dev/null || true)"
          fi
          [ -n "$_skuid" ] || echo "xtp-rs: warning: bypass_skuid user not found, ignored: '$XTP_BYPASS_SKUID'" >&2
          ;;
      esac
      ;;
    *)
      # 纯数字：直接作为 uid
      if is_valid_uid "$XTP_BYPASS_SKUID"; then
        _skuid="$XTP_BYPASS_SKUID"
      else
        echo "xtp-rs: warning: invalid bypass_skuid ignored: '$XTP_BYPASS_SKUID'" >&2
      fi
      ;;
  esac

  # 归一化前导零（007 -> 7），不依赖 nft 对非十进制写法的解析行为
  while [ "$_skuid" != "0" ] && [ "${_skuid#0}" != "$_skuid" ]; do
    _skuid="${_skuid#0}"
  done
  # uid 0 会放行所有 root 进程的本机出站流量，效果上等于关闭本机出站代理
  if [ "$_skuid" = "0" ]; then
    echo "xtp-rs: warning: bypass_skuid=0 will bypass proxy for ALL root-owned local traffic" >&2
  fi

  [ -z "$_skuid" ] || SKUID_BYPASS_RULE="    meta skuid ${_skuid} counter return"
fi

# -------------------------------------------------------------------------
# 1. 路由表（必须先于 rule 添加）
# -------------------------------------------------------------------------
# TPROXY 要求内核认为目标地址是"本机"，因此需要在独立路由表中声明
# local default dev lo。若先加 rule 再加 route，中间状态会导致
# 待代理包（fwmark = XTP_FWMARK）因查无路由而被丢弃。
# -------------------------------------------------------------------------
add_ip_route "$XTP_TABLE_ID"
# 没有 IPv6 栈的内核（CONFIG_IPV6=n、ipv6.disable=1）上这两步必然失败。
# 不能因此整体退出：那样会停在 IPv4 已加一半、nft 还没加载的位置，表现为
# 代理静默不工作。IPv4 侧照常做，IPv6 侧告警后跳过。
#
# 失败状态必须传给第 3 步：策略路由没装上却仍然安装 ip6 TPROXY 规则，IPv6 包会被
# 标记并 tproxy 到 [::1]，又查不到 local 表路由，等于把 IPv6 打死——而日志说的是
# "已禁用"。
IPV6_POLICY_ROUTING_OK=1
add_ip6_route "$XTP_TABLE_ID" || IPV6_POLICY_ROUTING_OK=0

# -------------------------------------------------------------------------
# 2. 策略路由规则（fwmark → 路由表）
# -------------------------------------------------------------------------
add_ip_rule "$XTP_FWMARK" "$XTP_TABLE_ID"
add_ip6_rule "$XTP_FWMARK" "$XTP_TABLE_ID" || IPV6_POLICY_ROUTING_OK=0

if [ "$IPV6_POLICY_ROUTING_OK" = 0 ]; then
  echo "xtp-rs: warning: IPv6 policy routing unavailable, IPv6 transparent proxy disabled" >&2
fi

# 第 3 步里两条 ip6 TPROXY 规则；IPv6 策略路由失败时置空，让 IPv6 走正常转发。
IP6_TPROXY_TCP_RULE=""
IP6_TPROXY_UDP_RULE=""
if [ "$IPV6_POLICY_ROUTING_OK" = 1 ]; then
  IP6_TPROXY_TCP_RULE="meta l4proto tcp th dport @xtp_tcp_ports meta mark set ${XTP_FWMARK} tproxy ip6 to [::1]:${XTP_TPROXY_PORT} accept"
  IP6_TPROXY_UDP_RULE="meta l4proto udp th dport @xtp_udp_ports meta mark set ${XTP_FWMARK} tproxy ip6 to [::1]:${XTP_TPROXY_PORT} accept"
fi

# -------------------------------------------------------------------------
# 3. nftables 透明代理规则
# -------------------------------------------------------------------------
# tproxy / socket 是 nft 表达式，分别由内核模块 nft_tproxy / nft_socket 提供；
# 缺模块时整张表加载失败。先尝试加载，失败则提示。
#
# 下面的 modprobe 只在 procd（OpenWrt）或手工 root 执行时有效。systemd 部署下
# 本脚本由 xtp-rs.service 的 ExecStartPost 调用，继承该服务的沙盒：capabilities
# 里没有 CAP_SYS_MODULE、NoNewPrivileges=yes、SystemCallFilter 屏蔽 @privileged，
# 加载模块必然失败。故 systemd 需靠 /etc/modules-load.d/xtp-rs.conf 预加载，
# 报错时把这条路指出来，否则只会看到"装包"这一条误导性提示。
for _mod in nft_tproxy nft_socket; do
  [ -d "/sys/module/$_mod" ] || modprobe "$_mod" 2>/dev/null || true
  if [ ! -d "/sys/module/$_mod" ]; then
    echo "xtp-rs: kernel module $_mod not available, install kmod-nft-${_mod#nft_}" >&2
    echo "xtp-rs:   already installed? preload it: echo $_mod >> /etc/modules-load.d/xtp-rs.conf && modprobe $_mod" >&2
    echo "xtp-rs:   (this script cannot modprobe on systemd: the unit sandbox has no CAP_SYS_MODULE)" >&2
    exit 1
  fi
done

# divert 规则要用 nft 的 `socket wildcard` 键，需要 kernel >= 5.10（NFT_SOCKET_WILDCARD
# 自 v5.10 才有，v4.19 / 5.4 / 5.9 的 nft_socket 只有 transparent 与 mark）且 nft 用户态
# 同步支持。用 nft -c 实测而不是比版本号：-c 只校验不提交，不留探测表。不支持就整条
# 省略 —— 它只是短路径优化，省略后已建立连接的首包重新命中下方 TPROXY 规则。
#
# 两点别改：探测文本必须多行（单行以 `}` 紧跟规则结尾是语法错误，会让探测恒失败、
# divert 被静默省略）；不要降级成去掉 wildcard 0 的写法（那会连绑 0.0.0.0/:: 的
# transparent socket 一起匹配，机器上别的 tproxy 会被抢走流量）。
SOCKET_DIVERT_RULE=""
_probe_nft='table inet xtp_rs_probe {
  chain c {
    type filter hook prerouting priority mangle;
    meta l4proto tcp socket transparent 1 socket wildcard 0 accept
  }
}'
if _probe_err=$(printf '%s\n' "$_probe_nft" | nft -c -f - 2>&1); then
  SOCKET_DIVERT_RULE="meta l4proto tcp socket transparent 1 socket wildcard 0 meta mark set ${XTP_FWMARK} accept"
else
  echo "xtp-rs: warning: nft 'socket wildcard' unsupported (kernel >= 5.10 required), divert rule omitted" >&2
  echo "xtp-rs:   probe said: $(printf '%s' "$_probe_err" | head -n 1)" >&2
fi

# 规则文本先落到变量：reject 在 5.9 之前的内核上不被 prerouting hook 支持，
# 加载失败时要能降级为 drop 重试一次（见文件末尾）。
RULES_NFT="$(cat <<NFTABLES
#
# XTP-RS 透明代理 (TPROXY) 核心原理

# ==================================
#
# 本 nftables 表配合 Linux TPROXY 内核机制，实现无需修改客户端的透明
# 流量劫持：将发往公网 TCP 目标端口（默认 80/443，可经 uci 配置）的
# 数据包重定向到本地 xtp-rs 监听端口（默认 ${XTP_TPROXY_PORT}），由 xtp-rs 代为
# 建立真实连接。
#
# -------------------------------------------------------------------------
# 【为什么必须配置 ip rule + ip route local】
# -------------------------------------------------------------------------
# TPROXY 与 REDIRECT/NAT 不同：它不修改数据包的目的地址（DNAT），而是
# 在"路由决策后、本地交付前"将包截获给本地进程。这要求内核必须认为该
# 数据包是"发往本机"的，否则不会进入本地输入路径。
#
# 因此需要策略路由配合：
#   1. output / prerouting 链将待代理包标记 fwmark=${XTP_FWMARK}；
#   2. ip rule add fwmark ${XTP_FWMARK} table ${XTP_TABLE_ID} 将标记包导入路由表 ${XTP_TABLE_ID}；
#   3. ip route add local default dev lo table ${XTP_TABLE_ID} 在表 ${XTP_TABLE_ID} 中声明：
#      "无论目的 IP 是什么，都是本地地址"，于是内核将包交给 lo 接口；
#   4. 监听在 [::1]:${XTP_TPROXY_PORT} 的 xtp-rs 通过 TPROXY 套接字接收原始包，
#      并可通过 getsockopt 获取原始目的地址，从而透明代理。
#
# 注意：必须先添加 route 再添加 rule。若 rule 存在而 route 不存在，
# 被标记的包会因查不到路由而被丢弃，可能导致系统网络异常。
#
# -------------------------------------------------------------------------
# 【fwmark ${XTP_FWMARK} —— 待代理流量】
# -------------------------------------------------------------------------
# output 链（route hook）：
#   拦截本机进程发出的 tcp 目标端口（默认 {80,443}，uci 可配置），
#   设置 fwmark=${XTP_FWMARK}。
#   随后该包命中 ip rule → 表 ${XTP_TABLE_ID} → local route → 被 TPROXY 截获到
#   127.0.0.1:${XTP_TPROXY_PORT} 或 [::1]:${XTP_TPROXY_PORT}。
#
# prerouting 链（mangle hook）：
#   对于作为网关时转发的流量（或外部进入本机的流量），同样将 TCP
#   默认端口 {80,443} 与 UDP {53,443} 标记 fwmark=${XTP_FWMARK} 并 TPROXY。
#
# -------------------------------------------------------------------------
# 【fwmark ${XTP_BYPASS_MARK} —— 已代理/绕过流量（防环路）】
# -------------------------------------------------------------------------
# xtp-rs 向外发起真实连接时，应在其出站 socket 上设置 SO_MARK=${XTP_BYPASS_MARK}
#（config.toml 的 fwmark；或通过 iptables/nftables 为 xtp-rs 进程出站流量统一标记）。
# output / prerouting 链中遇到 fwmark=${XTP_BYPASS_MARK} 直接 return，避免代理程序
# 发出的请求再次被自身拦截，形成无限代理环路。
#
# -------------------------------------------------------------------------
# 【divert —— 短路径优化（可选）】
# -------------------------------------------------------------------------
# 已被 TPROXY 接管的连接，内核会为其关联一个 "transparent" 状态的
# socket。prerouting 链中优先检查：
#   socket transparent 1 socket wildcard 0 meta mark set ${XTP_FWMARK} accept
# 若匹配，说明该连接已在代理中，直接标记并放行，跳过后面复杂的规则
# 匹配，降低 CPU 开销。OpenWrt 需安装 kmod-nf-socket / kmod-nft-socket。
# socket wildcard 0 避免误匹配绑定 0.0.0.0/:: 的通配监听 socket。
#
# 这条规则是否出现由 setup 脚本探测决定（kernel >= 5.10 且 nft 用户态支持 wildcard 才写）。
#
# -------------------------------------------------------------------------
# 【保留地址（reserved_ip / reserved_ip6）】
# -------------------------------------------------------------------------
# RFC1918 私有网段、链路本地地址、环回地址，以及用户通过 uci 选项
# xtp-rs.main.ext_reserved_ip 追加的直连网段，均不应进入代理，否则会
# 导致内网服务不可达或流量绕远。
#
# 【192.168.0.0/16 与 fd00::/8 特殊处理】
# -------------------------------------------------------------------------
# 内网 TCP 全部直连（return）；内网 UDP 仅放行命中 xtp_udp_ports 集合的
# 端口（默认 53/443），其余直连。这样 UDP/53（DNS）等仍可被代理/劫持。
# 端口列表可由 uci xtp-rs.main.tcp_ports / udp_ports 自定义。
#
# -------------------------------------------------------------------------
# 【禁止境外 QUIC（可选，ban_foreign_quic）】
# -------------------------------------------------------------------------
# 目的地址不在 china_ips / china_ip6s 内的 UDP/443 一律 reject（回
# ICMP/ICMPv6 port-unreachable），客户端据此立刻回落 TCP，境外站点因此
# 走 TCP 代理而不是用 QUIC 直连绕过代理。规则刻意放在 TPROXY 规则之前：
# 即使 udp_ports 含 443，境外 QUIC 也不会进入代理。未开启时这两行为空。
#
# 排除项复用 reserved_ip / reserved_ip6（保留网段 + ext_reserved_ip），另需
# 显式排除 192.168.0.0/16 与 fd00::/8：内网 UDP 命中 udp_ports 时会从 lan_udp_ports
# 子链 return 回父链，且两者均刻意不在 reserved_ip / reserved_ip6 里（内网 UDP
# 命中 proxied 端口时要能被代理），不排除会把内网 QUIC 误判成"境外"而拒绝。
#

table inet ${XTP_TABLE_NAME} {
  set local_ip {
    type ipv4_addr;
${LOCAL_IPV4_SET_ELEMENTS}
  }

  set reserved_ip {
    type ipv4_addr;
    flags interval;
    elements = {
${RESERVED_IP_ELEMENTS}
    }
  }

  set reserved_ip6 {
    type ipv6_addr;
    flags interval;
    elements = {
      ::1/128,                 # Loopback
      fe80::/10,               # Link-Local
      fc00::/8,                # ULA 前半段；fd00::/8 刻意留给下方内网分流（与 192.168.0.0/16 对称）
    }
  }

  # 待代理 TCP 目的端口（uci xtp-rs.main.tcp_ports，默认 80,443）
  # 配置为 none 时该集合不带 elements：nft 不允许空的 elements 块，而"无元素"
  # 的集合正好表示不代理——引用它的规则永不命中。
  set xtp_tcp_ports {
    type inet_service;
${TCP_PORT_SET_ELEMENTS}
  }

  # 待代理 UDP 目的端口（uci xtp-rs.main.udp_ports，默认 53,443）
  set xtp_udp_ports {
    type inet_service;
${UDP_PORT_SET_ELEMENTS}
  }

${CHNROUTE_INCLUDE}
${CHNROUTE6_INCLUDE}

  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;

    # xtp-rs 自身发起真实上游连接时设置 mark ${XTP_BYPASS_MARK}，防止再次进入 TPROXY。
    # 注意：不能在此 return mark ${XTP_FWMARK}；本机 output 链标记为
    # mark ${XTP_FWMARK} 的首包需要继续命中后面的 TPROXY 规则。
    # 放在最前面：mark 是整数比较，比 iifname 字符串匹配更快。
    meta mark ${XTP_BYPASS_MARK} return

    # 仅代理明确配置的入口接口；未列入集合的 WAN、VPN、Docker 等接口均不进入 TPROXY。
    # 多接口示例：XTP_PROXY_INGRESS_IFACES="br-lan br-guest"
    # lo 必须放行：xtp-rs 出站到本地 SOCKS5（127.0.0.1:20808 等）的包经 output 链
    # 标记 mark ${XTP_BYPASS_MARK} 后走策略路由表 ${XTP_TABLE_ID} 从 lo 回环，响应包从 lo 入站经过此 hook，
    # 若 lo 不在白名单中会被丢弃，导致 xtp-rs 无法连接本地 upstream。
    iifname != { ${XTP_PROXY_INGRESS_IFACES_NFT}, "lo" } return

    # 已被 transparent socket 接管的 TCP 连接：恢复策略路由 mark，不重复 TPROXY
    # openwrt: 需要 kmod-nf-socket 和 kmod-nft-socket 包支持
    ${SOCKET_DIVERT_RULE}

    # 源 IP 直连：命中 uci xtp-rs.main.bypass_saddr 列表的流量提前 return（默认无规则）
${BYPASS_SADDR_RULES}
    ip daddr @local_ip return
    ip daddr @reserved_ip return
    ${CHNROUTE_RETURN}
    meta l4proto tcp ip daddr 192.168.0.0/16 return
    # 内网 UDP：命中 xtp_udp_ports 的端口继续落到下方 TPROXY 规则（DNS 等），
    # 其余内网 UDP 直连。通过跳转子链实现"不在集合中则直连"语义：
    #   - 子链 return 回到父链下一条规则，随即被 TPROXY；
    #   - 子链 accept 终结本表对本包的处理（verdict 上传给父链），
    #     与旧写法 udp dport != 53 return 等价的前提是本链 policy accept
    #     （prerouting / output 均如此，base chain 里的 return 会落到
    #     policy accept）；此写法不依赖集合负匹配（!= @set）这一较新的
    #     内核语法，兼容性更好。
    ip daddr 192.168.0.0/16 meta l4proto udp jump lan_udp_ports
    ip6 daddr @reserved_ip6 return
    ${CHNROUTE6_RETURN}
    meta l4proto tcp ip6 daddr fd00::/8 return
    ip6 daddr fd00::/8 meta l4proto udp jump lan_udp_ports

    # 禁止境外 QUIC（uci xtp-rs.main.ban_foreign_quic，默认关闭）：
    # 内网 / 保留地址已在上面 return，规则内再显式排除 192.168.0.0/16 与 fd00::/8
    # （内网 UDP 命中 udp_ports 时会从 lan_udp_ports 子链 return 回来）。
    # reject 回 port-unreachable 让客户端立即回落 TCP；放在 TPROXY 规则
    # 之前，故 udp_ports 含 443 时境外 QUIC 也不会进入代理。
    # 禁止境外 QUIC 是独立策略（reject/drop，不打 mark、不 tproxy），因此不跟随
    # IPv6 策略路由的成败：它只拦包，不依赖路由表 100。IPv6 策略路由失败时，
    # 这里仍可能拒掉境外 QUIC，而其余 IPv6 流量走正常转发（不再 TPROXY）。
    ${BAN_QUIC_V4_RULE}
    ${BAN_QUIC_V6_RULE}

    meta l4proto tcp th dport @xtp_tcp_ports meta mark set ${XTP_FWMARK} tproxy ip to 127.0.0.1:${XTP_TPROXY_PORT} accept
    ${IP6_TPROXY_TCP_RULE}
    meta l4proto udp th dport @xtp_udp_ports meta mark set ${XTP_FWMARK} tproxy ip to 127.0.0.1:${XTP_TPROXY_PORT} accept
    ${IP6_TPROXY_UDP_RULE}
  }

  chain output {
    type route hook output priority filter; policy accept;
    meta mark ${XTP_BYPASS_MARK} counter return

    # 按进程属主（uid）跳过代理（uci xtp-rs.main.bypass_skuid，默认关闭）：
    # xtp-rs 以专用用户运行且未设置出站 fwmark 时的防环路方案。
${SKUID_BYPASS_RULE}

    # 源 IP 直连：命中 uci xtp-rs.main.bypass_saddr 列表的流量提前 return（默认无规则）
${BYPASS_SADDR_RULES}
    ip daddr @local_ip return
    ip daddr @reserved_ip return
    ${CHNROUTE_RETURN}
    meta l4proto tcp ip daddr 192.168.0.0/16 return
    # 同 prerouting：内网 UDP 命中 xtp_udp_ports 才进入代理，其余直连
    ip daddr 192.168.0.0/16 meta l4proto udp jump lan_udp_ports
    ip6 daddr @reserved_ip6 return
    ${CHNROUTE6_RETURN}
    meta l4proto tcp ip6 daddr fd00::/8 return
    ip6 daddr fd00::/8 meta l4proto udp jump lan_udp_ports

    # 禁止境外 QUIC（uci xtp-rs.main.ban_foreign_quic，默认关闭）：
    # 本机出站同理，迫使本机程序的 QUIC 回落 TCP 走代理。
    ${BAN_QUIC_V4_RULE}
    ${BAN_QUIC_V6_RULE}

    meta l4proto tcp th dport @xtp_tcp_ports meta mark set ${XTP_FWMARK} accept
    meta l4proto udp th dport @xtp_udp_ports meta mark set ${XTP_FWMARK} accept
  }

  # 内网 UDP 端口判定子链（被 prerouting / output 共同调用）：
  #   - dport ∈ xtp_udp_ports（默认含 DNS 53）→ return 回父链，
  #     继续命中其后的 TPROXY / mark 规则；
  #   - 其余内网 UDP → accept 终结本表处理，保持直连
  #     （父链均 policy accept，与旧的 base-chain return 等价）。
  chain lan_udp_ports {
    udp dport @xtp_udp_ports counter return
    counter accept
  }
}
NFTABLES
)"

# reject 动作降级为 drop：只改我们生成的两条 ban_foreign_quic 规则的行尾动作，
# 用行尾锚定避免误伤注释或其它规则。
ban_action_downgrade() {
  sed -e 's/ udp dport 443 counter reject with icmp port-unreachable$/ udp dport 443 counter drop/' \
      -e 's/ udp dport 443 counter reject with icmpv6 port-unreachable$/ udp dport 443 counter drop/'
}

if ! printf '%s\n' "$RULES_NFT" | load_nft_table "$XTP_TABLE_NAME"; then
  # 已显式指定动作的不重试：让用户看到真实错误，避免把配置错误悄悄改成 drop
  if [ "$XTP_BAN_FOREIGN_QUIC" = "1" ] && [ "$BAN_QUIC_ACTION" = "reject" ] &&
     [ "$XTP_BAN_FOREIGN_QUIC_ACTION" = "auto" ]; then
    echo "xtp-rs: warning: nftables load failed, retrying with drop (kernel < 5.9 has no prerouting reject support; if the failure is unrelated it will fail again)" >&2
    RULES_NFT="$(printf '%s\n' "$RULES_NFT" | ban_action_downgrade)"
    printf '%s\n' "$RULES_NFT" | load_nft_table "$XTP_TABLE_NAME"
  else
    echo "xtp-rs: error: failed to load nftables table $XTP_TABLE_NAME" >&2
    exit 1
  fi
fi

# -------------------------------------------------------------------------
# 4. 上游质量上报 socket 的宿主目录
# -------------------------------------------------------------------------
# xtp-rs 默认把上报 socket 绑在 /run/xtp-rs/report.sock（见 config 的
# stats_socket_path），stats_reporter.sh 也往这里写。放在 /run 而不是 /tmp：
# systemd 部署下 xtp-rs 的 PrivateTmp=yes 会隔离 /tmp，独立运行的上报进程
# 根本看不到那个 socket；/run 不受 PrivateTmp 影响。
#
# 这里只负责把目录建出来，覆盖手工执行 setup 后直接 sudo xtp-rs 的场景。
# 不在这里改属主：本脚本不知道 xtp-rs 将以哪个用户运行——手工运行是 root，
# 而 ujail 下是 nobody。把目录 chown 给 nobody 会让非 jail 部署的 root 监听器
# 工作在一个低权限进程可改动的目录里。属主由真正知道运行用户的一方决定：
#   - OpenWrt init 脚本：在 ujail 分支里 chown nobody 后声明挂载；
#   - systemd：RuntimeDirectory=xtp-rs 自动交给 DynamicUser 的动态 uid。
#
# 创建失败只告警不阻断 —— 上报是可选功能，不该让透明代理起不来。
if mkdir -p /run/xtp-rs 2>/dev/null; then
  chmod 0755 /run/xtp-rs 2>/dev/null || true
else
  echo "xtp-rs: warning: cannot create /run/xtp-rs, upstream stats socket unavailable" >&2
fi
