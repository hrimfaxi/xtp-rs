#!/bin/sh
# xtp-rs 一键安装：二进制 + 配置 + MMDB + 透明代理脚本 + systemd 单元。
#
#   curl -fsSL https://raw.githubusercontent.com/hrimfaxi/xtp-rs/master/scripts/linux_install.sh | sudo sh
#
# 带参数时接在 `sh -s --` 后面；脚本已在本地就直接跑：
#
#   curl -fsSL ... | sudo sh -s -- --upstream 127.0.0.1:1080
#   sudo sh linux_install.sh --dry-run
#
# 装完即生效：单元 enable --now 之后 ExecStartPost 会跑 setup-xtp-rs.sh，把
# **本机出站**与被代理入口接口上的 TCP 80/443、UDP 53/443 劫持到 listen 端口，
# 再按配置里的直连 / 代理规则处理：命中直连规则的（中国大陆、局域网等）仍然
# 直连，其余交给 [[upstream]]。被代理的连接不依赖浏览器设置，但它们**只**经那个
# SOCKS5 出去——上游没起来时是「不通」而不是「直连」。
# 想临时退回去：systemctl disable --now xtp-rs（ExecStop 会先跑 unsetup 清规则）。
#
# 三件刻意不做的事：
#   - 不改 /etc/resolv.conf，也不动 systemd-resolved / dnsmasq（UDP 53 会被劫持
#     到上游，DNS 用什么服务由管理员自己定）。
#   - 不覆盖已存在的 /usr/libexec/xtp-rs/*.sh：透明代理的端口、fwmark、路由表号
#     都在 common.sh 里，那些常量是文档叫你手改的，重装不该把它们抹回默认值。
#   - 不替管理员停别的代理/防火墙服务，只在摘要里说明装完动了什么。
set -eu
# 目录权限独立于调用者的 umask：装出来的配置和 mmdb 要能被服务账户读到。
# 已经存在的目录不去改它的权限。
umask 022

APP=xtp-rs
REPO=hrimfaxi/xtp-rs

# 运行时路径 —— 写进单元、配置和脚本的永远是这几个，--root 只改变落到哪里。
# 与 contrib/etc/systemd/system/xtp-rs.service 里写死的路径必须一致：那个单元
# 是从仓库原样取下来的，不是本脚本生成的，两边分叉会表现为「单元起不来」。
INSTALL_DIR=/usr/bin
CONFIG_DIR=/etc/xtp-rs
UNIT_DIR=/etc/systemd/system
LIBEXEC_DIR=/usr/libexec/xtp-rs
MODULES_LOAD_DIR=/etc/modules-load.d
DEFAULT_ENV_DIR=/etc/default
UNIT_NAME=xtp-rs.service
MODULES_NAME=xtp-rs.conf
ENV_NAME=xtp-rs
SERVICE=$UNIT_NAME

# 数据文件的上游源，与 scripts/update_contrib_files.sh 一致
MMDB_NAME="Country-only-cn-private.mmdb"
MMDB_URL="https://raw.githubusercontent.com/kkkgo/Country-only-cn-private.mmdb/main/$MMDB_NAME"
MMDB_SHA_URL="https://raw.githubusercontent.com/kkkgo/Country-only-cn-private.mmdb/main/$MMDB_NAME.sha256sum"

# 单元、模块预加载、环境文件示例、透明代理脚本都只存在于本仓库的 contrib/ 下：
# release 里只有二进制和 LICENSE。所以这些文件一律**下载**而不是内嵌一份副本，
# 免得脚本里的拷贝跟 contrib/ 慢慢分叉。
REPO_RAW="https://raw.githubusercontent.com/$REPO/master/contrib"

# 需要一个 SOCKS5 上游才有意义，默认指向本机常见的 10808；用 --upstream 覆盖
DEFAULT_UPSTREAM="127.0.0.1:10808"

BINARY_SRC=""
UPSTREAM=$DEFAULT_UPSTREAM
UPSTREAM_GIVEN=0
FORCE=0
DRY_RUN=0
NO_START=0
ROOT=""
MISSING=""
KEPT_CONFIG=0
CONTRIB_OK=1
TABLE_NAME=xtp-rs
TARGET=""

# ---------------------------------------------------------------- 输出

if [ -t 1 ]; then
  RED=$(printf '\033[0;31m')
  GREEN=$(printf '\033[0;32m')
  YELLOW=$(printf '\033[0;33m')
  PLAIN=$(printf '\033[0m')
else
  RED=""
  GREEN=""
  YELLOW=""
  PLAIN=""
fi

info() { printf '%s\n' "$YELLOW$*$PLAIN"; }
ok() { printf '%s\n' "$GREEN$*$PLAIN"; }
warn() { printf '%s\n' "${YELLOW}[!] $*$PLAIN" >&2; }
die() {
  printf '%s\n' "${RED}[x] $*$PLAIN" >&2
  exit 1
}

usage() {
  cat <<EOF
用法：$0 [选项]

  -u, --upstream ADDR    上游 SOCKS5 地址（默认 $DEFAULT_UPSTREAM；交互安装会询问并用它作默认值）
      --binary PATH      用本地二进制，跳过架构识别和程序下载
      --root DIR         全部装到 DIR 下而不是 /，且不动 systemd（打包 / 预演）
      --force            重新生成配置（默认保留已存在的配置）
      --no-start         只设置开机自启，本次不启动或重启服务（已有进程与规则保持原样）
      --dry-run          只打印将要做什么，不写任何文件
  -h, --help             显示本帮助
EOF
}

# 生成的配置只写「与默认值不同」的项 + 装完必须对得上的几处耦合点：其余全取
# 程序默认值（完整可选项见 contrib/etc/xtp-rs/config.toml）。刻意不写
# direct_geosite_tags / client_routes / port_forward 这些要跟本机实际拓扑对齐的
# 东西，免得装完就带一堆用不上的规则。
config_body() {
  cat <<EOF
# xtp-rs 配置 —— 由 scripts/linux_install.sh 生成。
# 再装一次不会覆盖这个文件（要覆盖用 --force），可以放心改。

# TPROXY 监听地址。
# 端口必须与 $LIBEXEC_DIR/common.sh 里的 XTP_TPROXY_PORT 一致：nft 按那个端口
# 把被劫持的包送过来，两边不一致时表现为「服务在跑、规则也在、就是一条流量都不通」。
listen = "[::]:10810"

# 出站 socket 的 SO_MARK，必须等于 common.sh 里的 XTP_BYPASS_MARK（默认 2），
# 且不能等于 XTP_FWMARK（默认 1）——那是「待代理」标记，写成 1 等于让代理自己的
# 出站流量再被劫持一次，环路，一启动全网断。
fwmark = 2

# 国家判定用 MMDB，direct_countries 只在它加载成功时生效。
# 留空字符串则禁用国家判定（此时所有命中规则的流量都走下面的上游）。
mmdb_path = "$CONFIG_DIR/$MMDB_NAME"
direct_countries = ["CN"]

# 上游 SOCKS5。只配一个时它就是全部流量的出口；多上游 / 分组 / 认证的写法见
# contrib/etc/xtp-rs/config.toml。
[[upstream]]
id = "default-upstream"
addr = "$UPSTREAM"
EOF
}

# 从 -T 打印的规范化配置里取一个字符串值（省得在 shell 里再写个 TOML 解析器，
# 也不去猜程序怎么合并默认值）
cfg_str() { # cfg_str TEXT KEY
  printf '%s\n' "$1" | awk -v k="$2" -F'"' '$0 ~ "^" k " = \"" { print $2; exit }'
}

# 同上，取一个裸数字 / 字符串值
cfg_raw() { # cfg_raw TEXT KEY
  printf '%s\n' "$1" | awk -v k="$2" '
    index($0, k " = ") == 1 { sub("^" k " = ", ""); print; exit }
  '
}

# 从 common.sh 里读一个常量：只认独立、静态、唯一的赋值语句，一次扫描读完。
#
# 「读到的值必须就是 shell 采用的值」是这套一致性检查成立的前提，所以这里不猜：
#   - 只认 NAME=<值>，以及 export / readonly / local NAME=<值>、NAME+=<值> 这几种
#     直接赋值形式——后几种出现就算「又一次声明」，与规范写法混用时判为歧义；
#   - 同名在该文件里被直接赋值超过一次就判为歧义：shell 用最后一次，而这里只能
#     可靠读出唯一一次；
#   - 注释不算声明、也不算值：`#` 出现在行首或空白之后才是注释起点（shell 的规则），
#     所以行尾注释不被当成值的一部分，「# 例：XTP_FWMARK=1」这类说明也不会把文件
#     变成歧义；
#   - 数值项要求纯十进制、不带前导零（01 与 1 是同一个数，但调用方是字符串比较，
#     判成不同就会放行标记冲突）；字符串项允许裸标识与双引号两种写法。
# 做不到就返回 1 让调用方中止——宁可让管理员把 common.sh 写成规范形式，也不要
# 在一个决定「环路与否」的判断上猜。
#
# 用法：sh_const_num FILE NAME / sh_const_str FILE NAME
# 返回 0 并打印值（文件里没定义也返回 0、打印空）；无法可靠判读时返回 1。
_sh_read_const() { # _sh_read_const FILE NAME MODE
  [ -f "$1" ] || return 0
  awk -v name="$2" -v mode="$3" '
    {
      line = $0
      # 行首（允许前导空白）或空白之后的 # 起，到行尾都是注释
      if (line ~ /^[ \t]*#/) {
        line = ""
      } else {
        c = match(line, /[ \t]#/)
        if (c > 0) line = substr(line, 1, c - 1)
      }
      start = 1
      while ((q = index(substr(line, start), name)) > 0) {
        pos = start + q - 1
        pre = (pos == 1) ? "" : substr(line, pos - 1, 1)
        rest = substr(line, pos + length(name))
        # 名字前面必须是行首或空白，后面必须紧跟 = 或 +=
        if ((pre == "" || pre == " " || pre == "\t") &&
            (rest ~ /^=/ || rest ~ /^\+=/)) {
          decls++
          if (pos == 1 && rest ~ /^=/) {
            canon++
            v = substr(rest, 2)
            sub(/[ \t]+$/, "", v)
          }
        }
        start = pos + 1
      }
    }
    END {
      if (decls == 0) exit 0
      if (decls > 1 || canon != 1) exit 1
      if (mode == "num") {
        if (v !~ /^[0-9]+$/ || v ~ /^0[0-9]/) exit 1
      } else {
        sub(/^"/, "", v)
        sub(/"$/, "", v)
        if (v !~ /^[A-Za-z0-9_.:-]+$/) exit 1
      }
      printf "%s", v
    }
  ' "$1"
}

sh_const_num() { _sh_read_const "$1" "$2" num; }
sh_const_str() { _sh_read_const "$1" "$2" str; }

# 必需脚本：单元的 ExecStartPost / ExecStop 直接 exec 的那两支，加被它们 source
# 的 common.sh。准备阶段与落地阶段共用这一份清单，免得两处判必需性的标准分叉。
REQUIRED_SCRIPTS="common.sh setup-xtp-rs.sh unsetup-xtp-rs.sh"

is_required_script() {
  case " $REQUIRED_SCRIPTS " in
  *" $1 "*) return 0 ;;
  esac
  return 1
}

# 单元的 ExecStartPost / ExecStop 只认 $LIBEXEC_DIR 下的脚本名
PROXY_SCRIPTS="$REQUIRED_SCRIPTS update-chnroute.sh stats_reporter.sh"

# 运行时路径统一加 --root 前缀；写进文件里的内容仍是绝对运行时路径
p() { printf '%s%s' "$ROOT" "$1"; }

# ---------------------------------------------------------------- 上游地址与探测

# 拆出 host / port 并做基本形状校验：必须是 IP:端口，IPv6 要带方括号。
# 成功时设置 UPSTREAM_HOST / UPSTREAM_PORT 并返回 0；真正合法的 SocketAddr
# 仍由候选二进制的 -T 把关，这里只拦掉明显填错的，免得把错地址写进配置。
split_upstream_addr() {
  addr=$1
  case $addr in
  \[*\]:*)
    host=${addr#\[}
    port=${host##*\]:}
    host=${host%\]:*}
    ;;
  *:*:*)
    return 1
    ;;
  *:*)
    host=${addr%:*}
    port=${addr##*:}
    ;;
  *)
    return 1
    ;;
  esac
  [ -n "$host" ] && [ -n "$port" ] || return 1
  case $port in *[!0-9]*) return 1 ;; esac
  # 去掉前导零再比范围：shell 算术会把 010 当八进制
  pnum=$port
  while [ "${pnum#0}" != "$pnum" ]; do pnum=${pnum#0}; done
  [ -n "$pnum" ] || return 1
  [ "$pnum" -ge 1 ] && [ "$pnum" -le 65535 ] || return 1
  case $host in
  *:*)
    # IPv6 字面量：只允许十六进制、冒号与点（IPv4-mapped）
    case $host in *[!0-9A-Fa-f:.]*) return 1 ;; esac
    ;;
  *)
    case $host in *[!0-9.]*) return 1 ;; esac
    ;;
  esac
  UPSTREAM_HOST=$host
  UPSTREAM_PORT=$pnum
  return 0
}

trim_input() {
  printf '%s' "$1" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//'
}

# 交互式询问上游。只在标准输出是终端时启用：`curl ... | sh` 时 stdin 是脚本
# 本身，必须从 /dev/tty 读；测试里 stdout 被命令替换接管，也不会卡在提示上。
prompt_interactive() {
  [ -t 1 ] || return 1
  if (exec </dev/tty) 2>/dev/null; then
    PROMPT_IN=/dev/tty
  elif [ -t 0 ]; then
    PROMPT_IN=/dev/stdin
  else
    return 1
  fi
  return 0
}

# 从 fd 3（由 prompt_upstream 打开的 $PROMPT_IN）读一行。
# 必须打开一次连续读：每次重新打开文件会回到第一行；终端上也不应反复 open/close。
# EOF 且没读到内容时置 PROMPT_EOF=1。
prompt_read() {
  PROMPT_LINE=""
  PROMPT_EOF=0
  if ! IFS= read -r PROMPT_LINE <&3; then
    [ -n "$PROMPT_LINE" ] || PROMPT_EOF=1
  fi
  return 0
}

# 真正的 SOCKS5 无认证握手（与 xtp-rs 客户端发的完全一致：只提供 0x00）。
# 优先 python3，其次 nc，再次 bash 的 /dev/tcp。返回：
#   0 = 握手成功  1 = 不可达 / 不是 SOCKS5  2 = 服务要求认证/拒绝无认证
# 信息放在 PROBE_MSG。
probe_socks5_python() { # probe_socks5_python HOST PORT
  probe_py_rc=0
  probe_out=$(python3 - "$1" "$2" 2>&1 <<'PY'
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
try:
    s = socket.create_connection((host, port), timeout=3)
except OSError as e:
    print("无法连接：%s" % (e.strerror or e))
    sys.exit(2)
try:
    s.settimeout(3)
    s.sendall(b"\x05\x01\x00")
    resp = b""
    while len(resp) < 2:
        chunk = s.recv(2 - len(resp))
        if not chunk:
            break
        resp += chunk
except OSError as e:
    print("SOCKS5 握手失败：%s" % (e.strerror or e))
    sys.exit(3)
finally:
    s.close()
if len(resp) != 2:
    print("SOCKS5 握手期间连接被关闭")
    sys.exit(3)
if resp[0] != 0x05:
    print("不是 SOCKS5 服务（版本字节 0x%02x）" % resp[0])
    sys.exit(3)
if resp[1] == 0x00:
    sys.exit(0)
if resp[1] == 0xFF:
    print("SOCKS5 服务不接受无认证方式（可能需要用户名/密码）")
    sys.exit(4)
print("SOCKS5 服务要求不支持的认证方式 0x%02x（生成的配置未配置认证）" % resp[1])
sys.exit(4)
PY
) || probe_py_rc=$?
  case $probe_py_rc in
  0)
    PROBE_MSG=""
    return 0
    ;;
  2 | 3)
    PROBE_MSG=${probe_out:-"SOCKS5 握手失败"}
    return 1
    ;;
  4)
    PROBE_MSG=${probe_out:-"SOCKS5 服务要求认证"}
    return 2
    ;;
  *)
    PROBE_MSG="python3 探测异常（退出码 $probe_py_rc）${probe_out:+：$probe_out}"
    return 1
    ;;
  esac
}

probe_socks5_nc() { # probe_socks5_nc HOST PORT
  probe_hex=$(printf '\005\001\000' |
    timeout 4 nc -w 2 "$1" "$2" 2>/dev/null |
    od -An -tx1 | tr -d ' \n') || true
  probe_eval_hex
}

probe_socks5_bash() { # probe_socks5_bash HOST PORT
  probe_hex=$(timeout 4 bash -c '
    exec 3<>"/dev/tcp/$1/$2" || exit 1
    printf "\005\001\000" >&3
    dd bs=1 count=2 <&3 2>/dev/null | od -An -tx1
  ' _ "$1" "$2" 2>/dev/null | tr -d ' \n') || true
  probe_eval_hex
}

probe_eval_hex() {
  case $probe_hex in
  0500)
    PROBE_MSG=""
    return 0
    ;;
  0502 | 05ff)
    PROBE_MSG="SOCKS5 服务不接受无认证方式（可能需要用户名/密码）"
    return 2
    ;;
  "")
    PROBE_MSG="无法连接，或超时前没收到 SOCKS5 握手响应"
    return 1
    ;;
  05)
    PROBE_MSG="SOCKS5 握手响应不完整"
    return 1
    ;;
  05*)
    PROBE_MSG="SOCKS5 服务要求不支持的认证方式（响应 0x$probe_hex）"
    return 2
    ;;
  *)
    PROBE_MSG="不是 SOCKS5 服务（握手响应 0x$probe_hex）"
    return 1
    ;;
  esac
}

probe_upstream() { # probe_upstream ADDR
  if ! split_upstream_addr "$1"; then
    PROBE_MSG="地址格式不对"
    return 1
  fi
  probe_host=$UPSTREAM_HOST
  probe_port=$UPSTREAM_PORT
  if command -v python3 >/dev/null 2>&1; then
    probe_socks5_python "$probe_host" "$probe_port"
    return $?
  fi
  if command -v nc >/dev/null 2>&1; then
    probe_socks5_nc "$probe_host" "$probe_port"
    return $?
  fi
  if command -v bash >/dev/null 2>&1; then
    probe_socks5_bash "$probe_host" "$probe_port"
    return $?
  fi
  PROBE_MSG="未找到 python3 / nc / bash，无法测试 SOCKS5 握手"
  return 3
}

prompt_upstream() {
  exec 3<"$PROMPT_IN" || die "打不开交互输入 $PROMPT_IN"
  while :; do
    printf '请输入 SOCKS5 上游地址（IP:端口）[%s]: ' "$DEFAULT_UPSTREAM"
    prompt_read
    [ "$PROMPT_EOF" -eq 0 ] ||
      die "输入已结束，无法确认上游地址（非交互安装请用 --upstream）"
    up_addr=$(trim_input "$PROMPT_LINE")
    [ -n "$up_addr" ] || up_addr=$DEFAULT_UPSTREAM
    if ! split_upstream_addr "$up_addr"; then
      warn "地址格式不对：'$up_addr'（要写成 IP:端口，例如 $DEFAULT_UPSTREAM）"
      continue
    fi
    printf '正在测试 %s ...\n' "$up_addr"
    up_rc=0
    probe_upstream "$up_addr" || up_rc=$?
    case $up_rc in
    0)
      ok "[+] 上游 $up_addr 可用（SOCKS5 无认证握手成功）"
      UPSTREAM=$up_addr
      return 0
      ;;
    3)
      # 探测工具都没有：不能把「测不了」当成「不可用」，提示后照常使用
      warn "$PROBE_MSG"
      UPSTREAM=$up_addr
      return 0
      ;;
    *)
      warn "上游 $up_addr 测试失败：$PROBE_MSG"
      printf '仍要使用 %s 吗？[y/N]: ' "$up_addr"
      prompt_read
      [ "$PROMPT_EOF" -eq 0 ] || die "输入已结束，已取消安装"
      up_ans=$(trim_input "$PROMPT_LINE")
      case $up_ans in
      y | Y | yes | YES | Yes)
        UPSTREAM=$up_addr
        return 0
        ;;
      *)
        printf '请重新输入地址。\n'
        ;;
      esac
      ;;
    esac
  done
}

# ---------------------------------------------------------------- 临时目录清理

cleanup() {
  if [ -n "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}

# ---------------------------------------------------------------- 依赖检查

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "缺少 $1，请先安装（例如 apt install $2）"
}

# ---------------------------------------------------------------- 下载

fetch() { # fetch URL DEST
  if [ "$FETCH" = curl ]; then
    curl -fsSL -o "$2" "$1"
  else
    wget -q -O "$2" "$1"
  fi
}

# ---------------------------------------------------------------- 架构

# 是不是硬浮点 ARM（树莓派 / Debian armhf）。判据是硬浮点的加载器在不在。
probe_armhf() {
  if [ -e /lib/ld-linux-armhf.so.3 ]; then
    printf '1'
  else
    printf '0'
  fi
}

# 本机字节序：1 = 小端，0 = 大端
probe_little_endian() {
  # 先看 od 的退出状态：它可能吐出 1 / 256 之后仍然失败，那种输出不能信
  od_out=$(printf '\001\000' | od -An -tu2) || return 1
  case $(printf '%s\n' "$od_out" | awk '{print $1}') in
  1) printf '1' ;;
  256) printf '0' ;;
  # 空串 / 其它值 = 探测本身不可信。这里必须 return 1，不能猜大端：
  # 猜错的代价是小端机器装到大端产物上，而 od 缺失这类原因从错误信息里看不出来
  *) return 1 ;;
  esac
}

# MIPS 的 uname -m 不带字节序：内核 arch/mips/Makefile 里 UTS_MACHINE 恒为
# mips / mips64，与 CONFIG_CPU_LITTLE_ENDIAN 无关（工具链前缀才分 mipsel）。
# 所以这两个名字要按实际字节序细化，否则小端机器会装到大端产物上。
# mipsel / mips64el 已经是明确的，原样返回；其它架构也不动。
resolve_machine() { # resolve_machine MACHINE LITTLE_ENDIAN
  case "$1:$2" in
  mips:1 | mips64:1) printf '%sel' "$1" ;;
  *) printf '%s' "$1" ;;
  esac
}

# 输出 release 里的产物名。
#
# 一律用 musl 静态产物，不跟着本机 libc 走：
#   - 静态链接在任何发行版上都能跑，不会出现「在 CI 的 glibc 上编、到你机器的
#     老 glibc 上缺 GLIBC_2.xx」这类只在安装后才暴露的错。
#   - 省掉 libc 判定这一层分支，Alpine 与 Debian 走同一条路。
#   - 代价是不吃发行版的 libc 安全更新。上游地址只接受 IP:port、代码里不解析
#     域名，TLS 只用于嗅探特征的字节匹配，受面很小。
# 输入从参数进来而不是直接读本机，测试才能覆盖全部组合。
target_name() { # target_name MACHINE ARMV7_HF
  machine=$1
  armhf=${2:-0}

  case $machine in
  x86_64 | amd64) base=x86_64 ;;
  i?86) base=i686 ;;
  aarch64 | arm64) base=aarch64 ;;
  armv7l | armv7) base=armv7 ;;
  mips | mipsel | mips64 | mips64el) base=$machine ;;
  *) return 1 ;;
  esac

  # 硬浮点用 muslhf（release 矩阵里的 armv7-linux-muslhf），软浮点用 musl
  if [ "$base" = armv7 ] && [ "$armhf" = 1 ]; then
    printf '%s-linux-muslhf' "$base"
  else
    printf '%s-linux-musl' "$base"
  fi
}

# ---------------------------------------------------------------- 落文件

# 同一目录内先写临时文件再 mv：中途失败不会留下半截文件，也不会先把旧文件截断。
# （运行中的二进制也能这样换：mv 换的是目录项，正在跑的进程仍持有旧 inode，
#  不会撞上 ETXTBSY。）
#
# 目标是目录时必须直接失败：`mv -f 文件 目录` 不是替换，而是把文件挪进那个目录里
# 并返回 0，于是「装了」实际变成目录里多了个隐藏文件。
install_file() { # install_file MODE SRC DEST
  [ ! -d "$3" ] || return 1
  install_dest_dir=$(dirname "$3")
  mkdir -p "$install_dest_dir" || return 1
  install_tmp="$install_dest_dir/.$(basename "$3").new.$$"
  install -m "$1" "$2" "$install_tmp" || {
    rm -f "$install_tmp"
    return 1
  }
  mv -f "$install_tmp" "$3" || {
    rm -f "$install_tmp"
    return 1
  }
}

# 装一个数据文件。返回 0 = 装好或已存在（都算可用），1 = 没装成。
#
# 这里每一步都显式判返回值：函数在调用处是 `install_data ... || die` 这种条件
# 环境，`set -e` 在函数体内是被忽略的——install 失败也会走到 ok 并 return 0，
# 于是「磁盘满 / 目标只读」被报成安装成功。
install_data() { # install_data NAME URL SHA_URL
  name=$1
  url=$2
  sha_url=$3
  dest=$(p "$CONFIG_DIR/$name")

  if [ -f "$dest" ] && [ -s "$dest" ]; then
    info "[=] $dest 已存在，跳过"
    return 0
  fi
  # 存在但是空文件或者不是普通文件：不当成「已装好」跳过（那样会一路报成功），
  # 也不替管理员删掉，直接算这次没装成
  if [ -e "$dest" ]; then
    warn "$name 已存在但不是非空普通文件：$dest，请自行处理"
    return 1
  fi

  tmp="$TMP_DIR/data.$name"
  sha_tmp="$TMP_DIR/data.$name.sha"

  if ! fetch "$url" "$tmp" || [ ! -s "$tmp" ]; then
    warn "$name 下载失败或为空：$url"
    return 1
  fi

  # 一定要校验：不校验的话半截响应 / 错误页会被当成数据库装进去，等到程序
  # 启动才报 invalid MMDB data，看不出是下载的问题。
  rm -f "$sha_tmp"
  if ! fetch "$sha_url" "$sha_tmp" || [ ! -s "$sha_tmp" ]; then
    warn "$name 的 sha256sum 下载失败或为空：$sha_url"
    return 1
  fi
  want=$(awk '{print $1}' "$sha_tmp")
  got=$(sha256sum "$tmp" | awk '{print $1}')
  if [ -z "$want" ] || [ "$got" != "$want" ]; then
    warn "$name 的 sha256 不匹配（拿到 ${got:-空}，期望 ${want:-空}）"
    return 1
  fi

  if ! install_file 644 "$tmp" "$dest"; then
    warn "$name 写入失败：$dest"
    return 1
  fi
  # 播报实际落盘路径（含 --root 前缀）：沙箱安装时印运行时路径会看着像写了真 /
  ok "[+] $dest"
  return 0
}

# ---------------------------------------------------------------- contrib 文件

# 从仓库下载一个 contrib 文件到候选目录。
# 失败返回 1 并能让调用处放弃——半截文件被当成「下载成功」装进 /usr/libexec 的
# 话，服务会在 ExecStartPost 阶段炸，而错误信息看起来像 nft 的问题。
# 失败时一定删掉目标：fetch 返回非零不代表产物是空的（断流留下半截文件），
# 半截脚本被装成可执行文件后，「已存在且非空」又会让下次重装直接跳过它。
fetch_contrib() { # fetch_contrib REL_PATH CANDIDATE
  if ! fetch "$REPO_RAW/$1" "$2" || [ ! -s "$2" ]; then
    rm -f "$2"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------- 主流程

# 所有安装动作都在 main 里，文件最后一行才调用它：`curl ... | sh` 下载被截断时，
# 末尾的 main "$@" 不会出现，sh 读到文件结尾发现 main 没闭合，直接语法错误退出，
# 半截脚本不会碰任何文件。函数定义一律留在 main 外面，正文也不缩进——一千行的
# 缩进改动只会让 diff 失去可审性，这里要的只是「末尾才执行」这一个性质。
main() {

# ---------------------------------------------------------------- 参数

while [ $# -gt 0 ]; do
  case $1 in
  -u | --upstream)
    # 空串既不等于「给了」也不等于「没给」：--root "" 会让所有路径退回 / 并去
    # 操作真 systemd，--binary "" 会悄悄退回联网下载，--upstream "" 会生成一份
    # addr 为空的配置。三个都直接拒掉。
    if [ $# -lt 2 ] || [ -z "$2" ]; then
      die "$1 需要非空地址"
    fi
    UPSTREAM=$2
    UPSTREAM_GIVEN=1
    shift 2
    ;;
  --binary)
    if [ $# -lt 2 ] || [ -z "$2" ]; then
      die "--binary 需要非空路径"
    fi
    BINARY_SRC=$2
    shift 2
    ;;
  --root)
    if [ $# -lt 2 ] || [ -z "$2" ]; then
      die "--root 需要非空目录"
    fi
    ROOT=$2
    shift 2
    ;;
  --force) FORCE=1; shift ;;
  --no-start) NO_START=1; shift ;;
  --dry-run) DRY_RUN=1; shift ;;
  -h | --help)
    usage
    exit 0
    ;;
  *) die "未知参数：$1（--help 看用法）" ;;
  esac
done

# 上游地址是 SocketAddr：IP 字面量 + 端口，域名不被接受。这里只挡最明显的
# 形状错误（缺端口 / 端口不是数字），真正的解析交给候选二进制的 -T。
# 先判缺端口：域名和目标一样没有冒号，先报端口能直接说清楚要改什么。
if [ "${UPSTREAM%:*}" = "$UPSTREAM" ]; then
  die "上游地址缺端口：'$UPSTREAM'（要写成 IP:端口，例如 $DEFAULT_UPSTREAM）"
fi
case ${UPSTREAM##*:} in
"" | *[!0-9]*) die "上游端口必须是数字：'$UPSTREAM'（例如 $DEFAULT_UPSTREAM）" ;;
esac
if ! split_upstream_addr "$UPSTREAM"; then
  die "上游地址必须是 IP:端口（IPv6 加方括号，例如 [::1]:1080，端口 1-65535）：'$UPSTREAM'"
fi

# 装到 --root 下时完全不碰 systemd，也就不需要 root
if [ -z "$ROOT" ] && [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  die "需要 root 权限（或改用 --root DIR / --dry-run）"
fi

BIN_PATH=$(p "$INSTALL_DIR/$APP")
# 固定叫 config.toml：单元里写死了 -c /etc/xtp-rs/config.toml
CONFIG_FILE=$(p "$CONFIG_DIR/config.toml")
UNIT_FILE=$(p "$UNIT_DIR/$UNIT_NAME")
MODULES_FILE=$(p "$MODULES_LOAD_DIR/$MODULES_NAME")
ENV_FILE=$(p "$DEFAULT_ENV_DIR/$ENV_NAME")

# ---------------------------------------------------------------- 交互询问上游

# 只有会重新生成配置、没给 --upstream、并且标准输出是终端时才询问。
# 保留已有配置时不问：那个文件根本不会重写，问了也不会生效。
if [ "$UPSTREAM_GIVEN" -eq 0 ] &&
  { [ "$FORCE" -eq 1 ] || [ ! -f "$CONFIG_FILE" ]; } &&
  prompt_interactive; then
  prompt_upstream
fi

# ---------------------------------------------------------------- 临时目录

# --dry-run 不建临时目录：预览应当连「在 /tmp 里留东西」都不做。
TMP_DIR=""
trap cleanup EXIT
# 收到信号要真的退出：只删临时目录的话，脚本会继续往下装服务
trap 'exit 130' INT
trap 'exit 143' TERM

if [ "$DRY_RUN" -eq 0 ]; then
  TMP_DIR=$(mktemp -d) || die "mktemp -d 失败（TMPDIR 不可用？）"
  [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ] || die "临时目录不可用：「$TMP_DIR」"
fi

# ---------------------------------------------------------------- 前置检查

need_cmd awk gawk
need_cmd install coreutils
need_cmd sha256sum coreutils
# uname 只在要算产物名时用得上；--binary 时不该因为环境里没有它而拒绝安装
if [ -z "$BINARY_SRC" ]; then
  need_cmd uname coreutils
fi

if command -v curl >/dev/null 2>&1; then
  FETCH=curl
elif command -v wget >/dev/null 2>&1; then
  FETCH=wget
else
  die "需要 curl 或 wget"
fi

# nft / ip / modprobe / systemctl 只有真正装到本机时才必须：--root 是打包与预演
# 用的沙箱，那里既没有服务也不该有防火墙。
if [ -z "$ROOT" ]; then
  command -v systemctl >/dev/null 2>&1 || die "没找到 systemctl，这台机器不是 systemd"
  # 这两个不是给本脚本用的，是给单元的 ExecStartPost（setup-xtp-rs.sh）用的：
  # 缺了它们服务能起来、但规则加不上，表现为「单元 active、流量照样直连」
  need_cmd nft nftables
  need_cmd ip iproute2
  need_cmd modprobe kmod
fi

# --- 1. 候选二进制：先落临时目录，等配置校验通过再换掉生产文件。
#        反过来（先覆盖再校验）的话，新二进制不兼容旧配置时会留下一台起不来的机器。
CANDIDATE_BIN="$TMP_DIR/$APP-candidate"

# 架构只在真要下载时才知道产物名：用 --binary 时不该因为「本机架构不在 release
# 矩阵里」而拒绝安装自编的产物。预演与正式安装共用这一处计算。
if [ -z "$BINARY_SRC" ]; then
  MACHINE=$(uname -m)
  RESOLVED=$MACHINE
  case $MACHINE in
  mips | mips64)
    # 只有这两个名字有歧义，也只在它们上面探测：探测不出来就当失败，
    # 不能拿「不是 1」推断成大端，否则小端机器会静默装成大端产物
    LE=$(probe_little_endian) ||
      die "无法判断 MIPS 字节序（od 不可用或输出异常）。请检查 od，或用 --binary 指定产物"
    RESOLVED=$(resolve_machine "$MACHINE" "$LE")
    ;;
  esac
  TARGET=$(target_name "$RESOLVED" "$(probe_armhf)") ||
    die "不支持的架构：$MACHINE（支持 x86_64 / i686 / aarch64 / armv7 / mips*）"
  info "[*] 架构：$MACHINE → $TARGET（musl 静态）"
fi

if [ -n "$BINARY_SRC" ]; then
  [ -f "$BINARY_SRC" ] || die "本地二进制不存在：$BINARY_SRC"
  info "[*] 使用本地二进制 $BINARY_SRC"
  if [ "$DRY_RUN" -eq 0 ]; then
    install -m 755 "$BINARY_SRC" "$CANDIDATE_BIN" || die "复制本地二进制失败"
  fi
elif [ "$DRY_RUN" -eq 1 ]; then
  info "[dry-run] 会下载 $APP-$TARGET 到 $BIN_PATH"
else
  info "[*] 下载 $APP-$TARGET ..."
  fetch "https://github.com/$REPO/releases/latest/download/$APP-$TARGET" "$CANDIDATE_BIN" ||
    die "下载失败：https://github.com/$REPO/releases/latest/download/$APP-$TARGET"
  chmod 755 "$CANDIDATE_BIN"
fi

# 空文件必须挡在这里：某些 sh 遇到无法识别的可执行格式会退回当脚本跑，空脚本
# 直接退出 0，于是「-T 校验通过」而生产二进制被一个空文件换掉。
if [ "$DRY_RUN" -eq 0 ] && [ ! -s "$CANDIDATE_BIN" ]; then
  die "候选二进制是空文件：${BINARY_SRC:-下载产物}。已中止，未改动生产二进制"
fi

# --- 2. 候选配置：新生成的写临时文件，保留的沿用原路径。两条路都等到校验通过后
#        才动生产文件，所以 --force 也不会在校验失败时把原来能跑的配置截断掉。
CANDIDATE_CONFIG="$TMP_DIR/config.toml"
CHECK_CONFIG=""

if [ -f "$CONFIG_FILE" ] && [ "$FORCE" -eq 0 ]; then
  KEPT_CONFIG=1
  CHECK_CONFIG="$CONFIG_FILE"
  info "[=] $CONFIG_FILE 已存在，保留原样（要覆盖用 --force）"
elif [ "$DRY_RUN" -eq 1 ]; then
  info "[dry-run] 会写 $CONFIG_FILE："
  config_body | sed 's/^/    /'
else
  config_body >"$CANDIDATE_CONFIG" || die "生成配置失败"
  CHECK_CONFIG="$CANDIDATE_CONFIG"
fi

# --- 3. 用候选二进制校验候选配置。校验不过就中止：此时生产二进制与配置都还是
#        原来那套，机器仍能正常跑。
EFFECTIVE_MMDB=""
EFFECTIVE_LISTEN=""
EFFECTIVE_FWMARK=""
CHECKED=0
if [ "$DRY_RUN" -eq 0 ] && [ -n "$CHECK_CONFIG" ]; then
  check_rc=0
  check_out=$("$CANDIDATE_BIN" -T -c "$CHECK_CONFIG" 2>&1) || check_rc=$?
  case $check_rc in
  0)
    CHECKED=1
    ok "[+] 配置校验通过（-T）"
    # -T 成功时把规范化后的配置打到 stdout，正好借它拿到这个实例真正用的
    # 路径与端口：省得在 shell 里再写一个 TOML 解析器，也不用猜
    EFFECTIVE_MMDB=$(cfg_str "$check_out" mmdb_path)
    EFFECTIVE_LISTEN=$(cfg_str "$check_out" listen)
    EFFECTIVE_FWMARK=$(cfg_raw "$check_out" fwmark)
    # 端口一定拿得到（listen 有默认值且总会打印）；拿不到说明程序改了输出格式，
    # 这时不能假定「用的是默认值」——那是拿未知当已知
    case $EFFECTIVE_LISTEN in
    *:*) : ;;
    *) die "配置校验通过，但无法从 -T 输出取得 listen（程序版本不匹配？）" ;;
    esac
    ;;
  126)
    # 不能执行：跨架构 staging 时正常，正式安装时是硬错误（架构不符 / 没有执行位）。
    # 不同 sh 对「无法识别格式」不一定都返回 126，所以这条只在 --root 下放行。
    [ -n "$ROOT" ] ||
      die "候选二进制在本机不能执行：$CANDIDATE_BIN
    检查架构是否相符、是否有执行权限，以及 TMPDIR（$TMP_DIR）是否挂载为 noexec"
    warn "--root：候选程序无法执行，跳过配置校验（跨架构，或 TMPDIR 挂载为 noexec）"
    ;;
  *)
    printf '%s\n' "$check_out" >&2
    die "配置校验失败（$CHECK_CONFIG）。已中止，二进制与配置均未改动"
    ;;
  esac
fi

# -T 没跑成（--root 下跨架构，或 TMPDIR 挂载为 noexec）时，退一步直接读配置文件
# 里的字面值。这是降级路径：不做默认值合并，所以只用于「要不要装 mmdb」这一个
# 判断，端口 / fwmark 的耦合检查仍然跳过而不是猜（猜错的代价是配出一台不通的机器）。
if [ "$DRY_RUN" -eq 0 ] && [ "$CHECKED" -eq 0 ] && [ -f "$CHECK_CONFIG" ]; then
  warn "无法校验配置，改为直接读 $CHECK_CONFIG 的字面值判断 MMDB 需求"
  EFFECTIVE_MMDB=$(cfg_str "$(cat "$CHECK_CONFIG")" mmdb_path)
fi

# --- 4. 准备阶段：把透明代理脚本、单元、模块预加载文件、环境文件示例都下到
#        候选目录。这一步连同下面的耦合点核对与必需项检查，全部在替换生产文件
#        之前完成——网络故障、缺文件、目标被占成目录这些错误现在就能发现，机器
#        还是原来那套；等到装了一半才发现，旧进程在跑而磁盘上已经是新版本。
CONTRIB_CANDIDATE_DIR="$TMP_DIR/contrib"
ENV_FETCH_OK=0
if [ "$DRY_RUN" -eq 0 ]; then
  mkdir -p "$CONTRIB_CANDIDATE_DIR" || die "建不出候选目录：$CONTRIB_CANDIDATE_DIR"
  for s in $PROXY_SCRIPTS; do
    dest=$(p "$LIBEXEC_DIR/$s")
    # 已存在的不覆盖，也就不必下载：否则一台脚本齐全的机器上，某个根本用不上的
    # 候选下载失败也会报「部分透明代理脚本下载失败」，实际上一个文件都不缺。
    if [ -f "$dest" ] && [ -s "$dest" ]; then
      continue
    fi
    fetch_contrib "usr/libexec/xtp-rs/$s" "$CONTRIB_CANDIDATE_DIR/$s" || CONTRIB_OK=0
  done
  # 单元和模块预加载文件是部署形态的一部分，缺了装完也用不了，直接中止
  fetch_contrib "etc/systemd/system/$UNIT_NAME" "$CONTRIB_CANDIDATE_DIR/repo.$UNIT_NAME" ||
    die "下载单元失败：$REPO_RAW/etc/systemd/system/$UNIT_NAME。已中止，二进制与配置均未改动"
  fetch_contrib "etc/modules-load.d/$MODULES_NAME" "$CONTRIB_CANDIDATE_DIR/repo.$MODULES_NAME" ||
    die "下载模块预加载文件失败：$REPO_RAW/etc/modules-load.d/$MODULES_NAME。已中止，二进制与配置均未改动"
  # 环境文件示例是可选的：单元里它是 EnvironmentFile=-，缺了不影响启动
  fetch_contrib "etc/default/$ENV_NAME" "$CONTRIB_CANDIDATE_DIR/repo.$ENV_NAME" && ENV_FETCH_OK=1
fi

# 生效的 common.sh：已存在的优先（服务将 source 的就是它），否则用候选副本
COMMON_SH=""
if [ -f "$(p "$LIBEXEC_DIR/common.sh")" ]; then
  COMMON_SH=$(p "$LIBEXEC_DIR/common.sh")
elif [ "$DRY_RUN" -eq 0 ] && [ -s "$CONTRIB_CANDIDATE_DIR/common.sh" ]; then
  COMMON_SH="$CONTRIB_CANDIDATE_DIR/common.sh"
fi

# --- 5. 端口 / fwmark 必须与 common.sh 对齐
# 这两条是「装完一切看起来正常、就是不通」的经典来源，光看日志完全看不出来：
#   - 端口不一致：nft 把被劫持的包送到 A 端口，程序监听 B 端口 → 全部丢包
#   - fwmark 撞上待代理标记：代理自己的出站再被劫持一次 → 环路，一启动全网断
#
# 只在「配置校验通过了」的时候做：那时 EFFECTIVE_* 是程序自己的解析结果。
# 取不到常量不算校验通过——把 common.sh 的赋值改成 `export XTP_TPROXY_PORT=...`
# 这类合法写法后 sh_const 会取到空串，静默跳过正好把这三条保证废在最需要它们
# 的自定义部署上。这里给管理员加一层 Shell 解析器不值得，直接要求可识别的写法。
if [ "$DRY_RUN" -eq 0 ] && [ "$CHECKED" -eq 1 ]; then
  conf_port=${EFFECTIVE_LISTEN##*:}
  common_port=""
  common_fwmark=""
  common_bypass=""
  unread=""
  [ -n "$COMMON_SH" ] || unread="$unread common.sh"
  for c in XTP_TPROXY_PORT XTP_FWMARK XTP_BYPASS_MARK; do
    v=""
    if ! v=$(sh_const_num "$COMMON_SH" "$c"); then
      unread="$unread $c(写法无法识别)"
      continue
    fi
    if [ -z "$v" ]; then
      unread="$unread $c"
      continue
    fi
    case $c in
    XTP_TPROXY_PORT) common_port=$v ;;
    XTP_FWMARK) common_fwmark=$v ;;
    XTP_BYPASS_MARK) common_bypass=$v ;;
    esac
  done
  # 表名也参与安装成败判断（运行状态要按它去查），不能读不到就假定默认值
  TABLE_NAME=""
  if ! TABLE_NAME=$(sh_const_str "$COMMON_SH" XTP_TABLE_NAME); then
    unread="$unread XTP_TABLE_NAME(写法无法识别)"
  elif [ -z "$TABLE_NAME" ]; then
    unread="$unread XTP_TABLE_NAME"
  fi
  [ -n "$EFFECTIVE_FWMARK" ] || unread="$unread fwmark"
  if [ -n "$unread" ]; then
    die "无法核对端口、fwmark 与 nft 表名，取不到或读不准这些值：$unread
    common.sh 里的常量只支持两种写法：数值项 =<纯十进制数字>（不带前导零、等号
    后不留空格、不带行尾注释），字符串项 =<标识> 或 =\"<标识>\"；同名常量只能出现
    一次，export / 缩进赋值 / 表达式 / 重复定义都算无法判读。配置里的 fwmark 也要
    是裸数字。改好后重跑本脚本"
  fi
  if [ "$conf_port" != "$common_port" ]; then
    die "配置里的 listen 端口是 $conf_port，但 $LIBEXEC_DIR/common.sh 的 \
XTP_TPROXY_PORT 是 $common_port——nft 会把被劫持的流量送到 $common_port，没人监听。
    要么把配置的 listen 改成 :$common_port，要么改 common.sh 常量后重跑本脚本"
  fi
  # 先判环路：撞上「待代理」标记的任何取值都必须拒，不管旁路标记配成什么
  if [ "$EFFECTIVE_FWMARK" = "$common_fwmark" ]; then
    die "配置里的 fwmark（$EFFECTIVE_FWMARK）等于 common.sh 的 XTP_FWMARK（待代理标记）。\
两者必须不同，否则代理自己的出站会被反复劫持形成环路。"
  fi
  if [ "$EFFECTIVE_FWMARK" != "$common_bypass" ]; then
    die "配置里的 fwmark 是 $EFFECTIVE_FWMARK，但 common.sh 的 XTP_BYPASS_MARK 是 \
$common_bypass——出站旁路标记对不上，代理自己的流量会被再次劫持。"
  fi
fi

# --- 5b. 必需脚本与落盘目标的前置检查
# 必需 = 单元的 ExecStartPost / ExecStop 直接 exec 的那两支，加被它们 source 的
# common.sh。已有且可用的照旧保留（不覆盖），否则候选必须下载到了。
# 这些检查必须在替换生产二进制之前：缺一个脚本服务就起不来，没必要先把机器改成
# 新版本再报错。
if [ "$DRY_RUN" -eq 0 ]; then
  for s in $REQUIRED_SCRIPTS; do
    dest=$(p "$LIBEXEC_DIR/$s")
    if [ -f "$dest" ] && [ -s "$dest" ]; then
      if [ "$s" = common.sh ]; then
        [ -r "$dest" ] || die "$dest 读不到，setup 脚本 source 不了它（chmod 644 修）"
      else
        [ -x "$dest" ] ||
          die "$dest 没有执行权限，单元的 ExecStartPost / ExecStop 跑不起来（chmod 755 修）"
      fi
    else
      [ -s "$CONTRIB_CANDIDATE_DIR/$s" ] ||
        die "必需脚本 $s 没下载到，$LIBEXEC_DIR 下也没有可用的旧文件。
    已中止，二进制与配置均未改动"
    fi
  done

  # 目标被占成目录时 install_file 会拒绝，但那已经是装到一半了，必需项一次性
  # 先说清楚。只查必需项：
  #   - 默认 MMDB 路径不在这里——它的必需性看配置里 mmdb_path 实际引用了谁，
  #     install_data 只在真要装它时才会碰到那个路径；
  #   - 可选脚本与环境文件示例（stats_reporter.sh / update-chnroute.sh / default
  #     文件）保持「坏了只影响对应功能」，留给下面的告警，不该阻断核心安装。
  for t in "$BIN_PATH" "$CONFIG_FILE" "$UNIT_FILE" "$MODULES_FILE"; do
    [ ! -d "$t" ] || die "目标路径是目录，装不了：$t（先处理它，否则装完服务起不来）"
  done
  for s in $REQUIRED_SCRIPTS; do
    t=$(p "$LIBEXEC_DIR/$s")
    [ ! -d "$t" ] || die "目标路径是目录，装不了：$t（先处理它，否则装完服务起不来）"
  done
fi

# --- 6. MMDB
# 必需性只看「这个实例实际用的那个库」：配置里 mmdb_path 为空表示禁用国家判定，
# 那就一个字节都不用下载；指向别的路径就只检查那个文件，默认库下不下来与它无关。
if [ "$DRY_RUN" -eq 0 ]; then
  case $EFFECTIVE_MMDB in
  "")
    info "[=] 配置未启用 MMDB（mmdb_path 为空），跳过下载"
    ;;
  "$CONFIG_DIR/$MMDB_NAME")
    install_data "$MMDB_NAME" "$MMDB_URL" "$MMDB_SHA_URL" ||
      die "MMDB 安装失败（配置引用了它，缺了程序起不来）。已中止，二进制与配置均未改动"
    ;;
  *)
    info "[=] 配置使用自备 MMDB：$EFFECTIVE_MMDB，不下载默认库"
    ;;
  esac

  # 存在且非空才算能起来。不证明内容合法、完整，也不证明服务账户读得到——
  # 真去解析它是程序启动时的事。
  if [ -n "$EFFECTIVE_MMDB" ]; then
    mmdb_file=$(p "$EFFECTIVE_MMDB")
    if [ ! -f "$mmdb_file" ] || [ ! -s "$mmdb_file" ]; then
      die "配置指定的 MMDB 不存在或为空：$mmdb_file。已中止，二进制与配置均未改动"
    fi
  fi
elif [ "$KEPT_CONFIG" -eq 0 ]; then
  info "[dry-run] 会下载 $MMDB_NAME 到 $CONFIG_DIR/$MMDB_NAME（sha256 校验）"
fi

# --- 7. 校验都过了，落地二进制与配置
if [ "$DRY_RUN" -eq 0 ]; then
  install_file 755 "$CANDIDATE_BIN" "$BIN_PATH" || die "安装二进制失败：$BIN_PATH"
  ok "[+] $BIN_PATH"

  if [ "$KEPT_CONFIG" -eq 0 ]; then
    install_file 644 "$CANDIDATE_CONFIG" "$CONFIG_FILE" || die "写配置失败：$CONFIG_FILE"
    ok "[+] $CONFIG_FILE"
  fi
else
  info "[dry-run] 会装 $BIN_PATH"
fi

# --- 8. 透明代理脚本
# 已存在的脚本一律不覆盖：端口、fwmark、路由表号、chnroute 路径都在 common.sh
# 里，那是文档明确让管理员手改的地方，重装把它们抹回默认值等于悄悄改配置。
if [ "$DRY_RUN" -eq 1 ]; then
  for s in $PROXY_SCRIPTS; do
    info "[dry-run] 会装 $LIBEXEC_DIR/$s（已存在则跳过）"
  done
else
  if [ "$CONTRIB_OK" -eq 0 ]; then
    warn "部分透明代理脚本下载失败（$REPO_RAW/usr/libexec/xtp-rs/）"
  fi
  for s in $PROXY_SCRIPTS; do
    dest=$(p "$LIBEXEC_DIR/$s")
    if [ -f "$dest" ] && [ -s "$dest" ]; then
      # 执行权限不在这里管：入口脚本缺执行位已经在 5b 拦过了，而 common.sh 是
      # 被 source 的共享文件，本来就不需要可执行——在这里统一告警会给出一个
      # 「chmod 755」的假建议。
      info "[=] $s 已存在，跳过（本机常量在 common.sh 里，不覆盖）"
      continue
    fi
    # 候选文件在这儿判两次必需性：5b 到本步之间还隔着 MMDB、二进制和配置的安装，
    # 候选被删掉或被清成空文件一样会产出缺 common.sh 的包。下载成功、落地成功、
    # 「现在还在」是三件事。
    if [ ! -s "$CONTRIB_CANDIDATE_DIR/$s" ]; then
      if is_required_script "$s"; then
        die "必需脚本的候选文件缺失或为空：$s（$LIBEXEC_DIR 下也没有可用的旧文件）"
      fi
      warn "$s 没下载到，$LIBEXEC_DIR 下不会有这个脚本"
      MISSING="$MISSING $s"
      continue
    fi
    if install_file 755 "$CONTRIB_CANDIDATE_DIR/$s" "$dest"; then
      ok "[+] $dest"
    elif is_required_script "$s"; then
      die "必需脚本写入失败：$dest（磁盘满 / 只读文件系统？单元起不来）"
    else
      warn "$s 写入失败：$dest"
      MISSING="$MISSING $s"
    fi
  done
fi

# --- 9. 单元、模块预加载、环境文件示例
# 内容在第 4 步已经下好（原样取仓库 contrib/ 的件，不内嵌副本：单元里写死了
# /usr/bin/xtp-rs 与 /etc/xtp-rs/config.toml，与本脚本的路径定义是同一套事实，
# 两份拷贝必然分叉）。这里只落盘，不再发请求。
if [ "$DRY_RUN" -eq 1 ]; then
  info "[dry-run] 会装 $UNIT_FILE"
  info "[dry-run] 会装 $MODULES_FILE（nft_tproxy / nft_socket 开机预加载）"
  info "[dry-run] 会装 $ENV_FILE（XTP_* 环境变量示例，已存在则跳过）"
else
  # 单元每次都覆盖：它是部署形态的一部分，不是管理员的配置
  install_file 644 "$CONTRIB_CANDIDATE_DIR/repo.$UNIT_NAME" "$UNIT_FILE" ||
    die "安装单元失败：$UNIT_FILE"
  ok "[+] $UNIT_FILE"

  # 模块预加载不能省：ExecStartPost 在单元沙盒里跑 setup-xtp-rs.sh，那里没有
  # CAP_SYS_MODULE，脚本自己的 modprobe 必然失败；只能靠 systemd-modules-load
  # 在开机时先把 nft_tproxy / nft_socket 加载好。每次覆盖，理由同上。
  install_file 644 "$CONTRIB_CANDIDATE_DIR/repo.$MODULES_NAME" "$MODULES_FILE" ||
    die "安装模块预加载文件失败：$MODULES_FILE"
  ok "[+] $MODULES_FILE"

  # 环境文件是管理员的：只在不存在时放一份全注释的示例
  if [ -f "$ENV_FILE" ] && [ -s "$ENV_FILE" ]; then
    info "[=] $ENV_FILE 已存在，跳过"
  elif [ "$ENV_FETCH_OK" -ne 1 ]; then
    warn "环境文件示例没下载到（单元里它是可选依赖，不影响启动）"
  elif install_file 644 "$CONTRIB_CANDIDATE_DIR/repo.$ENV_NAME" "$ENV_FILE"; then
    ok "[+] $ENV_FILE（示例，全部注释）"
  else
    warn "环境文件示例没装成（单元里它是可选依赖，不影响启动）"
  fi
fi

# --- 10. 立即加载内核模块
# modules-load.d 只在开机时被读；这次安装不加载的话，第一次启动就会因为模块
# 缺失而死在 ExecStartPost 上（那时错误信息在 journal 里，看起来像 nft 语法错）。
if [ "$DRY_RUN" -eq 0 ] && [ -z "$ROOT" ]; then
  # -a 不能省：不加时 modprobe 把第二个名字当成第一个模块的参数
  modprobe -a nft_tproxy nft_socket 2>/dev/null || true
  for m in nft_tproxy nft_socket; do
    [ -d "/sys/module/$m" ] ||
      die "内核模块 $m 不可用。透明代理规则需要它（nft 的 tproxy / socket 表达式），
    没装的话装对应内核模块包（Debian / Ubuntu：kmod + 对应内核的 modules-extra），
    或者这台机器根本不需要 TPROXY。已中止，未改动 systemd"
  done
  ok "[+] 内核模块 nft_tproxy / nft_socket 已加载"
fi

# --- 11. systemd
# RULES_STATE 记录这次安装到底把运行状态推进到哪一步，摘要只按它说话：
# 同一份输出里既说「规则没生效」又说「已经生效」比不报还糟。
RULES_STATE=""
if [ -n "$ROOT" ]; then
  RULES_STATE=root
  info "[=] --root：不动 systemd（文件只写到 $ROOT 下）"
elif [ "$DRY_RUN" -eq 1 ]; then
  info "[dry-run] 会执行：systemctl daemon-reload; systemctl enable $SERVICE"
  if [ "$NO_START" -eq 0 ]; then
    info "[dry-run] 会执行：systemctl restart $SERVICE（随后 setup-xtp-rs.sh 加 nft 规则）"
  else
    info "[dry-run] --no-start：只设置开机自启，本次不启动或重启服务"
  fi
else
  systemctl daemon-reload || die "systemctl daemon-reload 失败"
  systemctl enable "$SERVICE" >/dev/null || die "systemctl enable $SERVICE 失败"
  ok "[+] 已 enable $SERVICE"

  if [ "$NO_START" -eq 1 ]; then
    RULES_STATE=notstarted
  else
    # restart 而不是 start：重装场景要让新二进制 / 新配置真的生效
    if systemctl restart "$SERVICE"; then
      ok "[+] 已启动 $SERVICE"
    else
      warn "启动失败，最近的日志："
      journalctl -u "$SERVICE" -n 20 --no-pager || true
      die "服务没起来，安装未完成"
    fi
    # restart 返回 0 只代表 systemd 收下了请求，这里再确认一次真的 active。
    # Type=simple 的 start 作业要等 ExecStartPost（那个 sleep 0.5 加 setup）跑完
    # 才完成，所以走到这里时规则应当已经加过了。
    sleep 1
    if systemctl is-active --quiet "$SERVICE"; then
      ok "[+] $SERVICE 正在运行"
    else
      warn "服务没有保持 active，最近的日志："
      journalctl -u "$SERVICE" -n 20 --no-pager || true
      die "服务起来后立刻退出了"
    fi
    # 规则真的加上没有，是「装完能不能用」的唯一硬证据。表名取 common.sh 里的
    # XTP_TABLE_NAME（管理员可以改它），与 setup 脚本用的是同一个值。
    # 走到这里说明 ExecStartPost 已经成功退出（Type=simple 的启动作业要等它跑完）。
    # 查询失败不等于「表从未存在」——命令本身出错也是非零，所以把 nft 自己的
    # 输出留下来，让管理员能区分规则缺失和查询故障。
    if nft list table inet "$TABLE_NAME" >/dev/null; then
      ok "[+] nftables 表 inet $TABLE_NAME 已加载"
      RULES_STATE=confirmed
    else
      warn "无法确认 nftables 表 inet $TABLE_NAME 是否存在，最近的日志："
      journalctl -u "$SERVICE" -n 20 --no-pager || true
      die "服务在跑，但无法确认透明代理规则已加载，安装验证未完成"
    fi
  fi
fi

# ---------------------------------------------------------------- 结果

# 预演到此为止：没下载、没校验、没写文件、没碰 systemd，不能打印安装完成
if [ "$DRY_RUN" -eq 1 ]; then
  echo
  info "[dry-run] 预演结束，未写入任何文件、未改动 systemd"
  exit 0
fi

# 摘要只按实际状态说话。走到这里状态一定被赋过值，没赋值说明上面漏了一条分支，
# 那是代码 bug：不能先打印「安装完成」再补一句「不知道装成什么样」。
case $RULES_STATE in
confirmed | notstarted | root) : ;;
*) die "内部错误：未识别的安装状态「$RULES_STATE」，请报告这个问题" ;;
esac

echo
if [ -n "$MISSING" ]; then
  warn "这些没装成功：$MISSING"
  warn "可重新执行本脚本补齐（已存在的配置、脚本和 mmdb 都会保留）；反复失败先查网络"
  echo
fi

ok "=============================="
ok " xtp-rs 安装完成"
ok "=============================="
info "二进制：  $BIN_PATH"
info "配置：    $CONFIG_FILE"
info "规则脚本：$(p "$LIBEXEC_DIR")/"
info "模块预加载：$MODULES_FILE（nft_tproxy / nft_socket）"
info "服务：    $SERVICE"
if [ "$KEPT_CONFIG" -eq 1 ]; then
  # 保留原配置时 $UPSTREAM 只是本次参数，未必等于文件里的值，别当成事实播报
  info "上游：    以 $CONFIG_FILE 里的 [[upstream]] 为准（本次未改动该文件）"
else
  info "上游：    $UPSTREAM"
fi
echo
info "常用命令："
info "  systemctl status $SERVICE"
info "  journalctl -u $SERVICE -f"
info "  改完 $CONFIG_FILE 后 systemctl reload $SERVICE（SIGHUP 热重载）"
info "  临时切换代理模式：systemctl kill -s USR1 $SERVICE（smart → global → bypass）"
info "  清理 nft 规则并停服：systemctl disable --now $SERVICE"
info "  刷新中国大陆 IP 列表（需 XTP_BYPASS_CHNROUTE=1）：$LIBEXEC_DIR/update-chnroute.sh"
# 运行状态只按实际检查到的说话，且不再播报具体上游地址：保留已有配置时
# $UPSTREAM 只是本次参数，跟文件里写的可能不是一回事。
echo
case $RULES_STATE in
confirmed)
  info "注意：服务已启动，已确认 nftables 表 inet $TABLE_NAME 加载成功。"
  info "      被代理的连接经配置里的 SOCKS5 上游出去；命中直连规则（如中国大陆、"
  info "      局域网）的流量仍然直连。上游没起来时，需要代理的连接是「不通」而不是"
  info "      「直连」——这是 TPROXY 的工作方式，不是故障。"
  ;;
notstarted)
  info "注意：本次没有启动或重启服务（--no-start），只设置了开机自启。"
  info "      已经在跑的进程和已有规则保持原样；要真正停掉透明代理用"
  info "      systemctl disable --now $SERVICE。"
  ;;
root)
  info "注意：文件已写到 $ROOT 下，本机的服务与 nftables 规则都没有动。"
  info "      到目标机器上再执行：modprobe -a nft_tproxy nft_socket &&"
  info "      systemctl daemon-reload && systemctl enable --now $SERVICE"
  ;;
esac
info "      入口接口、端口集合、chnroute 直连等都在 $LIBEXEC_DIR/common.sh 与"
info "      $ENV_FILE 里调，改完重跑 $LIBEXEC_DIR/setup-xtp-rs.sh。"
}

main "$@"
