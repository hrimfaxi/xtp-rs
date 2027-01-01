#!/bin/sh
# scripts/linux_install.sh 的离线测试。
#
#   sh scripts/test_linux_install.sh
#
# 不联网、不碰 /：安装落在临时目录（--root），二进制用桩（--binary），下载用
# PATH 前面的假 curl 驱动。**contrib 文件走假 curl 时是从本仓库的 contrib/ 读的**
# 真实文件——这样 common.sh 里的常量名（XTP_TPROXY_PORT 等）、单元里写死的路径
# 一旦和安装脚本的假设分叉，这里就会红，而不是等到装到真机上才发现。
#
# 重点覆盖失败路径，它们决定「报成功但实际不可用」会不会再发生：
#
#   1. 架构 / 字节序 → 产物名映射，以及假的 uname/od 驱动的整条调用链
#   2. --dry-run 不写文件、也不执行已有二进制
#   3. --root 沙箱安装落地的文件、权限、单元与 contrib 一致、modules-load.d 有内容
#   4. 空参数（--root / --binary / --upstream / 缺端口的上游）被拒
#   5. mmdb：下载失败 / 为空 / sha 不匹配 / 目标是目录 → 非零退出
#   6. mmdb 需求按实例实际引用的库判断：禁用就不下载，自备库缺失就中止
#   7. listen 端口与 common.sh 的 XTP_TPROXY_PORT 不一致 → 中止
#   8. fwmark 撞上待代理标记 / 与旁路标记不一致 → 中止
#   9. 配置校验（-T）失败 → 中止，旧二进制与旧配置都不动
#  10. 重装保留管理员改动；--force 才覆盖配置
#  11. 已存在的 /usr/libexec/xtp-rs/*.sh 不覆盖（那里的常量是手改的）
#  12. setup-xtp-rs.sh 缺失 → 中止（单元的 ExecStartPost 依赖它）
#  13. umask 077 下配置与 mmdb 仍能被服务读到
#  14. 真实编译产物的 -T 契约：本脚本生成的配置能通过真实二进制，且
#      cfg_str / cfg_raw 能从它的输出里取到 mmdb_path / listen / fwmark
#  15. `curl | sh` 下载被截断时不会执行半截脚本（main 在文件末尾才调用）
#
# 不覆盖：真正联网下载、真正 systemctl enable & restart、真机的 nft/modprobe
# 环节（要 root 且会改本机防火墙，改由代码审查与真机验证保证）。
set -u

die() {
  echo "FAIL: $*" >&2
  exit 1
}

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="$ROOT/scripts/linux_install.sh"
CONTRIB="$ROOT/contrib"
UNIT_SRC="$CONTRIB/etc/systemd/system/xtp-rs.service"
MODULES_SRC="$CONTRIB/etc/modules-load.d/xtp-rs.conf"
COMMON_SRC="$CONTRIB/usr/libexec/xtp-rs/common.sh"
MMDB_NAME=Country-only-cn-private.mmdb
UNIT_NAME=xtp-rs.service
PROXY_SCRIPTS="common.sh setup-xtp-rs.sh unsetup-xtp-rs.sh update-chnroute.sh stats_reporter.sh"

[ -f "$SRC" ] || die "找不到 $SRC"
[ -f "$UNIT_SRC" ] || die "找不到 $UNIT_SRC"
[ -f "$MODULES_SRC" ] || die "找不到 $MODULES_SRC"
[ -f "$COMMON_SRC" ] || die "找不到 $COMMON_SRC"

WORK=$(mktemp -d) || die "mktemp -d 失败（TMPDIR 不可用？）"
[ -n "$WORK" ] && [ -d "$WORK" ] || die "临时目录不可用：「$WORK」"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0

pass() {
  PASS=$((PASS + 1))
  echo "ok   $1"
}

fail() {
  FAIL=$((FAIL + 1))
  echo "FAIL $1：$2"
}

check() {
  desc=$1
  shift
  if "$@" >/dev/null 2>&1; then
    pass "$desc"
  else
    fail "$desc" "命令失败：$*"
  fi
}

# ---------------------------------------------------------------- 假 curl

# 只实现脚本用到的 `curl -fsSL -o DEST URL`，行为由环境变量驱动：
#   FAKE_FAIL_SUBSTR   URL 含这个子串就失败（返回 22，模拟 404）
#   FAKE_PARTIAL_SUBSTR   URL 含这个子串时先写半截内容再失败（模拟断流：命令返回
#                       非零但目标文件非空，这是「半截脚本被装成可执行文件」的来源）
#   FAKE_EMPTY_NAME    这个文件名的内容返回空
#   FAKE_PAYLOAD_DIR   按 URL 的 basename 从这里取内容
# 带 /contrib/ 的 URL 一律先按仓库相对路径取真文件，取不到再退回上面两条。
FAKE_BIN="$WORK/bin"
mkdir -p "$FAKE_BIN"
cat >"$FAKE_BIN/curl" <<'FAKE'
#!/bin/sh
out=""
url=""
while [ $# -gt 0 ]; do
  case $1 in
  -o)
    out=$2
    shift 2
    ;;
  -*) shift ;;
  *)
    url=$1
    shift
    ;;
  esac
done
[ -n "$out" ] || exit 2
if [ -n "${FAKE_PARTIAL_SUBSTR:-}" ]; then
  case $url in
  *"$FAKE_PARTIAL_SUBSTR"*)
    printf 'half-a-script' >"$out"
    exit 22
    ;;
  esac
fi
if [ -n "${FAKE_FAIL_SUBSTR:-}" ]; then
  case $url in
  *"$FAKE_FAIL_SUBSTR"*)
    echo "curl: (22) The requested URL returned error: 404" >&2
    exit 22
    ;;
  esac
fi
name=${url##*/}
if [ -n "${FAKE_EMPTY_NAME:-}" ] && [ "$name" = "$FAKE_EMPTY_NAME" ]; then
  : >"$out"
  exit 0
fi
# contrib 下的文件用仓库里的真件：安装脚本对 common.sh 常量名、单元路径的假设
# 必须跟 contrib/ 的真实内容对得上，用 "stub" 顶着就测不出来
case $url in
*/contrib/*)
  rel=${url##*/contrib/}
  if [ -f "${FAKE_CONTRIB_ROOT:-}/$rel" ]; then
    cat "${FAKE_CONTRIB_ROOT:-}/$rel" >"$out"
    exit 0
  fi
  ;;
esac
if [ -n "${FAKE_PAYLOAD_DIR:-}" ] && [ -f "$FAKE_PAYLOAD_DIR/$name" ]; then
  cat "$FAKE_PAYLOAD_DIR/$name" >"$out"
else
  printf 'stub\n' >"$out"
fi
exit 0
FAKE
chmod 755 "$FAKE_BIN/curl"

# 假 uname / od：用来驱动真实的架构调用链（uname -m → 字节序探测 → 产物名）。
# 没设环境变量时透传给真命令，避免影响正常的架构计算。
cat >"$FAKE_BIN/uname" <<'FAKE'
#!/bin/sh
if [ "$1" = "-m" ] && [ -n "${FAKE_UNAME_M:-}" ]; then
  printf '%s\n' "$FAKE_UNAME_M"
  exit 0
fi
exec /usr/bin/uname "$@"
FAKE
cat >"$FAKE_BIN/od" <<'FAKE'
#!/bin/sh
if [ -n "${FAKE_OD_FAIL:-}" ]; then
  echo "od: cannot open input" >&2
  exit 1
fi
if [ -n "${FAKE_OD_OUT:-}" ]; then
  printf '%s\n' "$FAKE_OD_OUT"
  exit "${FAKE_OD_RC:-0}"
fi
exec /usr/bin/od "$@"
FAKE
chmod 755 "$FAKE_BIN/uname" "$FAKE_BIN/od"

# 假 install：FAKE_INSTALL_FAIL_SUBSTR 出现在任一参数里就失败，用来模拟「磁盘满 /
# 只读文件系统」这类下载成功但写不进去的情形，不必真去填满磁盘。
cat >"$FAKE_BIN/install" <<'FAKE'
#!/bin/sh
# FAKE_INSTALL_PURGE=名字：装数据文件（源路径形如 */data.*）时把候选目录里那个
# 脚本删掉，模拟「5b 预检通过之后、落地之前候选被删或被打成空文件」。
if [ -n "${FAKE_INSTALL_PURGE:-}" ]; then
  for a in "$@"; do
    case $a in
    */data.*)
      rm -f "$(dirname "$a")/contrib/$FAKE_INSTALL_PURGE"
      ;;
    esac
  done
fi
if [ -n "${FAKE_INSTALL_FAIL_SUBSTR:-}" ]; then
  for a in "$@"; do
    case $a in
    *"$FAKE_INSTALL_FAIL_SUBSTR"*)
      echo "install: cannot create regular file: No space left on device" >&2
      exit 1
      ;;
    esac
  done
fi
exec /usr/bin/install "$@"
FAKE
chmod 755 "$FAKE_BIN/install"

cat >"$FAKE_BIN/wget" <<'FAKE'
#!/bin/sh
out=""
url=""
while [ $# -gt 0 ]; do
  case $1 in
  -O)
    out=$2
    shift 2
    ;;
  -*) shift ;;
  *)
    url=$1
    shift
    ;;
  esac
done
[ -n "$out" ] || exit 2
printf 'wget:%s\n' "${url##*/}" >"$out"
exit 0
FAKE
chmod 755 "$FAKE_BIN/wget"

# 假 python3：只给上游探测用（`python3 - HOST PORT`，脚本正文走标准输入）。
# 默认模拟握手成功；环境变量可让它模拟各类失败。
PROBE_BIN="$WORK/bin-probe"
mkdir -p "$PROBE_BIN"
cat >"$PROBE_BIN/python3" <<'FAKE'
#!/bin/sh
cat >/dev/null
[ -n "${FAKE_PROBE_ARGS:-}" ] && printf '%s\n' "$*" >>"$FAKE_PROBE_ARGS"
port=$3
if [ -n "${FAKE_PROBE_FAIL_PORT:-}" ] && [ "$port" = "$FAKE_PROBE_FAIL_PORT" ]; then
  printf '%s\n' "${FAKE_PROBE_FAIL_MSG:-无法连接：Connection refused}"
  exit 2
fi
if [ -n "${FAKE_PROBE_MSG:-}" ]; then
  printf '%s\n' "$FAKE_PROBE_MSG"
fi
exit "${FAKE_PROBE_RC:-0}"
FAKE
chmod 755 "$PROBE_BIN/python3"

# 桩二进制：-T 的退出码由 STUB_RC 决定；被调用时往 STUB_MARKER 记账（用来断言
# --dry-run 没有执行已有二进制）。-T 输出要忠实模仿真实程序：规范化后的配置打到
# stdout，安装脚本靠它读 mmdb_path / listen / fwmark —— 桩不回显的话，那几条
# 判定在测试里永远走「拿不到值」的分支，等于没测。
STUB="$WORK/stub-bin"
cat >"$STUB" <<'STUBEOF'
#!/bin/sh
[ -n "${STUB_MARKER:-}" ] && echo "invoked: $*" >>"$STUB_MARKER"
rc=${STUB_RC:-0}
[ "$rc" -ne 0 ] && exit "$rc"
if [ "${1:-}" = "-T" ]; then
  cfg=""
  shift
  while [ $# -gt 0 ]; do
    case $1 in
    -c) cfg=$2; shift 2 ;;
    *) shift ;;
    esac
  done
  [ -n "$cfg" ] || exit 0
  listen=$(sed -n 's/^listen = "\(.*\)"$/\1/p' "$cfg" | tail -1)
  [ -n "$listen" ] || listen="[::]:10810"
  printf 'listen = "%s"\n' "$listen"
  printf 'udp = true\n'
  fwmark=$(sed -n 's/^fwmark = \(.*\)$/\1/p' "$cfg" | tail -1)
  printf 'fwmark = %s\n' "${fwmark:-2}"
  mmdb=$(sed -n 's/^mmdb_path = "\(.*\)"$/\1/p' "$cfg" | tail -1)
  [ -n "$mmdb" ] && printf 'mmdb_path = "%s"\n' "$mmdb"
  exit 0
fi
exit 0
STUBEOF
chmod 755 "$STUB"

# 一份 sha 能对上的 mmdb：好几条用例要靠它走到「下载成功」之后的分支
PAY_OK="$WORK/payload-ok"
mkdir -p "$PAY_OK"
printf 'the-real-one\n' >"$PAY_OK/$MMDB_NAME"
printf '%s  %s\n' \
  "$(printf 'the-real-one\n' | sha256sum | awk '{print $1}')" "$MMDB_NAME" \
  >"$PAY_OK/$MMDB_NAME.sha256sum"

# 一份 sha 对不上的：模拟「下到的是错误页而不是数据库」
PAY_BAD="$WORK/payload-bad"
mkdir -p "$PAY_BAD"
printf 'not-the-db\n' >"$PAY_BAD/$MMDB_NAME"
printf '%s  %s\n' \
  "$(printf 'the-real-one\n' | sha256sum | awk '{print $1}')" "$MMDB_NAME" \
  >"$PAY_BAD/$MMDB_NAME.sha256sum"

# 沙箱：--root 下所有运行时路径都落在这里
new_bare_sandbox() {
  sb=$1
  rm -rf "$sb"
  mkdir -p "$sb" || die "建不出沙箱 $sb"
}

# run_install <期望退出码语义：零|非零> ...：跑一次安装，输出存 $OUT、退出码存 $RC
run_install() {
  run_expect=$1
  shift
  OUT=$(FAKE_CONTRIB_ROOT="$CONTRIB" PATH="$FAKE_BIN:$PATH" sh "$SRC" "$@" 2>&1)
  RC=$?
  case $run_expect in
  零) [ "$RC" -eq 0 ] && return 0 || return 1 ;;
  非零) [ "$RC" -ne 0 ] && return 0 || return 1 ;;
  esac
}

# 安装一次成功的沙箱，后面很多用例在它上面改
install_ok() { # install_ok <沙箱> [额外参数...]
  sb=$1
  shift
  FAKE_PAYLOAD_DIR="$PAY_OK" run_install 零 --root "$sb" --binary "$STUB" "$@" || {
    fail "基准安装（--root $sb）" "非零退出"
    printf '%s\n' "$OUT" | sed 's/^/       /'
    return 1
  }
}

# ---------------------------------------------------------------- 1. 函数级

: >"$WORK/fn.sh"
for fn in probe_little_endian resolve_machine target_name config_body cfg_str cfg_raw \
  _sh_read_const sh_const_num sh_const_str fetch \
  split_upstream_addr trim_input probe_eval_hex probe_socks5_python probe_socks5_nc \
  probe_socks5_bash probe_upstream prompt_read prompt_upstream; do
  sed -n "/^$fn()/,/^}/p" "$SRC" >>"$WORK/fn.sh"
  # 一行式定义（sh_const_num() { ...; }）没有单独一行的 }，单独抽出来
  grep "^$fn() {.*; }\$" "$SRC" >>"$WORK/fn.sh"
done
[ -s "$WORK/fn.sh" ] || die "没能从 $SRC 抽出待测函数"

map_expect() {
  want=$1
  shift
  got=$(
    # shellcheck disable=SC1090
    . "$WORK/fn.sh"
    target_name "$@"
  ) || got="<拒绝>"
  if [ "$got" = "$want" ]; then
    pass "架构 $* → $want"
  else
    fail "架构 $* → $want" "实际 $got"
  fi
}

# release 矩阵里的 musl 产物名，逐个对上
map_expect x86_64-linux-musl x86_64 0
map_expect x86_64-linux-musl amd64 0
map_expect i686-linux-musl i386 0
map_expect i686-linux-musl i686 0
map_expect aarch64-linux-musl aarch64 0
map_expect aarch64-linux-musl arm64 0
map_expect armv7-linux-musl armv7l 0
map_expect armv7-linux-muslhf armv7l 1
map_expect mips-linux-musl mips 0
map_expect mipsel-linux-musl mipsel 0
map_expect mips64-linux-musl mips64 0
map_expect mips64el-linux-musl mips64el 0
map_expect '<拒绝>' riscv64 0
map_expect '<拒绝>' ''

resolve_expect() { # resolve_expect WANT MACHINE LITTLE_ENDIAN
  want=$1
  got=$(
    # shellcheck disable=SC1090
    . "$WORK/fn.sh"
    resolve_machine "$2" "$3"
  )
  if [ "$got" = "$want" ]; then
    pass "字节序细化 $2/le=$3 → $want"
  else
    fail "字节序细化 $2/le=$3 → $want" "实际 $got"
  fi
}

# uname -m 在 MIPS 上不带字节序（内核 UTS_MACHINE 恒为 mips/mips64），
# 所以要按实际字节序细化；mipsel / mips64el 本身已明确，原样返回
resolve_expect mipsel mips 1
resolve_expect mips mips 0
resolve_expect mips64el mips64 1
resolve_expect mips64 mips64 0
resolve_expect mipsel mipsel 0
resolve_expect mips64el mips64el 0

le=$(
  # shellcheck disable=SC1090
  . "$WORK/fn.sh"
  probe_little_endian
)
case $le in
0 | 1) pass "本机字节序探测返回 0/1" ;;
*) fail "本机字节序探测返回 0/1" "实际「$le」" ;;
esac

# common.sh 的常量名是安装器的契约：端口、fwmark、表名的耦合检查全按名字取值，
# 而「取到的值必须就是 shell 真正采用的值」是这套校验成立的前提。这几条只依赖
# 解析函数与仓库里的 common.sh，与 Rust 编译产物无关。
# 常量解析的统一用例：只差用哪个解析函数（sh_const_num / sh_const_str）
const_case() { # const_case <解析函数> <描述> <文件内容> <NAME> <期望值|拒绝>
  cc_fn=$1
  cc_desc=$2
  cc_file="$WORK/const.sh"
  printf '%s\n' "$3" >"$cc_file"
  got=$(
    # shellcheck disable=SC1090
    . "$WORK/fn.sh"
    "$cc_fn" "$cc_file" "$4" 2>/dev/null
  )
  rc=$?
  if [ "$5" = "拒绝" ]; then
    if [ "$rc" -ne 0 ]; then
      pass "$cc_fn $cc_desc → 拒绝"
    else
      fail "$cc_fn $cc_desc → 拒绝" "接受了，取到「$got」"
    fi
  elif [ "$rc" -eq 0 ] && [ "$got" = "$5" ]; then
    pass "$cc_fn $cc_desc → $5"
  else
    fail "$cc_fn $cc_desc → $5" "取到「$got」（rc=$rc）"
  fi
}

# 仓库里真实的 common.sh 必须能被读出来——这是安装器全部一致性检查的前提
real_const() { # real_const <解析函数> <NAME> <期望值>
  got=$(
    # shellcheck disable=SC1090
    . "$WORK/fn.sh"
    "$1" "$COMMON_SRC" "$2" 2>/dev/null
  )
  rc=$?
  if [ "$rc" -eq 0 ] && [ "$got" = "$3" ]; then
    pass "仓库 common.sh 的 $2 = $3"
  else
    fail "仓库 common.sh 的 $2 = $3" "取到「$got」（rc=$rc）"
  fi
}

real_const sh_const_num XTP_TPROXY_PORT 10810
real_const sh_const_num XTP_FWMARK 1
real_const sh_const_num XTP_BYPASS_MARK 2
real_const sh_const_str XTP_TABLE_NAME xtp-rs

const_case sh_const_num 纯十进制 'XTP_FWMARK=3' XTP_FWMARK 3
# 行尾空白在 shell 里仍是合法赋值，值还是 3
const_case sh_const_num 行尾空白 'XTP_FWMARK=3 ' XTP_FWMARK 3
# 等号后的空格不是「3」：shell 会拿空的 XTP_FWMARK 去执行命令 3，不是赋值
const_case sh_const_num 等号后空格 'XTP_FWMARK= 3' XTP_FWMARK 拒绝
const_case sh_const_num 行首缩进 ' XTP_FWMARK=3' XTP_FWMARK 拒绝
const_case sh_const_num '带 export' 'export XTP_FWMARK=3' XTP_FWMARK 拒绝
const_case sh_const_num 行尾注释 'XTP_FWMARK=3 # x' XTP_FWMARK 3
const_case sh_const_num 重复赋值 'XTP_FWMARK=1
XTP_FWMARK=2' XTP_FWMARK 拒绝
const_case sh_const_num '规范赋值加 export 重定义' 'XTP_FWMARK=1
export XTP_FWMARK=2' XTP_FWMARK 拒绝
const_case sh_const_num 表达式 'XTP_FWMARK=1+1' XTP_FWMARK 拒绝
const_case sh_const_num 引号包裹 'XTP_FWMARK="3"' XTP_FWMARK 拒绝
# 02 与 2 是同一个数值，但调用方是字符串比较，判成不同就会放行标记冲突
const_case sh_const_num 前导零 'XTP_FWMARK=02' XTP_FWMARK 拒绝
const_case sh_const_num 前导零多个 'XTP_FWMARK=002' XTP_FWMARK 拒绝
# 单独的 0 合法（fwmark = 0 表示不设 SO_MARK）
const_case sh_const_num 单独零 'XTP_FWMARK=0' XTP_FWMARK 0
const_case sh_const_num 未定义 'XTP_OTHER=1' XTP_FWMARK ""
# 别的字段的行尾注释里提到同名赋值，不能算成「又一次声明」
const_case sh_const_num 别的行的注释提到它 'XTP_TCP_PORTS="80 443" # 例 XTP_FWMARK=1
XTP_FWMARK=3' XTP_FWMARK 3
# += 也是直接赋值，与规范写法混用同样判为歧义
const_case sh_const_num 追加赋值 'XTP_FWMARK=1
XTP_FWMARK+=2' XTP_FWMARK 拒绝
const_case sh_const_num '只写 readonly' 'readonly XTP_FWMARK=3' XTP_FWMARK 拒绝
# 注释掉的旧赋值不该让文件变成「歧义」
const_case sh_const_num 注释掉的同名赋值 '# XTP_FWMARK=9
XTP_FWMARK=3' XTP_FWMARK 3

const_case sh_const_str 裸标识 'XTP_TABLE_NAME=xtp-rs' XTP_TABLE_NAME xtp-rs
const_case sh_const_str 双引号 'XTP_TABLE_NAME="xtp-rs"' XTP_TABLE_NAME xtp-rs
const_case sh_const_str 行尾注释 'XTP_TABLE_NAME="a" # 备注' XTP_TABLE_NAME a
const_case sh_const_str 重复定义 'XTP_TABLE_NAME=a
XTP_TABLE_NAME=b' XTP_TABLE_NAME 拒绝
const_case sh_const_str '带 export' 'export XTP_TABLE_NAME=a' XTP_TABLE_NAME 拒绝
# 规范赋值 + 后面用 export 改写：shell 用的是后一个，读第一个就是读错了
const_case sh_const_str '规范赋值加 export 重定义' 'XTP_TABLE_NAME=a
export XTP_TABLE_NAME=b' XTP_TABLE_NAME 拒绝
const_case sh_const_str 变量展开 'XTP_TABLE_NAME="$HOME"' XTP_TABLE_NAME 拒绝
const_case sh_const_str 未定义 'XTP_OTHER=1' XTP_TABLE_NAME ""

# ---------------------------------------------------------------- 1b. 上游地址与探测

split_case() { # split_case <期望 HOST|PORT 或 拒绝> <描述> <地址>
  want=$1
  sc_desc=$2
  sc_addr=$3
  got=$(
    # shellcheck disable=SC1090
    . "$WORK/fn.sh"
    split_upstream_addr "$sc_addr" || exit 1
    printf '%s|%s' "$UPSTREAM_HOST" "$UPSTREAM_PORT"
  ) 2>/dev/null
  rc=$?
  if [ "$want" = "拒绝" ]; then
    if [ "$rc" -ne 0 ]; then
      pass "$sc_desc"
    else
      fail "$sc_desc" "接受了，拆出「$got」"
    fi
  elif [ "$rc" -eq 0 ] && [ "$got" = "$want" ]; then
    pass "$sc_desc"
  else
    fail "$sc_desc" "实际「$got」（rc=$rc）"
  fi
}

split_case '127.0.0.1|10808' '上游地址 IPv4:端口' '127.0.0.1:10808'
split_case '::1|1080' '上游地址 方括号 IPv6' '[::1]:1080'
split_case '10.0.0.2|2080' '上游地址 端口前导零按十进制' '10.0.0.2:02080'
split_case 拒绝 '上游地址 缺端口' 'example.com'
split_case 拒绝 '上游地址 域名带端口' 'example.com:1080'
split_case 拒绝 '上游地址 端口非数字' '127.0.0.1:abc'
split_case 拒绝 '上游地址 端口 0' '127.0.0.1:0'
split_case 拒绝 '上游地址 端口越界' '127.0.0.1:65536'
split_case 拒绝 '上游地址 裸 IPv6 缺方括号' '::1:1080'
split_case 拒绝 '上游地址 空主机' ':1080'

# 探测结果映射：假 python3 的退出码 → probe_upstream 的返回码与 PROBE_MSG
probe_case() { # probe_case <描述> <地址> <期望 rc> <期望输出子串>
  pc_desc=$1
  pc_addr=$2
  pc_want_rc=$3
  pc_want_msg=$4
  pc_out=$(
    # shellcheck disable=SC1090
    PATH="$PROBE_BIN:$PATH" FAKE_PROBE_RC="${FAKE_PROBE_RC:-0}" \
      FAKE_PROBE_MSG="${FAKE_PROBE_MSG:-}" FAKE_PROBE_FAIL_PORT="${FAKE_PROBE_FAIL_PORT:-}" \
      . "$WORK/fn.sh"
    rc=0
    probe_upstream "$pc_addr" || rc=$?
    printf '%s|%s' "$rc" "$PROBE_MSG"
  )
  if printf '%s\n' "$pc_out" | grep -q "^$pc_want_rc|.*$pc_want_msg"; then
    pass "$pc_desc"
  else
    fail "$pc_desc" "实际「$pc_out」（期望 rc=$pc_want_rc，含「$pc_want_msg」）"
  fi
}

probe_case '探测成功 → 0' 127.0.0.1:1080 0 ''
FAKE_PROBE_RC=2 FAKE_PROBE_MSG='SOCKS5 握手失败' \
  probe_case '探测连不上 → 1' 127.0.0.1:1080 1 'SOCKS5 握手失败'
FAKE_PROBE_RC=2 FAKE_PROBE_MSG='无法连接：Connection refused' \
  probe_case '探测连接失败信息透传' 127.0.0.1:1080 1 'Connection refused'
FAKE_PROBE_RC=4 FAKE_PROBE_MSG='SOCKS5 服务不接受无认证方式（可能需要用户名/密码）' \
  probe_case '探测要求认证 → 2' 127.0.0.1:1080 2 '不接受无认证方式'
FAKE_PROBE_RC=7 FAKE_PROBE_MSG='boom' probe_case '探测程序异常 → 1' 127.0.0.1:1080 1 '探测异常'

# probe_upstream 拆方括号 IPv6 后把纯 host 交给探测程序
probe_args_file="$WORK/probe-args"
: >"$probe_args_file"
pc_out=$(
  # shellcheck disable=SC1090
  PATH="$PROBE_BIN:$PATH" FAKE_PROBE_ARGS="$probe_args_file" . "$WORK/fn.sh"
  probe_upstream '[::1]:1080' || true
)
[ "$(cat "$probe_args_file")" = "- ::1 1080" ] &&
  pass "探测程序收到剥离方括号的 IPv6 host" ||
  fail "探测程序收到剥离方括号的 IPv6 host" "实际「$(cat "$probe_args_file")」"

# 三个探测工具都没有时返回 3（调用方警告后照常使用，不把「测不了」当不可用）
empty_bin="$WORK/no-tools-bin"
mkdir -p "$empty_bin"
pc_out=$(
  PATH="$empty_bin"
  # shellcheck disable=SC1090
  . "$WORK/fn.sh"
  rc=0
  probe_upstream 127.0.0.1:1080 || rc=$?
  printf '%s|%s' "$rc" "$PROBE_MSG"
)
case $pc_out in
3*未找到*) pass "缺探测工具时返回 3 并说明原因" ;;
*) fail "缺探测工具时返回 3 并说明原因" "实际「$pc_out」" ;;
esac

# 真实探测代码走一次本地 SOCKS5 假服务器（仅回环，不联网），锁住内嵌 Python
# 与协议字节；上面的用例只验证退出码映射，假 python3 不会发现 Python 代码写错。
real_py3=$(command -v python3 2>/dev/null || true)
if [ -n "$real_py3" ]; then
  srv_ready="$WORK/socks-ready"
  rm -f "$srv_ready"
  "$real_py3" - "$srv_ready" <<'PY' &
import os, socket, sys
ready = sys.argv[1]
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen(1)
tmp = ready + ".tmp"
with open(tmp, "w") as f:
    f.write(str(s.getsockname()[1]))
os.rename(tmp, ready)
c, _ = s.accept()
c.settimeout(2)
if c.recv(3) == b"\x05\x01\x00":
    c.sendall(b"\x05\x00")
c.close()
s.close()
PY
  srv_pid=$!
  i=0
  while [ ! -s "$srv_ready" ] && [ "$i" -lt 100 ]; do
    i=$((i + 1))
    sleep 0.05
  done
  if [ -s "$srv_ready" ]; then
    srv_port=$(cat "$srv_ready")
    real_out=$(
      PATH="$(dirname "$real_py3"):/usr/bin:/bin:/usr/sbin" sh -c '
        # shellcheck disable=SC1090
        . "$1"
        rc=0
        probe_upstream "127.0.0.1:$2" || rc=$?
        printf "%s|%s" "$rc" "$PROBE_MSG"
      ' _ "$WORK/fn.sh" "$srv_port" 2>&1
    )
    if [ "$real_out" = "0|" ]; then
      pass "真实探测：本地 SOCKS5 无认证握手成功"
    else
      fail "真实探测：本地 SOCKS5 无认证握手成功" "实际「$real_out」"
    fi
  else
    fail "真实探测：本地 SOCKS5 无认证握手成功" "假服务器没起来"
  fi
  kill "$srv_pid" 2>/dev/null || true
  wait "$srv_pid" 2>/dev/null || true
fi

# 交互提示：用文件当输入，验证默认值、校验循环、失败后确认/重输
prompt_case() { # prompt_case <描述> <输入文件> <期望 UPSTREAM> <期望输出子串>
  pt_desc=$1
  pt_in=$2
  pt_want_up=$3
  pt_want_msg=$4
  pt_out=$(
    PATH="$PROBE_BIN:$PATH" FAKE_PROBE_RC="${FAKE_PROBE_RC:-0}" \
      FAKE_PROBE_MSG="${FAKE_PROBE_MSG:-}" FAKE_PROBE_FAIL_PORT="${FAKE_PROBE_FAIL_PORT:-}" \
      sh -c '
        # shellcheck disable=SC1090
        . "$1"
        warn() { printf "WARN:%s\n" "$*"; }
        ok() { printf "OK:%s\n" "$*"; }
        die() { printf "DIE:%s\n" "$*"; exit 1; }
        DEFAULT_UPSTREAM=127.0.0.1:10808
        PROMPT_IN=$2
        prompt_upstream
        printf "UPSTREAM=%s\n" "$UPSTREAM"
      ' _ "$WORK/fn.sh" "$pt_in"
  )
  pt_rc=$?
  if [ "$pt_rc" -eq 0 ] && printf '%s\n' "$pt_out" | grep -qF "UPSTREAM=$pt_want_up" &&
    printf '%s\n' "$pt_out" | grep -qF -- "$pt_want_msg"; then
    pass "$pt_desc"
  else
    fail "$pt_desc" "rc=$pt_rc，输出不符（期望 UPSTREAM=$pt_want_up，含「$pt_want_msg」）"
    printf '%s\n' "$pt_out" | sed 's/^/       /'
  fi
}

pt_default="$WORK/prompt-default"
printf '\n' >"$pt_default"
prompt_case '交互提示 直接回车用默认 10808' "$pt_default" 127.0.0.1:10808 '握手成功'

pt_custom="$WORK/prompt-custom"
printf '127.0.0.1:1080\n' >"$pt_custom"
prompt_case '交互提示 输入自定义地址' "$pt_custom" 127.0.0.1:1080 '可用'

pt_format="$WORK/prompt-format"
printf 'example.com\n127.0.0.1:2080\n' >"$pt_format"
prompt_case '交互提示 格式不对重新输入' "$pt_format" 127.0.0.1:2080 '地址格式不对'

pt_fail_no="$WORK/prompt-fail-no"
printf '127.0.0.1:2080\nn\n127.0.0.1:3080\n' >"$pt_fail_no"
FAKE_PROBE_FAIL_PORT=2080 prompt_case '交互提示 失败后选 n 重新输入' "$pt_fail_no" 127.0.0.1:3080 '请重新输入地址'

pt_fail_yes="$WORK/prompt-fail-yes"
printf '127.0.0.1:2080\ny\n' >"$pt_fail_yes"
FAKE_PROBE_FAIL_PORT=2080 prompt_case '交互提示 失败后选 y 仍使用' "$pt_fail_yes" 127.0.0.1:2080 '仍要使用'

pt_eof="$WORK/prompt-eof"
: >"$pt_eof"
if pt_out=$(
  PATH="$PROBE_BIN:$PATH" sh -c '
    # shellcheck disable=SC1090
    . "$1"
    warn() { printf "WARN:%s\n" "$*"; }
    ok() { printf "OK:%s\n" "$*"; }
    die() { printf "DIE:%s\n" "$*"; exit 1; }
    PROMPT_IN=$2
    prompt_upstream
  ' _ "$WORK/fn.sh" "$pt_eof" 2>&1
); then
  fail "交互提示 EOF 时中止" "居然继续了"
else
  printf '%s\n' "$pt_out" | grep -qF '输入已结束' &&
    pass "交互提示 EOF 时中止" ||
    fail "交互提示 EOF 时中止" "退出了但没说明原因：$pt_out"
fi

# ---------------------------------------------------------------- 2. 空参数

SB="$WORK/sb-empty-args"
new_bare_sandbox "$SB"

# 空串既不是「给了」也不是「没给」：--root "" 会让所有路径退回 / 并去操作真
# systemd，--binary "" 会悄悄退回联网下载，--upstream "" 会生成一份 addr 为空的配置
empty_arg_case() { # empty_arg_case OPT NEEDLE
  if OUT=$(PATH="$FAKE_BIN:$PATH" sh "$SRC" "$1" "" --dry-run 2>&1); then
    fail "空 $1 被拒绝" "居然接受了（会退化成装到 / 或联网下载）"
  else
    if printf '%s\n' "$OUT" | grep -qF -- "$2"; then
      pass "空 $1 被拒绝"
    else
      fail "空 $1 被拒绝" "拒绝了但没说明原因"
      printf '%s\n' "$OUT" | sed 's/^/       /'
    fi
  fi
}

empty_arg_case --root '--root 需要非空目录'
empty_arg_case --binary '--binary 需要非空路径'

if OUT=$(PATH="$FAKE_BIN:$PATH" sh "$SRC" --upstream "" --dry-run 2>&1); then
  fail "空 --upstream 被拒绝" "居然接受了（会生成 addr 为空的配置）"
else
  pass "空 --upstream 被拒绝"
fi

# 上游地址必须是 IP:端口：域名与缺端口都要在下载任何东西之前拒掉
if OUT=$(PATH="$FAKE_BIN:$PATH" sh "$SRC" --upstream example.com --dry-run 2>&1); then
  fail "上游缺端口被拒" "居然接受了"
else
  if printf '%s\n' "$OUT" | grep -qF '缺端口'; then
    pass "上游缺端口被拒"
  else
    fail "上游缺端口被拒" "拒绝了但没说是缺端口"
  fi
fi
if OUT=$(PATH="$FAKE_BIN:$PATH" sh "$SRC" --upstream 127.0.0.1:abc --dry-run 2>&1); then
  fail "上游端口非数字被拒" "居然接受了"
else
  pass "上游端口非数字被拒"
fi
# IPv6 字面量是合法的：别把 [::1]:1080 里的冒号当成缺端口。
# 走 --root + --dry-run，免得因为宿主机没装 nft / ip / modprobe 而失败——
# 那跟这条断言要验证的东西无关。
if FAKE_PAYLOAD_DIR="$PAY_OK" OUT=$(FAKE_CONTRIB_ROOT="$CONTRIB" PATH="$FAKE_BIN:$PATH" \
  sh "$SRC" --root "$SB" --upstream '[::1]:1080' --dry-run 2>&1); then
  if printf '%s\n' "$OUT" | grep -qF 'addr = "[::1]:1080"'; then
    pass "IPv6 上游地址被接受"
  else
    fail "IPv6 上游地址被接受" "接受了但配置里没写进去"
  fi
else
  fail "IPv6 上游地址被接受" "被拒了"
fi

# ---------------------------------------------------------------- 3. 架构链

# 前面那些只证明映射函数本身对；这里用假 uname / od 跑真实安装路径
# （--dry-run 会打印它准备下载哪个产物），把整条链一起测了。
arch_chain() { # arch_chain <描述> <uname -m> <od 输出|-> <期望产物名|非零>
  chain_desc=$1
  chain_uname=$2
  chain_od=$3
  chain_want=$4
  if [ "$chain_want" = "非零" ]; then
    if FAKE_UNAME_M="$chain_uname" FAKE_OD_OUT="$chain_od" \
      run_install 非零 --root "$WORK/dry-arch" --dry-run; then
      pass "$chain_desc"
    else
      fail "$chain_desc" "居然成功了"
    fi
    return
  fi
  if FAKE_UNAME_M="$chain_uname" FAKE_OD_OUT="$chain_od" \
    run_install 零 --root "$WORK/dry-arch" --dry-run; then
    if printf '%s\n' "$OUT" | grep -qF "xtp-rs-$chain_want"; then
      pass "$chain_desc"
    else
      fail "$chain_desc" "输出里没有 xtp-rs-$chain_want"
      printf '%s\n' "$OUT" | sed 's/^/       /'
    fi
  else
    fail "$chain_desc" "安装非零退出（rc=$RC）"
  fi
}

arch_chain "x86_64 → musl 产物" x86_64 - x86_64-linux-musl
arch_chain "aarch64 → musl 产物" aarch64 - aarch64-linux-musl
arch_chain "armv7 → 软浮点产物" armv7l - armv7-linux-musl
arch_chain "mips + 小端 → mipsel 产物" mips 1 mipsel-linux-musl
arch_chain "mips + 大端 → mips 产物" mips 256 mips-linux-musl
# od 输出不可信时必须中止，不能猜大端（猜错的代价是装错产物）
arch_chain "mips + od 输出无法识别 → 中止" mips 'garbage' 非零
arch_chain "不支持的架构 → 中止" riscv64 - 非零

# ---------------------------------------------------------------- 4. dry-run

SB="$WORK/sb-dry"
new_bare_sandbox "$SB"
mkdir -p "$SB/usr/bin"
printf 'old-binary\n' >"$SB/usr/bin/xtp-rs"
chmod 755 "$SB/usr/bin/xtp-rs"
: >"$WORK/dry-marker"

if STUB_MARKER="$WORK/dry-marker" FAKE_PAYLOAD_DIR="$PAY_OK" \
  run_install 零 --root "$SB" --binary "$STUB" --dry-run; then
  pass "--dry-run 成功退出"
else
  fail "--dry-run 成功退出" "非零退出（rc=$RC）"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi
printf '%s\n' "$OUT" | grep -qF '预演结束，未写入任何文件' &&
  pass "--dry-run 明说没有写入" ||
  fail "--dry-run 明说没有写入" "输出里没有这句"
[ -s "$WORK/dry-marker" ] &&
  fail "--dry-run 不执行已有二进制" "桩被调用了" ||
  pass "--dry-run 不执行已有二进制"
[ "$(cat "$SB/usr/bin/xtp-rs")" = "old-binary" ] &&
  pass "--dry-run 不动已有二进制" ||
  fail "--dry-run 不动已有二进制" "二进制被改了"
[ ! -e "$SB/etc" ] &&
  pass "--dry-run 不建任何目录" ||
  fail "--dry-run 不建任何目录" "$SB/etc 被建出来了"
# 预演要能看清它打算写什么
printf '%s\n' "$OUT" | grep -qF 'addr = "127.0.0.1:10808"' &&
  pass "--dry-run 打印将生成的配置" ||
  fail "--dry-run 打印将生成的配置" "输出里没有生成的配置"
printf '%s\n' "$OUT" | grep -qF 'modules-load.d/xtp-rs.conf' &&
  pass "--dry-run 提到 modules-load.d" ||
  fail "--dry-run 提到 modules-load.d" "输出里没有 modules-load.d"

# ---------------------------------------------------------------- 5. 成功安装

SB="$WORK/sb-ok"
new_bare_sandbox "$SB"
if ! install_ok "$SB"; then
  :
else
  B="$SB/usr/bin/xtp-rs"
  C="$SB/etc/xtp-rs/config.toml"
  M="$SB/etc/xtp-rs/$MMDB_NAME"
  L="$SB/usr/libexec/xtp-rs"
  U="$SB/etc/systemd/system/xtp-rs.service"
  ML="$SB/etc/modules-load.d/xtp-rs.conf"
  E="$SB/etc/default/xtp-rs"

  check "二进制落到 /usr/bin/xtp-rs" test -f "$B"
  check "二进制可执行" test -x "$B"
  check "配置落到 /etc/xtp-rs/config.toml" test -f "$C"
  check "mmdb 落地" test -s "$M"
  check "单元落地" test -f "$U"
  check "modules-load.d 落地" test -f "$ML"
  check "环境文件示例落地" test -f "$E"

  for s in $PROXY_SCRIPTS; do
    check "透明代理脚本 $s 落地且可执行" test -x "$L/$s"
  done

  # 单元与 modules-load 是从仓库取的，落地内容必须与 contrib/ 逐字节一致：
  # 单元里写死了 /usr/bin/xtp-rs 与 /etc/xtp-rs/config.toml，跟本脚本的路径定义
  # 一旦分叉就表现为「单元起不来」
  cmp -s "$U" "$UNIT_SRC" &&
    pass "单元与 contrib/ 原件一致" ||
    fail "单元与 contrib/ 原件一致" "内容不同"
  cmp -s "$ML" "$MODULES_SRC" &&
    pass "modules-load.d 与 contrib/ 原件一致" ||
    fail "modules-load.d 与 contrib/ 原件一致" "内容不同"
  # cmp 只证明「原样落地」。单元里写死的路径与本脚本的安装路径是两处独立的事实，
  # 有一天有人把单元改成 /usr/local/bin/xtp-rs，cmp 照样绿而安装已经不可用，
  # 所以要单独断言它们指的还是同一批文件。
  grep -q '^ExecStart=/usr/bin/xtp-rs -c /etc/xtp-rs/config.toml$' "$U" &&
    pass "单元的 ExecStart 指向装的二进制与配置" ||
    fail "单元的 ExecStart 指向装的二进制与配置" "路径对不上（装到 /usr/bin/xtp-rs）"
  grep -q '^ExecStartPre=/usr/bin/xtp-rs --check -c /etc/xtp-rs/config.toml$' "$U" &&
    pass "单元的 ExecStartPre 用同一个二进制做配置校验" ||
    fail "单元的 ExecStartPre 用同一个二进制做配置校验" "路径对不上"
  grep -q 'ExecStartPost=.*/usr/libexec/xtp-rs/setup-xtp-rs.sh' "$U" &&
    pass "单元的 ExecStartPost 指向装的 setup 脚本" ||
    fail "单元的 ExecStartPost 指向装的 setup 脚本" "路径对不上"
  grep -q '^ExecStop=/usr/libexec/xtp-rs/unsetup-xtp-rs.sh$' "$U" &&
    pass "单元的 ExecStop 指向装的 unsetup 脚本" ||
    fail "单元的 ExecStop 指向装的 unsetup 脚本" "路径对不上"
  # 这条是用户特意点过的：模块预加载少一行，透明代理会静默不工作
  grep -qx 'nft_tproxy' "$ML" && grep -qx 'nft_socket' "$ML" &&
    pass "modules-load.d 列出 nft_tproxy 与 nft_socket" ||
    fail "modules-load.d 列出 nft_tproxy 与 nft_socket" "缺模块名"

  # 权限：配置和 mmdb 要能被服务（DynamicUser）读到
  [ "$(stat -c '%a' "$C")" = 644 ] &&
    pass "配置权限 644" ||
    fail "配置权限 644" "实际 $(stat -c '%a' "$C")"
  [ "$(stat -c '%a' "$M")" = 644 ] &&
    pass "mmdb 权限 644" ||
    fail "mmdb 权限 644" "实际 $(stat -c '%a' "$M")"
  [ "$(stat -c '%a' "$B")" = 755 ] &&
    pass "二进制权限 755" ||
    fail "二进制权限 755" "实际 $(stat -c '%a' "$B")"

  # 配置内容：默认上游 10808、listen 10810、mmdb 指向装好的库
  grep -qx 'addr = "127.0.0.1:10808"' "$C" &&
    pass "默认上游 127.0.0.1:10808" ||
    fail "默认上游 127.0.0.1:10808" "配置里没有"
  grep -qx 'listen = "\[::\]:10810"' "$C" &&
    pass "默认 listen [::]:10810" ||
    fail "默认 listen [::]:10810" "配置里没有"
  grep -qx "mmdb_path = \"$SB/etc/xtp-rs/$MMDB_NAME\"\\|mmdb_path = \"/etc/xtp-rs/$MMDB_NAME\"" "$C" &&
    pass "mmdb_path 指向装好的库" ||
    fail "mmdb_path 指向装好的库" "配置里没有"
  grep -qx 'direct_countries = \["CN"\]' "$C" &&
    pass "默认直连中国" ||
    fail "默认直连中国" "配置里没有"
  grep -qx 'fwmark = 2' "$C" &&
    pass "fwmark 与旁路标记一致" ||
    fail "fwmark 与旁路标记一致" "配置里没有"

  # 摘要不能让 --root 假称已经改过 systemd
  printf '%s\n' "$OUT" | grep -qF '不动 systemd' &&
    pass "--root 明说不动 systemd" ||
    fail "--root 明说不动 systemd" "输出里没有这句"
  printf '%s\n' "$OUT" | grep -qF '安装完成' &&
    pass "打印安装完成" ||
    fail "打印安装完成" "输出里没有"
fi

# ---------------------------------------------------------------- 6. --upstream

SB="$WORK/sb-upstream"
new_bare_sandbox "$SB"
if install_ok "$SB" --upstream 10.0.0.2:2080; then
  grep -qx 'addr = "10.0.0.2:2080"' "$SB/etc/xtp-rs/config.toml" &&
    pass "--upstream 写进配置" ||
    fail "--upstream 写进配置" "配置里还是默认值"
  printf '%s\n' "$OUT" | grep -qF '上游：    10.0.0.2:2080' &&
    pass "摘要播报本次指定的上游" ||
    fail "摘要播报本次指定的上游" "摘要里没有"
fi

# ---------------------------------------------------------------- 6b. 终端交互询问

# 真正的交互路径（提示、探测、失败后允许继续）只有 stdout 是终端时才会走。
# 普通用例的 stdout 都被命令替换接管，所以这里用 script(1) 造一个 pty。
if command -v script >/dev/null 2>&1; then
  SB="$WORK/sb-pty-default"
  new_bare_sandbox "$SB"
  PTY_OUT=$(printf '\n' | PATH="$PROBE_BIN:$FAKE_BIN:$PATH" \
    script -qec "sh \"$SRC\" --root \"$SB\" --binary \"$STUB\" --dry-run" /dev/null 2>&1)
  if printf '%s\n' "$PTY_OUT" | grep -qF '请输入 SOCKS5 上游地址' &&
    printf '%s\n' "$PTY_OUT" | grep -qF '握手成功' &&
    printf '%s\n' "$PTY_OUT" | grep -qF 'addr = "127.0.0.1:10808"'; then
    pass "终端交互：提示输入，回车用默认 10808"
  else
    fail "终端交互：提示输入，回车用默认 10808" "输出不含提示 / 成功信息 / 默认地址"
    printf '%s\n' "$PTY_OUT" | sed 's/^/       /'
  fi

  # 探测失败只警告，选 y 仍继续安装
  SB="$WORK/sb-pty-continue"
  new_bare_sandbox "$SB"
  PTY_OUT=$(printf '\ny\n' | PATH="$PROBE_BIN:$FAKE_BIN:$PATH" FAKE_PROBE_FAIL_PORT=10808 \
    script -qec "sh \"$SRC\" --root \"$SB\" --binary \"$STUB\" --dry-run" /dev/null 2>&1)
  if printf '%s\n' "$PTY_OUT" | grep -qF '测试失败' &&
    printf '%s\n' "$PTY_OUT" | grep -qF '仍要使用' &&
    printf '%s\n' "$PTY_OUT" | grep -qF 'addr = "127.0.0.1:10808"' &&
    printf '%s\n' "$PTY_OUT" | grep -qF '预演结束'; then
    pass "终端交互：探测失败警告后选 y 可继续"
  else
    fail "终端交互：探测失败警告后选 y 可继续" "没有警告或没有继续"
    printf '%s\n' "$PTY_OUT" | sed 's/^/       /'
  fi

  # 已给 --upstream 时不提示
  SB="$WORK/sb-pty-upstream"
  new_bare_sandbox "$SB"
  PTY_OUT=$(printf '\n' | PATH="$PROBE_BIN:$FAKE_BIN:$PATH" \
    script -qec "sh \"$SRC\" --root \"$SB\" --binary \"$STUB\" --dry-run --upstream 10.0.0.2:2080" /dev/null 2>&1)
  if printf '%s\n' "$PTY_OUT" | grep -qF '请输入 SOCKS5 上游地址'; then
    fail "终端交互：--upstream 不再提示" "仍然出现了提示"
  elif printf '%s\n' "$PTY_OUT" | grep -qF 'addr = "10.0.0.2:2080"'; then
    pass "终端交互：--upstream 不再提示"
  else
    fail "终端交互：--upstream 不再提示" "--upstream 没有写进预演配置"
  fi

  # 已有配置且没 --force 时不提示（那个文件不会重写，问了也不生效）
  SB="$WORK/sb-pty-kept"
  new_bare_sandbox "$SB"
  mkdir -p "$SB/etc/xtp-rs"
  printf 'listen = "[::]:10810"\nmmdb_path = ""\n\n[[upstream]]\nid = "u"\naddr = "10.0.0.2:2080"\n' \
    >"$SB/etc/xtp-rs/config.toml"
  PTY_OUT=$(printf '\n' | PATH="$PROBE_BIN:$FAKE_BIN:$PATH" \
    script -qec "sh \"$SRC\" --root \"$SB\" --binary \"$STUB\" --dry-run" /dev/null 2>&1)
  if printf '%s\n' "$PTY_OUT" | grep -qF '请输入 SOCKS5 上游地址'; then
    fail "终端交互：保留已有配置时不提示" "仍然出现了提示"
  elif printf '%s\n' "$PTY_OUT" | grep -qF '保留原样'; then
    pass "终端交互：保留已有配置时不提示"
  else
    fail "终端交互：保留已有配置时不提示" "没有提示保留配置"
  fi
else
  echo "skip 终端交互询问（没有 script 命令）"
fi

# ---------------------------------------------------------------- 7. mmdb 矩阵

# 7a. 下载失败
SB="$WORK/sb-mmdb-404"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_FAIL_SUBSTR="$MMDB_NAME" \
  run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "mmdb 下载失败 → 中止"
else
  fail "mmdb 下载失败 → 中止" "居然成功了"
fi
[ ! -e "$SB/usr/bin/xtp-rs" ] &&
  pass "mmdb 失败时没有落下二进制" ||
  fail "mmdb 失败时没有落下二进制" "二进制被换掉了"

# 7b. 下载为空
SB="$WORK/sb-mmdb-empty"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_EMPTY_NAME="$MMDB_NAME" \
  run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "mmdb 下载为空 → 中止"
else
  fail "mmdb 下载为空 → 中止" "居然成功了"
fi

# 7c. sha 不匹配（下到的是错误页而不是数据库）
SB="$WORK/sb-mmdb-sha"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_BAD" run_install 非零 --root "$SB" --binary "$STUB"; then
  if printf '%s\n' "$OUT" | grep -qF 'sha256 不匹配'; then
    pass "mmdb sha256 不匹配 → 中止"
  else
    fail "mmdb sha256 不匹配 → 中止" "拒绝了但没提 sha256"
  fi
else
  fail "mmdb sha256 不匹配 → 中止" "居然成功了"
fi
[ ! -e "$SB/etc/xtp-rs/$MMDB_NAME" ] &&
  pass "sha 不匹配时没有把坏文件装进去" ||
  fail "sha 不匹配时没有把坏文件装进去" "坏文件被装进去了"

# 7d. 目标是目录：mv -f 文件 目录 会「成功」地把文件挪进目录里
SB="$WORK/sb-mmdb-dir"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs/$MMDB_NAME"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "mmdb 目标是目录 → 中止"
else
  fail "mmdb 目标是目录 → 中止" "居然成功了"
fi

# 7e. 配置禁用 mmdb：不该下任何数据，也不该因为它缺失而中止
SB="$WORK/sb-mmdb-off"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs"
printf 'mmdb_path = ""\ndirect_countries = ["CN"]\n\n[[upstream]]\nid = "u"\naddr = "127.0.0.1:10808"\n' \
  >"$SB/etc/xtp-rs/config.toml"
if FAKE_PAYLOAD_DIR="$PAY_BAD" run_install 零 --root "$SB" --binary "$STUB"; then
  pass "配置禁用 mmdb → 不下载、不因缺失中止"
  [ ! -e "$SB/etc/xtp-rs/$MMDB_NAME" ] &&
    pass "配置禁用 mmdb 时没有下载默认库" ||
    fail "配置禁用 mmdb 时没有下载默认库" "库里多了一个文件"
else
  fail "配置禁用 mmdb → 不下载、不因缺失中止" "非零退出"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# 7f. 配置指向自备库且文件在：默认库下不下来都与它无关
SB="$WORK/sb-mmdb-own"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs" "$SB/opt"
printf 'own-db\n' >"$SB/opt/own.mmdb"
printf 'mmdb_path = "/opt/own.mmdb"\n\n[[upstream]]\nid = "u"\naddr = "127.0.0.1:10808"\n' \
  >"$SB/etc/xtp-rs/config.toml"
if FAKE_PAYLOAD_DIR="$PAY_BAD" run_install 零 --root "$SB" --binary "$STUB"; then
  pass "自备 mmdb 存在 → 不因默认库失败而中止"
  [ ! -e "$SB/etc/xtp-rs/$MMDB_NAME" ] &&
    pass "自备 mmdb 时不下载默认库" ||
    fail "自备 mmdb 时不下载默认库" "库里多了一个文件"
else
  fail "自备 mmdb 存在 → 不因默认库失败而中止" "非零退出"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# 7g. 自备库被删了：默认库装得再好也救不了这个实例
SB="$WORK/sb-mmdb-gone"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs"
printf 'mmdb_path = "/opt/gone.mmdb"\n\n[[upstream]]\nid = "u"\naddr = "127.0.0.1:10808"\n' \
  >"$SB/etc/xtp-rs/config.toml"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$SB" --binary "$STUB"; then
  if printf '%s\n' "$OUT" | grep -qF '/opt/gone.mmdb'; then
    pass "自备 mmdb 缺失 → 中止并点名缺的是哪个"
  else
    fail "自备 mmdb 缺失 → 中止并点名缺的是哪个" "错误信息里没有那个路径"
  fi
else
  fail "自备 mmdb 缺失 → 中止并点名缺的是哪个" "居然成功了"
fi

# ---------------------------------------------------------------- 8. 端口/fwmark

# common.sh 里的 XTP_TPROXY_PORT 是 nft 送包的端口，配置里的 listen 是程序监听的
# 端口；不一致时服务在跑、规则也在，就是一条流量都不通，日志里什么都看不出来
SB="$WORK/sb-port"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs"
printf 'listen = "[::]:1080"\n\n[[upstream]]\nid = "u"\naddr = "127.0.0.1:10808"\n' \
  >"$SB/etc/xtp-rs/config.toml"
mkdir -p "$SB/usr/bin"
printf 'old-binary\n' >"$SB/usr/bin/xtp-rs"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$SB" --binary "$STUB"; then
  if printf '%s\n' "$OUT" | grep -qF 'XTP_TPROXY_PORT'; then
    pass "listen 端口与 common.sh 不一致 → 中止"
  else
    fail "listen 端口与 common.sh 不一致 → 中止" "拒绝了但没点名 XTP_TPROXY_PORT"
  fi
else
  fail "listen 端口与 common.sh 不一致 → 中止" "居然成功了"
fi
[ "$(cat "$SB/usr/bin/xtp-rs")" = "old-binary" ] &&
  pass "端口冲突时旧二进制不动" ||
  fail "端口冲突时旧二进制不动" "二进制被换了"

# fwmark 撞上「待代理」标记 = 代理自己的出站被再劫持一次，环路
SB="$WORK/sb-fwmark-loop"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs"
printf 'fwmark = 1\n\n[[upstream]]\nid = "u"\naddr = "127.0.0.1:10808"\n' \
  >"$SB/etc/xtp-rs/config.toml"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$SB" --binary "$STUB"; then
  if printf '%s\n' "$OUT" | grep -qF 'XTP_FWMARK'; then
    pass "fwmark 等于待代理标记 → 中止"
  else
    fail "fwmark 等于待代理标记 → 中止" "拒绝了但没点名 XTP_FWMARK"
  fi
else
  fail "fwmark 等于待代理标记 → 中止" "居然成功了"
fi

# fwmark 与旁路标记不一致：出站流量被自己的规则抓回来
SB="$WORK/sb-fwmark-bypass"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs"
printf 'fwmark = 3\n\n[[upstream]]\nid = "u"\naddr = "127.0.0.1:10808"\n' \
  >"$SB/etc/xtp-rs/config.toml"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$SB" --binary "$STUB"; then
  if printf '%s\n' "$OUT" | grep -qF 'XTP_BYPASS_MARK'; then
    pass "fwmark 与旁路标记不一致 → 中止"
  else
    fail "fwmark 与旁路标记不一致 → 中止" "拒绝了但没点名 XTP_BYPASS_MARK"
  fi
else
  fail "fwmark 与旁路标记不一致 → 中止" "居然成功了"
fi

# ---------------------------------------------------------------- 9. -T 失败

SB="$WORK/sb-checkfail"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs" "$SB/usr/bin"
printf 'old-binary\n' >"$SB/usr/bin/xtp-rs"
printf 'old-config\n' >"$SB/etc/xtp-rs/config.toml"
if STUB_RC=1 FAKE_PAYLOAD_DIR="$PAY_OK" \
  run_install 非零 --root "$SB" --binary "$STUB" --force; then
  pass "-T 失败 → 中止"
else
  fail "-T 失败 → 中止" "居然成功了"
fi
[ "$(cat "$SB/usr/bin/xtp-rs")" = "old-binary" ] &&
  pass "-T 失败时旧二进制不动" ||
  fail "-T 失败时旧二进制不动" "二进制被换了"
[ "$(cat "$SB/etc/xtp-rs/config.toml")" = "old-config" ] &&
  pass "-T 失败时（--force 下）旧配置不被截断" ||
  fail "-T 失败时（--force 下）旧配置不被截断" "配置被改了"

# 空候选二进制：某些 sh 会把无法识别的格式当脚本跑，空脚本退出 0
SB="$WORK/sb-empty-bin"
new_bare_sandbox "$SB"
: >"$WORK/empty-bin"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$SB" --binary "$WORK/empty-bin"; then
  if printf '%s\n' "$OUT" | grep -qF '空文件'; then
    pass "空候选二进制 → 中止"
  else
    fail "空候选二进制 → 中止" "拒绝了但没说是空文件"
  fi
else
  fail "空候选二进制 → 中止" "居然成功了（生产二进制会被空文件换掉）"
fi

# ---------------------------------------------------------------- 10. 重装

SB="$WORK/sb-reinstall"
new_bare_sandbox "$SB"
if install_ok "$SB"; then
  C="$SB/etc/xtp-rs/config.toml"
  printf 'admin-marker\n' >>"$C"

  if install_ok "$SB"; then
    printf '%s\n' "$OUT" | grep -qF '保留原样' &&
      pass "重装时提示配置被保留" ||
      fail "重装时提示配置被保留" "输出里没有「保留原样」"
    grep -q 'admin-marker' "$C" &&
      pass "重装不动管理员改过的配置" ||
      fail "重装不动管理员改过的配置" "admin-marker 丢了"
    printf '%s\n' "$OUT" | grep -qF '里的 [[upstream]] 为准' &&
      pass "保留配置时不当成事实播报上游" ||
      fail "保留配置时不当成事实播报上游" "仍然播报了本次参数"
  fi

  if install_ok "$SB" --force; then
    if grep -q 'admin-marker' "$C"; then
      fail "--force 覆盖配置" "admin-marker 还在，配置没被重写"
    else
      pass "--force 覆盖配置"
    fi
  fi
fi

# 已存在的透明代理脚本不覆盖：common.sh 里的端口、fwmark、路由表号是文档明确
# 让管理员手改的地方，重装把它们抹回默认值等于悄悄改配置
# 用仓库里真实的 common.sh 打底再追加一行注释：拿一个「没有任何必需常量」的文件
# 顶替它，测的就不是「保留管理员改动」，而是「常量取不到时会不会静默放行」——
# 那是另一条用例（下面 8e）要验证的事。
SB="$WORK/sb-keep-scripts"
new_bare_sandbox "$SB"
mkdir -p "$SB/usr/libexec/xtp-rs"
cp "$COMMON_SRC" "$SB/usr/libexec/xtp-rs/common.sh"
printf '# CUSTOM_PORT_MARKER\n' >>"$SB/usr/libexec/xtp-rs/common.sh"
chmod 644 "$SB/usr/libexec/xtp-rs/common.sh"
if install_ok "$SB"; then
  grep -q 'CUSTOM_PORT_MARKER' "$SB/usr/libexec/xtp-rs/common.sh" &&
    pass "已存在的 common.sh 不被覆盖" ||
    fail "已存在的 common.sh 不被覆盖" "自定义内容被抹掉了"
  printf '%s\n' "$OUT" | grep -qF '不覆盖' &&
    pass "跳过脚本时说明了原因" ||
    fail "跳过脚本时说明了原因" "输出里没有「不覆盖」"
  # 其余脚本仍然装上了
  check "其余脚本照常安装" test -x "$SB/usr/libexec/xtp-rs/setup-xtp-rs.sh"
fi

# ---------------------------------------------------------------- 11. 脚本缺失

# 单元的 ExecStartPost / ExecStop 直接 exec 这两支，缺了服务起来也会立刻失败
SB="$WORK/sb-no-setup"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_FAIL_SUBSTR='setup-xtp-rs.sh' \
  run_install 非零 --root "$SB" --binary "$STUB"; then
  if printf '%s\n' "$OUT" | grep -qF 'setup-xtp-rs.sh'; then
    pass "setup-xtp-rs.sh 装不上 → 中止"
  else
    fail "setup-xtp-rs.sh 装不上 → 中止" "拒绝了但没点名脚本"
  fi
else
  fail "setup-xtp-rs.sh 装不上 → 中止" "居然成功了（单元会在 ExecStartPost 阶段失败）"
fi

# ------------------------------------------------- 11a. 写入失败 / 依赖范围

# 下载成功和落地成功是两件事：下载都过了，写入失败时必需脚本仍然必须中止安装。
# 这是上一轮删掉「最终 -x 检查」之后一度出现的回归。

# 必需脚本写不进去 → 中止，且不打印安装完成
SB="$WORK/sb-write-req"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_INSTALL_FAIL_SUBSTR='setup-xtp-rs.sh' \
  run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "必需脚本写入失败 → 中止"
  printf '%s\n' "$OUT" | grep -qF '安装完成' &&
    fail "必需脚本写入失败时不打印安装完成" "摘要里说安装完成" ||
    pass "必需脚本写入失败时不打印安装完成"
else
  fail "必需脚本写入失败 → 中止" "居然成功了（包会缺 setup 脚本）"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# common.sh 写不进去同样致命：它是 setup / unsetup 的共享库
SB="$WORK/sb-write-common"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_INSTALL_FAIL_SUBSTR='common.sh' \
  run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "common.sh 写入失败 → 中止"
else
  fail "common.sh 写入失败 → 中止" "居然成功了（包会缺共享依赖）"
fi

# 可选脚本写不进去 → 告警并继续，摘要点名
SB="$WORK/sb-write-opt"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_INSTALL_FAIL_SUBSTR='update-chnroute.sh' \
  run_install 零 --root "$SB" --binary "$STUB"; then
  pass "可选脚本写入失败 → 安装继续"
  printf '%s\n' "$OUT" | grep -q '这些没装成功：.*update-chnroute\.sh' &&
    pass "可选脚本写入失败时摘要点名" ||
    fail "可选脚本写入失败时摘要点名" "摘要里没有「这些没装成功」那条"
else
  fail "可选脚本写入失败 → 安装继续" "非零退出"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# 预检通过之后候选文件消失：必需性判断必须重新做一次。5b 到落地之间还隔着 MMDB、
# 二进制和配置的安装，中间被删掉的候选一样会产出缺 common.sh 的包。
SB="$WORK/sb-purge-req"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_INSTALL_PURGE='setup-xtp-rs.sh' \
  run_install 非零 --root "$SB" --binary "$STUB"; then
  # 认准专属错误，别让别的检查顺手报错也算过
  printf '%s\n' "$OUT" | grep -qF '必需脚本的候选文件缺失或为空：setup-xtp-rs.sh' &&
    pass "必需候选在预检后消失 → 中止"
  printf '%s\n' "$OUT" | grep -qF '安装完成' &&
    fail "必需候选消失时不打印安装完成" "摘要里说安装完成" ||
    pass "必需候选消失时不打印安装完成"
  [ ! -e "$SB/usr/libexec/xtp-rs/setup-xtp-rs.sh" ] &&
    pass "必需候选消失时该文件没被装" ||
    fail "必需候选消失时该文件没被装" "文件却装上了（故障没注入）"
else
  fail "必需候选在预检后消失 → 中止" "居然成功了（包会缺 setup 脚本）"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

SB="$WORK/sb-purge-opt"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_INSTALL_PURGE='update-chnroute.sh' \
  run_install 零 --root "$SB" --binary "$STUB"; then
  pass "可选候选在预检后消失 → 安装继续"
  # 证明故障确实注入过：如果假 install 没删成，下面两条都会「通过」得毫无意义
  printf '%s\n' "$OUT" | grep -q '这些没装成功：.*update-chnroute\.sh' &&
    pass "可选候选消失时摘要点名" ||
    fail "可选候选消失时摘要点名" "摘要里没有它（故障可能根本没注入）"
  [ ! -e "$SB/usr/libexec/xtp-rs/update-chnroute.sh" ] &&
    pass "可选候选消失时该文件没被装" ||
    fail "可选候选消失时该文件没被装" "文件却装上了（故障没注入）"
else
  fail "可选候选在预检后消失 → 安装继续" "非零退出（可选文件不该阻断核心安装）"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# 可选脚本的目标被占成目录：同样只影响那一个功能，不能阻断核心安装
SB="$WORK/sb-opt-dir"
new_bare_sandbox "$SB"
mkdir -p "$SB/usr/libexec/xtp-rs/stats_reporter.sh"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 零 --root "$SB" --binary "$STUB"; then
  pass "可选脚本目标是目录 → 核心安装继续"
  check "核心二进制照常落地" test -x "$SB/usr/bin/xtp-rs"
else
  fail "可选脚本目标是目录 → 核心安装继续" "非零退出（可选功能坏了却挡住了核心安装）"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# 合法的 644 common.sh 不该被判成「必须可执行」：它是被 source 的共享文件
SB="$WORK/sb-common-644"
new_bare_sandbox "$SB"
mkdir -p "$SB/usr/libexec/xtp-rs"
cp "$COMMON_SRC" "$SB/usr/libexec/xtp-rs/common.sh"
chmod 644 "$SB/usr/libexec/xtp-rs/common.sh"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 零 --root "$SB" --binary "$STUB"; then
  pass "644 的 common.sh 被接受"
  printf '%s\n' "$OUT" | grep -qF '没有执行权限' &&
    fail "644 的 common.sh 不报执行权限告警" "仍然提示 chmod 755（它不需要可执行）" ||
    pass "644 的 common.sh 不报执行权限告警"
else
  fail "644 的 common.sh 被接受" "非零退出"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# ------------------------------------------------- 11a2. MMDB 依赖范围

# 默认库路径是目录，但配置根本没引用它：不该影响安装。这条是上一轮统一目录检查
# 引入的回归——把「按实际引用的路径判断必需性」这条设计又破坏掉了。

SB="$WORK/sb-mmdb-dir-off"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs/$MMDB_NAME"
printf 'mmdb_path = ""\n\n[[upstream]]\nid = "u"\naddr = "127.0.0.1:10808"\n' \
  >"$SB/etc/xtp-rs/config.toml"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 零 --root "$SB" --binary "$STUB"; then
  pass "禁用 MMDB 时默认库路径是目录 → 安装成功"
else
  fail "禁用 MMDB 时默认库路径是目录 → 安装成功" "非零退出（引用都没引用）"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

SB="$WORK/sb-mmdb-dir-own"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs/$MMDB_NAME" "$SB/opt"
printf 'own-db\n' >"$SB/opt/own.mmdb"
printf 'mmdb_path = "/opt/own.mmdb"\n\n[[upstream]]\nid = "u"\naddr = "127.0.0.1:10808"\n' \
  >"$SB/etc/xtp-rs/config.toml"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 零 --root "$SB" --binary "$STUB"; then
  pass "自备库有效时默认库路径是目录 → 安装成功"
else
  fail "自备库有效时默认库路径是目录 → 安装成功" "非零退出（默认库没被引用）"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# ------------------------------------------------- 11b. 下载失败 / 常量读不到

# 下载命令返回非零，不代表目标文件是空的：断流会留下半截文件。这种半截脚本被
# 装成可执行文件后，「已存在且非空」又会让下次重装直接跳过它，等于永久损坏。

# 必需脚本（setup / unsetup / common）下到一半 → 中止，且半截文件不落地
SB="$WORK/sb-partial-req"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_PARTIAL_SUBSTR='setup-xtp-rs.sh' \
  run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "必需脚本下到一半 → 中止"
else
  fail "必需脚本下到一半 → 中止" "居然成功了"
fi
[ ! -e "$SB/usr/libexec/xtp-rs/setup-xtp-rs.sh" ] &&
  pass "半截脚本没有被装落盘" ||
  fail "半截脚本没有被装落盘" "半截文件被装成了可执行文件"
[ ! -e "$SB/usr/bin/xtp-rs" ] &&
  pass "必需脚本缺失时二进制不动" ||
  fail "必需脚本缺失时二进制不动" "二进制被换了"

# 可选脚本下到一半 → 安装继续，但那个文件不落地、摘要里报缺失
SB="$WORK/sb-partial-opt"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_PARTIAL_SUBSTR='update-chnroute.sh' \
  run_install 零 --root "$SB" --binary "$STUB"; then
  pass "可选脚本下到一半 → 安装继续"
  [ ! -e "$SB/usr/libexec/xtp-rs/update-chnroute.sh" ] &&
    pass "半截的可选脚本不落地" ||
    fail "半截的可选脚本不落地" "半截文件被装上了"
  printf '%s\n' "$OUT" | grep -qF 'update-chnroute.sh' &&
    pass "可选脚本缺失时点名报出来" ||
    fail "可选脚本缺失时点名报出来" "摘要里没提"
else
  fail "可选脚本下到一半 → 安装继续" "非零退出"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# common.sh 完全拿不到：它是 setup / unsetup source 的共享库，缺了服务起不来，
# 不能只在 MISSING 里记一笔然后报成功
SB="$WORK/sb-no-common"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_FAIL_SUBSTR='common.sh' \
  run_install 非零 --root "$SB" --binary "$STUB"; then
  # 认准「常量取不到」这一句：只 grep 文件名的话，别的检查顺手带出路径也会让
  # 这条断言在真正的检查被删掉之后仍然绿
  if printf '%s\n' "$OUT" | grep -qF '无法核对端口' &&
    printf '%s\n' "$OUT" | grep -qF 'common.sh'; then
    pass "common.sh 缺失 → 中止并点名"
  else
    fail "common.sh 缺失 → 中止并点名" "拒绝了但没点名 common.sh"
    printf '%s\n' "$OUT" | sed 's/^/       /'
  fi
else
  fail "common.sh 缺失 → 中止并点名" "居然成功了（打出来的包缺共享依赖）"
fi
[ ! -e "$SB/usr/bin/xtp-rs" ] &&
  pass "common.sh 缺失时二进制不动" ||
  fail "common.sh 缺失时二进制不动" "二进制被换了"

# common.sh 在，但常量读不到（比如被人改成 export 写法）：端口 / fwmark 的三条
# 一致性检查不能就这么静默跳过
SB="$WORK/sb-common-noconst"
new_bare_sandbox "$SB"
mkdir -p "$SB/usr/libexec/xtp-rs"
printf '# 只剩注释，常量全没了\n' >"$SB/usr/libexec/xtp-rs/common.sh"
chmod 644 "$SB/usr/libexec/xtp-rs/common.sh"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$SB" --binary "$STUB"; then
  if printf '%s\n' "$OUT" | grep -qF '无法核对端口' &&
    printf '%s\n' "$OUT" | grep -qF 'XTP_TPROXY_PORT'; then
    pass "common.sh 缺常量 → 中止并点名缺哪个"
  else
    fail "common.sh 缺常量 → 中止并点名缺哪个" "拒绝了但没点名常量"
  fi
else
  fail "common.sh 缺常量 → 中止并点名缺哪个" "居然成功了（一致性检查被静默跳过）"
fi

# 常量非空不代表取对了：行尾注释会让值变成「2 # 待代理」，于是「配置 fwmark 是否
# 等于待代理标记」比的是两串不一样的东西，冲突被放行；同名两次赋值 shell 用最后
# 一次，而读取函数只认第一次。两种写法都必须拒绝。
# 集成侧：直接跑安装，确认「读不准的常量」会让安装停下。
# 建沙箱时必须先删掉仓库 common.sh 里那一行真赋值——否则追加的内容只会构成
# 「重复定义」，三条用例就都挤在同一个分支上，数值格式那部分根本没被测到。
numeric_case() { # numeric_case <描述> <沙箱名> <common.sh 追加内容>
  nc_desc=$1
  nc_sb="$WORK/sb-num-$2"
  nc_line=$3
  new_bare_sandbox "$nc_sb"
  mkdir -p "$nc_sb/usr/libexec/xtp-rs"
  sed '/^XTP_FWMARK=/d' "$COMMON_SRC" >"$nc_sb/usr/libexec/xtp-rs/common.sh"
  printf '%s\n' "$nc_line" >>"$nc_sb/usr/libexec/xtp-rs/common.sh"
  if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$nc_sb" --binary "$STUB"; then
    # 认准「哪一项读不准」：只要「拒绝了」就算过的话，别的检查顺手报错也会让
    # 这条用例在真正的常量校验被删掉之后仍然绿
    if printf '%s\n' "$OUT" | grep -qF 'XTP_FWMARK(写法无法识别)'; then
      pass "$nc_desc"
    else
      fail "$nc_desc" "拒绝了，但不是因为 XTP_FWMARK 读不准"
      printf '%s\n' "$OUT" | sed 's/^/       /'
    fi
  else
    fail "$nc_desc" "居然成功了（标记冲突可能被放行）"
    printf '%s\n' "$OUT" | sed 's/^/       /'
  fi
}

numeric_case "XTP_FWMARK 等号后有空格 → 拒绝" space \
  'XTP_FWMARK= 2'
numeric_case "XTP_FWMARK 重复赋值 → 拒绝" duplicate \
  'XTP_FWMARK=1
XTP_FWMARK=2'
numeric_case "XTP_FWMARK 是表达式 → 拒绝" expression \
  'XTP_FWMARK=1+1'
numeric_case "XTP_FWMARK 有前导零 → 拒绝" leading-zero \
  'XTP_FWMARK=02'

# 表名读不准同样会让「运行状态验证」查错对象
table_case() { # table_case <描述> <沙箱名> <common.sh 追加内容>
  tc_desc=$1
  tc_sb="$WORK/sb-table-$2"
  tc_line=$3
  new_bare_sandbox "$tc_sb"
  mkdir -p "$tc_sb/usr/libexec/xtp-rs"
  sed '/^XTP_TABLE_NAME=/d' "$COMMON_SRC" >"$tc_sb/usr/libexec/xtp-rs/common.sh"
  printf '%s\n' "$tc_line" >>"$tc_sb/usr/libexec/xtp-rs/common.sh"
  if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$tc_sb" --binary "$STUB"; then
    if printf '%s\n' "$OUT" | grep -qF 'XTP_TABLE_NAME(写法无法识别)'; then
      pass "$tc_desc"
    else
      fail "$tc_desc" "拒绝了，但不是因为 XTP_TABLE_NAME 读不准"
      printf '%s\n' "$OUT" | sed 's/^/       /'
    fi
  else
    fail "$tc_desc" "居然成功了（运行状态会去查错的表）"
    printf '%s\n' "$OUT" | sed 's/^/       /'
  fi
}

table_case "表名用变量展开 → 拒绝" expansion 'XTP_TABLE_NAME="$HOME"'
table_case "表名用 export 赋值 → 拒绝" export 'export XTP_TABLE_NAME=xtp-rs'
table_case "表名重复定义 → 拒绝" duplicate 'XTP_TABLE_NAME="a"
XTP_TABLE_NAME="b"'

# 反过来：合法的常量值不该被这三条误伤（同一份 common.sh 原样、只在末端加注释行）
SB="$WORK/sb-num-ok"
new_bare_sandbox "$SB"
mkdir -p "$SB/usr/libexec/xtp-rs"
cp "$COMMON_SRC" "$SB/usr/libexec/xtp-rs/common.sh"
printf '# 管理员备注，不是赋值\n' >>"$SB/usr/libexec/xtp-rs/common.sh"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 零 --root "$SB" --binary "$STUB"; then
  pass "原样 common.sh 加注释仍可安装"
else
  fail "原样 common.sh 加注释仍可安装" "被误伤了"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# 必需单元下不下来：必须在替换生产二进制之前就中止
SB="$WORK/sb-no-unit"
new_bare_sandbox "$SB"
mkdir -p "$SB/usr/bin"
printf 'old-binary\n' >"$SB/usr/bin/xtp-rs"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_FAIL_SUBSTR="system/$UNIT_NAME" \
  run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "单元下载失败 → 中止"
else
  fail "单元下载失败 → 中止" "居然成功了"
fi
[ "$(cat "$SB/usr/bin/xtp-rs")" = "old-binary" ] &&
  pass "单元下载失败时旧二进制不动" ||
  fail "单元下载失败时旧二进制不动" "二进制已经被换成新版本了"

# 跨架构 staging 时 -T 跑不起来，端口 / fwmark 检查会整段跳过，这时必需脚本的
# 检查就成了唯一防线：它不能跟着一起被跳过
SB="$WORK/sb-no-common-126"
new_bare_sandbox "$SB"
if STUB_RC=126 FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_FAIL_SUBSTR='common.sh' \
  run_install 非零 --root "$SB" --binary "$STUB"; then
  if printf '%s\n' "$OUT" | grep -qF '必需脚本 common.sh'; then
    pass "-T 无法执行时仍检查必需脚本"
  else
    fail "-T 无法执行时仍检查必需脚本" "拒绝了但没点名必需脚本"
    printf '%s\n' "$OUT" | sed 's/^/       /'
  fi
else
  fail "-T 无法执行时仍检查必需脚本" "居然成功了（缺 common.sh 的包被放行）"
fi
[ ! -e "$SB/usr/bin/xtp-rs" ] &&
  pass "-T 无法执行且缺必需脚本时二进制不动" ||
  fail "-T 无法执行且缺必需脚本时二进制不动" "二进制被换了"

# setup-xtp-rs.sh 的目标被占成目录：目录也能满足 -x，必须显式挡住
SB="$WORK/sb-setup-dir"
new_bare_sandbox "$SB"
mkdir -p "$SB/usr/libexec/xtp-rs/setup-xtp-rs.sh"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$SB" --binary "$STUB"; then
  if printf '%s\n' "$OUT" | grep -qF '目录'; then
    pass "setup 目标是目录 → 中止"
  else
    fail "setup 目标是目录 → 中止" "拒绝了但没说是目录"
  fi
else
  fail "setup 目标是目录 → 中止" "居然成功了（目录被当成可执行脚本）"
fi

# 保留已有配置时，摘要不能拿本次 --upstream 参数当事实播报
SB="$WORK/sb-kept-upstream"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs"
printf 'listen = "[::]:10810"\nmmdb_path = ""\n\n[[upstream]]\nid = "u"\naddr = "10.0.0.2:2080"\n' \
  >"$SB/etc/xtp-rs/config.toml"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 零 --root "$SB" --binary "$STUB" \
  --upstream 9.9.9.9:1080; then
  pass "保留配置时安装成功"
  printf '%s\n' "$OUT" | grep -qF '9.9.9.9:1080' &&
    fail "保留配置时不播报本次参数的上游" "摘要里出现了本次的 --upstream" ||
    pass "保留配置时不播报本次参数的上游"
  grep -qx 'addr = "10.0.0.2:2080"' "$SB/etc/xtp-rs/config.toml" &&
    pass "保留配置时原上游不被改写" ||
    fail "保留配置时原上游不被改写" "配置被改了"
else
  fail "保留配置时安装成功" "非零退出"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# ---------------------------------------------------------------- 11d. 文本契约

# 摘要那一段只有真机安装（systemd 分支）才会走到，--root 沙箱进不去，所以这里
# 直接对脚本正文做静态断言，锁住两条踩过的坑。
grep -qF '会经 $UPSTREAM' "$SRC" &&
  fail "摘要不播报具体上游地址" "又出现了「会经 \$UPSTREAM 转发」——保留已有配置时那是错的" ||
  pass "摘要不播报具体上游地址"
grep -qF '用 --no-start 重装' "$SRC" &&
  fail "不再建议用 --no-start 撤销规则" "又出现了这条建议——--no-start 并不停掉已在跑的服务" ||
  pass "不再建议用 --no-start 撤销规则"

# ---------------------------------------------------------------- 12. 目录目标

# `mv -f 文件 目录` 不是替换，而是把文件挪进那个目录里并返回 0。没有这条守卫，
# 「装了」实际会变成目录里多了个隐藏文件，而摘要照样报安装完成。
SB="$WORK/sb-bin-dir"
new_bare_sandbox "$SB"
mkdir -p "$SB/usr/bin/xtp-rs"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "二进制目标是目录 → 中止"
else
  fail "二进制目标是目录 → 中止" "居然成功了"
fi
printf '%s\n' "$OUT" | grep -qF '安装完成' &&
  fail "二进制目标是目录时不谎报完成" "摘要里说安装完成" ||
  pass "二进制目标是目录时不谎报完成"
[ -z "$(ls -A "$SB/usr/bin/xtp-rs" 2>/dev/null)" ] &&
  pass "二进制目标是目录时保持原状" ||
  fail "二进制目标是目录时保持原状" "目录里被塞了东西"

SB="$WORK/sb-cfg-dir"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/xtp-rs/config.toml"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "配置目标是目录 → 中止"
else
  fail "配置目标是目录 → 中止" "居然成功了"
fi

# ---------------------------------------------------------------- 13. wget 分支

# 没有 curl 的机器（精简容器、busybox 系统）走 wget。这条分支平时跑不到，
# 参数写错了只会在那类机器上炸，所以单独用假 wget 固定一次。
wget_out=$(
  PATH="$FAKE_BIN:$PATH"
  FETCH=wget
  # shellcheck disable=SC1090
  . "$WORK/fn.sh"
  fetch 'https://example.invalid/a/b.txt' "$WORK/wget-dest" || exit 1
  cat "$WORK/wget-dest"
)
[ "$wget_out" = "wget:b.txt" ] &&
  pass "fetch 的 wget 分支能取到文件" ||
  fail "fetch 的 wget 分支能取到文件" "拿到「$wget_out」"

# ---------------------------------------------------------------- 14. umask

SB="$WORK/sb-umask"
new_bare_sandbox "$SB"
if OUT=$(umask 077
  FAKE_CONTRIB_ROOT="$CONTRIB" FAKE_PAYLOAD_DIR="$PAY_OK" PATH="$FAKE_BIN:$PATH" \
    sh "$SRC" --root "$SB" --binary "$STUB" 2>&1); then
  [ "$(stat -c '%a' "$SB/etc/xtp-rs/config.toml")" = 644 ] &&
    pass "umask 077 下配置仍是 644" ||
    fail "umask 077 下配置仍是 644" "实际 $(stat -c '%a' "$SB/etc/xtp-rs/config.toml")"
  [ "$(stat -c '%a' "$SB/etc/xtp-rs/$MMDB_NAME")" = 644 ] &&
    pass "umask 077 下 mmdb 仍是 644" ||
    fail "umask 077 下 mmdb 仍是 644" "实际 $(stat -c '%a' "$SB/etc/xtp-rs/$MMDB_NAME")"
else
  fail "umask 077 安装" "非零退出"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# ---------------------------------------------------------------- 15. -T 契约

# 上面所有用例的桩都「配合得很默契」：桩怎么打印，脚本就怎么解析。这条用真实
# 编译产物核对契约本身——Rust 那边改了 -T 的输出格式，前面那些 Shell 测试仍然全绿。
# 没编译就跳过（不在这里偷偷 cargo build）。
CONTRACT_BIN=""
for c in "$ROOT/target/release/xtp-rs" "$ROOT/target/debug/xtp-rs"; do
  if [ -x "$c" ]; then
    CONTRACT_BIN=$c
    break
  fi
done

if [ -z "$CONTRACT_BIN" ]; then
  echo "skip 真实二进制的 -T 契约（没有 target/{release,debug}/xtp-rs，先 cargo build）"
else
  cfg_for_contract=$(
    LIBEXEC_DIR=/usr/libexec/xtp-rs
    CONFIG_DIR=/etc/xtp-rs
    MMDB_NAME=$MMDB_NAME
    UPSTREAM=127.0.0.1:10808
    # shellcheck disable=SC1090
    . "$WORK/fn.sh"
    config_body
  )
  printf '%s\n' "$cfg_for_contract" >"$WORK/contract.toml"

  if contract_out=$("$CONTRACT_BIN" -T -c "$WORK/contract.toml" 2>&1); then
    pass "安装器生成的配置能被真实二进制接受"
    got=$( (
      # shellcheck disable=SC1090
      . "$WORK/fn.sh"
      cfg_str "$contract_out" mmdb_path
    ))
    [ "$got" = "/etc/xtp-rs/$MMDB_NAME" ] &&
      pass "-T 契约：cfg_str 取得到 mmdb_path" ||
      fail "-T 契约：cfg_str 取得到 mmdb_path" "取到「$got」"
    got=$( (
      # shellcheck disable=SC1090
      . "$WORK/fn.sh"
      cfg_str "$contract_out" listen
    ))
    [ "$got" = "[::]:10810" ] &&
      pass "-T 契约：cfg_str 取得到 listen" ||
      fail "-T 契约：cfg_str 取得到 listen" "取到「$got」"
    got=$( (
      # shellcheck disable=SC1090
      . "$WORK/fn.sh"
      cfg_raw "$contract_out" fwmark
    ))
    [ "$got" = "2" ] &&
      pass "-T 契约：cfg_raw 取得到 fwmark" ||
      fail "-T 契约：cfg_raw 取得到 fwmark" "取到「$got」"
  else
    fail "安装器生成的配置能被真实二进制接受" "真实二进制拒绝了它"
    printf '%s\n' "$contract_out" | sed 's/^/       /'
  fi

fi

# ---------------------------------------------------------------- 16. 截断保护

# `curl -fsSL ... | sh` 下载被截断时，末尾的 main "$@" 不会出现：sh 读到文件结尾
# 发现 main 没闭合，直接语法错误退出，半截脚本不会碰任何文件。这条锁住「末尾才
# 执行」——把 main "$@" 挪到中间、或者把流程写回顶层，这里就会红。
last_line=$(tail -n 1 "$SRC")
[ "$last_line" = 'main "$@"' ] &&
  pass '最后一行是 main "$@"（截断时不会执行）' ||
  fail '最后一行是 main "$@"（截断时不会执行）' "实际「$last_line」"

total_lines=$(awk 'END { print NR }' "$SRC")
truncated="$WORK/truncated.sh"
SB="$WORK/sb-truncated"
new_bare_sandbox "$SB"
head -n $((total_lines * 6 / 10)) "$SRC" >"$truncated"
if OUT=$(FAKE_CONTRIB_ROOT="$CONTRIB" FAKE_PAYLOAD_DIR="$PAY_OK" PATH="$FAKE_BIN:$PATH" \
  sh "$truncated" --root "$SB" --binary "$STUB" 2>&1); then
  fail "截断到 60% 行 → 非零退出" "却返回 0"
else
  pass "截断到 60% 行 → 非零退出"
fi
[ -z "$(ls -A "$SB" 2>/dev/null)" ] &&
  pass "截断的脚本没有写入任何文件" ||
  fail "截断的脚本没有写入任何文件" "沙箱里出现了 $(ls -A "$SB" | head -1)"

# 只丢掉最后一行（main "$@"）时脚本语法是完整的，所以它不会报错——但它同样一个
# 安装动作都不做。管道的退出码取最后一个命令，这种极端情况只能靠「先下载到文件
# 再执行」兜（文档里给的那条路），这里只锁「没装任何东西」。
SB="$WORK/sb-truncated-last"
new_bare_sandbox "$SB"
head -n $((total_lines - 1)) "$SRC" >"$truncated"
FAKE_CONTRIB_ROOT="$CONTRIB" FAKE_PAYLOAD_DIR="$PAY_OK" PATH="$FAKE_BIN:$PATH" \
  sh "$truncated" --root "$SB" --binary "$STUB" >/dev/null 2>&1
[ -z "$(ls -A "$SB" 2>/dev/null)" ] &&
  pass "只丢最后一行时也没有写入任何文件" ||
  fail "只丢最后一行时也没有写入任何文件" "沙箱里出现了 $(ls -A "$SB" | head -1)"

echo
echo "通过 $PASS，失败 $FAIL"
[ "$FAIL" -eq 0 ]
