#!/bin/sh
# 交叉编译并部署 xtp-rs 到 OpenWrt。
#
#   ./openwrt-aarch64.sh [目标路由器]   aarch64（mediatek-filogic）
#   ./openwrt-x86_64.sh  [目标路由器]   x86_64
#   ./openwrt-ramips.sh  [目标路由器]   ramips（mipsel/24kc），走 cross
#
# SDK 选择：扫 $SDK_ROOT（默认 ~/temp）下所有 openwrt-sdk-*，按 staging_dir 里的
# toolchain 目录名判断架构。同一架构只有一个候选时直接用，多个时用 gum 选，选定
# 结果缓存在 .sdk-<arch>.conf。
#
# 目标路由器：命令行参数 > .deploy.conf 里的 TARGET_<arch> > gum 提示（名单取自
# ROUTERS，未配置时用 ssh 配置里的 Host 别名，输入即过滤，选中后还要确认一次）。
# 确认过的会写回 .deploy.conf，之后不再问；Esc 或拒绝确认则只编译不部署。
# 与 SDK 的区别：SDK 选不出来就没法编译（直接退出），目标选不出来只是不部署。
#
# 换 SDK 或换路由器：
#   ./openwrt-aarch64.sh select      # 两者都重问一遍（ramips 只重问目标）
#
# .sdk-<arch>.conf 与 .deploy.conf 都只留在本机、不入库，字段见 .deploy.conf.example。
# .deploy.conf 里也可以写 SDK_ROOT（候选目录），环境变量优先于它；按架构固定 SDK 由
# .sdk-<arch>.conf 负责，别指望一个 OPENWRT_SDK 通吃三个架构。
# 环境变量：OPENWRT_SDK 直接指定 SDK，SDK_ROOT 改候选目录，XTP_DEPLOY_TARGET 单次
# 覆盖目标，XTP_SSH_CONFIG 换 ssh 配置的位置。
set -e

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
DEPLOY_CONF="$SRC_DIR/.deploy.conf"

ARCH="${1:-}"
case "$ARCH" in
aarch64 | x86_64 | ramips) ;;
*) echo "openwrt-build: 用法: $0 <aarch64|x86_64|ramips> [select|目标路由器]" >&2; exit 1 ;;
esac
shift

die() { echo "openwrt-build: $*" >&2; exit 1; }

# gum 是硬依赖：SDK 多选与目标路由器都要靠它，缺了就装，不做静默降级
command -v gum >/dev/null 2>&1 ||
  die "没装 gum，无法交互选择 SDK 与目标路由器；装法见 https://github.com/charmbracelet/gum"

# select 表示重选：SDK 与目标路由器都重新问一遍，忽略两处缓存里的旧值。
RESELECT=0
if [ "${1:-}" = select ]; then
  RESELECT=1
  shift
fi

# ---------------------------------------------------------------------------
# 目标路由器：命令行 > .deploy.conf > gum 选择
# ---------------------------------------------------------------------------
# 目标既会拼进 ssh/rsync 命令行，也会写回 .deploy.conf 供下次 source，所以只放行
# 主机名/IP/ssh 别名里该有的字符；以 '-' 开头会被 ssh/rsync 当成选项，一并拒绝。
valid_target() {
  case "$1" in
  '' | -*) return 1 ;;
  *[!A-Za-z0-9._@-]*) return 1 ;;
  esac
  return 0
}

# ROUTERS 没配时退回 ssh 配置里的 Host 别名，省得把机器名抄进仓库。
ssh_hosts() {
  awk '{
         line = $0
         sub(/#.*/, "", line)          # Host a # 备注 -> 别把备注当主机名
         sub(/^[ \t]+/, "", line)
         n = split(line, f, /[ \t]+/)
         if (tolower(f[1]) == "host")
           for (i = 2; i <= n; i++) if (f[i] != "" && f[i] !~ /[*?!]/) print f[i]
       }' "${XTP_SSH_CONFIG:-$HOME/.ssh/config}" 2>/dev/null || true
}

# 挑中的路由器写回 .deploy.conf：gum 只在该架构还没有 TARGET_<arch> 时问一次。
# 只替换那一行，文件里其余设置原样保留。
save_target() {
  if [ -f "$DEPLOY_CONF" ] && grep -q "^[[:space:]]*TARGET_$ARCH=" "$DEPLOY_CONF"; then
    sed "s|^[[:space:]]*TARGET_$ARCH=.*|TARGET_$ARCH=$1|" "$DEPLOY_CONF" >"$DEPLOY_CONF.tmp" &&
      mv "$DEPLOY_CONF.tmp" "$DEPLOY_CONF"
  else
    # 文件最后一行没有换行（比如手写注释时就容易这样）时，直接追加会把赋值接在
    # 那一行末尾变成注释的一部分：脚本报"已记入"，下次却照样再问一遍。
    if [ -s "$DEPLOY_CONF" ] && [ -n "$(tail -c 1 "$DEPLOY_CONF")" ]; then
      printf '\n' >>"$DEPLOY_CONF"
    fi
    printf 'TARGET_%s=%s\n' "$ARCH" "$1" >>"$DEPLOY_CONF"
  fi
}

# .deploy.conf 必须在选 SDK 之前读：里面的 SDK_ROOT 也要对它生效。
# 但文件只是缺省值，命令行/环境变量仍然优先，所以先存一份再从文件读。
_env_sdk_root=${SDK_ROOT:-}
_env_openwrt_sdk=${OPENWRT_SDK:-}
ENV_TARGET=${XTP_DEPLOY_TARGET:-}
_conf_target=
if [ -f "$DEPLOY_CONF" ]; then
  # shellcheck disable=SC1090
  . "$DEPLOY_CONF"
  # 目标按架构分开记（TARGET_aarch64 / TARGET_x86_64 / TARGET_ramips）：一个 TARGET
  # 通吃的话，换架构编译就会照着上一次的目标把二进制推到别的设备。
  eval "_conf_target=\${TARGET_$ARCH:-}"
fi
SDK_ROOT=${_env_sdk_root:-${SDK_ROOT:-}}
# OPENWRT_SDK 只认环境变量：写进 .deploy.conf 就会对三个架构一起生效，必然串
OPENWRT_SDK=${_env_openwrt_sdk:-}
TARGET=${ENV_TARGET:-$_conf_target}
# 重选时忽略文件里存的目标（命令行的 XTP_DEPLOY_TARGET 仍然算数）
[ "$RESELECT" = 1 ] && TARGET=$ENV_TARGET
[ -n "${1:-}" ] && TARGET="$1"

# 尽早拒绝：选 SDK 可能弹 gum、写缓存，不该等到那之后才因为目标写错退出
if [ -n "$TARGET" ]; then
  valid_target "$TARGET" || die "目标路由器含非法字符: $TARGET"
fi

SDK_ROOT="${SDK_ROOT:-$HOME/temp}"

# ramips 的 std 没有 rustup 预编译版本，只能靠 cross 容器里 -Z build-std，
# 所以它不参与 SDK 选择。
case "$ARCH" in
aarch64)
  TRIPLE=aarch64-unknown-linux-musl
  SDK_TOOLCHAIN=toolchain-aarch64_cortex-a53_*
  GCC_PREFIX=aarch64-openwrt-linux-musl
  UPX_ARGS=--lzma
  ;;
x86_64)
  TRIPLE=x86_64-unknown-linux-musl
  SDK_TOOLCHAIN=toolchain-x86_64_*
  GCC_PREFIX=x86_64-openwrt-linux-musl
  UPX_ARGS=--lzma
  ;;
ramips)
  TRIPLE=mipsel-unknown-linux-musl
  UPX_ARGS=-3
  ;;
esac

SDK_CONF="$SRC_DIR/.sdk-$ARCH.conf"

# SDK 里的 toolchain 目录名是判断架构的唯一依据：同一个 aarch64 SDK 家族里
# cortex-a53 与 cortex-a72 的 rootfs 不通用，认错会编出一个装机即挂的二进制。
# 模式串必须落在 case 的 pattern 位置（不加引号）才会做通配匹配。
sdk_toolchain_dir() {
  _dir=$1
  for _tc in "$_dir"/staging_dir/toolchain-*/; do
    [ -d "${_tc%/}" ] || continue
    # shellcheck disable=SC2254
    case "${_tc%/}" in
    "$_dir"/staging_dir/$SDK_TOOLCHAIN) printf '%s\n' "${_tc%/}" && return 0 ;;
    esac
  done
  return 1
}

sdk_arch_ok() {
  sdk_toolchain_dir "$1" >/dev/null
}

find_sdk() {
  for _d in "$SDK_ROOT"/openwrt-sdk-*/; do
    [ -d "$_d/staging_dir" ] || continue
    if sdk_arch_ok "${_d%/}"; then printf '%s\n' "${_d%/}"; fi
  done
  return 0
}

if [ "$ARCH" != ramips ]; then
  SDK_FRESH=0
  if [ -n "${OPENWRT_SDK:-}" ]; then
    SDK="$OPENWRT_SDK"
  elif [ "$RESELECT" = 1 ] || [ ! -s "$SDK_CONF" ]; then
    candidates="$(find_sdk)"
    [ -n "$candidates" ] ||
      die "$SDK_ROOT 下没有 $ARCH 的 SDK（支持的 toolchain：$SDK_TOOLCHAIN）"

    if [ "$(printf '%s\n' "$candidates" | wc -l)" -eq 1 ]; then
      SDK="$candidates"
    else
      # choose 输出候选后才以非零退出（如 Ctrl-C）也不能算数，一律当没选
      if ! SDK="$(printf '%s\n' "$candidates" | gum choose --header "选择 $ARCH 的 OpenWrt SDK")"; then
        SDK=""
      fi
      [ -n "$SDK" ] || die "没有选择 SDK"
    fi
    SDK_FRESH=1
  else
    SDK="$(cat "$SDK_CONF")"
  fi

  [ -d "$SDK/staging_dir" ] || die "SDK 不存在: $SDK（用 ./openwrt-$ARCH.sh select 重选）"
  # 后面要 cd 到仓库根，相对路径会换个含义；缓存与日志一律用绝对路径
  SDK="$(cd "$SDK" && pwd)"
  sdk_arch_ok "$SDK" || die "$SDK 里没有 $ARCH 的 toolchain（期望 $SDK_TOOLCHAIN）"

  # 缓存的是绝对路径，换个工作目录重跑也还能用
  if [ "$SDK_FRESH" = 1 ]; then
    printf '%s\n' "$SDK" >"$SDK_CONF"
    echo "openwrt-build: SDK 已记入 $SDK_CONF"
  fi
fi

# 落点固定：只更新这两个位置，配置文件（/etc/xtp-rs/config.toml）不碰
REMOTE_BIN=/usr/bin/xtp-rs
REMOTE_LIBEXEC=/usr/libexec/xtp-rs

# 目标路由器留空就只编译不部署。名单取自 .deploy.conf 的 ROUTERS，未配置则用
# ssh 配置里的 Host 别名，输入几个字即过滤（相当于拿那串名单做补全）。
# filter 里回车只是确认高亮项，未必是用户想要的那台，所以再 confirm 一次；
# confirm 必须显式 --default=false —— gum 的默认值是 true，不加的话直接回车
# 就是"部署"，正好是这里要防的误操作。
# 两步都以退出码为准：gum 先输出候选再非零退出（如 Ctrl-C）时不算数。
if [ -z "$TARGET" ]; then
  routers=${ROUTERS:-$(ssh_hosts)}
  if [ -n "$routers" ]; then
    # ROUTERS 用空格分隔、ssh_hosts 用换行，都得靠不引号的拆词摊成一行一个；
    # 引号包裹会把整串当成一个候选，选中后写进 .deploy.conf 的值也随之变脏。
    # shellcheck disable=SC2086
    if ! picked="$(printf '%s\n' $routers |
      gum filter --header "目标路由器（输入可过滤，Esc 跳过则只编译）")"; then
      picked=""
    fi
    if [ -n "$picked" ]; then
      valid_target "$picked" || die "目标路由器含非法字符: $picked"
      if gum confirm "部署到 $picked ？" --default=false \
        --affirmative "部署" --negative "只编译"; then
        TARGET=$picked
        save_target "$TARGET"
        echo "openwrt-build: 目标路由器已记入 $DEPLOY_CONF（TARGET_$ARCH）"
      fi
    fi
  fi
fi

echo "openwrt-build: ARCH   = $ARCH"
[ "$ARCH" != ramips ] && echo "openwrt-build: SDK    = $SDK"
if [ -n "$TARGET" ]; then
  echo "openwrt-build: TARGET = $TARGET"
else
  echo "openwrt-build: TARGET = （未选择，只编译不部署）"
fi

# ---------------------------------------------------------------------------
# 编译
# ---------------------------------------------------------------------------
cd "$SRC_DIR"

if [ "$ARCH" = ramips ]; then
  PATH="$PATH:$HOME/.cargo/bin"
  export PATH
  cross +nightly build \
    --target "$TRIPLE" \
    -Z build-std=std,panic_abort \
    --release
else
  TC_BIN="$(sdk_toolchain_dir "$SDK")/bin"
  export PATH="$TC_BIN:$PATH"
  export STAGING_DIR="$SDK/staging_dir"

  T_LC=$(printf '%s' "$TRIPLE" | tr '-' '_')
  T_UC=$(printf '%s' "$TRIPLE" | tr 'a-z-' 'A-Z_')
  # cargo 认 CC_<target> 小写下划线形式与 CARGO_TARGET_<TARGET>_LINKER 大写形式，
  # 两者都设：前者给 cc crate（mimalloc 等 C 依赖），后者给 rustc 链接。
  for _kind in gcc g++ ar; do
    case "$_kind" in
    gcc) _var=CC ;;
    g++) _var=CXX ;;
    ar) _var=AR ;;
    esac
    eval "export ${_var}_${T_LC}=\"\$TC_BIN/\$GCC_PREFIX-$_kind\""
  done
  eval "export CARGO_TARGET_${T_UC}_LINKER=\"\$TC_BIN/\$GCC_PREFIX-gcc\""

  cargo build --release --target "$TRIPLE"
fi

BIN="target/$TRIPLE/release/xtp-rs"
[ -f "$BIN" ] || die "没有生成 $BIN"

# 每次从 cargo 的原始产物复制一份再处理，部署的永远是这份副本：
#   - cargo 的产物常与 deps/ 里的同名文件互为硬链接，upx 遇到硬链接会拒绝压缩，
#     踩上就会悄悄把没压缩的二进制推给闪存很小的设备；
#   - cargo 在源码没变时不会重写二进制，直接在产物上压，重跑一次就会撞上
#     "AlreadyPacked"，把真正的失败和"已经做过"混为一谈。
# 复制断开硬链接，也就没有"跳过"这一说：strip/upx 失败一律当失败。
OUT="$BIN.deploy"
cp "$BIN" "$OUT"

if [ "$ARCH" != ramips ]; then
  "$TC_BIN/$GCC_PREFIX-strip" "$OUT" || die "strip 失败: $OUT"
  echo "openwrt-build: strip 完成"
fi

if command -v upx >/dev/null 2>&1; then
  upx "$UPX_ARGS" "$OUT" || die "upx 失败: $OUT"
  echo "openwrt-build: UPX 压缩完成"
else
  echo "openwrt-build: 未安装 upx，跳过压缩"
fi

# ---------------------------------------------------------------------------
# 部署
# ---------------------------------------------------------------------------
if [ -z "$TARGET" ]; then
  echo "openwrt-build: 编译完成 -> $OUT（未选目标路由器，未部署）"
  exit 0
fi

# 目录下所有运维脚本都同步，别手列清单——漏一个就是线上少个脚本
rsync -avrPzz contrib/usr/libexec/xtp-rs/*.sh "$TARGET:$REMOTE_LIBEXEC/"
rsync -avrPzz "$OUT" "$TARGET:$REMOTE_BIN"

# restart 会先跑 unsetup 再跑 setup，用的就是刚传上去的脚本
ssh "$TARGET" service xtp-rs restart
echo "openwrt-build: 部署完成 -> $TARGET"
