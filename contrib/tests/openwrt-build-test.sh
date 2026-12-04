#!/bin/sh

# openwrt-build.sh 的部署分支回归测试：全程不连路由器、不编译。
#
# 用法：
#   sh contrib/tests/openwrt-build-test.sh
#
# 用假的 gum / cross / cargo / rsync / ssh 跑 ramips 入口（不依赖 OpenWrt SDK），
# 盯住几条容易改回老样子的行为：
#   - filter 里选完还要 confirm，拒绝确认（或 gum 非零退出）时不能有任何远程动作
#   - Esc 跳过时不部署，也不写 .deploy.conf
#   - 确认过的目标写回 TARGET_<arch>，下次不再问；命令行参数只覆盖这一次
#   - 目标按架构隔离，非法目标直接拒绝
#   - 运维脚本同步用目录内所有 *.sh，落点固定

set -u

REPO=$(cd "$(dirname "$0")/../.." && pwd)
TMP=$(mktemp -d /tmp/openwrt-build-test.XXXXXX) || exit 1
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok() {
  PASS=$((PASS + 1))
  printf 'ok   %s\n' "$1"
}
ng() {
  FAIL=$((FAIL + 1))
  printf 'FAIL %s\n' "$1"
  [ -n "${2:-}" ] && printf '     %s\n' "$2"
}

# 被测脚本按 $SRC_DIR 定位 target/、contrib/ 与两个 .conf，所以整套复制到临时目录跑，
# 免得测试污染仓库根（那里也有真实的 .deploy.conf / .sdk-*.conf）。
mkdir -p "$TMP/repo" "$TMP/bin"
cp "$REPO/openwrt-build.sh" "$REPO/openwrt-ramips.sh" "$REPO/openwrt-x86_64.sh" "$TMP/repo/"
cp -r "$REPO/contrib" "$TMP/repo/"
chmod +x "$TMP/repo"/*.sh

# --- 桩程序 ---
# gum：filter 的输出由 GUM_PICK 决定，confirm 的答案由 GUM_CONFIRM 决定；
# GUM_EXIT_AFTER_OUTPUT=1 用来模拟"先输出候选、再非零退出"（Ctrl-C）。
cat >"$TMP/bin/gum" <<'EOF'
#!/bin/sh
echo "gum $*" >>"$STUB_LOG"
case "$1" in
filter | choose)
  cat >"${GUM_STDIN_LOG:-/dev/null}" # 记下候选，测试据此断言解析结果
  [ -n "${GUM_PICK:-}" ] || exit 130
  printf '%s\n' "$GUM_PICK"
  [ "${GUM_EXIT_AFTER_OUTPUT:-0}" = 1 ] && exit 130
  exit 0
  ;;
confirm) [ "${GUM_CONFIRM:-no}" = yes ] ;;
*) exit 1 ;;
esac
EOF
# cross：造出后面要检查的那个二进制就够
cat >"$TMP/bin/cross" <<'EOF'
#!/bin/sh
mkdir -p target/mipsel-unknown-linux-musl/release
: >target/mipsel-unknown-linux-musl/release/xtp-rs
EOF
cat >"$TMP/bin/cargo" <<'EOF'
#!/bin/sh
prev=""
for a in "$@"; do
  [ "$prev" = "--target" ] && TRIPLE=$a
  prev=$a
done
mkdir -p "target/$TRIPLE/release"
: >"target/$TRIPLE/release/xtp-rs"
EOF
cat >"$TMP/bin/upx" <<'EOF'
#!/bin/sh
[ "${UPX_FAIL:-0}" = 1 ] && exit 1
exit 0
EOF
printf '#!/bin/sh\necho "rsync $*" >>"$STUB_LOG"\n' >"$TMP/bin/rsync"
printf '#!/bin/sh\necho "ssh $*" >>"$STUB_LOG"\n' >"$TMP/bin/ssh"
chmod +x "$TMP/bin"/*

# 隔开运行者本机：脚本会把 SDK_ROOT 默认到 $HOME/temp，不隔离的话
# "文件里的 SDK_ROOT 被忽略" 这类回归会因为谁在跑而得出不同结果
export HOME="$TMP/home"
mkdir -p "$HOME"

export STUB_LOG="$TMP/log"
export GUM_STDIN_LOG="$TMP/gum.stdin"
export PATH="$TMP/bin:$PATH"
# 固定候选来源，别让运行者本机的 .deploy.conf / ssh 配置影响结果
export ROUTERS="alpha beta"
export XTP_SSH_CONFIG="$TMP/ssh_config"
printf 'Host alpha\nHost beta # 备注不该进候选\n' >"$XTP_SSH_CONFIG"

# 桩跑在子进程里，只有 export 过的变量它能看见；忘了 export 的话用例会恒过
set_gum() {
  GUM_PICK=${1:-}
  GUM_CONFIRM=${2:-no}
  GUM_EXIT_AFTER_OUTPUT=${3:-0}
  export GUM_PICK GUM_CONFIRM GUM_EXIT_AFTER_OUTPUT
}

# 假 x86_64 SDK：用例 10 验缓存路径、13 验 strip 失败、14 验 SDK 位置优先级
# （用例 12 是 ramips 的 upx，用不到它）
FAKE_SDK="$TMP/sdks/openwrt-sdk-fake"
mkdir -p "$FAKE_SDK/staging_dir/toolchain-x86_64_gcc-13.0.0_musl/bin"
cat >"$FAKE_SDK/staging_dir/toolchain-x86_64_gcc-13.0.0_musl/bin/x86_64-openwrt-linux-musl-strip" <<'EOF'
#!/bin/sh
[ "${STRIP_FAIL:-0}" = 1 ] && exit 1
exit 0
EOF
chmod +x "$FAKE_SDK/staging_dir/toolchain-x86_64_gcc-13.0.0_musl/bin/x86_64-openwrt-linux-musl-strip"

# 每个用例前把痕迹清干净
reset_case() {
  : >"$STUB_LOG"
  # gum 的 stdin 日志也要清：留着上一轮的候选，SSH 回退整个坏掉时用例照样能过
  rm -f "$TMP/repo/.deploy.conf" "$TMP/repo/.sdk-ramips.conf" \
    "$TMP/repo/.sdk-x86_64.conf" "$GUM_STDIN_LOG"
}

# run [参数...] —— 走真实入口脚本，继承来的 TARGET 一律清掉
run() {
  (
    unset XTP_DEPLOY_TARGET TARGET OPENWRT_SDK SDK_ROOT
    cd "$TMP/repo" && sh ./openwrt-ramips.sh "$@"
  ) >"$TMP/out" 2>&1
}

deployed() { grep -q '^rsync ' "$STUB_LOG"; }
restarted() { grep -q '^ssh ' "$STUB_LOG"; }
check() { if eval "$2"; then ok "$1"; else ng "$1" "$(tail -3 "$TMP/out" | tr '\n' ' ')"; fi; }
check_eq() { if [ "$2" = "$3" ]; then ok "$1"; else ng "$1" "期望 [$2] 实得 [$3]"; fi; }

# 1) Esc 跳过：不部署、不写配置
reset_case
set_gum "" no
run
rc=$?
check "Esc 跳过时退出码为 0" '[ "$rc" -eq 0 ]'
check "Esc 跳过时不调用 rsync" '! deployed'
check "Esc 跳过时不重启服务" '! restarted'
check "Esc 跳过时不创建 .deploy.conf" '[ ! -f "$TMP/repo/.deploy.conf" ]'

# 2) 选中但拒绝确认
reset_case
set_gum alpha no
run
check "拒绝确认时不调用 rsync" '! deployed'
check "拒绝确认时不写 .deploy.conf" '[ ! -f "$TMP/repo/.deploy.conf" ]'

# 3) gum 先输出候选再非零退出（Ctrl-C）：同样不能算数
reset_case
set_gum alpha yes 1
run
check "gum 非零退出时不调用 rsync" '! deployed'
check "gum 非零退出时不写 .deploy.conf" '[ ! -f "$TMP/repo/.deploy.conf" ]'

# 4) 选中并确认：部署 + 写回 TARGET_ramips
reset_case
set_gum alpha yes
run
check "确认框默认落在只编译" 'grep -q "^gum confirm .*--default=false" "$STUB_LOG"'
check "传的是处理后的副本" 'grep -q "^rsync .*target/mipsel-unknown-linux-musl/release/xtp-rs.deploy alpha:/usr/bin/xtp-rs$" "$STUB_LOG"'
# 通配在本地 shell 展开成文件列表，所以按"传过去的 .sh 个数"和"落点"来断言，
# 手写清单少一个就会在这里露出来
n_sh=$(ls "$TMP/repo/contrib/usr/libexec/xtp-rs"/*.sh | wc -l | tr -d ' ')
n_sent=$(grep '^rsync' "$STUB_LOG" | head -1 | tr ' ' '\n' | grep -c 'libexec/xtp-rs/.*\.sh$')
check "运维脚本按目录全量同步（$n_sh 个）" '[ "$n_sh" -eq "$n_sent" ]'
check "运维脚本落点为 /usr/libexec/xtp-rs/" 'grep -qE "^rsync .*common\.sh .*alpha:/usr/libexec/xtp-rs/$" "$STUB_LOG"'
check "确认后重启服务" 'grep -q "^ssh alpha service xtp-rs restart$" "$STUB_LOG"'
check "确认后写回 TARGET_ramips" 'grep -qx "TARGET_ramips=alpha" "$TMP/repo/.deploy.conf"'

# 5) 已保存的目标：不再问 gum
reset_case
printf 'TARGET_ramips=beta\n' >"$TMP/repo/.deploy.conf"
set_gum "" no
run
check "已保存目标时部署到它" 'grep -q "^ssh beta service xtp-rs restart$" "$STUB_LOG"'
check "已保存目标时不再调用 gum" '! grep -q "^gum " "$STUB_LOG"'

# 6) 命令行参数单次覆盖，且不改写 .deploy.conf
reset_case
printf 'TARGET_ramips=beta\n' >"$TMP/repo/.deploy.conf"
set_gum "" no
run alpha
check "命令行目标生效" 'grep -q "^ssh alpha service xtp-rs restart$" "$STUB_LOG"'
check "命令行目标不写回 .deploy.conf" 'grep -qx "TARGET_ramips=beta" "$TMP/repo/.deploy.conf"'

# 7) 非法目标：直接拒绝，不产生任何远程动作
reset_case
set_gum "" no
run 'x;reboot'
rc=$?
check "含非法字符的目标被拒绝" '[ "$rc" -ne 0 ]'
check "非法目标不调用 ssh" '! restarted'

# 8) 按架构隔离：x86_64 存的目标不该被 ramips 用上
reset_case
printf 'TARGET_x86_64=alpha\n' >"$TMP/repo/.deploy.conf"
set_gum "" no
run
check "别架构的目标不会被借用" '! restarted'

# 9) Host 解析：注释不该被当成候选（此用例关掉 ROUTERS，走 SSH_CONFIG）
reset_case
(
  unset ROUTERS TARGET XTP_DEPLOY_TARGET
  cd "$TMP/repo" && sh ./openwrt-ramips.sh
) >"$TMP/out" 2>&1
check_eq "Host 候选只剩主机名（行尾注释被剥掉）" \
  "$(printf 'alpha\nbeta')" "$(cat "$GUM_STDIN_LOG" 2>/dev/null)"

# 10) SDK 缓存写绝对路径：在临时目录用相对 SDK_ROOT 选，回到仓库目录仍能复用
reset_case
(
  unset TARGET XTP_DEPLOY_TARGET OPENWRT_SDK
  cd "$TMP" && SDK_ROOT=sdks sh "$TMP/repo/openwrt-x86_64.sh" alpha
) >>"$TMP/out" 2>&1
check "SDK 缓存写的是绝对路径" 'grep -qx "$FAKE_SDK" "$TMP/repo/.sdk-x86_64.conf"'
# 换回仓库目录、不给 SDK_ROOT，仍应复用缓存而不是报 SDK 不存在
: >"$STUB_LOG"
(
  unset TARGET XTP_DEPLOY_TARGET SDK_ROOT OPENWRT_SDK
  cd "$TMP/repo" && sh ./openwrt-x86_64.sh alpha
) >>"$TMP/out" 2>&1
check "换工作目录后复用 SDK 缓存" 'grep -q "^ssh alpha service xtp-rs restart$" "$STUB_LOG"'

# 11) .deploy.conf 末尾没有换行：追加的赋值不能被并进上一行的注释里
reset_case
printf '# 本机部署参数（故意不写末尾换行）' >"$TMP/repo/.deploy.conf"
set_gum alpha yes
run
check "无末尾换行时追加成独立一行" 'grep -qx "TARGET_ramips=alpha" "$TMP/repo/.deploy.conf"'
# 存下来就该生效：再跑一次不该再问
: >"$STUB_LOG"
set_gum "" no
run
check "无末尾换行时下次不再询问" '! grep -q "^gum " "$STUB_LOG" && grep -q "^ssh alpha service xtp-rs restart$" "$STUB_LOG"'

# 12) 压缩失败不能被当成"已压缩过"悄悄放过
reset_case
export UPX_FAIL=1
set_gum alpha yes
run
rc=$?
export UPX_FAIL=0
check "upx 失败时脚本报错退出" '[ "$rc" -ne 0 ]'
check "upx 失败时不部署" '! deployed'
check "报的是 upx 失败" 'grep -q "upx 失败" "$TMP/out"'

# 13) strip 失败也不能放过（upx 之外的另一半）
reset_case
export STRIP_FAIL=1
set_gum "" no
(
  # SDK 显式给定，不靠别的用例留下的缓存：否则"找不到 SDK"导致的非零退出也能让断言通过
  unset TARGET XTP_DEPLOY_TARGET SDK_ROOT
  cd "$TMP/repo" && OPENWRT_SDK="$FAKE_SDK" sh ./openwrt-x86_64.sh alpha
) >"$TMP/out" 2>&1
rc=$?
export STRIP_FAIL=0
check "strip 失败时脚本报错退出" '[ "$rc" -ne 0 ]'
check "strip 失败时不部署" '! deployed'
check "报的是 strip 失败" 'grep -q "strip 失败" "$TMP/out"'

# 14) SDK 位置：环境变量优先于 .deploy.conf，且文件里的 OPENWRT_SDK 不认
reset_case
printf 'SDK_ROOT=/nonexistent\n' >"$TMP/repo/.deploy.conf"
set_gum "" no
(
  unset TARGET XTP_DEPLOY_TARGET SDK_ROOT OPENWRT_SDK
  cd "$TMP/repo" && sh ./openwrt-x86_64.sh alpha
) >"$TMP/out" 2>&1
rc=$?
# 只看退出码不够：文件里的 SDK_ROOT 若被忽略，脚本会退回 $HOME/temp，同样非零退出。
# 断言报错里的路径，才真正说明用的是文件里那个值。
check "文件里的 SDK_ROOT 生效" '[ "$rc" -ne 0 ] && grep -q "/nonexistent 下没有 x86_64 的 SDK" "$TMP/out"'

# 后半段测优先级：文件里同时写死两个错误值，环境变量的 SDK_ROOT 必须压过其一、
# 而 OPENWRT_SDK 即使是文件写的也不该生效（否则另一个架构必然串）
printf 'SDK_ROOT=/nonexistent\nOPENWRT_SDK=/nonexistent\n' >"$TMP/repo/.deploy.conf"
: >"$STUB_LOG"
(
  unset TARGET XTP_DEPLOY_TARGET OPENWRT_SDK
  cd "$TMP/repo" && SDK_ROOT="$TMP/sdks" sh ./openwrt-x86_64.sh alpha
) >"$TMP/out" 2>&1
check "环境变量 SDK_ROOT 优先于 .deploy.conf" 'grep -q "^ssh alpha service xtp-rs restart$" "$STUB_LOG"'
check "文件里的 OPENWRT_SDK 被忽略" 'grep -q "SDK    = $FAKE_SDK" "$TMP/out"'

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
