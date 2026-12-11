#!/bin/sh
# vim: set sw=2 ts=2 et:

# 不用 set -e：清理要尽力走完。任何一条删除失败就中断，会把 nft 表留在系统里
# 而进程已停 —— 局域网流量被 TPROXY 到无人监听的端口，等于全网断网。
set -u

# 加载同目录下的公共库
. "$(dirname "$0")/common.sh"

# -------------------------------------------------------------------------
# 卸载顺序与安装相反：先删 rule，再删 route，避免中间状态丢包
# -------------------------------------------------------------------------

# 1. 删除策略路由规则
del_ip_rule "$XTP_FWMARK" "$XTP_TABLE_ID"
del_ip6_rule "$XTP_FWMARK" "$XTP_TABLE_ID"

# 2. 删除路由表
del_ip_route "$XTP_TABLE_ID"
del_ip6_route "$XTP_TABLE_ID"

# 3. 删除 nftables 表
del_nft_table "$XTP_TABLE_NAME"

# 4. 删除上报 socket 的宿主目录（由 setup-xtp-rs.sh 创建）。
# rmdir 而不是 rm -rf：目录里若还有 xtp-rs 留下的 socket，说明进程没干净退出，
# 此时留给使用者判断，别在这里连数据一起删掉。
rmdir /run/xtp-rs 2>/dev/null || true
