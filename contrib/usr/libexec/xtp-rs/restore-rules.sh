#!/bin/sh
# vim: set sw=2 ts=2 et:

# OpenWrt 网络事件后补回策略路由。
#
# 由 /etc/hotplug.d/iface/99-xtp-rs（/etc/init.d/xtp-rs 生成）在 ifup 时调用。
# 为什么需要、为什么只在 nft 表存在时才补，见 common.sh 的
# restore_policy_routing()。不用 set -e：补规则失败（比如无 IPv6 栈）不该让
# 钩子以非零退出码闹进 hotplug 日志，分族的判断已经在函数里做完了。

. "$(dirname "$0")/common.sh"

restore_policy_routing
