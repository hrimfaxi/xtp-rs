#!/bin/sh
# 编译并部署 aarch64（mediatek-filogic）版本；参数与用法见 openwrt-build.sh
#   ./openwrt-aarch64.sh            没配目标路由器时用 gum 选
#   ./openwrt-aarch64.sh <路由器>   指定这一次的目标
#   ./openwrt-aarch64.sh select     重选 SDK 与目标路由器
exec "$(cd "$(dirname "$0")" && pwd)/openwrt-build.sh" aarch64 "$@"
