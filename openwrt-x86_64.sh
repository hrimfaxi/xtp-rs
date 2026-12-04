#!/bin/sh
# 编译并部署 x86_64 版本；参数与用法见 openwrt-build.sh
#   ./openwrt-x86_64.sh            没配目标路由器时用 gum 选
#   ./openwrt-x86_64.sh <路由器>   指定这一次的目标
#   ./openwrt-x86_64.sh select     重选 SDK 与目标路由器
exec "$(cd "$(dirname "$0")" && pwd)/openwrt-build.sh" x86_64 "$@"
