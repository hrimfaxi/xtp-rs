#!/bin/sh
# 编译并部署 ramips（mipsel/24kc）版本，走 cross；参数与用法见 openwrt-build.sh
#   ./openwrt-ramips.sh            没配目标路由器时用 gum 选
#   ./openwrt-ramips.sh <路由器>   指定这一次的目标
#   ./openwrt-ramips.sh select     重选目标路由器（ramips 不走 SDK）
exec "$(cd "$(dirname "$0")" && pwd)/openwrt-build.sh" ramips "$@"
