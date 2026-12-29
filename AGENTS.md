# AGENTS.md

## 项目概述

单 crate Rust 二进制项目——基于 TPROXY 的透明代理，通过 SOCKS5 上游转发 TCP/UDP 流量，支持 GeoIP/geosite 智能分流。非 workspace，根目录只有一个 `Cargo.toml`。

## 构建与测试

```bash
cargo build                    # debug 构建（默认 features：全部 sniff + geosite）
cargo build --release          # 体积优化（opt-level "z", LTO, strip, panic=abort）
cargo test                     # 全部单元测试（tokio 运行时自动提供）
cargo clippy -- -D warnings    # lint
```

无 rustfmt.toml / clippy.toml，使用默认配置。

提交前必须运行 `cargo fmt` 格式化代码。

运行单个测试：
```bash
cargo test <test_name>
```

## Feature 说明

| Feature | 作用 |
|---------|------|
| `geosite` | geosite.dat 域名路由（`geosite-rs` + `prost`） |
| `geosite-regex` | 额外编译 geosite 的 Regex 规则（引入 `regex-automata`）；**默认不启用**，未开启时 Regex 规则跳过并按 tag 告警，避免低内存路由器体积/启动开销过大 |
| `http-in` | `socks5_listen` 的混合 HTTP 代理侧（CONNECT + 明文 `http://` 转发）；关掉后该端口只认 SOCKS5，非 `0x05` 首字节直接拒绝 |
| `sniff-tls` | 从 TLS ClientHello 提取 SNI |
| `sniff-http` | 从 HTTP 请求头提取 Host |
| `sniff-quic` | 解析 QUIC Initial 包的 SNI（引入 `aes`、`hkdf`、`sha2`、`aes-gcm`） |
| `sniff-tls-common` | TLS 公共代码，被 `sniff-quic` 和 `sniff-tls` 自动启用 |
| `mimalloc` | 使用 mimalloc 分配器（低内存场景可选优化，默认使用系统 allocator） |

默认启用全部 sniff + geosite + http-in + mimalloc（不含 `geosite-regex`）。可禁用单个 sniff feature 以减小二进制体积。

## 架构

入口：`src/main.rs`——解析 CLI（`clap`）、加载 `config.toml`、构建 `AppState`、启动任务。

核心模块：
- `cli.rs` — `Config` 结构体（serde/toml）、校验逻辑、所有配置项。配置 schema 在此，不在文档。
- `state.rs` — `AppState` 持有运行时状态、路由表（IP trie、域名路由、geosite）、上游集合。热重载通过 `ArcSwap` 原子替换 `Arc<AppState>`。
- `tcp.rs` — TCP tproxy 接受循环，splice 零拷贝路径。
- `udp/` — UDP tproxy + 端口转发。每个 key 通过 `DashMap<UdpSessionKey, Mutex<()>>` 串行化。
- `sniff/` — 协议嗅探器，统一 `Sniffer` trait。每个嗅探器通过 `#[cfg(feature = "...")]` 条件编译。
- `upstream.rs` — 动态评分（`TCP_INFO` 吞吐量、QUIC 探针报告），加权随机选择。
- `socks5.rs` — SOCKS5 客户端，支持认证。
- `socks5_in.rs` — 入站代理服务端（`socks5_listen`）：SOCKS5 握手 + 首字节分派；`connect_inbound_target` 是两个前端共用的选路入口。
- `http_in.rs` — 混合模式的 HTTP 侧（`http-in` feature）：CONNECT 隧道 + 明文 `http://` 转发，认证复用 `socks5_in_user/password` 走 Basic。
- `socket_factory.rs` — Socket 创建，处理 `SO_MARK`、`IP_TRANSPARENT`、`SO_REUSEADDR/PORT`。

## 交叉编译

三个入口脚本（`openwrt-aarch64.sh` / `openwrt-x86_64.sh` / `openwrt-ramips.sh`）都转发到 `openwrt-build.sh`：SDK 架构靠 `staging_dir/toolchain-*` 目录名判定，多候选时用 `gum` 选并缓存到 `.sdk-<arch>.conf`。`gum` 是硬依赖（缺了直接报错，不降级）。部署目标取自不入库的 `.deploy.conf`（字段见 `.deploy.conf.example`），按架构分开记（`TARGET_<arch>`），不要把具体机器名写进仓库；目标没选就只编译不部署，SDK 选不出来则不编译直接退出。部署只替换二进制与 `contrib/usr/libexec/xtp-rs/*.sh`，不碰路由器上的 `config.toml`。

ramips 走 `cross`（`Cross.toml`），因为 mipsel 的 std 没有 rustup 预编译版本，必须 `-Z build-std`：
```bash
cross build --release --target mipsel-unknown-linux-musl
```

## 运行环境要求

- Linux，需启用 TPROXY 内核支持（`NETFILTER_XT_TARGET_TPROXY`）。
- root 权限或 `CAP_NET_ADMIN` + `CAP_NET_RAW` + `CAP_NET_BIND_SERVICE`。
- 部署脚本在 `contrib/usr/libexec/xtp-rs/`，负责配置 nftables + 策略路由。
- 配置文件：`-c path/to/config.toml`（默认 `./config.toml`）。

## 信号

- `SIGHUP` — 热重载配置（原子替换，旧 generation 排空后停止）。
- `SIGUSR1` — 循环切换代理模式：smart → global → bypass → smart。

## 编码约定

- 代码注释使用中文，保持一致。
- Sniff 功能是双路径控制：`#[cfg(feature = "...")]` 控制编译，配置项（`sniff_tls_sni = true` 等）控制运行时激活。编译未开启 feature 但配置启用 = 启动时警告，不是编译错误。
- `fwmark = 2` 是出站 socket 的旁路标记；`fwmark = 1` 保留给 nftables 入站标记。混用会导致路由环路。
- UDP 使用 `BytesMut::split_to().freeze()` 零拷贝传递载荷给 spawn 的 task。
- `TaskGuard`（`util.rs`）管理 spawn task 的生命周期和优雅退出。
- `contrib/usr/libexec/xtp-rs/update-chnroute.sh` 里的 awk 程序受 `contrib/tests/awk-parity-check.sh` 约束：改动后必须跑一次。原因是各实现的 awk 行为不等价——Ubuntu 22.04 的 mawk 对嵌套区间量词 `{n,m}` 的处理与 gawk / OpenWrt busybox awk 不同，曾导致 IPv6 列表整族更新失败。因此该脚本的 IPv6 字面量校验（`ip6_ok` / `ip6_groups`）不使用依赖实现差异的正则与区间量词，只用 `index/substr/length` 等 POSIX 语义一致的构造；程序其余部分的 `sub()` / `split()` 单字符正则保持不变，同样由该测试的语料覆盖。
- `openwrt-build.sh` 的部署分支受 `contrib/tests/openwrt-build-test.sh` 约束：改动后必须跑一次（`sh contrib/tests/openwrt-build-test.sh`）。它用假 `gum`/`cross`/`rsync`/`ssh` 跑真实的 `openwrt-ramips.sh` 与 `openwrt-x86_64.sh` 入口，锁住「确认框默认落在只编译」「没确认就不部署」「Esc 不写 `.deploy.conf`」「目标按架构隔离」「非法目标拒绝」「SDK 缓存写绝对路径」「末尾无换行时追加不并进上一行」「Host 候选已剥注释」「strip/upx 失败即失败」这几条——这些行为改错了单看能不能编译完全发现不了。
- `scripts/linux_install.sh`（systemd 一键安装）的纯函数与安装行为受 `scripts/test_linux_install.sh` 约束：改动后必须跑一次（`sh scripts/test_linux_install.sh`，离线、不碰 `/`）。它用假 `curl`/`uname`/`od` 加桩二进制在 `--root` 沙箱里跑真实脚本，锁住「配置与二进制先校验后替换」「mmdb 走 sha256 且按实例实际引用的库判必需性」「`listen` 端口对齐 `common.sh` 的 `XTP_TPROXY_PORT`」「`fwmark` 不撞 `XTP_FWMARK` 且等于 `XTP_BYPASS_MARK`」「已存在的 `/usr/libexec/xtp-rs/*.sh` 不覆盖」「`modules-load.d` 与单元按 contrib 原件落地」「`mv -f 文件 目录` 被拒」这几条——它们改错了单看能不能装完完全发现不了，症状是「服务 active、规则也在、就是不通」。contrib 文件由假 `curl` 从本仓库 `contrib/` 读真件，所以脚本对 `common.sh` 常量名、单元路径的假设也会被一起验证。
- `contrib/usr/libexec/xtp-rs/stats_reporter.sh` 的纯函数受 `contrib/tests/stats-reporter-test.sh` 约束：改动后必须跑一次。该脚本不自己解析 JSON —— API 响应交给 `jq` 或 OpenWrt 的 `jsonfilter`，两者语义差异（`-e` 前缀、`-t` 打印类型、缺失/null 的返回码）已由 `json_get` / `json_has_outbounds` 两个包装函数吸收，新增取数逻辑必须走这两个函数，别在不同分支里各写一套。单测在装了 jq 的本机和只有 jsonfilter 的 OpenWrt 上都要跑（`STATS_REPORTER_TEST=1` 时脚本只定义函数、不启动服务）。

## Git 规范

- 提交前必须运行 `cargo fmt` 格式化代码。
- 禁止使用 `git commit -A`，必须明确 `git add` 每个文件。
- 禁止使用 `git rebase -i`（交互式 rebase），因为无法在自动化环境中交互。

## 配置参考

完整配置模板：`contrib/etc/xtp-rs/config.toml`。配置结构体定义：`src/cli.rs`（`Config`）。
