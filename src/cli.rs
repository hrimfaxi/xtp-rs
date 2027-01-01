use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use tracing::warn;

use crate::upstream::{DEFAULT_STRATEGY_KEY, Upstream, UpstreamSet, UpstreamStrategy};
use crate::util::{canonical_domain, parse_ip_net_list, parse_ip_or_cidr};

#[derive(Parser)]
#[command(
    name = "xtp-rs",
    version,
    about = "tproxy / port forward -> SOCKS5, with IP country-based direct switch"
)]
pub struct Cli {
    /// 配置文件路径
    #[arg(short = 'c', long, default_value = "config.toml")]
    pub config: String,

    /// 检查配置文件并打印生效配置（类似 sshd -T），然后退出
    #[arg(short = 'T', long = "check")]
    pub check: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PortForwardProto {
    /// 转发 TCP
    Tcp,
    /// 转发 UDP
    Udp,
    /// 同时转发 TCP 和 UDP
    Both,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct PortForward {
    /// 规则名称，仅用于日志输出。
    pub name: Option<String>,

    /// 本地监听地址。
    ///
    /// 示例：`"0.0.0.0:5353"`、`"[::]:5353"`。
    pub bind: String,

    /// 远端目标地址。
    ///
    /// 当前实现要求为可直接解析的 `SocketAddr`，
    /// 即 `IP:PORT` 形式，而不是域名。
    pub remote: String,

    /// 转发协议类型：`tcp` / `udp` / `both`。
    pub network: PortForwardProto,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpstreamConfig {
    pub id: String,
    #[serde(default)]
    /// 展示用别名（如服务器名称），仅影响日志与分数表，不参与选路和去重。
    /// 空白字符串等同于未设置。
    pub alias: Option<String>,
    pub addr: SocketAddr,
    #[serde(default)]
    /// 所属分组，未设置则自动属于 ["default"]
    pub groups: Option<Vec<String>>,
    #[serde(default = "default_gain")]
    /// 乘数因子，用于放大或缩小该 upstream 的动态分数。
    /// 必须 > 0.0，否则配置加载失败。
    pub gain: f64,
    #[serde(default = "default_ipv6_capable")]
    /// 该 upstream 所在服务器是否有 IPv6 出口。
    ///
    /// 只影响**目标是不带域名的 IPv6 字面量**的连接：这种连接只能按地址交给上游，
    /// 没有 IPv6 出口的链路必然失败。目标带域名时不做这个过滤——由 upstream 自己
    /// 解析，本开关不参与判断，但这也不保证 IPv4 回退。
    ///
    /// 读不出 SNI 的连接（ECH、非 TLS 协议、嗅探超时）拿不到域名，正好会走到上面
    /// 那条路径；拒绝时连接以错误结束，日志里带出组名与目标地址。
    ///
    /// 这是声明而非探测：误填 `true` 只是继续白等一个隧道 RTT；误填 `false` 会把
    /// 本来能通的 IPv6 字面量目标拒掉，比不写这个开关更严。
    pub ipv6_capable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    #[default]
    Smart,
    Global,
    Bypass,
}

impl ProxyMode {
    pub const fn next(self) -> Self {
        match self {
            ProxyMode::Smart => ProxyMode::Global,
            ProxyMode::Global => ProxyMode::Bypass,
            ProxyMode::Bypass => ProxyMode::Smart,
        }
    }

    pub const fn as_u8(self) -> u8 {
        match self {
            ProxyMode::Smart => 0,
            ProxyMode::Global => 1,
            ProxyMode::Bypass => 2,
        }
    }

    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => ProxyMode::Global,
            2 => ProxyMode::Bypass,
            _ => ProxyMode::Smart,
        }
    }
}

impl std::fmt::Display for ProxyMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ProxyMode::Smart => "smart",
            ProxyMode::Global => "global",
            ProxyMode::Bypass => "bypass",
        })
    }
}

/// QUIC SNI 嗅探档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum QuicSniffMode {
    /// 不嗅探 QUIC SNI。
    #[default]
    None,
    /// 只对每个流（同一 dst ip）的首个数据包尝试提取 SNI；
    /// 首包不足或失败即放弃，不再对后续包重试，牺牲少量识别率换取无额外延迟。
    BestEffort,
    /// 使用 pending 缓存，仿效 xray-core full 模式：在 ~quic_sniff_pending_timeout_ms
    /// （默认 200ms）预算窗口内累积多个 QUIC Initial 包，凑够能提取出 SNI 才放行；
    /// 以最多约一个 pending 窗口的时延为代价换取更高识别率。
    Full,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Config {
    #[serde(default = "default_listen")]
    /// 监听地址。
    ///
    /// 用于 TPROXY TCP/UDP 的监听端口，例如 `"[::]:10810"`。
    /// 若为 IPv6 unspecified（如 `[::]:10810`），通常会同时创建 IPv4 / IPv6 监听。
    pub listen: String,

    #[serde(default = "default_udp")]
    /// 是否启用 UDP 功能。
    ///
    /// - `true`：创建 TPROXY UDP socket，并启用 UDP 转发/代理相关逻辑
    /// - `false`：仅启用 TCP
    pub udp: bool,

    #[serde(default)]
    /// 入站代理监听地址（可选），例如 `"0.0.0.0:1080"`。
    ///
    /// 设置后在该地址上开一个入站代理端口：客户端 CONNECT 的目标走与 tproxy
    /// 完全相同的分流与上游选择逻辑（smart/global/bypass、客户端分组路由、
    /// 动态评分、故障切换）。不设置则不启用。
    ///
    /// 端口按首字节自动识别协议（mixed）：`0x05` 按 SOCKS5 处理，其余按 HTTP
    /// 代理处理（`CONNECT` 隧道 + 明文 `http://` 绝对 URI 转发）。`https://`
    /// 必须走 `CONNECT`。
    ///
    /// 明文转发只做 `GET` / `HEAD`：其他方法回 405，带 `Content-Length` 或
    /// `Transfer-Encoding` 的请求回 400，一条连接只处理一条请求。HTTPS 下的任何
    /// 方法都走 `CONNECT`，不受这些限制影响。
    ///
    /// 环回/未指定地址的目标一律拒绝（含 `::ffff:127.0.0.1`、带 zone id 的字面量）。
    /// 但这条检查只覆盖**本机已知的 IP**：命中代理规则的域名会原样交给上游解析，
    /// 上游把它解析成自己的环回地址时本机看不到、也拦不住 —— 需要隔离上游侧的
    /// 环回服务，必须由上游自己限制最终拨号地址。
    ///
    /// 默认无认证；要限制谁能用，配 `socks5_in_user` + `socks5_in_password`
    /// （SOCKS5 走 RFC 1929，HTTP 走 `Proxy-Authorization: Basic`）。
    /// 无论是否认证，来源限制都建议交给防火墙。
    ///
    /// SOCKS5 侧仅支持 TCP CONNECT，`UDP ASSOCIATE` 会收到 reply `0x07`。
    /// 编译时关掉 `http-in` feature 则该端口只认 SOCKS5。
    pub socks5_listen: Option<String>,

    #[serde(default)]
    /// SOCKS5 入站用户名。
    ///
    /// 与 `socks5_in_password` 同时配置时才要求客户端做用户名/密码认证（RFC 1929）。
    ///
    /// 注意方向：这是**客户端连我们**的凭据；`socks5_user` / `socks5_password`
    /// 是**我们连上游**的凭据，两者互不影响。
    pub socks5_in_user: Option<String>,

    #[serde(default)]
    /// SOCKS5 入站密码，需与 `socks5_in_user` 同时配置。
    pub socks5_in_password: Option<String>,

    #[serde(default)]
    /// SOCKS5 用户名。
    ///
    /// 仅当同时配置了 `socks5_password` 时才会启用用户名/密码认证。
    pub socks5_user: Option<String>,

    #[serde(default)]
    /// SOCKS5 密码。
    ///
    /// 仅当同时配置了 `socks5_user` 时才会启用用户名/密码认证。
    pub socks5_password: Option<String>,

    #[serde(default = "default_fwmark")]
    /// 直连 / SOCKS5 出站 socket 使用的 fwmark。
    ///
    /// 用于配合策略路由、TPROXY 回包等网络规则。
    /// `0` 表示不设置 `SO_MARK`（需要 `CAP_NET_ADMIN`；容器或纯测试环境可置 0）。
    pub fwmark: u32,

    /// MaxMind GeoIP2 Country MMDB 文件路径。
    ///
    /// - `None` 或空字符串：禁用国家判定
    /// - 非空：启动时加载 MMDB，用于 `direct_countries` 判断
    pub mmdb_path: Option<String>,

    #[serde(default = "default_udp_session_timeout_secs")]
    /// UDP 会话空闲超时时间，单位秒。
    ///
    /// 按双向活动判定：客户端发包和上游回包都会续期。超时后由 GC loop 清理：
    /// - UDP 会话状态
    /// - 用于伪造源地址回包的 fake UDP socket
    ///
    /// 对 direct 出站这是唯一的生命周期机制（无回包看门狗）。
    pub udp_session_timeout_secs: u64,

    #[serde(default = "default_connect_timeout_secs")]
    /// 上游连接超时时间，单位秒。
    ///
    /// 用于 TCP direct/SOCKS5 连接和 UDP SOCKS5 ASSOCIATE 的超时。
    pub connect_timeout_secs: u64,

    #[serde(default = "default_splice")]
    /// TCP 转发时是否优先使用 splice/zero-copy。
    ///
    /// - `true`：优先调用 `tokio_splice::zero_copy_bidirectional`
    /// - `false`：回退到 `tokio::io::copy_bidirectional`
    ///
    /// 注意：`splice = true` 时**半关闭静默超时不生效**。zero-copy 走内核 fd 搬运，
    /// 数据不经过 `poll_read`/`poll_write`，`relay::Tracked` 观测不到字节流动，
    /// 因此该路径跳过超时并在启动时 WARN 一次。见 `half_close_timeout`。
    pub splice: bool,

    #[serde(default = "default_tcp_nodelay")]
    /// 是否对所有 TCP socket 设 `TCP_NODELAY`（关闭 Nagle），默认 `true`。
    ///
    /// 覆盖两处：入站 accept 出来的连接（回程方向，上游 -> 客户端），
    /// 以及出站连接（去程方向，直连 / SOCKS5 握手与随后的转发）。
    ///
    /// 设为 `false` 时保持内核默认（Nagle 开启），用于回退对比。
    ///
    /// - `true`：中继只搬运数据、不产生数据，origin 自己的 Nagle 已经合并过一次，
    ///   中继再合并没有收益，只会把 sub-MSS 的连续小写压到对端 delayed-ACK
    ///   （Linux 最长 40ms）才发出。
    /// - `false`：恢复改造前行为。写满 MSS 时两者报文完全一致，所以大流量不受影响，
    ///   差异只体现在交互式/流式的连续小写（HTTP/2 帧、SSE、WebSocket、SSH 等）。
    pub tcp_nodelay: bool,

    #[serde(default = "default_half_close_timeout")]
    /// TCP relay 半关闭静默超时，单位秒。`0` 表示禁用（保持改造前行为）。
    ///
    /// 语义：仅当**一方已半关闭**（`copy_bidirectional` 在某个方向读到 EOF 后
    /// 关闭对向写半边），且此后双向静默超过该时长时，才主动回收会话并发 RST。
    ///
    /// - 双方都未半关闭的正常空闲长连接**永不**被杀，该项对它们无影响；
    /// - 半关闭后只要转发层仍在推进（relay 成功读出或写入字节）就重新计时。
    ///   计时依据是 **relay 自身的转发进展**，不是“内核接收缓冲里还有数据”：
    ///   若某一端停止读取造成反压、转发无法推进，静默超过该时长仍会被回收。
    /// - 默认 600：与 shadowquic 对齐。窗口给足是为了让“慢但对端仍活着”的
    ///   半关闭会话不被误杀；真正的泄漏只要求最终被回收，不要求回收得多快。
    ///
    /// 生效前提：`splice = false`。`splice = true` 时该配置被忽略。
    pub half_close_timeout: u64,

    #[serde(default = "default_sniff_tls_sni")]
    /// 是否对“非直连 TCP 连接”启用 TLS ClientHello SNI sniff。
    ///
    /// 若 sniff 成功，则当该连接走 SOCKS5 时，可按域名发起 CONNECT，
    /// 而不是按原始目标 IP 发起 CONNECT。
    ///
    /// 仅对 TCP 生效；对 UDP/QUIC/HTTP3 不生效。
    pub sniff_tls_sni: bool,

    #[serde(default = "default_sniff_http_host")]
    /// 是否对“非直连 TCP 连接”启用 HTTP/1.x Host 头 sniff。
    ///
    /// 通常在 TLS SNI sniff 未命中时，作为补充手段尝试从 HTTP 请求头中提取域名。
    ///
    /// 仅对明文 HTTP/1.0 / HTTP/1.1 生效；
    /// 不适用于 HTTPS、HTTP/2 帧层、HTTP/3/QUIC。
    pub sniff_http_host: bool,

    #[serde(default)]
    /// QUIC/UDP SNI 嗅探档位：none / besteffort / full。
    ///
    /// - none：不做 QUIC sniff。
    /// - besteffort：只对每个流（同一目的 IP）的首包尝试提取 SNI，失败即放弃，
    ///   不阻塞不重试。
    /// - full：仿效 xray-core 的 QUIC sniffer（带 ~200ms 重组预算、可跨多包拼接
    ///   SNI）——用 pending 缓存，凑够能提取 SNI 的多个包才放行，牺牲时延换取识别率。
    ///
    /// 默认 none。仅被动解析 QUIC Initial，不参与握手。
    pub quic_sniff_mode: QuicSniffMode,

    #[serde(default = "default_quic_sniff_pending_timeout_ms")]
    /// full 模式下，pending 等待凑齐 QUIC SNI 的最大时长（毫秒），默认 200。
    ///
    /// 对应 xray-core 的 `cacheDeadline`（~200ms）预算：在该窗口内持续累积
    /// 多个 QUIC Initial 包以拼接出完整的 ClientHello SNI；超过窗口仍未凑出
    /// 则放弃 pending，按原始 IP 转发。窗口内随时凑齐即立即转发，不额外等待。
    /// 设为 0 时 pending 创建即失效，行为退化为近似 besteffort。
    pub quic_sniff_pending_timeout_ms: u64,

    #[serde(default = "default_udp_sniff_max_total_bytes")]
    /// 全局 pending 缓存字节预算（字节），默认 8 MiB。
    ///
    /// 条数上限 4096 × 每会话 64KB 理论可达 256MB；此预算把常驻缓存限制在
    /// 配置值附近（并发首包最多超出 worker 数 × 单包上限），防止局域网大 UDP
    /// 包把低内存路由器撑爆。超预算时按 deadline 批量淘汰最老 pending 到 75%
    /// 水位（与条数溢出同一策略，不 flush）。
    /// 下限 64 KiB（单会话缓存上限），防止配成过小导致嗅探完全不可用。
    pub udp_sniff_max_total_bytes: usize,

    #[serde(
        default = "default_socks5_udp_reply_watchdog_secs",
        alias = "udp_session_idle_timeout_secs"
    )]
    /// SOCKS5 UDP relay 回包静默看门狗：session 建立后，如果在此时间内没收到
    /// 任何回包，主动取消 session，让客户端下一个包触发重建（重新 ASSOCIATE），
    /// 用于检测失效的僵尸 relay session。
    ///
    /// 仅对 SOCKS5 出站生效；direct 出站不挂此看门狗，生命周期由
    /// `udp_session_timeout_secs` 的双向空闲 GC 管理。
    ///
    /// 取值必须大于最大健康回包间隔：QUIC PING / WireGuard keepalive 的常见
    /// 约定落在 15~30s，因此默认 31（30s 约定 + 余量）。调小会周期性误杀
    /// 稀疏 keepalive 流（每 churn 重做一次 UDP ASSOCIATE），调大则 relay
    /// 失效后自愈变慢。
    /// 设为 0 则禁用此超时。注意：客户端持续发包会刷新 udp_session_timeout_secs
    /// 的 last_seen，单向活跃的僵尸 relay session 只有此看门狗能清理，不建议禁用。
    ///
    /// 旧名 `udp_session_idle_timeout_secs` 保留为兼容 alias，建议迁移到新名。
    pub socks5_udp_reply_watchdog_secs: u64,

    #[serde(default = "default_tcp_peek_buffer_size")]
    /// TCP 首包 sniff 使用的全局 peek 缓冲区上限。
    ///
    /// 这个值是整个 TCP sniff 的“全局硬上限”：
    /// - 限制一次 peek 最多读取的字节数
    /// - 同时约束 TLS / HTTP sniff 的实际最大探测长度
    ///
    /// 因此即使 `tls_sniff_max_len` 或 `http_sniff_max_len` 配得更大，
    /// 实际仍不会超过 `tcp_peek_buffer_size`。
    ///
    /// 可理解为：
    /// - TLS 实际最大探测长度 = `min(tls_sniff_max_len, tcp_peek_buffer_size)`
    /// - HTTP 实际最大探测长度 = `min(http_sniff_max_len, tcp_peek_buffer_size)`
    pub tcp_peek_buffer_size: usize,

    #[serde(default = "default_tls_sniff_peek_len")]
    /// TLS sniff 的首次 peek 目标长度。
    ///
    /// 初次仅尝试读取这么多前缀数据；若不足以解析完整 ClientHello，
    /// 会在后续重试中逐步扩大。
    ///
    /// 该值通常应小于等于 `tls_sniff_max_len`。
    pub tls_sniff_peek_len: usize,

    #[serde(default = "default_tls_sniff_max_len")]
    /// TLS sniff 的协议级最大探测长度。
    ///
    /// 用于限制为解析 TLS ClientHello SNI 最多愿意探测多少字节。
    /// 这不是最终绝对上限；最终仍受 `tcp_peek_buffer_size` 约束。
    ///
    /// 实际生效值可理解为：
    /// `min(tls_sniff_max_len, tcp_peek_buffer_size)`
    ///
    /// 如果该值小于 `tcp_peek_buffer_size`，TLS sniff 会更早停止。
    pub tls_sniff_max_len: usize,

    #[serde(default = "default_tls_sniff_max_retries")]
    /// TLS sniff 在“前缀不足”时允许的最大重试次数。
    ///
    /// 每次重试通常会：
    /// - 扩大 peek 长度
    /// - 等待更多首包数据到达
    ///
    /// 重试次数越大，对分片 ClientHello 越宽容，但也会增加等待成本。
    pub tls_sniff_max_retries: usize,

    #[serde(default = "default_tls_sniff_wait_more_ms")]
    /// TLS sniff 每轮等待更多 peek 数据增长的最长时间，单位毫秒。
    ///
    /// 若在这段时间内没有拿到更多前缀数据，则停止 TLS sniff。
    pub tls_sniff_wait_more_ms: u64,

    #[serde(default = "default_tls_sniff_timeout_ms")]
    /// 单次 TLS sniff 的总超时时间，单位毫秒。
    ///
    /// 达到该超时后，无论是否还有潜在重试机会，都会放弃 TLS sniff。
    pub tls_sniff_timeout_ms: u64,

    #[serde(default = "default_http_sniff_peek_len")]
    /// HTTP sniff 的首次 peek 目标长度。
    ///
    /// 初次尝试读取请求行和部分请求头；若不足以拿到完整 HTTP 头，
    /// 会在后续重试中逐步扩大。
    ///
    /// 该值通常应小于等于 `http_sniff_max_len`。
    pub http_sniff_peek_len: usize,

    #[serde(default = "default_http_sniff_max_len")]
    /// HTTP sniff 的协议级最大探测长度。
    ///
    /// 用于限制为解析 HTTP/1.x Host 头最多愿意探测多少字节。
    /// 这不是最终绝对上限；最终仍受 `tcp_peek_buffer_size` 约束。
    ///
    /// 实际生效值可理解为：
    /// `min(http_sniff_max_len, tcp_peek_buffer_size)`
    ///
    /// 如果请求头在该长度内仍未完整结束（例如尚未读到 `\r\n\r\n`），
    /// 则放弃 HTTP sniff。
    pub http_sniff_max_len: usize,

    #[serde(default = "default_http_sniff_max_retries")]
    /// HTTP sniff 在“前缀不足”时允许的最大重试次数。
    ///
    /// 适用于 HTTP 请求行 / 请求头被拆包、第一次 peek 读不全的情况。
    pub http_sniff_max_retries: usize,

    #[serde(default = "default_http_sniff_wait_more_ms")]
    /// HTTP sniff 每轮等待更多 peek 数据增长的最长时间，单位毫秒。
    ///
    /// 若在这段时间内没有拿到更多请求头数据，则停止 HTTP sniff。
    pub http_sniff_wait_more_ms: u64,

    #[serde(default = "default_http_sniff_timeout_ms")]
    /// 单次 HTTP sniff 的总超时时间，单位毫秒。
    ///
    /// 达到该超时后，无论是否还有潜在重试机会，都会放弃 HTTP sniff。
    pub http_sniff_timeout_ms: u64,

    /// 日志级别。
    ///
    /// 若未配置，则优先尝试读取环境变量；再回退到默认 `info`。
    /// 常见值如：`"error"`、`"warn"`、`"info"`、`"debug"`、`"trace"`。
    pub log_level: Option<String>,

    #[serde(default = "default_direct_countries")]
    /// 需要直连的国家/地区代码列表。
    ///
    /// 仅在配置了 `mmdb_path` 时生效。
    /// 使用 ISO 3166-1 alpha-2 代码，例如：`["CN"]`。
    pub direct_countries: Vec<String>,

    #[serde(default)]
    /// 强制直连的域名列表（优先级高于 geosite，但低于 force_socks5_domains）。
    ///
    /// 支持两种格式：
    /// - `.example.com`：后缀匹配，匹配 example.com 及其所有子域名
    /// - `example.com`：精确匹配，仅匹配 example.com
    ///
    /// 典型用途：排除特定域名使其不走代理，即使它们在 proxy_geosite_tags 命中的分类中。
    pub force_direct_domains: Vec<String>,

    #[serde(default)]
    /// 强制走 SOCKS5 的域名列表（域名规则中优先级最高，高于 geosite 和 force_direct_domains）。
    ///
    /// 格式同 `force_direct_domains`。
    pub force_socks5_domains: Vec<String>,

    #[serde(default)]
    /// 强制直连的 IP / CIDR 列表。
    ///
    /// 优先级低于 `force_socks5_ips`，高于 MMDB 国家判定。
    /// 支持：
    /// - 单个 IP，例如 `1.2.3.4`
    /// - CIDR，例如 `10.0.0.0/8`
    pub force_direct_ips: Vec<String>,

    #[serde(default)]
    /// 强制走 SOCKS5 的 IP / CIDR 列表。
    ///
    /// 这是最高优先级规则：
    /// 一旦命中，即使该 IP 同时也匹配 `force_direct_ips` 或 `direct_countries`，
    /// 仍然强制走 SOCKS5。
    pub force_socks5_ips: Vec<String>,

    #[serde(default)]
    /// 额外的强制直连 IP / CIDR 文件路径。
    ///
    /// 文件按行读取；每行一个 IP 或 CIDR。
    /// 读取后会追加到 `force_direct_ips`。
    pub force_direct_ips_file: Option<String>,

    #[serde(default)]
    /// 额外的强制 SOCKS5 IP / CIDR 文件路径。
    ///
    /// 文件按行读取；每行一个 IP 或 CIDR。
    /// 读取后会追加到 `force_socks5_ips`。
    pub force_socks5_ips_file: Option<String>,

    #[serde(default)]
    /// 端口转发规则列表。
    ///
    /// 这些规则独立于 TPROXY 监听：
    /// - TCP port-forward 始终通过 SOCKS5 转发到 `remote`
    /// - UDP port-forward 也会强制通过 SOCKS5 UDP ASSOCIATE 转发到 `remote`
    pub port_forward: Vec<PortForward>,

    #[serde(default = "default_direct_local_ip")]
    /// 是否将本地/回环/链路本地 IP 强制视为直连。
    ///
    /// - `true`（默认）：loopback、link-local、unspecified 等本地 IP 直接出站
    /// - `false`：本地 IP 也参与后续路由判定（MMDB / force_direct / force_socks5）
    pub direct_local_ip: bool,

    // 新字段：多 upstream
    pub upstream: Vec<UpstreamConfig>,

    #[serde(default = "default_upstream_switch_tolerance")]
    /// upstream 粘性切换容忍度，单位：分。
    ///
    /// - `0`（默认）：不启用粘性，每次 pick 都重新做平方加权随机
    /// - `>0`：仅当新 upstream 分数比当前高超过此值时才允许切换
    ///   例如 `100` 表示差距必须 >100 分才切，避免连接在 upstream 间乱跳
    pub upstream_switch_tolerance: u32,

    #[serde(default)]
    /// 组内选路策略表：键为分组名，值为该组使用的策略，可选值：
    ///
    /// - `weighted`（默认，即不写任何配置时的行为）：粘性容忍度 + 平方加权随机
    /// - `best`：只取有效分最高的链路，同分随机打破（保留探索与粘性）
    /// - `random`：组内均匀随机，忽略分数
    /// - `rr`：组内严格轮询
    /// - `lru`：选最久未被选中的链路
    /// - `least_conn`：选当前活跃连接数最少的链路
    ///
    /// 保留键 `default` 兼作**全局默认策略**（同时也是 `default` 分组自身的策略），
    /// 表中未列出的分组都回落到它；整张表不写则全部使用 `weighted`。
    ///
    /// ```toml
    /// [upstream_group_strategy]
    /// default = "least_conn"
    /// office = "rr"
    /// ```
    ///
    /// 任何策略都会在"还有别的候选"时跳过刚被 `penalize` 的链路：业务建连失败冷却
    /// 60 秒；健康检查判死的链路没有 TTL，一直避让到探测成功。
    pub upstream_group_strategy: HashMap<String, UpstreamStrategy>,

    #[serde(default = "default_health_check_interval_secs")]
    /// 主动健康检查间隔，单位秒。
    ///
    /// - `0`（默认）：禁用主动探活，完全依赖 TCP_INFO 聚合和 shadowquic 探针
    /// - `>0`：定期通过 SOCKS5 对 `health_check_host` 发起 HTTP HEAD 探测
    pub health_check_interval_secs: u64,

    #[serde(default = "default_health_check_timeout_secs")]
    /// 单次健康检查超时时间，单位秒。
    pub health_check_timeout_secs: u64,

    #[serde(default = "default_health_check_fail_threshold")]
    /// 连续失败多少次后才判定 upstream 死亡并 penalize。
    pub health_check_fail_threshold: u32,

    #[serde(default = "default_health_check_host", alias = "health_check_url")]
    /// 健康检查的目标主机名（裸主机名，不含 scheme/path/port）。
    ///
    /// 探测时作为 SOCKS5 Domain 与 HTTP `Host` 头，端口固定 80、路径固定 `/`。
    /// 旧名 `health_check_url` 仍可通过 alias 读入。
    pub health_check_host: String,

    /// QUIC 探针在最终选路分数中的权重百分比（0-100）。
    /// 越高越依赖 RTT/丢包率/MTU 探针，越低越依赖实际 TCP 吞吐。
    /// 默认 40（即 TCP:QUIC = 6:4），见 [`default_quic_weight`]。
    #[serde(default = "default_quic_weight")]
    pub quic_weight: u32,

    #[serde(default = "default_quic_stale_secs")]
    /// QUIC 探针分数过期阈值，单位秒。
    ///
    /// 超过此时间未更新的 QUIC 探针分数视为断流，评分线性衰减到最低分。
    /// 默认 180 秒。允许范围 10..=3600。
    pub quic_stale_secs: u64,

    #[serde(default = "default_enable_relative_scoring")]
    /// 是否启用跨链路相对归一化评分。
    ///
    /// - `false`（默认）：使用原有绝对分段评分（calc_throughput_score / calc_quic_score）
    /// - `true`：相对归一化评分 + 冷启动探针种子，自动适配光纤/4G/卫星等不同网络
    ///
    /// 相对模式保留 TCP_INFO 实测吞吐为主信号，仅把评分口径从"绝对阈值分段"
    /// 改为"跨链路相对归一化"，并新增 `run_relative_score_task` 统一写入分数。
    pub enable_relative_scoring: bool,

    #[serde(default = "default_relative_rescore_interval_secs")]
    /// 相对归一化评分任务间隔，单位秒。默认 2。
    pub relative_rescore_interval_secs: u64,

    /// 上游分数打印间隔，单位秒。
    ///
    /// 仅在 info 及以上日志级别启用时生效。
    /// 默认 0（禁用）。
    ///
    /// 旧名 `upstream_score_debug_interval_secs` 作为 serde alias 继续可用。
    #[serde(
        default = "default_upstream_score_printer_interval_secs",
        alias = "upstream_score_debug_interval_secs"
    )]
    pub upstream_score_printer_interval_secs: u64,

    /// 上游选中统计窗口，单位秒。
    ///
    /// 记录滑动窗口内每个 upstream 被选中的次数，每 60 秒打印一次 INFO 日志。
    /// 默认 0（禁用）。需要排障时显式设为 1800 等值开启。
    /// 最大值 604800（7 天），超出会在启动时校验报错。
    #[serde(default = "default_pick_stats_window_secs")]
    pub pick_stats_window_secs: u32,

    #[serde(default)]
    /// 代理模式：smart / global / bypass。
    /// 运行时可通过 `SIGUSR1` 临时切换，`SIGHUP` 重载后恢复为此值。
    /// - smart: 智能分流（默认）
    /// - global: 自动路由统一走代理
    /// - bypass: 自动路由统一直连（调试用）
    pub proxy_mode: ProxyMode,

    #[serde(default)]
    /// geosite.dat 文件路径，为空则不启用 geosite 分流
    pub geosite_path: Option<String>,

    #[serde(default)]
    /// 走代理的 geosite 分类，例如 ["gfw", "twitter", "google", "geolocation=!cn" ]
    pub proxy_geosite_tags: Vec<String>,

    #[serde(default)]
    /// 走直连的 geosite 分类，例如 ["geolocation-cn", "private" ]
    pub direct_geosite_tags: Vec<String>,

    #[serde(default)]
    /// 客户端源 IP → 默认 upstream 分组
    pub client_routes: HashMap<String, String>,

    #[serde(default)]
    /// 客户端源 IP → {域名模式 → upstream 分组}
    /// 客户端前缀从长到短逐表查找，更具体的网段只覆盖它显式列出的域名，
    /// 未列出的域名回退到更宽网段的表（如 /32 未命中回退 /24）。
    pub client_domain_routes: HashMap<String, HashMap<String, String>>,

    #[serde(default)]
    /// 客户端源 IP → {目的 IP/CIDR → upstream 分组}
    /// 优先级最高（高于 client_domain_routes / client_routes）。
    /// 与 client_domain_routes 一样，客户端前缀从长到短逐表查找：
    /// 更具体的网段只覆盖它显式列出的目的网段，
    /// 未列出的目的 IP 回退到更宽网段的表（如 /32 未命中回退 /24）。
    pub client_dst_ip_routes: HashMap<String, HashMap<String, String>>,

    #[serde(default = "default_route_cache_ttl_secs")]
    /// 路由结果缓存 TTL，单位秒。
    ///
    /// 缓存 `should_direct` 判定结果和 upstream 选择结果。
    /// - `0`：禁用缓存（每次路由决策都完整计算）
    /// - `>0`：相同 key 的结果在 TTL 内直接复用
    ///   默认 5 秒。
    pub route_cache_ttl_secs: u64,

    #[serde(default = "default_route_cache_max")]
    /// 路由结果缓存最大条目数。
    ///
    /// direct cache 和 upstream cache 各自独立计数。到达上限且清掉过期条目后
    /// 仍满，就停止写入新条目（命中率下降，但内存不会继续增长）。
    ///
    /// 并发插入时可能短暂超出若干条（判定与写入不是同一个原子操作），超出后
    /// 保持到过期，只是不再增长。`0` 表示不缓存。默认 4096。
    pub route_cache_max: usize,

    #[serde(default = "default_stats_socket_mode")]
    /// 上游质量上报 Unix socket（`stats_socket_path`）的文件权限（八进制）。
    ///
    /// 默认 `0o666`：兼容 OpenWrt `ujail`（`nobody` 运行）及不同用户下的上报进程，
    /// 同时去掉对 socket 无意义的执行位 `+x`。多用户 Linux 主机可按需在配置中用
    /// TOML 八进制字面量收紧（如 `stats_socket_mode = 0o660` 或 `0o600`）。
    /// 允许范围：`0o001..=0o777`（十进制误写如 `666`/`600` 会因超过 `0o777` 被拒绝）。
    pub stats_socket_mode: u32,

    #[serde(default = "default_stats_socket_path")]
    /// 上游质量上报 Unix 数据报 socket 的路径。
    ///
    /// 默认 `/run/xtp-rs/report.sock`。放在 `/run` 而不是 `/tmp` 的原因：systemd
    /// 单元开着 `PrivateTmp=yes`，服务的 `/tmp` 与宿主隔离，独立运行的上报进程
    /// 根本看不到这个 socket；`/run` 不受 `PrivateTmp` 影响。
    ///
    /// 改这个值要满足三个条件，否则上报会静默失效或被本地进程干扰：
    /// 1. 上报进程与 xtp-rs 必须看到**同一个**路径（systemd 的 `PrivateTmp`、
    ///    容器挂载、ujail 都会让"同一个字符串"指向不同文件）；
    /// 2. 父目录必须在 xtp-rs 启动前存在，且对运行用户可写。目录不会自动创建：
    ///    systemd 侧靠 `RuntimeDirectory=`，OpenWrt 侧靠 init 脚本；
    /// 3. 父目录不能被非信任用户改动。放在 `/tmp` 这类共享可写目录里，别的本地
    ///    进程可以把 socket 解链接掉或抢先占位——监听进程还活着，但原路径已经
    ///    发不进去。上报进程只需要目录的 `x` 权限和 socket 的 `w` 权限，
    ///    不需要目录写权限，所以用专用目录不牺牲任何能力。
    ///
    /// 绑不上时只打 error 日志并放弃监听，不影响代理主流程，重启才会重试。
    pub stats_socket_path: String,
}

pub fn default_listen() -> String {
    "[::]:10810".to_string()
}

pub fn default_udp() -> bool {
    true
}

pub fn default_direct_countries() -> Vec<String> {
    vec!["CN".to_string()]
}

pub fn default_fwmark() -> u32 {
    2
}

pub fn default_udp_session_timeout_secs() -> u64 {
    120
}

pub fn default_connect_timeout_secs() -> u64 {
    20
}

pub fn default_splice() -> bool {
    false
}

/// 默认开启 `TCP_NODELAY`：见 `Config::tcp_nodelay`。
pub fn default_tcp_nodelay() -> bool {
    true
}

/// TCP relay 半关闭静默超时的默认值（秒）。
///
/// 600 秒，与 shadowquic 保持一致：半关闭后静默 600 秒的对端，与“永不关闭”
/// 已无法区分；而正常的请求/响应型长连接（HTTP keep-alive、数据库连接池等）
/// 在半关闭后既不会静默这么久，也不会一直不关读半边。取 `0` 可完全禁用。
pub fn default_half_close_timeout() -> u64 {
    600
}

pub fn default_sniff_tls_sni() -> bool {
    false
}

pub fn default_sniff_http_host() -> bool {
    false
}

pub fn default_socks5_udp_reply_watchdog_secs() -> u64 {
    31
}

pub fn default_quic_sniff_pending_timeout_ms() -> u64 {
    200
}

pub fn default_udp_sniff_max_total_bytes() -> usize {
    8 * 1024 * 1024
}

pub fn default_tcp_peek_buffer_size() -> usize {
    32 * 1024
}

pub fn default_tls_sniff_peek_len() -> usize {
    2048
}

pub fn default_tls_sniff_max_len() -> usize {
    32 * 1024
}

pub fn default_tls_sniff_max_retries() -> usize {
    5
}

pub fn default_tls_sniff_wait_more_ms() -> u64 {
    100
}

pub fn default_tls_sniff_timeout_ms() -> u64 {
    1000
}

pub fn default_http_sniff_peek_len() -> usize {
    512
}

pub fn default_http_sniff_max_len() -> usize {
    16 * 1024
}

pub fn default_http_sniff_max_retries() -> usize {
    5
}

pub fn default_http_sniff_wait_more_ms() -> u64 {
    100
}

pub fn default_http_sniff_timeout_ms() -> u64 {
    1000
}

pub fn default_direct_local_ip() -> bool {
    true
}

pub fn default_upstream_switch_tolerance() -> u32 {
    0
}

pub fn default_health_check_interval_secs() -> u64 {
    0
}

pub fn default_health_check_timeout_secs() -> u64 {
    5
}

pub fn default_health_check_fail_threshold() -> u32 {
    2
}

pub fn default_quic_weight() -> u32 {
    40
}

pub fn default_quic_stale_secs() -> u64 {
    180
}

pub fn default_enable_relative_scoring() -> bool {
    false
}

pub fn default_relative_rescore_interval_secs() -> u64 {
    2
}

pub fn default_upstream_score_printer_interval_secs() -> u64 {
    0
}

pub fn default_pick_stats_window_secs() -> u32 {
    0
}

pub fn default_health_check_host() -> String {
    "cp.cloudflare.com".to_string()
}

pub fn default_gain() -> f64 {
    1.0
}

/// 默认假定 upstream 有 IPv6 出口：老配置没有这个键，行为必须保持不变。
pub fn default_ipv6_capable() -> bool {
    true
}

pub fn default_route_cache_ttl_secs() -> u64 {
    5
}

pub fn default_route_cache_max() -> usize {
    4096
}

pub fn default_stats_socket_mode() -> u32 {
    0o666
}

pub fn default_stats_socket_path() -> String {
    "/run/xtp-rs/report.sock".to_string()
}

pub fn parse_listen_addr(listen: &str) -> Result<(IpAddr, u16)> {
    let addr: SocketAddr = listen
        .parse()
        .map_err(|e| anyhow!("invalid listen address '{listen}': {e}"))?;
    Ok((addr.ip(), addr.port()))
}

/// upstream 实际生效的分组。
///
/// 未配置、空数组、以及只含空白项时都回落到 `["default"]`。
/// 构造和校验必须共用这一处：否则 `groups = []` 会出现"validate 认为它属于
/// default、运行时却没有任何 group 引用它"的静默失效——链路永远选不中，
/// 分数表里却只表现为一排空组。
fn effective_groups(groups: Option<&[String]>) -> Vec<String> {
    let mut out: Vec<String> = groups
        .unwrap_or_default()
        .iter()
        .filter(|g| !g.trim().is_empty())
        .cloned()
        .collect();
    if out.is_empty() {
        out.push("default".to_string());
    }
    out
}

/// 展示用别名的归一化：控制字符（含换行、制表、ESC）替换为空格，连续空白折叠成
/// 单个空格，再去掉首尾空白；归一化后为空的等同于未设置。
///
/// 别名会原样进分数表的单行表格与 `upstream_alias` 日志字段，带换行的别名会把
/// 一行拆成两行、带 ESC 的别名会往终端里塞控制序列，所以在归一化时一并清掉。
fn effective_alias(alias: Option<&str>) -> Option<String> {
    let alias = alias?;
    let single_line: String = alias
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = single_line.split_whitespace().collect::<Vec<_>>().join(" ");
    (!collapsed.is_empty()).then_some(collapsed)
}

/// 检查一组 CIDR key 里有没有"掩码后相同"的重复项。
///
/// `client_routes` 等表的 key 是 operator 手写的 CIDR：`10.0.0.0/8` 与
/// `10.1.2.3/8` 是同一个网段，`192.168.1.10` 与 `192.168.1.10/32` 也是。
/// 路由表按前缀长度排序后相同前缀长度的命中顺序取决于 HashMap 的随机迭代
/// 顺序，所以同一份配置可能这次走 A 分组、下次重启走 B 分组。必须在启动时
/// 拒绝，而不是让它悄悄变成随机路由。
fn check_duplicate_cidr_keys<'a>(
    keys: impl Iterator<Item = &'a String>,
    section: &str,
) -> Result<()> {
    let mut seen: HashMap<IpNet, &'a str> = HashMap::new();
    for key in keys {
        let net = parse_ip_or_cidr(key)
            .with_context(|| format!("invalid IP/CIDR '{}' in {}", key, section))?
            .trunc();
        if let Some(prev) = seen.insert(net, key.as_str()) {
            bail!(
                "duplicate network in {}: '{}' and '{}' are the same prefix after masking; \
                 which one wins would depend on map iteration order, keep only one",
                section,
                prev,
                key
            );
        }
    }
    Ok(())
}

/// 检查 `client_domain_routes` 单个客户端内层域名键规范化后是否有重复。
///
/// exact 与后缀是两张独立表：`example.com` 与 `.example.com` 语义不同，不算重复。
/// 但大小写、首尾点等经 `canonical_domain` 归一后相同的键会静默互相覆盖，
/// 保留哪个取决于 HashMap 迭代顺序，必须在启动时拒绝。
fn check_duplicate_domain_keys<'a>(
    keys: impl Iterator<Item = &'a String>,
    section: &str,
) -> Result<()> {
    let mut seen_exact: HashMap<String, &'a str> = HashMap::new();
    let mut seen_suffix: HashMap<String, &'a str> = HashMap::new();
    for key in keys {
        let (seen, norm) = if let Some(stripped) = key.strip_prefix('.') {
            (&mut seen_suffix, canonical_domain(stripped))
        } else {
            (&mut seen_exact, canonical_domain(key))
        };
        if let Some(prev) = seen.insert(norm, key.as_str()) {
            bail!(
                "duplicate domain in {}: '{}' and '{}' are the same after normalization; \
                 which one wins would depend on map iteration order, keep only one",
                section,
                prev,
                key
            );
        }
    }
    Ok(())
}

/// SOCKS5 用户名/密码必须成对且非空；长度按 RFC 1929 的 ULEN/PLEN 以字节计。
/// 只配一半时 `socks5_*_credentials()` 会返回 None，静默退化成无认证。
fn validate_socks5_credential_pair(
    user_name: &str,
    pass_name: &str,
    user: &Option<String>,
    pass: &Option<String>,
) -> Result<()> {
    match (user, pass) {
        (Some(u), Some(p)) => {
            for (name, value) in [(user_name, u), (pass_name, p)] {
                if value.is_empty() || value.len() > 255 {
                    bail!(
                        "{name} must be 1..=255 bytes (RFC 1929), got {} bytes",
                        value.len()
                    );
                }
            }
        }
        (None, None) => {}
        _ => bail!("{user_name} and {pass_name} must be set together"),
    }
    Ok(())
}

/// 校验 upstream 列表非空且 id 非空、不重复（供 `validate` 与 `build_upstream_set` 共用）。
fn validate_upstream_ids(upstreams: &[UpstreamConfig]) -> Result<()> {
    if upstreams.is_empty() {
        bail!("upstream array must not be empty");
    }

    let mut ids = std::collections::HashSet::new();

    for u in upstreams {
        let trimmed = u.id.trim();
        if trimmed.is_empty() {
            bail!("upstream id must not be empty");
        }
        if !ids.insert(trimmed) {
            bail!("duplicate upstream id: {}", trimmed);
        }
    }

    Ok(())
}

fn is_ipv4_mapped_v6(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

fn port_forward_proto_overlaps(a: PortForwardProto, b: PortForwardProto) -> bool {
    matches!(
        (a, b),
        (PortForwardProto::Both, _)
            | (_, PortForwardProto::Both)
            | (PortForwardProto::Tcp, PortForwardProto::Tcp)
            | (PortForwardProto::Udp, PortForwardProto::Udp)
    )
}

fn port_forward_proto_name(proto: PortForwardProto) -> &'static str {
    match proto {
        PortForwardProto::Tcp => "tcp",
        PortForwardProto::Udp => "udp",
        PortForwardProto::Both => "both",
    }
}

/// 两个 port_forward 绑定在同一端口下是否必然争抢同一协议栈监听。
///
/// 只判同族内的相同地址或通配覆盖；跨族（IPv4 与 IPv6）依赖宿主
/// `net.ipv6.bindv6only` 默认值，交由实际 `bind()` 判定（与 tproxy 校验口径一致）。
fn port_forward_bind_conflict(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    match (a.ip(), b.ip()) {
        (IpAddr::V4(a4), IpAddr::V4(b4)) => a4 == b4 || a4.is_unspecified() || b4.is_unspecified(),
        (IpAddr::V6(a6), IpAddr::V6(b6)) => a6 == b6 || a6.is_unspecified() || b6.is_unspecified(),
        _ => false,
    }
}

/// 静态判断 tproxy 监听地址与 port_forward 绑定地址在同端口下是否必然重叠。
///
/// 不探测宿主 `net.ipv6.bindv6only`：只拦截不依赖内核双栈默认值的确定性冲突：
/// - 相同地址；
/// - tproxy 监听 `[::]`（总是同时绑定 `0.0.0.0` 与 `[::]`）与任意同端口转发；
/// - 同族通配地址覆盖具体地址（`0.0.0.0` 与 IPv4；port_forward `[::]` 与 IPv6）。
///
/// 依赖内核双栈默认值的组合（如 IPv4 TPROXY + 同端口 `[::]` 转发、转发侧 `::ffff:...`）
/// 交由实际 `bind()` 决定。
fn listen_and_bind_conflict(listen_ip: IpAddr, bind_ip: IpAddr) -> bool {
    if listen_ip == bind_ip {
        return true;
    }
    let tproxy_covers = match listen_ip {
        IpAddr::V6(v6) if v6.is_unspecified() => true,
        IpAddr::V4(v4) if v4.is_unspecified() => bind_ip.is_ipv4(),
        _ => false,
    };
    let pf_covers = match bind_ip {
        IpAddr::V6(v6) if v6.is_unspecified() => listen_ip.is_ipv6(),
        IpAddr::V4(v4) if v4.is_unspecified() => listen_ip.is_ipv4(),
        _ => false,
    };
    tproxy_covers || pf_covers
}

impl Config {
    pub fn build_upstream_set(&self) -> anyhow::Result<UpstreamSet> {
        validate_upstream_ids(&self.upstream)?;

        let items = self
            .upstream
            .iter()
            .map(|u| {
                let groups = effective_groups(u.groups.as_deref());
                let alias = effective_alias(u.alias.as_deref());
                Upstream::new_with_alias(
                    u.id.trim().to_string(),
                    alias,
                    u.addr,
                    groups,
                    u.gain,
                    u.ipv6_capable,
                )
            })
            .collect();

        UpstreamSet::new(
            items,
            self.upstream_switch_tolerance,
            self.quic_weight,
            self.quic_stale_secs,
            self.pick_stats_window_secs,
        )
        .map(|set| set.with_group_strategies(self.upstream_group_strategy.clone()))
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(ref level) = self.log_level {
            tracing_subscriber::EnvFilter::try_new(level)
                .with_context(|| format!("invalid log_level '{}'", level))?;
        }

        if self.quic_weight > 100 {
            bail!("quic_weight must be in range 0..=100");
        }

        // 单会话缓存上限 64KB；预算低于它则每个 pending 都可能放不下。
        if self.udp_sniff_max_total_bytes < 64 * 1024 {
            bail!(
                "udp_sniff_max_total_bytes must be >= 65536 (64 KiB, one session cache cap), got {}",
                self.udp_sniff_max_total_bytes
            );
        }

        if !(10..=3600).contains(&self.quic_stale_secs) {
            bail!("quic_stale_secs must be in range 10..=3600");
        }

        if self.udp_session_timeout_secs == 0 {
            bail!("udp_session_timeout_secs must be > 0");
        }

        if self.connect_timeout_secs == 0 {
            bail!("connect_timeout_secs must be > 0");
        }

        if self.health_check_interval_secs > 0 && self.health_check_fail_threshold == 0 {
            bail!("health_check_fail_threshold must be > 0 when health_check is enabled");
        }

        // 超时为 0 时探测 deadline 立即到期，每一轮必然失败并把全部上游标死亡。
        if self.health_check_interval_secs > 0 && self.health_check_timeout_secs == 0 {
            bail!("health_check_timeout_secs must be > 0 when health_check is enabled");
        }

        // 启用健康检查时，health_check_host 会被直接当作 SOCKS5 Domain 与 Host 头。
        // 空串/带 scheme/带路径都会让每次探测必然失败，达到阈值后所有上游被标死亡。
        if self.health_check_interval_secs > 0 {
            let host = self.health_check_host.trim();
            if host.is_empty() {
                bail!("health_check_host must not be empty when health_check is enabled");
            }
            if host.contains("://") {
                bail!(
                    "health_check_host must be a bare hostname without scheme, got '{}'; use e.g. 'cp.cloudflare.com'",
                    self.health_check_host
                );
            }
            if host.contains(['/', '?', '#']) {
                bail!(
                    "health_check_host must be a bare hostname without path/query, got '{}'",
                    self.health_check_host
                );
            }
            if host.split_whitespace().count() != 1 {
                bail!(
                    "health_check_host must be a single hostname token, got '{}'",
                    self.health_check_host
                );
            }
        }

        if self.pick_stats_window_secs > 604800 {
            bail!("pick_stats_window_secs must be <= 604800 (7 days)");
        }

        if self.enable_relative_scoring && self.relative_rescore_interval_secs == 0 {
            bail!(
                "relative_rescore_interval_secs must be > 0 when enable_relative_scoring is true"
            );
        }

        if self.stats_socket_mode == 0 || self.stats_socket_mode > 0o777 {
            bail!(
                "stats_socket_mode must be in 0o001..=0o777 (use TOML octal like 0o666/0o660/0o600), got {:#o} ({})",
                self.stats_socket_mode,
                self.stats_socket_mode
            );
        }

        // Unix socket 路径必须是绝对路径：相对路径的解析基准是进程 cwd，
        // 而 systemd / procd 与上报进程的 cwd 不同，会让两边指向不同的文件。
        // sun_path 上限 108 字节（含结尾 NUL），超长时 bind 才报 EINVAL，
        // 这里提前拒掉给出可读的错误。
        if !self.stats_socket_path.starts_with('/') {
            bail!(
                "stats_socket_path must be an absolute path, got '{}'",
                self.stats_socket_path
            );
        }
        if self.stats_socket_path.len() > 107 {
            bail!(
                "stats_socket_path is too long for a Unix socket (max 107 bytes), got {} bytes",
                self.stats_socket_path.len()
            );
        }

        parse_ip_net_list(&self.force_direct_ips).context("failed to parse force_direct_ips")?;
        parse_ip_net_list(&self.force_socks5_ips).context("failed to parse force_socks5_ips")?;

        validate_upstream_ids(&self.upstream)?;

        for u in &self.upstream {
            if !u.gain.is_finite() || u.gain <= 0.0 {
                bail!(
                    "upstream '{}' gain must be a finite positive number, got {}",
                    u.id,
                    u.gain
                );
            }
        }

        // 校验 upstream groups 及路由引用
        {
            let mut group_count: HashMap<String, usize> = HashMap::new();
            for up in &self.upstream {
                for g in effective_groups(up.groups.as_deref()) {
                    *group_count.entry(g).or_default() += 1;
                }
            }
            let has_default = group_count.contains_key("default");
            let has_client_routes = !self.client_routes.is_empty()
                || !self.client_domain_routes.is_empty()
                || !self.client_dst_ip_routes.is_empty();
            if !has_default {
                if has_client_routes {
                    warn!(
                        "no upstream belongs to 'default' group; traffic without matching routes will have no upstream, but client_routes are configured"
                    );
                } else {
                    bail!(
                        "no upstream in 'default' group and no client routes configured; the proxy would be unusable"
                    );
                }
            }

            // 分组策略表引用了不存在的分组：不影响可用性，但基本是拼写错误，
            // 而拼错的覆盖会静默失效（该分组仍走 default 键的策略），所以必须告警。
            // 保留键 `default` 是全局兜底策略，不对应具体分组，跳过。
            for (group, strategy) in &self.upstream_group_strategy {
                if group == DEFAULT_STRATEGY_KEY {
                    continue;
                }
                if !group_count.contains_key(group.as_str()) {
                    warn!(
                        group = %group,
                        strategy = %strategy,
                        "upstream_group_strategy references a group with no upstream; override has no effect"
                    );
                }
            }

            check_duplicate_cidr_keys(self.client_routes.keys(), "client_routes")?;
            check_duplicate_cidr_keys(self.client_domain_routes.keys(), "client_domain_routes")?;
            check_duplicate_cidr_keys(self.client_dst_ip_routes.keys(), "client_dst_ip_routes")?;
            for (client, dst_map) in &self.client_dst_ip_routes {
                check_duplicate_cidr_keys(
                    dst_map.keys(),
                    &format!("client_dst_ip_routes['{}']", client),
                )?;
            }
            for (client, domain_map) in &self.client_domain_routes {
                check_duplicate_domain_keys(
                    domain_map.keys(),
                    &format!("client_domain_routes['{}']", client),
                )?;
            }

            // 校验 client_routes 引用的分组存在且非空
            for (ip_str, group) in &self.client_routes {
                let count = group_count.get(group.as_str()).copied().unwrap_or(0);
                if count == 0 {
                    bail!(
                        "client_routes '{}' references group '{}' which has no upstream",
                        ip_str,
                        group
                    );
                }
            }

            // 校验 client_domain_routes 引用的分组存在且非空
            for (ip_str, domain_map) in &self.client_domain_routes {
                for (domain, group) in domain_map {
                    let count = group_count.get(group.as_str()).copied().unwrap_or(0);
                    if count == 0 {
                        bail!(
                            "client_domain_routes '{}' domain '{}' references group '{}' which has no upstream",
                            ip_str,
                            domain,
                            group
                        );
                    }
                }
            }

            // 校验 client_dst_ip_routes 引用的分组存在且非空（IP/CIDR 合法性
            // 与重复性已由上面的 check_duplicate_cidr_keys 校验）
            for (ip_str, dst_map) in &self.client_dst_ip_routes {
                for (dst_str, group) in dst_map {
                    let count = group_count.get(group.as_str()).copied().unwrap_or(0);
                    if count == 0 {
                        bail!(
                            "client_dst_ip_routes '{}' dst '{}' references group '{}' which has no upstream",
                            ip_str,
                            dst_str,
                            group
                        );
                    }
                }
            }
        }

        let (listen_ip, listen_port) =
            parse_listen_addr(&self.listen).context("invalid listen address")?;
        if is_ipv4_mapped_v6(listen_ip) {
            bail!(
                "tproxy listen address '{}' uses an IPv4-mapped IPv6 address which cannot be bound with IPV6_V6ONLY",
                self.listen
            );
        }

        let mut pf_binds: Vec<(SocketAddr, PortForwardProto)> =
            Vec::with_capacity(self.port_forward.len());
        for pf in &self.port_forward {
            let bind: SocketAddr = pf
                .bind
                .parse()
                .with_context(|| format!("invalid port-forward bind '{}'", pf.bind))?;
            let _remote: SocketAddr = pf
                .remote
                .parse()
                .with_context(|| format!("invalid port-forward remote '{}'", pf.remote))?;

            if bind.port() == listen_port && listen_and_bind_conflict(listen_ip, bind.ip()) {
                bail!(
                    "port-forward bind {} conflicts with tproxy listen address {}",
                    bind,
                    self.listen
                );
            }
            for (prev_bind, prev_proto) in &pf_binds {
                if port_forward_proto_overlaps(*prev_proto, pf.network)
                    && port_forward_bind_conflict(*prev_bind, bind)
                {
                    bail!(
                        "port-forward bind {} ({}) conflicts with port-forward bind {} ({}); \
                         both would listen on the same port with overlapping address/protocol, \
                         traffic would be split unpredictably between sockets",
                        prev_bind,
                        port_forward_proto_name(*prev_proto),
                        bind,
                        port_forward_proto_name(pf.network)
                    );
                }
            }
            pf_binds.push((bind, pf.network));
        }

        // socks5 入站是普通监听 socket（不带 IP_TRANSPARENT），与 tproxy / port_forward
        // 争抢同一端口时同样会 bind 失败，启动前静态拦掉。
        if let Some(ref socks5_listen) = self.socks5_listen {
            let (socks5_ip, socks5_port) =
                parse_listen_addr(socks5_listen).context("invalid socks5_listen address")?;
            if is_ipv4_mapped_v6(socks5_ip) {
                bail!(
                    "socks5_listen address '{}' uses an IPv4-mapped IPv6 address",
                    socks5_listen
                );
            }
            if socks5_port == listen_port && listen_and_bind_conflict(listen_ip, socks5_ip) {
                bail!(
                    "socks5_listen {} conflicts with tproxy listen address {}",
                    socks5_listen,
                    self.listen
                );
            }
            for (bind, _) in &pf_binds {
                if bind.port() == socks5_port && listen_and_bind_conflict(socks5_ip, bind.ip()) {
                    bail!(
                        "socks5_listen {} conflicts with port-forward bind {}",
                        socks5_listen,
                        bind
                    );
                }
            }
        }

        // 入站凭据必须成对；空值等于"看起来有认证、实际谁都能过"，比不配更危险。
        validate_socks5_credential_pair(
            "socks5_in_user",
            "socks5_in_password",
            &self.socks5_in_user,
            &self.socks5_in_password,
        )?;
        // 出站凭据同理：只配一半会让 socks5_credentials() 返回 None，
        // 所有出站连接静默退化成无认证。
        validate_socks5_credential_pair(
            "socks5_user",
            "socks5_password",
            &self.socks5_user,
            &self.socks5_password,
        )?;

        // RFC 7617 规定 Basic 凭据的第一个冒号是分隔符，用户名不能含冒号。带冒号的
        // 用户名在 SOCKS5 侧（RFC 1929 有长度前缀）仍然有效，但 HTTP 侧永远认证不
        // 成功 —— 这种「同一对凭据两种协议行为不同」必须让人看见。不打印用户名。
        //
        // 只在启用 http-in 的构建里提示：纯 SOCKS5 构建根本没有 HTTP 认证这回事。
        #[cfg(feature = "http-in")]
        if self
            .socks5_in_user
            .as_deref()
            .is_some_and(|user| user.contains(':'))
        {
            warn!(
                "socks5_in_user contains ':'; HTTP Basic auth splits on the first colon, so \
                 HTTP clients can never authenticate with this username (SOCKS5 is unaffected)"
            );
        }

        Ok(())
    }

    pub fn normalize_geosite_tags(&mut self) {
        let f = |tags: &mut Vec<String>| {
            for tag in tags.iter_mut() {
                let trimmed = tag.trim();
                let lower = trimmed.to_lowercase();
                *tag = lower.strip_prefix("geosite:").unwrap_or(&lower).to_string();
            }
        };
        f(&mut self.proxy_geosite_tags);
        f(&mut self.direct_geosite_tags);
    }
}

/// 配置键的兼容别名：这些键能反序列化成功，但不会出现在序列化结果里，
/// 因此必须在未知键检查中显式放行（与 `#[serde(alias = "...")]` 保持一致）。
const CONFIG_KEY_ALIASES: &[&str] = &[
    "udp_session_idle_timeout_secs",
    "upstream_score_debug_interval_secs",
    // 旧名：serde alias 读入 health_check_host，这里避免误报 unknown
    "health_check_url",
];

/// 找出配置文件中会被 serde 静默忽略的未知键。
///
/// toml 反序列化默认不拒绝未知键：拼错的键（例如把 `quic_sniff_mode` 写成
/// `sniff_quic_mode`）会被直接丢弃，对应字段退回默认值，现场只能靠"配置明明
/// 写了却不生效"倒推，极难定位。这里以"把已解析的 `Config` 序列化回 TOML"
/// 得到的键集合作为已知键，用户写了但不在其中的键即为未知键。
///
/// 覆盖范围：顶层键，以及 `[[upstream]]` / `[[port_forward]]` 这类数组表的
/// 元素键。`client_routes` 等 map 型配置的键由用户自由定义，不参与比较。
/// 序列化会跳过 `None` 字段，但用户显式写下的键解析后必然非 `None`，
/// 所以不会因此误报。
pub fn unknown_config_keys(config_str: &str, config: &Config) -> Vec<String> {
    let Ok(raw) = toml::from_str::<toml::Value>(config_str) else {
        return Vec::new();
    };
    let Ok(serialized) = toml::to_string(config) else {
        return Vec::new();
    };
    let Ok(known) = toml::from_str::<toml::Value>(&serialized) else {
        return Vec::new();
    };
    let (Some(raw), Some(known)) = (raw.as_table(), known.as_table()) else {
        return Vec::new();
    };

    let mut unknown = Vec::new();
    for (key, value) in raw {
        if CONFIG_KEY_ALIASES.contains(&key.as_str()) {
            continue;
        }
        match known.get(key) {
            Some(known_value) => {
                collect_unknown_array_table_keys(key, value, known_value, &mut unknown)
            }
            None => unknown.push(key.clone()),
        }
    }
    unknown
}

/// 对数组表逐元素比较键名：`[[upstream]]` 每个元素对应一个结构体，
/// 取已知元素键的并集作为该表段的合法键集合。
fn collect_unknown_array_table_keys(
    prefix: &str,
    raw: &toml::Value,
    known: &toml::Value,
    out: &mut Vec<String>,
) {
    let (Some(raw_items), Some(known_items)) = (raw.as_array(), known.as_array()) else {
        return;
    };
    let mut known_keys = std::collections::HashSet::new();
    for item in known_items {
        if let Some(table) = item.as_table() {
            known_keys.extend(table.keys().map(|k| k.as_str()));
        }
    }
    // 序列化结果里该段为空（例如未配置 port_forward）时无从判断，直接跳过。
    if known_keys.is_empty() {
        return;
    }
    for (i, item) in raw_items.iter().enumerate() {
        let Some(table) = item.as_table() else {
            continue;
        };
        for key in table.keys() {
            if !known_keys.contains(key.as_str()) {
                out.push(format!("{prefix}[{i}].{key}"));
            }
        }
    }
}

/// 对 `unknown_config_keys` 的结果逐条告警。启动与热重载时各调用一次。
pub fn warn_unknown_config_keys(config_str: &str, config: &Config) {
    for key in unknown_config_keys(config_str, config) {
        warn!(key = %key, "unknown config key, ignoring");
    }
}

/// `default` 组里是否有声明 `ipv6_capable` 的 upstream。
///
/// 按 `effective_groups` 判组而不是看 `groups` 字段：没写 `groups` 的上游属于
/// default，这正是最常见的部署形态。
fn default_group_has_ipv6_capable(config: &Config) -> bool {
    config.upstream.iter().any(|u| {
        u.ipv6_capable
            && effective_groups(u.groups.as_deref())
                .iter()
                .any(|g| g == DEFAULT_STRATEGY_KEY)
    })
}

/// `default` 组里没有任何声明 `ipv6_capable` 的 upstream 时告警。
///
/// 读不出 SNI 的连接（ECH、非 TLS 协议、嗅探超时）拿不到域名，分组只能落到
/// `default`；这类连接一旦客户端选了 IPv6 目标，就只能按 IPv6 字面量交给上游，
/// 而没有 IPv6 出口的链路会被直接拒绝。与其等第一条连接失败再去日志里翻，
/// 不如启动时就说清楚——部署和改配置时能省一轮试错。
///
/// 不做"本机有没有公网 IPv6"的判定：TPROXY 在 prerouting 按目的地址拦截，
/// 不要求转发节点自己持有全球 IPv6 地址（DHCPv6-PD 把前缀直接发给客户端的部署
/// 就是这样），那个启发式两头都会判错。代价是纯 IPv4 路由器上也会看到这条告警，
/// 属于已知噪音。
///
/// 启动与热重载时各调用一次。
pub fn warn_if_default_has_no_ipv6(config: &Config) {
    if config.upstream.is_empty() || default_group_has_ipv6_capable(config) {
        return;
    }
    warn!(
        "no upstream in the 'default' group declares ipv6_capable: connections whose SNI \
         cannot be read (ECH, non-TLS, sniff timeout) lose the domain and are refused \
         outright when the client picked an IPv6 target"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_config() -> Config {
        Config {
            listen: "[::]:10810".into(),
            udp: true,
            socks5_listen: None,
            socks5_in_user: None,
            socks5_in_password: None,
            socks5_user: None,
            socks5_password: None,
            fwmark: 2,
            mmdb_path: None,
            udp_session_timeout_secs: 120,
            splice: false,
            tcp_nodelay: default_tcp_nodelay(),
            half_close_timeout: default_half_close_timeout(),
            sniff_tls_sni: false,
            sniff_http_host: false,
            quic_sniff_mode: QuicSniffMode::None,
            quic_sniff_pending_timeout_ms: 200,
            udp_sniff_max_total_bytes: default_udp_sniff_max_total_bytes(),
            socks5_udp_reply_watchdog_secs: 31,
            tcp_peek_buffer_size: 32 * 1024,
            tls_sniff_peek_len: 2048,
            tls_sniff_max_len: 32 * 1024,
            tls_sniff_max_retries: 5,
            tls_sniff_wait_more_ms: 100,
            tls_sniff_timeout_ms: 1000,
            http_sniff_peek_len: 512,
            http_sniff_max_len: 16 * 1024,
            http_sniff_max_retries: 5,
            http_sniff_wait_more_ms: 100,
            http_sniff_timeout_ms: 1000,
            log_level: None,
            direct_countries: vec![],
            force_direct_domains: vec![],
            force_socks5_domains: vec![],
            force_direct_ips: vec![],
            force_socks5_ips: vec![],
            force_direct_ips_file: None,
            force_socks5_ips_file: None,
            port_forward: vec![],
            direct_local_ip: true,
            upstream: vec![UpstreamConfig {
                id: "u1".into(),
                alias: None,
                addr: "127.0.0.1:1080".parse().unwrap(),
                groups: None,
                gain: default_gain(),
                ipv6_capable: true,
            }],
            upstream_switch_tolerance: 0,
            upstream_group_strategy: HashMap::new(),
            health_check_interval_secs: 0,
            health_check_timeout_secs: 5,
            health_check_fail_threshold: 2,
            health_check_host: "cp.cloudflare.com".into(),
            quic_weight: 40,
            quic_stale_secs: default_quic_stale_secs(),
            enable_relative_scoring: default_enable_relative_scoring(),
            relative_rescore_interval_secs: default_relative_rescore_interval_secs(),
            upstream_score_printer_interval_secs: default_upstream_score_printer_interval_secs(),
            pick_stats_window_secs: default_pick_stats_window_secs(),
            proxy_mode: ProxyMode::Smart,
            geosite_path: None,
            proxy_geosite_tags: vec![],
            direct_geosite_tags: vec![],
            client_routes: HashMap::new(),
            client_domain_routes: HashMap::new(),
            client_dst_ip_routes: HashMap::new(),
            connect_timeout_secs: 20,
            route_cache_ttl_secs: 5,
            route_cache_max: 4096,
            stats_socket_mode: default_stats_socket_mode(),
            stats_socket_path: default_stats_socket_path(),
        }
    }

    #[test]
    fn parse_listen_addr_invalid() {
        assert!(parse_listen_addr("not_an_addr").is_err());
        assert!(parse_listen_addr("127.0.0.1:999999").is_err());
    }

    #[test]
    fn deserialize_tcp_nodelay_defaults_to_on() {
        let toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
        let cfg: Config = toml::from_str(toml).unwrap();
        assert!(cfg.tcp_nodelay);
    }

    #[test]
    fn deserialize_tcp_nodelay_can_be_turned_off() {
        // TOML 规则：顶层键必须放在 [[upstream]] 表头之前
        let toml = "tcp_nodelay = false\n[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
        let cfg: Config = toml::from_str(toml).unwrap();
        assert!(!cfg.tcp_nodelay);
    }

    #[test]
    fn deserialize_upstream_strategy_table_defaults_empty() {
        let toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
        let cfg: Config = toml::from_str(toml).unwrap();
        assert!(cfg.upstream_group_strategy.is_empty());
        assert_eq!(
            cfg.build_upstream_set().unwrap().strategy_for("default"),
            UpstreamStrategy::Weighted
        );
    }

    /// 老配置没有这个键：必须默认 true，否则升级后 IPv6 目标会突然全部被拒。
    #[test]
    fn ipv6_capable_defaults_to_true() {
        let toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
        let cfg: Config = toml::from_str(toml).unwrap();
        assert!(cfg.upstream[0].ipv6_capable);
    }

    #[test]
    fn ipv6_capable_can_be_turned_off() {
        let toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"\nipv6_capable = false";
        let cfg: Config = toml::from_str(toml).unwrap();
        assert!(!cfg.upstream[0].ipv6_capable);
        let set = cfg.build_upstream_set().unwrap();
        assert!(!set.group_has_ipv6_capable("default"));
    }

    /// 未写 groups 的上游属于 default，告警检查必须按 effective_groups 判定，
    /// 否则会漏掉"只配了一条 upstream 且没写 groups"这种最常见的部署。
    #[test]
    fn default_group_ipv6_capability_counts_implicit_members() {
        let toml = r#"
[[upstream]]
id = "v4-only"
addr = "127.0.0.1:1080"
ipv6_capable = false

[[upstream]]
id = "v6"
addr = "127.0.0.1:1081"
groups = ["office"]
"#;
        let cfg: Config = toml::from_str(toml).unwrap();
        assert!(!default_group_has_ipv6_capable(&cfg));
    }

    #[test]
    fn default_group_ipv6_capability_detects_implicit_default_member() {
        let toml = "[[upstream]]\nid = \"v6\"\naddr = \"127.0.0.1:1080\"";
        let cfg: Config = toml::from_str(toml).unwrap();
        assert!(default_group_has_ipv6_capable(&cfg));
    }

    #[test]
    fn deserialize_upstream_strategy_table() {
        let toml = r#"
[upstream_group_strategy]
default = "least_conn"
office = "lru"

[[upstream]]
id = "test"
addr = "127.0.0.1:1080"
"#;
        let cfg: Config = toml::from_str(toml).unwrap();
        assert_eq!(
            cfg.upstream_group_strategy.get("default"),
            Some(&UpstreamStrategy::LeastConn)
        );
        assert_eq!(
            cfg.upstream_group_strategy.get("office"),
            Some(&UpstreamStrategy::Lru)
        );
    }

    #[test]
    fn deserialize_upstream_strategy_rejects_unknown_value() {
        let toml = r#"
[upstream_group_strategy]
default = "bogus"

[[upstream]]
id = "test"
addr = "127.0.0.1:1080"
"#;
        assert!(toml::from_str::<Config>(toml).is_err());
    }

    #[test]
    fn build_upstream_set_applies_strategy() {
        let mut cfg = minimal_config();
        cfg.upstream_group_strategy
            .insert("default".to_string(), UpstreamStrategy::Random);
        cfg.upstream_group_strategy
            .insert("office".to_string(), UpstreamStrategy::Rr);
        cfg.upstream = vec![UpstreamConfig {
            id: "u1".into(),
            alias: None,
            addr: "127.0.0.1:1080".parse().unwrap(),
            groups: Some(vec!["default".to_string(), "office".to_string()]),
            gain: default_gain(),
            ipv6_capable: true,
        }];

        let set = cfg.build_upstream_set().unwrap();
        assert_eq!(set.strategy_for("default"), UpstreamStrategy::Random);
        assert_eq!(set.strategy_for("office"), UpstreamStrategy::Rr);
        // 表里没列出的分组回落到 default 键
        assert_eq!(set.strategy_for("cn"), UpstreamStrategy::Random);
    }

    #[test]
    fn build_upstream_set_normalizes_alias() {
        let mut cfg = minimal_config();
        cfg.upstream = vec![
            UpstreamConfig {
                id: "u1".into(),
                alias: Some("  hk-01  ".into()),
                addr: "127.0.0.1:1080".parse().unwrap(),
                groups: None,
                gain: default_gain(),
                ipv6_capable: true,
            },
            UpstreamConfig {
                id: "u2".into(),
                alias: Some("   ".into()),
                addr: "127.0.0.1:1081".parse().unwrap(),
                groups: None,
                gain: default_gain(),
                ipv6_capable: true,
            },
            UpstreamConfig {
                id: "u3".into(),
                alias: Some("  hk\r\n01\teast  ".into()),
                addr: "127.0.0.1:1082".parse().unwrap(),
                groups: None,
                gain: default_gain(),
                ipv6_capable: true,
            },
        ];

        let set = cfg.build_upstream_set().unwrap();
        let u1 = set.find_by_id("u1").unwrap();
        assert_eq!(u1.alias.as_deref(), Some("hk-01"));
        // 只含空白等同于未配置，日志与分数表回落到 `-` 占位
        assert_eq!(set.find_by_id("u2").unwrap().alias_label(), "-");
        // 内部换行 / 制表符不能把分数表的一行拆成两行
        assert_eq!(set.find_by_id("u3").unwrap().alias_label(), "hk 01 east");
    }

    #[test]
    fn validate_warns_only_for_unknown_group_strategy() {
        // 引用了不存在的分组只告警、不拒绝启动：分组可能只是暂时没有 upstream
        let mut cfg = minimal_config();
        cfg.upstream_group_strategy
            .insert("ghost".to_string(), UpstreamStrategy::Rr);
        assert!(cfg.validate().is_ok());
    }

    /// `10.0.0.0/8` 与 `10.1.2.3/8` 掩码后是同一个网段：命中哪个分组取决于
    /// HashMap 的随机迭代顺序，重启一次可能换一个，必须启动时报错。
    #[test]
    fn duplicate_masked_client_route_is_rejected() {
        let mut cfg = minimal_config();
        cfg.client_routes
            .insert("10.0.0.0/8".into(), "default".into());
        cfg.client_routes
            .insert("10.1.2.3/8".into(), "default".into());

        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("duplicate network in client_routes"), "{err}");
    }

    /// 裸 IP 与显式 /32 也是同一个网段。
    #[test]
    fn plain_ip_and_slash32_are_duplicates() {
        let mut cfg = minimal_config();
        cfg.client_routes
            .insert("192.168.1.10".into(), "default".into());
        cfg.client_routes
            .insert("192.168.1.10/32".into(), "default".into());

        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("duplicate network in client_routes"), "{err}");
    }

    /// 前缀长度不同不算重复：更长的前缀稳定胜出，顺序无关。
    #[test]
    fn nested_but_distinct_client_routes_are_accepted() {
        let mut cfg = minimal_config();
        cfg.client_routes
            .insert("10.0.0.0/8".into(), "default".into());
        cfg.client_routes
            .insert("10.1.2.0/24".into(), "default".into());

        assert!(cfg.validate().is_ok());
    }

    /// 目的 IP 路由表的内层 key 同样不能重复。
    #[test]
    fn duplicate_client_dst_ip_route_key_is_rejected() {
        let mut cfg = minimal_config();
        let mut dst = HashMap::new();
        dst.insert("1.2.3.0/24".to_string(), "default".to_string());
        dst.insert("1.2.3.4/24".to_string(), "default".to_string());
        cfg.client_dst_ip_routes
            .insert("192.168.1.0/24".into(), dst);

        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("duplicate network in client_dst_ip_routes['192.168.1.0/24']"),
            "{err}"
        );
    }

    /// 内层域名键经 canonical 化后相同（大小写/尾点）会静默互相覆盖。
    #[test]
    fn duplicate_client_domain_route_key_after_normalization_is_rejected() {
        let mut cfg = minimal_config();
        let mut domains = HashMap::new();
        domains.insert("Example.COM".to_string(), "default".to_string());
        domains.insert("example.com.".to_string(), "default".to_string());
        cfg.client_domain_routes
            .insert("192.168.1.0/24".into(), domains);

        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("duplicate domain in client_domain_routes['192.168.1.0/24']"),
            "{err}"
        );
    }

    /// 后缀键规范化后重复同样要拒绝。
    #[test]
    fn duplicate_domain_suffix_after_normalization_is_rejected() {
        let mut cfg = minimal_config();
        let mut domains = HashMap::new();
        domains.insert(".Example.com".to_string(), "default".to_string());
        domains.insert(".example.com.".to_string(), "default".to_string());
        cfg.client_domain_routes
            .insert("192.168.1.0/24".into(), domains);

        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("duplicate domain in client_domain_routes['192.168.1.0/24']"),
            "{err}"
        );
    }

    /// 精确域名与同名的后缀模式语义不同，不算重复。
    #[test]
    fn exact_and_suffix_domain_patterns_are_distinct() {
        let mut cfg = minimal_config();
        let mut domains = HashMap::new();
        domains.insert("example.com".to_string(), "default".to_string());
        domains.insert(".example.com".to_string(), "default".to_string());
        cfg.client_domain_routes
            .insert("192.168.1.0/24".into(), domains);

        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_port_forward_conflict() {
        let cfg = Config {
            listen: "0.0.0.0:12345".into(),
            port_forward: vec![PortForward {
                name: None,
                bind: "0.0.0.0:12345".into(),
                remote: "8.8.8.8:53".into(),
                network: PortForwardProto::Both,
            }],
            upstream: vec![UpstreamConfig {
                id: "x".into(),
                alias: None,
                addr: "127.0.0.1:1080".parse().unwrap(),
                groups: None,
                gain: default_gain(),
                ipv6_capable: true,
            }],
            ..minimal_config()
        };
        assert!(cfg.validate().is_err());
    }

    fn config_with_upstream() -> Config {
        Config {
            upstream: vec![UpstreamConfig {
                id: "x".into(),
                alias: None,
                addr: "127.0.0.1:1080".parse().unwrap(),
                groups: None,
                gain: default_gain(),
                ipv6_capable: true,
            }],
            ..minimal_config()
        }
    }

    #[test]
    fn socks5_listen_absent_by_default() {
        let toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
        let cfg: Config = toml::from_str(toml).unwrap();
        assert!(cfg.socks5_listen.is_none());
    }

    #[test]
    fn socks5_listen_is_parsed() {
        let cfg = Config {
            socks5_listen: Some("0.0.0.0:1080".into()),
            ..config_with_upstream()
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn socks5_listen_rejects_invalid_address() {
        let cfg = Config {
            socks5_listen: Some("not_an_addr".into()),
            ..config_with_upstream()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn socks5_listen_conflicts_with_tproxy_listen() {
        let cfg = Config {
            listen: "0.0.0.0:12345".into(),
            socks5_listen: Some("0.0.0.0:12345".into()),
            ..config_with_upstream()
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("socks5_listen"), "{err}");
    }

    #[test]
    fn socks5_listen_allows_same_port_on_disjoint_family() {
        // IPv4 tproxy 监听 + IPv6 socks5 入站：同端口但不重叠。
        let cfg = Config {
            listen: "0.0.0.0:12345".into(),
            socks5_listen: Some("[::1]:12345".into()),
            ..config_with_upstream()
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn socks5_listen_conflicts_with_port_forward_bind() {
        let cfg = Config {
            listen: "[::]:10810".into(),
            socks5_listen: Some("0.0.0.0:12346".into()),
            port_forward: vec![PortForward {
                name: None,
                bind: "0.0.0.0:12346".into(),
                remote: "8.8.8.8:53".into(),
                network: PortForwardProto::Both,
            }],
            ..config_with_upstream()
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("socks5_listen"), "{err}");
    }

    #[test]
    fn socks5_in_credentials_validation() {
        let with = |user: Option<&str>, pass: Option<&str>| Config {
            socks5_listen: Some("0.0.0.0:1080".into()),
            socks5_in_user: user.map(str::to_string),
            socks5_in_password: pass.map(str::to_string),
            ..config_with_upstream()
        };

        // 合法：都不配（无认证），或成对且长度在 1..=255 字节
        assert!(with(None, None).validate().is_ok());
        assert!(with(Some("a"), Some("b")).validate().is_ok());
        let max = "x".repeat(255);
        assert!(with(Some(&max), Some(&max)).validate().is_ok());

        // 只配一半：不能静默退化成无认证
        for (u, p) in [(Some("a"), None), (None, Some("b"))] {
            let err = with(u, p).validate().unwrap_err().to_string();
            assert!(err.contains("must be set together"), "{err}");
        }

        // 空值：看起来有认证、实际谁都能过，比不配更危险
        for (u, p) in [(Some(""), Some("b")), (Some("a"), Some(""))] {
            let err = with(u, p).validate().unwrap_err().to_string();
            assert!(err.contains("1..=255"), "{err}");
        }

        // 超长按字节而非字符计数（RFC 1929 的 ULEN/PLEN 是字节）
        let too_long = "x".repeat(256);
        let err = with(Some(&too_long), Some("b"))
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("1..=255"), "{err}");

        // 128 个汉字：字符数没超，字节数 384 超了，必须被拒
        let cjk = "密".repeat(128);
        assert_eq!(cjk.chars().count(), 128);
        assert_eq!(cjk.len(), 384);
        let err = with(Some("a"), Some(&cjk))
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("1..=255"), "{err}");
    }

    #[test]
    fn socks5_outbound_credentials_validation() {
        let with = |user: Option<&str>, pass: Option<&str>| Config {
            socks5_user: user.map(str::to_string),
            socks5_password: pass.map(str::to_string),
            ..config_with_upstream()
        };

        // 合法：都不配（无认证），或成对且长度在 1..=255 字节
        assert!(with(None, None).validate().is_ok());
        assert!(with(Some("a"), Some("b")).validate().is_ok());
        let max = "x".repeat(255);
        assert!(with(Some(&max), Some(&max)).validate().is_ok());

        // 只配一半：不能静默退化成无认证
        for (u, p) in [(Some("a"), None), (None, Some("b"))] {
            let err = with(u, p).validate().unwrap_err().to_string();
            assert!(err.contains("must be set together"), "{err}");
            assert!(err.contains("socks5_user"), "{err}");
        }

        // 空值：看起来有认证、实际谁都能过，比不配更危险
        for (u, p) in [(Some(""), Some("b")), (Some("a"), Some(""))] {
            let err = with(u, p).validate().unwrap_err().to_string();
            assert!(err.contains("1..=255"), "{err}");
        }

        // 超长按字节而非字符计数（RFC 1929 的 ULEN/PLEN 是字节）
        let too_long = "x".repeat(256);
        let err = with(Some(&too_long), Some("b"))
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("1..=255"), "{err}");
    }

    #[test]
    fn build_upstream_set_empty() {
        let cfg = Config {
            upstream: vec![],
            ..minimal_config()
        };
        assert!(cfg.build_upstream_set().is_err());
    }

    #[test]
    fn build_upstream_set_duplicate_id() {
        let cfg = Config {
            upstream: vec![
                UpstreamConfig {
                    id: "dup".into(),
                    alias: None,
                    addr: "127.0.0.1:1".parse().unwrap(),
                    groups: None,
                    gain: default_gain(),
                    ipv6_capable: true,
                },
                UpstreamConfig {
                    id: "dup".into(),
                    alias: None,
                    addr: "127.0.0.1:2".parse().unwrap(),
                    groups: None,
                    gain: default_gain(),
                    ipv6_capable: true,
                },
            ],
            ..minimal_config()
        };
        assert!(cfg.build_upstream_set().is_err());
    }

    #[test]
    fn effective_groups_falls_back_to_default() {
        assert_eq!(effective_groups(None), vec!["default".to_string()]);
        assert_eq!(effective_groups(Some(&[])), vec!["default".to_string()]);
        // 只含空白项与空数组等价：否则会造出一个谁也引用不到的分组
        let blank = vec!["".to_string(), "   ".to_string()];
        assert_eq!(effective_groups(Some(&blank)), vec!["default".to_string()]);
        // 显式命名的分组原样保留
        let named = vec!["poe".to_string(), "youtube".to_string()];
        assert_eq!(effective_groups(Some(&named)), named);
    }

    #[test]
    fn empty_groups_still_belong_to_default() {
        let cfg = Config {
            upstream: vec![UpstreamConfig {
                id: "u1".into(),
                alias: None,
                addr: "127.0.0.1:1080".parse().unwrap(),
                groups: Some(vec![]),
                gain: default_gain(),
                ipv6_capable: true,
            }],
            ..minimal_config()
        };
        // 校验侧把它算进 default，构造侧也必须一致，否则链路永远选不中
        cfg.validate().unwrap();
        let set = cfg.build_upstream_set().unwrap();
        let picked = set
            .pick_from_group("default", false)
            .expect("空 groups 应回落到 default 并可选");
        assert_eq!(picked.groups, vec!["default".to_string()]);
    }

    #[test]
    fn parse_listen_addr_valid_ipv4_and_ipv6() {
        let (ip, port) = parse_listen_addr("127.0.0.1:1080").unwrap();
        assert_eq!(ip, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(port, 1080);

        let (ip, port) = parse_listen_addr("[::]:1080").unwrap();
        assert_eq!(ip, "::".parse::<IpAddr>().unwrap());
        assert_eq!(port, 1080);
    }

    #[test]
    fn validate_port_forward_no_conflict() {
        let cfg = Config {
            listen: "0.0.0.0:12345".into(),
            port_forward: vec![PortForward {
                name: None,
                bind: "0.0.0.0:12346".into(),
                remote: "8.8.8.8:53".into(),
                network: PortForwardProto::Udp,
            }],
            ..minimal_config()
        };

        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn build_upstream_set_empty_id() {
        let cfg = Config {
            upstream: vec![UpstreamConfig {
                id: "   ".into(),
                alias: None,
                addr: "127.0.0.1:1080".parse().unwrap(),
                groups: None,
                gain: default_gain(),
                ipv6_capable: true,
            }],
            ..minimal_config()
        };

        assert!(cfg.build_upstream_set().is_err());
    }

    mod proxy_mode_tests {
        use super::ProxyMode;

        #[test]
        fn default_is_smart() {
            assert_eq!(ProxyMode::default(), ProxyMode::Smart);
        }

        #[test]
        fn as_u8_and_from_u8_roundtrip() {
            for mode in &[ProxyMode::Smart, ProxyMode::Global, ProxyMode::Bypass] {
                let v = mode.as_u8();
                assert_eq!(
                    ProxyMode::from_u8(v),
                    *mode,
                    "roundtrip failed for {:?}",
                    mode
                );
            }
        }

        #[test]
        fn from_u8_invalid_defaults_to_smart() {
            assert_eq!(ProxyMode::from_u8(100), ProxyMode::Smart);
            assert_eq!(ProxyMode::from_u8(255), ProxyMode::Smart);
        }

        #[test]
        fn next_cycles() {
            let modes = [ProxyMode::Smart, ProxyMode::Global, ProxyMode::Bypass];
            for (i, &mode) in modes.iter().enumerate() {
                let next = mode.next();
                let expected = modes[(i + 1) % modes.len()];
                assert_eq!(next, expected, "next({:?}) should be {:?}", mode, expected);
            }
        }

        #[test]
        fn display_output() {
            assert_eq!(format!("{}", ProxyMode::Smart), "smart");
            assert_eq!(format!("{}", ProxyMode::Global), "global");
            assert_eq!(format!("{}", ProxyMode::Bypass), "bypass");
        }

        #[test]
        fn deserialize_proxy_mode_default() {
            let toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
            let cfg: super::Config = toml::from_str(toml).unwrap();
            assert_eq!(cfg.proxy_mode, ProxyMode::Smart);
        }

        #[test]
        fn deserialize_proxy_mode_in_config() {
            let upstream_toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
            for (mode_str, expected) in &[
                ("smart", ProxyMode::Smart),
                ("global", ProxyMode::Global),
                ("bypass", ProxyMode::Bypass),
            ] {
                let toml = format!("proxy_mode = \"{}\"\n{}", mode_str, upstream_toml);
                let cfg: super::Config = toml::from_str(&toml).expect("deserialize");
                assert_eq!(
                    cfg.proxy_mode, *expected,
                    "failed for mode_str: {}",
                    mode_str
                );
            }
        }

        #[test]
        fn deserialize_gain_default() {
            let toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
            let cfg: super::Config = toml::from_str(toml).unwrap();
            assert_eq!(cfg.upstream[0].gain, 1.0);
        }

        #[test]
        fn deserialize_gain_custom() {
            let toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"\ngain = 2.5";
            let cfg: super::Config = toml::from_str(toml).unwrap();
            assert_eq!(cfg.upstream[0].gain, 2.5);
        }

        #[test]
        fn deserialize_socks5_udp_reply_watchdog_default() {
            let toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
            let cfg: super::Config = toml::from_str(toml).unwrap();
            assert_eq!(cfg.socks5_udp_reply_watchdog_secs, 31);
        }

        #[test]
        fn deserialize_socks5_udp_reply_watchdog_legacy_alias() {
            // TOML 规则：顶层键必须放在 [[upstream]] 表头之前
            let toml = "udp_session_idle_timeout_secs = 5\n[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
            let cfg: super::Config = toml::from_str(toml).unwrap();
            assert_eq!(cfg.socks5_udp_reply_watchdog_secs, 5);
        }

        #[test]
        fn deserialize_socks5_udp_reply_watchdog_new_name() {
            let toml = "socks5_udp_reply_watchdog_secs = 40\n[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
            let cfg: super::Config = toml::from_str(toml).unwrap();
            assert_eq!(cfg.socks5_udp_reply_watchdog_secs, 40);
        }

        // 旧配置里没有 half_close_timeout 时必须落到默认值，否则升级会直接失败。
        #[test]
        fn deserialize_half_close_timeout_defaults_to_600() {
            let toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
            let cfg: super::Config = toml::from_str(toml).unwrap();
            assert_eq!(cfg.half_close_timeout, super::default_half_close_timeout());
            assert_eq!(cfg.half_close_timeout, 600);
        }

        #[test]
        fn deserialize_half_close_timeout_accepts_zero_to_disable() {
            let toml =
                "half_close_timeout = 0\n[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
            let cfg: super::Config = toml::from_str(toml).unwrap();
            assert_eq!(cfg.half_close_timeout, 0);
        }

        #[test]
        fn validate_gain_zero_rejected() {
            let cfg = super::Config {
                upstream: vec![super::UpstreamConfig {
                    id: "test".into(),
                    alias: None,
                    addr: "127.0.0.1:1080".parse().unwrap(),
                    groups: None,
                    gain: 0.0,
                    ipv6_capable: true,
                }],
                ..super::tests::minimal_config()
            };
            assert!(cfg.validate().is_err());
        }

        #[test]
        fn validate_gain_negative_rejected() {
            let cfg = super::Config {
                upstream: vec![super::UpstreamConfig {
                    id: "test".into(),
                    alias: None,
                    addr: "127.0.0.1:1080".parse().unwrap(),
                    groups: None,
                    gain: -1.0,
                    ipv6_capable: true,
                }],
                ..super::tests::minimal_config()
            };
            assert!(cfg.validate().is_err());
        }

        #[test]
        fn validate_gain_nan_rejected() {
            let cfg = super::Config {
                upstream: vec![super::UpstreamConfig {
                    id: "test".into(),
                    alias: None,
                    addr: "127.0.0.1:1080".parse().unwrap(),
                    groups: None,
                    gain: f64::NAN,
                    ipv6_capable: true,
                }],
                ..super::tests::minimal_config()
            };
            assert!(cfg.validate().is_err());
        }

        #[test]
        fn validate_gain_infinity_rejected() {
            let cfg = super::Config {
                upstream: vec![super::UpstreamConfig {
                    id: "test".into(),
                    alias: None,
                    addr: "127.0.0.1:1080".parse().unwrap(),
                    groups: None,
                    gain: f64::INFINITY,
                    ipv6_capable: true,
                }],
                ..super::tests::minimal_config()
            };
            assert!(cfg.validate().is_err());
        }

        #[test]
        fn default_upstream_score_printer_interval_is_disabled() {
            assert_eq!(super::default_upstream_score_printer_interval_secs(), 0);
        }

        #[test]
        fn upstream_score_printer_interval_accepts_legacy_alias() {
            let upstream_toml = "[[upstream]]\nid = \"test\"\naddr = \"127.0.0.1:1080\"";
            for key in [
                "upstream_score_printer_interval_secs",
                "upstream_score_debug_interval_secs",
            ] {
                let toml = format!("{key} = 10\n{upstream_toml}");
                let cfg: super::Config = toml::from_str(&toml).expect("deserialize");
                assert_eq!(cfg.upstream_score_printer_interval_secs, 10, "key: {key}");
            }
        }

        #[test]
        fn quic_sniff_mode_serde_roundtrip() {
            for (text, mode) in [
                ("none", super::QuicSniffMode::None),
                ("besteffort", super::QuicSniffMode::BestEffort),
                ("full", super::QuicSniffMode::Full),
            ] {
                let v: toml::Value = toml::from_str(&format!("m = \"{text}\"")).unwrap();
                let parsed: super::QuicSniffMode = v.get("m").unwrap().clone().try_into().unwrap();
                assert_eq!(parsed, mode, "parse {text}");
            }
        }

        #[test]
        fn quic_sniff_mode_default_is_none() {
            assert_eq!(super::QuicSniffMode::default(), super::QuicSniffMode::None);
        }

        #[test]
        fn unknown_config_keys_flags_typo_and_array_table_key() {
            // 复现现场事故：sniff_quic_mode 拼错后 serde 静默忽略，QUIC 嗅探一直是 none。
            let raw = r#"
listen = "[::]:10810"
sniff_quic_mode = "full"
quic_sniff_mode = "none"

[[upstream]]
id = "a"
addr = "127.0.0.1:1080"
groops = ["youtube"]
"#;
            let cfg: super::Config = toml::from_str(raw).unwrap();
            let unknown = super::unknown_config_keys(raw, &cfg);
            assert!(
                unknown.iter().any(|k| k == "sniff_quic_mode"),
                "顶层拼错的键应被识别: {unknown:?}"
            );
            assert!(
                unknown.iter().any(|k| k == "upstream[0].groops"),
                "数组表元素里拼错的键应被识别: {unknown:?}"
            );
            assert!(
                !unknown.iter().any(|k| k == "quic_sniff_mode"),
                "合法键不应误报: {unknown:?}"
            );
        }

        #[test]
        fn unknown_config_keys_accepts_alias_and_map_keys() {
            let raw = r#"
udp_session_idle_timeout_secs = 30
upstream_score_debug_interval_secs = 10
quic_sniff_mode = "full"
client_domain_routes = { "10.0.0.0/24" = { ".example.com" = "default" } }

[upstream_group_strategy]
default = "rr"

[[upstream]]
id = "a"
addr = "127.0.0.1:1080"
alias = "香港-01"
"#;
            let cfg: super::Config = toml::from_str(raw).unwrap();
            assert!(
                super::unknown_config_keys(raw, &cfg).is_empty(),
                "别名键与用户自定义 map 键不应误报"
            );
            assert_eq!(cfg.upstream[0].alias.as_deref(), Some("香港-01"));
        }
    }

    #[test]
    fn stats_socket_mode_defaults_to_0666_and_validates_octal_range() {
        let default_cfg: Config =
            toml::from_str("[[upstream]]\nid = \"u1\"\naddr = \"127.0.0.1:1080\"").unwrap();
        assert_eq!(default_cfg.stats_socket_mode, 0o666);
        assert!(default_cfg.validate().is_ok());

        let tight: Config = toml::from_str(
            "stats_socket_mode = 0o660\n[[upstream]]\nid = \"u1\"\naddr = \"127.0.0.1:1080\"",
        )
        .unwrap();
        assert_eq!(tight.stats_socket_mode, 0o660);
        assert!(tight.validate().is_ok());

        // 常见十进制误写（666 / 600）与 0 都必须被拒绝
        for bad in [0u32, 600, 666, 0o1777] {
            let mut cfg = minimal_config();
            cfg.stats_socket_mode = bad;
            assert!(
                cfg.validate().is_err(),
                "stats_socket_mode={bad} ({bad:#o}) 应被拒绝"
            );
        }
    }

    #[test]
    fn stats_socket_path_defaults_to_run_dir_and_must_be_absolute() {
        // 默认放 /run 而不是 /tmp：systemd 的 PrivateTmp=yes 会隔离 /tmp，
        // 独立运行的上报进程看不到服务自己的 /tmp。
        let cfg = minimal_config();
        assert_eq!(cfg.stats_socket_path, "/run/xtp-rs/report.sock");
        assert!(cfg.validate().is_ok());

        // 其它绝对路径（包括 /tmp）语法上合法：能不能用取决于两侧是否看到
        // 同一个文件、父目录是否可写，校验层只判断路径形状。
        let mut other = minimal_config();
        other.stats_socket_path = "/tmp/xtp-rs-report.sock".into();
        assert!(other.validate().is_ok());

        // 相对路径：cwd 不同会让两侧指向不同文件
        let mut rel = minimal_config();
        rel.stats_socket_path = "report.sock".into();
        assert!(rel.validate().is_err());

        // 超过 sun_path 上限（108 字节含结尾 NUL）时提前拒，而不是等到 bind EINVAL
        let mut long = minimal_config();
        long.stats_socket_path = format!("/tmp/{}", "a".repeat(120));
        assert!(long.validate().is_err());
    }

    #[test]
    fn health_check_host_required_when_enabled() {
        // 禁用时（interval=0）host 可以随便填，不参与探测
        let mut off = minimal_config();
        off.health_check_interval_secs = 0;
        off.health_check_host = String::new();
        assert!(off.validate().is_ok());

        // 启用时：合法裸主机名
        let mut ok = minimal_config();
        ok.health_check_interval_secs = 30;
        ok.health_check_host = "cp.cloudflare.com".into();
        assert!(ok.validate().is_ok());

        // 启用时：空 / scheme / 路径 / 多余空白都必须被拒——
        // 否则每次探测必然失败，阈值一到所有上游被标死亡。
        let bad_hosts = [
            "",
            "   ",
            "https://cp.cloudflare.com",
            "http://example.com/health",
            "example.com/health",
            "example.com?x=1",
            "example.com#frag",
            "exa mple.com",
        ];
        for host in bad_hosts {
            let mut cfg = minimal_config();
            cfg.health_check_interval_secs = 30;
            cfg.health_check_host = host.into();
            let err = cfg.validate().unwrap_err().to_string();
            assert!(
                err.contains("health_check_host"),
                "host={host:?} 应被拒，got: {err}"
            );
        }

        // 旧键 health_check_url 仍可通过 alias 读入，且不被 unknown 检查误报
        let raw = r#"
health_check_url = "cp.cloudflare.com"
[[upstream]]
id = "u1"
addr = "127.0.0.1:1080"
"#;
        let cfg: Config = toml::from_str(raw).unwrap();
        assert_eq!(cfg.health_check_host, "cp.cloudflare.com");
        assert!(
            unknown_config_keys(raw, &cfg).is_empty(),
            "旧键不应误报 unknown"
        );
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn health_check_timeout_required_when_enabled() {
        // 禁用时（interval=0）timeout 不参与探测，填 0 也无妨
        let mut off = minimal_config();
        off.health_check_interval_secs = 0;
        off.health_check_timeout_secs = 0;
        assert!(off.validate().is_ok());

        // 启用时 timeout=0 必须被拒：deadline 立即到期，全部上游被误判死亡
        let mut cfg = minimal_config();
        cfg.health_check_interval_secs = 30;
        cfg.health_check_timeout_secs = 0;
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("health_check_timeout_secs"),
            "timeout=0 应被拒，got: {err}"
        );

        // 启用时正值正常通过
        let mut ok = minimal_config();
        ok.health_check_interval_secs = 30;
        ok.health_check_timeout_secs = 1;
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn udp_sniff_max_total_bytes_validation() {
        let mut ok = minimal_config();
        ok.udp_sniff_max_total_bytes = 8 * 1024 * 1024;
        assert!(ok.validate().is_ok());

        // 下限 = 单会话缓存上限 64KiB：再小则一个 pending 都可能放不下
        let mut edge = minimal_config();
        edge.udp_sniff_max_total_bytes = 64 * 1024;
        assert!(edge.validate().is_ok());

        let mut too_small = minimal_config();
        too_small.udp_sniff_max_total_bytes = 64 * 1024 - 1;
        let err = too_small.validate().unwrap_err().to_string();
        assert!(err.contains("udp_sniff_max_total_bytes"), "{err}");
    }

    #[test]
    fn validate_rejects_startup_only_config_errors() {
        // 1. 空 / 重复 upstream.id
        let mut empty_id = minimal_config();
        empty_id.upstream[0].id = "   ".into();
        assert!(empty_id.validate().is_err());

        let mut dup_id = minimal_config();
        dup_id.upstream.push(UpstreamConfig {
            id: dup_id.upstream[0].id.clone(),
            alias: None,
            addr: "127.0.0.1:1081".parse().unwrap(),
            groups: None,
            gain: default_gain(),
            ipv6_capable: true,
        });
        assert!(dup_id.validate().is_err());

        // 2. port_forward.remote 非法（如域名）
        let mut bad_remote = minimal_config();
        bad_remote.port_forward.push(PortForward {
            name: None,
            bind: "127.0.0.1:5353".into(),
            remote: "dns.google:53".into(),
            network: PortForwardProto::Udp,
        });
        assert!(bad_remote.validate().is_err());

        // 3. 双栈 listen [::]:10810 与 port_forward 0.0.0.0:10810 冲突（与宿主 bindv6only 无关）
        let mut dual_stack_conflict = minimal_config();
        dual_stack_conflict.listen = "[::]:10810".into();
        dual_stack_conflict.port_forward.push(PortForward {
            name: None,
            bind: "0.0.0.0:10810".into(),
            remote: "8.8.8.8:53".into(),
            network: PortForwardProto::Udp,
        });
        assert!(dual_stack_conflict.validate().is_err());

        // tproxy 总是以 IPV6_V6ONLY=true 绑定 IPv6，IPv4-mapped IPv6 地址必定无法绑定
        let mut bad_mapped_listen = minimal_config();
        bad_mapped_listen.listen = "[::ffff:127.0.0.1]:10810".into();
        assert!(bad_mapped_listen.validate().is_err());

        // 4. 非法 log_level
        let mut bad_log = minimal_config();
        bad_log.log_level = Some("xtp_rs=[broken".into());
        assert!(bad_log.validate().is_err());

        let mut good_log = minimal_config();
        good_log.log_level = Some("info,xtp_rs=debug".into());
        assert!(good_log.validate().is_ok());

        // 5. force_direct_ips / force_socks5_ips 非法条目
        let mut bad_direct_ip = minimal_config();
        bad_direct_ip.force_direct_ips = vec!["not-an-ip".into()];
        assert!(bad_direct_ip.validate().is_err());

        let mut bad_socks5_ip = minimal_config();
        bad_socks5_ip.force_socks5_ips = vec!["10.0.0.0/99".into()];
        assert!(bad_socks5_ip.validate().is_err());
    }

    #[test]
    fn duplicate_port_forward_bind_is_rejected() {
        let mut cfg = minimal_config();
        for (bind, network) in [
            ("127.0.0.1:5353", PortForwardProto::Tcp),
            ("127.0.0.1:5353", PortForwardProto::Both),
        ] {
            cfg.port_forward.push(PortForward {
                name: None,
                bind: bind.into(),
                remote: "8.8.8.8:53".into(),
                network,
            });
        }
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("conflicts with port-forward bind"), "{err}");
    }

    #[test]
    fn port_forward_wildcard_overlap_is_rejected() {
        for (a, b, net_a, net_b) in [
            (
                "0.0.0.0:5353",
                "127.0.0.1:5353",
                PortForwardProto::Tcp,
                PortForwardProto::Tcp,
            ),
            (
                "127.0.0.1:5353",
                "0.0.0.0:5353",
                PortForwardProto::Udp,
                PortForwardProto::Both,
            ),
            (
                "[::]:5353",
                "[::1]:5353",
                PortForwardProto::Udp,
                PortForwardProto::Udp,
            ),
        ] {
            let mut cfg = minimal_config();
            cfg.port_forward.push(PortForward {
                name: None,
                bind: a.into(),
                remote: "8.8.8.8:53".into(),
                network: net_a,
            });
            cfg.port_forward.push(PortForward {
                name: None,
                bind: b.into(),
                remote: "1.1.1.1:53".into(),
                network: net_b,
            });
            assert!(
                cfg.validate().is_err(),
                "{a} ({net_a:?}) 与 {b} ({net_b:?}) 同端口同族重叠，应被拒绝"
            );
        }
    }

    #[test]
    fn port_forward_distinct_protocol_or_address_is_accepted() {
        for (a, b, net_a, net_b) in [
            (
                "127.0.0.1:5353",
                "127.0.0.1:5353",
                PortForwardProto::Tcp,
                PortForwardProto::Udp,
            ),
            (
                "127.0.0.1:5353",
                "127.0.0.1:5354",
                PortForwardProto::Tcp,
                PortForwardProto::Tcp,
            ),
            (
                "127.0.0.1:5353",
                "192.168.1.1:5353",
                PortForwardProto::Tcp,
                PortForwardProto::Tcp,
            ),
            (
                "127.0.0.1:5353",
                "[::1]:5353",
                PortForwardProto::Tcp,
                PortForwardProto::Tcp,
            ),
        ] {
            let mut cfg = minimal_config();
            cfg.port_forward.push(PortForward {
                name: None,
                bind: a.into(),
                remote: "8.8.8.8:53".into(),
                network: net_a,
            });
            cfg.port_forward.push(PortForward {
                name: None,
                bind: b.into(),
                remote: "1.1.1.1:53".into(),
                network: net_b,
            });
            assert!(
                cfg.validate().is_ok(),
                "{a} ({net_a:?}) 与 {b} ({net_b:?}) 协议或地址不冲突，应允许"
            );
        }
    }

    #[test]
    fn validate_port_forward_wildcard_and_specific_overlap_rules() {
        let make_cfg = |listen: &str, bind: &str| {
            let mut cfg = minimal_config();
            cfg.listen = listen.into();
            cfg.port_forward.push(PortForward {
                name: None,
                bind: bind.into(),
                remote: "8.8.8.8:53".into(),
                network: PortForwardProto::Tcp,
            });
            cfg
        };

        // 可静态判定的确定性同端口冲突 -> 拒绝
        for (listen, bind) in [
            ("0.0.0.0:10810", "127.0.0.1:10810"),
            ("127.0.0.1:10810", "0.0.0.0:10810"),
            ("[::]:10810", "127.0.0.1:10810"),
            ("[::]:10810", "[::1]:10810"),
            ("[::1]:10810", "[::]:10810"),
        ] {
            assert!(
                make_cfg(listen, bind).validate().is_err(),
                "listen={listen} 与 bind={bind} 存在静态地址重叠，应被拒绝"
            );
        }

        // 两个不同的具体地址同端口、IPv4 通配与纯 IPv6 同端口，以及依赖内核 bindv6only
        // 默认值的组合（IPv4 TPROXY + 同端口 [::] 转发、转发侧 ::ffff:*）-> 不静态拒绝，交由 bind() 判定
        for (listen, bind) in [
            ("127.0.0.1:10810", "192.168.1.1:10810"),
            ("127.0.0.1:10810", "[::1]:10810"),
            ("0.0.0.0:10810", "[::1]:10810"),
            ("0.0.0.0:10810", "[::]:10810"),
            ("127.0.0.1:10810", "[::]:10810"),
            ("0.0.0.0:10810", "[::ffff:127.0.0.1]:5353"),
        ] {
            assert!(
                make_cfg(listen, bind).validate().is_ok(),
                "listen={listen} 与 bind={bind} 不应被 --check 静态拒绝"
            );
        }
    }
}
