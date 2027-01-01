use anyhow::{Context, Result, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use iptrie::{IpPrefix, Ipv4RTrieSet, Ipv6RTrieSet};
use maxminddb::Reader;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;

#[allow(unused_imports)]
use tracing::{debug, error, info, trace, warn};

#[cfg(feature = "geosite")]
use crate::geosite::{GeoSite, GeoSiteList};
#[cfg(feature = "geosite")]
use prost::Message;
#[cfg(feature = "geosite-regex")]
use regex_automata::meta::Regex;

use crate::cli::{Config, PortForwardProto, ProxyMode, parse_listen_addr};
use crate::sniff::udp::UdpSnifferEngine;
use crate::sniff::{Sniffer, build_sniffers, build_udp_sniffers};
use crate::socket_factory::{
    bind_port_forward_udp_listener, bind_tcp_listener, create_tproxy_tcp_listeners,
    create_tproxy_udp_sockets,
};
use crate::tcp::{run_socks5_in_accept_loop, run_tcp_port_forward, tcp_accept_loop};
use crate::udp::{UdpRuntime, run_udp_gc_loop, run_udp_loop, run_udp_port_forward};
use crate::upstream::{
    Upstream, UpstreamSet, run_health_check_task, run_relative_score_task, run_score_printer,
};
use crate::util::{
    TaskGuard, build_ip_tries, canonical_domain, domain_matches_suffix, parse_ip_net_list,
    parse_ip_or_cidr, warn_if_splice_with_forwarding,
};

#[derive(Debug, Clone)]
pub struct DomainRouteTable {
    exact: HashMap<String, String>,
    suffixes: Vec<(String, String)>,
}

impl DomainRouteTable {
    pub fn lookup(&self, domain: &str) -> Option<&str> {
        let domain = canonical_domain(domain);
        if let Some(group) = self.exact.get(&domain) {
            return Some(group);
        }
        for (suffix, group) in &self.suffixes {
            if domain_matches_suffix(&domain, suffix) {
                return Some(group);
            }
        }
        None
    }
}

/// 基于 CIDR 最长前缀匹配的客户端路由表。
#[derive(Debug, Clone)]
pub struct ClientCidrRoutes<T: Clone> {
    v4: Vec<(Ipv4Net, T)>,
    v6: Vec<(Ipv6Net, T)>,
}

impl<T: Clone> Default for ClientCidrRoutes<T> {
    fn default() -> Self {
        Self {
            v4: Vec::new(),
            v6: Vec::new(),
        }
    }
}

impl<T: Clone> ClientCidrRoutes<T> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, net: IpNet, value: T) {
        match net {
            IpNet::V4(v4) => self.v4.push((v4, value)),
            IpNet::V6(v6) => self.v6.push((v6, value)),
        }
    }

    /// 按前缀长度从大到小排序，保证 lookup 时优先命中更具体的网段。
    pub fn finalize(&mut self) {
        self.v4
            .sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix_len()));
        self.v6
            .sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix_len()));
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<&T> {
        match ip {
            IpAddr::V4(ip) => self
                .v4
                .iter()
                .find(|(net, _)| net.contains(&ip))
                .map(|(_, v)| v),
            IpAddr::V6(ip) => self
                .v6
                .iter()
                .find(|(net, _)| net.contains(&ip))
                .map(|(_, v)| v),
        }
    }

    /// 按前缀长度从长到短遍历所有包含 `ip` 的网段，对每个值执行 `f`，
    /// 返回首个非 `None` 结果（"逐表回退"式查找，命中即短路）。
    ///
    /// 与 [`Self::lookup`]（最长前缀单命中）不同，命中更具体的网段后若
    /// `f` 返回 `None`，仍会继续尝试更宽网段的值，例如：`/32` 表只覆盖
    /// 它显式列出的域名，未列出的域名回退到 `/24` 表。
    ///
    /// 顺序保证与 [`Self::lookup`] 的优先级一样，依赖 [`Self::finalize`]
    /// 的前缀长度排序，须先调用。闭包静态派发、迭代器全程在栈上、无堆
    /// 分配，适合代理热路径。站点级路由表条目极少，线性扫描开销可忽略。
    ///
    /// 闭包参数生命周期须绑定到 `&self`：`f` 返回的引用允许从表中借用
    /// （如 `|t| t.lookup(domain)` 返回 `&str`）。若写成高阶签名
    /// `impl FnMut(&T) -> Option<R>`，`R` 无法捕获高阶区域，该形态编译不过。
    pub fn find_map_matching<'a, R>(
        &'a self,
        ip: IpAddr,
        mut f: impl FnMut(&'a T) -> Option<R>,
    ) -> Option<R> {
        match ip {
            IpAddr::V4(ip) => self
                .v4
                .iter()
                .filter(|(net, _)| net.contains(&ip))
                .find_map(|(_, v)| f(v)),
            IpAddr::V6(ip) => self
                .v6
                .iter()
                .filter(|(net, _)| net.contains(&ip))
                .find_map(|(_, v)| f(v)),
        }
    }
}

/// 客户端 IP 路由表：基于 CIDR 最长前缀匹配，映射到 upstream 分组名。
pub type ClientIpRoutes = ClientCidrRoutes<String>;

/// 客户端域名路由表：基于 CIDR 最长前缀匹配，映射到域名路由表。
pub type ClientDomainRoutes = ClientCidrRoutes<DomainRouteTable>;

/// 客户端目的 IP 路由表：外层按客户端 CIDR 最长前缀匹配，
/// 内层按目的 IP/CIDR 最长前缀匹配，映射到 upstream 分组名。
pub type ClientDstIpRoutes = ClientCidrRoutes<ClientIpRoutes>;

/// 编译后的域名集合，支持精确匹配和后缀匹配。
/// 配置格式：
/// - `.example.com` → 后缀匹配（匹配 example.com 及所有子域名）
/// - `example.com` → 精确匹配
///
/// 内部使用两个 HashSet，后缀匹配通过逐标签迭代实现，天然去重。
#[derive(Default)]
struct DomainSet {
    exact: HashSet<String>,
    suffixes: HashSet<String>,
}

impl DomainSet {
    fn compile(domains: &[String]) -> Self {
        let mut exact = HashSet::new();
        let mut suffixes = HashSet::new();
        for raw in domains {
            if let Some(stripped) = raw.strip_prefix('.') {
                let norm = canonical_domain(stripped);
                if norm.is_empty() {
                    warn!(raw = %raw, "invalid suffix domain pattern, skipping");
                    continue;
                }
                suffixes.insert(norm);
            } else {
                let norm = canonical_domain(raw);
                if norm.is_empty() {
                    warn!(raw = %raw, "invalid exact domain pattern, skipping");
                    continue;
                }
                exact.insert(norm);
            }
        }
        DomainSet { exact, suffixes }
    }

    fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.suffixes.is_empty()
    }

    fn matches_canonical(&self, domain: &str) -> bool {
        if self.exact.contains(domain) {
            return true;
        }
        let mut candidate = domain;
        loop {
            if self.suffixes.contains(candidate) {
                return true;
            }
            match candidate.find('.') {
                Some(pos) => candidate = &candidate[pos + 1..],
                None => return false,
            }
        }
    }
}

pub struct AppRuntime {
    pub proxy_mode: AtomicU8,
    pub udp: Arc<UdpRuntime>,
    pub client_routes: ClientIpRoutes,
    pub client_domain_routes: ClientDomainRoutes,
    pub client_dst_ip_routes: ClientDstIpRoutes,
}

#[cfg(feature = "geosite")]
type GeositeIndex = HashMap<String, Vec<crate::geosite::Domain>>;

#[cfg(feature = "geosite")]
struct CompiledGeositeTag {
    exact: HashSet<String>,
    suffixes: HashSet<String>,
    plain: Vec<String>,
    #[cfg(feature = "geosite-regex")]
    regexes: Vec<Regex>,
}

#[cfg(feature = "geosite")]
type CompiledGeosite = HashMap<String, CompiledGeositeTag>;

/// MMDB 最小解码结构：只取 country.iso_code，跳过 continent/names/traits 等。
#[derive(Deserialize)]
struct MinimalMmdb<'a> {
    #[serde(borrow, default)]
    country: MinimalCountry<'a>,
}

#[derive(Deserialize, Default)]
struct MinimalCountry<'a> {
    #[serde(borrow, default)]
    iso_code: Option<&'a str>,
}

async fn load_ip_list_from_file(
    base: Vec<String>,
    path: Option<&str>,
    field_name: &str,
) -> Result<Vec<String>> {
    let Some(p) = path else { return Ok(base) };
    let content = tokio::fs::read_to_string(p)
        .await
        .with_context(|| format!("failed to read {field_name} '{p}'"))?;
    let mut list = base;
    list.extend(
        content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.trim().to_string()),
    );
    Ok(list)
}

fn normalize_domain(domain: Option<&str>) -> Option<String> {
    domain.map(canonical_domain)
}

/// 缓存满时的全表清理最小间隔（毫秒）。
const CACHE_PRUNE_MIN_INTERVAL_MS: u64 = 1000;

/// Key = 目标 IP。
///
/// 只缓存完全由 IP 决定的结果（force_socks5_ips / force_direct_ips /
/// direct_countries / GeoIP）：域名规则在 cache 之前执行且不写缓存，所以同一
/// 个 IP 无论带不带域名、带哪个域名，落进缓存的值都一样，key 里放域名只会
/// 让一条连接（sniff 前后各判一次）写成两条。
/// Value = (是否直连, 写入时间)。
type DirectCache = DashMap<IpAddr, (bool, Instant)>;

/// Key = (客户端 IP, 目标 IP, 规范化域名)。需要客户端 IP 是因为 upstream 选择
/// 依赖 client_routes / client_domain_routes / client_dst_ip_routes，不同客户端可能路由到不同分组。
/// Value = (选中的 upstream, 写入时间)。
type UpstreamCache = DashMap<(IpAddr, IpAddr, Option<String>), (Arc<Upstream>, Instant)>;

pub struct AppState {
    pub mmdb: Option<Arc<Reader<Vec<u8>>>>,
    pub config: Config,
    pub config_path: String,
    pub force_direct_v4: Ipv4RTrieSet,
    pub force_direct_v6: Ipv6RTrieSet,
    pub force_socks5_v4: Ipv4RTrieSet,
    pub force_socks5_v6: Ipv6RTrieSet,
    force_direct_domains: DomainSet,
    force_socks5_domains: DomainSet,
    pub sniffers: Vec<Arc<dyn Sniffer>>,
    pub udp_sniffers: Vec<Arc<dyn UdpSnifferEngine>>,
    pub upstreams: UpstreamSet,
    pub tcp_listeners: TaskGuard,
    pub udp_listeners: TaskGuard,
    pub port_forwards: TaskGuard,
    pub socks5_in_listeners: TaskGuard,
    pub upstream_scores: TaskGuard,
    pub tcp_handlers: TaskGuard,
    pub health_check: TaskGuard,
    pub udp_gc: TaskGuard,
    pub score_printer: TaskGuard,
    pub relative_score: TaskGuard,
    pub runtime: Arc<AppRuntime>,
    direct_cache: DirectCache,
    route_cache_ttl: Duration,
    upstream_cache: UpstreamCache,
    /// 上次"满则全表清理"的时刻（进程内单调毫秒）；0 = 还没清过。
    /// 两个缓存各自一个时间戳：共用会让先到者长期抢走清理资格，另一个得不到清理。
    last_direct_prune_ms: portable_atomic::AtomicU64,
    last_upstream_prune_ms: portable_atomic::AtomicU64,
    /// 测试用可控时钟：(基准 Instant, 毫秒偏移)。`None` 时用 `Instant::now()`。
    /// 缓存 TTL 的比较全部走 `cache_now()`，这样"命中是否续期"这类时序断言不必
    /// 依赖墙钟，生产侧又保留 Instant 的单调性与亚秒精度。
    #[cfg(test)]
    cache_clock: Option<(Instant, Arc<std::sync::atomic::AtomicU64>)>,
    #[cfg(feature = "geosite")]
    compiled_geosite: Option<CompiledGeosite>,
}

fn ipv4_trie_contains(trie: &Ipv4RTrieSet, ip: &Ipv4Addr) -> bool {
    trie.lookup(ip).len() != 0
}

fn ipv6_trie_contains(trie: &Ipv6RTrieSet, ip: &Ipv6Addr) -> bool {
    trie.lookup(ip).len() != 0
}

#[cfg(feature = "geosite")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GeositeDomainType {
    Plain,
    Regex,
    Domain,
    Full,
    Unknown(i32),
}

#[cfg(feature = "geosite")]
impl From<i32> for GeositeDomainType {
    fn from(value: i32) -> Self {
        match value {
            0 => Self::Plain,
            1 => Self::Regex,
            2 => Self::Domain,
            3 => Self::Full,
            other => Self::Unknown(other),
        }
    }
}

#[cfg(feature = "geosite")]
fn compile_geosite(index: &GeositeIndex) -> CompiledGeosite {
    index
        .iter()
        .map(|(tag, rules)| {
            let mut exact = HashSet::new();
            let mut suffixes = HashSet::new();
            let mut plain = Vec::new();
            #[cfg(feature = "geosite-regex")]
            let mut regexes = Vec::new();
            #[cfg(not(feature = "geosite-regex"))]
            let mut skipped_regex = 0usize;

            for rule in rules {
                match GeositeDomainType::from(rule.r#type) {
                    GeositeDomainType::Full => {
                        let value = canonical_domain(&rule.value);
                        if !value.is_empty() {
                            exact.insert(value);
                        }
                    }
                    GeositeDomainType::Domain => {
                        let value = canonical_domain(&rule.value);
                        if !value.is_empty() {
                            suffixes.insert(value);
                        }
                    }
                    GeositeDomainType::Plain => {
                        let value = canonical_domain(&rule.value);
                        if !value.is_empty() {
                            plain.push(value);
                        }
                    }
                    GeositeDomainType::Regex => {
                        // 正则语法对大小写/前导点敏感（如 \S 变成 \s、.+ 被
                        // 去掉前导点变非法），不能走 canonical_domain。
                        if rule.value.is_empty() {
                            continue;
                        }
                        #[cfg(feature = "geosite-regex")]
                        match Regex::new(&rule.value) {
                            Ok(re) => regexes.push(re),
                            Err(e) => warn!(
                                tag = %tag,
                                pattern = %rule.value,
                                error = %e,
                                "invalid geosite regex rule, skipping"
                            ),
                        }
                        #[cfg(not(feature = "geosite-regex"))]
                        {
                            skipped_regex += 1;
                        }
                    }
                    GeositeDomainType::Unknown(ty) => {
                        warn!(
                            tag = %tag,
                            rule_type = ty,
                            value = %rule.value,
                            "unknown geosite rule type, skipping"
                        );
                    }
                }
            }

            #[cfg(not(feature = "geosite-regex"))]
            if skipped_regex > 0 {
                warn!(
                    tag = %tag,
                    count = skipped_regex,
                    "geosite regex rules skipped: rebuild with `geosite-regex` feature to enable"
                );
            }

            (
                tag.clone(),
                CompiledGeositeTag {
                    exact,
                    suffixes,
                    plain,
                    #[cfg(feature = "geosite-regex")]
                    regexes,
                },
            )
        })
        .collect()
}

#[cfg(feature = "geosite")]
fn compiled_geosite_contains(compiled: &CompiledGeosite, tag: &str, domain: &str) -> bool {
    let Some(ct) = compiled.get(tag) else {
        return false;
    };

    let domain = canonical_domain(domain);

    if ct.exact.contains(&domain) {
        return true;
    }

    if ct.suffixes.contains(&domain) {
        return true;
    }
    for (i, ch) in domain.char_indices() {
        if ch == '.' && ct.suffixes.contains(&domain[i + 1..]) {
            return true;
        }
    }

    for plain in &ct.plain {
        if domain.contains(plain) {
            return true;
        }
    }

    #[cfg(feature = "geosite-regex")]
    for re in &ct.regexes {
        if re.is_match(&domain) {
            return true;
        }
    }

    false
}

impl AppState {
    /// 路由缓存的当前时刻。测试可通过 `for_test_with_cache_clock` 注入基准 + 偏移，
    /// 生产侧直接用 `Instant::now()`：单调、含亚秒精度，不受系统校时影响。
    fn cache_now(&self) -> Instant {
        #[cfg(test)]
        if let Some((base, offset)) = &self.cache_clock {
            let ms = offset.load(std::sync::atomic::Ordering::Relaxed);
            return base.checked_add(Duration::from_millis(ms)).unwrap_or(*base);
        }
        Instant::now()
    }

    /// 直连/代理判定是否需要域名 sniff（force_*_domains 与 geosite 仅在 smart 模式下生效）。
    ///
    /// global / bypass 模式下 `should_direct` 会在域名规则之前直接短路返回，
    /// 再做嗅探只会让服务端先发数据的协议（SSH / SMTP 等）白等超时。
    pub fn need_geosite_sniff(&self) -> bool {
        if !matches!(
            ProxyMode::from_u8(self.runtime.proxy_mode.load(Ordering::Relaxed)),
            ProxyMode::Smart,
        ) {
            return false;
        }

        // force_direct_domains / force_socks5_domains 也需要域名才能匹配
        if !self.force_direct_domains.is_empty() || !self.force_socks5_domains.is_empty() {
            return true;
        }

        #[cfg(feature = "geosite")]
        if self.compiled_geosite.is_some()
            && (!self.config.proxy_geosite_tags.is_empty()
                || !self.config.direct_geosite_tags.is_empty())
        {
            return true;
        }
        false
    }

    /// client_domain_routes 是否需要域名 sniff（只在代理路径上需要）
    pub fn need_upstream_domain_sniff(&self, client_ip: IpAddr) -> bool {
        !self.config.client_domain_routes.is_empty()
            && self
                .runtime
                .client_domain_routes
                .lookup(client_ip)
                .is_some()
    }

    /// 根据客户端 IP、目的 IP 和可选域名查找 upstream group。
    ///
    /// 优先级：目的 IP 路由 client_dst_ip_routes > 域名路由 client_domain_routes
    /// （仅在提供域名时）> 客户端 IP 路由 client_routes > "default"。
    ///
    /// client_dst_ip_routes 与 client_domain_routes 均为"客户端前缀从长到短
    /// 逐表查找，首个内层命中即胜出"：更具体的客户端网段只覆盖它显式列出的
    /// 目的 IP / 域名，未列出的回退到更宽网段的表（如 /32 未命中回退 /24）。
    /// client_routes 的值是叶子分组名，不存在"内层未命中"，
    /// 最长前缀单命中即最终结果。
    pub fn lookup_upstream_group(
        &self,
        client_ip: IpAddr,
        dst_ip: IpAddr,
        domain: Option<&str>,
    ) -> &str {
        if let Some(group) = self
            .runtime
            .client_dst_ip_routes
            .find_map_matching(client_ip, |t| t.lookup(dst_ip))
        {
            return group.as_str();
        }
        if let Some(domain_str) = domain {
            self.runtime
                .client_domain_routes
                .find_map_matching(client_ip, |t| t.lookup(domain_str))
                .or_else(|| {
                    self.runtime
                        .client_routes
                        .lookup(client_ip)
                        .map(|s| s.as_str())
                })
                .unwrap_or("default")
        } else {
            self.runtime
                .client_routes
                .lookup(client_ip)
                .map_or("default", |s| s.as_str())
        }
    }

    /// 仅凭代理模式做出的直连预判（Global → 代理，Bypass → 直连，Smart → 无法决定）。
    ///
    /// `should_direct` 与 `domain_direct_verdict` 共用这一处：两份各自 match 模式时，
    /// 将来新增模式只改一处就会让 tproxy 路径与 socks5 域名路径分叉。
    fn mode_verdict(&self) -> Option<bool> {
        match ProxyMode::from_u8(self.runtime.proxy_mode.load(Ordering::Relaxed)) {
            ProxyMode::Global => Some(false),
            ProxyMode::Bypass => Some(true),
            ProxyMode::Smart => None,
        }
    }

    /// 仅凭模式与域名规则做出的直连预判。
    ///
    /// 返回 `Some(true)` 表示直连、`Some(false)` 表示代理、`None` 表示域名规则
    /// 无法决定（还需要目标 IP 才能继续判）。
    ///
    /// socks5 入站的域名目标（ATYP=0x03）先用它决定要不要做本地 DNS 解析：
    /// 只有 `None` 才需要解析。域名规则永不写缓存，因此这里也不碰缓存。
    pub fn domain_direct_verdict(&self, domain: &str) -> Option<bool> {
        if let Some(verdict) = self.mode_verdict() {
            debug!(%domain, verdict, "force by proxy mode");
            return Some(verdict);
        }

        let canonical = canonical_domain(domain);
        if self.force_socks5_domains.matches_canonical(&canonical) {
            debug!(%domain, "force proxy (force_socks5_domains)");
            return Some(false);
        }
        if self.force_direct_domains.matches_canonical(&canonical) {
            debug!(%domain, "force direct (force_direct_domains)");
            return Some(true);
        }

        #[cfg(feature = "geosite")]
        if let Some(compiled) = &self.compiled_geosite {
            for tag in &self.config.proxy_geosite_tags {
                if compiled_geosite_contains(compiled, tag, domain) {
                    debug!(%domain, %tag, "force proxy (geosite)");
                    return Some(false);
                }
            }
            for tag in &self.config.direct_geosite_tags {
                if compiled_geosite_contains(compiled, tag, domain) {
                    debug!(%domain, %tag, "force direct (geosite)");
                    return Some(true);
                }
            }
        }

        None
    }

    /// 判断目标 IP 是否应直连。
    ///
    /// 模式取自 `self.runtime.proxy_mode`（每个 `AppState` 一份，随 generation
    /// 原子替换），不是进程级全局：测试各自持有独立 `AppState`，改模式互不影响。
    /// Global/Bypass 下直接短路返回，否则进入智能规则匹配。
    pub fn should_direct(&self, ip: IpAddr, domain: Option<&str>) -> bool {
        // 有域名时，模式短路与域名规则先走 domain_direct_verdict；
        // 没有域名时只看模式。
        let verdict = match domain {
            Some(domain) => self.domain_direct_verdict(domain),
            None => self.mode_verdict(),
        };
        if let Some(verdict) = verdict {
            return verdict;
        }

        // 关掉缓存时（ttl=0 或 route_cache_max=0）连 map 都不碰：两者都是"不
        // 缓存"的意思，让读写路径直接短路，不必靠 insert 里的满了判断兜住。
        let cache_active = !self.route_cache_ttl.is_zero() && self.config.route_cache_max > 0;

        // IP 规则：先查 cache（缓存 IP-only 决策），再执行显式 IP 规则
        if cache_active {
            if let Some(entry) = self.direct_cache.get(&ip) {
                if self.cache_now().saturating_duration_since(entry.1) < self.route_cache_ttl {
                    return entry.0;
                }
                drop(entry);
                self.direct_cache.remove(&ip);
            }
        }

        let result = match ip {
            IpAddr::V4(ipv4) => {
                if ipv4_trie_contains(&self.force_socks5_v4, &ipv4) {
                    false
                } else if ipv4_trie_contains(&self.force_direct_v4, &ipv4) {
                    true
                } else {
                    (self.config.direct_local_ip && is_must_direct_local_ip(ip))
                        || self.is_direct_country_ip(ip)
                }
            }
            IpAddr::V6(ipv6) => {
                if ipv6_trie_contains(&self.force_socks5_v6, &ipv6) {
                    false
                } else if ipv6_trie_contains(&self.force_direct_v6, &ipv6) {
                    true
                } else {
                    (self.config.direct_local_ip && is_must_direct_local_ip(ip))
                        || self.is_direct_country_ip(ip)
                }
            }
        };

        if cache_active {
            self.direct_cache_insert(ip, result);
        }
        result
    }

    /// 这个缓存满了，现在要不要做一次全表清理（每个缓存最多每秒一次）。
    ///
    /// 清理是 O(条数) 且逐个分片拿写锁；满载时每个新 key 都扫一遍，等于把"上限
    /// 保护"变成新的热点，因此按时间节流。
    ///
    /// 用 CAS 而不是 load→判断→store：节流窗口一到，并发到达的多个任务会读到
    /// 同一个旧时间戳、都认为自己该清，各跑一遍全表清理 —— 恰恰在最需要节流的
    /// 时刻失效。
    fn cache_prune_due(slot: &portable_atomic::AtomicU64, now_ms: u64) -> bool {
        // 0 是"还没清过"的哨兵
        let now = now_ms.max(1);
        let last = slot.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < CACHE_PRUNE_MIN_INTERVAL_MS {
            return false;
        }
        slot.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }

    /// 写入直连缓存；满了就不写（`route_cache_max` 是目标上限）。
    ///
    /// `len()` 判定与 `insert` 不是同一个原子操作，并发插入时可能短暂超出上限
    /// 若干条（超出量由并发数决定），且超出后会一直保持到过期——只是不会再继续
    /// 增长。要做到严格不超需要全局锁或改造缓存结构，代价不成比例。
    fn direct_cache_insert(&self, ip: IpAddr, direct: bool) {
        if self.direct_cache.len() >= self.config.route_cache_max {
            if !Self::cache_prune_due(&self.last_direct_prune_ms, crate::util::mono_ms()) {
                return;
            }
            let ttl = self.route_cache_ttl;
            let now = self.cache_now();
            self.direct_cache
                .retain(|_, v| now.saturating_duration_since(v.1) < ttl);
            // 清掉过期条目后仍满就放弃写入：否则新鲜条目只进不出，map 会随流量
            // 无限增长。
            if self.direct_cache.len() >= self.config.route_cache_max {
                return;
            }
        }
        self.direct_cache.insert(ip, (direct, self.cache_now()));
    }

    pub fn get_cached_upstream(
        &self,
        client_ip: IpAddr,
        target_ip: IpAddr,
        domain: Option<&str>,
    ) -> Option<Arc<Upstream>> {
        if self.route_cache_ttl.is_zero() || self.config.route_cache_max == 0 {
            return None;
        }
        let key = (client_ip, target_ip, normalize_domain(domain));
        if let Some(entry) = self.upstream_cache.get(&key) {
            if self.cache_now().saturating_duration_since(entry.1) < self.route_cache_ttl {
                return Some(Arc::clone(&entry.0));
            }
            drop(entry);
            self.upstream_cache.remove(&key);
        }
        None
    }

    pub fn cache_upstream(
        &self,
        client_ip: IpAddr,
        target_ip: IpAddr,
        domain: Option<&str>,
        up: &Arc<Upstream>,
    ) {
        if self.route_cache_ttl.is_zero() || self.config.route_cache_max == 0 {
            return;
        }
        if self.upstream_cache.len() >= self.config.route_cache_max {
            if !Self::cache_prune_due(&self.last_upstream_prune_ms, crate::util::mono_ms()) {
                return;
            }
            let ttl = self.route_cache_ttl;
            let now = self.cache_now();
            self.upstream_cache
                .retain(|_, v| now.saturating_duration_since(v.1) < ttl);
            // 同 direct_cache：满就放弃写入。
            if self.upstream_cache.len() >= self.config.route_cache_max {
                return;
            }
        }
        self.upstream_cache.insert(
            (client_ip, target_ip, normalize_domain(domain)),
            (Arc::clone(up), self.cache_now()),
        );
    }

    pub fn remove_cached_upstream(
        &self,
        client_ip: IpAddr,
        target_ip: IpAddr,
        domain: Option<&str>,
    ) {
        self.upstream_cache
            .remove(&(client_ip, target_ip, normalize_domain(domain)));
    }

    pub fn is_direct_country_ip(&self, ip: IpAddr) -> bool {
        let mmdb = match self.mmdb.as_ref() {
            Some(reader) => reader,
            None => return false,
        };
        let lookup_result = match mmdb.lookup(ip) {
            Ok(r) => r,
            Err(_) => return false,
        };

        let record = match lookup_result.decode::<MinimalMmdb<'_>>() {
            Ok(Some(r)) => r,
            _ => return false,
        };

        record
            .country
            .iso_code
            .map(|code| {
                self.config
                    .direct_countries
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(code))
            })
            .unwrap_or(false)
    }

    pub fn socks5_credentials(&self) -> Option<(&str, &str)> {
        match (&self.config.socks5_user, &self.config.socks5_password) {
            (Some(u), Some(p)) => Some((u.as_str(), p.as_str())),
            _ => None,
        }
    }

    /// 入站 SOCKS5 认证凭据（客户端连我们）。
    ///
    /// 与 [`AppState::socks5_credentials`] 方向相反：那个是我们连上游用的。
    /// 两者都给才启用，否则视为不认证。
    pub fn socks5_in_credentials(&self) -> Option<(&str, &str)> {
        match (&self.config.socks5_in_user, &self.config.socks5_in_password) {
            (Some(u), Some(p)) => Some((u.as_str(), p.as_str())),
            _ => None,
        }
    }

    /// 停止当前 generation 的 listener、UDP runtime 和辅助任务。
    ///
    /// reload 时不断已有 TCP 连接，只停 listener 和辅助 task。
    ///
    /// 注意：旧 generation 的 `AppState` 会被存量 TCP 连接持有的 `Arc` 拖住，
    /// 不能指望它 drop 时靠 `TaskGuard::Drop` 收尾——不依赖 fd 的辅助任务必须在
    /// 这里显式停掉，否则 reload 后新旧两份同时跑（例如分数表会打印两张）。
    pub async fn shutdown_for_reload(&self, timeout: Duration) -> bool {
        let mut ok = true;
        // 1. 先停 listener / port-forward：不再 accept 新连接、不再创建新 UDP session
        ok &= self.tcp_listeners.shutdown(timeout).await;
        ok &= self.udp_listeners.shutdown(timeout).await;
        ok &= self.port_forwards.shutdown(timeout).await;
        ok &= self.socks5_in_listeners.shutdown(timeout).await;

        // 2. 停 GC，避免它和 runtime shutdown 并发操作 sessions/fake_udp
        ok &= self.udp_gc.shutdown(timeout).await;

        // 3. 再清理现有 UDP session：把还在跑的 recv loop 全部 cancel
        ok &= self.runtime.udp.shutdown(timeout).await;

        // 4. 停 score task（不依赖 fd，随时可停）
        ok &= self.upstream_scores.shutdown(timeout).await;
        ok &= self.relative_score.shutdown(timeout).await;
        ok &= self.score_printer.shutdown(timeout).await;

        // 5. 最后停 health check
        ok &= self.health_check.shutdown(timeout).await;

        if !ok {
            warn!(
                "some tasks did not exit within {:?}, they were aborted",
                timeout
            );
        }

        ok
    }

    /// 进程退出时完整 shutdown，包括已 accept 的 TCP handler
    pub async fn shutdown_for_exit(&self, timeout: Duration) -> bool {
        let mut ok = self.shutdown_for_reload(timeout).await;
        ok &= self.tcp_handlers.shutdown(timeout).await;
        ok
    }

    /// 从 Config 从头构建，MMDB 也重新加载
    pub async fn build(config: Config, config_path: String) -> Result<Self> {
        warn_if_splice_with_forwarding(config.splice).await;

        let mmdb = match config.mmdb_path.as_deref() {
            Some("") | None => {
                info!("MMDB is disabled");
                None
            }
            Some(path) => {
                let data = tokio::fs::read(path)
                    .await
                    .with_context(|| format!("failed to read MMDB file {}", path))?;
                let reader = Reader::from_source(data).context("invalid MMDB data")?;
                info!(path = %path, "MMDB loaded");
                Some(Arc::new(reader))
            }
        };

        let direct_list = load_ip_list_from_file(
            config.force_direct_ips.clone(),
            config.force_direct_ips_file.as_deref(),
            "force_direct_ips_file",
        )
        .await?;
        let socks5_list = load_ip_list_from_file(
            config.force_socks5_ips.clone(),
            config.force_socks5_ips_file.as_deref(),
            "force_socks5_ips_file",
        )
        .await?;

        let direct_nets =
            parse_ip_net_list(&direct_list).context("failed to parse force_direct_ips")?;
        let socks5_nets =
            parse_ip_net_list(&socks5_list).context("failed to parse force_socks5_ips")?;
        let (force_direct_v4, force_direct_v6) =
            build_ip_tries(&direct_nets).context("failed to build force_direct tries")?;
        let (force_socks5_v4, force_socks5_v6) =
            build_ip_tries(&socks5_nets).context("failed to build force_socks5 tries")?;

        let force_direct_domains = DomainSet::compile(&config.force_direct_domains);
        let force_socks5_domains = DomainSet::compile(&config.force_socks5_domains);

        let sniffers = build_sniffers(&config);
        let udp_sniffers = build_udp_sniffers(&config);
        let upstreams = config.build_upstream_set()?;

        let udp_runtime = Arc::new(UdpRuntime::new(Duration::from_secs(
            config.udp_session_timeout_secs,
        )));

        let proxy_mode = config.proxy_mode.as_u8();

        #[cfg(feature = "geosite")]
        let geosite: Option<Arc<GeositeIndex>> = if let Some(ref path) = config.geosite_path {
            use std::collections::HashSet;

            // Read the geosite.dat file
            let data = tokio::fs::read(path)
                .await
                .with_context(|| format!("failed to read geosite file: {}", path))?;

            // Decode the entire dataset
            let full = GeoSiteList::decode(data.as_slice())
                .with_context(|| "failed to decode geosite data")?;

            if tracing::enabled!(tracing::Level::TRACE) {
                for entry in &full.entry {
                    trace!("available geosite tag: {}", entry.country_code);
                }
            }

            // Collect needed tags (case‑insensitive)
            let needed_lower: HashSet<String> = config
                .proxy_geosite_tags
                .iter()
                .chain(config.direct_geosite_tags.iter())
                .map(|s| s.to_lowercase())
                .collect();

            // Filter entries: keep only those whose tag matches (case‑insensitive)
            let filtered_entries: Vec<GeoSite> = full
                .entry
                .into_iter()
                .filter(|e| needed_lower.contains(&e.country_code.to_lowercase()))
                .collect();

            // Warn about tags that were configured but not found in the data
            for tag in &config.proxy_geosite_tags {
                if !filtered_entries
                    .iter()
                    .any(|e| e.country_code.eq_ignore_ascii_case(tag))
                {
                    warn!("geosite tag not found in data: {}", tag);
                }
            }
            for tag in &config.direct_geosite_tags {
                if !filtered_entries
                    .iter()
                    .any(|e| e.country_code.eq_ignore_ascii_case(tag))
                {
                    warn!("geosite tag not found in data: {}", tag);
                }
            }

            let index: GeositeIndex = filtered_entries
                .into_iter()
                .map(|entry| (entry.country_code.to_lowercase(), entry.domain))
                .collect();

            Some(Arc::new(index))
        } else {
            None
        };

        // 原始索引只在编译期用一次，之后释放：它装的是这些 tag 的全部域名与属性，
        // 内容与编译副本（HashSet< 字符串 >）重复，同时常驻纯属白占内存。
        #[cfg(feature = "geosite")]
        let compiled_geosite = geosite.as_ref().map(|geo| compile_geosite(geo));
        #[cfg(feature = "geosite")]
        drop(geosite);

        #[cfg(not(feature = "geosite"))]
        {
            if config.geosite_path.is_some()
                || !config.proxy_geosite_tags.is_empty()
                || !config.direct_geosite_tags.is_empty()
            {
                warn!(
                    "geosite support is not compiled in, but geosite config is present; ignoring all geosite rules"
                );
            }
        }

        #[cfg(feature = "geosite")]
        if config.geosite_path.is_none()
            && (!config.proxy_geosite_tags.is_empty() || !config.direct_geosite_tags.is_empty())
        {
            warn!(
                "geosite tags are configured but geosite_path is empty; geosite routing is disabled"
            );
        }

        let client_routes = {
            let mut routes = ClientIpRoutes::new();
            for (ip_str, group) in &config.client_routes {
                let net = parse_ip_or_cidr(ip_str)
                    .with_context(|| format!("invalid client_routes ip/cidr '{}'", ip_str))?;
                routes.insert(net, group.clone());
            }
            routes.finalize();
            routes
        };

        let client_domain_routes = {
            let mut routes = ClientDomainRoutes::new();
            for (ip_str, domain_map) in &config.client_domain_routes {
                let net = parse_ip_or_cidr(ip_str).with_context(|| {
                    format!("invalid client_domain_routes ip/cidr '{}'", ip_str)
                })?;

                let mut exact = HashMap::new();
                let mut suffixes = Vec::with_capacity(domain_map.len());
                for (domain_key, group) in domain_map {
                    if let Some(stripped) = domain_key.strip_prefix('.') {
                        let suffix_norm = canonical_domain(stripped);
                        if suffix_norm.is_empty() {
                            bail!(
                                "empty suffix domain pattern '{}' in client_domain_routes for IP '{}'",
                                domain_key,
                                ip_str
                            );
                        }
                        suffixes.push((suffix_norm, group.clone()));
                    } else {
                        let exact_norm = canonical_domain(domain_key);
                        if exact_norm.is_empty() {
                            bail!(
                                "empty exact domain pattern '{}' in client_domain_routes for IP '{}'",
                                domain_key,
                                ip_str
                            );
                        }
                        exact.insert(exact_norm, group.clone());
                    }
                }
                // 按后缀长度降序，保证最长匹配优先；等长时按字典序，
                // 避免顺序依赖 HashMap 迭代随机性。
                suffixes.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
                routes.insert(net, DomainRouteTable { exact, suffixes });
            }
            routes.finalize();
            routes
        };

        let client_dst_ip_routes = {
            let mut routes = ClientDstIpRoutes::new();
            for (ip_str, dst_map) in &config.client_dst_ip_routes {
                let net = parse_ip_or_cidr(ip_str).with_context(|| {
                    format!("invalid client_dst_ip_routes ip/cidr '{}'", ip_str)
                })?;

                let mut inner = ClientIpRoutes::new();
                for (dst_str, group) in dst_map {
                    let dst_net = parse_ip_or_cidr(dst_str).with_context(|| {
                        format!(
                            "invalid client_dst_ip_routes dst ip/cidr '{}' for client '{}'",
                            dst_str, ip_str
                        )
                    })?;
                    inner.insert(dst_net, group.clone());
                }
                inner.finalize();
                routes.insert(net, inner);
            }
            routes.finalize();
            routes
        };

        let route_cache_ttl = Duration::from_secs(config.route_cache_ttl_secs);

        Ok(AppState {
            mmdb,
            config,
            config_path,
            force_direct_v4,
            force_direct_v6,
            force_socks5_v4,
            force_socks5_v6,
            force_direct_domains,
            force_socks5_domains,
            sniffers,
            udp_sniffers,
            upstreams,
            tcp_listeners: TaskGuard::new(),
            udp_listeners: TaskGuard::new(),
            port_forwards: TaskGuard::new(),
            socks5_in_listeners: TaskGuard::new(),
            upstream_scores: TaskGuard::new(),
            tcp_handlers: TaskGuard::new(),
            health_check: TaskGuard::new(),
            udp_gc: TaskGuard::new(),
            score_printer: TaskGuard::new(),
            relative_score: TaskGuard::new(),
            runtime: Arc::new(AppRuntime {
                proxy_mode: AtomicU8::new(proxy_mode),
                udp: udp_runtime,
                client_routes,
                client_domain_routes,
                client_dst_ip_routes,
            }),
            direct_cache: DashMap::new(),
            route_cache_ttl,
            upstream_cache: DashMap::new(),
            last_direct_prune_ms: portable_atomic::AtomicU64::new(0),
            last_upstream_prune_ms: portable_atomic::AtomicU64::new(0),
            #[cfg(test)]
            cache_clock: None,
            #[cfg(feature = "geosite")]
            compiled_geosite,
        })
    }

    /// 使用 `&Arc<Self>` 保证 self 就是任务所属的 generation
    pub async fn spawn_all_tasks(self: &Arc<Self>) -> Result<()> {
        self.spawn_listener_tasks()?;
        self.spawn_port_forward_tasks().await?;
        self.spawn_socks5_in_listener()?;

        if self.config.health_check_interval_secs > 0 {
            let state = Arc::clone(self);
            self.health_check
                .spawn(|cancel| run_health_check_task(state, cancel));
        }

        let relative = self.config.enable_relative_scoring;
        let all_upstreams: Vec<Arc<Upstream>> = self.upstreams.iter().cloned().collect();
        for up in &all_upstreams {
            let up = Arc::clone(up);
            self.upstream_scores
                .spawn(|cancel| up.run_score_task(relative, cancel));
        }

        // 相对评分模式：额外启动跨链路归一化任务，统一写入 tcp/quic 分数
        if relative {
            let state = Arc::clone(self);
            self.relative_score
                .spawn(|cancel| run_relative_score_task(state, cancel));
        }

        // 只要 interval > 0 就启动打印任务，不在 spawn 期读 tracing::enabled!(INFO)：
        // SIGHUP 重载时新 generation 的 spawn 早于日志过滤器热更新，若此时检查旧 filter，
        // 从 warn 热重载到 info 会导致分数打印任务永远起不来。实际打印门槛由
        // run_score_printer 内部每轮检查 tracing::enabled!(INFO) 兜住。
        let interval_secs = self.config.upstream_score_printer_interval_secs;
        if interval_secs > 0 {
            self.score_printer
                .spawn(|cancel| run_score_printer(all_upstreams, interval_secs, cancel));
        }

        let state = Arc::clone(self);
        self.udp_gc.spawn(|cancel| async move {
            run_udp_gc_loop(state, cancel).await;
        });

        Ok(())
    }

    fn spawn_listener_tasks(self: &Arc<Self>) -> Result<()> {
        let (listen_ip, listen_port) =
            parse_listen_addr(&self.config.listen).context("invalid listen address")?;
        let (tcp_v4, tcp_v6) = create_tproxy_tcp_listeners(listen_ip, listen_port)?;

        if let Some(l) = tcp_v4 {
            let listen_addr = l
                .local_addr()
                .context("failed to get TPROXY TCP (IPv4) listen address")?;
            info!("TPROXY TCP (IPv4) on 0.0.0.0:{}", listen_port);
            let state = Arc::clone(self);
            self.tcp_listeners.spawn(|cancel| async move {
                tcp_accept_loop(l, listen_addr, state, cancel).await
            });
        }

        if let Some(l) = tcp_v6 {
            let listen_addr = l
                .local_addr()
                .context("failed to get TPROXY TCP (IPv6) listen address")?;
            info!("TPROXY TCP (IPv6) on [::]:{}", listen_port);
            let state = Arc::clone(self);
            self.tcp_listeners.spawn(|cancel| async move {
                tcp_accept_loop(l, listen_addr, state, cancel).await
            });
        }

        if self.config.udp {
            let (udp_v4, udp_v6) = create_tproxy_udp_sockets(listen_ip, listen_port)?;

            if let Some(sock) = udp_v4 {
                info!("TPROXY UDP (IPv4) on 0.0.0.0:{}", listen_port);
                let state = Arc::clone(self);
                self.udp_listeners.spawn(|cancel| async move {
                    if let Err(e) = run_udp_loop(state, sock, cancel).await {
                        error!(
                            error = format!("{:#}", e),
                            "IPv4 UDP loop exited with error"
                        );
                    }
                });
            }

            if let Some(sock) = udp_v6 {
                info!("TPROXY UDP (IPv6) on [::]:{}", listen_port);
                let state = Arc::clone(self);
                self.udp_listeners.spawn(|cancel| async move {
                    if let Err(e) = run_udp_loop(state, sock, cancel).await {
                        error!(
                            error = format!("{:#}", e),
                            "IPv6 UDP loop exited with error"
                        );
                    }
                });
            }
        }

        Ok(())
    }

    async fn spawn_port_forward_tasks(self: &Arc<Self>) -> Result<()> {
        // 阶段1：先 bind 所有 socket，任一失败都不进入阶段2
        enum Prepared {
            Tcp {
                listener: tokio::net::TcpListener,
                remote: SocketAddr,
                name: String,
            },
            Udp {
                socket: Arc<tokio::net::UdpSocket>,
                bind: SocketAddr,
                remote: SocketAddr,
                name: String,
            },
            Both {
                tcp_listener: tokio::net::TcpListener,
                udp_socket: Arc<tokio::net::UdpSocket>,
                bind: SocketAddr,
                remote: SocketAddr,
                name: String,
            },
        }

        let mut prepared = Vec::with_capacity(self.config.port_forward.len());

        for pf in &self.config.port_forward {
            let bind_addr: SocketAddr = pf
                .bind
                .parse()
                .with_context(|| format!("invalid port-forward bind '{}'", pf.bind))?;
            let remote_addr: SocketAddr = pf
                .remote
                .parse()
                .with_context(|| format!("invalid port-forward remote '{}'", pf.remote))?;
            let name = pf.name.clone().unwrap_or_default();

            match pf.network {
                PortForwardProto::Tcp => {
                    let listener = bind_tcp_listener(
                        bind_addr, true,  // reuse_addr
                        false, // transparent
                        None,  // only_v6（沿用宿主 net.ipv6.bindv6only）
                        1024,  // backlog
                    )
                    .with_context(|| format!("port-forward TCP bind {}", bind_addr))?;
                    prepared.push(Prepared::Tcp {
                        listener,
                        remote: remote_addr,
                        name,
                    });
                }
                PortForwardProto::Udp => {
                    let socket = bind_port_forward_udp_listener(bind_addr)
                        .with_context(|| format!("port-forward UDP bind {}", bind_addr))?;
                    prepared.push(Prepared::Udp {
                        socket,
                        bind: bind_addr,
                        remote: remote_addr,
                        name,
                    });
                }
                PortForwardProto::Both => {
                    let tcp_listener = bind_tcp_listener(bind_addr, true, false, None, 1024)
                        .with_context(|| format!("port-forward TCP bind {}", bind_addr))?;
                    let udp_socket = bind_port_forward_udp_listener(bind_addr)
                        .with_context(|| format!("port-forward UDP bind {}", bind_addr))?;
                    prepared.push(Prepared::Both {
                        tcp_listener,
                        udp_socket,
                        bind: bind_addr,
                        remote: remote_addr,
                        name,
                    });
                }
            }
        }

        // 阶段2：全部 bind 成功后再统一 spawn，避免半启动
        for p in prepared {
            match p {
                Prepared::Tcp {
                    listener,
                    remote,
                    name,
                } => {
                    let state = Arc::clone(self);
                    self.port_forwards.spawn(|cancel| async move {
                        if let Err(e) = run_tcp_port_forward(listener, remote, state, cancel).await
                        {
                            error!(name = %name, error = format!("{:#}", e), "port-forward TCP error");
                        }
                    });
                }
                Prepared::Udp {
                    socket,
                    bind,
                    remote,
                    name,
                } => {
                    let state = Arc::clone(self);
                    self.port_forwards.spawn(|cancel| async move {
                        if let Err(e) =
                            run_udp_port_forward(socket, bind, remote, state, cancel).await
                        {
                            error!(name = %name, error = format!("{:#}", e), "port-forward UDP error");
                        }
                    });
                }
                Prepared::Both {
                    tcp_listener,
                    udp_socket,
                    bind,
                    remote,
                    name,
                } => {
                    let state_tcp = Arc::clone(self);
                    let state_udp = Arc::clone(self);
                    let name_tcp = name.clone();
                    let name_udp = name;

                    self.port_forwards.spawn(|cancel| async move {
                        if let Err(e) =
                            run_tcp_port_forward(tcp_listener, remote, state_tcp, cancel).await
                        {
                            error!(name = %name_tcp, error = format!("{:#}", e), "port-forward TCP(both) error");
                        }
                    });
                    self.port_forwards.spawn(|cancel| async move {
                        if let Err(e) =
                            run_udp_port_forward(udp_socket, bind, remote, state_udp, cancel).await
                        {
                            error!(name = %name_udp, error = format!("{:#}", e), "port-forward UDP(both) error");
                        }
                    });
                }
            }
        }

        Ok(())
    }

    /// 启动 SOCKS5 入站监听（`socks5_listen`，未配置则不启用）。
    ///
    /// 普通监听 socket（不带 IP_TRANSPARENT），`reuse_addr = true` 让 SIGHUP
    /// 热重载时新旧 generation 能在同一端口共存。
    fn spawn_socks5_in_listener(self: &Arc<Self>) -> Result<()> {
        let Some(ref listen) = self.config.socks5_listen else {
            return Ok(());
        };

        let addr: SocketAddr = listen
            .parse()
            .with_context(|| format!("invalid socks5_listen '{listen}'"))?;
        let listener = bind_tcp_listener(
            addr, true,  // reuse_addr
            false, // transparent
            None,  // only_v6（沿用宿主 net.ipv6.bindv6only）
            1024,  // backlog
        )
        .with_context(|| format!("socks5 inbound bind {addr}"))?;

        let listen_addr = listener.local_addr()?;
        // 两种状态都值得让人看见：无认证等于开放代理；有认证也挡不住旁路窥探，
        // 因为 RFC 1929 的用户名/密码（以及 HTTP 的 Basic）都是明文传输的。
        match self.socks5_in_credentials() {
            Some(_) => warn!(
                addr = %listen_addr,
                "inbound proxy listening with auth (RFC 1929 for SOCKS5, Basic for HTTP); \
                 credentials are sent in clear text, use an encrypted tunnel on untrusted networks"
            ),
            None => warn!(
                addr = %listen_addr,
                "inbound proxy listening WITHOUT auth; anyone who can reach this port can use \
                 the proxy, restrict sources with a firewall"
            ),
        }

        // 混合模式是隐式的：同一个端口同时说两种协议，运维必须知道 HTTP 也开着，
        // 否则「这里只开了 SOCKS5」的假设会让防火墙规则漏掉 HTTP 代理这条路。
        #[cfg(feature = "http-in")]
        info!(
            addr = %listen_addr,
            "inbound proxy accepts SOCKS5 and HTTP (CONNECT + plain http://) on the same port"
        );
        #[cfg(not(feature = "http-in"))]
        info!(
            addr = %listen_addr,
            "inbound proxy is SOCKS5-only in this build (compiled without the `http-in` feature); \
             non-SOCKS5 clients are rejected"
        );

        let state = Arc::clone(self);
        self.socks5_in_listeners.spawn(|cancel| async move {
            if let Err(e) = run_socks5_in_accept_loop(listener, state, cancel).await {
                error!(
                    error = format!("{:#}", e),
                    "SOCKS5 inbound accept loop exited with error"
                );
            }
        });

        Ok(())
    }
}

pub fn is_must_direct_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_must_direct_local_ipv4(ip),
        IpAddr::V6(ip) => is_must_direct_local_ipv6(ip),
    }
}

fn is_must_direct_local_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_link_local() || ip.is_broadcast() || ip.is_unspecified()
}

fn is_must_direct_local_ipv6(ip: Ipv6Addr) -> bool {
    // IPv4-mapped IPv6（::ffff:a.b.c.d）按内嵌的 IPv4 规则判定，
    // 否则 ::ffff:127.0.0.1 等本地地址会被当成普通公网 IPv6 走代理。
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_must_direct_local_ipv4(v4);
    }
    ip.is_loopback() || ip.is_unspecified() || ip.is_unicast_link_local()
}

#[cfg(test)]
impl AppState {
    /// 供跨模块集成测试构造最小状态：配置从 TOML 解析，upstream 集合与 IP / 域名
    /// 强制规则按生产路径构建。MMDB、geosite、sniffer 与客户端路由表留空，
    /// 需要它们的用例请自行填充字段。
    pub(crate) fn for_test(config_toml: &str) -> Self {
        let config: Config = toml::from_str(config_toml).expect("invalid test config");

        let direct_nets = parse_ip_net_list(&config.force_direct_ips).expect("force_direct_ips");
        let socks5_nets = parse_ip_net_list(&config.force_socks5_ips).expect("force_socks5_ips");
        let (force_direct_v4, force_direct_v6) = build_ip_tries(&direct_nets).unwrap();
        let (force_socks5_v4, force_socks5_v6) = build_ip_tries(&socks5_nets).unwrap();

        let upstreams = config.build_upstream_set().expect("test upstreams");
        let route_cache_ttl = Duration::from_secs(config.route_cache_ttl_secs);
        let udp = Arc::new(UdpRuntime::new(Duration::from_secs(
            config.udp_session_timeout_secs,
        )));
        let proxy_mode = config.proxy_mode.as_u8();
        let force_direct_domains = DomainSet::compile(&config.force_direct_domains);
        let force_socks5_domains = DomainSet::compile(&config.force_socks5_domains);

        Self {
            mmdb: None,
            config,
            config_path: String::new(),
            force_direct_v4,
            force_direct_v6,
            force_socks5_v4,
            force_socks5_v6,
            force_direct_domains,
            force_socks5_domains,
            sniffers: Vec::new(),
            udp_sniffers: Vec::new(),
            upstreams,
            tcp_listeners: TaskGuard::new(),
            udp_listeners: TaskGuard::new(),
            port_forwards: TaskGuard::new(),
            socks5_in_listeners: TaskGuard::new(),
            upstream_scores: TaskGuard::new(),
            tcp_handlers: TaskGuard::new(),
            health_check: TaskGuard::new(),
            udp_gc: TaskGuard::new(),
            score_printer: TaskGuard::new(),
            relative_score: TaskGuard::new(),
            runtime: Arc::new(AppRuntime {
                proxy_mode: AtomicU8::new(proxy_mode),
                udp,
                client_routes: ClientIpRoutes::new(),
                client_domain_routes: ClientDomainRoutes::new(),
                client_dst_ip_routes: ClientDstIpRoutes::new(),
            }),
            direct_cache: DashMap::new(),
            route_cache_ttl,
            upstream_cache: DashMap::new(),
            last_direct_prune_ms: portable_atomic::AtomicU64::new(0),
            last_upstream_prune_ms: portable_atomic::AtomicU64::new(0),
            cache_clock: None,
            #[cfg(feature = "geosite")]
            compiled_geosite: None,
        }
    }

    /// 同 `for_test`，但把路由缓存的时钟交给调用方控制：`clock` 是从基准
    /// `Instant` 起算的毫秒偏移。
    pub(crate) fn for_test_with_cache_clock(
        config_toml: &str,
        clock: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        let mut state = Self::for_test(config_toml);
        state.cache_clock = Some((Instant::now(), clock));
        state
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn local_ipv4_loopback() {
        assert!(is_must_direct_local_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn local_ipv4_link_local() {
        assert!(is_must_direct_local_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 1, 1
        ))));
    }

    #[test]
    fn local_ipv4_broadcast() {
        assert!(is_must_direct_local_ip(IpAddr::V4(Ipv4Addr::BROADCAST)));
    }

    #[test]
    fn local_ipv4_unspecified() {
        assert!(is_must_direct_local_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    }

    #[test]
    fn local_ipv6_loopback() {
        assert!(is_must_direct_local_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn local_ipv6_unspecified() {
        assert!(is_must_direct_local_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    }

    #[test]
    fn local_ipv6_link_local() {
        let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        assert!(is_must_direct_local_ip(IpAddr::V6(ip)));
    }

    #[test]
    fn local_ipv6_ipv4_mapped() {
        let mapped_loopback = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001);
        let mapped_link_local = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0x0101);
        let mapped_unspecified = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0);
        let mapped_broadcast = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xffff, 0xffff);
        let mapped_public = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0808, 0x0808);
        assert!(is_must_direct_local_ip(IpAddr::V6(mapped_loopback)));
        assert!(is_must_direct_local_ip(IpAddr::V6(mapped_link_local)));
        assert!(is_must_direct_local_ip(IpAddr::V6(mapped_unspecified)));
        assert!(is_must_direct_local_ip(IpAddr::V6(mapped_broadcast)));
        assert!(!is_must_direct_local_ip(IpAddr::V6(mapped_public)));
    }

    #[test]
    fn not_local_public_ip() {
        assert!(!is_must_direct_local_ip(IpAddr::V4(Ipv4Addr::new(
            8, 8, 8, 8
        ))));
        assert!(!is_must_direct_local_ip(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888
        ))));
    }

    // Helper to create a minimal AppState for should_direct tests
    fn minimal_app_state() -> AppState {
        AppState::for_test(
            r#"
listen = "127.0.0.1:10810"
direct_local_ip = true

[[upstream]]
id = "test"
addr = "127.0.0.1:1080"
"#,
        )
    }

    #[test]
    fn should_direct_local_with_flag_true() {
        let state = minimal_app_state();
        assert!(state.should_direct(IpAddr::V4(Ipv4Addr::LOCALHOST), None));
        assert!(state.should_direct(IpAddr::V6(Ipv6Addr::LOCALHOST), None));
    }

    // For brevity, we demonstrate one direct test; extending to other cases is similar
    #[test]
    fn should_direct_force_socks5_has_higher_priority() {
        // build state with force_socks5_ips containing 8.8.8.8
        let socks5_nets = parse_ip_net_list(&["8.8.8.8".to_string()]).unwrap();
        let (_, _) = build_ip_tries(&socks5_nets).unwrap(); // returns v4, v6 tries
        let (force_socks5_v4, _) = build_ip_tries(&socks5_nets).unwrap();
        let state = AppState {
            force_socks5_v4,
            force_socks5_v6: Ipv6RTrieSet::new(),
            ..minimal_app_state()
        };
        assert!(!state.should_direct(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), None));
    }

    #[test]
    fn force_socks5_has_higher_priority_than_force_direct() {
        let nets = parse_ip_net_list(&["8.8.8.8".to_string()]).unwrap();
        let (v4, v6) = build_ip_tries(&nets).unwrap();
        let mut state = minimal_app_state();
        state.force_direct_v4 = v4.clone();
        state.force_direct_v6 = v6.clone();
        state.force_socks5_v4 = v4;
        state.force_socks5_v6 = v6;
        assert!(!state.should_direct("8.8.8.8".parse().unwrap(), None));
    }

    #[test]
    fn force_direct_returns_true() {
        let nets = parse_ip_net_list(&["8.8.8.8".to_string()]).unwrap();
        let (v4, v6) = build_ip_tries(&nets).unwrap();
        let mut state = minimal_app_state();
        state.force_direct_v4 = v4;
        state.force_direct_v6 = v6;
        assert!(state.should_direct("8.8.8.8".parse().unwrap(), None));
    }

    #[test]
    fn local_ip_not_direct_when_flag_false() {
        let mut state = minimal_app_state();
        state.config.direct_local_ip = false;
        assert!(!state.should_direct(IpAddr::V4(Ipv4Addr::LOCALHOST), None));
    }

    #[test]
    fn client_ip_routes_exact_ip_match() {
        let mut routes = ClientIpRoutes::new();
        routes.insert("192.168.1.10/32".parse::<IpNet>().unwrap(), "a".to_string());
        routes.finalize();

        assert_eq!(
            routes.lookup("192.168.1.10".parse::<IpAddr>().unwrap()),
            Some(&"a".to_string())
        );
        assert_eq!(
            routes.lookup("192.168.1.11".parse::<IpAddr>().unwrap()),
            None
        );
    }

    #[test]
    fn client_ip_routes_cidr_match() {
        let mut routes = ClientIpRoutes::new();
        routes.insert(
            "192.168.1.0/24".parse::<IpNet>().unwrap(),
            "lan".to_string(),
        );
        routes.finalize();

        assert_eq!(
            routes.lookup("192.168.1.55".parse::<IpAddr>().unwrap()),
            Some(&"lan".to_string())
        );
        assert_eq!(
            routes.lookup("192.168.2.1".parse::<IpAddr>().unwrap()),
            None
        );
    }

    #[test]
    fn client_ip_routes_longest_prefix_match() {
        let mut routes = ClientIpRoutes::new();
        routes.insert(
            "192.168.0.0/16".parse::<IpNet>().unwrap(),
            "broad".to_string(),
        );
        routes.insert(
            "192.168.1.0/24".parse::<IpNet>().unwrap(),
            "narrow".to_string(),
        );
        routes.finalize();

        assert_eq!(
            routes.lookup("192.168.1.42".parse::<IpAddr>().unwrap()),
            Some(&"narrow".to_string())
        );
        assert_eq!(
            routes.lookup("192.168.2.42".parse::<IpAddr>().unwrap()),
            Some(&"broad".to_string())
        );
    }

    #[test]
    fn client_ip_routes_ipv6_match() {
        let mut routes = ClientIpRoutes::new();
        routes.insert("2001:db8::/32".parse::<IpNet>().unwrap(), "v6".to_string());
        routes.finalize();

        assert_eq!(
            routes.lookup("2001:db8::1".parse::<IpAddr>().unwrap()),
            Some(&"v6".to_string())
        );
        assert_eq!(
            routes.lookup("2001:dead::1".parse::<IpAddr>().unwrap()),
            None
        );
    }

    #[tokio::test]
    async fn client_domain_route_suffixes_sorted_deterministically() {
        let config: Config = toml::from_str(
            r#"
listen = "127.0.0.1:10810"

[[upstream]]
id = "u1"
addr = "127.0.0.1:1080"

[client_domain_routes."192.168.1.0/24"]
".d.com" = "default"
".b.com" = "default"
".e.com" = "default"
".a.com" = "default"
".c.com" = "default"
".long.example.com" = "default"
"#,
        )
        .unwrap();
        let state = AppState::build(config, String::new()).await.unwrap();
        let table = state
            .runtime
            .client_domain_routes
            .lookup("192.168.1.10".parse().unwrap())
            .unwrap();
        let suffixes: Vec<&str> = table.suffixes.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(
            suffixes,
            vec![
                "long.example.com",
                "a.com",
                "b.com",
                "c.com",
                "d.com",
                "e.com"
            ]
        );
    }

    #[test]
    fn client_domain_routes_exact_ip_match() {
        let mut routes = ClientDomainRoutes::new();
        let mut exact = HashMap::new();
        exact.insert("example.com".to_string(), "group_a".to_string());
        routes.insert(
            "192.168.1.10/32".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact,
                suffixes: vec![],
            },
        );
        routes.finalize();

        assert_eq!(
            routes
                .lookup("192.168.1.10".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("example.com")),
            Some("group_a")
        );
        assert_eq!(
            routes
                .lookup("192.168.1.11".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("example.com")),
            None
        );
    }

    #[test]
    fn client_domain_routes_cidr_suffix_match() {
        let mut routes = ClientDomainRoutes::new();
        let suffixes = vec![("google.com".to_string(), "group_b".to_string())];
        routes.insert(
            "192.168.1.0/24".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact: HashMap::new(),
                suffixes,
            },
        );
        routes.finalize();

        assert_eq!(
            routes
                .lookup("192.168.1.55".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("www.google.com")),
            Some("group_b")
        );
        assert_eq!(
            routes
                .lookup("192.168.2.1".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("www.google.com")),
            None
        );
    }

    #[test]
    fn client_domain_routes_longest_prefix_match() {
        let mut routes = ClientDomainRoutes::new();
        let mut exact1 = HashMap::new();
        exact1.insert("youtube.com".to_string(), "broad".to_string());
        routes.insert(
            "192.168.0.0/16".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact: exact1,
                suffixes: vec![],
            },
        );

        let mut exact2 = HashMap::new();
        exact2.insert("youtube.com".to_string(), "narrow".to_string());
        routes.insert(
            "192.168.1.0/24".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact: exact2,
                suffixes: vec![],
            },
        );
        routes.finalize();

        assert_eq!(
            routes
                .lookup("192.168.1.42".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("youtube.com")),
            Some("narrow")
        );
        assert_eq!(
            routes
                .lookup("192.168.2.42".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("youtube.com")),
            Some("broad")
        );
    }

    /// 回归测试：客户端同时命中 /32 与 /24 两张 client_domain_routes 表时，
    /// /32 表只覆盖它显式列出的域名，未列出的域名应回退到 /24 表，
    /// 而不是整体落入 "default"（曾导致 gemini.google.com 不走 gemini 组）。
    #[test]
    fn lookup_upstream_group_domain_falls_back_across_client_prefixes() {
        let mut state = minimal_app_state();

        let mut domain_routes = ClientDomainRoutes::new();
        domain_routes.insert(
            "192.168.1.42/32".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact: HashMap::new(),
                suffixes: vec![("youtube.com".to_string(), "narrow".to_string())],
            },
        );
        domain_routes.insert(
            "192.168.1.0/24".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact: HashMap::new(),
                suffixes: vec![("google.com".to_string(), "broad".to_string())],
            },
        );
        domain_routes.finalize();

        state.runtime = Arc::new(AppRuntime {
            proxy_mode: AtomicU8::new(ProxyMode::Smart.as_u8()),
            udp: Arc::clone(&state.runtime.udp),
            client_routes: ClientIpRoutes::new(),
            client_domain_routes: domain_routes,
            client_dst_ip_routes: ClientDstIpRoutes::new(),
        });

        let shadowed = "192.168.1.42".parse::<IpAddr>().unwrap();
        let unshadowed = "192.168.1.100".parse::<IpAddr>().unwrap();
        let dst = "8.8.8.8".parse::<IpAddr>().unwrap();

        // /32 表未列出的域名回退到 /24 表
        assert_eq!(
            state.lookup_upstream_group(shadowed, dst, Some("gemini.google.com")),
            "broad"
        );
        // /32 表显式列出的域名按 /32 表生效（更具体的覆盖更宽的）
        assert_eq!(
            state.lookup_upstream_group(shadowed, dst, Some("www.youtube.com")),
            "narrow"
        );
        // 两表都未列出 → default
        assert_eq!(
            state.lookup_upstream_group(shadowed, dst, Some("example.com")),
            "default"
        );
        // 只命中 /24 的客户端不受影响
        assert_eq!(
            state.lookup_upstream_group(unshadowed, dst, Some("gemini.google.com")),
            "broad"
        );
    }

    /// find_map_matching 必须按前缀长度从长到短访问匹配的网段——这是
    /// "首个命中即胜出"回退语义的前提。以乱序插入构造，验证 finalize()
    /// 排序后 v4/v6 两个分支的访问顺序、不访问无关网段，以及命中后短路。
    #[test]
    fn client_cidr_routes_find_map_matching_visits_longest_prefix_first() {
        let mut routes = ClientIpRoutes::new();
        // 乱序插入：先宽后窄，再插不相关网段
        routes.insert(
            "192.168.1.0/24".parse::<IpNet>().unwrap(),
            "broad24".to_string(),
        );
        routes.insert(
            "192.168.1.42/32".parse::<IpNet>().unwrap(),
            "narrow32".to_string(),
        );
        routes.insert(
            "10.0.0.0/8".parse::<IpNet>().unwrap(),
            "unrelated".to_string(),
        );
        routes.insert(
            "2001:db8:1::/48".parse::<IpNet>().unwrap(),
            "v6broad48".to_string(),
        );
        routes.insert(
            "2001:db8:1:1::5/128".parse::<IpNet>().unwrap(),
            "v6narrow128".to_string(),
        );
        routes.finalize();

        let v4 = "192.168.1.42".parse::<IpAddr>().unwrap();
        // 永不命中：记录完整访问顺序
        let mut visited = Vec::new();
        let hit = routes.find_map_matching(v4, |s| {
            visited.push(s.as_str());
            None::<&str>
        });
        assert_eq!(hit, None);
        assert_eq!(visited, ["narrow32", "broad24"]);

        // 首个（最长前缀）命中即短路，不再访问更宽网段
        let mut visited = Vec::new();
        let hit = routes.find_map_matching(v4, |s| {
            visited.push(s.as_str());
            Some(s.as_str())
        });
        assert_eq!(hit, Some("narrow32"));
        assert_eq!(visited, ["narrow32"]);

        let v6 = "2001:db8:1:1::5".parse::<IpAddr>().unwrap();
        let mut visited = Vec::new();
        let hit = routes.find_map_matching(v6, |s| {
            visited.push(s.as_str());
            None::<&str>
        });
        assert_eq!(hit, None);
        assert_eq!(visited, ["v6narrow128", "v6broad48"]);

        let mut visited = Vec::new();
        let hit = routes.find_map_matching(v6, |s| {
            visited.push(s.as_str());
            Some(s.as_str())
        });
        assert_eq!(hit, Some("v6narrow128"));
        assert_eq!(visited, ["v6narrow128"]);
    }

    /// 同 lookup_upstream_group_domain_falls_back_across_client_prefixes，
    /// 覆盖 IPv6 分支（v6 客户端前缀遮蔽同样需要跨表回退）。
    #[test]
    fn lookup_upstream_group_domain_falls_back_across_client_prefixes_v6() {
        let mut state = minimal_app_state();

        let mut domain_routes = ClientDomainRoutes::new();
        domain_routes.insert(
            "2001:db8:1:1::5/128".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact: HashMap::new(),
                suffixes: vec![("youtube.com".to_string(), "narrow".to_string())],
            },
        );
        domain_routes.insert(
            "2001:db8:1::/48".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact: HashMap::new(),
                suffixes: vec![("google.com".to_string(), "broad".to_string())],
            },
        );
        domain_routes.finalize();

        state.runtime = Arc::new(AppRuntime {
            proxy_mode: AtomicU8::new(ProxyMode::Smart.as_u8()),
            udp: Arc::clone(&state.runtime.udp),
            client_routes: ClientIpRoutes::new(),
            client_domain_routes: domain_routes,
            client_dst_ip_routes: ClientDstIpRoutes::new(),
        });

        let shadowed = "2001:db8:1:1::5".parse::<IpAddr>().unwrap();
        let unshadowed = "2001:db8:1:2::5".parse::<IpAddr>().unwrap();
        let dst = "2001:4860:4860::8888".parse::<IpAddr>().unwrap();

        // /128 表未列出的域名回退到 /48 表
        assert_eq!(
            state.lookup_upstream_group(shadowed, dst, Some("gemini.google.com")),
            "broad"
        );
        // /128 表显式列出的域名按 /128 表生效
        assert_eq!(
            state.lookup_upstream_group(shadowed, dst, Some("www.youtube.com")),
            "narrow"
        );
        // 两表都未列出 → default
        assert_eq!(
            state.lookup_upstream_group(shadowed, dst, Some("example.com")),
            "default"
        );
        // 只命中 /48 的客户端不受影响
        assert_eq!(
            state.lookup_upstream_group(unshadowed, dst, Some("gemini.google.com")),
            "broad"
        );
    }

    #[test]
    fn client_domain_routes_canonicalization() {
        let mut routes = ClientDomainRoutes::new();
        let mut exact = HashMap::new();
        exact.insert("example.com".to_string(), "group_x".to_string());
        routes.insert(
            "10.0.0.0/8".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact,
                suffixes: vec![],
            },
        );
        routes.finalize();

        assert_eq!(
            routes
                .lookup("10.0.0.1".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("Example.COM")),
            Some("group_x")
        );
        assert_eq!(
            routes
                .lookup("10.0.0.1".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("EXAMPLE.COM.")),
            Some("group_x")
        );
    }

    #[test]
    fn client_domain_routes_suffix_priority() {
        let mut routes = ClientDomainRoutes::new();
        let suffixes = vec![
            ("google.com".to_string(), "g1".to_string()),
            ("com".to_string(), "g2".to_string()),
        ];
        routes.insert(
            "10.0.0.0/8".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact: HashMap::new(),
                suffixes,
            },
        );
        routes.finalize();

        assert_eq!(
            routes
                .lookup("10.0.0.1".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("www.google.com")),
            Some("g1")
        );
        assert_eq!(
            routes
                .lookup("10.0.0.1".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("example.com")),
            Some("g2")
        );
    }

    #[test]
    fn client_domain_routes_ipv6_match() {
        let mut routes = ClientDomainRoutes::new();
        let mut exact = HashMap::new();
        exact.insert("test.com".to_string(), "v6".to_string());
        routes.insert(
            "2001:db8::/32".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact,
                suffixes: vec![],
            },
        );
        routes.finalize();

        assert_eq!(
            routes
                .lookup("2001:db8::1".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("test.com")),
            Some("v6")
        );
        assert_eq!(
            routes
                .lookup("2001:dead::1".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("test.com")),
            None
        );
    }

    #[test]
    fn client_dst_ip_routes_exact_match() {
        let mut routes = ClientDstIpRoutes::new();
        let mut inner = ClientIpRoutes::new();
        inner.insert(
            "172.253.118.0/24".parse::<IpNet>().unwrap(),
            "group_a".to_string(),
        );
        inner.finalize();
        routes.insert("192.168.1.10/32".parse::<IpNet>().unwrap(), inner);
        routes.finalize();

        assert_eq!(
            routes
                .lookup("192.168.1.10".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("172.253.118.5".parse::<IpAddr>().unwrap()))
                .map(String::as_str),
            Some("group_a")
        );
        assert_eq!(
            routes
                .lookup("192.168.1.11".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("172.253.118.5".parse::<IpAddr>().unwrap())),
            None
        );
        assert_eq!(
            routes
                .lookup("192.168.1.10".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("8.8.8.8".parse::<IpAddr>().unwrap())),
            None
        );
    }

    #[test]
    fn client_dst_ip_routes_longest_prefix_match() {
        let mut routes = ClientDstIpRoutes::new();

        let mut broad = ClientIpRoutes::new();
        broad.insert(
            "172.253.0.0/16".parse::<IpNet>().unwrap(),
            "broad".to_string(),
        );
        broad.finalize();
        routes.insert("192.168.0.0/16".parse::<IpNet>().unwrap(), broad);

        let mut narrow = ClientIpRoutes::new();
        narrow.insert(
            "172.253.118.0/24".parse::<IpNet>().unwrap(),
            "narrow".to_string(),
        );
        narrow.finalize();
        routes.insert("192.168.1.0/24".parse::<IpNet>().unwrap(), narrow);

        routes.finalize();

        assert_eq!(
            routes
                .lookup("192.168.1.42".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("172.253.118.1".parse::<IpAddr>().unwrap()))
                .map(String::as_str),
            Some("narrow")
        );
        assert_eq!(
            routes
                .lookup("192.168.2.42".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("172.253.118.1".parse::<IpAddr>().unwrap()))
                .map(String::as_str),
            Some("broad")
        );
    }

    #[test]
    fn client_dst_ip_routes_ipv6_match() {
        let mut routes = ClientDstIpRoutes::new();
        let mut inner = ClientIpRoutes::new();
        inner.insert("2001:4860::/32".parse::<IpNet>().unwrap(), "v6".to_string());
        inner.finalize();
        routes.insert("2001:db8::/32".parse::<IpNet>().unwrap(), inner);
        routes.finalize();

        assert_eq!(
            routes
                .lookup("2001:db8::1".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("2001:4860:1::1".parse::<IpAddr>().unwrap()))
                .map(String::as_str),
            Some("v6")
        );
        assert_eq!(
            routes
                .lookup("2001:db8::1".parse::<IpAddr>().unwrap())
                .and_then(|t| t.lookup("2001:dead::1".parse::<IpAddr>().unwrap())),
            None
        );
    }

    /// 回归测试：客户端同时命中 /32 与 /24 两张 client_dst_ip_routes 表时，
    /// /32 表只覆盖它显式列出的目的网段，未列出的目的 IP 应回退到 /24 表，
    /// 而不是整体落入 "default"（与 client_domain_routes 的回退语义一致）。
    #[test]
    fn lookup_upstream_group_dst_ip_falls_back_across_client_prefixes() {
        let mut state = minimal_app_state();

        let mut dst_ip = ClientDstIpRoutes::new();

        let mut narrow = ClientIpRoutes::new();
        narrow.insert(
            "172.253.118.0/24".parse::<IpNet>().unwrap(),
            "narrow".to_string(),
        );
        narrow.finalize();
        dst_ip.insert("192.168.1.42/32".parse::<IpNet>().unwrap(), narrow);

        let mut broad = ClientIpRoutes::new();
        broad.insert(
            "172.253.0.0/16".parse::<IpNet>().unwrap(),
            "broad".to_string(),
        );
        broad.finalize();
        dst_ip.insert("192.168.1.0/24".parse::<IpNet>().unwrap(), broad);
        dst_ip.finalize();

        state.runtime = Arc::new(AppRuntime {
            proxy_mode: AtomicU8::new(ProxyMode::Smart.as_u8()),
            udp: Arc::clone(&state.runtime.udp),
            client_routes: ClientIpRoutes::new(),
            client_domain_routes: ClientDomainRoutes::new(),
            client_dst_ip_routes: dst_ip,
        });

        let shadowed = "192.168.1.42".parse::<IpAddr>().unwrap();
        let unshadowed = "192.168.1.100".parse::<IpAddr>().unwrap();

        // /32 表未列出的目的 IP 回退到 /24 表
        assert_eq!(
            state.lookup_upstream_group(shadowed, "172.253.200.1".parse().unwrap(), None),
            "broad"
        );
        // /32 表显式列出的目的 IP 按 /32 表生效（更具体的覆盖更宽的）
        assert_eq!(
            state.lookup_upstream_group(shadowed, "172.253.118.5".parse().unwrap(), None),
            "narrow"
        );
        // 两表都未列出 → default
        assert_eq!(
            state.lookup_upstream_group(shadowed, "8.8.8.8".parse().unwrap(), None),
            "default"
        );
        // 只命中 /24 的客户端不受影响
        assert_eq!(
            state.lookup_upstream_group(unshadowed, "172.253.200.1".parse().unwrap(), None),
            "broad"
        );
    }

    /// 同 lookup_upstream_group_dst_ip_falls_back_across_client_prefixes，
    /// 覆盖 IPv6 分支（v6 客户端前缀遮蔽同样需要跨表回退）。
    #[test]
    fn lookup_upstream_group_dst_ip_falls_back_across_client_prefixes_v6() {
        let mut state = minimal_app_state();

        let mut dst_ip = ClientDstIpRoutes::new();

        let mut narrow = ClientIpRoutes::new();
        narrow.insert(
            "2001:4860:1::/48".parse::<IpNet>().unwrap(),
            "narrow".to_string(),
        );
        narrow.finalize();
        dst_ip.insert("2001:db8:1:1::5/128".parse::<IpNet>().unwrap(), narrow);

        let mut broad = ClientIpRoutes::new();
        broad.insert(
            "2001:4860::/32".parse::<IpNet>().unwrap(),
            "broad".to_string(),
        );
        broad.finalize();
        dst_ip.insert("2001:db8:1::/48".parse::<IpNet>().unwrap(), broad);
        dst_ip.finalize();

        state.runtime = Arc::new(AppRuntime {
            proxy_mode: AtomicU8::new(ProxyMode::Smart.as_u8()),
            udp: Arc::clone(&state.runtime.udp),
            client_routes: ClientIpRoutes::new(),
            client_domain_routes: ClientDomainRoutes::new(),
            client_dst_ip_routes: dst_ip,
        });

        let shadowed = "2001:db8:1:1::5".parse::<IpAddr>().unwrap();
        let unshadowed = "2001:db8:1:2::5".parse::<IpAddr>().unwrap();

        // /128 表未列出的目的 IP 回退到 /48 表
        assert_eq!(
            state.lookup_upstream_group(shadowed, "2001:4860:2::1".parse().unwrap(), None),
            "broad"
        );
        // /128 表显式列出的目的 IP 按 /128 表生效
        assert_eq!(
            state.lookup_upstream_group(shadowed, "2001:4860:1::1".parse().unwrap(), None),
            "narrow"
        );
        // 两表都未列出 → default
        assert_eq!(
            state.lookup_upstream_group(shadowed, "2001:dead::1".parse().unwrap(), None),
            "default"
        );
        // 只命中 /48 的客户端不受影响
        assert_eq!(
            state.lookup_upstream_group(unshadowed, "2001:4860:2::1".parse().unwrap(), None),
            "broad"
        );
    }

    #[test]
    fn lookup_upstream_group_dst_ip_beats_domain_and_client() {
        let mut state = minimal_app_state();

        let mut dst_ip = ClientDstIpRoutes::new();
        let mut inner = ClientIpRoutes::new();
        inner.insert(
            "172.253.118.0/24".parse::<IpNet>().unwrap(),
            "by_ip".to_string(),
        );
        inner.finalize();
        dst_ip.insert("192.168.1.0/24".parse::<IpNet>().unwrap(), inner);
        dst_ip.finalize();

        let mut domain_routes = ClientDomainRoutes::new();
        let mut exact = HashMap::new();
        exact.insert("google.com".to_string(), "by_domain".to_string());
        domain_routes.insert(
            "192.168.1.0/24".parse::<IpNet>().unwrap(),
            DomainRouteTable {
                exact,
                suffixes: vec![],
            },
        );
        domain_routes.finalize();

        let mut client_routes = ClientIpRoutes::new();
        client_routes.insert(
            "192.168.1.0/24".parse::<IpNet>().unwrap(),
            "by_client".to_string(),
        );
        client_routes.finalize();

        state.runtime = Arc::new(AppRuntime {
            proxy_mode: AtomicU8::new(ProxyMode::Smart.as_u8()),
            udp: Arc::clone(&state.runtime.udp),
            client_routes,
            client_domain_routes: domain_routes,
            client_dst_ip_routes: dst_ip,
        });

        let client = "192.168.1.5".parse::<IpAddr>().unwrap();
        let dst = "172.253.118.9".parse::<IpAddr>().unwrap();
        // 目的 IP 路由优先于域名路由
        assert_eq!(
            state.lookup_upstream_group(client, dst, Some("google.com")),
            "by_ip"
        );
        // 无目的 IP 命中时，域名路由优先于客户端路由
        assert_eq!(
            state.lookup_upstream_group(client, "8.8.8.8".parse().unwrap(), Some("google.com")),
            "by_domain"
        );
        // 无域名时回退客户端路由
        assert_eq!(
            state.lookup_upstream_group(client, "8.8.8.8".parse().unwrap(), None),
            "by_client"
        );
        // 全部未命中回退 default
        assert_eq!(
            state.lookup_upstream_group(
                "10.0.0.1".parse().unwrap(),
                "8.8.8.8".parse().unwrap(),
                None
            ),
            "default"
        );
    }

    #[test]
    fn domain_set_suffix_match() {
        let set = DomainSet::compile(&[".example.com".to_string()]);
        assert!(set.matches_canonical("example.com"));
        assert!(set.matches_canonical("www.example.com"));
        assert!(set.matches_canonical("deep.sub.example.com"));
        assert!(!set.matches_canonical("notexample.com"));
        assert!(!set.matches_canonical("example.org"));
    }

    #[test]
    fn domain_set_exact_match() {
        let set = DomainSet::compile(&["exact.org".to_string()]);
        assert!(set.matches_canonical("exact.org"));
        assert!(!set.matches_canonical("sub.exact.org"));
        assert!(!set.matches_canonical("notexact.org"));
    }

    #[test]
    fn domain_set_mixed() {
        let set =
            DomainSet::compile(&[".playstation.com".to_string(), "standalone.net".to_string()]);
        assert!(set.matches_canonical("store.playstation.com"));
        assert!(set.matches_canonical("playstation.com"));
        assert!(!set.matches_canonical("playstation.com.net"));
        assert!(set.matches_canonical("standalone.net"));
        assert!(!set.matches_canonical("sub.standalone.net"));
    }

    #[test]
    fn domain_set_empty() {
        let set = DomainSet::compile(&[]);
        assert!(!set.matches_canonical("anything.com"));
    }

    #[test]
    fn domain_set_dedup_suffixes() {
        let set = DomainSet::compile(&[
            ".foo.com".to_string(),
            ".bar.com".to_string(),
            ".foo.com".to_string(),
        ]);
        assert_eq!(set.suffixes.len(), 2);
        assert!(set.matches_canonical("foo.com"));
        assert!(set.matches_canonical("bar.com"));
    }

    #[test]
    fn domain_set_suffix_label_boundary() {
        let set = DomainSet::compile(&[".example.com".to_string()]);
        assert!(set.matches_canonical("example.com"));
        assert!(!set.matches_canonical("notexample.com"));
        assert!(!set.matches_canonical("xample.com"));
    }

    #[test]
    fn force_direct_domains_provides_direct() {
        let mut state = minimal_app_state();
        state.force_direct_domains = DomainSet::compile(&[".psn.com".to_string()]);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(state.should_direct(ip, Some("store.psn.com")));
        assert!(!state.should_direct(ip, Some("other.com")));
    }

    #[test]
    fn force_socks5_domains_overrides_force_direct_domains() {
        let mut state = minimal_app_state();
        state.force_socks5_domains = DomainSet::compile(&[".psn.com".to_string()]);
        state.force_direct_domains = DomainSet::compile(&[".psn.com".to_string()]);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(!state.should_direct(ip, Some("store.psn.com")));
    }

    #[test]
    fn domain_direct_verdict_reports_domain_rule_outcome() {
        let mut state = minimal_app_state();
        state.force_direct_domains = DomainSet::compile(&[".direct.example".to_string()]);
        state.force_socks5_domains = DomainSet::compile(&[".proxy.example".to_string()]);

        assert_eq!(state.domain_direct_verdict("a.direct.example"), Some(true));
        assert_eq!(state.domain_direct_verdict("b.proxy.example"), Some(false));
        // 规则无法决定时返回 None：调用方据此决定要不要本地解析
        assert_eq!(state.domain_direct_verdict("undecided.example"), None);
    }

    #[test]
    fn domain_direct_verdict_short_circuits_by_mode() {
        let state = minimal_app_state();

        state
            .runtime
            .proxy_mode
            .store(ProxyMode::Global.as_u8(), Ordering::Relaxed);
        assert_eq!(state.domain_direct_verdict("anything.example"), Some(false));

        state
            .runtime
            .proxy_mode
            .store(ProxyMode::Bypass.as_u8(), Ordering::Relaxed);
        assert_eq!(state.domain_direct_verdict("anything.example"), Some(true));
    }

    #[test]
    fn domain_direct_verdict_ignores_ip_rules() {
        // 域名规则决定不了，但 IP 规则本来会判直连 —— 这个函数必须仍返回 None，
        // 否则 socks5 入站会跳过本地解析、丢掉 chnroute 这类 IP 分流。
        let nets = parse_ip_net_list(&["1.2.3.4".to_string()]).unwrap();
        let (v4, v6) = build_ip_tries(&nets).unwrap();
        let mut state = minimal_app_state();
        state.force_direct_v4 = v4;
        state.force_direct_v6 = v6;

        assert_eq!(state.domain_direct_verdict("undecided.example"), None);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(state.should_direct(ip, Some("undecided.example")));
    }

    #[tokio::test]
    async fn spawn_socks5_in_listener_binds_and_shuts_down() {
        // 先借一个空闲端口再释放，避免与其它测试抢端口
        let port = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
socks5_listen = "127.0.0.1:{port}"

[[upstream]]
id = "test"
addr = "127.0.0.1:1080"
"#
        )));

        state
            .spawn_socks5_in_listener()
            .expect("socks5 入站应 bind 成功");

        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr))
            .await
            .expect("socks5 入站应在监听")
            .expect("socks5 入站应接受连接");

        assert!(
            state
                .socks5_in_listeners
                .shutdown(Duration::from_secs(2))
                .await,
            "accept 循环应能被 shutdown 停掉"
        );
    }

    #[test]
    fn domain_rules_not_polluted_by_ip_cache() {
        let mut state = minimal_app_state();
        state.force_direct_domains = DomainSet::compile(&[".direct.example".to_string()]);
        state.force_socks5_domains = DomainSet::compile(&[".proxy.example".to_string()]);
        let shared_ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(!state.should_direct(shared_ip, Some("a.proxy.example")));
        assert!(state.should_direct(shared_ip, Some("b.direct.example")));
        assert!(!state.should_direct(shared_ip, Some("c.proxy.example")));
    }

    #[test]
    fn force_direct_domain_overrides_force_socks5_ip() {
        let nets = parse_ip_net_list(&["1.2.3.4".to_string()]).unwrap();
        let (v4, v6) = build_ip_tries(&nets).unwrap();
        let mut state = minimal_app_state();
        state.force_socks5_v4 = v4;
        state.force_socks5_v6 = v6;
        state.force_direct_domains = DomainSet::compile(&[".direct.example".to_string()]);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(state.should_direct(ip, Some("a.direct.example")));
    }

    #[test]
    fn force_socks5_domain_overrides_force_direct_ip() {
        let nets = parse_ip_net_list(&["1.2.3.4".to_string()]).unwrap();
        let (v4, v6) = build_ip_tries(&nets).unwrap();
        let mut state = minimal_app_state();
        state.force_direct_v4 = v4;
        state.force_direct_v6 = v6;
        state.force_socks5_domains = DomainSet::compile(&[".proxy.example".to_string()]);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(!state.should_direct(ip, Some("a.proxy.example")));
    }

    #[cfg(feature = "geosite")]
    fn geosite_rule(rule_type: i32, value: &str) -> crate::geosite::Domain {
        crate::geosite::Domain {
            r#type: rule_type,
            value: value.to_string(),
            attribute: Vec::new(),
        }
    }

    /// 四种 rule type 各自的语义，含后缀的标签边界（notsuffix.example.com 不能
    /// 命中 suffix.example.com）、Regex/未知类型忽略、空值跳过。
    #[cfg(feature = "geosite")]
    #[test]
    fn compiled_geosite_matches_by_rule_type() {
        let mut index: GeositeIndex = HashMap::new();
        index.insert(
            "gfw".to_string(),
            vec![
                geosite_rule(3, "full.example.com"),
                geosite_rule(2, "suffix.example.com"),
                geosite_rule(0, "token"),
                geosite_rule(1, ".*regex.*"),
                geosite_rule(9, "unknown.example.com"),
                geosite_rule(2, "."),
            ],
        );
        let compiled = compile_geosite(&index);

        assert!(compiled_geosite_contains(
            &compiled,
            "gfw",
            "full.example.com"
        ));
        assert!(!compiled_geosite_contains(
            &compiled,
            "gfw",
            "sub.full.example.com"
        ));

        assert!(compiled_geosite_contains(
            &compiled,
            "gfw",
            "suffix.example.com"
        ));
        assert!(compiled_geosite_contains(
            &compiled,
            "gfw",
            "a.b.suffix.example.com"
        ));
        assert!(!compiled_geosite_contains(
            &compiled,
            "gfw",
            "notsuffix.example.com"
        ));

        assert!(compiled_geosite_contains(
            &compiled,
            "gfw",
            "x.token.example"
        ));
        #[cfg(feature = "geosite-regex")]
        assert!(compiled_geosite_contains(&compiled, "gfw", "regex.example"));
        #[cfg(not(feature = "geosite-regex"))]
        assert!(
            !compiled_geosite_contains(&compiled, "gfw", "regex.example"),
            "未启用 geosite-regex feature 时正则规则应跳过"
        );
        assert!(
            !compiled_geosite_contains(&compiled, "gfw", "unknown.example.com"),
            "未知规则类型仍应被忽略"
        );

        // 没配置的 tag 不命中
        assert!(!compiled_geosite_contains(
            &compiled,
            "cn",
            "full.example.com"
        ));
    }

    /// 正则规则必须按原样编译：不能把 `.+\.awsdns...` 的前导点裁掉，
    /// 也不能把 `\S` 小写成 `\s`；非法正则跳过而不影响同 tag 其他规则。
    #[cfg(feature = "geosite-regex")]
    #[test]
    fn compiled_geosite_regex_rules_keep_pattern_syntax() {
        let mut index: GeositeIndex = HashMap::new();
        index.insert(
            "cat".to_string(),
            vec![
                geosite_rule(1, r".+\.awsdns-[0-9][0-9]\.(co\.uk|com|net|org)$"),
                geosite_rule(1, r"^r\S+\.node\.example$"),
                geosite_rule(1, "("),
                geosite_rule(3, "exact.example"),
            ],
        );
        let compiled = compile_geosite(&index);
        assert!(
            compiled_geosite_contains(&compiled, "cat", "foo.awsdns-42.com"),
            "前导 .+ 不能被 canonical_domain 裁掉"
        );
        assert!(
            compiled_geosite_contains(&compiled, "cat", "rabc.node.example"),
            "\\S 不能被小写成 \\s"
        );
        assert!(!compiled_geosite_contains(
            &compiled,
            "cat",
            "rabc node.example"
        ));
        assert!(compiled_geosite_contains(&compiled, "cat", "exact.example"));
        assert!(!compiled_geosite_contains(
            &compiled,
            "cat",
            "other.example"
        ));
    }

    /// 同一域名同时命中 proxy tag 与 direct tag 时，代理胜出（文档承诺的顺序）。
    #[cfg(feature = "geosite")]
    #[test]
    fn proxy_geosite_tag_wins_over_direct_tag() {
        let mut state = minimal_app_state();
        let mut index: GeositeIndex = HashMap::new();
        index.insert(
            "both".to_string(),
            vec![geosite_rule(2, "both.example.com")],
        );
        state.compiled_geosite = Some(compile_geosite(&index));
        state.config.proxy_geosite_tags = vec!["both".to_string()];
        state.config.direct_geosite_tags = vec!["both".to_string()];

        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(!state.should_direct(ip, Some("a.both.example.com")));
    }

    /// direct tag 命中即直连，且不改动未命中的域名。
    #[cfg(feature = "geosite")]
    #[test]
    fn direct_geosite_tag_forces_direct() {
        let mut state = minimal_app_state();
        let mut index: GeositeIndex = HashMap::new();
        index.insert("cn".to_string(), vec![geosite_rule(2, "cn.example.com")]);
        state.compiled_geosite = Some(compile_geosite(&index));
        state.config.direct_geosite_tags = vec!["cn".to_string()];

        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(state.should_direct(ip, Some("x.cn.example.com")));
        assert!(!state.should_direct(ip, Some("x.other.example.com")));
    }

    #[test]
    fn domain_rules_do_not_write_direct_cache() {
        let mut state = minimal_app_state();
        state.route_cache_ttl = Duration::from_secs(5);
        state.force_socks5_domains = DomainSet::compile(&[".proxy.example".to_string()]);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        state.should_direct(ip, Some("a.proxy.example"));
        assert!(state.direct_cache.get(&ip).is_none());
    }

    /// 同一个目标 IP 在 sniff 前后各判一次（先 None、后带域名），缓存只该有一条：
    /// 缓存值完全由 IP 与配置决定，域名规则在 cache 之前就已返回。
    #[test]
    fn direct_cache_has_one_entry_per_ip_regardless_of_domain() {
        let mut state = minimal_app_state();
        state.route_cache_ttl = Duration::from_secs(5);
        state.config.direct_local_ip = true;

        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        let first = state.should_direct(ip, None);
        let second = state.should_direct(ip, Some("a.example.com"));
        let third = state.should_direct(ip, Some("b.example.com"));

        assert_eq!(first, second);
        assert_eq!(second, third);
        assert_eq!(state.direct_cache.len(), 1);
        assert!(state.direct_cache.contains_key(&ip));
    }

    /// route_cache_max 必须是硬上限：新鲜条目不会被清掉，若只"清理一次仍照写"，
    /// map 会随流量无限增长，插入前的全表扫描也会跟着越来越贵。
    #[test]
    fn direct_cache_stops_at_route_cache_max() {
        let mut state = AppState::for_test(
            r#"
listen = "127.0.0.1:10810"
direct_local_ip = true
route_cache_max = 2

[[upstream]]
id = "test"
addr = "127.0.0.1:1080"
"#,
        );
        state.route_cache_ttl = Duration::from_secs(60);

        for last in 1..=5u8 {
            state.should_direct(IpAddr::from([10, 0, 0, last]), None);
        }

        assert_eq!(state.direct_cache.len(), 2);
    }

    /// 满载时不能每个新 key 都做一次全表清理（O(条数) + 逐分片写锁）。
    ///
    /// 判别方式：缓存里留一条**已过期**的条目。若清理真的跑了，它会被清掉；
    /// 节流生效时它必须原地不动 —— 只看"新 key 有没有写进去"是无法区分两者的，
    /// 因为清理后仍然满也会拒绝写入。
    #[test]
    fn full_cache_prunes_once_per_interval() {
        let clock = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut state = AppState::for_test_with_cache_clock(
            r#"
listen = "127.0.0.1:10810"
direct_local_ip = true
route_cache_max = 1

[[upstream]]
id = "test"
addr = "127.0.0.1:1080"
"#,
            Arc::clone(&clock),
        );
        state.route_cache_ttl = Duration::from_secs(5);

        let stale: IpAddr = IpAddr::from([10, 0, 0, 1]);
        state.should_direct(stale, None);
        assert_eq!(state.direct_cache.len(), 1);

        // 让这条条目过期，并假装清理刚刚发生过（仍在节流窗口内）
        clock.store(60_000, Ordering::Relaxed);
        state
            .last_direct_prune_ms
            .store(crate::util::mono_ms().max(1), Ordering::Relaxed);

        state.should_direct(IpAddr::from([10, 0, 0, 2]), None);
        assert!(
            state.direct_cache.contains_key(&stale),
            "节流窗口内不得做全表清理：过期条目应原地不动"
        );

        // 清理到期（0 = 还没清过）：过期条目被清走，新 key 才有位置
        state.last_direct_prune_ms.store(0, Ordering::Relaxed);
        state.should_direct(IpAddr::from([10, 0, 0, 3]), None);
        assert!(
            !state.direct_cache.contains_key(&stale),
            "到期后应清掉过期条目"
        );
        assert!(
            state
                .direct_cache
                .contains_key(&IpAddr::from([10, 0, 0, 3]))
        );
        assert_eq!(state.direct_cache.len(), 1);
    }

    /// 节流窗口内并发到达时，只能有一个清理者：load→判断→store 会让多个线程
    /// 同时认为自己该清，各跑一遍全表 retain（最需要节流的时刻失效）。
    ///
    /// 这是概率性检测（每轮命中的窗口极窄，只可能漏判、不会误判），因此跑多轮：
    /// 正确的 CAS 实现每轮恒为 1 个赢家。
    #[test]
    fn concurrent_prune_requests_only_one_wins() {
        use std::sync::Barrier;

        const ROUNDS: usize = 500;
        const THREADS: usize = 8;
        // 固定时间戳：若用真实时钟，CI 在屏障放行后把某个线程暂停 >1s 会让它
        // 合法进入下一个窗口，出现两个"赢家"，把确定性测试变成偶发失败。
        const PRUNE_NOW: u64 = 1_000;

        let barrier = Arc::new(Barrier::new(THREADS));
        let mut bad_rounds = 0;

        for _ in 0..ROUNDS {
            let slot = portable_atomic::AtomicU64::new(0);
            let wins = std::sync::atomic::AtomicUsize::new(0);

            std::thread::scope(|scope| {
                for _ in 0..THREADS {
                    let barrier = Arc::clone(&barrier);
                    let slot = &slot;
                    let wins = &wins;
                    scope.spawn(move || {
                        barrier.wait();
                        if AppState::cache_prune_due(slot, PRUNE_NOW) {
                            wins.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                }
            });

            if wins.load(Ordering::Relaxed) != 1 {
                bad_rounds += 1;
            }
        }

        assert_eq!(
            bad_rounds, 0,
            "{ROUNDS} 轮中有 {bad_rounds} 轮出现多个清理者"
        );
    }

    /// route_cache_max = 0 表示不缓存，而不是"每次全表清理后照旧写入"。
    #[test]
    fn route_cache_max_zero_disables_caching() {
        let mut state = AppState::for_test(
            r#"
listen = "127.0.0.1:10810"
direct_local_ip = true
route_cache_max = 0

[[upstream]]
id = "test"
addr = "127.0.0.1:1080"
"#,
        );
        state.route_cache_ttl = Duration::from_secs(60);

        state.should_direct(IpAddr::from([10, 0, 0, 9]), None);

        assert!(state.direct_cache.is_empty());

        // 上游缓存同样整体关掉：不是"满了就放弃写入"，而是根本不进写入路径。
        let up = state.upstreams.find_by_id("test").unwrap();
        let (client, target) = (IpAddr::from([10, 0, 0, 9]), IpAddr::from([8, 8, 8, 8]));
        state.cache_upstream(client, target, None, &up);
        assert!(state.upstream_cache.is_empty());
        assert!(state.get_cached_upstream(client, target, None).is_none());
    }

    /// 上游缓存同样受 route_cache_max 约束。
    #[test]
    fn upstream_cache_stops_at_route_cache_max() {
        let state = AppState::for_test(
            r#"
listen = "127.0.0.1:10810"
route_cache_max = 2

[[upstream]]
id = "test"
addr = "127.0.0.1:1080"
"#,
        );
        let up = state.upstreams.find_by_id("test").unwrap();
        let client: IpAddr = "192.168.1.2".parse().unwrap();

        for last in 1..=5u8 {
            let target = IpAddr::from([1, 2, 3, last]);
            state.cache_upstream(client, target, None, &up);
        }

        assert_eq!(state.upstream_cache.len(), 2);
    }

    #[test]
    fn domain_rules_override_conflicting_cache() {
        let mut state = minimal_app_state();
        state.route_cache_ttl = Duration::from_secs(5);
        state.force_direct_domains = DomainSet::compile(&[".direct.example".to_string()]);

        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        // 人为注入与域名规则冲突的缓存条目（缓存说代理，域名规则说直连）
        state.direct_cache.insert(ip, (false, Instant::now()));
        // 域名规则在 cache 之前执行，应返回直连
        assert!(state.should_direct(ip, Some("a.direct.example")));
    }

    #[test]
    fn force_socks5_domain_overrides_conflicting_cache() {
        let mut state = minimal_app_state();
        state.route_cache_ttl = Duration::from_secs(5);
        state.force_socks5_domains = DomainSet::compile(&[".proxy.example".to_string()]);

        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        // 缓存认为直连，但域名规则要求代理
        state.direct_cache.insert(ip, (true, Instant::now()));
        assert!(!state.should_direct(ip, Some("a.proxy.example")));
    }

    /// 旧 generation 会被存量 TCP 连接拖住而无法 drop，所以分数打印/相对评分
    /// 这类辅助任务必须由 shutdown_for_reload 显式停掉，否则 reload 后会多跑一份。
    #[tokio::test]
    async fn shutdown_for_reload_stops_score_aux_tasks() {
        let state = minimal_app_state();
        let stopped = Arc::new(AtomicU8::new(0));

        for guard in [&state.score_printer, &state.relative_score] {
            let stopped = Arc::clone(&stopped);
            guard.spawn(|cancel| async move {
                cancel.cancelled().await;
                stopped.fetch_add(1, Ordering::Relaxed);
            });
        }

        assert!(state.shutdown_for_reload(Duration::from_secs(1)).await);
        assert_eq!(
            stopped.load(Ordering::Relaxed),
            2,
            "分数打印与相对评分任务都应在 reload 时被停掉"
        );
    }

    /// 配置了 force_direct_domains / force_socks5_domains 时，仅 smart 模式需要为
    /// 直连判定做域名嗅探；切到 bypass / global 后 should_direct 会直接短路，不得再嗅探。
    #[test]
    fn need_geosite_sniff_skips_domain_rules_outside_smart_mode() {
        let mut state = minimal_app_state();
        state.force_direct_domains = DomainSet::compile(&[".direct.example".to_string()]);

        state
            .runtime
            .proxy_mode
            .store(ProxyMode::Smart.as_u8(), Ordering::Relaxed);
        assert!(state.need_geosite_sniff());

        state
            .runtime
            .proxy_mode
            .store(ProxyMode::Bypass.as_u8(), Ordering::Relaxed);
        assert!(
            !state.need_geosite_sniff(),
            "bypass 模式下应跳过直连判定用的域名嗅探"
        );

        state
            .runtime
            .proxy_mode
            .store(ProxyMode::Global.as_u8(), Ordering::Relaxed);
        assert!(
            !state.need_geosite_sniff(),
            "global 模式下应跳过直连判定用的域名嗅探"
        );
    }
}
