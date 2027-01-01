use anyhow::{Context, Result, anyhow};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, trace, warn};

use crate::sniff::{SniffConfig, sniff_domain};
use crate::socket_factory::connect_tcp_stream;
use crate::socks5::{Socks5Target, socks5_connect};
use crate::state::AppState;
use crate::upstream::Upstream;
use crate::util::{
    RelayEnd, half_close_grace, relay_tcp_streams, tcp_relay_copy_errors,
    tcp_relay_half_close_timeouts,
};

#[derive(Debug)]
pub enum TcpUpstreamTarget {
    Direct(SocketAddr),
    Socks5Ip(SocketAddr),
    Socks5Domain { host: String, port: u16 },
}

/// 在指定分组内尝试连接 SOCKS5，失败自动在同组内换 upstream，全组失败后 fallback 到 default 分组
async fn try_connect_socks5_group(
    target: &TcpUpstreamTarget,
    state: &Arc<AppState>,
    mut group: &str,
    exclude: Option<&str>,
) -> Result<(TcpStream, Arc<Upstream>)> {
    let mut failed: HashSet<String> = HashSet::new();
    if let Some(id) = exclude {
        failed.insert(id.to_string());
    }
    // 组内全失败时，如果其中至少有一次是"代理到目标"级别的拒绝，就把那条错误
    // 抛出去而不是笼统的 "all upstreams failed"：SOCKS5 入站要靠它决定回哪个
    // REP（0x05 connection refused 等），否则客户端只能看到笼统的 0x01。
    let mut last_target_error: Option<anyhow::Error> = None;

    // 目标是 IPv6 字面量时，没有 IPv6 出口的链路必然要等一个隧道 RTT 才以零字节
    // 失败。组内一条都没有就直接报错：换哪条都一样，逐条重试只是把同样的等待
    // 重复一遍。目标带域名时由 upstream 自己解析，不在此列。
    let ipv6_target = match target {
        TcpUpstreamTarget::Socks5Ip(addr) if addr.is_ipv6() => Some(addr),
        _ => None,
    };

    loop {
        if let Some(addr) = ipv6_target
            && !state.upstreams.group_has_ipv6_capable(group)
        {
            if group == "default" {
                // 优先抛出之前已经拿到的目标级错误（例如 SOCKS5 REP 0x05）：它比
                // "组内没有 IPv6 出口"更具体，socks5_in 要靠它决定回给客户端的 REP，
                // 换成笼统错误会让客户端只收到 0x01。
                return Err(last_target_error.unwrap_or_else(|| {
                    anyhow!("no upstream in group 'default' has an IPv6 exit, cannot reach {addr}")
                }));
            }
            // 降级到 debug：这条按连接触发，且回退后多半能成功，打 warn 只会
            // 淹掉真正说明原因的那条错误日志。
            debug!(
                group = %group,
                target = %addr,
                "no upstream in group has an IPv6 exit, fallback to default"
            );
            group = "default";
            failed.clear();
            continue;
        }

        let up = if failed.is_empty() {
            state
                .upstreams
                .pick_from_group(group, ipv6_target.is_some())
        } else {
            state
                .upstreams
                .pick_excluding_many_from_group(group, &failed, ipv6_target.is_some())
        };

        let up = match up {
            Some(u) => u,
            None => {
                if group == "default" {
                    return Err(match last_target_error {
                        Some(e) => e,
                        None => anyhow!("all upstreams in default group failed"),
                    });
                } else {
                    warn!(
                        "all upstreams in group '{}' failed, fallback to default",
                        group
                    );
                    group = "default";
                    failed.clear();
                    continue;
                }
            }
        };

        match connect_tcp_upstream(
            target,
            up.addr,
            state.config.fwmark,
            state.socks5_credentials(),
            std::time::Duration::from_secs(state.config.connect_timeout_secs),
            state.config.tcp_nodelay,
        )
        .await
        {
            Ok(s) => return Ok((s, up)),
            Err(e) => {
                let target_level = is_target_level_error(&e);
                warn!(
                    upstream_id = %up.id,
                    upstream_alias = %up.alias_label(),
                    error = format!("{:#}", e),
                    target_level = target_level,
                    "upstream connect failed"
                );
                // 目标级拒绝只影响本次请求：failed 集合已把该上游排除，下一轮换
                // 一条再试；把整条上游冷却 60 秒会连带影响同组其他目标。
                if !target_level {
                    up.penalize();
                } else {
                    last_target_error = Some(e);
                }
                failed.insert(up.id.clone());
            }
        }
    }
}

/// 该错误是否只是"代理到目标"这段不通（SOCKS5 CONNECT 被拒），而不是上游本身
/// 有问题。前者只该在本次请求里换一条上游，不该把整条上游打入冷却。
fn is_target_level_error(e: &anyhow::Error) -> bool {
    e.downcast_ref::<crate::socks5::Socks5ReplyError>()
        .is_some_and(|reply| reply.is_target_level())
}

/// 建连超时错误。
///
/// 底层是 `ETIMEDOUT` 而不是纯文本：`socks5_in::rep_code_for` 靠 `raw_os_error`
/// 决定回哪个 REP，纯文本只能退化成 `0x01` general failure。`what` 作为上下文
/// 区分是直连超时还是上游 SOCKS5 超时 —— anyhow 的 `downcast_ref` 会穿过 context
/// 找到底层的 `io::Error`，所以两者兼得。
fn connect_timeout_error(what: &'static str) -> anyhow::Error {
    anyhow::Error::from(std::io::Error::from_raw_os_error(libc::ETIMEDOUT)).context(what)
}

/// 给建连 future 套统一超时，并把超时转成带 `ETIMEDOUT` 的错误，
/// 避免各调用点各写一套分类口径。
async fn with_connect_timeout<T>(
    fut: impl std::future::Future<Output = Result<T>>,
    timeout: std::time::Duration,
    what: &'static str,
) -> Result<T> {
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| connect_timeout_error(what))?
}

pub fn decide_tcp_upstream_target(
    orig_dst: SocketAddr,
    direct: bool,
    sniffed_sni: Option<&str>,
) -> TcpUpstreamTarget {
    if direct {
        TcpUpstreamTarget::Direct(orig_dst)
    } else if let Some(host) = sniffed_sni {
        TcpUpstreamTarget::Socks5Domain {
            host: host.to_string(),
            port: orig_dst.port(),
        }
    } else {
        TcpUpstreamTarget::Socks5Ip(orig_dst)
    }
}

pub async fn connect_tcp_upstream(
    target: &TcpUpstreamTarget,
    socks5_addr: SocketAddr,
    fwmark: u32,
    creds: Option<(&str, &str)>,
    timeout: std::time::Duration,
    tcp_nodelay: bool,
) -> Result<TcpStream> {
    match target {
        TcpUpstreamTarget::Direct(addr) => {
            debug!(addr = %addr, "direct connect");
            with_connect_timeout(
                direct_connect(*addr, fwmark, tcp_nodelay),
                timeout,
                "direct connect timeout",
            )
            .await
        }
        TcpUpstreamTarget::Socks5Ip(addr) => {
            debug!(addr = %addr, "proxy connect by ip");
            with_connect_timeout(
                socks5_connect(
                    Socks5Target::Ip(*addr),
                    socks5_addr,
                    fwmark,
                    creds,
                    tcp_nodelay,
                ),
                timeout,
                "SOCKS5 connect timeout",
            )
            .await
        }
        TcpUpstreamTarget::Socks5Domain { host, port } => {
            debug!(host = %host, port = port, "proxy connect by hostname");
            with_connect_timeout(
                socks5_connect(
                    Socks5Target::Domain(host.as_str(), *port),
                    socks5_addr,
                    fwmark,
                    creds,
                    tcp_nodelay,
                ),
                timeout,
                "SOCKS5 connect timeout",
            )
            .await
        }
    }
}

pub async fn direct_connect(
    orig_dst: SocketAddr,
    fwmark: u32,
    tcp_nodelay: bool,
) -> Result<TcpStream> {
    debug!(dst = %orig_dst, "direct connect");
    connect_tcp_stream(orig_dst, fwmark, tcp_nodelay)
        .await
        .with_context(|| format!("direct connect to {orig_dst} failed"))
}

async fn relay_tcp(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    splice: bool,
    half_close_timeout: Option<Duration>,
    target: SocketAddr,
    up: Option<&Upstream>,
    start: Instant,
) -> Result<()> {
    let relay_result = relay_tcp_streams(client, upstream, splice, half_close_timeout).await;
    let duration = start.elapsed();

    match relay_result {
        Ok(RelayEnd::Finished { sent, recv }) => {
            if let Some(up) = up {
                debug!(
                    target = %target,
                    upstream_id = %up.id,
                    upstream_alias = %up.alias_label(),
                    score = up.score(),
                    sent = sent,
                    recv = recv,
                    duration_ms = duration.as_millis(),
                    "TCP finished"
                );
            } else {
                debug!(
                    target = %target,
                    duration_ms = duration.as_millis(),
                    sent = sent,
                    recv = recv,
                    "TCP direct finished"
                );
            }
            Ok(())
        }
        Ok(RelayEnd::HalfCloseTimeout { grace_secs }) => {
            // 每次触发一条，不做采样：这条日志同时是“泄漏是否仍在发生”的唯一现场证据，
            // 采样会掩盖泄漏速率。带上累计值，运维可直接从日志算出回收速率。
            let total = tcp_relay_half_close_timeouts();
            if let Some(up) = up {
                warn!(
                    target = %target,
                    upstream_id = %up.id,
                    upstream_alias = %up.alias_label(),
                    grace_secs = grace_secs,
                    duration_ms = duration.as_millis(),
                    total = total,
                    "TCP relay half-closed and silent, session reclaimed with RST"
                );
            } else {
                warn!(
                    target = %target,
                    grace_secs = grace_secs,
                    duration_ms = duration.as_millis(),
                    total = total,
                    "TCP direct relay half-closed and silent, session reclaimed with RST"
                );
            }
            Ok(())
        }
        Err(e) => {
            let copy_errors_total = tcp_relay_copy_errors();
            if let Some(up) = up {
                error!(
                    target = %target,
                    upstream_id = %up.id,
                    upstream_alias = %up.alias_label(),
                    score = up.score(),
                    copy_errors_total = copy_errors_total,
                    error = format!("{:#}", e),
                    "TCP relay error"
                );
            } else {
                error!(
                    target = %target,
                    copy_errors_total = copy_errors_total,
                    error = format!("{:#}", e),
                    "TCP direct relay error"
                );
            }
            Err(e)
        }
    }
}

async fn pick_and_connect(
    target: &TcpUpstreamTarget,
    state: &Arc<AppState>,
    client_addr: &SocketAddr,
    orig_dst: SocketAddr,
    domain: Option<&str>,
    group: &str,
    exclude: Option<&str>,
) -> Result<(TcpStream, Arc<Upstream>)> {
    trace!(
        client = %client_addr,
        orig_dst = %orig_dst,
        domain = ?domain,
        group = %group,
        "tcp upstream select"
    );

    let (s, up) = try_connect_socks5_group(target, state, group, exclude).await?;
    debug!(
        upstream_id = %up.id,
        upstream_alias = %up.alias_label(),
        upstream_addr = %up.addr,
        score = up.score(),
        target = %orig_dst,
        "selected upstream"
    );
    Ok((s, up))
}

/// 已建好的一条上游连接，以及选中它的 upstream（直连时为 `None`）。
pub struct TcpConnection {
    pub upstream: TcpStream,
    pub up: Option<Arc<Upstream>>,
}

/// 路由决策 + 建连（含 upstream 缓存回写），不含 relay。
///
/// 拆出来是为了让 SOCKS5 入站在「建连成功」与「开始 relay」之间插入自己的
/// 成功回复 —— SOCKS5 要求 REP 反映建连结果，不能提前回。
///
/// - `domain_hint`：调用方已知目标域名（SOCKS5 入站 ATYP=0x03）时直接采用，
///   跳过 sniff；域名规则照常参与判定。
/// - `direct_override`：调用方已把直连结论定死，跳过 `should_direct`。
///   socks5 入站对**每条**请求都会传（IP 目标由 `should_direct` 预先算好，
///   域名目标由域名规则或解析结果决定）—— 客户端在拿到 REP 前不发数据，
///   嗅探必然白等，且解析失败时没有可信 IP 可喂给 IP 规则。
pub async fn connect_tcp_target(
    client: &TcpStream,
    client_addr: SocketAddr,
    orig_dst: SocketAddr,
    domain_hint: Option<&str>,
    direct_override: Option<bool>,
    state: &Arc<AppState>,
) -> Result<TcpConnection> {
    let sniff_cfg = SniffConfig {
        tcp_peek_buffer_size: state.config.tcp_peek_buffer_size,
    };

    // 1. 基于 IP 判断直连（不 sniff）。调用方已给定结论时不再重算 ——
    //    域名目标的占位 IP（0.0.0.0）跑 IP 规则只会得出错误答案。
    let direct_by_ip = direct_override.unwrap_or_else(|| state.should_direct(orig_dst.ip(), None));

    // 2. 判断是否需要 sniff 域名
    let need_sniff_for_geosite = state.need_geosite_sniff();
    let need_sniff_for_upstream = state.need_upstream_domain_sniff(client_addr.ip());

    // 3. 域名：已知则直接用；否则按需嗅探
    let domain: Option<String> = match (domain_hint, direct_override) {
        (Some(hint), _) => Some(hint.to_string()),
        (None, Some(_)) => None,
        (None, None) => {
            // 仅当确定不需要 sniff 时，才走 fast-path 直连
            if direct_by_ip && !need_sniff_for_geosite && !need_sniff_for_upstream {
                let target = decide_tcp_upstream_target(orig_dst, true, None);
                if let TcpUpstreamTarget::Direct(target_addr) = target {
                    let timeout = std::time::Duration::from_secs(state.config.connect_timeout_secs);
                    let upstream = with_connect_timeout(
                        direct_connect(target_addr, state.config.fwmark, state.config.tcp_nodelay),
                        timeout,
                        "direct connect timeout",
                    )
                    .await?;
                    return Ok(TcpConnection { upstream, up: None });
                }
            }

            // 只有以下情况才 sniff：
            // - geosite 需要域名辅助决策（无论直连还是代理）
            // - 或：IP 判断为代理，且 client_domain_routes 需要域名选 upstream
            if need_sniff_for_geosite || (!direct_by_ip && need_sniff_for_upstream) {
                sniff_domain(client, orig_dst, &state.sniffers, &sniff_cfg).await
            } else {
                None
            }
        }
    };

    // 4. 最终直连判断
    let direct = match direct_override {
        Some(forced) => forced,
        None if need_sniff_for_geosite => state.should_direct(orig_dst.ip(), domain.as_deref()),
        None => direct_by_ip,
    };

    let target = decide_tcp_upstream_target(orig_dst, direct, domain.as_deref());

    // 5. 代理路径上选 upstream 分组
    let (upstream, up, use_cache, cache_hit) = match target {
        TcpUpstreamTarget::Direct(target_addr) => {
            let timeout = std::time::Duration::from_secs(state.config.connect_timeout_secs);
            let s = with_connect_timeout(
                direct_connect(target_addr, state.config.fwmark, state.config.tcp_nodelay),
                timeout,
                "direct connect timeout",
            )
            .await?;
            (s, None, false, false)
        }
        _ => {
            let target_ip = orig_dst.ip();
            // 分组解析提到缓存之前：缓存读写都要按该组的策略决定是否启用
            let group = state.lookup_upstream_group(client_addr.ip(), target_ip, domain.as_deref());
            let use_cache = state.upstreams.strategy_for(group).uses_route_cache();

            // 尝试 upstream 缓存。命中也要过避让检查：否则刚建连失败、或刚被健康
            // 检查判死的链路，还能在 route_cache_ttl_secs 窗口内继续被拨号。
            let mut cached_up = use_cache
                .then(|| state.get_cached_upstream(client_addr.ip(), target_ip, domain.as_deref()))
                .flatten();
            if cached_up.as_ref().is_some_and(|up| up.is_penalized()) {
                let up = cached_up.take().expect("checked above");
                debug!(
                    upstream_id = %up.id,
                    upstream_alias = %up.alias_label(),
                    "cached upstream is penalized, re-pick"
                );
                state.remove_cached_upstream(client_addr.ip(), target_ip, domain.as_deref());
            }
            if let Some(cached_up) = cached_up {
                match connect_tcp_upstream(
                    &target,
                    cached_up.addr,
                    state.config.fwmark,
                    state.socks5_credentials(),
                    std::time::Duration::from_secs(state.config.connect_timeout_secs),
                    state.config.tcp_nodelay,
                )
                .await
                {
                    Ok(s) => {
                        debug!(
                            upstream_id = %cached_up.id,
                            upstream_alias = %cached_up.alias_label(),
                            upstream_addr = %cached_up.addr,
                            score = cached_up.score(),
                            target = %orig_dst,
                            "cached upstream"
                        );
                        (s, Some(cached_up), use_cache, true)
                    }
                    Err(e) => {
                        warn!(
                            upstream_id = %cached_up.id,
                            upstream_alias = %cached_up.alias_label(),
                            error = format!("{:#}", e),
                            "cached upstream connect failed, falling back to pick"
                        );
                        state.remove_cached_upstream(
                            client_addr.ip(),
                            target_ip,
                            domain.as_deref(),
                        );
                        if !is_target_level_error(&e) {
                            cached_up.penalize();
                        }
                        let (s, up) = pick_and_connect(
                            &target,
                            state,
                            &client_addr,
                            orig_dst,
                            domain.as_deref(),
                            group,
                            Some(&cached_up.id),
                        )
                        .await?;
                        (s, Some(up), use_cache, false)
                    }
                }
            } else {
                let (s, up) = pick_and_connect(
                    &target,
                    state,
                    &client_addr,
                    orig_dst,
                    domain.as_deref(),
                    group,
                    None,
                )
                .await?;
                (s, Some(up), use_cache, false)
            }
        }
    };

    // 缓存 upstream 选择：仅依赖分数的策略保留 per-target 亲和。
    // 命中不回写：TTL 从最后一次重新选路开始计。否则持续有连接的目标会被每次
    // 命中续期，永远不再重新比较分数，缓存等于把策略彻底关掉。
    if use_cache
        && !cache_hit
        && let Some(ref up) = up
    {
        state.cache_upstream(client_addr.ip(), orig_dst.ip(), domain.as_deref(), up);
    }

    Ok(TcpConnection { upstream, up })
}

/// 打分登记 + relay。连接生命周期与计分的绑定都在这里。
pub async fn relay_established(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    up: Option<&Arc<Upstream>>,
    orig_dst: SocketAddr,
    state: &Arc<AppState>,
) -> Result<()> {
    let relay_start = Instant::now();
    // `_token` 绑定到函数作用域末尾才 drop，因此活跃连接计数覆盖整段 relay，
    // 与原先两条分支各自 drop 的时序一致。
    let _token = up.map(|up| up.track(upstream.as_raw_fd()));
    relay_tcp(
        client,
        upstream,
        state.config.splice,
        half_close_grace(state.config.half_close_timeout),
        orig_dst,
        up.map(Arc::as_ref),
        relay_start,
    )
    .await
}

pub async fn handle_tcp_connection(
    mut client: TcpStream,
    client_addr: SocketAddr,
    orig_dst: SocketAddr,
    state: Arc<AppState>,
) -> Result<()> {
    let mut conn = connect_tcp_target(&client, client_addr, orig_dst, None, None, &state).await?;
    relay_established(
        &mut client,
        &mut conn.upstream,
        conn.up.as_ref(),
        orig_dst,
        &state,
    )
    .await
}

/// accept 返回的错误是否属于「队列里那条连接自己失败」，可以立刻重试。
///
/// 这类错误每条连接只出现一次（内核把那条连接作废并返回错误），`accept(2)`
/// 明确要求像 `EAGAIN` 一样重试。其余错误（`EMFILE`/`ENOBUFS`/`EBADF` …）可能是
/// 持续状态，不退避就会空转一个核并刷爆日志。
///
/// tokio 的 `accept()` 内部会自己吸收 `WouldBlock`，所以这里不必考虑它。
fn accept_retry_immediately(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(
            libc::ECONNABORTED
                | libc::ENETDOWN
                | libc::EPROTO
                | libc::ENOPROTOOPT
                | libc::EHOSTDOWN
                | libc::ENONET
                | libc::EHOSTUNREACH
                | libc::EOPNOTSUPP
                | libc::ENETUNREACH
        )
    )
}

/// accept 一条连接；失败按错误性质重试或退避，返回 `None` 表示这一轮没拿到连接。
///
/// 一次 accept 错误（典型是客户端在 accept 前 RST 的 ECONNABORTED）不能打死
/// listener：普通监听一旦退出就不会自己回来，该端口从此永久失效。
///
/// 瞬态错误（RST、上游/路由抖动）是高并发下的常态，降为 debug 免得刷屏；
/// 需要退避的资源耗尽与致命错误才是要人看见的。
///
/// port-forward 与 socks5 入站共用这一份，避免修了一处漏掉另一处。
async fn accept_with_backoff(
    listener: &TcpListener,
    listen_addr: SocketAddr,
    kind: &'static str,
) -> Option<(TcpStream, SocketAddr)> {
    match listener.accept().await {
        Ok(v) => Some(v),
        Err(e) => {
            if accept_retry_immediately(&e) {
                debug!(
                    listen_addr = %listen_addr,
                    kind,
                    error = format!("{:#}", e),
                    "accept failed, retrying"
                );
            } else {
                warn!(
                    listen_addr = %listen_addr,
                    kind,
                    error = format!("{:#}", e),
                    "accept failed, backing off"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            None
        }
    }
}

pub async fn run_tcp_port_forward(
    listener: TcpListener,
    remote: SocketAddr,
    state: Arc<AppState>,
    cancel: CancellationToken,
) -> Result<()> {
    info!(
        "port-forward TCP: listening on {}, forwarding to {} via SOCKS5",
        listener.local_addr()?,
        remote
    );

    let listen_addr = listener.local_addr()?;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                info!(
                    listen_addr = %listen_addr,
                    remote = %remote,
                    "port-forward TCP shutting down"
                );
                break;
            }
            accepted = accept_with_backoff(&listener, listen_addr, "port-forward TCP") => {
                let Some((mut client, peer_addr)) = accepted else {
                    continue;
                };
                // 回程方向（上游 -> 客户端）；accept 循环里丢弃错误：为一个
                // socket 选项拒绝连接（或打断整个循环）比付这段延迟更糟。
                if state.config.tcp_nodelay {
                    let _ = client.set_nodelay(true);
                }
                let state_for_task = state.clone();
                state.tcp_handlers.spawn(|cancel| async move {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            debug!(peer = %peer_addr, remote = %remote, "port-forward TCP handler cancelled");
                        }
                        _ = async {
                            let state = state_for_task;
                            debug!(peer = %peer_addr, remote = %remote, "port-forward TCP via SOCKS5");

                            let target = TcpUpstreamTarget::Socks5Ip(remote);
                            let (mut upstream, up) = match try_connect_socks5_group(&target, &state, "default", None).await {
                                Ok((s, up)) => {
                                    debug!(
                                        upstream_id = %up.id,
                                        upstream_alias = %up.alias_label(),
                                        upstream_addr = %up.addr,
                                        score = up.score(),
                                        remote = %remote,
                                        "selected upstream for port-forward"
                                    );
                                    (s, up)
                                }
                                Err(e) => {
                                    error!(
                                        remote = %remote,
                                        error = format!("{:#}", e),
                                        "port-forward upstream connect failed"
                                    );
                                    return;
                                }
                            };

                            let start = Instant::now();
                            let _token = up.track(upstream.as_raw_fd());
                            let relay_result = relay_tcp_streams(
                                &mut client,
                                &mut upstream,
                                state.config.splice,
                                half_close_grace(state.config.half_close_timeout),
                            ).await;
                            let duration = start.elapsed();

                            match relay_result {
                                Ok(RelayEnd::Finished { sent, recv }) => {
                                    info!(
                                        remote = %remote,
                                        peer = %peer_addr,
                                        upstream_id = %up.id,
                                        upstream_alias = %up.alias_label(),
                                        score = up.score(),
                                        sent = sent,
                                        recv = recv,
                                        duration_ms = duration.as_millis(),
                                        "TCP port-forward finished"
                                    );
                                }
                                Ok(RelayEnd::HalfCloseTimeout { grace_secs }) => {
                                    warn!(
                                        remote = %remote,
                                        peer = %peer_addr,
                                        upstream_id = %up.id,
                                        upstream_alias = %up.alias_label(),
                                        grace_secs = grace_secs,
                                        duration_ms = duration.as_millis(),
                                        total = tcp_relay_half_close_timeouts(),
                                        "port-forward TCP half-closed and silent, session reclaimed with RST"
                                    );
                                }
                                Err(e) => {
                                    error!(
                                        remote = %remote,
                                        upstream_id = %up.id,
                                        upstream_alias = %up.alias_label(),
                                        score = up.score(),
                                        copy_errors_total = tcp_relay_copy_errors(),
                                        error = format!("{:#}", e),
                                        "port-forward TCP relay error"
                                    );
                                }
                            }
                        } => {}
                    }
                });
            }
        }
    }

    Ok(())
}

/// SOCKS5 入站的 accept 循环。
///
/// 与 [`run_tcp_port_forward`] 同构（普通监听 socket、accept 错误分类与退避一致、
/// 每连接一个 `tcp_handlers` 任务），区别只在每条连接先做 SOCKS5 握手、再按
/// 客户端声明的目标走完整的路由与上游选择逻辑。
pub async fn run_socks5_in_accept_loop(
    listener: TcpListener,
    state: Arc<AppState>,
    cancel: CancellationToken,
) -> Result<()> {
    let listen_addr = listener.local_addr()?;
    info!(listen_addr = %listen_addr, "SOCKS5 inbound accept loop started");

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                info!(listen_addr = %listen_addr, "SOCKS5 inbound shutting down");
                break;
            }
            accepted = accept_with_backoff(&listener, listen_addr, "SOCKS5 inbound") => {
                let Some((stream, peer_addr)) = accepted else {
                    continue;
                };
                // 回程方向（上游 -> 客户端），同时覆盖 SOCKS5 握手期的回复：
                // 问候回复与 REP 都是几字节的小写，Nagle 会把它们压到对端
                // delayed-ACK 之后才发。accept 循环里丢弃错误，理由同 port-forward。
                if state.config.tcp_nodelay {
                    let _ = stream.set_nodelay(true);
                }
                let state_for_task = state.clone();
                state.tcp_handlers.spawn(|cancel| async move {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            debug!(peer = %peer_addr, "SOCKS5 inbound handler cancelled");
                        }
                        _ = async {
                            if let Err(e) =
                                crate::socks5_in::handle_socks5_in_connection(
                                    stream,
                                    peer_addr,
                                    state_for_task,
                                )
                                .await
                            {
                                debug!(
                                    peer = %peer_addr,
                                    error = format!("{:#}", e),
                                    "SOCKS5 inbound connection error"
                                );
                            }
                        } => {}
                    }
                });
            }
        }
    }

    Ok(())
}

pub async fn tcp_accept_loop(
    listener: TcpListener,
    state: Arc<AppState>,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                info!("TCP accept loop shutting down");
                break;
            }
            // accept 分支放到后面
            res = listener.accept() => {
                match res {
                    Ok((stream, peer_addr)) => {
                        // 回程方向（上游 -> 客户端）；accept 循环里丢弃错误，理由同上。
                        if state.config.tcp_nodelay {
                            let _ = stream.set_nodelay(true);
                        }
                        let state_for_task = state.clone();
                        state.tcp_handlers.spawn(|cancel| async move {
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => {
                                    debug!(peer = %peer_addr, "TCP handler cancelled");
                                }
                                _ = async {
                                    let state = state_for_task;
                                    let orig_dst = match stream.local_addr() {
                                        Ok(addr) => addr,
                                        Err(e) => {
                                            error!(error = format!("{:#}", e), "failed to get local_addr");
                                            return;
                                        }
                                    };

                                    debug!(peer = %peer_addr, orig_dst = %orig_dst, "TCP connection");
                                    if let Err(e) = handle_tcp_connection(stream, peer_addr, orig_dst, state).await {
                                            error!(peer = %peer_addr, error = format!("{:#}", e), "tcp handling error");
                                    }
                                } => {}
                            }
                        });
                    }
                    Err(e) => {
                        // 非 WouldBlock 的错误不会清除 socket readiness，立刻重试会马上返回
                        // 同一个错误：空转一个核并刷爆日志。瞬态错误降为 debug 免得刷屏。
                        let immediate = accept_retry_immediately(&e);
                        if immediate {
                            debug!(
                                error = format!("{:#}", e),
                                "failed to accept TCP connection, retrying"
                            );
                        } else {
                            error!(
                                error = format!("{:#}", e),
                                "failed to accept TCP connection, backing off"
                            );
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::ProxyMode;
    use std::sync::atomic::Ordering;

    #[test]
    fn accept_error_is_classified_transient_or_persistent() {
        let io = |code| std::io::Error::from_raw_os_error(code);

        // 队列里那条连接自己失败：每条连接一次，立刻重试（不能睡）
        for code in [
            libc::ECONNABORTED,
            libc::ENETDOWN,
            libc::EPROTO,
            libc::ENOPROTOOPT,
            libc::EHOSTDOWN,
            libc::ENONET,
            libc::EHOSTUNREACH,
            libc::EOPNOTSUPP,
            libc::ENETUNREACH,
        ] {
            assert!(
                accept_retry_immediately(&io(code)),
                "errno {code} should retry immediately"
            );
        }

        // 资源耗尽与致命错误：可能是持续状态，必须退避
        for code in [
            libc::EMFILE,
            libc::ENFILE,
            libc::ENOBUFS,
            libc::ENOMEM,
            libc::EBADF,
        ] {
            assert!(
                !accept_retry_immediately(&io(code)),
                "errno {code} should back off"
            );
        }
    }

    #[test]
    fn decide_direct() {
        let dst = "8.8.8.8:443".parse().unwrap();
        let target = decide_tcp_upstream_target(dst, true, None);
        assert!(matches!(target, TcpUpstreamTarget::Direct(a) if a == dst));
    }

    #[test]
    fn decide_socks5_ip() {
        let dst = "8.8.8.8:443".parse().unwrap();
        let target = decide_tcp_upstream_target(dst, false, None);
        assert!(matches!(target, TcpUpstreamTarget::Socks5Ip(a) if a == dst));
    }

    #[test]
    fn decide_socks5_domain() {
        let dst = "8.8.8.8:443".parse().unwrap();
        let target = decide_tcp_upstream_target(dst, false, Some("example.com"));
        match target {
            TcpUpstreamTarget::Socks5Domain { host, port } => {
                assert_eq!(host, "example.com");
                assert_eq!(port, 443);
            }
            _ => panic!("expected Socks5Domain"),
        }
    }

    #[test]
    fn decide_socks5_domain_keeps_orig_port() {
        let dst = "1.2.3.4:8080".parse().unwrap();
        let target = decide_tcp_upstream_target(dst, false, Some("foo.bar"));
        match target {
            TcpUpstreamTarget::Socks5Domain { host, port } => {
                assert_eq!(host, "foo.bar");
                assert_eq!(port, 8080);
            }
            _ => panic!("expected Socks5Domain"),
        }
    }

    /// 建连超时错误必须携带 ETIMEDOUT，供 `socks5_in::rep_code_for` 映射成
    /// 0x06；纯文本错误只能退化成 0x01。用 pending future + 暂停时钟验证，
    /// 不依赖真实网络可达性。
    #[tokio::test(start_paused = true)]
    async fn with_connect_timeout_maps_timeout_to_etimedout() {
        let err = with_connect_timeout(
            std::future::pending::<Result<TcpStream>>(),
            std::time::Duration::from_secs(1),
            "direct connect timeout",
        )
        .await
        .unwrap_err();
        let io_err = err
            .downcast_ref::<std::io::Error>()
            .expect("超时错误底层应为 io::Error");
        assert_eq!(io_err.raw_os_error(), Some(libc::ETIMEDOUT));
    }

    // ===== 半关闭静默超时：真实 loopback socket 集成测试 =====
    //
    // 计时语义已由 `src/relay.rs` 的 duplex + 暂停时钟单测确定性地覆盖，这里只留
    // 必须用真 socket 才能验证的两条性质：
    // 1. 回收时确实发出 RST（`SO_LINGER=0` 只对真实 fd 有意义）；
    // 2. 正常双向关闭仍走 FIN，不会被误判成泄漏回收。
    //
    // 不依赖 TPROXY/root：直接用两个已建立的 `TcpStream` 调用 `relay_tcp_streams`，
    // 与 `handle_tcp_connection` 的调用方式完全一致。上游由测试端自己扮演——它连到
    // `back`，relay 侧 accept 出来的就是出站 socket。

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // ===== 连接登记：走真实 handler 的集成测试 =====
    //
    // least_conn 依赖 track() 的登记与 ConnToken 的存活期。直接调 track() 的单测
    // 证明不了生产路径仍会登记连接，这里用一个假 SOCKS5 上游跑一遍
    // handle_tcp_connection，验证建连 + 回显期间计数为 1、连接结束后归零。
    //
    // 配置里 fwmark = 0：SO_MARK 需要 CAP_NET_ADMIN，测试进程通常没有。

    /// 极简 SOCKS5 服务端：no-auth 握手 → CONNECT 成功 → 之后原样回显。
    async fn spawn_fake_socks5() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = serve_fake_socks5(&mut sock).await;
                });
            }
        });
        addr
    }

    /// 同上，并把收到的 CONNECT 目标（`"host:port"`）记下来。
    async fn spawn_recording_fake_socks5() -> (SocketAddr, Arc<std::sync::Mutex<Option<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(std::sync::Mutex::new(None));
        let sink = Arc::clone(&recorded);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let sink = Arc::clone(&sink);
                tokio::spawn(async move {
                    let _ = serve_fake_socks5_recording(&mut sock, Some(sink.as_ref())).await;
                });
            }
        });
        (addr, recorded)
    }

    /// 同上，并统计被拨号次数：用于验证"缓存命中不再拨号已避让的上游"。
    async fn spawn_counting_fake_socks5() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = serve_fake_socks5(&mut sock).await;
                });
            }
        });
        (addr, hits)
    }

    /// 对任何 CONNECT 都回 `0x05 connection refused` 的假上游：代理本身可达、
    /// 鉴权通过，只是"到目标"这段不通。
    async fn serve_refusing_fake_socks5(sock: &mut TcpStream) -> std::io::Result<()> {
        let mut head = [0u8; 2];
        sock.read_exact(&mut head).await?;
        let mut methods = vec![0u8; head[1] as usize];
        sock.read_exact(&mut methods).await?;
        sock.write_all(&[0x05, 0x00]).await?;

        let mut req = [0u8; 4];
        sock.read_exact(&mut req).await?;
        // 测试只用 IPv4 目标：ATYP(1) + addr(4) + port(2)
        let skip = match req[3] {
            0x01 => 6,
            0x04 => 18,
            _ => return Ok(()),
        };
        let mut dst = [0u8; 18];
        sock.read_exact(&mut dst[..skip]).await?;
        sock.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        Ok(())
    }

    async fn spawn_refusing_fake_socks5() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = serve_refusing_fake_socks5(&mut sock).await;
                });
            }
        });
        (addr, hits)
    }

    /// 握手成功后就彻底静默、也不关连接的假上游：模拟忽略 `Connection: close`
    /// 的源站，用来验证明文转发的空闲回收。
    #[cfg(feature = "http-in")]
    async fn serve_silent_fake_socks5(mut sock: TcpStream) -> std::io::Result<()> {
        let mut head = [0u8; 2];
        sock.read_exact(&mut head).await?;
        let mut methods = vec![0u8; head[1] as usize];
        sock.read_exact(&mut methods).await?;
        sock.write_all(&[0x05, 0x00]).await?;

        let mut req = [0u8; 4];
        sock.read_exact(&mut req).await?;
        let skip = match req[3] {
            0x01 => 6,
            0x04 => 18,
            0x03 => {
                let mut len = [0u8; 1];
                sock.read_exact(&mut len).await?;
                len[0] as usize + 2
            }
            _ => return Ok(()),
        };
        let mut dst = vec![0u8; skip];
        sock.read_exact(&mut dst).await?;
        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;

        // 不读、不写、不关：把 socket 挂在这里。
        std::future::pending::<()>().await;
        Ok(())
    }

    /// 假 SOCKS5 上游：握手成功后把 `len` 字节写完就关连接，用于验证响应回传的完整性。
    #[cfg(feature = "http-in")]
    async fn serve_blob_fake_socks5(mut sock: TcpStream, len: usize) -> std::io::Result<()> {
        let mut head = [0u8; 2];
        sock.read_exact(&mut head).await?;
        let mut methods = vec![0u8; head[1] as usize];
        sock.read_exact(&mut methods).await?;
        sock.write_all(&[0x05, 0x00]).await?;

        let mut req = [0u8; 4];
        sock.read_exact(&mut req).await?;
        let skip = match req[3] {
            0x01 => 6,
            0x04 => 18,
            0x03 => {
                let mut len = [0u8; 1];
                sock.read_exact(&mut len).await?;
                len[0] as usize + 2
            }
            _ => return Ok(()),
        };
        let mut dst = vec![0u8; skip];
        sock.read_exact(&mut dst).await?;
        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;

        // 每个字节编码自己的位置：截断、改写和「同长度但错位」都能被抓到。
        let blob: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        sock.write_all(&blob).await?;
        // 先关写方向再把读方向读干净：直接 drop 一个还有未读数据的 socket 会发
        // RST，把还躺在内核缓冲里的响应数据一起丢掉，测试就会误判成代理截断。
        sock.shutdown().await?;
        let mut drain = [0u8; 1024];
        while let Ok(n) = sock.read(&mut drain).await {
            if n == 0 {
                break;
            }
        }
        Ok(())
    }

    #[cfg(feature = "http-in")]
    async fn spawn_blob_fake_socks5(len: usize) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = serve_blob_fake_socks5(sock, len).await;
                });
            }
        });
        addr
    }

    #[cfg(feature = "http-in")]
    async fn spawn_silent_fake_socks5() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = serve_silent_fake_socks5(sock).await;
                });
            }
        });
        addr
    }

    async fn serve_fake_socks5(sock: &mut TcpStream) -> std::io::Result<()> {
        serve_fake_socks5_recording(sock, None).await
    }

    /// 同 `serve_fake_socks5`，可把收到的 CONNECT 目标记下来（形如 `"host:port"`）。
    async fn serve_fake_socks5_recording(
        sock: &mut TcpStream,
        record: Option<&std::sync::Mutex<Option<String>>>,
    ) -> std::io::Result<()> {
        // 握手：VER NMETHODS METHODS...
        let mut head = [0u8; 2];
        sock.read_exact(&mut head).await?;
        let mut methods = vec![0u8; head[1] as usize];
        sock.read_exact(&mut methods).await?;
        sock.write_all(&[0x05, 0x00]).await?; // no-auth

        // 请求：VER CMD RSV ATYP ADDR PORT
        let mut req = [0u8; 4];
        sock.read_exact(&mut req).await?;
        let target = match req[3] {
            0x01 => {
                let mut rest = [0u8; 6]; // IPv4 + port
                sock.read_exact(&mut rest).await?;
                format!(
                    "{}.{}.{}.{}:{}",
                    rest[0],
                    rest[1],
                    rest[2],
                    rest[3],
                    u16::from_be_bytes([rest[4], rest[5]])
                )
            }
            0x04 => {
                let mut rest = [0u8; 18]; // IPv6 + port
                sock.read_exact(&mut rest).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&rest[..16]);
                format!(
                    "[{}]:{}",
                    std::net::Ipv6Addr::from(octets),
                    u16::from_be_bytes([rest[16], rest[17]])
                )
            }
            0x03 => {
                let mut len = [0u8; 1];
                sock.read_exact(&mut len).await?;
                let mut rest = vec![0u8; len[0] as usize + 2];
                sock.read_exact(&mut rest).await?;
                let host = String::from_utf8_lossy(&rest[..len[0] as usize]).to_string();
                let port = u16::from_be_bytes([rest[len[0] as usize], rest[len[0] as usize + 1]]);
                format!("{host}:{port}")
            }
            _ => return Ok(()),
        };
        if let Some(record) = record {
            *record.lock().unwrap() = Some(target);
        }
        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;

        let mut buf = [0u8; 1024];
        loop {
            let n = sock.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            sock.write_all(&buf[..n]).await?;
        }
    }

    /// 以 SOCKS5 客户端身份连入 `listen_addr`，完成 no-auth 握手并发出 CONNECT。
    ///
    /// 返回 (连接, REP 前 4 字节)；调用方接着读 BND 剩余部分与载荷。
    async fn socks5_client_connect(
        listen_addr: SocketAddr,
        atyp_payload: &[u8],
    ) -> (TcpStream, [u8; 4]) {
        socks5_client_connect_with_creds(listen_addr, atyp_payload, None).await
    }

    async fn socks5_client_connect_with_creds(
        listen_addr: SocketAddr,
        atyp_payload: &[u8],
        creds: Option<(&str, &str)>,
    ) -> (TcpStream, [u8; 4]) {
        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        match creds {
            None => {
                client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                let mut sel = [0u8; 2];
                client.read_exact(&mut sel).await.unwrap();
                assert_eq!(sel, [0x05, 0x00], "服务端应选择 no-auth");
            }
            Some((user, pass)) => {
                // 同时提供 no-auth 与用户名/密码，验证服务端配了凭据时选 0x02
                client.write_all(&[0x05, 0x02, 0x00, 0x02]).await.unwrap();
                let mut sel = [0u8; 2];
                client.read_exact(&mut sel).await.unwrap();
                assert_eq!(sel, [0x05, 0x02], "服务端应选择用户名/密码");

                let mut auth = vec![0x01, user.len() as u8];
                auth.extend_from_slice(user.as_bytes());
                auth.push(pass.len() as u8);
                auth.extend_from_slice(pass.as_bytes());
                client.write_all(&auth).await.unwrap();
                let mut st = [0u8; 2];
                client.read_exact(&mut st).await.unwrap();
                assert_eq!(st, [0x01, 0x00], "认证应成功");
            }
        }

        client.write_all(atyp_payload).await.unwrap();
        let mut rep = [0u8; 4];
        client.read_exact(&mut rep).await.unwrap();
        (client, rep)
    }

    /// 起一个真实 socks5 入站 accept 循环，返回 (监听地址, 取消令牌, 任务句柄)。
    fn spawn_socks5_inbound(
        state: Arc<AppState>,
    ) -> (
        SocketAddr,
        CancellationToken,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let listener = TcpListener::from_std(listener).unwrap();
        let cancel = CancellationToken::new();
        let handle = tokio::spawn(run_socks5_in_accept_loop(listener, state, cancel.clone()));
        (addr, cancel, handle)
    }

    #[tokio::test]
    async fn socks5_inbound_forwards_domain_target_to_upstream() {
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
# 命中域名规则 → 判为代理，不做本地解析（测试不依赖真实 DNS）
force_socks5_domains = [".example.com"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        // ATYP=0x03, host="example.com", port=80
        let mut req = vec![0x05, 0x01, 0x00, 0x03, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&80u16.to_be_bytes());

        let (mut client, rep) = tokio::time::timeout(
            Duration::from_secs(5),
            socks5_client_connect(listen_addr, &req),
        )
        .await
        .expect("SOCKS5 入站握手超时");
        assert_eq!(rep, [0x05, 0x00, 0x00, 0x01], "REP 应为成功");
        let mut bnd = [0u8; 6];
        client.read_exact(&mut bnd).await.unwrap();

        client.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping", "载荷应经假 SOCKS5 上游回显");

        // 上游必须收到域名形式（ATYP=0x03），而不是解析后的 IP
        assert_eq!(
            recorded.lock().unwrap().as_deref(),
            Some("example.com:80"),
            "上游应收到客户端声明的域名"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn socks5_inbound_requires_configured_credentials() {
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
socks5_in_user = "alice"
socks5_in_password = "secret"
force_socks5_domains = [".example.com"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        // 不带凭据的客户端必须被拒
        let mut bare = TcpStream::connect(listen_addr).await.unwrap();
        bare.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut sel = [0u8; 2];
        bare.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel, [0x05, 0xFF], "未提供用户名/密码应被拒");

        // 带正确凭据则正常转发
        let mut req = vec![0x05, 0x01, 0x00, 0x03, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&80u16.to_be_bytes());

        let (_client, rep) = tokio::time::timeout(
            Duration::from_secs(5),
            socks5_client_connect_with_creds(listen_addr, &req, Some(("alice", "secret"))),
        )
        .await
        .expect("SOCKS5 入站握手超时");
        assert_eq!(rep, [0x05, 0x00, 0x00, 0x01], "REP 应为成功");
        assert_eq!(
            recorded.lock().unwrap().as_deref(),
            Some("example.com:80"),
            "认证通过后应正常转发"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn socks5_inbound_rejects_loopback_target() {
        // 环回/未指定地址必须拒绝：tproxy 路径看不到这类目标（内核不转发 LAN 发往
        // 127/8 的包），但 SOCKS5 客户端可以直接指定，不拦就等于把路由器上所有
        // 只监听环回的管理接口开放给 LAN。
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
direct_local_ip = true

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        let mut v4_loop = vec![0x05, 0x01, 0x00, 0x01];
        v4_loop.extend_from_slice(&[127, 0, 0, 1]);
        v4_loop.extend_from_slice(&80u16.to_be_bytes());

        let mut v6_loop = vec![0x05, 0x01, 0x00, 0x04];
        v6_loop.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        v6_loop.extend_from_slice(&80u16.to_be_bytes());

        let mut v4_unspec = vec![0x05, 0x01, 0x00, 0x01];
        v4_unspec.extend_from_slice(&[0, 0, 0, 0]);
        v4_unspec.extend_from_slice(&80u16.to_be_bytes());

        for (name, payload) in [
            ("ipv4 loopback", v4_loop),
            ("ipv6 loopback", v6_loop),
            ("ipv4 unspecified", v4_unspec),
        ] {
            let (_client, rep) = tokio::time::timeout(
                Duration::from_secs(5),
                socks5_client_connect(listen_addr, &payload),
            )
            .await
            .unwrap_or_else(|_| panic!("{name}: 握手超时"));
            assert_eq!(
                rep,
                [0x05, 0x02, 0x00, 0x01],
                "{name}: 应回 0x02 not allowed"
            );
        }

        // 一次都不该拨到上游
        assert_eq!(*recorded.lock().unwrap(), None, "环回目标不得转发给上游");

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    /// 回归：office 组唯一支持 IPv6 的上游回了目标级错误（0x05），回退到 default
    /// 后 default 又没有支持 IPv6 的上游。这时必须抛出已经拿到的 0x05，而不是笼统
    /// 的"组内没有 IPv6 出口"——socks5_in 靠这个码决定回给客户端的 REP，丢了就只
    /// 能退化成 0x01 general failure。
    #[tokio::test]
    async fn ipv6_target_keeps_target_error_when_default_lacks_capability() {
        let (refusing_addr, _hits) = spawn_refusing_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0

[[upstream]]
id = "office-v6"
addr = "{refusing_addr}"
groups = ["office"]

[[upstream]]
id = "default-v4"
addr = "127.0.0.1:1"
ipv6_capable = false
"#
        )));

        let target = TcpUpstreamTarget::Socks5Ip("[2001:db8::1]:443".parse().unwrap());
        let err = try_connect_socks5_group(&target, &state, "office", None)
            .await
            .expect_err("office 与 default 都没有可用的 IPv6 链路，必须失败");

        let reply = err
            .downcast_ref::<crate::socks5::Socks5ReplyError>()
            .expect("应保留上游返回的目标级错误，而不是换成 IPv6 能力错误");
        assert_eq!(reply.0, 0x05);
    }

    #[tokio::test]
    async fn socks5_inbound_ip_target_does_not_wait_for_sniff() {
        // 回归：IP 目标 + 配了域名规则时，tproxy 路径会 sniff 客户端首字节。
        // SOCKS5 客户端在拿到 REP 之前一个字节都不发，嗅探必然白等满超时。
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let mut st = AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
sniff_tls_sni = true
# 只要配了域名规则，need_geosite_sniff() 就为真 → 旧实现会去 sniff
force_socks5_domains = [".example.com"]
tls_sniff_timeout_ms = 5000

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        ));
        // for_test 默认不建 sniffer；不注入的话 sniff_domain 会直接返回 None，
        // 测不出回归。
        st.sniffers = crate::sniff::build_sniffers(&st.config);
        assert!(!st.sniffers.is_empty(), "需要至少一个 sniffer 才能复现");
        let state = Arc::new(st);

        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&[1, 2, 3, 4]);
        req.extend_from_slice(&80u16.to_be_bytes());

        let started = Instant::now();
        let (_client, rep) = tokio::time::timeout(
            Duration::from_secs(5),
            socks5_client_connect(listen_addr, &req),
        )
        .await
        .expect("SOCKS5 入站握手超时");
        let elapsed = started.elapsed();

        assert_eq!(rep, [0x05, 0x00, 0x00, 0x01], "REP 应为成功");
        assert!(
            elapsed < Duration::from_millis(500),
            "IP 目标不应等待嗅探超时，实际耗时 {elapsed:?}"
        );
        assert_eq!(
            recorded.lock().unwrap().as_deref(),
            Some("1.2.3.4:80"),
            "上游应收到 IPv4 形式的目标"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn socks5_inbound_rejects_loopback_names_in_global_mode() {
        // 环回目标一律回 0x02，不能"改走代理"：上游很可能就在本机（配置模板
        // 就是 127.0.0.1:20808），它按"私有地址直连"再解析一次，照样打到
        // 路由器环回 —— 等于没拦。
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
direct_local_ip = true

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        // 切到 Global 模式：任何域名都会被直接判代理、不做本地解析，因此只有
        // 名字判定排在 domain_direct_verdict 之前才能拦住。Smart 模式下解析也
        // 能兜住，测不出顺序。
        state
            .runtime
            .proxy_mode
            .store(ProxyMode::Global.as_u8(), Ordering::Relaxed);

        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        // localhost 系列覆盖名字判定（大小写、末尾点、子域）；写成域名字符串的
        // IP 会被 read_request 转成 IP 目标，走 IP 路径的 0x02。
        for host in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "x.localhost",
            "127.0.0.1",
            "::1",
            "0.0.0.0",
        ] {
            let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
            req.extend_from_slice(host.as_bytes());
            req.extend_from_slice(&80u16.to_be_bytes());

            let (_client, rep) = tokio::time::timeout(
                Duration::from_secs(5),
                socks5_client_connect(listen_addr, &req),
            )
            .await
            .unwrap_or_else(|_| panic!("{host}: 握手超时"));
            assert_eq!(
                rep,
                [0x05, 0x02, 0x00, 0x01],
                "{host}: 应回 0x02 not allowed"
            );
        }

        assert_eq!(*recorded.lock().unwrap(), None, "环回目标不得转发给上游");

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn socks5_inbound_takes_direct_path_when_rules_say_direct() {
        // direct_override = Some(true) 是每条请求都会走的新逻辑。若它被忽略，
        // 本该直连的流量会静默改走上游 —— 用"上游一次都没被拨号"来锁住。
        // 192.0.2.1 是 RFC 5737 的文档地址，永远不会应答，配合 1 秒超时。
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
connect_timeout_secs = 1
force_direct_ips = ["192.0.2.1"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&[192, 0, 2, 1]);
        req.extend_from_slice(&80u16.to_be_bytes());

        let (_client, rep) = tokio::time::timeout(
            Duration::from_secs(10),
            socks5_client_connect(listen_addr, &req),
        )
        .await
        .expect("SOCKS5 入站握手超时");

        // 不断言 REP 是失败码：本机路由可能被沙箱/中间盒拦成"成功"，那与本用例
        // 无关。要锁的是"走了直连分支"——上游一次都不该被拨号。
        assert_eq!(rep[0], 0x05, "REP 版本字节应为 0x05");
        assert_eq!(
            *recorded.lock().unwrap(),
            None,
            "force_direct_ips 命中时必须直连，不得改走上游"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    /// 以 HTTP 代理客户端身份连入 `listen_addr`，发出 `request` 并读回状态行。
    ///
    /// 只读状态行：CONNECT 成功时状态行后面只有空行，错误时还有响应头 —— 交给
    /// 各用例自己决定读多少。
    #[cfg(feature = "http-in")]
    async fn http_client_request(listen_addr: SocketAddr, request: &[u8]) -> (TcpStream, String) {
        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut status = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            client.read_exact(&mut byte).await.unwrap();
            status.push(byte[0]);
            if status.ends_with(b"\r\n") {
                break;
            }
        }
        (client, String::from_utf8(status).unwrap())
    }

    #[tokio::test]
    async fn socks5_inbound_serves_both_protocols_on_one_port() {
        // 同一个端口必须同时说两种协议：0x05 走 SOCKS5，方法名开头走 HTTP。
        // 这条用例在两种构建下都跑：启用 http-in 时 HTTP 必须成功，关闭时 HTTP
        // 必须被拒、而 SOCKS5 仍然可用 —— 这正是「给已有 socks5_listen 加 mixed」
        // 对运维承诺的东西。
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
force_socks5_domains = [".example.com"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        #[cfg(feature = "http-in")]
        {
            let (mut client, status) = tokio::time::timeout(
                Duration::from_secs(5),
                http_client_request(
                    listen_addr,
                    b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
                ),
            )
            .await
            .expect("HTTP CONNECT 握手超时");
            assert_eq!(status, "HTTP/1.1 200 Connection Established\r\n");
            let mut tail = [0u8; 2];
            client.read_exact(&mut tail).await.unwrap();
            assert_eq!(&tail, b"\r\n", "200 之后应紧跟一个空行");

            client.write_all(b"ping").await.unwrap();
            let mut echo = [0u8; 4];
            client.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"ping", "隧道载荷应经假 SOCKS5 上游回显");
            assert_eq!(
                recorded.lock().unwrap().as_deref(),
                Some("example.com:443"),
                "上游应收到 CONNECT 声明的域名"
            );
        }
        // 关掉 http-in 时，同一个请求必须被拒（不回 200），也不能拨号。
        #[cfg(not(feature = "http-in"))]
        {
            let mut client = TcpStream::connect(listen_addr).await.unwrap();
            client
                .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 16];
            let res = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
                .await
                .expect("关闭 http-in 时 HTTP 请求应被立即拒绝");
            assert!(
                matches!(res, Ok(0) | Err(_)),
                "关闭 http-in 时不得回任何 HTTP 响应：{res:?}"
            );
            assert_eq!(*recorded.lock().unwrap(), None, "HTTP 请求不该拨号");
        }

        // 同一个监听器上再走一次 SOCKS5 CONNECT：mixed 的承诺是两种协议共存，
        // 只测 HTTP 等于没测「已有的 SOCKS5 客户端仍然可用」。
        let mut req = vec![0x05, 0x01, 0x00, 0x03, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&80u16.to_be_bytes());
        let (mut socks, rep) = tokio::time::timeout(
            Duration::from_secs(5),
            socks5_client_connect(listen_addr, &req),
        )
        .await
        .expect("SOCKS5 握手超时");
        assert_eq!(rep, [0x05, 0x00, 0x00, 0x01], "同一端口应同时接受 SOCKS5");
        let mut bnd = [0u8; 6];
        socks.read_exact(&mut bnd).await.unwrap();
        socks.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        socks.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping", "SOCKS5 载荷应经假上游回显");
        assert_eq!(
            recorded.lock().unwrap().as_deref(),
            Some("example.com:80"),
            "SOCKS5 CONNECT 的目标也应到达上游"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[cfg(feature = "http-in")]
    #[tokio::test]
    async fn socks5_inbound_http_requires_credentials() {
        // 同一端口不能一边要密码一边放行：SOCKS5 侧配了凭据，HTTP 侧也必须要求。
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
socks5_in_user = "alice"
socks5_in_password = "secret"
force_socks5_domains = [".example.com"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        let (_bare, status) = tokio::time::timeout(
            Duration::from_secs(5),
            http_client_request(listen_addr, b"CONNECT example.com:443 HTTP/1.1\r\n\r\n"),
        )
        .await
        .expect("HTTP 认证超时");
        assert_eq!(status, "HTTP/1.1 407 Proxy Authentication Required\r\n");
        assert_eq!(*recorded.lock().unwrap(), None, "未认证不得建连");

        let (_client, status) = tokio::time::timeout(
            Duration::from_secs(5),
            http_client_request(
                listen_addr,
                concat!(
                    "CONNECT example.com:443 HTTP/1.1\r\n",
                    "Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n",
                    "\r\n"
                )
                .as_bytes(),
            ),
        )
        .await
        .expect("HTTP 认证超时");
        assert_eq!(status, "HTTP/1.1 200 Connection Established\r\n");
        assert_eq!(
            recorded.lock().unwrap().as_deref(),
            Some("example.com:443"),
            "认证通过后应正常转发"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[cfg(feature = "http-in")]
    #[tokio::test]
    async fn socks5_inbound_http_forward_rewrites_request() {
        // 明文 HTTP 没有隧道：重写后的请求头直接送给上游，客户端不应收到任何回复
        // （假上游把收到的字节回显，正好用来检查重写结果）。
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
force_socks5_domains = [".example.com"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        client
            .write_all(
                b"GET http://example.com/x HTTP/1.1\r\n\
                  Host: example.com\r\n\
                  Proxy-Connection: keep-alive\r\n\
                  \r\n",
            )
            .await
            .unwrap();

        let expect = b"GET /x HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        let mut echoed = vec![0u8; expect.len()];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await
            .expect("HTTP 转发超时")
            .expect("上游回显不足");
        assert_eq!(
            echoed, expect,
            "转发请求应改写成 origin-form、重写 Host 并加 Connection: close"
        );
        assert_eq!(
            recorded.lock().unwrap().as_deref(),
            Some("example.com:80"),
            "上游应收到绝对 URI 里的主机"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[cfg(feature = "http-in")]
    #[tokio::test]
    async fn socks5_inbound_http_forward_ignores_second_request() {
        // 明文转发是单向的：客户端把这条代理连接当 keep-alive 复用、在响应之后再发
        // 一条请求（带着代理凭据和别的站点 Cookie）时，那些字节绝不能到达第一个目标。
        // 假上游会把收到的字节回显，所以「读不到字节」就等于「没被转发」。
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
force_socks5_domains = [".example.com"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        client
            .write_all(b"GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();

        let expect = b"GET /x HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        let mut echoed = vec![0u8; expect.len()];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await
            .expect("首条请求回显超时")
            .expect("上游回显不足");
        assert_eq!(echoed, expect);

        client
            .write_all(
                b"GET http://b.example.com/2 HTTP/1.1\r\n\
                  Proxy-Authorization: Basic c2VjcmV0\r\n\
                  \r\n",
            )
            .await
            .unwrap();
        // 第二条请求既不转发，也不让客户端傻等源站超时：代理立刻断开这条连接。
        let mut buf = [0u8; 64];
        let closed = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("第二条请求之后连接没有立刻断开");
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "应立刻断开而不是转发或挂住：{closed:?}"
        );
        assert_eq!(
            recorded.lock().unwrap().as_deref(),
            Some("example.com:80"),
            "只应拨号第一个目标"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[cfg(feature = "http-in")]
    #[tokio::test]
    async fn socks5_inbound_http_forward_keeps_response_after_client_half_close() {
        // 客户端发完请求就半关闭写方向、并且延迟读：代理写客户端会卡住，此时探测到
        // 半关闭不能把正在写的那一块丢掉，否则响应会出现空洞或截断。
        const BLOB_LEN: usize = 8 * 1024 * 1024;
        let upstream_addr = spawn_blob_fake_socks5(BLOB_LEN).await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
force_socks5_domains = [".example.com"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        // 小接收缓冲：让代理写客户端时确实会卡住，而不是全部塞进内核缓冲。
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.set_recv_buffer_size(2048).unwrap();
        let mut client = sock.connect(listen_addr).await.unwrap();

        client
            .write_all(b"GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        // 先让代理把内核发送缓冲写满、卡在「写客户端」上；再半关闭写方向。
        // 顺序很重要：FIN 必须在写卡住之后才到，探测分支才会在「一块响应写到一半」
        // 的时候命中。
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // 用 read_to_end + 总超时：既要读到正常 EOF（RST 会返回 Err，不能当通过），
        // 也要在卡住时立刻失败而不是挂到测试超时。
        let mut received = Vec::with_capacity(BLOB_LEN);
        tokio::time::timeout(Duration::from_secs(30), client.read_to_end(&mut received))
            .await
            .expect("读完响应超时：代理卡住了")
            .expect("读响应失败（连接被 RST 而不是正常 FIN 结束）");
        assert_eq!(received.len(), BLOB_LEN, "半关闭后响应被截断或出现空洞");
        assert!(
            received
                .iter()
                .enumerate()
                .all(|(i, b)| *b == (i % 251) as u8),
            "响应内容被改写或错位"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[cfg(feature = "http-in")]
    #[tokio::test]
    async fn socks5_inbound_http_forward_reclaims_silent_upstream() {
        // 源站握手成功后既不回响应也不关连接：明文转发必须按空闲超时回收，否则每条
        // 这样的连接都永久占着协程、两个 fd 和上游活跃连接计数。
        let upstream_addr = spawn_silent_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
half_close_timeout = 1
force_socks5_domains = [".example.com"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        client
            .write_all(b"GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();

        let mut buf = [0u8; 16];
        let reclaimed = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
            .await
            .expect("空闲超时没有回收这条转发连接");
        assert!(
            matches!(reclaimed, Ok(0) | Err(_)),
            "源站静默时这条连接应被回收：{reclaimed:?}"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[cfg(feature = "http-in")]
    #[tokio::test]
    async fn socks5_inbound_http_rejects_loopback_connect() {
        // 环回/未指定地址必须 403：HTTP 侧与 SOCKS5 侧共用同一层拦截，
        // 不拦就等于把只监听环回的管理接口开放给 LAN。
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        for target in ["127.0.0.1:80", "[::1]:80", "[::ffff:127.0.0.1]:80"] {
            let req = format!("CONNECT {target} HTTP/1.1\r\n\r\n");
            let (_client, status) = tokio::time::timeout(
                Duration::from_secs(5),
                http_client_request(listen_addr, req.as_bytes()),
            )
            .await
            .expect("HTTP CONNECT 超时");
            assert_eq!(status, "HTTP/1.1 403 Forbidden\r\n", "{target} 应 403");
        }
        assert_eq!(*recorded.lock().unwrap(), None, "环回目标不得建连");

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[cfg(feature = "http-in")]
    #[tokio::test]
    async fn socks5_inbound_http_reports_connect_failure_without_200() {
        // 建连失败必须在 200 之前暴露：客户端拿 200 当隧道可用的信号，
        // 提前回等于把失败伪装成成功。上游拒绝 → 502。
        let (upstream_addr, _hits) = spawn_refusing_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
force_socks5_ips = ["1.2.3.4"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        let (_client, status) = tokio::time::timeout(
            Duration::from_secs(5),
            http_client_request(listen_addr, b"CONNECT 1.2.3.4:80 HTTP/1.1\r\n\r\n"),
        )
        .await
        .expect("HTTP CONNECT 超时");
        assert_eq!(
            status, "HTTP/1.1 502 Bad Gateway\r\n",
            "上游拒绝连接时不得回 200"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn socks5_inbound_proxies_domain_when_resolve_fails() {
        // .invalid 是 RFC 6761 保留名，永远解析不出来。解析失败必须钉成代理，
        // 而不是拿 unspecified 占位 IP 去跑 IP 规则（那会直连 0.0.0.0）。
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
direct_local_ip = true

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        let mut req = vec![0x05, 0x01, 0x00, 0x03, 15];
        req.extend_from_slice(b"nothing.invalid");
        req.extend_from_slice(&80u16.to_be_bytes());

        let (_client, rep) = tokio::time::timeout(
            Duration::from_secs(10),
            socks5_client_connect(listen_addr, &req),
        )
        .await
        .expect("SOCKS5 入站握手超时");
        assert_eq!(rep, [0x05, 0x00, 0x00, 0x01], "REP 应为成功（走代理）");
        assert_eq!(
            recorded.lock().unwrap().as_deref(),
            Some("nothing.invalid:80"),
            "解析失败应把域名交给上游，而不是直连 0.0.0.0"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn socks5_inbound_domain_rule_verdict_is_not_dropped() {
        // force_socks5_domains 命中时必须走代理。若把结论丢掉、改用占位 IP 重算，
        // 配合 direct_local_ip = true 会去连 0.0.0.0（即 127.0.0.1）。
        let (upstream_addr, recorded) = spawn_recording_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
direct_local_ip = true
force_socks5_domains = [".example.com"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        let mut req = vec![0x05, 0x01, 0x00, 0x03, 11];
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&80u16.to_be_bytes());

        let (_client, rep) = tokio::time::timeout(
            Duration::from_secs(5),
            socks5_client_connect(listen_addr, &req),
        )
        .await
        .expect("SOCKS5 入站握手超时");
        assert_eq!(rep, [0x05, 0x00, 0x00, 0x01], "REP 应为成功");
        assert_eq!(
            recorded.lock().unwrap().as_deref(),
            Some("example.com:80"),
            "域名规则判代理后必须走上游，不得去连占位 IP"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn socks5_inbound_reports_target_level_rep_from_upstream() {
        // 假上游对任何 CONNECT 都回 0x05 connection refused
        let (upstream_addr, _hits) = spawn_refusing_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
force_socks5_ips = ["1.2.3.4"]

[[upstream]]
id = "u1"
addr = "{upstream_addr}"
"#
        )));
        let (listen_addr, cancel, handle) = spawn_socks5_inbound(Arc::clone(&state));

        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&[1, 2, 3, 4]);
        req.extend_from_slice(&80u16.to_be_bytes());

        let (_client, rep) = tokio::time::timeout(
            Duration::from_secs(5),
            socks5_client_connect(listen_addr, &req),
        )
        .await
        .expect("SOCKS5 入站握手超时");
        // 目标级拒绝要原样透传，不能退化成 0x01 general failure
        assert_eq!(rep, [0x05, 0x05, 0x00, 0x01]);

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    #[tokio::test]
    async fn least_conn_registers_production_connections() {
        let socks_addr = spawn_fake_socks5().await;
        let config = format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
force_socks5_ips = ["1.2.3.4"]

[upstream_group_strategy]
default = "least_conn"

[[upstream]]
id = "u1"
addr = "{socks_addr}"
"#
        );
        let state = Arc::new(AppState::for_test(&config));
        let up = state.upstreams.find_by_id("u1").expect("upstream u1");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = listener.local_addr().unwrap();
        let handler = tokio::spawn({
            let state = Arc::clone(&state);
            async move {
                let (client, peer) = listener.accept().await.unwrap();
                handle_tcp_connection(client, peer, "1.2.3.4:80".parse().unwrap(), state).await
            }
        });

        let mut client = TcpStream::connect(front).await.unwrap();
        // 握手与回显阶段也要有超时：否则假上游若卡在握手，测试会一直挂在
        // read_exact 上，永远走不到下面的 5 秒等待。
        let echoed = tokio::time::timeout(Duration::from_secs(5), async {
            client.write_all(b"ping").await.unwrap();
            let mut got = [0u8; 4];
            client.read_exact(&mut got).await.unwrap();
            got
        })
        .await
        .expect("SOCKS5 握手或回显超时");
        assert_eq!(&echoed, b"ping", "relay 应把数据经假 SOCKS5 上游回显");

        assert_eq!(
            up.active_conns(),
            1,
            "生产连接路径必须登记连接，least_conn 才有负载可依据"
        );

        drop(client);
        let handled = tokio::time::timeout(Duration::from_secs(5), handler)
            .await
            .expect("handler 未在超时内结束")
            .expect("handler panic");
        assert!(handled.is_ok(), "handler 返回错误: {handled:?}");
        assert_eq!(up.active_conns(), 0, "连接结束后应归还计数");
    }

    /// 连一次前端、发 ping、收 4 字节回显。
    async fn echo_once(front: SocketAddr) -> Vec<u8> {
        let mut client = TcpStream::connect(front).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut got))
            .await
            .expect("回显超时")
            .unwrap();
        got.to_vec()
    }

    /// 起一个前端监听：接受 `n` 条连接，每条各跑一个 `handle_tcp_connection`。
    async fn spawn_tcp_handler(
        state: &Arc<AppState>,
        n: usize,
        orig_dst: SocketAddr,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = listener.local_addr().unwrap();
        let st = Arc::clone(state);
        let handle = tokio::spawn(async move {
            for _ in 0..n {
                let (client, peer) = listener.accept().await.unwrap();
                let st = Arc::clone(&st);
                tokio::spawn(async move {
                    let _ = handle_tcp_connection(client, peer, orig_dst, st).await;
                });
            }
        });
        (front, handle)
    }

    /// 两条假上游 + 指定策略 + 长 TTL 的配置文本。
    fn two_upstream_config(
        addr1: SocketAddr,
        addr2: SocketAddr,
        strategy: &str,
        gain1: f64,
    ) -> String {
        two_upstream_config_with_ttl(addr1, addr2, strategy, gain1, 60)
    }

    fn two_upstream_config_with_ttl(
        addr1: SocketAddr,
        addr2: SocketAddr,
        strategy: &str,
        gain1: f64,
        ttl_secs: u64,
    ) -> String {
        format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
route_cache_ttl_secs = {ttl_secs}
force_socks5_ips = ["1.2.3.4"]

[upstream_group_strategy]
default = "{strategy}"

[[upstream]]
id = "u1"
addr = "{addr1}"
gain = {gain1}

[[upstream]]
id = "u2"
addr = "{addr2}"
"#
        )
    }

    #[tokio::test]
    async fn cached_upstream_respects_penalty() {
        use std::sync::atomic::Ordering;

        let (addr1, hits1) = spawn_counting_fake_socks5().await;
        let (addr2, hits2) = spawn_counting_fake_socks5().await;
        // best + gain=3：u1 分数确定性地最高，缓存路径才会被走到
        let state = Arc::new(AppState::for_test(&two_upstream_config(
            addr1, addr2, "best", 3.0,
        )));
        let u1 = state.upstreams.find_by_id("u1").expect("upstream u1");
        let u2 = state.upstreams.find_by_id("u2").expect("upstream u2");
        // 标记为已测量：否则 5% 的未测量链路探索会先于比分，选路结果不稳定
        u1.mark_measured_for_test();
        u2.mark_measured_for_test();

        let (front, server) = spawn_tcp_handler(&state, 2, "1.2.3.4:80".parse().unwrap()).await;

        // 第一条连接：best 选中 u1，并在 relay 之前写入上游缓存
        assert_eq!(echo_once(front).await, b"ping");
        assert_eq!(hits1.load(Ordering::Relaxed), 1);
        assert_eq!(hits2.load(Ordering::Relaxed), 0);

        // 前置条件：确认缓存里确实是 u1。否则后面的断言会因为"没命中缓存"而
        // 侥幸通过 —— 未命中时也会因 u1 被避让而选到 u2。
        let cached = state
            .get_cached_upstream(
                "127.0.0.1".parse().unwrap(),
                "1.2.3.4".parse().unwrap(),
                None,
            )
            .expect("best 策略应写入上游缓存");
        assert_eq!(cached.id, "u1");

        // 模拟另一个请求把 u1 打入业务冷却
        u1.penalize();

        // 第二条连接：缓存命中的 u1 已避让，必须丢掉缓存重新选路到 u2
        assert_eq!(echo_once(front).await, b"ping");

        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server 未结束")
            .unwrap();
        assert_eq!(
            hits1.load(Ordering::Relaxed),
            1,
            "已避让的缓存上游不应再被拨号"
        );
        assert_eq!(hits2.load(Ordering::Relaxed), 1, "应重新选路到健康上游");
    }

    /// 目标级拒绝（SOCKS5 CONNECT 被拒）只应影响本次请求，不能把上游打入冷却。
    #[tokio::test]
    async fn target_level_refusal_does_not_penalize_upstream() {
        use std::sync::atomic::Ordering;

        let (addr1, hits1) = spawn_refusing_fake_socks5().await;
        let (addr2, hits2) = spawn_counting_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&two_upstream_config(
            addr1, addr2, "rr", 1.0,
        )));
        let u1 = state.upstreams.find_by_id("u1").expect("upstream u1");

        let (front, server) = spawn_tcp_handler(&state, 1, "1.2.3.4:80".parse().unwrap()).await;
        // 本次请求最终应通过 u2 成功
        assert_eq!(echo_once(front).await, b"ping");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server 未结束")
            .unwrap();

        assert_eq!(hits1.load(Ordering::Relaxed), 1, "应尝试过 u1");
        assert_eq!(hits2.load(Ordering::Relaxed), 1, "目标级失败后应换到 u2");
        assert!(
            !u1.is_penalized(),
            "目标级拒绝不应把上游打入冷却（否则同组其他目标也会被连累）"
        );
    }

    /// 缓存命中时遇到目标级拒绝：旧映射要被替换成备用上游，且原上游不进冷却。
    #[tokio::test]
    async fn cached_target_level_refusal_replaces_mapping_without_penalty() {
        use std::sync::atomic::Ordering;

        let (addr1, hits1) = spawn_refusing_fake_socks5().await;
        let (addr2, hits2) = spawn_counting_fake_socks5().await;
        // 必须用会读写缓存的策略（best / weighted），rr 不走缓存
        let state = Arc::new(AppState::for_test(&two_upstream_config(
            addr1, addr2, "best", 1.0,
        )));
        let client_ip = "127.0.0.1".parse().unwrap();
        let target_ip = "1.2.3.4".parse().unwrap();
        let u1 = state.upstreams.find_by_id("u1").expect("upstream u1");

        // 预填指向会拒绝的 u1
        state.cache_upstream(client_ip, target_ip, None, &u1);
        assert_eq!(
            state
                .get_cached_upstream(client_ip, target_ip, None)
                .map(|u| u.id.clone()),
            Some("u1".to_string())
        );

        let (front, server) = spawn_tcp_handler(&state, 1, "1.2.3.4:80".parse().unwrap()).await;
        assert_eq!(echo_once(front).await, b"ping");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server 未结束")
            .unwrap();

        assert_eq!(hits1.load(Ordering::Relaxed), 1, "应先尝试缓存里的 u1");
        assert_eq!(hits2.load(Ordering::Relaxed), 1, "目标级失败后应换到 u2");
        assert_eq!(
            state
                .get_cached_upstream(client_ip, target_ip, None)
                .map(|u| u.id.clone()),
            Some("u2".to_string()),
            "旧映射应被替换成成功的那条上游"
        );
        assert!(!u1.is_penalized(), "目标级拒绝不应把上游打入冷却");
    }

    #[tokio::test]
    async fn distribution_strategies_ignore_route_cache() {
        use std::sync::atomic::Ordering;

        let (addr1, hits1) = spawn_counting_fake_socks5().await;
        let (addr2, hits2) = spawn_counting_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&two_upstream_config(
            addr1, addr2, "rr", 1.0,
        )));

        let (front, server) = spawn_tcp_handler(&state, 2, "1.2.3.4:80".parse().unwrap()).await;

        // 同一目标连两次：rr 不读写缓存，因此必须各落一条上游
        assert_eq!(echo_once(front).await, b"ping");
        assert_eq!(echo_once(front).await, b"ping");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server 未结束")
            .unwrap();

        assert_eq!(hits1.load(Ordering::Relaxed), 1, "rr 不应把同一目标钉在 u1");
        assert_eq!(hits2.load(Ordering::Relaxed), 1, "rr 应轮到 u2");
        assert!(
            state
                .get_cached_upstream(
                    "127.0.0.1".parse().unwrap(),
                    "1.2.3.4".parse().unwrap(),
                    None,
                )
                .is_none(),
            "rr 不应写入上游缓存"
        );
    }

    #[tokio::test]
    async fn distribution_strategies_ignore_preseeded_cache() {
        use std::sync::atomic::Ordering;

        let (addr1, hits1) = spawn_counting_fake_socks5().await;
        let (addr2, hits2) = spawn_counting_fake_socks5().await;
        let state = Arc::new(AppState::for_test(&two_upstream_config(
            addr1, addr2, "rr", 1.0,
        )));
        let client_ip = "127.0.0.1".parse().unwrap();
        let target_ip = "1.2.3.4".parse().unwrap();

        // 预填指向 u2：若只 gate 写入而不 gate 读取，rr 的第一条连接会直接拨 u2
        let u2 = state.upstreams.find_by_id("u2").expect("upstream u2");
        state.cache_upstream(client_ip, target_ip, None, &u2);
        assert!(
            state
                .get_cached_upstream(client_ip, target_ip, None)
                .is_some(),
            "预填应生效，否则这个用例证明不了读侧 gate"
        );

        let (front, server) = spawn_tcp_handler(&state, 1, "1.2.3.4:80".parse().unwrap()).await;
        assert_eq!(echo_once(front).await, b"ping");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server 未结束")
            .unwrap();

        assert_eq!(
            hits1.load(Ordering::Relaxed),
            1,
            "rr 应忽略预填缓存，按轮询选 u1"
        );
        assert_eq!(hits2.load(Ordering::Relaxed), 0, "rr 不应读缓存");
    }

    /// 命中不续期：TTL 从写入缓存时（重新选路并拨号成功之后）起算。
    ///
    /// 用注入的时钟（基准 Instant + 毫秒偏移），不依赖墙钟：条目记在 t=0，
    /// t=+2s 再命中一次（若续期，起点会变成 +2s），t=+4s 再连时距最初写入已 4 秒
    /// > TTL(3)，而距那次命中只有 2 秒 —— 只有"命中不回写"的实现在这里才会过期。
    #[tokio::test]
    async fn cache_hit_does_not_extend_ttl() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let (addr1, hits1) = spawn_counting_fake_socks5().await;
        let (addr2, hits2) = spawn_counting_fake_socks5().await;
        let clock = Arc::new(AtomicU64::new(0));
        let state = Arc::new(AppState::for_test_with_cache_clock(
            &two_upstream_config_with_ttl(addr1, addr2, "best", 3.0, 3),
            Arc::clone(&clock),
        ));
        let client_ip = "127.0.0.1".parse().unwrap();
        let target_ip = "1.2.3.4".parse().unwrap();
        // 同上：过期后的重新选路会进 best 分支，必须先排除 5% 探索
        for up in state.upstreams.iter() {
            up.mark_measured_for_test();
        }

        let u2 = state.upstreams.find_by_id("u2").expect("upstream u2");
        state.cache_upstream(client_ip, target_ip, None, &u2);

        let (front, server) = spawn_tcp_handler(&state, 3, "1.2.3.4:80".parse().unwrap()).await;

        // t=+0s：命中 u2
        assert_eq!(echo_once(front).await, b"ping");
        // t=+2s：仍在 TTL(3) 内，命中 u2（续期实现会把起点改成 +2s）
        clock.store(2_000, Ordering::Relaxed);
        assert_eq!(echo_once(front).await, b"ping");
        // t=+4s：距最初写入 4 > TTL(3)，距那次命中 2 < TTL
        clock.store(4_000, Ordering::Relaxed);
        assert_eq!(echo_once(front).await, b"ping");

        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server 未结束")
            .unwrap();

        assert_eq!(
            hits2.load(Ordering::Relaxed),
            2,
            "TTL 内的两次命中都应走 u2"
        );
        assert_eq!(
            hits1.load(Ordering::Relaxed),
            1,
            "命中不应续期：条目过期后必须重新比较分数并选 u1"
        );
    }

    #[tokio::test]
    async fn healthy_cache_hit_beats_score_for_best() {
        use std::sync::atomic::Ordering;

        let (addr1, hits1) = spawn_counting_fake_socks5().await;
        let (addr2, hits2) = spawn_counting_fake_socks5().await;
        // best + u1 gain=3：没有缓存时必定选 u1
        let state = Arc::new(AppState::for_test(&two_upstream_config(
            addr1, addr2, "best", 3.0,
        )));
        let client_ip = "127.0.0.1".parse().unwrap();
        let target_ip = "1.2.3.4".parse().unwrap();
        // 标记为已测量：正常路径走缓存命中、用不上；但若缓存读取回归成"未命中"，
        // 5% 的未测量链路探索可能碰巧选中 u2，让这条负向对照假绿。
        for up in state.upstreams.iter() {
            up.mark_measured_for_test();
        }

        // 预填指向分数更低的 u2：健康命中必须优先于评分，这是保留缓存的契约
        let u2 = state.upstreams.find_by_id("u2").expect("upstream u2");
        state.cache_upstream(client_ip, target_ip, None, &u2);

        let (front, server) = spawn_tcp_handler(&state, 1, "1.2.3.4:80".parse().unwrap()).await;
        assert_eq!(echo_once(front).await, b"ping");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server 未结束")
            .unwrap();

        assert_eq!(
            hits1.load(Ordering::Relaxed),
            0,
            "健康缓存命中应跳过评分，不选分数更高的 u1"
        );
        assert_eq!(hits2.load(Ordering::Relaxed), 1, "应拨缓存里的 u2");
    }

    const REQUEST: &[u8] = b"GET / HTTP/1.0\r\n\r\n";
    const RESPONSE: &[u8] = b"HTTP/1.0 200 OK\r\n\r\nhello";

    struct RelayFixture {
        /// 下游客户端连这里（模拟 TPROXY 接受到的连接）。
        front: SocketAddr,
        /// 模拟最终目标：测试端连这里，relay 侧 accept 后即为出站 socket。
        back: SocketAddr,
        /// relay 任务的结束方式。
        task: tokio::task::JoinHandle<Result<RelayEnd>>,
    }

    async fn spawn_relay(grace: Option<Duration>, splice: bool) -> RelayFixture {
        let front_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let back_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = front_listener.local_addr().unwrap();
        let back = back_listener.local_addr().unwrap();

        let task = tokio::spawn(async move {
            let (mut client, _) = front_listener.accept().await?;
            let (mut upstream, _) = back_listener.accept().await?;
            relay_tcp_streams(&mut client, &mut upstream, splice, grace).await
        });

        RelayFixture { front, back, task }
    }

    /// splice 零拷贝路径：双向都要能把字节搬完，并在双方关闭后以 Finished 结束。
    /// 这条路径此前没有任何测试覆盖（生产里由 `splice = true` 触发）。
    #[tokio::test]
    async fn splice_path_relays_both_directions() {
        let fixture = spawn_relay(None, true).await;

        // 整段交互都套在超时里：只包住最后的 join 不够——转发回归时字节不流动，
        // 会先卡在 read_exact 上，测试进程就永远挂在那里而不是失败。
        let exchange = async {
            let mut client = TcpStream::connect(fixture.front).await.unwrap();
            let mut peer = TcpStream::connect(fixture.back).await.unwrap();

            client.write_all(REQUEST).await.unwrap();
            let mut got = vec![0u8; REQUEST.len()];
            peer.read_exact(&mut got).await.unwrap();
            assert_eq!(got, REQUEST, "splice 应把请求搬到上游");

            peer.write_all(RESPONSE).await.unwrap();
            let mut back = vec![0u8; RESPONSE.len()];
            client.read_exact(&mut back).await.unwrap();
            assert_eq!(back, RESPONSE, "splice 应把响应搬回下游");

            client.shutdown().await.unwrap();
            peer.shutdown().await.unwrap();

            fixture.task.await.expect("splice relay 任务 panic")
        };

        let ended = tokio::time::timeout(Duration::from_secs(10), exchange)
            .await
            .expect("splice relay 交互超时：字节没有流动");

        match ended {
            Ok(RelayEnd::Finished { sent, recv }) => {
                assert!(sent >= REQUEST.len() as u64, "sent={sent}");
                assert!(recv >= RESPONSE.len() as u64, "recv={recv}");
            }
            other => panic!("期望 Finished，实际 {other:?}"),
        }
    }

    /// 上游读一个请求、只关写半边、读半边保持打开且此后完全静默：`copy_bidirectional`
    /// 需要一个方向 EOF 才可能返回，而这个上游永远不关读半边，于是 relay 永久挂起。
    ///
    /// 关键断言是「对端没有观察到正常 EOF」——读到 `Ok(0)` 说明只发了 FIN，连接仍会
    /// 挂在 FIN-WAIT-2 上，回收就没意义了。
    #[tokio::test]
    async fn half_closed_and_silent_session_is_reclaimed_with_rst() {
        const GRACE_SECS: u64 = 1;

        let before = tcp_relay_half_close_timeouts();
        let fixture = spawn_relay(Some(Duration::from_secs(GRACE_SECS)), false).await;

        let mut client = TcpStream::connect(fixture.front).await.unwrap();
        let mut peer = TcpStream::connect(fixture.back).await.unwrap();

        client.write_all(REQUEST).await.unwrap();
        let mut got = vec![0u8; REQUEST.len()];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(got, REQUEST, "relay 应把请求转发给上游");
        peer.shutdown().await.unwrap();

        // 上游的半关闭被 relay 传递到下游：b→a 方向结束，计时就此上膛。
        let mut buf = [0u8; 16];
        assert_eq!(
            client.read(&mut buf).await.unwrap(),
            0,
            "上游的半关闭必须被 relay 传递到下游"
        );

        let ended = tokio::time::timeout(Duration::from_secs(GRACE_SECS + 5), fixture.task)
            .await
            .expect("relay 未在宽限期内回收半关闭且静默的会话")
            .expect("relay 任务 panic");

        match ended {
            Ok(RelayEnd::HalfCloseTimeout { grace_secs }) => assert_eq!(
                grace_secs, GRACE_SECS,
                "返回值就是配置的宽限期本身，不是实测静默时长"
            ),
            other => panic!("期望 HalfCloseTimeout，实际 {other:?}"),
        }

        // 计数器是进程级共享量，并行跑的其他用例也可能计入，因此只断言单调增长。
        assert!(
            tcp_relay_half_close_timeouts() > before,
            "tcp_relay_half_close_timeout_total 应增长"
        );

        // 读到错误只证明「不是干净 EOF」，要坐实「确实发了 RST」需要具体 errno。
        // xtp-rs 只支持 Linux（TPROXY），因此在受支持平台上再补一条更强的断言；
        // 用 #[cfg] 而不是 cfg!：非 Linux 平台既不编译也不维护这条断言。
        let err = peer
            .read(&mut buf)
            .await
            .expect_err("超时回收后上游不应观察到正常 EOF");
        #[cfg(target_os = "linux")]
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
        #[cfg(not(target_os = "linux"))]
        drop(err);
    }

    /// 正常双向关闭（两边都走到 EOF）仍然是干净的 FIN，且不被算作泄漏回收。
    ///
    /// 宽限期给足 30s，远长于本用例在 loopback 上跑完所需的时间：如果超时是唯一能
    /// 结束它的东西，15s 的外层超时会先失败。
    #[tokio::test]
    async fn a_normal_both_sided_close_ends_with_fin() {
        let fixture = spawn_relay(Some(Duration::from_secs(30)), false).await;

        let mut client = TcpStream::connect(fixture.front).await.unwrap();
        let mut peer = TcpStream::connect(fixture.back).await.unwrap();

        client.write_all(REQUEST).await.unwrap();
        client.shutdown().await.unwrap();

        let mut got = vec![0u8; REQUEST.len()];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(got, REQUEST);

        // 下游半关闭被传递：上游读到 EOF。
        let mut buf = [0u8; 1];
        assert_eq!(peer.read(&mut buf).await.unwrap(), 0);
        peer.write_all(RESPONSE).await.unwrap();
        peer.shutdown().await.unwrap();

        let mut got = vec![0u8; RESPONSE.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, RESPONSE);
        // 正常路径用 FIN：下游读到的是干净 EOF，而不是 RST。
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);

        let ended = tokio::time::timeout(Duration::from_secs(15), fixture.task)
            .await
            .expect("正常双向关闭应在超时之前结束")
            .expect("relay 任务 panic");

        // 返回 Finished 本身就等价于「本次会话未走超时路径、未计入泄漏计数器」：
        // 两者在 relay_tcp_streams 里是同一个分支。
        match ended {
            Ok(RelayEnd::Finished { sent, recv }) => {
                assert_eq!(sent as usize, REQUEST.len());
                assert_eq!(recv as usize, RESPONSE.len());
            }
            other => panic!("期望 Finished，实际 {other:?}"),
        }
    }
}
