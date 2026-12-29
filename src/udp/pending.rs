//! UDP 嗅探的 pending 状态管理。
//!
//! QUIC 等 UDP 协议的首个数据包可能不足以提取域名（SNI），需要等待更多包。
//! 本模块维护一个 `PendingSniffMap`：当嗅探返回 `NeedMore` 时创建 pending 条目，
//! 后续到达的包继续喂给 sniffer，直到成功匹配、超时或容量溢出。
//!
//! 嗅探期间收到的包缓存在 `PendingReplayBuffer` 中，嗅探完成后一次性 flush
//! （带或不带 sniffed_host）到真正的 UDP session。
//!
//! 仿效 xray-core 的 full 模式：
//! - 每个 pending 有一个可配置的预算窗口（默认 200ms，对应 xray 的 cacheDeadline），
//!   窗口内持续累积 QUIC Initial 包以拼出 SNI；提前凑齐即立即放行。
//! - "再试 N 次仍然无果"也放弃（对应 xray 的 totalAttempt>=2）：`NotMatched`
//!   （协议未命中 / 非 QUIC）会计入次数，达到 `UDP_SNIFF_NO_CLUE_LIMIT` 即按 IP 转发。
//!
//! 关键常量：
//! - pending 超时默认 200ms（可由 `quic_sniff_pending_timeout_ms` 配置）
//! - 每会话最多缓存 8 包 / 64KB
//! - 全局上限 4096 个 pending，溢出时按 deadline 批量淘汰到 75% 水位（最老优先，
//!   不 flush——容量阀是 DoS 防线，QUIC 靠重传恢复）
//! - 全局字节预算（默认 8 MiB，可配 `udp_sniff_max_total_bytes`）：条数上限
//!   4096 × 每会话 64KB 理论可达 256MB，预算把常驻缓存硬顶在配置值以内，
//!   超预算同样淘汰最老
//! - recv 循环在收包间隙顺带执行周期清理（无独立定时器臂，仅 full 模式按 100ms
//!   档位）；活跃流主要靠下一个数据包到达时的惰性过期判断保证 200ms 时效，
//!   静默流最坏要等一次 reap + 下一收包才被 flush（机会式收紧，非严格周期）

use dashmap::DashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio_util::bytes::Bytes;
use tracing::{debug, trace, warn};

/// pending 表：DashMap + 全局缓存字节计数。
///
/// 字节计数只经 `insert` / `remove` / `remove_if` 维护——直接拿 map
/// 绕过这些方法会把预算算丢。读接口（`len` / `iter` 等）只读不改计数。
pub(crate) struct PendingSniffTable {
    map: DashMap<UdpSessionKey, PendingUdpSniff>,
    total_bytes: AtomicUsize,
    /// 字节预算淘汰的单飞标志：全表扫描 + 排序同一时刻只允许一个 task 执行。
    evicting: AtomicBool,
}

impl PendingSniffTable {
    pub(crate) fn new() -> Self {
        Self {
            map: DashMap::new(),
            total_bytes: AtomicUsize::new(0),
            evicting: AtomicBool::new(false),
        }
    }

    fn total_bytes(&self) -> usize {
        self.total_bytes.load(Ordering::Acquire)
    }

    fn insert(&self, key: UdpSessionKey, pending: PendingUdpSniff) {
        let new_bytes = pending.cached_bytes();
        // 必须先计字节再让条目可见：反过来的话，淘汰方（不持 key_lock）
        // 在 fetch_add 之前 remove 掉新条目，会对 0 做 fetch_sub，
        // 把 total_bytes 绕成 usize::MAX，后续预算判断全部失效。
        self.total_bytes.fetch_add(new_bytes, Ordering::AcqRel);
        if let Some(old) = self.map.insert(key, pending) {
            self.total_bytes
                .fetch_sub(old.cached_bytes(), Ordering::AcqRel);
        }
    }

    fn remove(&self, key: &UdpSessionKey) -> Option<PendingUdpSniff> {
        let (_, pending) = self.map.remove(key)?;
        self.total_bytes
            .fetch_sub(pending.cached_bytes(), Ordering::AcqRel);
        Some(pending)
    }

    fn remove_if(
        &self,
        key: &UdpSessionKey,
        f: impl FnOnce(&UdpSessionKey, &PendingUdpSniff) -> bool,
    ) -> Option<PendingUdpSniff> {
        let (_, pending) = self.map.remove_if(key, f)?;
        self.total_bytes
            .fetch_sub(pending.cached_bytes(), Ordering::AcqRel);
        Some(pending)
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    #[cfg(test)]
    fn contains_key(&self, key: &UdpSessionKey) -> bool {
        self.map.contains_key(key)
    }

    fn iter(
        &self,
    ) -> impl Iterator<Item = dashmap::mapref::multiple::RefMulti<'_, UdpSessionKey, PendingUdpSniff>> + '_
    {
        self.map.iter()
    }
}

// 共享的 UDP sniff 状态表：每个 UdpSessionKey 对应一个正在 sniff 中的会话。
pub(crate) type PendingSniffMap = Arc<PendingSniffTable>;

use crate::cli::QuicSniffMode;
use crate::sniff::udp::{
    UdpSniffOutcome, UdpSnifferSessionEngine, udp_sniff_error_reason, udp_sniff_protocol_name,
};
use crate::state::AppState;
use crate::udp::session::{UdpRoutingMode, UdpSession, UdpSessionKey, UdpSessionSpec};
use crate::udp::{UdpKeyLocks, get_udp_key_lock};

pub(crate) struct PendingReplayBuffer {
    datagrams: Vec<Bytes>,
    cached_bytes: usize,
}

impl PendingReplayBuffer {
    // 进缓存必须拷贝为精确大小的自有内存：收包路径是
    // split_to(n).freeze()，Bytes::clone 只增引用计数，1200B 的 QUIC 包
    // 会钉住整块 64~128KB 接收缓冲，按 len 记账的字节预算形同虚设。
    // 仅 Full 模式 NeedMore 的包走这里（冷路径），热路径转发仍零拷贝。
    pub(crate) fn new(first_payload: Bytes) -> Self {
        let datagram = Bytes::copy_from_slice(&first_payload);
        let cached_bytes = datagram.len();
        Self {
            datagrams: vec![datagram],
            cached_bytes,
        }
    }

    // 同上：缓存的每个包都拷贝为自有内存（先判限额再拷，被拒的不拷）。
    pub(crate) fn push_datagram(&mut self, payload: Bytes) -> bool {
        let next_bytes = self.cached_bytes.saturating_add(payload.len());
        if self.datagrams.len() >= UDP_SNIFF_MAX_CACHED_DATAGRAMS
            || next_bytes > UDP_SNIFF_MAX_CACHED_BYTES
        {
            return false;
        }
        let datagram = Bytes::copy_from_slice(&payload);
        self.cached_bytes = next_bytes;
        self.datagrams.push(datagram);
        true
    }

    pub(crate) fn into_datagrams(self) -> Vec<Bytes> {
        self.datagrams
    }

    pub(crate) fn datagram_count(&self) -> usize {
        self.datagrams.len()
    }

    pub(crate) fn cached_bytes(&self) -> usize {
        self.cached_bytes
    }
}

pub(crate) struct PendingUdpSniff {
    pub(crate) deadline: Instant,
    pub(crate) no_clue_attempts: usize,
    pub(crate) spec: UdpSessionSpec,
    pub(crate) sniffer: Box<dyn UdpSnifferSessionEngine>,
    pub(crate) replay: PendingReplayBuffer,
}

impl PendingUdpSniff {
    pub(crate) fn new(
        spec: UdpSessionSpec,
        sniffer: Box<dyn UdpSnifferSessionEngine>,
        first_payload: Bytes,
        pending_timeout: Duration,
    ) -> Self {
        Self {
            deadline: Instant::now() + pending_timeout,
            no_clue_attempts: 0,
            spec,
            sniffer,
            replay: PendingReplayBuffer::new(first_payload),
        }
    }

    pub(crate) fn push_datagram(&mut self, payload: Bytes) -> bool {
        self.replay.push_datagram(payload)
    }

    pub(crate) fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// 记录一次"无进展 / 协议未命中"（对应 xray-core 的 `totalAttempt`，
    /// `ErrNoClue` 计数、`ErrProtoNeedMoreData` 不计数）。
    /// 返回 true 表示已达到放弃阈值，应停止 pending 按 IP 转发。
    pub(crate) fn record_no_clue(&mut self) -> bool {
        self.no_clue_attempts += 1;
        self.no_clue_attempts >= UDP_SNIFF_NO_CLUE_LIMIT
    }

    pub(crate) fn datagram_count(&self) -> usize {
        self.replay.datagram_count()
    }

    pub(crate) fn cached_bytes(&self) -> usize {
        self.replay.cached_bytes()
    }
}

pub(crate) const UDP_SNIFF_NO_CLUE_LIMIT: usize = 2;
pub(crate) const UDP_SNIFF_MAX_CACHED_DATAGRAMS: usize = 8;
pub(crate) const UDP_SNIFF_MAX_CACHED_BYTES: usize = 64 * 1024;
pub(crate) const UDP_SNIFF_MAX_PENDING_SESSIONS: usize = 4096;
/// full 模式下 pending 的 reap 周期：配合 200ms 预算，静默-重组流最坏约一个周期兜底。
pub(crate) const UDP_SNIFF_REAP_INTERVAL: Duration = Duration::from_millis(100);
/// 未产出 pending（none/besteffort）时回落秒级清理 idle key_lock，
/// 避免在 MIPS 等低配场景为收紧 QUIC 超时支付额外周期开销。
pub(crate) const UDP_SNIFF_REAP_IDLE_INTERVAL: Duration = Duration::from_secs(1);

async fn send_udp_payload(session: &UdpSession, payload: &[u8]) {
    let key = session.key();
    session.touch();

    match session.send_payload(payload).await {
        Ok(sent) => {
            trace!(
                kind = ?key.kind,
                client = %key.client_addr,
                target = %key.target_addr,
                payload_len = payload.len(),
                sent = sent,
                "UDP packet forwarded"
            );
        }
        Err(e) => {
            warn!(
                kind = ?key.kind,
                client = %key.client_addr,
                target = %key.target_addr,
                error = format!("{:#}", e),
                "failed to forward UDP packet"
            );
        }
    }
}

pub(crate) async fn forward_udp_payload(
    state: Arc<AppState>,
    spec: UdpSessionSpec,
    payload: &[u8],
) {
    let key = spec.key;

    let session = match state
        .runtime
        .udp
        .get_or_create_udp_session(state.clone(), spec)
        .await
    {
        Ok(session) => session,
        Err(e)
            if e.downcast_ref::<crate::udp::SessionLimitReached>()
                .is_some() =>
        {
            debug!(
                kind = ?key.kind,
                client = %key.client_addr,
                target = %key.target_addr,
                "UDP session limit reached, dropping packet"
            );
            return;
        }
        Err(e) => {
            warn!(
                kind = ?key.kind,
                client = %key.client_addr,
                target = %key.target_addr,
                error = format!("{:#}", e),
                "failed to get/create UDP session"
            );
            return;
        }
    };

    send_udp_payload(&session, payload).await;
}

pub(crate) async fn forward_udp_payload_to_session(session: Arc<UdpSession>, payload: &[u8]) {
    send_udp_payload(&session, payload).await;
}

pub(crate) async fn flush_pending_udp_sniff(state: Arc<AppState>, pending: PendingUdpSniff) {
    let datagrams = pending.replay.into_datagrams();
    let spec = pending.spec;

    // 注意：不更新已有 session 的 sniffed_host。
    // 首包已按 IP 路由建立 session 并发送了首个 SOCKS5 包（target=IP），
    // 如果中途改成域名 target，SOCKS5 relay 可能把域名解析到不同 IP，
    // 导致 QUIC 客户端跟不同服务器通信，握手失败。
    // 整条连接保持首包建立时的 target 语义（IP）一致性。

    for payload in datagrams {
        forward_udp_payload(state.clone(), spec.clone(), &payload).await;
    }
}

pub(crate) async fn handle_udp_client_payload(
    state: Arc<AppState>,
    pending_sniff: PendingSniffMap,
    spec: UdpSessionSpec,
    payload: &Bytes,
) {
    if state.runtime.udp.closed.load(Ordering::SeqCst) {
        return;
    }
    let key = spec.key;

    if let Some(session) = state.runtime.udp.get_ready_udp_session(key).await {
        pending_sniff.remove(&key);
        trace!(
            kind = ?key.kind,
            client = %key.client_addr,
            target = %key.target_addr,
            payload_len = payload.len(),
            "UDP existing session hit, skip sniff"
        );

        forward_udp_payload_to_session(session, payload).await;
        return;
    }

    if handle_pending_udp_sniff(state.clone(), pending_sniff.clone(), spec.clone(), payload).await {
        return;
    }

    if handle_new_udp_sniff(state.clone(), pending_sniff.clone(), spec.clone(), payload).await {
        return;
    }

    forward_udp_payload(state, spec, payload).await;
}

// 处理该 key 已有的 pending sniff。
// 如果 pending 已过期或太大，flush 后转发当前包；
// 如果 sniff 成功，flush 并标记 host；
// 如果还需要数据，把 pending 塞回 map 继续等。
pub(crate) async fn handle_pending_udp_sniff(
    state: Arc<AppState>,
    pending_sniff: PendingSniffMap,
    spec: UdpSessionSpec,
    payload: &Bytes,
) -> bool {
    let key = spec.key;

    let Some(mut pending) = pending_sniff.remove(&key) else {
        return false;
    };

    if pending.expired() {
        debug!(
            kind = ?key.kind,
            client = %key.client_addr,
            target = %key.target_addr,
            "UDP sniff pending expired"
        );

        flush_pending_udp_sniff(state.clone(), pending).await;
        forward_udp_payload(state, spec, payload).await;
        return true;
    }

    // pending 已摘下（本会话字节已从全局计数扣除），push 后 insert 再加回。
    // 检查必须把刚摘下的本会话字节算回来：只看 total + payload 会漏掉它，
    // 放行后插回即把 total 顶过预算（每个在途会话最多可超一个单会话上限）。
    // 超全局预算或超单会话上限都放弃缓存：flush 已有包并转发当前包。
    let budget = state.config.udp_sniff_max_total_bytes;
    if pending_sniff
        .total_bytes()
        .saturating_add(pending.cached_bytes())
        .saturating_add(payload.len())
        > budget
        || !pending.push_datagram(payload.clone())
    {
        debug!(
            kind = ?key.kind,
            client = %key.client_addr,
            target = %key.target_addr,
            total_bytes = pending_sniff.total_bytes(),
            cached_bytes = pending.cached_bytes(),
            payload_len = payload.len(),
            budget = budget,
            "UDP sniff pending too large or global byte budget exhausted"
        );

        flush_pending_udp_sniff(state.clone(), pending).await;
        forward_udp_payload(state, spec, payload).await;
        return true;
    }

    match pending.sniffer.feed(payload) {
        UdpSniffOutcome::Matched { protocol, host } => {
            debug!(
                protocol = udp_sniff_protocol_name(protocol),
                kind = ?key.kind,
                client = %key.client_addr,
                target = %key.target_addr,
                host = %host,
                "UDP sniff success after reassembly"
            );

            pending.spec.sniffed_host = Some(host);
            flush_pending_udp_sniff(state, pending).await;
        }
        UdpSniffOutcome::NeedMore { protocol } => {
            debug!(
                protocol = udp_sniff_protocol_name(protocol),
                kind = ?key.kind,
                client = %key.client_addr,
                target = %key.target_addr,
                payload_len = payload.len(),
                "UDP sniff still need more",
            );

            pending_sniff.insert(key, pending);
            enforce_pending_udp_sniff_capacity(pending_sniff);
        }
        UdpSniffOutcome::NotMatched => {
            // 对应 xray-core 的 ErrNoClue：不把它当"必定不是 QUIC"立即中止，
            // 而是计入 totalAttempt，达到阈值（默认 2 次）才放弃。
            // 允许预算窗口内偶发的非 Initial / 无关数据包。
            if pending.record_no_clue() {
                debug!(
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    no_clue_attempts = pending.no_clue_attempts,
                    "UDP sniff pending given up: too many no_clue"
                );
                flush_pending_udp_sniff(state, pending).await;
            } else {
                debug!(
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    no_clue_attempts = pending.no_clue_attempts,
                    "UDP sniff pending no_clue, waiting for more"
                );
                pending_sniff.insert(key, pending);
                enforce_pending_udp_sniff_capacity(pending_sniff);
            }
        }
        UdpSniffOutcome::Failed { protocol, error } => {
            debug!(
                protocol = udp_sniff_protocol_name(protocol),
                reason = udp_sniff_error_reason(error),
                kind = ?key.kind,
                client = %key.client_addr,
                target = %key.target_addr,
                "UDP sniff pending failed"
            );

            flush_pending_udp_sniff(state, pending).await;
        }
    }

    true
}

pub(crate) async fn handle_new_udp_sniff(
    state: Arc<AppState>,
    pending_sniff: PendingSniffMap,
    spec: UdpSessionSpec,
    payload: &Bytes,
) -> bool {
    let key = spec.key;

    if state.udp_sniffers.is_empty() {
        return false;
    }

    // IP 判直连时通常不必嗅探；但域名规则（geosite / force_*_domains）优先于
    // IP 规则，need_geosite_sniff() 为真时仍要嗅探——与 TCP 路径一致。
    // 否则中国 IP 上的 QUIC 若域名在 proxy_geosite_tags / force_socks5_domains
    // 里会被静默直连，违反「域名规则优先」。
    if matches!(spec.routing, UdpRoutingMode::Auto)
        && state.should_direct(spec.key.target_addr.ip(), None)
        && !state.need_geosite_sniff()
    {
        return false;
    }

    for sniffer in &state.udp_sniffers {
        let mut sniff_session = sniffer.new_session();

        match sniff_session.feed(payload) {
            UdpSniffOutcome::Matched { protocol, host } => {
                let mut spec = spec;

                debug!(
                    sniffer = sniffer.name(),
                    protocol = udp_sniff_protocol_name(protocol),
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    host = %host,
                    "UDP sniff success"
                );

                spec.sniffed_host = Some(host);
                forward_udp_payload(state, spec, payload).await;
                return true;
            }
            UdpSniffOutcome::NeedMore { protocol } => {
                match state.config.quic_sniff_mode {
                    QuicSniffMode::Full => {
                        // 全局字节预算：放不下就不建 pending，按 IP 直接转发
                        // （不缓存 = 不占内存；QUIC 客户端重传时再试）。
                        let budget = state.config.udp_sniff_max_total_bytes;
                        if pending_sniff.total_bytes() + payload.len() > budget {
                            enforce_pending_udp_sniff_byte_budget(
                                pending_sniff.clone(),
                                budget,
                                payload.len(),
                            );
                        }
                        if pending_sniff.total_bytes() + payload.len() > budget {
                            debug!(
                                sniffer = sniffer.name(),
                                kind = ?key.kind,
                                total_bytes = pending_sniff.total_bytes(),
                                budget = budget,
                                "UDP sniff skip: global byte budget exhausted"
                            );
                            forward_udp_payload(state, spec, payload).await;
                            return true;
                        }

                        debug!(
                            sniffer = sniffer.name(),
                            protocol = udp_sniff_protocol_name(protocol),
                            kind = ?key.kind,
                            client = %key.client_addr,
                            target = %key.target_addr,
                            payload_len = payload.len(),
                            "UDP sniff need more, pending created (full mode)"
                        );

                        // full 模式：缓存首包到 pending，等 sniff 完成后带 sniffed_host 一起转发。
                        // 在 ~quic_sniff_pending_timeout_ms 预算窗口内凑够能提取 SNI 的多个包才放行，
                        // 牺牲至多约一个 pending 窗口的时延换取识别率（仿效 xray-core full 模式）。
                        let pending_timeout =
                            Duration::from_millis(state.config.quic_sniff_pending_timeout_ms);
                        let pending = PendingUdpSniff::new(
                            spec,
                            sniff_session,
                            payload.clone(),
                            pending_timeout,
                        );
                        pending_sniff.insert(key, pending);
                        enforce_pending_udp_sniff_capacity(pending_sniff);
                        return true;
                    }
                    QuicSniffMode::BestEffort | QuicSniffMode::None => {
                        // best-effort：只对首个数据包尝试提取 SNI。
                        // 首包不足即放弃，不再创建 pending、不再对后续包重试，直接按 IP 转发。
                        debug!(
                            sniffer = sniffer.name(),
                            protocol = udp_sniff_protocol_name(protocol),
                            mode = ?state.config.quic_sniff_mode,
                            kind = ?key.kind,
                            client = %key.client_addr,
                            target = %key.target_addr,
                            "UDP sniff best-effort: SNI not found in first packet, \
                             giving up (no further reassembly), forwarding by IP"
                        );

                        forward_udp_payload(state, spec, payload).await;
                        return true;
                    }
                }
            }
            UdpSniffOutcome::NotMatched => {
                debug!(
                    sniffer = sniffer.name(),
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    "UDP sniff not matched"
                );
                continue;
            }
            UdpSniffOutcome::Failed { protocol, error } => {
                debug!(
                    sniffer = sniffer.name(),
                    protocol = udp_sniff_protocol_name(protocol),
                    reason = udp_sniff_error_reason(error),
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    "UDP sniff failed"
                );
                continue;
            }
        }
    }

    false
}

// 清理过期的 pending sniff：把超时的 pending flush 掉，并释放资源。
// 由 maybe_reap_pending_udp_sniff 在收包间隙顺带调用（full 模式 100ms 周期）；
// 对活跃流主要依赖 next-packet 到达时的惰性过期判断。
pub(crate) async fn reap_pending_udp_sniff(
    state: Arc<AppState>,
    pending_sniff: PendingSniffMap,
    key_locks: UdpKeyLocks,
) {
    // 收集过期 keys
    let expired_keys: Vec<UdpSessionKey> = pending_sniff
        .iter()
        .filter_map(|entry| {
            if entry.value().expired() {
                Some(*entry.key())
            } else {
                None
            }
        })
        .collect();

    // 逐 key 尝试拿串行锁后再 remove 并 flush：
    // 与普通收包路径共享同一把 key_lock，避免 reaper 正在 flush/建连时新包并发绕过
    // pending 表或触发乱序；拿不到锁说明正有包处理任务在运行（它会自行检查过期），跳过即可。
    for key in expired_keys {
        // runtime 已关闭就停止冲刷，剩下的 pending 随 runtime 一起丢弃。
        // 这里靠标志位而不是 abort 外层任务来加速退出：abort 会让
        // get_or_create_udp_session 里唯一的 Creating→Ready 收尾逻辑消失。
        if state.runtime.udp.closed.load(Ordering::SeqCst) {
            break;
        }
        let key_lock = get_udp_key_lock(&key_locks, key);
        let Ok(_key_guard) = key_lock.try_lock() else {
            trace!(
                kind = ?key.kind,
                client = %key.client_addr,
                target = %key.target_addr,
                "UDP sniff reap skipped busy key"
            );
            continue;
        };
        if let Some(pending) = pending_sniff.remove_if(&key, |_, p| p.expired()) {
            debug!(
                kind = ?pending.spec.key.kind,
                client = %pending.spec.key.client_addr,
                target = %pending.spec.key.target_addr,
                cached_datagrams = pending.datagram_count(),
                cached_bytes = pending.cached_bytes(),
                "UDP sniff pending expired by reap"
            );
            flush_pending_udp_sniff(state.clone(), pending).await;
        }
    }

    enforce_pending_udp_sniff_capacity(pending_sniff);
}

/// 字节预算淘汰水位（75%）：先除后乘，避免 `max_total_bytes` 接近
/// `usize::MAX` 时乘法溢出（debug panic / release 回绕成错误阈值）。
fn byte_budget_watermark(max_total_bytes: usize) -> usize {
    max_total_bytes / 4 * 3
}

/// 字节预算淘汰：新包尚未入表，按「已有字节 + `incoming_bytes`」判断。
/// 超 `max_total_bytes` 时按 deadline 批量降到 75% 水位，
/// 直到降到水位且新包放得下为止。单飞：并发撞墙时只有一个 task 扫表。
pub(crate) fn enforce_pending_udp_sniff_byte_budget(
    pending_sniff: PendingSniffMap,
    max_total_bytes: usize,
    incoming_bytes: usize,
) {
    let total = pending_sniff.total_bytes();
    // 只看已有 total 会在「预算接近满但未超」时提前返回，
    // 新包永远挤不进去，直到旧条目自然超时。
    if total.saturating_add(incoming_bytes) <= max_total_bytes {
        return;
    }
    // 单飞：淘汰要遍历全表 + 分配排序，泛洪撞墙时几十个并发 task 各扫
    // 一遍会先把 CPU 打满。抢不到的直接返回，调用方复查预算仍不过就
    // 按 IP 直通（丢的是嗅探识别，不丢包，QUIC 重传时再试）。
    if pending_sniff
        .evicting
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    // RAII 复位：函数中途提前返回也会在 drop 时放锁，
    // 不依赖「末尾记得 store」的纪律。
    struct Reset<'a>(&'a AtomicBool);
    impl<'a> Drop for Reset<'a> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let _guard = Reset(&pending_sniff.evicting);

    let target = byte_budget_watermark(max_total_bytes);

    let mut by_deadline: Vec<(Instant, UdpSessionKey)> = pending_sniff
        .iter()
        .map(|entry| (entry.value().deadline, *entry.key()))
        .collect();
    by_deadline.sort_unstable_by_key(|(deadline, _)| *deadline);

    let mut dropped = 0usize;
    let mut freed = 0usize;
    for (_, key) in by_deadline {
        // 两个条件都要满足才停：降到水位，且给新包腾出空间
        //（预算贴近 64 KiB 下限时，仅 <= 水位不保证新包放得下）。
        let total = pending_sniff.total_bytes();
        if total <= target && total.saturating_add(incoming_bytes) <= max_total_bytes {
            break;
        }
        if let Some(p) = pending_sniff.remove(&key) {
            dropped += 1;
            freed += p.cached_bytes();
        }
    }
    if dropped > 0 {
        warn!(
            dropped = dropped,
            freed_bytes = freed,
            remaining_bytes = pending_sniff.total_bytes(),
            watermark = target,
            "UDP sniff pending over global byte budget, batch-dropped oldest"
        );
    }
}

/// 饱和时批量淘汰到 75% 水位，摊还掉旧实现「每溢出一条 O(n) 扫全表」的成本。
///
/// 每次 remove 前重读 `len` 逼近 `target`，不把 `drop_count` 冻结在入口：
/// 不同 key 的收包 task 与 reap 会并发调用，固定条数会在竞争下把表清空过头。
///
/// 淘汰**不 flush** 缓冲包：容量阀是 DoS 防线，冲刷会把攻击流量放大成转发；
/// 被丢的 QUIC Initial 由客户端重传恢复。与 reap 的「过期则 flush」刻意不同。
pub(crate) fn enforce_pending_udp_sniff_capacity(pending_sniff: PendingSniffMap) {
    let len = pending_sniff.len();
    if len <= UDP_SNIFF_MAX_PENDING_SESSIONS {
        return;
    }

    // 饱和后批量淘汰到 75% 水位：后续 ~25% 容量的插入都不必再扫表。
    let target = UDP_SNIFF_MAX_PENDING_SESSIONS * 3 / 4;

    // deadline 与创建时间同序（超时窗口全局一致），故最小 deadline 即最老；
    // 若未来允许每条 pending 不同超时，语义会变为"最早过期"，届时需改写。
    let mut by_deadline: Vec<(Instant, UdpSessionKey)> = pending_sniff
        .iter()
        .map(|entry| (entry.value().deadline, *entry.key()))
        .collect();
    by_deadline.sort_unstable_by_key(|(deadline, _)| *deadline);

    let mut dropped = 0usize;
    for (_, key) in by_deadline {
        // 并发调用方可能已在别的 task 里删过；以实时长度为准停在水位上。
        if pending_sniff.len() <= target {
            break;
        }
        if pending_sniff.remove(&key).is_some() {
            dropped += 1;
        }
    }

    if dropped > 0 {
        warn!(
            dropped = dropped,
            remaining = pending_sniff.len(),
            watermark = target,
            "UDP sniff pending overflow, batch-dropped oldest entries to watermark"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sniff::udp::{UdpSniffOutcome, UdpSniffProtocol, UdpSnifferSessionEngine};

    struct DummySniffer;
    impl UdpSnifferSessionEngine for DummySniffer {
        fn feed(&mut self, _payload: &[u8]) -> UdpSniffOutcome {
            UdpSniffOutcome::NeedMore {
                protocol: UdpSniffProtocol::QuicSni,
            }
        }
    }

    // ---- PendingReplayBuffer ----
    #[test]
    fn replay_buffer_starts_with_one_datagram() {
        let buf = PendingReplayBuffer::new(Bytes::from_static(b"hello"));
        assert_eq!(buf.datagram_count(), 1);
        assert_eq!(buf.cached_bytes(), 5);
    }

    #[test]
    fn push_within_limits() {
        let mut buf = PendingReplayBuffer::new(Bytes::from_static(b"a"));
        assert!(buf.push_datagram(Bytes::from_static(b"b")));
        assert_eq!(buf.datagram_count(), 2);
    }

    #[test]
    fn push_exceeds_count() {
        let mut buf = PendingReplayBuffer::new(Bytes::from_static(b"a"));
        for _ in 0..UDP_SNIFF_MAX_CACHED_DATAGRAMS - 1 {
            assert!(buf.push_datagram(Bytes::from_static(b"x")));
        }
        assert!(!buf.push_datagram(Bytes::from_static(b"overflow")));
    }

    #[test]
    fn push_exceeds_bytes() {
        let big = vec![0u8; UDP_SNIFF_MAX_CACHED_BYTES];
        let mut buf = PendingReplayBuffer::new(Bytes::copy_from_slice(&big));
        assert!(!buf.push_datagram(Bytes::from_static(b"x")));
    }

    #[test]
    fn into_datagrams_preserves_order() {
        let mut buf = PendingReplayBuffer::new(Bytes::from_static(b"first"));
        buf.push_datagram(Bytes::from_static(b"second"));
        let datagrams = buf.into_datagrams();
        assert_eq!(
            datagrams,
            vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")]
        );
    }

    // ---- PendingUdpSniff ----
    fn mk_pending(spec: UdpSessionSpec, payload: &[u8]) -> PendingUdpSniff {
        PendingUdpSniff::new(
            spec,
            Box::new(DummySniffer),
            Bytes::copy_from_slice(payload),
            Duration::from_secs(5),
        )
    }

    #[test]
    fn pending_sniff_expired() {
        let spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:1000".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        );
        let mut pending = mk_pending(spec, b"data");
        // 将 deadline 设为很久以前，使其过期
        pending.deadline = Instant::now() - Duration::from_secs(1);
        assert!(pending.expired());
    }

    #[test]
    fn pending_sniff_not_expired() {
        let spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:1000".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        );
        let pending = mk_pending(spec, b"data");
        // 刚创建应未过期
        assert!(!pending.expired());
    }

    #[test]
    fn no_clue_requires_two_attempts() {
        let spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:1000".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        );
        let mut pending = mk_pending(spec, b"data");
        // 第一次 no-clue 未达阈值
        assert!(!pending.record_no_clue());
        // 第二次达到阈值，应放弃
        assert!(pending.record_no_clue());
    }

    // ---- enforce_pending_udp_sniff_capacity ----
    #[test]
    fn enforce_removes_oldest_when_over_capacity() {
        let map: PendingSniffMap = Arc::new(PendingSniffTable::new());
        let total = UDP_SNIFF_MAX_PENDING_SESSIONS + 2;
        for i in 0..total {
            let spec = UdpSessionSpec::for_tproxy(
                format!("127.0.0.1:{}", 1000 + i).parse().unwrap(),
                "10.0.0.1:443".parse().unwrap(),
            );
            let mut pending = mk_pending(spec, b"x");
            pending.deadline = Instant::now() + Duration::from_secs(i as u64);
            map.insert(pending.spec.key, pending);
        }
        enforce_pending_udp_sniff_capacity(map.clone());
        assert!(map.len() <= UDP_SNIFF_MAX_PENDING_SESSIONS);
        let oldest_key = UdpSessionSpec::for_tproxy(
            "127.0.0.1:1000".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        )
        .key;
        assert!(!map.contains_key(&oldest_key));
    }

    /// 饱和时一次降到 75% 水位，而不是只挤掉 1 条——后续插入不必每条都扫全表。
    #[test]
    fn enforce_batch_drops_to_watermark() {
        let map: PendingSniffMap = Arc::new(PendingSniffTable::new());
        let total = UDP_SNIFF_MAX_PENDING_SESSIONS + 1;
        for i in 0..total {
            let spec = UdpSessionSpec::for_tproxy(
                format!("127.0.0.1:{}", 3000 + i).parse().unwrap(),
                "10.0.0.1:443".parse().unwrap(),
            );
            let mut pending = mk_pending(spec, b"x");
            pending.deadline = Instant::now() + Duration::from_secs(i as u64);
            map.insert(pending.spec.key, pending);
        }
        enforce_pending_udp_sniff_capacity(map.clone());

        let watermark = UDP_SNIFF_MAX_PENDING_SESSIONS * 3 / 4;
        assert_eq!(
            map.len(),
            watermark,
            "溢出后应批量降到 75% 水位 {watermark}，got {}",
            map.len()
        );

        // 最老的被淘汰，最新的保留
        let oldest = UdpSessionSpec::for_tproxy(
            "127.0.0.1:3000".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        )
        .key;
        let newest = UdpSessionSpec::for_tproxy(
            format!("127.0.0.1:{}", 3000 + total - 1).parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        )
        .key;
        assert!(!map.contains_key(&oldest));
        assert!(map.contains_key(&newest));
    }

    /// 回归：并发 enforce 不得把表清到水位之下。
    ///
    /// 用 OS 线程真并行 + 多轮：`enforce` 是纯同步函数，tokio 单线程
    /// 会整段串行；即使 multi_thread，交叠窗口也很窄，单轮抓不稳。
    /// 冻结 drop_count 时各 task 按入口 len 各删各的，列表收集时机不同
    /// 会删到水位之下；live len 检查则每条删前重读，停在水位附近。
    #[test]
    fn concurrent_enforce_does_not_wipe_past_watermark() {
        let watermark = UDP_SNIFF_MAX_PENDING_SESSIONS * 3 / 4;
        let concurrency = 16usize;

        // 多轮提高命中竞态的概率；单轮窗口太窄可能碰不到。
        for round in 0..32 {
            let map: PendingSniffMap = Arc::new(PendingSniffTable::new());
            let total = UDP_SNIFF_MAX_PENDING_SESSIONS + 1;
            for i in 0..total {
                let spec = UdpSessionSpec::for_tproxy(
                    format!("127.0.0.1:{}", 4000 + i).parse().unwrap(),
                    "10.0.0.1:443".parse().unwrap(),
                );
                let mut pending = mk_pending(spec, b"x");
                pending.deadline = Instant::now() + Duration::from_secs(i as u64);
                map.insert(pending.spec.key, pending);
            }

            std::thread::scope(|s| {
                for _ in 0..concurrency {
                    let m = map.clone();
                    s.spawn(move || {
                        enforce_pending_udp_sniff_capacity(m);
                    });
                }
            });

            let len = map.len();
            assert!(
                len <= UDP_SNIFF_MAX_PENDING_SESSIONS,
                "round {round}: 并发后仍不得超过上限，got {len}"
            );
            assert!(
                len >= watermark - concurrency,
                "round {round}: 并发淘汰清到水位之下太多：len={len}, watermark={watermark}"
            );
        }
    }

    // ---- sniffed_host 传播 ----
    #[test]
    fn pending_sniff_created_with_none_host() {
        let spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:1000".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        );
        let pending = mk_pending(spec, b"data");
        assert!(pending.spec.sniffed_host.is_none());
    }

    #[test]
    fn pending_sniff_host_set_on_match() {
        let spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:1000".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        );
        let mut pending = mk_pending(spec, b"data");

        // 模拟 sniff 成功后设置 host（与 handle_pending_udp_sniff 的 Matched 路径一致）
        pending.spec.sniffed_host = Some("example.com".to_string());
        assert_eq!(pending.spec.sniffed_host.as_deref(), Some("example.com"));
    }

    #[test]
    fn pending_sniff_host_none_on_expire() {
        let spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:1000".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        );
        let mut pending = mk_pending(spec, b"data");
        pending.deadline = Instant::now() - Duration::from_secs(1);

        // 过期时 host 仍为 None — flush 路径不带 host 创建 session
        assert!(pending.expired());
        assert!(pending.spec.sniffed_host.is_none());
    }

    // ---- capacity enforcement 留下较新项 ----
    #[test]
    fn enforce_keeps_newer_items() {
        let map: PendingSniffMap = Arc::new(PendingSniffTable::new());
        let total = UDP_SNIFF_MAX_PENDING_SESSIONS + 3;
        for i in 0..total {
            let spec = UdpSessionSpec::for_tproxy(
                format!("127.0.0.1:{}", 2000 + i).parse().unwrap(),
                "10.0.0.1:443".parse().unwrap(),
            );
            let mut pending = mk_pending(spec, b"x");
            pending.deadline = Instant::now() + Duration::from_secs(i as u64); // 0 最老, total-1 最新
            map.insert(pending.spec.key, pending);
        }

        enforce_pending_udp_sniff_capacity(map.clone());

        // 应保留较新的项
        let newest_spec = UdpSessionSpec::for_tproxy(
            format!("127.0.0.1:{}", 2000 + total - 1).parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        );
        assert!(
            map.contains_key(&newest_spec.key),
            "newest item should remain"
        );

        // 最老的几项应被淘汰
        let oldest_spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:2000".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        );
        assert!(
            !map.contains_key(&oldest_spec.key),
            "oldest item should be evicted"
        );
    }

    #[tokio::test]
    async fn reap_skips_locked_key_and_flushes_unlocked_expired_key() {
        let cfg: crate::cli::Config = toml::from_str(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
proxy_mode = "bypass"

[[upstream]]
id = "u1"
addr = "127.0.0.1:1"
"#,
        )
        .unwrap();
        let state = Arc::new(AppState::build(cfg, String::new()).await.unwrap());

        let target_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_sock.local_addr().unwrap();
        let reply_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let listen_addr = reply_sock.local_addr().unwrap();

        let make_spec = |client_port: u16| {
            let mut spec = UdpSessionSpec::for_port_forward(
                listen_addr,
                format!("127.0.0.1:{client_port}").parse().unwrap(),
                target_addr,
                reply_sock.clone(),
            );
            spec.routing = UdpRoutingMode::Auto;
            spec
        };

        let busy_spec = make_spec(41001);
        let busy_key = busy_spec.key;
        let mut busy_pending = mk_pending(busy_spec, b"busy-pkt");
        busy_pending.deadline = Instant::now() - Duration::from_secs(1);

        let idle_spec = make_spec(41002);
        let idle_key = idle_spec.key;
        let mut idle_pending = mk_pending(idle_spec, b"idle-pkt");
        idle_pending.deadline = Instant::now() - Duration::from_secs(1);

        let pending_sniff: PendingSniffMap = Arc::new(PendingSniffTable::new());
        pending_sniff.insert(busy_key, busy_pending);
        pending_sniff.insert(idle_key, idle_pending);

        let key_locks: UdpKeyLocks = Arc::new(DashMap::new());
        // 模拟 busy_key 正被某个包处理任务持有串行锁
        let busy_lock = get_udp_key_lock(&key_locks, busy_key);
        let _busy_guard = busy_lock.lock().await;

        reap_pending_udp_sniff(state.clone(), pending_sniff.clone(), key_locks.clone()).await;

        // 正在处理中的 key 必须被跳过，留在 pending 表里交由持锁任务自行处理
        assert!(
            pending_sniff.contains_key(&busy_key),
            "busy key should be skipped by reap"
        );
        // 空闲的过期 key 应被移除并冲刷到目标
        assert!(
            !pending_sniff.contains_key(&idle_key),
            "idle expired key should be reaped"
        );

        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), target_sock.recv_from(&mut buf))
            .await
            .expect("flushed datagram should arrive")
            .unwrap();
        assert_eq!(&buf[..n], b"idle-pkt");

        // 冲刷完成后 idle_key 的锁必须已释放
        let idle_lock = get_udp_key_lock(&key_locks, idle_key);
        assert!(idle_lock.try_lock().is_ok());

        state.runtime.udp.shutdown(Duration::from_secs(1)).await;
    }

    /// 恒返回 NeedMore 的假 sniffer：用于断言「是否进入了嗅探路径」。
    struct AlwaysNeedMore;
    impl crate::sniff::udp::UdpSnifferEngine for AlwaysNeedMore {
        fn name(&self) -> &'static str {
            "always_need_more"
        }
        fn new_session(&self) -> Box<dyn UdpSnifferSessionEngine> {
            struct S;
            impl UdpSnifferSessionEngine for S {
                fn feed(&mut self, _payload: &[u8]) -> UdpSniffOutcome {
                    UdpSniffOutcome::NeedMore {
                        protocol: UdpSniffProtocol::QuicSni,
                    }
                }
            }
            Box::new(S)
        }
    }

    /// 回归：IP 按 force_direct 判直连时，配了域名规则仍必须嗅探。
    /// 旧实现只看 should_direct(ip, None)，跳过 sniff 后 force_socks5_domains /
    /// proxy geosite 对 QUIC 静默失效（域名规则优先于 IP 规则）。
    #[tokio::test]
    async fn direct_ip_still_sniffs_when_domain_rules_need_host() {
        let cfg_toml = |with_domain_rules: bool| {
            format!(
                r#"
listen = "127.0.0.1:10810"
fwmark = 0
quic_sniff_mode = "full"
force_direct_ips = ["10.0.0.1"]
force_socks5_domains = [{}]
[[upstream]]
id = "u1"
addr = "127.0.0.1:1"
"#,
                if with_domain_rules {
                    r#"".proxy.example""#
                } else {
                    ""
                }
            )
        };

        let mk_spec = || {
            UdpSessionSpec::for_tproxy(
                "192.168.1.2:54321".parse().unwrap(),
                "10.0.0.1:443".parse().unwrap(),
            )
        };

        // 1) 配了域名规则：IP 直连也必须喂 sniffer → NeedMore(full) → 建 pending
        let mut with_rules = AppState::for_test(&cfg_toml(true));
        assert!(with_rules.should_direct("10.0.0.1".parse().unwrap(), None));
        assert!(
            with_rules.need_geosite_sniff(),
            "配了 force_socks5_domains 应需要域名嗅探"
        );
        with_rules.udp_sniffers = vec![Arc::new(AlwaysNeedMore)];
        let state = Arc::new(with_rules);
        let pending_sniff: PendingSniffMap = Arc::new(PendingSniffTable::new());
        let handled = handle_new_udp_sniff(
            state.clone(),
            pending_sniff.clone(),
            mk_spec(),
            &Bytes::from_static(b"pkt"),
        )
        .await;
        assert!(
            handled,
            "域名规则需要 host 时，IP 直连也应进入嗅探并建 pending"
        );
        assert_eq!(pending_sniff.len(), 1, "full 模式 NeedMore 应创建 pending");

        // 2) 无域名规则：IP 直连 → 跳过嗅探，不建 pending
        let mut no_rules = AppState::for_test(&cfg_toml(false));
        assert!(no_rules.should_direct("10.0.0.1".parse().unwrap(), None));
        assert!(!no_rules.need_geosite_sniff());
        no_rules.udp_sniffers = vec![Arc::new(AlwaysNeedMore)];
        let state = Arc::new(no_rules);
        let pending_sniff: PendingSniffMap = Arc::new(PendingSniffTable::new());
        let handled = handle_new_udp_sniff(
            state.clone(),
            pending_sniff.clone(),
            mk_spec(),
            &Bytes::from_static(b"pkt"),
        )
        .await;
        assert!(!handled, "无域名规则时 IP 直连应跳过嗅探");
        assert!(pending_sniff.is_empty(), "跳过嗅探时不应创建 pending");

        state.runtime.udp.shutdown(Duration::from_secs(1)).await;
    }

    /// 回归：水位计算不得在极大预算下溢出。
    #[test]
    fn byte_budget_watermark_no_overflow() {
        assert_eq!(byte_budget_watermark(1024 * 1024), 768 * 1024);
        assert_eq!(byte_budget_watermark(usize::MAX), usize::MAX / 4 * 3);
    }

    /// 全局字节预算：超限时按 deadline 批量降到 75% 水位。
    #[test]
    fn enforce_byte_budget_drops_to_watermark() {
        let map: PendingSniffMap = Arc::new(PendingSniffTable::new());
        // 每条 64KiB，插 32 条 = 2 MiB；预算 1 MiB → 水位 768 KiB
        let per = 64 * 1024usize;
        let budget = 1024 * 1024usize;
        let count = 32usize;
        for i in 0..count {
            let spec = UdpSessionSpec::for_tproxy(
                format!("127.0.0.1:{}", 5000 + i).parse().unwrap(),
                "10.0.0.1:443".parse().unwrap(),
            );
            let mut pending = mk_pending(spec, &vec![0u8; per]);
            pending.deadline = Instant::now() + Duration::from_secs(i as u64);
            map.insert(pending.spec.key, pending);
        }
        assert_eq!(map.total_bytes(), per * count);

        enforce_pending_udp_sniff_byte_budget(map.clone(), budget, 0);

        let watermark = budget * 3 / 4;
        assert!(
            map.total_bytes() <= watermark,
            "字节应降到水位之下：{} > {watermark}",
            map.total_bytes()
        );
        assert!(map.total_bytes() > 0, "不应清空");
        // 最老被淘汰，最新保留
        let oldest = UdpSessionSpec::for_tproxy(
            "127.0.0.1:5000".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        )
        .key;
        let newest = UdpSessionSpec::for_tproxy(
            format!("127.0.0.1:{}", 5000 + count - 1).parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        )
        .key;
        assert!(!map.contains_key(&oldest));
        assert!(map.contains_key(&newest));
    }

    /// 回归：预算「接近满但未超」时也必须为新包腾位。
    /// 旧实现只看已有 total（60 <= 64 提前返回），新流永远挤不进去。
    #[test]
    fn byte_budget_evicts_to_fit_incoming_packet() {
        let map: PendingSniffMap = Arc::new(PendingSniffTable::new());
        let budget = 64 * 1024usize;
        // 4 × 15 KiB = 60 KiB，未超预算，但塞不下 10 KiB 新包
        let per = 15 * 1024usize;
        for i in 0..4 {
            let spec = UdpSessionSpec::for_tproxy(
                format!("127.0.0.1:{}", 7000 + i).parse().unwrap(),
                "10.0.0.1:443".parse().unwrap(),
            );
            let mut pending = mk_pending(spec, &vec![0u8; per]);
            pending.deadline = Instant::now() + Duration::from_secs(i as u64);
            map.insert(pending.spec.key, pending);
        }
        assert_eq!(map.total_bytes(), per * 4);

        let incoming = 10 * 1024usize;
        enforce_pending_udp_sniff_byte_budget(map.clone(), budget, incoming);

        assert!(
            map.total_bytes().saturating_add(incoming) <= budget,
            "淘汰后新包必须放得下：{} + {incoming} > {budget}",
            map.total_bytes()
        );
        assert!(map.total_bytes() > 0, "不应清空");
    }

    /// 回归：follow-up 包的预算检查必须算上本会话刚摘下的 cached_bytes。
    /// 旧检查只看 total + payload：两个 32 KiB 会话占满 64 KiB 预算时，
    /// 摘下 A 后 total=32 KiB，1 KiB 包通过检查，插回后 total 顶到 65 KiB。
    #[tokio::test]
    async fn followup_budget_check_counts_session_own_bytes() {
        let cfg: crate::cli::Config = toml::from_str(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0
proxy_mode = "bypass"
udp_sniff_max_total_bytes = 65536

[[upstream]]
id = "u1"
addr = "127.0.0.1:1"
"#,
        )
        .unwrap();
        let state = Arc::new(AppState::build(cfg, String::new()).await.unwrap());

        let target_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_sock.local_addr().unwrap();
        let reply_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let listen_addr = reply_sock.local_addr().unwrap();

        let mk_spec = |client_port: u16| {
            UdpSessionSpec::for_port_forward(
                listen_addr,
                format!("127.0.0.1:{client_port}").parse().unwrap(),
                target_addr,
                reply_sock.clone(),
            )
        };

        // 两个 32 KiB 会话占满 64 KiB 预算
        let pending_sniff: PendingSniffMap = Arc::new(PendingSniffTable::new());
        let a_spec = mk_spec(42001);
        let b_spec = mk_spec(42002);
        pending_sniff.insert(
            a_spec.key,
            mk_pending(a_spec.clone(), &vec![0u8; 32 * 1024]),
        );
        pending_sniff.insert(
            b_spec.key,
            mk_pending(b_spec.clone(), &vec![0u8; 32 * 1024]),
        );
        assert_eq!(pending_sniff.total_bytes(), 64 * 1024);

        // A 的 follow-up：摘下 A 后 total=32 KiB，旧检查 33 <= 64 放行 → 插回 65 KiB；
        // 新检查 32 + 32 + 6 > 64 → 放弃缓存（flush + 转发），A 离开 pending 表。
        let handled = handle_pending_udp_sniff(
            state.clone(),
            pending_sniff.clone(),
            a_spec.clone(),
            &Bytes::from_static(b"follow"),
        )
        .await;
        assert!(handled, "已有 pending 的包应被处理");
        assert!(
            !pending_sniff.contains_key(&a_spec.key),
            "超预算时应放弃缓存并 flush，而不是插回"
        );
        assert_eq!(pending_sniff.total_bytes(), 32 * 1024, "应只剩 B 的 32 KiB");

        state.runtime.udp.shutdown(Duration::from_secs(1)).await;
    }

    /// insert/remove 必须维护全局字节计数，否则预算会算丢。
    #[test]
    fn table_tracks_total_bytes_on_insert_remove() {
        let map: PendingSniffMap = Arc::new(PendingSniffTable::new());
        assert_eq!(map.total_bytes(), 0);

        let spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:6000".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        );
        let pending = mk_pending(spec.clone(), b"12345");
        assert_eq!(pending.cached_bytes(), 5);
        map.insert(pending.spec.key, pending);
        assert_eq!(map.total_bytes(), 5);

        // 覆盖写同 key：必须在旧条目还在表里时发生，扣旧加新按新条目重算
        //（漏扣旧条目会得 5 + 10 = 15）
        map.insert(spec.key, mk_pending(spec.clone(), b"1234567890"));
        assert_eq!(
            map.total_bytes(),
            10,
            "覆盖写应按新条目重算，漏扣旧条目会得到 15"
        );

        let removed = map.remove(&spec.key).expect("present");
        assert_eq!(removed.cached_bytes(), 10);
        assert_eq!(map.total_bytes(), 0);

        // remove_if 需要表里有条目，重新插一条 10 字节的
        map.insert(spec.key, mk_pending(spec.clone(), b"1234567890"));
        assert_eq!(map.total_bytes(), 10);

        // remove_if 条件不匹配：不删、不扣
        assert!(map.remove_if(&spec.key, |_, _| false).is_none());
        assert_eq!(map.total_bytes(), 10);
        assert!(map.contains_key(&spec.key));

        // remove_if 条件匹配：删且扣
        assert!(
            map.remove_if(&spec.key, |_, p| p.cached_bytes() == 10)
                .is_some()
        );
        assert_eq!(map.total_bytes(), 0);
    }

    /// 回归：进缓存的 Bytes 必须是自有内存，不能引用调用方的底层缓冲。
    /// 收包路径是 split_to(n).freeze()，clone 只增引用计数——1200B 的
    /// QUIC 包会钉住整块 64~128KB 接收缓冲，按 len 记账的字节预算形同虚设。
    #[test]
    fn replay_buffer_owns_backing_memory() {
        let mut shared_buf = tokio_util::bytes::BytesMut::with_capacity(64 * 1024);
        shared_buf.extend_from_slice(b"first-pkt");
        let shared = shared_buf.freeze();

        let mut replay = PendingReplayBuffer::new(shared.clone());
        assert_ne!(
            replay.datagrams[0].as_ptr(),
            shared.as_ptr(),
            "new() 应拷贝为自有内存"
        );
        assert_eq!(&replay.datagrams[0][..], b"first-pkt");

        let mut shared2_buf = tokio_util::bytes::BytesMut::with_capacity(64 * 1024);
        shared2_buf.extend_from_slice(b"second-pkt");
        let shared2 = shared2_buf.freeze();
        assert!(replay.push_datagram(shared2.clone()));
        assert_ne!(
            replay.datagrams[1].as_ptr(),
            shared2.as_ptr(),
            "push_datagram() 应拷贝为自有内存"
        );
    }

    // NOTE: 同 key 并发安全性由 run_udp_loop / run_udp_port_forward 中的
    // key_locks 保证；handle_udp_client_payload 与 reap_pending_udp_sniff 均在
    // key_lock 保护下串行执行，因此 DashMap 的 remove-mutate-insert 模式不会与
    // 同 key 并发更新或后台超时冲刷交错。
}
