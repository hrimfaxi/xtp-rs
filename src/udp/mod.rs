mod fake;
mod pending;
mod session;
mod tproxy;

use anyhow::{Context, Result, anyhow, bail};
use dashmap::DashMap;
use portable_atomic::AtomicU64;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, oneshot};
use tokio_util::bytes::Bytes;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace, warn};

pub(crate) use pending::{UDP_SNIFF_REAP_IDLE_INTERVAL, UDP_SNIFF_REAP_INTERVAL};
pub(crate) use session::{
    UdpOutbound, UdpReplyPath, UdpRoutingMode, UdpSession, UdpSessionEntry, UdpSessionKey,
    UdpSessionSpec,
};

use crate::cli::QuicSniffMode;
use crate::socket_factory::create_direct_udp_socket;
use crate::socks5::{Socks5ReplyError, Socks5UdpAssoc, socks5_udp_associate_for_client};
use crate::state::AppState;
use crate::udp::fake::FakeUdpManager;
use crate::udp::pending::{
    PendingSniffMap, PendingSniffTable, handle_udp_client_payload, reap_pending_udp_sniff,
};
use crate::udp::tproxy::TProxyUdpSocket;
use crate::util::{
    UDP_RECV_BUF_SIZE, hex_encode, is_anyhow_emsgsize, is_io_emsgsize, new_udp_buf, now_secs,
    reset_udp_buf,
};
use std::time::Instant;

// 每个 UdpSessionKey 的串行锁：空 Mutex 只用于互斥，不存数据。
pub(crate) type UdpKeyLock = Arc<tokio::sync::Mutex<()>>;

// 当前 UDP loop 的 key_lock 表。DashMap 分片锁，减少高并发下的竞争。
pub(crate) type UdpKeyLocks = Arc<DashMap<UdpSessionKey, UdpKeyLock>>;

/// 会话数到上限。调用方据此把"拒绝新 key"降级为 debug，避免限流时刷屏：
/// 这属于过载，不是配置或上游故障。
#[derive(Debug)]
pub(crate) struct SessionLimitReached;

impl std::fmt::Display for SessionLimitReached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UDP session limit reached")
    }
}

/// 每个 UDP loop 的会话数上限。
///
/// 每个会话带一个接收 task、1~2 个 fd 和一份 `UDP_RECV_BUF_SIZE`（64 KiB）接收缓冲，
/// 空闲超时前一直占着：没有上限时，客户端每次换源端口就能让内存与 fd 随"新建速率
/// × 空闲超时"一起涨。上限只拒绝新 key，既有会话不受影响，GC 会在空闲超时后腾出位置。
/// 1024 个会话约合 64 MiB 缓冲；如需调小需修改此常量并重新编译。
const UDP_MAX_SESSIONS: usize = 1024;

pub struct UdpRuntime {
    sessions: Mutex<HashMap<UdpSessionKey, UdpSessionEntry>>,
    fake_udp: FakeUdpManager,
    timeout: Duration,
    closed: AtomicBool,
}

impl UdpRuntime {
    pub fn new(timeout: Duration) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            fake_udp: FakeUdpManager::new(),
            timeout,
            closed: AtomicBool::new(false),
        }
    }

    pub(crate) async fn get_or_create_udp_session(
        self: &Arc<Self>,
        state: Arc<AppState>,
        spec: UdpSessionSpec,
    ) -> Result<Arc<UdpSession>> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(anyhow!("UDP runtime is shutting down"));
        }
        let key = spec.key;

        let creating_notify = loop {
            let mut sessions = self.sessions.lock().await;
            if self.closed.load(Ordering::SeqCst) {
                return Err(anyhow!("UDP runtime is shutting down"));
            }

            match sessions.get(&key) {
                Some(UdpSessionEntry::Ready(session)) => {
                    trace!(
                        session_id = session.session_id,
                        kind = ?key.kind,
                        client = %key.client_addr,
                        target = %key.target_addr,
                        "UDP session reuse"
                    );
                    return Ok(session.clone());
                }
                Some(UdpSessionEntry::Creating(notify)) => {
                    let notify = notify.clone();
                    // 必须在释放 sessions 锁之前构造 Notified：Tokio 的 notify_waiters()
                    // 递增内部广播代计数，notified() 在构造时即记录快照，因此放锁后哪怕在
                    // 首次 poll 之前发生 notify_waiters() 也不会丢失唤醒（无需 enable()）。
                    let notified = notify.notified();
                    drop(sessions);

                    debug!(
                        kind = ?key.kind,
                        client = %key.client_addr,
                        target = %key.target_addr,
                        "UDP session is being created, waiting"
                    );

                    notified.await;
                    continue;
                }
                None => {
                    // 顺带把"并发建连数"也限住了：Creating 条目同样占名额，
                    // 所以同时在建的会话不会超过上限。
                    if sessions.len() >= UDP_MAX_SESSIONS {
                        drop(sessions);
                        return Err(anyhow!(SessionLimitReached));
                    }
                    let notify = Arc::new(tokio::sync::Notify::new());
                    sessions.insert(key, UdpSessionEntry::Creating(notify.clone()));
                    break notify;
                }
            }
        };

        let created = match tokio::spawn(create_udp_session(state.clone(), spec.clone())).await {
            Ok(result) => result,
            Err(join_err) => {
                let mut sessions = self.sessions.lock().await;
                sessions.remove(&key);
                drop(sessions);
                creating_notify.notify_waiters();
                if join_err.is_panic() {
                    return Err(anyhow!("UDP session creation panicked"));
                }
                return Err(anyhow!("UDP session creation task failed: {join_err}"));
            }
        };

        let mut sessions = self.sessions.lock().await;

        if self.closed.load(Ordering::SeqCst) {
            sessions.remove(&key);
            creating_notify.notify_waiters();

            let session_to_abort = match created {
                Ok(session) => {
                    session.cancel.cancel();
                    Some(session)
                }
                Err(_) => None,
            };

            drop(sessions); // 先放锁

            if let Some(session) = session_to_abort
                && let Some(h) = session.recv_task.lock().await.take()
            {
                h.abort();
            }

            return Err(anyhow!("UDP runtime is shutting down"));
        }

        match created {
            Ok(session) => {
                if session.cancel.is_cancelled() {
                    sessions.remove(&key);
                    creating_notify.notify_waiters();
                    return Err(anyhow!("UDP session recv loop exited before registration"));
                }
                sessions.insert(key, UdpSessionEntry::Ready(session.clone()));
                creating_notify.notify_waiters();

                debug!(
                    session_id = session.session_id,
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    "created UDP session"
                );

                Ok(session)
            }
            Err(e) => {
                sessions.remove(&key);
                creating_notify.notify_waiters();
                Err(e)
            }
        }
    }

    pub(crate) async fn cleanup_expired_sessions(&self) {
        let now = now_secs();
        let timeout_secs = self.timeout.as_secs();

        let snapshot: Vec<(UdpSessionKey, Arc<UdpSession>)> = {
            let sessions = self.sessions.lock().await;

            sessions
                .iter()
                .filter_map(|(key, entry)| match entry {
                    UdpSessionEntry::Ready(session) => Some((*key, session.clone())),
                    UdpSessionEntry::Creating(_) => None,
                })
                .collect()
        };

        let mut expired = Vec::with_capacity(snapshot.len());

        for (key, session) in snapshot {
            let last_seen = session
                .last_seen_secs
                .load(std::sync::atomic::Ordering::Relaxed);

            if now.saturating_sub(last_seen) >= timeout_secs {
                expired.push((key, session));
            }
        }

        if expired.is_empty() {
            return;
        }

        let mut expired_sessions = Vec::with_capacity(expired.len());
        let mut sessions = self.sessions.lock().await;

        for (key, session) in expired {
            let should_remove = match sessions.get(&key) {
                Some(UdpSessionEntry::Ready(current)) if Arc::ptr_eq(current, &session) => {
                    let last_seen = current.last_seen_secs.load(Ordering::Relaxed);
                    now.saturating_sub(last_seen) >= timeout_secs
                }
                _ => false,
            };

            if should_remove {
                debug!(
                    session_id = session.session_id,
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    "UDP session expired and cancelled"
                );
                sessions.remove(&key);
                session.cancel.cancel();
                expired_sessions.push(session);
            }
        }

        drop(sessions);

        for session in expired_sessions {
            if let Some(h) = session.recv_task.lock().await.take() {
                h.abort();
            }
        }
    }

    pub(crate) async fn get_ready_udp_session(
        &self,
        key: UdpSessionKey,
    ) -> Option<Arc<UdpSession>> {
        let sessions = self.sessions.lock().await;

        match sessions.get(&key) {
            Some(UdpSessionEntry::Ready(session)) => Some(session.clone()),
            _ => None,
        }
    }

    pub async fn shutdown(&self, timeout: Duration) -> bool {
        self.closed.store(true, Ordering::SeqCst);
        let mut sessions = self.sessions.lock().await;
        let mut ready_sessions = Vec::with_capacity(sessions.len());
        for entry in sessions.values() {
            match entry {
                UdpSessionEntry::Ready(session) => {
                    session.cancel.cancel();
                    ready_sessions.push(Arc::clone(session));
                }
                UdpSessionEntry::Creating(notify) => notify.notify_waiters(),
            }
        }
        sessions.clear();
        drop(sessions);

        // sessions 锁已释放，再拿每个 session 的 recv_task 锁
        let mut handles = Vec::with_capacity(ready_sessions.len());
        for session in ready_sessions {
            if let Some(h) = session.recv_task.lock().await.take() {
                handles.push(h);
            }
        }

        let deadline = tokio::time::Instant::now() + timeout;
        let mut ok = true;
        for mut h in handles {
            match tokio::time::timeout_at(deadline, &mut h).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    warn!(error = format!("{:#}", e), "UDP session recv task exited");
                }
                Err(_) => {
                    warn!(?timeout, "UDP session recv task did not exit, aborting");
                    h.abort();
                    let _ = h.await;
                    ok = false;
                }
            }
        }

        self.fake_udp.close().await;
        ok
    }
}

impl UdpSession {
    pub(crate) async fn send_reply(
        &self,
        state: &AppState,
        direction: &'static str,
        remote_src: SocketAddr,
        payload: &[u8],
        relay_addr: Option<SocketAddr>,
    ) {
        let key = self.key();

        match &self.spec.reply_path {
            UdpReplyPath::Tproxy => {
                match state
                    .runtime
                    .udp
                    .fake_udp
                    .send_to(remote_src, key.client_addr, payload, state.config.fwmark)
                    .await
                {
                    Ok(sent) => {
                        trace!(
                            direction = direction,
                            kind = ?key.kind,
                            spoofed_src = %remote_src,
                            client = %key.client_addr,
                            payload_len = payload.len(),
                            sent = sent,
                            "UDP response sent"
                        );
                    }
                    Err(e) if is_anyhow_emsgsize(&e) => {
                        warn!(
                            direction = direction,
                            kind = ?key.kind,
                            spoofed_src = %remote_src,
                            client = %key.client_addr,
                            payload_len = payload.len(),
                            relay = ?relay_addr,
                            error = format!("{:#}", e),
                            "UDP datagram dropped due to EMSGSIZE"
                        );
                    }
                    Err(e) => {
                        warn!(
                            direction = direction,
                            kind = ?key.kind,
                            spoofed_src = %remote_src,
                            client = %key.client_addr,
                            payload_len = payload.len(),
                            relay = ?relay_addr,
                            error = format!("{:#}", e),
                            "failed to send UDP response",
                        );
                    }
                }
            }
            UdpReplyPath::PortForward { listen_sock } => {
                match listen_sock.send_to(payload, key.client_addr).await {
                    Ok(sent) => {
                        trace!(
                            direction = direction,
                            kind = ?key.kind,
                            remote_src = %remote_src,
                            client = %key.client_addr,
                            payload_len = payload.len(),
                            sent = sent,
                            "UDP response sent"
                        );
                    }
                    Err(e) if is_io_emsgsize(&e) => {
                        warn!(
                            direction = direction,
                            kind = ?key.kind,
                            remote_src = %remote_src,
                            client = %key.client_addr,
                            payload_len = payload.len(),
                            relay = ?relay_addr,
                            error = format!("{:#}", e),
                            "UDP datagram dropped due to EMSGSIZE"
                        );
                    }
                    Err(e) => {
                        warn!(
                            direction = direction,
                            kind = ?key.kind,
                            remote_src = %remote_src,
                            client = %key.client_addr,
                            payload_len = payload.len(),
                            relay = ?relay_addr,
                            error = format!("{:#}", e),
                            "failed to send UDP response"
                        );
                    }
                }
            }
        }
    }
}

/// 目标是否是不带域名的 IPv6 字面量。
///
/// 带 `sniffed_host` 时数据包按域名编码（见 `udp/session.rs` 的 `Socks5UdpTarget`），
/// 由上游自己解析，与本地看到的地址族无关。这种情况必须排除在判定之外：否则已经
/// 拿到域名的会话会被"组内没有 IPv6 出口"误拒，而它本来能正常工作。
fn udp_target_is_ipv6_literal(sniffed_host: Option<&str>, target: SocketAddr) -> bool {
    sniffed_host.is_none() && target.is_ipv6()
}

/// 在指定分组内尝试建立 SOCKS5 UDP ASSOCIATE：失败时惩罚该上游并在同组内换下一条，
/// 全组失败后回退到 `default` 分组（跳过已经失败过的共享上游），与 TCP 选路保持一致。
async fn connect_socks5_udp(state: &AppState, spec: &UdpSessionSpec) -> Result<Socks5UdpAssoc> {
    let key = spec.key;
    let mut group = state.lookup_upstream_group(
        key.client_addr.ip(),
        key.target_addr.ip(),
        spec.sniffed_host.as_deref(),
    );
    let mut failed: HashSet<String> = HashSet::new();

    // 同 TCP：目标是不带域名的 IPv6 字面量时，没有 IPv6 出口的链路必然失败。
    // 有 sniffed_host 时数据包按域名编码（见 udp/session.rs 的 Socks5UdpTarget），
    // 由 upstream 自己解析，不受本地看到的地址族约束。
    let ipv6_target = udp_target_is_ipv6_literal(spec.sniffed_host.as_deref(), key.target_addr)
        .then_some(key.target_addr);

    loop {
        if let Some(addr) = ipv6_target
            && !state.upstreams.group_has_ipv6_capable(group)
        {
            if group == "default" {
                bail!("no upstream in group 'default' has an IPv6 exit, cannot reach {addr}");
            }
            // 降级到 debug：这条按连接触发，且回退后多半能成功，打 warn 只会
            // 淹掉真正说明原因的那条错误日志。
            debug!(
                group = %group,
                kind = ?key.kind,
                target = %addr,
                "no upstream in group has an IPv6 exit, fallback to default"
            );
            group = "default";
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
                    bail!("all upstreams in default group failed for UDP");
                }
                warn!(
                    group = %group,
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    "all upstreams in group failed for UDP, fallback to default"
                );
                group = "default";
                continue;
            }
        };

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(state.config.connect_timeout_secs),
            socks5_udp_associate_for_client(
                up.addr,
                state.config.fwmark,
                state.socks5_credentials(),
                state.config.tcp_nodelay,
            ),
        )
        .await
        .map_err(|_| anyhow!("SOCKS5 UDP ASSOCIATE timeout"))
        .and_then(|r| r);

        match result {
            Ok(assoc) => {
                debug!(
                    upstream_id = %up.id,
                    upstream_alias = %up.alias_label(),
                    upstream_addr = %up.addr,
                    score = up.score(),
                    group = %group,
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    sniffed_host = ?spec.sniffed_host,
                    "selected upstream for UDP"
                );
                return Ok(assoc);
            }
            Err(e) => {
                let udp_unsupported = e
                    .downcast_ref::<Socks5ReplyError>()
                    .is_some_and(|r| r.is_command_not_supported());
                if udp_unsupported {
                    // 0x07（Command not supported）仅说明该上游未开启 UDP ASSOCIATE，
                    // 其 TCP CONNECT 仍可正常工作；只在本次 UDP 尝试中排除，不触发共享冷却。
                    debug!(
                        upstream_id = %up.id,
                        upstream_alias = %up.alias_label(),
                        group = %group,
                        kind = ?key.kind,
                        client = %key.client_addr,
                        target = %key.target_addr,
                        "UDP upstream does not support UDP ASSOCIATE (0x07), skipping without shared penalty"
                    );
                } else {
                    warn!(
                        upstream_id = %up.id,
                        upstream_alias = %up.alias_label(),
                        group = %group,
                        kind = ?key.kind,
                        client = %key.client_addr,
                        target = %key.target_addr,
                        error = format!("{:#}", e),
                        "UDP upstream associate failed"
                    );
                    up.penalize();
                }
                failed.insert(up.id.clone());
            }
        }
    }
}

async fn create_udp_session(state: Arc<AppState>, spec: UdpSessionSpec) -> Result<Arc<UdpSession>> {
    let key = spec.key;
    let outbound = match spec.routing {
        UdpRoutingMode::Auto => {
            if state.should_direct(key.target_addr.ip(), spec.sniffed_host.as_deref()) {
                debug!(
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    sniffed_host = ?spec.sniffed_host,
                    "UDP session direct"
                );
                let socket = create_direct_udp_socket(key.target_addr, state.config.fwmark)?;
                UdpOutbound::Direct { socket }
            } else {
                let assoc = connect_socks5_udp(&state, &spec).await?;
                UdpOutbound::Socks5 { assoc }
            }
        }
        UdpRoutingMode::ForceSocks5 => {
            let assoc = connect_socks5_udp(&state, &spec).await?;
            UdpOutbound::Socks5 { assoc }
        }
    };

    let session_id = crate::udp::session::UDP_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let outbound_desc = match &outbound {
        UdpOutbound::Direct { .. } => "direct",
        UdpOutbound::Socks5 { .. } => "socks5",
    };
    debug!(
        session_id = session_id,
        kind = ?spec.key.kind,
        client = %spec.key.client_addr,
        target = %spec.key.target_addr,
        sniffed_host = ?spec.sniffed_host,
        outbound = outbound_desc,
        "UDP session creating"
    );

    let session = Arc::new(UdpSession {
        session_id,
        spec,
        outbound,
        last_seen_secs: AtomicU64::new(now_secs()),
        cancel: tokio_util::sync::CancellationToken::new(),
        recv_task: Mutex::new(None),
    });

    let (ready_tx, ready_rx) = oneshot::channel();

    let recv_handle = {
        let session = session.clone();
        let state = state.clone();

        tokio::spawn(async move {
            let result = run_udp_session_recv_loop(session.clone(), state.clone(), ready_tx).await;
            session.cancel.cancel();
            let mut map = state.runtime.udp.sessions.lock().await;
            let should_remove = matches!(
                map.get(&key),
                Some(UdpSessionEntry::Ready(current)) if Arc::ptr_eq(current, &session)
            );
            if should_remove {
                map.remove(&key);
            }
            drop(map);
            if let Err(e) = result {
                warn!(error = format!("{:#}", e), "UDP session recv loop exited");
            }
        })
    };

    {
        let mut guard = session.recv_task.lock().await;
        *guard = Some(recv_handle);
    }

    ready_rx
        .await
        .map_err(|_| anyhow!("UDP session recv loop exited before ready"))?;

    Ok(session)
}

async fn run_udp_session_recv_loop(
    session: Arc<UdpSession>,
    state: Arc<AppState>,
    ready_tx: oneshot::Sender<()>,
) -> Result<()> {
    let key = session.key();

    debug!(
        kind = ?key.kind,
        client = %key.client_addr,
        target = %key.target_addr,
        "UDP session recv loop starting"
    );

    match &session.outbound {
        UdpOutbound::Direct { socket } => {
            run_direct_udp_recv_loop(session.clone(), state, socket.clone(), ready_tx).await
        }
        UdpOutbound::Socks5 { assoc } => {
            run_socks5_udp_recv_loop(
                session.clone(),
                state,
                assoc.udp_socket.clone(),
                assoc.relay_addr,
                ready_tx,
            )
            .await
        }
    }
}

async fn run_direct_udp_recv_loop(
    session: Arc<UdpSession>,
    state: Arc<AppState>,
    socket: Arc<UdpSocket>,
    ready_tx: oneshot::Sender<()>,
) -> Result<()> {
    let key = session.key();
    // 这是每个会话独占的缓冲，不参与 split_to/freeze 的零拷贝，用普通 Vec 即可：
    // new_udp_buf 会按双倍容量分配（128 KiB），乘以会话数就是可观的内存。
    let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
    let _ = ready_tx.send(());

    // direct 出站不挂回包看门狗：socket 无状态，长时间无回包多半是单向流
    // 或安静服务端，属正常现象；生命周期统一交给 GC loop 的双向空闲清理
    // （udp_session_timeout_secs）。回包静默看门狗仅用于 SOCKS5 relay
    // （run_socks5_udp_recv_loop），检测失效的僵尸 relay session。
    loop {
        tokio::select! {
            biased;
            _ = session.cancel.cancelled() => {
                debug!(
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    "direct UDP recv loop cancelled"
                );
                return Ok(());
            }
            r = socket.recv(&mut buf) => {
                let n = match connected_udp_recv_result(
                    r,
                    "direct",
                    key,
                    None,
                )? {
                    Some(n) => n,
                    None => continue,
                };

                session.touch();

                let payload = &buf[..n];

                session
                    .send_reply(
                        &state,
                        "direct_to_client",
                        key.target_addr,
                        payload,
                        None,
                    )
                    .await;
            }
        }
    }
}

async fn run_socks5_udp_recv_loop(
    session: Arc<UdpSession>,
    state: Arc<AppState>,
    relay_sock: Arc<UdpSocket>,
    relay_addr: SocketAddr,
    ready_tx: oneshot::Sender<()>,
) -> Result<()> {
    let key = session.key();
    let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
    let relay_local = relay_sock.local_addr().ok();

    let _ = ready_tx.send(());

    // 空闲超时：每次收到回包后重置。如果在指定时间内没收到任何回包，
    // 说明 SOCKS5 UDP relay 可能失效，主动取消 session 以便客户端快速重试。
    let idle_timeout_secs = state.config.socks5_udp_reply_watchdog_secs;
    let idle_deadline = make_idle_deadline(idle_timeout_secs);
    tokio::pin!(idle_deadline);
    let mut recv_count: u64 = 0;
    let mut inject_ok_count: u64 = 0;

    loop {
        tokio::select! {
            biased;
            _ = session.cancel.cancelled() => {
                debug!(
                    session_id = session.session_id,
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    recv_count = recv_count,
                    inject_count = inject_ok_count,
                    "SOCKS5 UDP recv loop cancelled"
                );
                return Ok(());
            }

            _ = &mut idle_deadline, if idle_timeout_secs > 0 => {
                warn!(
                    session_id = session.session_id,
                    kind = ?key.kind,
                    client = %key.client_addr,
                    target = %key.target_addr,
                    relay = %relay_addr,
                    timeout_secs = idle_timeout_secs,
                    "SOCKS5 UDP session idle timeout, cancelling"
                );
                return Ok(());
            }

            r = relay_sock.recv(&mut buf) => {
                let n = match connected_udp_recv_result(
                    r,
                    "socks5",
                    key,
                    Some(relay_addr),
                )? {
                    Some(n) => n,
                    None => continue,
                };

                session.touch();
                recv_count += 1;
                reset_idle_deadline(idle_deadline.as_mut(), idle_timeout_secs);
                if recv_count == 1 {
                    debug!(
                        session_id = session.session_id,
                        kind = ?key.kind,
                        client = %key.client_addr,
                        target = %key.target_addr,
                        relay = %relay_addr,
                        "SOCKS5 UDP session first response received"
                    );
                }

                if tracing::enabled!(tracing::Level::TRACE) {
                    trace!(
                        kind = ?key.kind,
                        client = %key.client_addr,
                        target = %key.target_addr,
                        relay = %relay_addr,
                        local = ?relay_local,
                        packet_len = n,
                        head = %hex_encode(&buf[..n.min(80)]),
                        "SOCKS5 UDP raw recv"
                    );
                }

                let (remote_src, payload) = match crate::socks5::parse_socks5_udp_packet_with_fallback_src(&buf[..n], key.target_addr) {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(
                            kind = ?key.kind,
                            client = %key.client_addr,
                            target = %key.target_addr,
                            relay = %relay_addr,
                            packet_len = n,
                            error = format!("{:#}", e),
                            "invalid SOCKS5 UDP packet"
                        );
                        continue;
                    }
                };

                let client_visible_src = match &session.spec.reply_path {
                    UdpReplyPath::Tproxy => {
                        // TPROXY 必须让客户端看到“原始目标地址”作为回包源。
                        // 特别是 SOCKS5 UDP 使用 domain ATYP 时，relay 可能解析到不同 IP；
                        // 如果把 relay 回包头里的 remote_src 直接伪造成源地址，
                        // QUIC 客户端会认为 peer 地址不匹配而丢包。
                        key.target_addr
                    }
                    UdpReplyPath::PortForward { .. } => {
                        // port-forward 是客户端发给本地监听 socket，
                        // 回包源地址由本地 listen_sock 决定；这里仅用于日志。
                        remote_src
                    }
                };

                session
                    .send_reply(
                        &state,
                        "socks5_to_client",
                        client_visible_src,
                        payload,
                        Some(relay_addr),
                    )
                    .await;
                inject_ok_count += 1;
            }
        }
    }
}

pub async fn run_udp_gc_loop(state: Arc<AppState>, cancel: CancellationToken) {
    let interval = Duration::from_secs(10);

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                info!("UDP GC loop shutting down");
                break;
            }
            _ = tokio::time::sleep(interval) => {},
        }

        state.runtime.udp.cleanup_expired_sessions().await;
        state
            .runtime
            .udp
            .fake_udp
            .cleanup_expired(state.runtime.udp.timeout)
            .await;
    }
}

// 获取指定 UdpSessionKey 的串行锁。
// 如果该 key 之前没有锁，就新建一个插入全局表并返回；
// 如果已有，直接返回已有的。这样同一个 key 的所有 UDP 包
// 共享同一把 Mutex，自然串行。
pub(crate) fn get_udp_key_lock(key_locks: &UdpKeyLocks, key: UdpSessionKey) -> UdpKeyLock {
    key_locks
        .entry(key)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

// 清理 key_lock 表中已经空闲的锁。
// Arc::strong_count(lock) == 1 表示只有 map 自己持有这把锁，
// 没有任何活跃或排队的 packet task 在使用它，可以安全删除。
fn reap_idle_udp_key_locks(key_locks: &UdpKeyLocks) {
    // strong_count == 1 表示只有 map 持有，没有活跃 task 在等待或使用
    key_locks.retain(|_, lock| Arc::strong_count(lock) > 1);
}

// 统一的 periodic 清理：UDP recv 循环在收包时顺带调用（无定时器臂，仅做机会式收紧）。
// 仅 full 模式会产出 pending，才需 100ms 周期收紧 pending 超时；none/besteffort
// 无重组需求，回落秒级只清理 idle key_lock，避免 MIPS 低配场景交额外周期税。
// 使用单调时钟 `Instant`，避免墙钟在 NTP 校时跳变时扭曲周期。
async fn maybe_reap_pending_udp_sniff(
    state: Arc<AppState>,
    pending_sniff: &PendingSniffMap,
    key_locks: &UdpKeyLocks,
    last_reap: &mut Instant,
    reap_task: &mut Option<tokio::task::JoinHandle<()>>,
) {
    let produces_pending = state.config.quic_sniff_mode == QuicSniffMode::Full;
    let interval = if produces_pending {
        UDP_SNIFF_REAP_INTERVAL
    } else {
        UDP_SNIFF_REAP_IDLE_INTERVAL
    };
    if last_reap.elapsed() < interval {
        return;
    }
    *last_reap = Instant::now();
    if produces_pending {
        // 冲刷会为每条过期流建会话（SOCKS5 建连上限 connect_timeout_secs，默认
        // 20s）。在收包循环里同步 await 会让内核的 UDP 缓冲在几秒内溢出，所有
        // 客户端（包括健康会话）一起丢包。
        //
        // 上一次还没结束就跳过这次：单次冲刷内部按流串行建连，慢是正常的，叠加
        // 更多同类任务只会一起慢。
        //
        // 这个任务**不能**在循环退出时 abort：`get_or_create_udp_session` 里把一个
        // key 标成 Creating 之后，只有它自己会移除该条目并唤醒等待者。abort 掉它，
        // 那个 key 会永久停在 Creating，之后每个报文都卡在 notified().await 上。
        // 关闭时由 runtime.closed 让冲刷在条目之间尽快退出（见
        // reap_pending_udp_sniff）。
        if reap_task.as_ref().is_none_or(|h| h.is_finished()) {
            *reap_task = Some(tokio::spawn(reap_pending_udp_sniff(
                state.clone(),
                pending_sniff.clone(),
                key_locks.clone(),
            )));
        }
    }
    reap_idle_udp_key_locks(key_locks);
}

pub async fn run_udp_loop(
    state: Arc<AppState>,
    tproxy_udp: UdpSocket,
    cancel: CancellationToken,
) -> Result<()> {
    let tproxy_udp = TProxyUdpSocket::new(tproxy_udp);
    let mut buf = new_udp_buf();

    // UDP 包并发上限：每包 spawn 一个 task，超限丢弃
    const UDP_PACKET_TASK_LIMIT: usize = 4096;
    // 防 task 风暴
    let packet_sem = Arc::new(tokio::sync::Semaphore::new(UDP_PACKET_TASK_LIMIT));

    // 防同 key 并发
    let key_locks: UdpKeyLocks = Arc::new(DashMap::new());
    // 共享 sniff 状态
    let pending_sniff: PendingSniffMap = Arc::new(PendingSniffTable::new());
    let mut last_pending_reap = Instant::now();
    let mut pending_reap_task: Option<tokio::task::JoinHandle<()>> = None;

    loop {
        reset_udp_buf(&mut buf);
        let packet = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                info!("UDP tproxy loop shutting down");
                break;
            }
            res = tproxy_udp.recv_packet(&mut buf) => {
                match res {
                    Ok(packet) => packet,
                    Err(e) => {
                        warn!(error = format!("{:#}", e), "failed to receive TPROXY UDP packet");
                        continue;
                    }
                }
            }
        };

        maybe_reap_pending_udp_sniff(
            state.clone(),
            &pending_sniff,
            &key_locks,
            &mut last_pending_reap,
            &mut pending_reap_task,
        )
        .await;

        if packet.len == 0 {
            continue;
        }

        // 零拷贝：从 BytesMut 切出已填充的前 n 字节，冻结为不可变的 Bytes。
        // 底层数据不复制，仅做引用计数拆分；split 后 buf 指向剩余尾部。
        let payload = buf.split_to(packet.len).freeze();
        let spec = UdpSessionSpec::for_tproxy(packet.client_addr, packet.orig_dst);

        spawn_udp_packet_handler(
            state.clone(),
            packet_sem.clone(),
            key_locks.clone(),
            pending_sniff.clone(),
            spec,
            payload,
        )
        .await;
    }

    Ok(())
}

/// `recv_from` 返回的错误是否属于「单个报文/瞬态错误」，可以立刻重试。
///
/// 端口转发监听一旦退出就不会自己回来，因此不能用 `?` 把整条监听打死。
/// 瞬态错误立刻重试；资源耗尽或致命错误（`ENOBUFS`/`ENOMEM`/`EBADF` 等）
/// 短暂退避，避免持续错误把一个核打满并刷爆日志。
fn udp_recv_retry_immediately(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(
            libc::EINTR
                | libc::EMSGSIZE
                | libc::ECONNRESET
                | libc::ECONNREFUSED
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::EHOSTDOWN
                | libc::ENETDOWN
                | libc::EPROTO
        )
    )
}

pub async fn run_udp_port_forward(
    listen_sock: Arc<UdpSocket>,
    listen_addr: SocketAddr,
    remote: SocketAddr,
    state: Arc<AppState>,
    cancel: CancellationToken,
) -> Result<()> {
    info!(
        "port-forward UDP: listening on {}, forwarding to {} via SOCKS5",
        listen_addr, remote
    );

    let mut buf = new_udp_buf();
    const UDP_PACKET_TASK_LIMIT: usize = 4096;
    let packet_sem = Arc::new(tokio::sync::Semaphore::new(UDP_PACKET_TASK_LIMIT));
    let key_locks: UdpKeyLocks = Arc::new(DashMap::new());
    let pending_sniff: PendingSniffMap = Arc::new(PendingSniffTable::new());
    let mut last_pending_reap = Instant::now();
    let mut pending_reap_task: Option<tokio::task::JoinHandle<()>> = None;

    loop {
        reset_udp_buf(&mut buf);
        let (n, client_addr) = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                info!(
                    listen_addr = %listen_addr,
                    remote = %remote,
                    "port-forward UDP shutting down"
                );
                break;
            }
            res = listen_sock.recv_from(&mut buf) => {
                match res {
                    Ok(v) => v,
                    Err(e) => {
                        if udp_recv_retry_immediately(&e) {
                            warn!(
                                listen_addr = %listen_addr,
                                remote = %remote,
                                error = format!("{:#}", e),
                                "port-forward UDP recv_from failed, retrying"
                            );
                        } else {
                            warn!(
                                listen_addr = %listen_addr,
                                remote = %remote,
                                error = format!("{:#}", e),
                                "port-forward UDP recv_from failed, backing off"
                            );
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => {
                                    info!(
                                        listen_addr = %listen_addr,
                                        remote = %remote,
                                        "port-forward UDP shutting down"
                                    );
                                    break;
                                }
                                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                            }
                        }
                        continue;
                    }
                }
            }
        };

        maybe_reap_pending_udp_sniff(
            state.clone(),
            &pending_sniff,
            &key_locks,
            &mut last_pending_reap,
            &mut pending_reap_task,
        )
        .await;

        if n == 0 {
            continue;
        }

        let payload = buf.split_to(n).freeze();
        let spec =
            UdpSessionSpec::for_port_forward(listen_addr, client_addr, remote, listen_sock.clone());

        spawn_udp_packet_handler(
            state.clone(),
            packet_sem.clone(),
            key_locks.clone(),
            pending_sniff.clone(),
            spec,
            payload,
        )
        .await;
    }

    Ok(())
}

/// 等同一个 key 的串行锁的上限。持锁方最长会做一次 SOCKS5 建连
/// （`connect_timeout_secs`，默认 20s），排队者不该陪着占并发许可。
const UDP_KEY_LOCK_WAIT: Duration = Duration::from_secs(1);

// 将单个 UDP 包丢进后台 task 处理。
// 流程：先抢全局并发许可 → 再拿该 key 的串行锁 → 最后 spawn。
// 如果 Semaphore 已满，直接丢弃报文并打 debug 日志。
async fn spawn_udp_packet_handler(
    state: Arc<AppState>,
    packet_sem: Arc<tokio::sync::Semaphore>,
    key_locks: UdpKeyLocks,
    pending_sniff: PendingSniffMap,
    spec: UdpSessionSpec,
    payload: Bytes,
) {
    // 1. 抢当前 UDP loop 的并发许可。失败说明该 loop 已有 4096 个 task 在跑，直接丢包。
    let Ok(permit) = packet_sem.try_acquire_owned() else {
        debug!(
            kind = ?spec.key.kind,
            client = %spec.key.client_addr,
            target = %spec.key.target_addr,
            "UDP packet worker overloaded, dropping packet"
        );
        return;
    };

    // 2. 获取该 key 的串行锁。没有就新建，有就复用。
    let key_lock = get_udp_key_lock(&key_locks, spec.key);

    // 3.  spawn 后台 task。_permit 和 _key_guard 随 task 结束自动释放。
    // 直接使用 payload，无需拷贝；内部函数如果期望 &[u8]，传 &payload
    tokio::spawn(async move {
        let _permit = permit;
        // 持锁方可能正在建会话（SOCKS5 建连最长 connect_timeout_secs），排队等锁的
        // 任务却各自占着一个并发许可；等太久不如直接丢包，把许可立刻还给别的 key。
        // 承诺只有两条：单个等待者最多等 1s；并发建连数被 UDP_MAX_SESSIONS 限住。
        // 持锁方在建连期间仍占着一个许可，持续高负载下报文许可仍可能被占满，那时
        // 新报文按 spawn_udp_packet_handler 的既有逻辑丢弃（debug 日志）。
        let _key_guard = match tokio::time::timeout(UDP_KEY_LOCK_WAIT, key_lock.lock()).await {
            Ok(guard) => guard,
            Err(_) => {
                debug!(
                    kind = ?spec.key.kind,
                    client = %spec.key.client_addr,
                    target = %spec.key.target_addr,
                    "UDP key lock wait timed out, dropping packet"
                );
                return;
            }
        };
        handle_udp_client_payload(state, pending_sniff, spec, &payload).await;
    });
}

/// 创建空闲超时 deadline。
/// idle_timeout_secs == 0 时返回远未来 deadline；调用方必须通过 select! guard 禁用该分支。
fn make_idle_deadline(idle_timeout_secs: u64) -> tokio::time::Sleep {
    if idle_timeout_secs > 0 {
        tokio::time::sleep(Duration::from_secs(idle_timeout_secs))
    } else {
        tokio::time::sleep(Duration::from_secs(30 * 365 * 24 * 3600))
    }
}

/// 重置空闲超时 deadline。idle_timeout_secs == 0 时不做任何操作。
/// 使用 checked_add 防止超大配置值导致 Instant 溢出。
fn reset_idle_deadline(deadline: std::pin::Pin<&mut tokio::time::Sleep>, idle_timeout_secs: u64) {
    if idle_timeout_secs > 0 {
        let now = tokio::time::Instant::now();
        let next = now
            .checked_add(Duration::from_secs(idle_timeout_secs))
            .unwrap_or(now + Duration::from_secs(30 * 365 * 24 * 3600));
        deadline.reset(next);
    }
}

fn connected_udp_recv_result(
    r: std::io::Result<usize>,
    direction: &'static str,
    key: UdpSessionKey,
    relay_addr: Option<SocketAddr>,
) -> Result<Option<usize>> {
    match r {
        Ok(0) => Ok(None),
        Ok(n) => Ok(Some(n)),
        Err(e) if is_io_emsgsize(&e) => {
            warn!(
                direction = %direction,
                kind = ?key.kind,
                client = %key.client_addr,
                target = %key.target_addr,
                relay = ?relay_addr,
                error = format!("{:#}", e),
                "UDP recv got EMSGSIZE, ignored"
            );

            Ok(None)
        }
        Err(e) => Err(e).with_context(|| format!("{direction} UDP recv failed")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use session::UdpSessionKind;

    /// 目标分类决定要不要施加"上游必须有 IPv6 出口"的约束。四个组合里只有
    /// "无域名 + IPv6 地址"才该受约束：拿到域名的会话由上游自己解析，把它也
    /// 拦下来会误拒本来能工作的连接。
    #[test]
    fn udp_target_is_ipv6_literal_only_without_domain() {
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();

        assert!(udp_target_is_ipv6_literal(None, v6));
        assert!(!udp_target_is_ipv6_literal(Some("example.com"), v6));
        assert!(!udp_target_is_ipv6_literal(None, v4));
        assert!(!udp_target_is_ipv6_literal(Some("example.com"), v4));
    }

    /// 会话数到上限后只拒绝新 key：既有的 Ready/Creating 条目不受影响，
    /// 空出的位置由空闲 GC 释放。
    #[tokio::test]
    async fn session_limit_rejects_new_keys() {
        let state = Arc::new(crate::state::AppState::for_test(
            r#"
listen = "127.0.0.1:10810"

[[upstream]]
id = "test"
addr = "127.0.0.1:1080"
"#,
        ));
        let runtime = Arc::new(UdpRuntime::new(Duration::from_secs(120)));

        {
            let mut sessions = runtime.sessions.lock().await;
            for i in 0..UDP_MAX_SESSIONS {
                let key = UdpSessionKey {
                    kind: UdpSessionKind::Tproxy,
                    client_addr: SocketAddr::from((
                        [10, 0, (i / 256) as u8, (i % 256) as u8],
                        1000,
                    )),
                    target_addr: "10.9.9.9:53".parse().unwrap(),
                };
                sessions.insert(
                    key,
                    UdpSessionEntry::Creating(Arc::new(tokio::sync::Notify::new())),
                );
            }
        }
        assert_eq!(runtime.sessions.lock().await.len(), UDP_MAX_SESSIONS);

        let spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:2000".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
        );
        let err = match runtime.get_or_create_udp_session(state, spec).await {
            Ok(_) => panic!("expected session limit error"),
            Err(e) => e.to_string(),
        };

        assert!(err.contains("UDP session limit reached"), "{err}");
        // 被拒绝的 key 没有留在表里
        assert_eq!(runtime.sessions.lock().await.len(), UDP_MAX_SESSIONS);
    }

    /// 验证 `get_or_create_udp_session` 命中 `Creating` 时先挂起等待，
    /// 随后创建方写入 `Ready` 并 `notify_waiters()` 后真正触发等待者的 Waker 并拿到会话
    /// （覆盖"首次轮询挂起后唤醒"路径）。
    #[tokio::test]
    async fn creating_waiter_receives_ready_session_after_notify_waiters() {
        struct CountingWaker(std::sync::atomic::AtomicUsize);
        impl std::task::Wake for CountingWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let state = Arc::new(crate::state::AppState::for_test(
            r#"
listen = "127.0.0.1:10810"

[[upstream]]
id = "test"
addr = "127.0.0.1:1080"
"#,
        ));
        let dummy_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:3000".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
        );
        let runtime = Arc::new(UdpRuntime::new(Duration::from_secs(120)));
        let creating_notify = Arc::new(tokio::sync::Notify::new());
        let ready = Arc::new(UdpSession {
            session_id: 42,
            spec: spec.clone(),
            outbound: UdpOutbound::Direct {
                socket: Arc::clone(&dummy_sock),
            },
            last_seen_secs: AtomicU64::new(now_secs()),
            cancel: CancellationToken::new(),
            recv_task: Mutex::new(None),
        });

        {
            let mut sessions = runtime.sessions.lock().await;
            sessions.insert(
                spec.key,
                UdpSessionEntry::Creating(Arc::clone(&creating_notify)),
            );
        }

        // 用带计数的 Waker 手动 poll 一次 future，确认其已进入 Creating 分支并挂起
        let fut = runtime.get_or_create_udp_session(state, spec.clone());
        tokio::pin!(fut);
        let counter = Arc::new(CountingWaker(std::sync::atomic::AtomicUsize::new(0)));
        let waker = std::task::Waker::from(Arc::clone(&counter));
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(
            std::future::Future::poll(fut.as_mut(), &mut cx).is_pending(),
            "命中 Creating 时 future 必须先处于 Pending"
        );
        assert_eq!(counter.0.load(Ordering::SeqCst), 0);

        {
            let mut sessions = runtime.sessions.lock().await;
            sessions.insert(spec.key, UdpSessionEntry::Ready(Arc::clone(&ready)));
            creating_notify.notify_waiters();
        }

        // 广播后、再次 poll 前，等待者的 Waker 必须已被调用（证明生产任务会被调度唤醒）
        assert!(
            counter.0.load(Ordering::SeqCst) >= 1,
            "notify_waiters() 必须唤醒已挂起的等待者"
        );

        let got = tokio::time::timeout(Duration::from_secs(2), fut)
            .await
            .expect("等待 Creating 的 future 应被及时唤醒")
            .expect("应拿到已就绪的会话");
        assert_eq!(got.session_id, 42);
    }

    #[test]
    fn same_key_returns_same_lock() {
        let key_locks: UdpKeyLocks = Arc::new(DashMap::new());
        let key = UdpSessionKey {
            kind: UdpSessionKind::Tproxy,
            client_addr: "127.0.0.1:1000".parse().unwrap(),
            target_addr: "10.0.0.1:53".parse().unwrap(),
        };

        let l1 = get_udp_key_lock(&key_locks, key);
        let l2 = get_udp_key_lock(&key_locks, key);

        assert!(Arc::ptr_eq(&l1, &l2));
    }

    #[test]
    fn different_keys_return_different_locks() {
        let key_locks: UdpKeyLocks = Arc::new(DashMap::new());
        let key_a = UdpSessionKey {
            kind: UdpSessionKind::Tproxy,
            client_addr: "127.0.0.1:1000".parse().unwrap(),
            target_addr: "10.0.0.1:53".parse().unwrap(),
        };
        let key_b = UdpSessionKey {
            kind: UdpSessionKind::Tproxy,
            client_addr: "127.0.0.1:2000".parse().unwrap(),
            target_addr: "10.0.0.1:53".parse().unwrap(),
        };

        let l1 = get_udp_key_lock(&key_locks, key_a);
        let l2 = get_udp_key_lock(&key_locks, key_b);

        assert!(!Arc::ptr_eq(&l1, &l2));
    }

    #[test]
    fn reap_keeps_referenced_lock() {
        let key_locks: UdpKeyLocks = Arc::new(DashMap::new());
        let key = UdpSessionKey {
            kind: UdpSessionKind::Tproxy,
            client_addr: "127.0.0.1:1000".parse().unwrap(),
            target_addr: "10.0.0.1:53".parse().unwrap(),
        };

        let lock = get_udp_key_lock(&key_locks, key);
        reap_idle_udp_key_locks(&key_locks);

        // 外部仍持有 lock 的 Arc，strong_count > 1，不应被 reap
        assert!(key_locks.contains_key(&key));
        assert!(Arc::ptr_eq(&lock, &get_udp_key_lock(&key_locks, key)));
    }

    #[test]
    fn reap_removes_idle_lock() {
        let key_locks: UdpKeyLocks = Arc::new(DashMap::new());
        let key = UdpSessionKey {
            kind: UdpSessionKind::Tproxy,
            client_addr: "127.0.0.1:1000".parse().unwrap(),
            target_addr: "10.0.0.1:53".parse().unwrap(),
        };

        // 创建 lock 后立刻 drop，只剩 map 自身持有
        drop(get_udp_key_lock(&key_locks, key));
        assert!(key_locks.contains_key(&key));

        reap_idle_udp_key_locks(&key_locks);

        // strong_count == 1 的空闲 lock 应被清除
        assert!(!key_locks.contains_key(&key));
    }

    #[test]
    fn udp_recv_error_is_classified_transient_or_persistent() {
        let io = |code| std::io::Error::from_raw_os_error(code);

        for code in [
            libc::EINTR,
            libc::EMSGSIZE,
            libc::ECONNRESET,
            libc::ECONNREFUSED,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::EHOSTDOWN,
            libc::ENETDOWN,
            libc::EPROTO,
        ] {
            assert!(
                udp_recv_retry_immediately(&io(code)),
                "errno {code} should retry immediately"
            );
        }

        for code in [libc::ENOBUFS, libc::ENOMEM, libc::EBADF, libc::EINVAL] {
            assert!(
                !udp_recv_retry_immediately(&io(code)),
                "errno {code} should back off"
            );
        }
    }

    /// 假 SOCKS5 UDP ASSOCIATE 服务端：完成无认证握手，收到 UDP ASSOCIATE 后
    /// 返回指定状态码；成功时回 `0.0.0.0:<relay_port>` 并保持控制连接存活。
    async fn spawn_fake_socks5_udp_server(reply_code: u8) -> (SocketAddr, SocketAddr) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let _keep_relay = relay_sock;
            while let Ok((mut sock, _)) = listener.accept().await {
                let port = relay_addr.port();
                tokio::spawn(async move {
                    let mut head = [0u8; 2];
                    if sock.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; head[1] as usize];
                    if sock.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if sock.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    // VER CMD RSV ATYP(0x01) ADDR(4) PORT(2)
                    let mut req = [0u8; 10];
                    if sock.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let p = port.to_be_bytes();
                    let resp = [0x05, reply_code, 0x00, 0x01, 0, 0, 0, 0, p[0], p[1]];
                    let _ = sock.write_all(&resp).await;
                    if reply_code == 0x00 {
                        // 按 RFC 1928 保持控制连接打开，直到客户端关闭
                        let mut hold = [0u8; 1];
                        let _ = sock.read(&mut hold).await;
                    }
                });
            }
        });

        (proxy_addr, relay_addr)
    }

    #[tokio::test]
    async fn connect_socks5_udp_fails_over_and_penalizes_dead_upstream() {
        let (bad_proxy, _) = spawn_fake_socks5_udp_server(0x01).await;
        let (good_proxy, good_relay) = spawn_fake_socks5_udp_server(0x00).await;

        let config = format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0

[upstream_group_strategy]
default = "rr"

[[upstream]]
id = "bad"
addr = "{bad_proxy}"

[[upstream]]
id = "good"
addr = "{good_proxy}"
"#
        );
        let state = AppState::for_test(&config);
        let spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:4000".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
        );

        let assoc = connect_socks5_udp(&state, &spec)
            .await
            .expect("主上游失败后应自动切换到同组健康上游");
        assert_eq!(assoc.relay_addr, good_relay);
        assert!(
            state.upstreams.find_by_id("bad").unwrap().is_penalized(),
            "UDP ASSOCIATE 失败的上游应被打入冷却"
        );
        assert!(
            !state.upstreams.find_by_id("good").unwrap().is_penalized(),
            "健康上游不应被冷却"
        );
    }

    #[tokio::test]
    async fn connect_socks5_udp_falls_back_to_default_group() {
        let (bad_special, _) = spawn_fake_socks5_udp_server(0x07).await;
        let (good_default, good_relay) = spawn_fake_socks5_udp_server(0x00).await;

        let toml_str = format!(
            r#"
listen = "127.0.0.1:10810"
fwmark = 0

[client_routes]
"127.0.0.1" = "special"

[[upstream]]
id = "special_bad"
addr = "{bad_special}"
groups = ["special"]

[[upstream]]
id = "default_good"
addr = "{good_default}"
groups = ["default"]
"#
        );
        let cfg: crate::cli::Config = toml::from_str(&toml_str).unwrap();
        let state = AppState::build(cfg, String::new()).await.unwrap();
        let special_up = state.upstreams.find_by_id("special_bad").unwrap();
        special_up.update_uplink_score(Some(900));
        let score_before = special_up.score();
        let spec = UdpSessionSpec::for_tproxy(
            "127.0.0.1:4001".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
        );

        let assoc = connect_socks5_udp(&state, &spec)
            .await
            .expect("指定分组不支持 UDP 时应回退到 default 分组");
        assert_eq!(assoc.relay_addr, good_relay);
        // 0x07（Command not supported）只代表该上游不支持 UDP，不得拖低共享评分或触发冷却
        assert!(
            !special_up.is_penalized(),
            "0x07 不应把可正常提供 TCP 的上游打入共享冷却"
        );
        assert_eq!(special_up.score(), score_before);
    }
}
