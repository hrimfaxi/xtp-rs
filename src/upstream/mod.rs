mod probe;
mod score;
mod select;
#[cfg(test)]
mod tests;

pub use probe::{run_health_check_task, run_upstream_stats_listener};
pub use score::{run_relative_score_task, run_score_printer};
pub use select::{DEFAULT_STRATEGY_KEY, UpstreamSet, UpstreamStrategy};

use portable_atomic::AtomicU64;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::util::{get_tcp_info_ext_raw, mono_ms, now_secs};
use score::{blend_rate_mibs, byte_weighted_mib_per_sec, calc_throughput_score};

/// 新 upstream 和惩罚后的 upstream 使用的基础分数。
/// 用于避免历史高分在异常或连接卡住后长期保留。
const DEFAULT_SCORE: u32 = 75;

/// QUIC 探针分数过期阈值默认值（秒）。实际值由配置决定，通过 UpstreamSet 统一设置。
const DEFAULT_QUIC_STALE_SECS: u64 = 180;

/// 最低分数，避免分数归零导致 upstream 被"饿死"无法被选中更新。
const MINIMAL_SCORE: u32 = 10;

/// 按"安静了多久"线性衰减分数：`elapsed >= stale_secs` 落到底分 `MINIMAL_SCORE`，
/// 其余按剩余时间比例。只减不增（末尾 `min(score)`），不会把已低于底分的值抬上去。
fn decay_score(score: u32, elapsed_secs: u64, stale_secs: u64) -> u32 {
    if elapsed_secs >= stale_secs {
        return score.min(MINIMAL_SCORE);
    }
    let factor = (stale_secs - elapsed_secs) as f64 / stale_secs as f64;
    ((score as f64 * factor) as u32).clamp(score.min(MINIMAL_SCORE), score)
}

/// 只有探针分、没有吞吐样本时的分数上限（组内没有任何实测样本时的默认值）。
/// 探针只测 RTT/丢包/MTU，与吞吐相关性弱；不设上限会让一条从未跑过数据的
/// 链路凭探针分拿到最高权重，把新连接全部吸走，而它自己永远拿不到吞吐样本。
const UNMEASURED_SCORE_CAP: u32 = 500;

/// 无吞吐证据链路的上限下限。组内唯一的实测链路本身很差时（比如只有 18 分），
/// 按 1/3 算出来的上限会把其他链路压得没有流量、也就永远测不出来，
/// 因此不低于这个值，保证探索空间。
const MIN_UNMEASURED_SCORE_CAP: u32 = 100;

// 不变式：(false, false) 分支返回 DEFAULT_SCORE，而 (false, true) 至少是
// MIN_UNMEASURED_SCORE_CAP。若前者反超后者，"既没吞吐又没探针"的链路会排在
// "只有探针、但被 cap 限幅"的链路前面，语义就倒挂了。
const _: () = assert!(DEFAULT_SCORE < MIN_UNMEASURED_SCORE_CAP);

/// 计入"活跃连接"的最小本窗口下行增量。空闲 keep-alive 和偶发心跳不计入速率
/// 分母 —— 否则挂着一堆长连接的链路会被稀释得看不出真实带宽。
const ACTIVE_CONN_MIN_BYTES: u64 = 1024 * 4;

/// MiB/s → Mbps 的换算系数（1 MiB/s = 8.388608 Mbps，十进制 Mbps）。
const MIB_TO_MBPS: f64 = 8.0 * 1024.0 * 1024.0 / 1_000_000.0;

/// FdSample 计数基线的"尚未建立基线"哨兵值。
/// 不能用 0：新连接第一次采样时可能还没收到/发出任何字节（握手/TTFB 阶段），
/// 若把 0 既当"未初始化"又当合法基线，下个窗口的突发会被永久跳过。
const UNINIT_BYTES: u64 = u64::MAX;

/// pick 时对未初始化（无任何测量样本）upstream 的探索概率。
/// 保证新链路能分到流量产生吞吐/探针样本，打破"无样本→无分数→无流量"的饥饿循环。
const PICK_EXPLORE_RATIO: f32 = 0.05;

/// penalize() 之后把链路从候选池里压下去的时间（毫秒）。
///
/// 依赖分数的策略本来就会因为分数被打回 DEFAULT_SCORE 而少选它，但 random / rr /
/// lru / least_conn 完全不看分数，必须有一个独立的"刚失败过"标记才能体现 penalize。
/// 只要有别的候选存在就不选它；冷却结束自动回池，避免一次瞬时失败把好链路永久踢掉。
///
/// 计时基准是 `mono_ms()` 而不是墙钟：系统校时前拨会让刚失败的上游提前回池，
/// 回拨则会无限延长避让，而这条规则对所有六种策略都生效。
const PENALIZE_COOLDOWN_MS: u64 = 60_000;

/// 每累计这么多次连接断开，就回收一次 registry 里失效的条目。
///
/// 采样任务每 2 秒清理一次，两次采样之间可能有大量短连接来去；按"断开次数"
/// 而不是"registry 长度"触发，是为了让清理成本摊薄——按长度触发的话，活跃长连接
/// 数一旦超过阈值，每次建连都要做一次 O(N) 扫描却一条都回收不掉。
const REGISTRY_PRUNE_EVERY: u32 = 256;

/// 单个被追踪连接的采样基线：记录上次读到的累计下行字节。
/// 放在 registry 里以 Arc 共享，采样快照可以在锁外无锁回写，不必再抢 registry 的锁。
#[derive(Debug)]
struct FdSample {
    /// 采样专用 fd：`track()` 用 `F_DUPFD_CLOEXEC` 复制一份，原连接关闭后该
    /// 编号不会被新连接复用；`ConnToken` drop 时置 None 立即关闭。
    /// 采样时锁住再读，避免与 token drop 的关闭竞态。
    fd: std::sync::Mutex<Option<OwnedFd>>,
    last_recv: AtomicU64,
    /// 上次读到的累计已发送（已被对端 ACK）字节。只用来判断"有没有请求发出去"，
    /// 不参与速率计算：这个 socket 的上行是 loopback，量不出远端上行带宽。
    last_acked: AtomicU64,
}

impl FdSample {
    fn close_fd(&self) {
        let mut guard = self.fd.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
}

/// 一条被追踪连接的凭据。持有期间该 upstream 的活跃连接数计入这一条，
/// drop 时自动减一，并按累计断开次数顺带清理 registry。
pub struct ConnToken {
    up: Arc<Upstream>,
    /// 保住 registry 中对应 `Weak` 的存活期，采样任务据此判断连接是否还在。
    _alive: Arc<()>,
    /// 采样 fd 的所有者：drop 时关闭 dup fd，避免连接结束后采样 fd 残留。
    sample: Arc<FdSample>,
}

impl Drop for ConnToken {
    fn drop(&mut self) {
        // 原连接即将/已经关闭：立刻释放 dup fd，且锁住采样互斥体保证
        // 正在进行的 getsockopt 完成后再关，不会读到被复用的 fd。
        self.sample.close_fd();
        self.up.active_conns.fetch_sub(1, Ordering::Relaxed);
        let dead = self.up.dead_since_prune.fetch_add(1, Ordering::Relaxed) + 1;
        if dead >= REGISTRY_PRUNE_EVERY {
            self.up.dead_since_prune.store(0, Ordering::Relaxed);
            self.up
                .lock_registry()
                .retain(|(weak, _)| weak.strong_count() > 0);
        }
    }
}

#[derive(Debug)]
pub struct Upstream {
    pub id: String,
    /// 展示用别名；只影响日志与分数表，不参与选路和去重。
    pub alias: Option<String>,
    pub addr: SocketAddr,
    pub groups: Vec<String>,
    pub gain: f64,
    /// 该 upstream 所在服务器是否有 IPv6 出口。目标是 IPv6 字面量时，为 `false`
    /// 的链路不会得到拨号机会。配置加载后不再变化，因此无需原子类型。
    pub ipv6_capable: bool,

    registry: std::sync::Mutex<Vec<(Weak<()>, Arc<FdSample>)>>,
    /// 分数/样本写回与惩罚重置的串行锁：只包短临界区（无 IO/syscall）。
    score_lock: std::sync::Mutex<()>,
    /// 惩罚代数：每次 reset_scores 在锁内完成后递增；采样/相对评分快照
    /// 携带旧代数，写回前在锁内比对，不一致即丢弃。
    score_epoch: AtomicU64,

    tcp_score: AtomicU32,
    tcp_score_initialized: AtomicBool,

    last_check_secs: AtomicU64,
    health_failures: AtomicU32, // 连续失败次数

    /// 最近一次被选中的序号（由 UpstreamSet 单调递增分配），0 表示从未被选中。LRU 策略使用。
    last_picked_seq: AtomicU64,
    /// 冷却截止时刻（`mono_ms()` 口径的单调毫秒）：业务建连失败来源。
    penalized_until_ms: AtomicU64,
    /// 健康检查是否判定这条链路死亡。与业务冷却分开记账，且没有 TTL：
    /// 只有健康检查自己探测成功才会清除。用截止时间的话，探测延迟（串行检查
    /// 多条链路时，同一条链路的实际检查周期远大于配置间隔）会在冷却到期与下一次
    /// 检查结果之间留出空窗，把流量重新引到已知不可用的链路上。
    health_dead: AtomicBool,
    /// 当前活跃连接数：track() 时加一，ConnToken drop 时减一。
    active_conns: AtomicUsize,
    /// 自上次 registry 清理以来断开的连接数，见 [`REGISTRY_PRUNE_EVERY`]。
    dead_since_prune: AtomicU32,

    quic_uplink_score: AtomicU32,
    quic_downlink_score: AtomicU32,
    quic_uplink_last_update_secs: AtomicU64,
    quic_downlink_last_update_secs: AtomicU64,
    quic_weight: AtomicU32,     // 0-100，默认 40
    quic_stale_secs: AtomicU64, // 过期阈值（秒），由 UpstreamSet 统一设置
    /// 仅有探针分时的分数上限，由 run_relative_score_task 按组动态写入
    unmeasured_cap: AtomicU32,

    // 实测吞吐速率：两种评分模式都记录，相对模式用于归一化，绝对模式只供分数表展示
    throughput_rate_mibs: AtomicU64, // 最近实测吞吐速率（MiB/s，存 f64 bits，EMA）
    throughput_updated_secs: AtomicU64, // 吞吐速率最后更新时间（秒）
    /// "有请求发出、却一直没有任何字节回来"的起始时刻（秒），0 = 没有这种证据。
    /// 用于区分两种外观相同的状态：链路空闲（没人用）和链路黑洞（用了但远端不通）。
    no_reply_since_secs: AtomicU64,

    // 连续探针质量：仅相对归一化评分（enable_relative_scoring 开启时）使用。
    // 上下行必须分开存：Brutal 拥塞控制会主动制造下行丢包，两向质量能差一个数量级，
    // 合成一个标量会让后到的那份报告覆盖掉另一向。
    //
    // 上报时间也独立于 quic_*_last_update_secs：后者是分数衰减的锚点，penalize()
    // 的 reset_scores 会把它刷成当前时间，用它判断"质量是否新鲜"会把旧质量当成新样本。
    probe_quality_up: AtomicU64,      // 上行探针质量（0~1，存 f64 bits）
    probe_quality_up_secs: AtomicU64, // 上行质量最后上报时间（秒）
    probe_quality_down: AtomicU64,    // 下行探针质量（0~1，存 f64 bits）
    probe_quality_down_secs: AtomicU64, // 下行质量最后上报时间（秒）
}

impl Upstream {
    /// 测试便捷构造：不带 alias。生产路径统一走 [`Upstream::new_with_alias`]。
    #[cfg(test)]
    pub fn new(
        id: impl Into<String>,
        addr: SocketAddr,
        groups: Vec<String>,
        gain: f64,
    ) -> Arc<Self> {
        Self::new_with_alias(id, None, addr, groups, gain, true)
    }

    /// 测试便捷构造：声明该 upstream 没有 IPv6 出口。
    #[cfg(test)]
    pub fn new_ipv4_only(
        id: impl Into<String>,
        addr: SocketAddr,
        groups: Vec<String>,
        gain: f64,
    ) -> Arc<Self> {
        Self::new_with_alias(id, None, addr, groups, gain, false)
    }

    pub fn new_with_alias(
        id: impl Into<String>,
        alias: Option<String>,
        addr: SocketAddr,
        groups: Vec<String>,
        gain: f64,
        ipv6_capable: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            id: id.into(),
            alias,
            registry: std::sync::Mutex::new(Vec::new()),
            score_lock: std::sync::Mutex::new(()),
            score_epoch: AtomicU64::new(0),
            addr,
            groups,
            gain,
            ipv6_capable,
            tcp_score: AtomicU32::new(DEFAULT_SCORE),
            tcp_score_initialized: AtomicBool::new(false),
            quic_uplink_score: AtomicU32::new(DEFAULT_SCORE),
            quic_downlink_score: AtomicU32::new(DEFAULT_SCORE),
            quic_uplink_last_update_secs: AtomicU64::new(0),
            quic_downlink_last_update_secs: AtomicU64::new(0),
            last_check_secs: AtomicU64::new(0),
            health_failures: AtomicU32::new(0),
            last_picked_seq: AtomicU64::new(0),
            penalized_until_ms: AtomicU64::new(0),
            health_dead: AtomicBool::new(false),
            active_conns: AtomicUsize::new(0),
            dead_since_prune: AtomicU32::new(0),
            quic_weight: AtomicU32::new(40),
            quic_stale_secs: AtomicU64::new(DEFAULT_QUIC_STALE_SECS),
            unmeasured_cap: AtomicU32::new(UNMEASURED_SCORE_CAP),
            throughput_rate_mibs: AtomicU64::new(0),
            throughput_updated_secs: AtomicU64::new(0),
            no_reply_since_secs: AtomicU64::new(0),
            probe_quality_up: AtomicU64::new(0),
            probe_quality_up_secs: AtomicU64::new(0),
            probe_quality_down: AtomicU64::new(0),
            probe_quality_down_secs: AtomicU64::new(0),
        })
    }

    /// 展示用别名；未配置时为 `-`，与分数表的占位口径一致。
    pub fn alias_label(&self) -> &str {
        self.alias.as_deref().unwrap_or("-")
    }

    pub fn set_quic_weight(&self, w: u32) {
        self.quic_weight.store(w.clamp(0, 100), Ordering::Relaxed);
    }

    pub fn set_quic_stale_secs(&self, secs: u64) {
        self.quic_stale_secs.store(secs.max(1), Ordering::Relaxed);
    }

    /// QUIC 探针分数的过期阈值（秒）
    pub fn quic_stale_secs(&self) -> u64 {
        self.quic_stale_secs.load(Ordering::Relaxed)
    }

    fn lock_registry(&self) -> std::sync::MutexGuard<'_, Vec<(Weak<()>, Arc<FdSample>)>> {
        self.registry.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_score(&self) -> std::sync::MutexGuard<'_, ()> {
        self.score_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 登记一条连接：active_conns 加一，并把 fd 交给采样任务。
    /// 返回的 token 必须持有到连接结束，drop 时自动减一。
    #[must_use = "丢弃 token 会立刻把连接记为已结束，least_conn 会低估负载"]
    pub fn track(self: &Arc<Self>, fd: std::os::fd::RawFd) -> ConnToken {
        let alive = Arc::new(());
        let weak = Arc::downgrade(&alive);
        // 登记时立刻建立基线，而不是等第一次采样（最长 2s 后）再建立：
        // 短请求的连接往往在被采到之前就把请求发完并收到响应，"发了请求但没回包"
        // 的最典型形态正好落在这一窗口里，等第一次采样才建基线会让它们永远看不到
        // 上行字节，黑洞检测形同虚设。
        // 复制一份专用 fd 并持有到 ConnToken drop：采样快照在 registry 锁外
        // 跑 getsockopt 时，即使原连接已关闭、原 fd 编号被新连接复用，这里读到的
        // 仍是原 socket（不会把别的连接的 TCP_INFO 算到本 upstream 头上）。
        // dup 失败（fd 耗尽）就放弃该连接的采样，不影响连接本身。
        let sample_fd = match unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) } {
            dup if dup >= 0 => Some(unsafe { OwnedFd::from_raw_fd(dup) }),
            _ => None,
        };
        let (base_recv, base_acked) = match sample_fd
            .as_ref()
            .and_then(|f| get_tcp_info_ext_raw(f.as_raw_fd()))
        {
            Some(info) => (info.tcpi_bytes_received, info.tcpi_bytes_acked),
            None => (UNINIT_BYTES, UNINIT_BYTES),
        };
        let sample = Arc::new(FdSample {
            fd: std::sync::Mutex::new(sample_fd),
            last_recv: AtomicU64::new(base_recv),
            last_acked: AtomicU64::new(base_acked),
        });
        self.lock_registry().push((weak, Arc::clone(&sample)));
        self.active_conns.fetch_add(1, Ordering::Relaxed);
        ConnToken {
            up: Arc::clone(self),
            _alive: alive,
            sample,
        }
    }

    /// 跑一个采样窗口：刷新每个被追踪连接的 TCP_INFO 增量，维护"发了没回"判据，
    /// 更新实测速率与 TCP 分数。
    ///
    /// 独立成同步方法，一是让 2s 的定时循环只剩调度，二是这条路径（登记连接 →
    /// 发出请求 → 迟迟没有回包 → 跑一轮窗口）能直接被单测覆盖。
    fn sample_window(self: &Arc<Self>, relative_mode: bool) {
        // 采样开始时的惩罚代数：若窗口期间发生 punish/reset_scores，
        // 本次基于旧样本的速率/分数写回必须丢弃。
        let score_epoch = self.score_epoch.load(Ordering::Acquire);
        // 1. 锁内：清理失效条目并收集快照
        let entries: Vec<_> = {
            let mut reg = self.lock_registry();
            let mut entries = Vec::with_capacity(reg.len());
            reg.retain(|(weak, sample)| {
                if let Some(token) = weak.upgrade() {
                    entries.push((token, Arc::clone(sample)));
                    true
                } else {
                    false
                }
            });
            entries
        };

        // 2. 锁外：对快照中的 fd 做 getsockopt（best-effort，fd 可能已被复用）。
        //    按 fd 自己算本窗口增量：只有真在传数据的连接才进速率分母。
        //    这样既能排除大量空闲 keep-alive 的稀释，也不会像聚合总量那样
        //    "被选得越多分越高"。
        // 只统计下行字节。上行方向在这个 socket 上是 loopback：tcpi_bytes_acked
        // 反映的是本机 SOCKS5 进程多快把数据抽进自己的发送缓冲（受 shadowquic
        // 的 send-window 支配），与远端上行带宽无关。
        let (sum_d, sum_sq, active, alive, sent_any, recv_any) = {
            let mut sum_d = 0u128;
            let mut sum_sq = 0u128;
            let mut active = 0usize;
            let mut alive = 0usize;
            let mut sent_any = false;
            let mut recv_any = false;
            for (_token, sample) in &entries {
                // 持锁读取采样 fd：token drop 也会拿同一把锁关 fd，
                // 因此这里拿到的 fd 在 getsockopt 完成前不会被关闭/复用。
                let fd_guard = sample.fd.lock().unwrap_or_else(|e| e.into_inner());
                let Some(ref sample_fd) = *fd_guard else {
                    continue;
                };
                let Some(info) = get_tcp_info_ext_raw(sample_fd.as_raw_fd()) else {
                    continue;
                };
                alive += 1;
                let cur = info.tcpi_bytes_received;
                let prev = sample.last_recv.swap(cur, Ordering::Relaxed);
                // 上行只用来判断"本窗口有没有请求发出去"，不参与速率。
                // 阈值取 >0 而不是 ACTIVE_CONN_MIN_BYTES：普通的网页请求每窗口
                // 只有一两 KB，用 4 KiB 当门槛会漏掉最常见的黑洞场景。
                let cur_acked = info.tcpi_bytes_acked;
                let prev_acked = sample.last_acked.swap(cur_acked, Ordering::Relaxed);
                if prev_acked != UNINIT_BYTES && cur_acked > prev_acked {
                    sent_any = true;
                }
                // 首次采样只建立基线，本轮不产生增量
                if prev == UNINIT_BYTES {
                    continue;
                }
                let delta = cur.saturating_sub(prev);
                if delta > 0 {
                    recv_any = true;
                }
                if delta >= ACTIVE_CONN_MIN_BYTES {
                    active += 1;
                    sum_d += delta as u128;
                    sum_sq += (delta as u128) * (delta as u128);
                }
            }
            (sum_d, sum_sq, active, alive, sent_any, recv_any)
        };

        if alive == 0 {
            return;
        }

        let now = now_secs();
        let prev_secs = self.last_check_secs.swap(now, Ordering::Relaxed);
        let delta_secs = now.saturating_sub(prev_secs).max(1);

        // 黑洞判据：有请求发出去、本窗口却一个字节都没回来。
        // 与"链路空闲"的区别在这里——空闲时 sent_any 为假，什么都不会发生。
        //
        // 已知误判：整条链路只有**上行**流量、且服务端一个字节都不回（推流、
        // 单向上报），持续超过 quic_stale_secs 会被当成黑洞衰减；收到任何一个
        // 回包字节即恢复。
        //
        // 不受影响的两类：
        //   - 纯下载：纯 ACK 是头部不带载荷，不计入 tcpi_bytes_acked，
        //     sent_any 恒假；
        //   - 有应用层应答的上传（rclone/HTTP 断点续传的 308、各类 ack）：只要
        //     回来一个字节，recv_any 就为真、标记立刻清除。
        //
        // 连接全部关闭后标记**不清**：那种情况多半是客户端等不到响应放弃了，
        // 清掉会让黑洞链路立刻回到旧高分、再来一轮，反而拖长发现时间。代价是
        // 健康链路遇到一次超长请求后再空闲，也会被衰减，直到下一次有回包。
        if recv_any {
            // 有任何一个字节回来就立刻清掉，恢复正常评分。这里必须用"有没有下行
            // 字节"而不是 active（≥4 KiB）：rclone/HTTP 断点续传这类上传，每个
            // chunk 只回一句 308（几百字节），永远够不到 4 KiB；用 active 判断会
            // 把正常的大文件上传当成黑洞。
            self.no_reply_since_secs.store(0, Ordering::Relaxed);
        } else if sent_any && self.no_reply_since_secs.load(Ordering::Relaxed) == 0 {
            self.no_reply_since_secs.store(now, Ordering::Relaxed);
        }

        // 没有连接在本窗口真正传数据：本轮无样本，保留上一次实测值。
        if active == 0 || sum_d < 1024 * 16 {
            return;
        }

        // 字节加权的下行速率：等价于"每条连接的速率，按它搬了多少字节加权"。
        // 结果接近高流量流的速率，既不被大量小请求拉低，也不随并发数放大。
        let mib_per_sec = byte_weighted_mib_per_sec(sum_d, sum_sq, delta_secs);
        // 绝对模式用的"代表性连接本窗口字节数"，单连接时等于该连接自身总量
        let weighted_bytes = (sum_sq / sum_d).min(u64::MAX as u128) as u64;
        let delta_mib = format!("{:.2}", sum_d as f64 / 1024.0 / 1024.0);
        self.commit_sample_metrics(
            score_epoch,
            relative_mode,
            now,
            delta_secs,
            mib_per_sec,
            weighted_bytes,
            alive,
            active,
            &delta_mib,
        );
    }

    /// 在分数锁内提交本轮采样结果。检查惩罚代数：窗口期间若被 penalize
    /// （reset_scores）过，旧样本不得把默认分/清零的时间戳覆盖回去。
    #[allow(clippy::too_many_arguments)]
    fn commit_sample_metrics(
        &self,
        score_epoch: u64,
        relative_mode: bool,
        now: u64,
        delta_secs: u64,
        mib_per_sec: f64,
        weighted_bytes: u64,
        alive: usize,
        active: usize,
        delta_mib: &str,
    ) {
        let _guard = self.lock_score();
        if self.score_epoch.load(Ordering::Acquire) != score_epoch {
            debug!(
                id = %self.id,
                alias = %self.alias_label(),
                "skip sample writeback: upstream was penalized mid-window"
            );
            return;
        }

        // 实测速率与评分口径无关：两种模式都记录 EMA，供分数表的 rate 列展示。
        let old_rate = load_f64(&self.throughput_rate_mibs);
        let last = self.throughput_updated_secs.load(Ordering::Relaxed);
        let new_rate = blend_rate_mibs(old_rate, last, now, self.quic_stale_secs(), mib_per_sec);
        store_f64(&self.throughput_rate_mibs, new_rate);
        self.throughput_updated_secs.store(now, Ordering::Relaxed);
        let speed_mbps = mib_per_sec * MIB_TO_MBPS;

        if relative_mode {
            // 相对模式：只记录实测速率，不直接写 tcp_score。
            // tcp_score 由 run_relative_score_task 统一做组内归一化后写入。
            debug!(
                id = %self.id,
                alias = %self.alias_label(),
                alive = alive,
                active = active,
                delta_mib = %delta_mib,
                speed_mbps = speed_mbps,
                rate_mbps = new_rate * MIB_TO_MBPS,
                "upstream per-active-conn rate (relative mode)"
            );
        } else if let Some(raw) =
            calc_throughput_score(weighted_bytes, Duration::from_secs(delta_secs))
        {
            let old = self.tcp_score.load(Ordering::Relaxed);
            // 50/50，历史与新数据同等权重
            let blended = (old * 5 + raw * 5) / 10;

            self.tcp_score.store(blended, Ordering::Relaxed);
            self.tcp_score_initialized.store(true, Ordering::Relaxed);
            debug!(
                id = %self.id,
                alias = %self.alias_label(),
                alive = alive,
                active = active,
                delta_mib = %delta_mib,
                speed_mbps = speed_mbps,
                rate_mbps = new_rate * MIB_TO_MBPS,
                score = blended,
                "upstream per-active-conn score"
            );
        }
    }

    pub async fn run_score_task(self: Arc<Self>, relative_mode: bool, cancel: CancellationToken) {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {},
            }
            self.sample_window(relative_mode);
        }
    }

    pub fn score(&self) -> u32 {
        self.score_at(now_secs())
    }

    /// 有效分数 = 原始动态分数 × gain，用于选路权重和 tolerance 比较。
    pub fn effective_score(&self) -> u64 {
        self.effective_score_at(now_secs())
    }

    /// 使用指定时间计算有效分数
    pub fn effective_score_at(&self, now: u64) -> u64 {
        let raw_score = self.score_at(now);
        let eff = raw_score as f64 * self.gain;
        let clamped = eff.clamp(1.0, 10_000_000.0) as u64;
        if eff > 10_000_000.0 {
            debug!(
                id = %self.id,
                alias = %self.alias_label(),
                raw_score,
                gain = self.gain,
                effective_score = clamped,
                "effective score clamped to upper bound"
            );
        }
        clamped
    }

    /// 使用指定时间计算综合分数
    fn score_at(&self, now: u64) -> u32 {
        // 黑洞衰减：有请求发出去、却持续收不到任何字节。这类链路的本地 SOCKS5
        // 握手照样成功（所以 penalize 不会触发），分数会一直停在旧值上继续吃流量。
        // 判据只认"发了没回"，不认"没样本"——后者在轻度使用下同样成立（采样门限是
        // 每 2 秒窗口合计 16 KiB），用它衰减会把健康但空闲的链路饿死。
        let tcp = {
            let raw = self.tcp_score.load(Ordering::Relaxed);
            let since = self.no_reply_since_secs.load(Ordering::Relaxed);
            if since == 0 {
                raw
            } else {
                decay_score(
                    raw,
                    now.saturating_sub(since),
                    self.quic_stale_secs.load(Ordering::Relaxed),
                )
            }
        };
        let quic = self.quic_score_effective_at(now);

        let tcp_valid = self.tcp_score_initialized.load(Ordering::Relaxed);
        // 注意：quic_valid 判定与 quic_score_effective_at 内的 decay 逻辑存在隐含契约——
        // decay 仅在 last_update_secs == 0 时返回 None，stale 仍返回 Some(MINIMAL_SCORE)。
        // 若修改 decay 让超期也返回 None，此处需同步调整。
        let quic_valid = self.quic_uplink_last_update_secs.load(Ordering::Relaxed) > 0
            || self.quic_downlink_last_update_secs.load(Ordering::Relaxed) > 0;
        let qw = self.quic_weight.load(Ordering::Relaxed);
        let tw = 100 - qw;

        match (tcp_valid, quic_valid) {
            (true, true) => (tcp * tw + quic * qw) / 100,
            // 只有探针分：限幅，避免零吞吐证据的链路凭探针分垄断选路。
            // 上限按组动态计算，见 unmeasured_cap_for()。
            (false, true) => quic.min(self.unmeasured_cap.load(Ordering::Relaxed)),
            (true, false) => tcp,
            (false, false) => DEFAULT_SCORE,
        }
    }

    /// 获取 QUIC 有效分数（应用衰减后的值），使用指定时间
    fn quic_score_effective_at(&self, now: u64) -> u32 {
        let stale_secs = self.quic_stale_secs.load(Ordering::Relaxed);
        let decay = |score: u32, last_update_secs: u64| -> Option<u32> {
            if last_update_secs == 0 {
                return None;
            }
            let elapsed = now.saturating_sub(last_update_secs);
            if elapsed >= stale_secs {
                return Some(MINIMAL_SCORE);
            }
            let factor = (stale_secs - elapsed) as f64 / stale_secs as f64;
            let decayed = (score as f64 * factor) as u32;
            Some(decayed.max(MINIMAL_SCORE))
        };

        let uplink = decay(
            self.quic_uplink_score.load(Ordering::Relaxed),
            self.quic_uplink_last_update_secs.load(Ordering::Relaxed),
        );
        let downlink = decay(
            self.quic_downlink_score.load(Ordering::Relaxed),
            self.quic_downlink_last_update_secs.load(Ordering::Relaxed),
        );

        match (uplink, downlink) {
            (Some(u), Some(d)) => (u + d) / 2,
            (Some(u), None) => u,
            (None, Some(d)) => d,
            (None, None) => DEFAULT_SCORE,
        }
    }

    /// 获取 TCP 分数（原始值，未经衰减）
    pub fn tcp_score_raw(&self) -> u32 {
        self.tcp_score.load(Ordering::Relaxed)
    }

    /// 获取上行 QUIC 分数（原始值，未经衰减）
    pub fn quic_uplink_score_raw(&self) -> u32 {
        self.quic_uplink_score.load(Ordering::Relaxed)
    }

    /// 获取下行 QUIC 分数（原始值，未经衰减）
    pub fn quic_downlink_score_raw(&self) -> u32 {
        self.quic_downlink_score.load(Ordering::Relaxed)
    }

    /// 获取上行 QUIC 最后更新时间（秒）
    pub fn quic_uplink_last_update_secs(&self) -> u64 {
        self.quic_uplink_last_update_secs.load(Ordering::Relaxed)
    }

    /// 获取下行 QUIC 最后更新时间（秒）
    pub fn quic_downlink_last_update_secs(&self) -> u64 {
        self.quic_downlink_last_update_secs.load(Ordering::Relaxed)
    }

    /// TCP 分数是否已初始化（有过流量更新）
    pub fn tcp_score_initialized(&self) -> bool {
        self.tcp_score_initialized.load(Ordering::Relaxed)
    }

    /// 更新上行 QUIC 分数（冷却 5 秒）
    pub fn update_uplink_score(&self, raw: Option<u32>) {
        self.update_link_score(
            raw,
            &self.quic_uplink_score,
            &self.quic_uplink_last_update_secs,
        );
    }

    /// 更新下行 QUIC 分数（冷却 5 秒）
    pub fn update_downlink_score(&self, raw: Option<u32>) {
        self.update_link_score(
            raw,
            &self.quic_downlink_score,
            &self.quic_downlink_last_update_secs,
        );
    }

    fn update_link_score(&self, raw: Option<u32>, score: &AtomicU32, last_update: &AtomicU64) {
        let Some(raw) = raw else { return };
        let raw = raw.clamp(0, 1000);
        let _guard = self.lock_score();

        let now = now_secs();
        let last = last_update.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 5 {
            return;
        }

        if last_update
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            let old = score.load(Ordering::Relaxed);
            let blended = (old * 3 + raw * 7) / 10;
            score.store(blended, Ordering::Relaxed);
        }
    }

    /// 记录单方向的探针连续质量（0~1），并刷新该方向的最后更新时间。
    /// 相对评分模式下由 rescore_round 消费，替代绝对分段评分。
    ///
    /// 质量按方向分开存：ShadowQUIC 的 Brutal 拥塞控制会主动制造下行丢包，
    /// 上行可能 0% 丢包而下行 40%，混成一个标量等于让后到的报告吃掉另一向。
    pub fn set_probe_quality(&self, q: f64, link: Option<&str>) {
        let _guard = self.lock_score();
        let now = now_secs();
        match link {
            Some("downlink") => {
                store_f64(&self.probe_quality_down, q);
                self.probe_quality_down_secs.store(now, Ordering::Relaxed);
                self.quic_downlink_last_update_secs
                    .store(now, Ordering::Relaxed);
            }
            _ => {
                store_f64(&self.probe_quality_up, q);
                self.probe_quality_up_secs.store(now, Ordering::Relaxed);
                self.quic_uplink_last_update_secs
                    .store(now, Ordering::Relaxed);
            }
        }
    }

    /// 业务建连失败后的惩罚：分数打回基础分，并进入冷却期。
    pub fn penalize(&self) {
        self.penalize_at(mono_ms());
    }

    /// 同上，但由调用方给出单调毫秒时刻（测试用来精确断言冷却边界）。
    ///
    /// 用 `fetch_max` 而不是 `store`：并发失败时较早的调用可能晚写入，`store` 会把
    /// 较晚失败设下的更长冷却覆盖成更短的，违反"失败只会让链路更久不被选"的直觉。
    fn penalize_at(&self, now_ms: u64) {
        self.reset_scores();
        self.penalized_until_ms
            .fetch_max(now_ms + PENALIZE_COOLDOWN_MS, Ordering::Relaxed);
    }

    /// 健康检查判定死亡：分数打回基础分，并置上"判死"标记。
    ///
    /// 这个标记没有 TTL，只由 [`Self::clear_health_penalty`]（健康检查探测成功）
    /// 清除。组内只剩被判死的链路时，选路会回退到完整候选池，不会整组不可用。
    pub fn penalize_by_health(&self) {
        self.reset_scores();
        self.health_dead.store(true, Ordering::Relaxed);
    }

    fn reset_scores(&self) {
        let _guard = self.lock_score();
        self.tcp_score.store(DEFAULT_SCORE, Ordering::Relaxed);
        self.tcp_score_initialized.store(true, Ordering::Relaxed);
        self.quic_uplink_score
            .store(DEFAULT_SCORE, Ordering::Relaxed);
        self.quic_downlink_score
            .store(DEFAULT_SCORE, Ordering::Relaxed);

        // 相对评分的新鲜度时间戳一并清零：否则惩罚前刚刚记录的速率与探针质量在
        // quic_stale_secs（默认 180 秒）内仍会被 rescore_round 视为新鲜样本，
        // 2 秒后立刻把分数重新拉回高位。
        // 不清 no_reply_since_secs：它是黑洞衰减锚点，收到真实回包字节才会清零，
        // 在此清空反而会削弱对黑洞链路的惩罚。
        self.throughput_updated_secs.store(0, Ordering::Relaxed);
        self.probe_quality_up_secs.store(0, Ordering::Relaxed);
        self.probe_quality_down_secs.store(0, Ordering::Relaxed);

        // 只刷新原本已有过 QUIC 探针的方向：未启用 QUIC 探针时这两个时间戳为 0，
        // 若无条件写成 now 会把 quic_valid 永久置为 true，180 秒后假探针衰减到
        // MINIMAL_SCORE(10) 且永不更新，导致该上游此后最高只剩 60% 分数。
        let now = now_secs();
        let _ = self.quic_uplink_last_update_secs.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |prev| (prev > 0).then_some(now),
        );
        let _ = self.quic_downlink_last_update_secs.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |prev| (prev > 0).then_some(now),
        );

        // 代数递增放最后（仍在锁内）：任何先读了旧代数的 rescore/sample
        // 写回在锁内比对时都会失败而丢弃；读到新代数的快照看到的是已清空状态。
        self.score_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// 链路是否应当避让（忽略分数的策略靠它实现"优先剔除失败链路"）：
    /// 业务建连失败的冷却期内，或健康检查判定死亡。
    ///
    /// `now_ms` 是 [`mono_ms`] 口径的单调毫秒数，不是墙钟秒。
    pub fn is_penalized_at(&self, now_ms: u64) -> bool {
        self.penalized_until_ms.load(Ordering::Relaxed) > now_ms
            || self.health_dead.load(Ordering::Relaxed)
    }

    /// 当前是否应当避让（用单调时钟判定）。
    pub fn is_penalized(&self) -> bool {
        self.is_penalized_at(mono_ms())
    }

    /// 健康检查探测成功：解除判死状态。业务建连失败的冷却不受影响。
    pub fn clear_health_penalty(&self) {
        self.health_dead.store(false, Ordering::Relaxed);
    }

    pub fn last_picked_seq(&self) -> u64 {
        self.last_picked_seq.load(Ordering::Relaxed)
    }

    fn mark_picked(&self, seq: u64) {
        // 并发下"分配序号"和"提交序号"不是原子的：先领到较小序号的任务可能后提交，
        // 用 store 会把刚写进去的更大序号改小，让这条链路显得比实际更久没用。
        // fetch_max 只增不减，保证记录值与真实最近使用顺序一致。
        self.last_picked_seq.fetch_max(seq, Ordering::Relaxed);
    }

    /// 当前活跃连接数。读写都是原子操作，不抢 registry 的锁。
    pub fn active_conns(&self) -> usize {
        self.active_conns.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
impl Upstream {
    /// 测试用：把链路标记为"已有吞吐样本"，让 `pick_score_based` 跳过 5% 未测量
    /// 链路探索，选路结果只取决于分数。只动分数，不引入任何避让状态。
    pub(crate) fn mark_measured_for_test(&self) {
        self.tcp_score.store(DEFAULT_SCORE, Ordering::Relaxed);
        self.tcp_score_initialized.store(true, Ordering::Relaxed);
    }
}

/// 将 f64 以 bits 形式存入 AtomicU64。
fn store_f64(a: &AtomicU64, v: f64) {
    a.store(v.to_bits(), Ordering::Relaxed);
}

/// 从 AtomicU64 读回 f64（以 bits 形式存储）。
fn load_f64(a: &AtomicU64) -> f64 {
    f64::from_bits(a.load(Ordering::Relaxed))
}
