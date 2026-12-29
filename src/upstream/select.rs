use anyhow::{Result, bail};
use portable_atomic::AtomicU64;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use tracing::{debug, info};

use super::{PICK_EXPLORE_RATIO, Upstream};
use crate::util::{mono_ms, now_secs};

/// 组内选路策略。
///
/// 所有策略都跑同一套前置过滤：候选池先剔除"刚被 penalize"的链路（除非池里只剩它们），
/// 差别只在剩下的候选里怎么挑。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamStrategy {
    /// 粘性容忍度 + 平方加权随机 + 未测量链路探索（默认，即历史行为）。
    #[default]
    Weighted,
    /// 组内均匀随机，完全忽略分数。
    Random,
    /// 选最久未被选中过的链路（按 pick 序号，不是时间戳，不受时钟分辨率影响）。
    Lru,
    /// 选当前活跃连接数最少的链路。
    LeastConn,
    /// 组内严格轮询。
    Rr,
    /// 只取有效分最高的链路；同分时随机打破（否则同分链路里只有一条能拿流量）。
    Best,
}

/// 策略表里的保留键：既是内置兜底分组的名字，也是未覆盖分组的默认策略。
pub const DEFAULT_STRATEGY_KEY: &str = "default";

impl UpstreamStrategy {
    /// 是否使用 per-target 的上游缓存（`route_cache_ttl_secs`）。
    ///
    /// 只有依赖分数的策略保留缓存：TTL 内同一目标的新连接复用同一个上游，换来更低
    /// 的重新评估频率（健康命中会跳过分数的重新比较）。这只保证复用同一上游，不保证
    /// 出口 IP、网络路径或 TLS 会话恢复。其余四种策略的存在意义就是均摊 / 轮转 /
    /// 负载比较，缓存会把同一目标的所有连接钉在一条链路上，直接抵消它们，因此不读也不写。
    pub const fn uses_route_cache(self) -> bool {
        matches!(self, Self::Weighted | Self::Best)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Weighted => "weighted",
            Self::Random => "random",
            Self::Lru => "lru",
            Self::LeastConn => "least_conn",
            Self::Rr => "rr",
            Self::Best => "best",
        }
    }
}

impl fmt::Display for UpstreamStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 时间桶，覆盖 [start_secs, start_secs + bucket_secs) 时间段。
/// 时钟回拨时事件会归入当前最新桶，因此该桶的时间范围是统计近似值。
pub(super) struct PickStatsBucket {
    pub(super) start_secs: u64,
    pub(super) counts: Vec<u64>,
}

/// 内部状态，由单个 Mutex 保护。
pub(super) struct PickStatsInner {
    pub(super) buckets: VecDeque<PickStatsBucket>,
    pub(super) totals: Vec<u64>,
}

/// 选中统计：固定时间桶 + upstream 索引计数。
///
/// - 内存：O(桶数 × upstream 数)，与 pick 频率无关
/// - record_by_id()：按 id 查索引后整数加一，常规路径零分配（仅新桶时分配固定大小计数数组）
/// - counts()：O(k)，k = upstream 数
const PICK_STATS_BUCKET_SECS: u64 = 10;

pub(super) struct PickStats {
    window_secs: u64,
    bucket_secs: u64,
    /// upstream id → 索引映射，record_by_id() 使用。
    indexes: HashMap<String, usize>,
    /// index → upstream id，仅日志打印时使用。
    upstream_ids: Vec<String>,
    pub(super) inner: Mutex<PickStatsInner>,
    last_log_secs: AtomicU64,
}

impl PickStats {
    pub(super) fn new(window_secs: u64, upstream_ids: Vec<String>) -> Self {
        let n = upstream_ids.len();
        let indexes = upstream_ids
            .iter()
            .enumerate()
            .map(|(i, id)| (id.clone(), i))
            .collect();
        let bucket_secs = PICK_STATS_BUCKET_SECS.min(window_secs).max(1);
        Self {
            window_secs,
            bucket_secs,
            indexes,
            upstream_ids,
            inner: Mutex::new(PickStatsInner {
                buckets: VecDeque::new(),
                totals: vec![0; n],
            }),
            last_log_secs: AtomicU64::new(0),
        }
    }

    /// 按 upstream id 记录一次选中，返回是否成功（未知 id 返回 false）。
    pub(super) fn record_by_id(&self, upstream_id: &str) -> bool {
        let Some(&idx) = self.indexes.get(upstream_id) else {
            debug_assert!(
                false,
                "picked upstream missing from pick stats index: {upstream_id}"
            );
            return false;
        };
        self.record_at(now_secs(), idx);
        true
    }

    pub(super) fn record_at(&self, now: u64, upstream_index: usize) {
        let bucket_start = now / self.bucket_secs * self.bucket_secs;
        let cutoff = now.saturating_sub(self.window_secs);
        let n = self.upstream_ids.len();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        // 淘汰窗口外的旧桶
        while inner
            .buckets
            .front()
            .is_some_and(|b| b.start_secs.saturating_add(self.bucket_secs) <= cutoff)
        {
            let expired = inner.buckets.pop_front().expect("checked above");
            for (total, &cnt) in inner.totals.iter_mut().zip(&expired.counts) {
                debug_assert!(*total >= cnt, "pick stats total must cover expired bucket");
                *total = total.saturating_sub(cnt);
            }
        }

        // 找到或创建当前桶；时钟回拨时归入最新桶
        let use_existing = inner
            .buckets
            .back()
            .is_some_and(|b| b.start_secs > bucket_start);
        if !use_existing
            && inner
                .buckets
                .back()
                .is_none_or(|b| b.start_secs != bucket_start)
        {
            inner.buckets.push_back(PickStatsBucket {
                start_secs: bucket_start,
                counts: vec![0; n],
            });
        }

        let bucket = inner.buckets.back_mut().expect("just ensured bucket");
        bucket.counts[upstream_index] += 1;
        inner.totals[upstream_index] += 1;
    }

    /// 返回窗口内各 upstream 的选中次数，按次数降序。O(k) 复杂度。
    pub(super) fn counts(&self) -> Vec<(String, u64)> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut counts: Vec<_> = self
            .upstream_ids
            .iter()
            .zip(&inner.totals)
            .filter_map(|(id, &c)| (c > 0).then_some((id.clone(), c)))
            .collect();
        counts.sort_by_key(|b| std::cmp::Reverse(b.1));
        counts
    }

    /// 距上次日志超过 60 秒时打印统计。
    fn maybe_log(&self) {
        let now = now_secs();
        let last = self.last_log_secs.load(Ordering::Relaxed);
        // 时钟回拨时重置节流基准，避免日志被长时间抑制
        if now < last {
            let _ = self.last_log_secs.compare_exchange(
                last,
                now,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            return;
        }
        if now - last < 60 {
            return;
        }
        if self
            .last_log_secs
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let counts = self.counts();
        if counts.is_empty() {
            return;
        }
        let total: u64 = counts.iter().map(|(_, c)| *c).sum();
        let parts: Vec<String> = counts.iter().map(|(id, c)| format!("{id}: {c}")).collect();
        info!(
            window_secs = self.window_secs,
            bucket_secs = self.bucket_secs,
            total_picks = total,
            upstreams = %parts.join(", "),
            "pick stats"
        );
    }
}

pub struct UpstreamSet {
    groups: HashMap<String, Vec<Arc<Upstream>>>,
    all_items: Vec<Arc<Upstream>>,
    pub(super) current: Mutex<HashMap<String, Option<String>>>,
    tolerance: u32,
    pub(super) pick_stats: Option<PickStats>,
    /// 分组 → 策略覆盖。保留键 `default` 兼作全局默认策略。
    group_strategies: HashMap<String, UpstreamStrategy>,
    /// 每个分组的轮询游标（rr 策略）。
    rr_cursor: Mutex<HashMap<String, usize>>,
    /// 全局单调递增的选中序号，lru 策略据此判断"最久未使用"。
    pick_seq: AtomicU64,
}

impl UpstreamSet {
    pub fn new(
        items: Vec<Arc<Upstream>>,
        tolerance: u32,
        quic_weight: u32,
        quic_stale_secs: u64,
        pick_stats_window_secs: u32,
    ) -> Result<Self> {
        if items.is_empty() {
            bail!("UpstreamSet cannot be created with empty items");
        }

        let mut groups: HashMap<String, Vec<Arc<Upstream>>> = HashMap::new();
        for up in &items {
            for group in &up.groups {
                groups
                    .entry(group.clone())
                    .or_default()
                    .push(Arc::clone(up));
            }
        }

        for up in &items {
            up.set_quic_weight(quic_weight);
            up.set_quic_stale_secs(quic_stale_secs);
        }

        let pick_stats = (pick_stats_window_secs > 0).then(|| {
            let ids: Vec<String> = items.iter().map(|u| u.id.clone()).collect();
            PickStats::new(pick_stats_window_secs as u64, ids)
        });

        Ok(Self {
            groups,
            all_items: items,
            current: Mutex::new(HashMap::new()),
            tolerance,
            pick_stats,
            group_strategies: HashMap::new(),
            rr_cursor: Mutex::new(HashMap::new()),
            pick_seq: AtomicU64::new(0),
        })
    }

    /// 配置选路策略表。保留键 `default` 兼作全局默认策略，其余键按分组覆盖。
    pub fn with_group_strategies(
        mut self,
        group_strategies: HashMap<String, UpstreamStrategy>,
    ) -> Self {
        self.group_strategies = group_strategies;
        if !self.group_strategies.is_empty() {
            info!(
                default_strategy = %self.strategy_for(DEFAULT_STRATEGY_KEY),
                group_strategies = ?self.group_strategies,
                "upstream selection strategy configured"
            );
        }
        self
    }

    /// 某个分组实际生效的策略：本组覆盖 → `default` 键 → 内置 `weighted`。
    pub fn strategy_for(&self, group: &str) -> UpstreamStrategy {
        self.group_strategies
            .get(group)
            .or_else(|| self.group_strategies.get(DEFAULT_STRATEGY_KEY))
            .copied()
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub fn pick(&self) -> Option<Arc<Upstream>> {
        self.pick_from_group("default", false)
    }

    /// 组内是否有声明支持 IPv6 的 upstream。
    ///
    /// 组不存在时返回 `true`：那条路径由常规的「组内没有可用链路」分支处理，
    /// 这里不该抢先给出 IPv6 相关的结论。
    pub fn group_has_ipv6_capable(&self, group: &str) -> bool {
        match self.groups.get(group) {
            Some(items) => items.iter().any(|u| u.ipv6_capable),
            None => true,
        }
    }

    /// `target_is_ipv6`：目标是否是不带域名的 IPv6 字面量。为真时只从声明
    /// `ipv6_capable` 的链路里选。
    pub fn pick_from_group(&self, group: &str, target_is_ipv6: bool) -> Option<Arc<Upstream>> {
        let items = self.groups.get(group)?;
        self.pick_in_group(items, group, None, target_is_ipv6)
    }

    pub fn pick_excluding_many_from_group(
        &self,
        group: &str,
        exclude: &HashSet<String>,
        target_is_ipv6: bool,
    ) -> Option<Arc<Upstream>> {
        let items = self.groups.get(group)?;
        let candidates: Vec<_> = items
            .iter()
            .filter(|u| !exclude.contains(&u.id))
            .cloned()
            .collect();
        if candidates.is_empty() {
            return None;
        }
        self.pick_in_group(&candidates, group, None, target_is_ipv6)
    }

    /// 组内选路入口：先按 IPv6 能力与 penalize 冷却过滤候选，再按该分组的策略分派。
    ///
    /// 冷却过滤只做一次、对全部策略生效：依赖分数的策略本来就会因为分数被打回
    /// DEFAULT_SCORE 而少选失败链路，但忽略分数的策略同样需要"刚失败过就先别用"。
    /// 组内只剩被 penalize 的链路时不做过滤，避免整组不可用。
    /// `exclude_ctx` 仅用于 debug 日志区分调用来源。
    fn pick_in_group(
        &self,
        items: &[Arc<Upstream>],
        group: &str,
        exclude_ctx: Option<&str>,
        target_is_ipv6: bool,
    ) -> Option<Arc<Upstream>> {
        if items.is_empty() {
            debug!(
                group = %group,
                exclude_ctx = ?exclude_ctx,
                "pick: no upstream available"
            );
            return None;
        }

        // 目标是 IPv6 字面量时，没有 IPv6 出口的链路直接出局。这一步刻意放在冷却
        // 过滤之前，也不参与"全组都在冷却就用完整池"的兜底：它表达的是物理上到
        // 不了，与"刚失败过先别用"不是一回事。过滤后为空时返回 None，交给调用方
        // 的「组内没有可用链路」分支 —— 整组都没能力的情况由调用方用
        // group_has_ipv6_capable 提前报错，这里只剩"有能力的都被 exclude 排掉了"。
        //
        // 不需要过滤时借用原切片，避免每条连接多一次分配。
        let filtered: Vec<Arc<Upstream>>;
        let pool: &[Arc<Upstream>] = if target_is_ipv6 {
            filtered = items.iter().filter(|u| u.ipv6_capable).cloned().collect();
            if filtered.is_empty() {
                debug!(
                    group = %group,
                    exclude_ctx = ?exclude_ctx,
                    "pick: no remaining upstream declares ipv6_capable"
                );
                return None;
            }
            &filtered
        } else {
            items
        };

        let strategy = self.strategy_for(group);
        // 避让判定走单调时钟，与 penalize() 的计时基准一致
        let now = mono_ms();

        // 每个候选只读一次冷却状态：先数一遍再过滤一遍会让两次读取之间被别的任务
        // 改掉的链路漏进第二次过滤，得到一个空候选池（随后随机取 0 下标会 panic）。
        let mut penalized = 0usize;
        let mut healthy: Vec<Arc<Upstream>> = Vec::with_capacity(pool.len());
        for up in pool {
            if up.is_penalized_at(now) {
                penalized += 1;
            } else {
                healthy.push(Arc::clone(up));
            }
        }

        let chosen = if penalized > 0 && !healthy.is_empty() {
            debug!(
                group = %group,
                exclude_ctx = ?exclude_ctx,
                penalty_skipped = penalized,
                "pick: skip penalized upstreams"
            );
            self.pick_by_strategy(&healthy, group, exclude_ctx, strategy)
        } else {
            // 没有冷却链路，或全组都在冷却：用完整候选池，避免整组不可用
            self.pick_by_strategy(pool, group, exclude_ctx, strategy)
        };

        self.commit_pick(group, &chosen);
        Some(chosen)
    }

    fn pick_by_strategy(
        &self,
        items: &[Arc<Upstream>],
        group: &str,
        exclude_ctx: Option<&str>,
        strategy: UpstreamStrategy,
    ) -> Arc<Upstream> {
        debug_assert!(!items.is_empty());

        if items.len() == 1 {
            let up = &items[0];
            debug!(
                group = %group,
                exclude_ctx = ?exclude_ctx,
                upstream_id = %up.id,
                score = up.score(),
                strategy = %strategy,
                "pick: single upstream"
            );
            return Arc::clone(up);
        }

        match strategy {
            UpstreamStrategy::Weighted => self.pick_score_based(items, group, exclude_ctx, true),
            UpstreamStrategy::Best => self.pick_score_based(items, group, exclude_ctx, false),
            UpstreamStrategy::Random => self.pick_uniform(items, group, exclude_ctx),
            UpstreamStrategy::Lru => self.pick_lru(items, group, exclude_ctx),
            UpstreamStrategy::LeastConn => self.pick_least_conn(items, group, exclude_ctx),
            UpstreamStrategy::Rr => self.pick_round_robin(items, group, exclude_ctx),
        }
    }

    /// 基于有效分数的选择：`weighted_draw = false` 时退化成"只取最高分"。
    /// 两种模式都保留未测量链路探索与 tolerance 粘性。
    fn pick_score_based(
        &self,
        items: &[Arc<Upstream>],
        group: &str,
        exclude_ctx: Option<&str>,
        weighted_draw: bool,
    ) -> Arc<Upstream> {
        // 0. 探索：存在尚无任何测量样本（未初始化）的 upstream 时，以固定概率从中均匀选取。
        //    这一步刻意排在粘性检查之前：粘性会把流量固定在当前链路上，新链路若排在
        //    粘性之后，就永远等不到产生样本的机会。
        //    探针报告与吞吐样本都依赖流量产生，若不探索，新链路会陷入
        //    "无样本→无分数→无流量"的死锁；penalize() 会把失败链路标记为已初始化，
        //    因此探索不会持续浪费流量在坏链路上。
        let uninit: Vec<&Arc<Upstream>> = items
            .iter()
            .filter(|u| !u.tcp_score_initialized())
            .collect();
        if !uninit.is_empty() && fastrand::f32() < PICK_EXPLORE_RATIO {
            let idx = fastrand::usize(..uninit.len());
            let chosen = Arc::clone(uninit[idx]);
            debug!(
                group = %group,
                exclude_ctx = ?exclude_ctx,
                upstream_id = %chosen.id,
                "pick: explore uninitialized upstream"
            );
            return chosen;
        }

        // 1. 分数只读一次，后续最高分、同分集合、粘性比较与抽签全部基于这份快照。
        //    逐处调用 effective_score() 会读到 score_task / penalize 中途改过的值：
        //    先按最大分选中 A，再读一次 A 可能已经掉到地板，而真正的最高分是 B。
        let scores: Vec<u64> = items.iter().map(|u| u.effective_score()).collect();
        let Some(best_idx) = (0..scores.len()).max_by_key(|&i| scores[i]) else {
            return Arc::clone(&items[0]);
        };
        let best_eff = scores[best_idx];
        let best = &items[best_idx];

        // 2. 检查 sticky：仅当 tolerance > 0 时启用。现任链路的分数同样取自快照。
        if self.tolerance > 0 {
            let sticky = {
                let guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
                guard.get(group).and_then(|id| id.as_ref()).and_then(|id| {
                    items
                        .iter()
                        .position(|u| u.id == *id)
                        .map(|i| (i, Arc::clone(&items[i])))
                })
            };

            if let Some((cur_idx, ref cur)) = sticky {
                let cur_eff = scores[cur_idx];
                if best_idx != cur_idx && best_eff > cur_eff + self.tolerance as u64 {
                    debug!(
                        group = %group,
                        exclude_ctx = ?exclude_ctx,
                        from_upstream_id = %cur.id,
                        from_score = cur_eff,
                        to_upstream_id = %best.id,
                        to_score = best_eff,
                        tolerance = self.tolerance,
                        "pick: switch upstream"
                    );
                    // 继续往下走，重新选
                } else {
                    debug!(
                        group = %group,
                        exclude_ctx = ?exclude_ctx,
                        upstream_id = %cur.id,
                        score = cur_eff,
                        best_upstream_id = %best.id,
                        best_score = best_eff,
                        tolerance = self.tolerance,
                        "pick: keep sticky upstream"
                    );
                    return Arc::clone(cur);
                }
            }
        }

        if !weighted_draw {
            // 同分时随机打破。max_by_key 在并列时恒定返回同一个元素，直接用它会在
            // 同分链路之间制造"永远只有它拿流量"；全部分数相同时随机打破等价于组内
            // 均匀随机。快照保证 top 必含 best_idx，不存在空集。
            let top: Vec<usize> = (0..scores.len())
                .filter(|&i| scores[i] == best_eff)
                .collect();
            let chosen_idx = match top.len() {
                1 => top[0],
                n => top[fastrand::usize(..n)],
            };
            let chosen = Arc::clone(&items[chosen_idx]);
            debug!(
                group = %group,
                exclude_ctx = ?exclude_ctx,
                upstream_id = %chosen.id,
                score = best_eff,
                tied = top.len(),
                "pick: best-score pick upstream"
            );
            return chosen;
        }

        // 3. 平方加权随机，沿用同一份快照
        let total_weight = squared_weight_total(&scores);

        if tracing::enabled!(tracing::Level::DEBUG) {
            let candidate_scores: Vec<(&str, u64)> = items
                .iter()
                .zip(scores.iter())
                .map(|(u, s)| (u.id.as_str(), *s))
                .collect();
            debug!(
                group = %group,
                exclude_ctx = ?exclude_ctx,
                upstream_count = items.len(),
                best_upstream_id = %best.id,
                best_score = best_eff,
                total_weight = total_weight,
                candidate_scores = ?candidate_scores,
                "pick: candidate set"
            );
        }

        if total_weight == 0 {
            let idx = fastrand::usize(..items.len());
            let chosen = Arc::clone(&items[idx]);
            debug!(
                group = %group,
                exclude_ctx = ?exclude_ctx,
                upstream_id = %chosen.id,
                score = scores[idx],
                index = idx,
                "pick: random pick upstream"
            );
            return chosen;
        }

        let pick_r = fastrand::u64(..total_weight);
        let Some(idx) = draw_index_by_squared_score(&scores, total_weight, pick_r) else {
            let chosen = Arc::clone(&items[0]);
            debug!(
                group = %group,
                exclude_ctx = ?exclude_ctx,
                upstream_id = %chosen.id,
                score = scores[0],
                "pick: fallback to first upstream"
            );
            return chosen;
        };

        let chosen = Arc::clone(&items[idx]);
        debug!(
            group = %group,
            exclude_ctx = ?exclude_ctx,
            upstream_id = %chosen.id,
            score = scores[idx],
            weight = squared_weight(scores[idx]),
            rand = pick_r,
            total_weight = total_weight,
            "pick: weighted pick upstream"
        );
        chosen
    }

    /// 组内均匀随机，不看分数。
    fn pick_uniform(
        &self,
        items: &[Arc<Upstream>],
        group: &str,
        exclude_ctx: Option<&str>,
    ) -> Arc<Upstream> {
        let idx = fastrand::usize(..items.len());
        let chosen = Arc::clone(&items[idx]);
        debug!(
            group = %group,
            exclude_ctx = ?exclude_ctx,
            upstream_id = %chosen.id,
            index = idx,
            "pick: uniform random pick upstream"
        );
        chosen
    }

    /// 组内严格轮询：游标按分组独立推进。
    fn pick_round_robin(
        &self,
        items: &[Arc<Upstream>],
        group: &str,
        exclude_ctx: Option<&str>,
    ) -> Arc<Upstream> {
        let mut cursor = self.rr_cursor.lock().unwrap_or_else(|e| e.into_inner());
        let pos = cursor.get(group).copied().unwrap_or(0);
        let idx = pos % items.len();
        let chosen = Arc::clone(&items[idx]);
        // 候选集长度会随 penalize 过滤变化，游标只保证"每次前进一格"
        cursor.insert(group.to_string(), pos.wrapping_add(1));
        debug!(
            group = %group,
            exclude_ctx = ?exclude_ctx,
            upstream_id = %chosen.id,
            index = idx,
            "pick: round-robin pick upstream"
        );
        chosen
    }

    /// 选最久没有被选中过的链路（pick 序号最小），并列时随机打破。
    /// 从未被选过的链路序号为 0，因此天然优先——新链路能立刻拿到流量。
    fn pick_lru(
        &self,
        items: &[Arc<Upstream>],
        group: &str,
        exclude_ctx: Option<&str>,
    ) -> Arc<Upstream> {
        let seqs: Vec<u64> = items.iter().map(|u| u.last_picked_seq()).collect();
        let min_seq = seqs.iter().copied().min().unwrap_or(0);
        let ties: Vec<usize> = (0..items.len()).filter(|i| seqs[*i] == min_seq).collect();
        let idx = if ties.len() == 1 {
            ties[0]
        } else {
            ties[fastrand::usize(..ties.len())]
        };
        let chosen = Arc::clone(&items[idx]);
        debug!(
            group = %group,
            exclude_ctx = ?exclude_ctx,
            upstream_id = %chosen.id,
            last_picked_seq = min_seq,
            "pick: lru pick upstream"
        );
        chosen
    }

    /// 选当前活跃连接数最少的链路，并列时随机打破。
    fn pick_least_conn(
        &self,
        items: &[Arc<Upstream>],
        group: &str,
        exclude_ctx: Option<&str>,
    ) -> Arc<Upstream> {
        let conns: Vec<usize> = items.iter().map(|u| u.active_conns()).collect();
        let min_conns = conns.iter().copied().min().unwrap_or(0);
        let ties: Vec<usize> = (0..items.len())
            .filter(|i| conns[*i] == min_conns)
            .collect();
        let idx = if ties.len() == 1 {
            ties[0]
        } else {
            ties[fastrand::usize(..ties.len())]
        };
        let chosen = Arc::clone(&items[idx]);
        debug!(
            group = %group,
            exclude_ctx = ?exclude_ctx,
            upstream_id = %chosen.id,
            active_conns = min_conns,
            "pick: least-conn pick upstream"
        );
        chosen
    }

    /// 选路成功后统一更新粘性状态、LRU 序号与选中统计。
    fn commit_pick(&self, group: &str, chosen: &Arc<Upstream>) {
        self.current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(group.to_string(), Some(chosen.id.clone()));
        let seq = self.pick_seq.fetch_add(1, Ordering::Relaxed) + 1;
        chosen.mark_picked(seq);
        self.record_pick_stats(chosen);
    }

    fn record_pick_stats(&self, chosen: &Arc<Upstream>) {
        if let Some(ref stats) = self.pick_stats
            && stats.record_by_id(&chosen.id)
        {
            stats.maybe_log();
        }
    }

    pub fn find_by_id(&self, id: &str) -> Option<Arc<Upstream>> {
        self.all_items.iter().find(|u| u.id == id).cloned()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Upstream>> + '_ {
        self.all_items.iter()
    }
}

/// 单个候选的抽签权重：有效分的平方（高分优势放大）。
pub(super) fn squared_weight(score: u64) -> u64 {
    score.saturating_mul(score)
}

pub(super) fn squared_weight_total(scores: &[u64]) -> u64 {
    scores
        .iter()
        .fold(0u64, |total, s| total.saturating_add(squared_weight(*s)))
}

/// 平方加权抽签：给定各候选的有效分、饱和总权重与一个随机数，返回命中的下标。
///
/// `total` 由调用方预先算好传入，`rand` 落在 `[0, total)`；不再重算总权重，
/// 避免溢出修复后还要对总量重复取模。
///
/// 抽签单独成纯函数是为了能确定性地钉住"权重是平方、不是线性"这个口径：
/// 统计测试只能验证大致比例，而线性权重（gain 3:1 时 75%）与平方权重（90%）
/// 在宽区间里都会通过。
pub(super) fn draw_index_by_squared_score(scores: &[u64], total: u64, rand: u64) -> Option<usize> {
    if total == 0 {
        return None;
    }
    let mut r = rand;
    for (i, score) in scores.iter().enumerate() {
        let w = squared_weight(*score);
        if r < w {
            return Some(i);
        }
        r -= w;
    }
    None
}
