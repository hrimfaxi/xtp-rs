use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::info;

use super::{MIB_TO_MBPS, MIN_UNMEASURED_SCORE_CAP, UNMEASURED_SCORE_CAP, Upstream, load_f64};
use crate::state::AppState;
use crate::util::now_secs;

/// 基于吞吐量的质量分（连接结束时用）。
pub fn calc_throughput_score(total_bytes: u64, duration: Duration) -> Option<u32> {
    // 2 秒内少于 16KB 视为 idle/保活噪声，不更新分数
    if total_bytes < 1024 * 16 {
        return None;
    }

    let secs = duration.as_secs_f64();
    if secs <= 0.0 {
        return None;
    }

    let bps = total_bytes as f64 / secs;
    let mib_per_sec = bps / 1024.0 / 1024.0;

    let score = if mib_per_sec >= 50.0 {
        1000
    } else if mib_per_sec >= 10.0 {
        800 + ((mib_per_sec - 10.0) / 40.0 * 200.0) as u32
    } else if mib_per_sec >= 5.0 {
        600 + ((mib_per_sec - 5.0) / 5.0 * 200.0) as u32
    } else if mib_per_sec >= 1.0 {
        300 + ((mib_per_sec - 1.0) / 4.0 * 300.0) as u32
    } else if mib_per_sec >= 0.1 {
        100 + ((mib_per_sec - 0.1) / 0.9 * 200.0) as u32
    } else {
        (mib_per_sec / 0.1 * 100.0) as u32
    };
    Some(score.clamp(0, 1000))
}

pub(super) fn calc_quic_score(rtt_ms: f64, loss_rate: f64, mtu: u16) -> Option<u32> {
    // 与 probe_quality 口径一致：丢包率必须落在 0.0..=1.0，非法上报直接丢弃。
    if !rtt_ms.is_finite()
        || rtt_ms < 0.0
        || !loss_rate.is_finite()
        || !(0.0..=1.0).contains(&loss_rate)
    {
        return None;
    }

    let base = 1000u32;

    let loss_penalty = match (loss_rate * 100.0).round() as u32 {
        0 => 0,
        1..=2 => 60,
        3..=5 => 200,
        6..=10 => 500,
        11..=20 => 750,
        _ => 900,
    };

    let rtt_penalty = match rtt_ms as u32 {
        0..=80 => 0,
        81..=150 => 40,
        151..=250 => 100,
        251..=400 => 180,
        _ => 300,
    };

    let mtu_penalty = match mtu {
        1400..=u16::MAX => 0,
        1300..=1399 => 60,
        1280..=1299 => 120,
        1200..=1279 => 250,
        _ => 450,
    };

    Some(
        base.saturating_sub(loss_penalty)
            .saturating_sub(rtt_penalty)
            .saturating_sub(mtu_penalty)
            .max(50),
    )
}

/// 连续探针质量函数（0~1，无绝对阈值分段），用于相对归一化评分。
/// 各分量随 RTT/丢包/MTU 变差而单调下降，无人工分段点，天然适配任意网络环境。
pub(super) fn probe_quality(rtt_ms: f64, loss_rate: f64, mtu: u16) -> Option<f64> {
    if !rtt_ms.is_finite()
        || rtt_ms < 0.0
        || !loss_rate.is_finite()
        || !(0.0..=1.0).contains(&loss_rate)
    {
        return None;
    }
    let rtt_q = 1.0 / (1.0 + rtt_ms / 50.0);
    let loss_q = (-loss_rate * 10.0).exp();
    let mtu_q = (mtu.min(1400) as f64) / 1400.0;
    Some((rtt_q * loss_q * mtu_q).clamp(0.0, 1.0))
}

/// 相对归一化映射：value 相对 max 映射到 0~1000。
pub(super) fn relative_score(value: f64, max: f64) -> u32 {
    if max <= 0.0 || value <= 0.0 {
        return 0;
    }
    (value / max * 1000.0).clamp(0.0, 1000.0) as u32
}

/// 字节加权的平均下行速率（MiB/s）：`Σd² / (dt · Σd)`。
///
/// 等价于"每连接速率按它搬的字节数加权"，所以结果由高流量流主导：
/// 一条大流不会因为旁边挂着一堆小请求而被拉低；空闲连接（d=0）权重为零，
/// 也不像聚合总量那样随并发连接数放大。单连接时退化为它自己的速率。
pub(super) fn byte_weighted_mib_per_sec(sum_d: u128, sum_sq: u128, secs: u64) -> f64 {
    if sum_d == 0 {
        return 0.0;
    }
    let bytes_per_sec = sum_sq as f64 / sum_d as f64 / secs.max(1) as f64;
    bytes_per_sec / 1024.0 / 1024.0
}

/// 有实测样本时向相对分缓慢跟随（1/8 步长），避免单轮抖动把分数打飞。
/// 加 4 做四舍五入：截断会让 rel 比 old 高不到 8 时永远卡住不动。
pub(super) fn blend_rate_sample(old: u32, rel: u32) -> u32 {
    (old * 7 + rel + 4) / 8
}

/// 速率 EMA：样本新鲜时 50/50 混合；首次或已过期时直接覆盖。
/// 过期后仍按 50/50 混合会让几小时前的旧速率把重启后的第一个样本拉偏一半。
pub(super) fn blend_rate_mibs(
    old: f64,
    last_update: u64,
    now: u64,
    stale_secs: u64,
    cur: f64,
) -> f64 {
    let stale = last_update == 0 || now.saturating_sub(last_update) >= stale_secs;
    if stale || old <= 0.0 {
        cur
    } else {
        old * 0.5 + cur * 0.5
    }
}

/// 根据本轮是否有吞吐样本决定新的 tcp 分。
/// 返回 None 表示"本轮没有新证据"，调用方应保留旧值 —— 绝不能当成 0 分，
/// 否则空闲链路会在几十秒内被折半衰减到地板，再也回不来。
pub(super) fn next_tcp_score(old: u32, initialized: bool, rel: Option<u32>) -> Option<u32> {
    let rel = rel?;
    Some(if initialized {
        blend_rate_sample(old, rel)
    } else {
        rel
    })
}

/// 无吞吐证据链路的分数上限：不超过同组最佳实测分的 1/3。
///
/// 平方加权下 `c = best/3` 意味着实测最佳链路大约能拿到 2/3 的权重，
/// 其余分给无证据链路作为探索空间。组内完全没有实测样本时退回默认上限，
/// 让尚未测量的链路彼此公平竞争。
pub(super) fn unmeasured_cap_for(best_measured: Option<u32>) -> u32 {
    match best_measured {
        Some(best) => (best / 3).clamp(MIN_UNMEASURED_SCORE_CAP, UNMEASURED_SCORE_CAP),
        None => UNMEASURED_SCORE_CAP,
    }
}

/// 组内 max 的 EMA，跨轮次持久，避免瞬时抖动。
pub(super) fn update_group_max_ema(map: &mut HashMap<String, f64>, group: &str, cur: f64) {
    if cur <= 0.0 {
        return;
    }
    let e = map.entry(group.to_string()).or_insert(0.0);
    *e = if *e == 0.0 { cur } else { *e * 0.9 + cur * 0.1 };
}

/// upstream 所属各组相对分的平均。
/// pick 是按 group 取候选池的，所以归一化必须按组做：全局 max 会把弱组整组压扁。
/// 多组链路在各自的池子里面对不同 max，取平均以在强组不被高估、弱组不被低估。
pub(super) fn avg_relative_over_groups<F>(groups: &[String], mut score_of: F) -> Option<u32>
where
    F: FnMut(&str) -> Option<u32>,
{
    let mut sum = 0u64;
    let mut n = 0u64;
    for g in groups {
        if let Some(v) = score_of(g) {
            sum += v as u64;
            n += 1;
        }
    }
    (n > 0).then(|| (sum / n) as u32)
}

/// 相对归一化评分任务：跨链路把实测吞吐速率与探针质量映射到相对分（0~1000）。
/// 仅在 enable_relative_scoring 开启时运行，替代绝对分段评分的 tcp/quic 分写入。
pub async fn run_relative_score_task(state: Arc<AppState>, cancel: CancellationToken) {
    let interval_secs = state.config.relative_rescore_interval_secs.max(1);
    let stale_secs = state.config.quic_stale_secs;
    info!(interval_secs, "relative score task started");
    let mut interval = tokio::time::interval(Duration::from_secs(interval_secs));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // 每组 max 的 EMA，跨周期持久，避免瞬时抖动。
    // 归一化必须按组做：pick 是按 group 取候选池的，全局 max 会把弱组整组压扁。
    // 上下行各一份：两向量纲不同（下行丢包里含 Brutal 自造的丢包），不能共用 max。
    let mut max_rate_ema: HashMap<String, f64> = HashMap::new();
    let mut max_q_up_ema: HashMap<String, f64> = HashMap::new();
    let mut max_q_down_ema: HashMap<String, f64> = HashMap::new();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                info!("relative score task shutting down");
                break;
            }
            _ = interval.tick() => {},
        }

        let now = now_secs();
        let ups: Vec<Arc<Upstream>> = state.upstreams.iter().cloned().collect();
        rescore_round(
            &ups,
            now,
            stale_secs,
            &mut max_rate_ema,
            &mut max_q_up_ema,
            &mut max_q_down_ema,
        );
    }
}

/// 一轮相对归一化：统计各组样本 max 的 EMA，把速率与上下行探针质量分别归一化写入
/// 分数，最后给零吞吐证据的链路按组定上限。
///
/// 从 `run_relative_score_task` 拆出来是为了能脱离 AppState 单测这一轮的完整语义。
/// 相对评分的一轮快照。`epoch` 与字段在同一把分数锁内读取，惩罚发生后
/// 写回前用它判断快照是否已过时。
pub(super) struct RescoreSnap<'a> {
    pub(super) up: &'a Arc<Upstream>,
    pub(super) epoch: u64,
    pub(super) rate: Option<f64>,
    pub(super) q_up: Option<f64>,
    pub(super) q_down: Option<f64>,
}

/// 收集相对评分快照。None 表示本轮没有新鲜样本，与"样本值恰好为 0"是两回事。
pub(super) fn collect_rescore_snaps<'a>(
    ups: &'a [Arc<Upstream>],
    now: u64,
    stale_secs: u64,
) -> Vec<RescoreSnap<'a>> {
    let is_fresh = |last: u64| last > 0 && now.saturating_sub(last) < stale_secs;
    ups.iter()
        .map(|up| {
            let _guard = up.lock_score();
            RescoreSnap {
                up,
                epoch: up.score_epoch.load(Ordering::Acquire),
                rate: is_fresh(up.throughput_updated_secs.load(Ordering::Relaxed))
                    .then(|| load_f64(&up.throughput_rate_mibs)),
                q_up: is_fresh(up.probe_quality_up_secs.load(Ordering::Relaxed))
                    .then(|| load_f64(&up.probe_quality_up)),
                q_down: is_fresh(up.probe_quality_down_secs.load(Ordering::Relaxed))
                    .then(|| load_f64(&up.probe_quality_down)),
            }
        })
        .collect()
}

pub(super) fn rescore_round(
    ups: &[Arc<Upstream>],
    now: u64,
    stale_secs: u64,
    max_rate_ema: &mut HashMap<String, f64>,
    max_q_up_ema: &mut HashMap<String, f64>,
    max_q_down_ema: &mut HashMap<String, f64>,
) {
    let snaps = collect_rescore_snaps(ups, now, stale_secs);
    apply_rescore_snaps(&snaps, now, max_rate_ema, max_q_up_ema, max_q_down_ema);
}

pub(super) fn apply_rescore_snaps(
    snaps: &[RescoreSnap<'_>],
    now: u64,
    max_rate_ema: &mut HashMap<String, f64>,
    max_q_up_ema: &mut HashMap<String, f64>,
    max_q_down_ema: &mut HashMap<String, f64>,
) {
    // 2. 统计本轮各组 max，再对每组的 max 做 EMA。已发生惩罚的旧快照
    //    不再代表当前链路质量，不参与组内 max。
    #[derive(Default, Clone, Copy)]
    struct GroupMax {
        rate: f64,
        q_up: f64,
        q_down: f64,
    }
    let mut cur_max: HashMap<&str, GroupMax> = HashMap::new();
    for s in snaps {
        if s.up.score_epoch.load(Ordering::Acquire) != s.epoch {
            continue;
        }
        for g in &s.up.groups {
            let e = cur_max.entry(g.as_str()).or_default();
            if let Some(v) = s.rate {
                e.rate = e.rate.max(v);
            }
            if let Some(v) = s.q_up {
                e.q_up = e.q_up.max(v);
            }
            if let Some(v) = s.q_down {
                e.q_down = e.q_down.max(v);
            }
        }
    }
    for (g, m) in &cur_max {
        update_group_max_ema(max_rate_ema, g, m.rate);
        update_group_max_ema(max_q_up_ema, g, m.q_up);
        update_group_max_ema(max_q_down_ema, g, m.q_down);
    }

    // 3. 写入相对分。某个方向本轮没有新鲜样本就不写，保留上一次实测值。
    for snap in snaps {
        let up = snap.up;
        // 写回前在锁内复查代数：快照之后被惩罚（或重置）过就丢弃本轮写回。
        let _guard = up.lock_score();
        if up.score_epoch.load(Ordering::Acquire) != snap.epoch {
            continue;
        }

        if let Some(rel) = snap.q_up.and_then(|q| {
            avg_relative_over_groups(&up.groups, |g| {
                max_q_up_ema.get(g).map(|max| relative_score(q, *max))
            })
        }) {
            up.quic_uplink_score.store(rel, Ordering::Relaxed);
        }
        if let Some(rel) = snap.q_down.and_then(|q| {
            avg_relative_over_groups(&up.groups, |g| {
                max_q_down_ema.get(g).map(|max| relative_score(q, *max))
            })
        }) {
            up.quic_downlink_score.store(rel, Ordering::Relaxed);
        }

        let rel_tcp = snap.rate.and_then(|rate| {
            avg_relative_over_groups(&up.groups, |g| {
                max_rate_ema.get(g).map(|max| relative_score(rate, *max))
            })
        });
        if let Some(new) = next_tcp_score(up.tcp_score_raw(), up.tcp_score_initialized(), rel_tcp) {
            up.tcp_score.store(new, Ordering::Relaxed);
            up.tcp_score_initialized.store(true, Ordering::Relaxed);
        }
        // 本轮无样本时保留上一次实测值：不再写"乐观先验"，也不向 0 衰减。
        // 没有证据的链路保持未初始化，由 pick_score_based 的探索逻辑取样。
    }

    // 4. 按组给"零吞吐证据"的链路定上限
    let mut best_measured: HashMap<&str, u32> = HashMap::new();
    for s in snaps {
        if !s.up.tcp_score_initialized() {
            continue;
        }
        let sc = s.up.score_at(now);
        for g in &s.up.groups {
            let e = best_measured.entry(g.as_str()).or_insert(0);
            *e = (*e).max(sc);
        }
    }
    for s in snaps {
        if s.up.tcp_score_initialized() {
            continue;
        }
        // 多组链路取最保守的那个上限：只要它在任一有实测样本的组里，
        // 都不该压过该组的实测链路。已知取舍：它在"全未测组"里也会被这个
        // 较小的上限压住，权重低于该组内纯属本组的零样本链路；反之若取较大
        // 值，则会在这条链路的实测组里超配。单标量存不下两组不同的cap，
        // 需要按组存就得上 Map，代价是把 effective_score 变成依赖 group 的
        // 调用，pick 热路径与分数表都得跟着改。
        let cap =
            s.up.groups
                .iter()
                .filter_map(|g| best_measured.get(g.as_str()).copied())
                .map(|best| unmeasured_cap_for(Some(best)))
                .min()
                .unwrap_or(UNMEASURED_SCORE_CAP);
        s.up.unmeasured_cap.store(cap, Ordering::Relaxed);
    }
}

/// 定期打印所有 upstream 的详细分数信息（仅在 info 及以上日志级别启用时运行）
pub async fn run_score_printer(
    upstreams: Vec<Arc<Upstream>>,
    interval_secs: u64,
    cancel: CancellationToken,
) {
    // interval_secs = 0 表示禁用，直接返回
    if interval_secs == 0 {
        return;
    }

    let mut interval = tokio::time::interval(Duration::from_secs(interval_secs));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // 图例只在第一次输出分数表之前打印，避免每轮重复刷屏
    let mut legend_printed = false;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = interval.tick() => {},
        }

        if !tracing::enabled!(tracing::Level::INFO) {
            continue;
        }

        // 统一时间基准，确保同一轮计算基于同一时间点
        let now = now_secs();

        let mut scores: Vec<UpstreamScoreSnapshot> = Vec::new();
        for up in &upstreams {
            let quic_up_last = up.quic_uplink_last_update_secs();
            let quic_down_last = up.quic_downlink_last_update_secs();
            let rate_last = up.throughput_updated_secs.load(Ordering::Relaxed);
            let stale_secs = up.quic_stale_secs();
            scores.push(UpstreamScoreSnapshot {
                id: up.id.as_str(),
                alias: up.alias.as_deref(),
                tcp_raw: up.tcp_score_raw(),
                tcp_init: up.tcp_score_initialized(),
                quic_up_raw: up.quic_uplink_score_raw(),
                quic_up_age: if quic_up_last > 0 {
                    now.saturating_sub(quic_up_last)
                } else {
                    0
                },
                quic_up_init: quic_up_last > 0,
                quic_down_raw: up.quic_downlink_score_raw(),
                quic_down_age: if quic_down_last > 0 {
                    now.saturating_sub(quic_down_last)
                } else {
                    0
                },
                quic_down_init: quic_down_last > 0,
                // 原始实测速率（存 MiB/s，打印换算成 Mbps）：没有它，归一化后的 tcp 分无法自证
                rate_mibs: (rate_last > 0 && now.saturating_sub(rate_last) < stale_secs)
                    .then(|| load_f64(&up.throughput_rate_mibs)),
                eff_score: up.effective_score_at(now),
                gain: up.gain,
                groups: &up.groups,
                stale_secs,
            });
        }

        // 按 effective_score 降序排列
        scores.sort_by_key(|s| std::cmp::Reverse(s.eff_score));

        // 整轮只产生一条日志事件：多行内容在 logread 里仍然是一张对齐的表
        let mut msg = format!(
            "upstream scores ({}), sorted by effective score",
            scores.len()
        );
        if !legend_printed {
            msg.push('\n');
            msg.push_str(SCORE_TABLE_LEGEND);
            legend_printed = true;
        }
        msg.push('\n');
        msg.push_str(&format_score_table(&scores));
        info!("{}", msg.trim_end());
    }
}

/// 分数表的 flags 图例，仅在首次打印分数表之前输出一次。
pub(super) const SCORE_TABLE_LEGEND: &str = concat!(
    "  flags: T=tcp U=quic-uplink D=quic-downlink !=stale ?=no-probe\n",
    "  age: seconds since last probe update as uplink/downlink, - = no sample\n",
    "  rate: measured per-connection downlink Mbps, - = no sample",
);

/// 所属组的展示文本；不属于任何组时与 rate/age 一致用 `-` 占位。
pub(super) fn groups_label(groups: &[String]) -> String {
    if groups.is_empty() {
        "-".to_string()
    } else {
        groups.join(",")
    }
}

/// 把一轮分数快照渲染成对齐的表格，风格参考 `transmission-remote -pl` 的 peer 列表。
pub(super) fn format_score_table(rows: &[UpstreamScoreSnapshot<'_>]) -> String {
    // 表头行固定占两字符，再按最长 id 自适应列宽
    let id_w = rows
        .iter()
        .map(|r| r.id.chars().count())
        .max()
        .unwrap_or(2)
        .max(2);
    // 没有任何 upstream 配 alias 时整列省略，避免小屏路由上白占宽度
    let has_alias = rows.iter().any(|r| r.alias.is_some());
    let alias_w = rows
        .iter()
        .filter_map(|r| r.alias)
        .map(|a| a.chars().count())
        .max()
        .unwrap_or(0)
        .max(5);
    let grp_w = rows
        .iter()
        .map(|r| groups_label(r.groups).chars().count())
        .max()
        .unwrap_or(3)
        .max(3);
    // alias 放最后一列：列宽按字符数算，CJK 别名在终端上占两格，放中间会把
    // 后面的列整体顶偏；放末尾则只影响本行尾部留白，其他列仍然对齐
    let alias_header = if has_alias {
        format!("  {:<alias_w$}", "alias")
    } else {
        String::new()
    };
    let mut out = format!(
        "  {id:<id_w$}  {flags:<5}  {score:>8}  {tcp:>4}  {qup:>4}  {qdn:>4}  {rate:>9}  {gain:>5}  {age:>7}  {grp:<grp_w$}{alias_header}\n",
        id = "id",
        flags = "flags",
        score = "score",
        tcp = "tcp",
        qup = "qup",
        qdn = "qdn",
        rate = "rate_mbps",
        gain = "gain",
        age = "age",
        grp = "grp",
        id_w = id_w,
        grp_w = grp_w,
    );

    for r in rows {
        let mut flags = String::with_capacity(5);
        if r.tcp_init {
            flags.push('T');
        }
        if r.quic_up_init {
            flags.push('U');
        }
        if r.quic_down_init {
            flags.push('D');
        }
        match (r.quic_up_init, r.quic_down_init) {
            (false, false) => flags.push('?'),
            _ => {
                let up_stale = r.quic_up_init && r.quic_up_age >= r.stale_secs;
                let down_stale = r.quic_down_init && r.quic_down_age >= r.stale_secs;
                if up_stale || down_stale {
                    flags.push('!');
                }
            }
        }

        let age = match (r.quic_up_init, r.quic_down_init) {
            (false, false) => "-".to_string(),
            // 固定 上行/下行 两段，避免 `-47` 被读成负数，也避免单向样本与双向同值混淆
            (true, false) => format!("{}/-", r.quic_up_age),
            (false, true) => format!("-/{}", r.quic_down_age),
            (true, true) if r.quic_up_age == r.quic_down_age => r.quic_up_age.to_string(),
            (true, true) => format!("{}/{}", r.quic_up_age, r.quic_down_age),
        };

        let rate = match r.rate_mibs {
            Some(v) => format!("{:.2}", v * MIB_TO_MBPS),
            None => "-".to_string(),
        };

        let alias_cell = if has_alias {
            format!("  {:<alias_w$}", r.alias.unwrap_or("-"))
        } else {
            String::new()
        };

        out.push_str(&format!(
            "  {id:<id_w$}  {flags:<5}  {score:>8}  {tcp:>4}  {qup:>4}  {qdn:>4}  {rate:>9}  {gain:>5.2}  {age:>7}  {grp:<grp_w$}{alias_cell}\n",
            id = r.id,
            flags = flags,
            score = r.eff_score,
            tcp = r.tcp_raw,
            qup = r.quic_up_raw,
            qdn = r.quic_down_raw,
            rate = rate,
            gain = r.gain,
            age = age,
            grp = groups_label(r.groups),
            id_w = id_w,
            grp_w = grp_w,
        ));
    }

    out
}

/// 单个 upstream 的分数快照，用于调试打印
pub(super) struct UpstreamScoreSnapshot<'a> {
    pub(super) id: &'a str,
    /// 未配置 alias 的 upstream 为 `None`，此时表里不出现 alias 列
    pub(super) alias: Option<&'a str>,
    pub(super) tcp_raw: u32,
    pub(super) tcp_init: bool,
    pub(super) quic_up_raw: u32,
    pub(super) quic_up_age: u64,
    pub(super) quic_up_init: bool,
    pub(super) quic_down_raw: u32,
    pub(super) quic_down_age: u64,
    pub(super) quic_down_init: bool,
    pub(super) rate_mibs: Option<f64>,
    pub(super) eff_score: u64,
    pub(super) gain: f64,
    pub(super) groups: &'a [String],
    pub(super) stale_secs: u64,
}
