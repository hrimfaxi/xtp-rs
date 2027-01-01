use super::score::*;
use super::select::*;
use super::*;
use crate::upstream::probe::apply_health_recovery;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

// ---------- calc_throughput_score ----------
#[test]
fn score_none_on_low_bytes() {
    assert_eq!(calc_throughput_score(1000, Duration::from_secs(2)), None);
}

#[test]
fn score_none_on_zero_duration() {
    assert_eq!(calc_throughput_score(100_000, Duration::ZERO), None);
}

#[test]
fn score_around_1000_for_50mib() {
    let bytes = 50 * 1024 * 1024;
    let dur = Duration::from_secs(1);
    let score = calc_throughput_score(bytes, dur).unwrap();
    assert!(score >= 1000); // 50 MiB/s -> max
}

#[test]
fn score_around_800_for_10mib() {
    let bytes = 10 * 1024 * 1024;
    let dur = Duration::from_secs(1);
    let score = calc_throughput_score(bytes, dur).unwrap();
    assert!((800..1000).contains(&score));
}

#[test]
fn score_never_exceeds_1000() {
    let bytes = 500 * 1024 * 1024;
    let dur = Duration::from_secs(1);
    let score = calc_throughput_score(bytes, dur).unwrap();
    assert_eq!(score, 1000);
}

// ---------- calc_quic_score ----------
#[test]
fn quic_score_rejects_nan() {
    assert_eq!(calc_quic_score(f64::NAN, 0.0, 1450), None);
}

#[test]
fn quic_score_rejects_loss_rate_out_of_range() {
    assert_eq!(calc_quic_score(10.0, 1.5, 1450), None);
    assert_eq!(calc_quic_score(10.0, f64::INFINITY, 1450), None);
    assert_eq!(calc_quic_score(10.0, -0.1, 1450), None);
    assert!(calc_quic_score(10.0, 1.0, 1450).is_some());
}

#[test]
fn quic_score_perfect() {
    let score = calc_quic_score(10.0, 0.0, 1450).unwrap();
    assert_eq!(score, 1000);
}

#[test]
fn quic_score_high_loss_penalty() {
    let score = calc_quic_score(50.0, 0.15, 1450).unwrap();
    assert!(score < 500, "high loss should reduce score significantly");
}

#[test]
fn quic_score_low_mtu_penalty() {
    let score = calc_quic_score(10.0, 0.0, 800).unwrap();
    assert!(score < 600);
}

#[test]
fn quic_score_minimum_50() {
    let score = calc_quic_score(999.0, 0.5, 500).unwrap();
    assert_eq!(score, 50); // worst case clamped
}

// ---------- Upstream::score ----------
fn make_upstream(id: &str) -> Arc<Upstream> {
    Upstream::new(
        id,
        "127.0.0.1:1080".parse().unwrap(),
        vec!["default".to_string()],
        1.0,
    )
}

/// 直接设置 TCP 分数并标记为已初始化（绕过 run_score_task）
fn set_tcp_score(up: &Upstream, score: u32) {
    up.tcp_score.store(score, Ordering::Relaxed);
    up.tcp_score_initialized.store(true, Ordering::Relaxed);
}

/// 直接设置 QUIC 分数并标记为已更新（绕过 3:7 平滑混合）
fn set_quic_uplink(up: &Upstream, score: u32) {
    up.quic_uplink_score.store(score, Ordering::Relaxed);
    up.quic_uplink_last_update_secs
        .store(now_secs(), Ordering::Relaxed);
}

fn set_quic_downlink(up: &Upstream, score: u32) {
    up.quic_downlink_score.store(score, Ordering::Relaxed);
    up.quic_downlink_last_update_secs
        .store(now_secs(), Ordering::Relaxed);
}

#[test]
fn score_initial() {
    let up = make_upstream("a");
    assert_eq!(up.score(), DEFAULT_SCORE);
}

#[test]
fn score_uses_downlink_when_uplink_missing() {
    let up = make_upstream("c");
    set_tcp_score(&up, 600);
    set_quic_downlink(&up, 700);
    // uplink never updated => invalid, quic = downlink = 700
    let expected = (600 * 60 + 700 * 40) / 100; // 640
    assert_eq!(up.score(), expected);
}

#[test]
fn score_averages_both_links() {
    let up = make_upstream("d");
    set_tcp_score(&up, 600);
    set_quic_uplink(&up, 800);
    set_quic_downlink(&up, 600);
    let expected = (600 * 60 + 700 * 40) / 100; // 640
    assert_eq!(up.score(), expected);
}

#[test]
fn decay_score_never_raises() {
    assert_eq!(decay_score(800, 0, 180), 800);
    assert_eq!(decay_score(800, 90, 180), 400);
    assert_eq!(decay_score(800, 180, 180), MINIMAL_SCORE);
    assert_eq!(decay_score(800, 9999, 180), MINIMAL_SCORE);
    // 已低于底分：既不抬高，也不继续往低压
    assert_eq!(decay_score(5, 90, 180), 5);
}

fn acked_of(fd: std::os::fd::RawFd) -> u64 {
    get_tcp_info_ext_raw(fd)
        .map(|i| i.tcpi_bytes_acked)
        .unwrap_or(0)
}

/// 当前环境下这个 fd 读不到 `TCP_INFO` 时跳过一个用例。
///
/// qemu-user 把所有 TCP 层 getsockopt 当 int 选项处理：只给内核 4 字节 buffer
/// 并把 optlen 回写成 4，结构体型选项因此永远拿不到（cross 的 ARM 测试矩阵全部
/// 跑在 qemu 里）。真机 syscall 直通不受影响，所以跳过而不是失败 —— 但断言不能
/// 悄悄退化成一个恒真的空跑，必须显式打一行跳过原因。
fn skip_without_tcp_info(fd: std::os::fd::RawFd) -> bool {
    if get_tcp_info_ext_raw(fd).is_some() {
        return false;
    }
    eprintln!("跳过：当前环境读不到 TCP_INFO（qemu-user 只透传 int 型选项）");
    true
}

/// 有界等待：发送端的 `tcpi_bytes_acked` 真正超过 `baseline`。
///
/// 两个都容易写错：对端 read() 成功只说明内核收到了数据，不代表发送端已经
/// 处理完 ACK；也不能只判 `> 0` —— 连接上先发过任何字节（生产里是 SOCKS5
/// 握手）之后它就是非零，"只判非零"会在本次请求被确认之前就返回。
fn wait_acked_above(fd: std::os::fd::RawFd, baseline: u64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if acked_of(fd) > baseline {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "发送端 2s 内未观察到超过基线({baseline})的已 ACK 字节"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// 端到端检测器测试：登记连接 → 发出请求并等到它真的被 ACK → 没有任何下行
/// 数据 → 跑一轮采样窗口必须置位黑洞标记；随后收到下行数据，下一轮必须清除。
///
/// 握手字节刻意放在 `track()` **之前**（生产里 SOCKS5 握手也发生在 track 之前）：
/// 若放在之后，基线早于握手，握手字节就会被算成本窗口的"发出"，于是即使请求
/// 从未被确认也会置位，用例就失去了判别力。
#[test]
fn sample_window_detects_requests_without_replies() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(addr).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    if skip_without_tcp_info(client.as_raw_fd()) {
        return;
    }

    let up = make_upstream("bh-window");

    // 1) 先走"握手"（track 之前）：发 3 字节、对端读走、等发送端确认它们。
    let pre = acked_of(client.as_raw_fd());
    let handshake = b"\x05\x01\x00";
    client.write_all(handshake).unwrap();
    let mut hs = [0u8; 3];
    server.read_exact(&mut hs).unwrap();
    assert_eq!(&hs, handshake);
    // 等这 3 字节全部被确认，基线才真的把握手算进去
    wait_acked_above(client.as_raw_fd(), pre);

    // 2) 握手之后才登记：采样基线里包含握手字节，之后的增量只能来自请求
    // 本用例不模拟握手：请求前的计数就是基线（与 track 时读到的一致）。
    let baseline = acked_of(client.as_raw_fd());
    let _token = up.track(client.as_raw_fd());
    assert!(baseline > pre, "基线应包含握手字节");

    // 3) 发一个真正的请求，然后等它被 ACK
    let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    client.write_all(request).unwrap();
    let mut got = [0u8; 64];
    assert!(server.read(&mut got).unwrap() > 0);
    wait_acked_above(client.as_raw_fd(), baseline);

    assert_eq!(
        up.no_reply_since_secs.load(Ordering::Relaxed),
        0,
        "采样前不应无条件置位"
    );
    up.sample_window(false);
    assert_ne!(
        up.no_reply_since_secs.load(Ordering::Relaxed),
        0,
        "有请求发出、却没有任何下行数据时，应置位黑洞标记"
    );

    // 回一个**很小的**响应（模拟 rclone/HTTP 断点续传每个 chunk 的 308，
    // 只有几百字节、够不到 ACTIVE_CONN_MIN_BYTES）：只要能观测到下行字节，
    // 标记就必须清除 —— 否则正常的大文件上传会被当成黑洞。
    let payload = b"HTTP/1.1 308 Resume Incomplete\r\nRange: bytes=0-8388607\r\n\r\n";
    server.write_all(payload).unwrap();
    let mut resp = vec![0u8; payload.len()];
    client.read_exact(&mut resp).unwrap();

    up.sample_window(false);
    assert_eq!(
        up.no_reply_since_secs.load(Ordering::Relaxed),
        0,
        "收到哪怕几百字节的下行（如上传时的 308）也应清除黑洞标记"
    );
}

/// 采样用 fd 必须是 dup 出来的独立描述符：原连接关闭后，即使原 fd 编号被
/// 新连接复用，采样仍读原 socket；token drop 时释放采样 fd（FdSample.fd 置
/// None，Option<OwnedFd> 随之 Drop 关闭 dup，不泄漏 fd）。
#[test]
fn track_holds_duplicate_fd_until_token_drop() {
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).unwrap();
    let (server, _) = listener.accept().unwrap();
    if skip_without_tcp_info(client.as_raw_fd()) {
        return;
    }

    let original_fd = client.as_raw_fd();
    let up = make_upstream("dup-fd");
    let token = up.track(original_fd);
    let sample = Arc::clone(&up.lock_registry()[0].1);
    let dup_fd = {
        let guard = sample.fd.lock().unwrap();
        let fd = guard
            .as_ref()
            .expect("track 应成功 dup 采样 fd")
            .as_raw_fd();
        assert_ne!(fd, original_fd, "采样 fd 必须是独立编号");
        fd
    };

    // 原连接先关：dup 仍引用原 socket，TCP_INFO 仍可读
    drop(client);
    drop(server);
    assert!(
        get_tcp_info_ext_raw(dup_fd).is_some(),
        "原 fd 关闭后 dup fd 应继续指向原 socket"
    );

    // token drop 后 close_fd 把 FdSample.fd 置为 None，其中 Option<OwnedFd>
    // 的 Drop 负责真正关闭 dup fd；下面的 is_none 断言验证 close_fd 已执行。
    // 不再用旧 fd 编号探测「已不可读」：并行测试时其他线程随时可能新建
    // socket 复用刚释放的编号，探测结果受调度影响而偶发失败。
    drop(token);
    assert!(
        sample.fd.lock().unwrap().is_none(),
        "ConnToken drop 应释放采样 fd"
    );
}

/// 窗口内只要有一条连接采样失败或尚无基线，也只该跳过那一条，不能放弃整个
/// 窗口：否则一条异常 fd 就能让所有连接的标记与评分都不更新（而且前面几条
/// 的计数已经被 swap 推进，增量永久丢失）。
#[test]
fn sample_window_skips_unsampleable_connection_without_aborting() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(addr).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    if skip_without_tcp_info(client.as_raw_fd()) {
        return;
    }

    let up = make_upstream("mixed-window");

    // 排在前面的一条无效 fd（采样必然失败）
    let alive = Arc::new(());
    up.lock_registry().push((
        Arc::downgrade(&alive),
        Arc::new(FdSample {
            fd: std::sync::Mutex::new(None),
            last_recv: AtomicU64::new(UNINIT_BYTES),
            last_acked: AtomicU64::new(UNINIT_BYTES),
        }),
    ));

    let _token = up.track(client.as_raw_fd());
    let baseline = acked_of(client.as_raw_fd());
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .unwrap();
    let mut got = [0u8; 64];
    assert!(server.read(&mut got).unwrap() > 0);
    wait_acked_above(client.as_raw_fd(), baseline);

    up.sample_window(false);
    assert_ne!(
        up.no_reply_since_secs.load(Ordering::Relaxed),
        0,
        "无效连接只该被跳过，后面的连接仍要更新标记"
    );
}

/// `track()` 必须当场建立采样基线：否则连接在第一次采样（≤2s）之前发完的
/// 短请求永远不会有"发出过字节"的记录，黑洞检测对最常见的请求形态失效。
#[tokio::test]
async fn track_establishes_sampling_baseline_immediately() {
    use std::os::fd::AsRawFd;
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (_server, _) = listener.accept().await.unwrap();
    if skip_without_tcp_info(client.as_raw_fd()) {
        return;
    }

    let up = make_upstream("baseline");
    let _token = up.track(client.as_raw_fd());

    let sample = {
        let reg = up.lock_registry();
        Arc::clone(&reg[0].1)
    };
    assert_ne!(
        sample.last_recv.load(Ordering::Relaxed),
        UNINIT_BYTES,
        "track 时就应建立下行基线"
    );
    assert_ne!(
        sample.last_acked.load(Ordering::Relaxed),
        UNINIT_BYTES,
        "track 时就应建立上行基线"
    );
}

/// 有请求发出去却一直没有字节回来 → TCP 分随时间衰减；一旦有数据回来立即恢复。
/// 没有这个证据时分数不动（链路只是空闲，不是坏了）。
#[test]
fn blackholed_link_decays_then_recovers() {
    let up = make_upstream("bh");
    set_tcp_score(&up, 900);
    let now = now_secs();

    assert_eq!(up.score_at(now), 900);

    // 刚发出请求、还没有任何回包：还没到衰减时间
    up.no_reply_since_secs.store(now, Ordering::Relaxed);
    assert_eq!(up.score_at(now), 900);

    let half = now + up.quic_stale_secs() / 2;
    let decayed = up.score_at(half);
    assert!(
        decayed < 900 && decayed > MINIMAL_SCORE,
        "half-stale score {decayed}"
    );

    let stale = now + up.quic_stale_secs();
    assert_eq!(up.score_at(stale), MINIMAL_SCORE);

    // 有数据回来 → 标记清掉 → 分数立刻回到原值
    up.no_reply_since_secs.store(0, Ordering::Relaxed);
    assert_eq!(up.score_at(now), 900);
}

#[test]
fn penalize_sets_all_to_default() {
    let up = make_upstream("e");
    up.penalize();
    assert_eq!(up.tcp_score.load(Ordering::Relaxed), DEFAULT_SCORE);
    assert!(up.tcp_score_initialized.load(Ordering::Relaxed));
    assert_eq!(up.quic_uplink_score.load(Ordering::Relaxed), DEFAULT_SCORE);
    assert_eq!(
        up.quic_downlink_score.load(Ordering::Relaxed),
        DEFAULT_SCORE
    );
}

#[test]
fn quic_score_decays_linearly() {
    let up = make_upstream("stale");
    set_tcp_score(&up, 800);
    // 设置 QUIC 分数，但 last_update 在过期阈值 / 2 秒前
    let half_stale = now_secs() - DEFAULT_QUIC_STALE_SECS / 2;
    up.quic_uplink_score.store(800, Ordering::Relaxed);
    up.quic_uplink_last_update_secs
        .store(half_stale, Ordering::Relaxed);
    up.quic_downlink_score.store(800, Ordering::Relaxed);
    up.quic_downlink_last_update_secs
        .store(half_stale, Ordering::Relaxed);

    let s = up.score();
    // QUIC 方向经过半衰期衰减：800 * 0.5 = 400
    // tcp=800, quic=400, qw=40 => (800*60 + 400*40)/100 = 640
    assert!(s < 650 && s > 630, "expected ~640, got {s}");
}

#[test]
fn quic_score_minimal_when_stale() {
    let up = make_upstream("dead");
    set_tcp_score(&up, 800);
    // last_update 超过过期阈值
    let old = now_secs() - DEFAULT_QUIC_STALE_SECS - 10;
    up.quic_uplink_score.store(800, Ordering::Relaxed);
    up.quic_uplink_last_update_secs
        .store(old, Ordering::Relaxed);
    up.quic_downlink_score.store(800, Ordering::Relaxed);
    up.quic_downlink_last_update_secs
        .store(old, Ordering::Relaxed);

    let s = up.score();
    // QUIC 衰减到最低分 MINIMAL_SCORE(10)，仍参与加权：(800*60 + 10*40)/100 = 484
    assert_eq!(s, 484, "expected 484, got {s}");
}

// ---------- UpstreamSet ----------
fn upstream(id: &str) -> Arc<Upstream> {
    Upstream::new(
        id,
        "127.0.0.1:1080".parse().unwrap(),
        vec!["default".to_string()],
        1.0,
    )
}

fn upstream_set(ids: &[&str], tolerance: u32) -> UpstreamSet {
    let items: Vec<_> = ids.iter().map(|id| upstream(id)).collect();
    UpstreamSet::new(items, tolerance, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap()
}

#[test]
fn single_upstream_always_picked() {
    let set = upstream_set(&["a"], 0);
    let picked = set.pick().unwrap();
    assert_eq!(picked.id, "a");
}

// ---------- ipv6_capable 分组能力查询 ----------

fn ipv4_only_upstream(id: &str, groups: &[&str]) -> Arc<Upstream> {
    Upstream::new_ipv4_only(
        id,
        "127.0.0.1:1080".parse().unwrap(),
        groups.iter().map(|g| g.to_string()).collect(),
        1.0,
    )
}

#[test]
fn group_has_ipv6_capable_true_when_any_member_declares_it() {
    let items = vec![ipv4_only_upstream("v4", &["default"]), upstream("v6")];
    let set = UpstreamSet::new(items, 0, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();
    assert!(set.group_has_ipv6_capable("default"));
}

#[test]
fn group_has_ipv6_capable_false_when_all_members_are_ipv4_only() {
    let items = vec![
        ipv4_only_upstream("v4a", &["default"]),
        ipv4_only_upstream("v4b", &["default"]),
    ];
    let set = UpstreamSet::new(items, 0, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();
    assert!(!set.group_has_ipv6_capable("default"));
}

/// 分组不存在时返回 true：那条路径由「组内没有可用链路」的既有分支处理，
/// 这里抢先给出 IPv6 结论会掩盖真正的原因。
#[test]
fn group_has_ipv6_capable_true_for_unknown_group() {
    let set = upstream_set(&["a"], 0);
    assert!(set.group_has_ipv6_capable("nonexistent"));
}

/// 能力只看本组成员：别的组有 IPv6 出口不代表本组有。
#[test]
fn group_has_ipv6_capable_is_per_group() {
    let items = vec![
        ipv4_only_upstream("v4", &["default"]),
        upstream_with_groups("v6", vec!["office".to_string()]),
    ];
    let set = UpstreamSet::new(items, 0, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();
    assert!(!set.group_has_ipv6_capable("default"));
    assert!(set.group_has_ipv6_capable("office"));
}

/// 混合分组：目标是 IPv6 字面量时，没有 IPv6 出口的链路必须被完全排除，
/// 不能只靠分数权重"少选"——它对该目标是必然失败，选中一次就是一次白等。
#[test]
fn ipv6_target_never_picks_ipv4_only_upstream() {
    let items = vec![upstream("v6"), ipv4_only_upstream("v4", &["default"])];
    let set = UpstreamSet::new(items, 0, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();
    for _ in 0..200 {
        assert_eq!(set.pick_from_group("default", true).unwrap().id, "v6");
    }
}

/// 有能力的那条被 exclude 掉之后不能退回去选没能力的链路，
/// 否则「组内换一条重试」会把同一个必然失败再走一遍。
#[test]
fn ipv6_target_returns_none_when_capable_upstreams_excluded() {
    let items = vec![upstream("v6"), ipv4_only_upstream("v4", &["default"])];
    let set = UpstreamSet::new(items, 0, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();
    let mut excluded = HashSet::new();
    excluded.insert("v6".to_string());
    assert!(
        set.pick_excluding_many_from_group("default", &excluded, true)
            .is_none()
    );
    // 同一个 exclude 集合，非 IPv6 目标时那条链路依然可选
    assert!(
        set.pick_excluding_many_from_group("default", &excluded, false)
            .is_some()
    );
}

/// 「全组都在冷却就用完整池」的兜底不能把没有 IPv6 出口的链路放回来：
/// 冷却说的是"刚失败过先别用"，与"物理上到不了"是两回事。
#[test]
fn ipv6_filter_is_not_defeated_by_penalty_fallback() {
    let v6 = upstream("v6");
    let v4 = ipv4_only_upstream("v4", &["default"]);
    v6.penalize();
    v4.penalize();
    let set = UpstreamSet::new(vec![v6, v4], 0, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();
    for _ in 0..50 {
        assert_eq!(set.pick_from_group("default", true).unwrap().id, "v6");
    }
}

#[test]
fn pick_excluding_many_single_returns_none() {
    let set = upstream_set(&["a"], 0);
    let mut excluded = HashSet::new();
    excluded.insert("a".to_string());
    assert!(
        set.pick_excluding_many_from_group("default", &excluded, false)
            .is_none()
    );
}

#[test]
fn pick_excluding_many_removes_matching() {
    let set = upstream_set(&["a", "b"], 0);
    let mut excluded = HashSet::new();
    excluded.insert("a".to_string());
    let picked = set
        .pick_excluding_many_from_group("default", &excluded, false)
        .unwrap();
    assert_eq!(picked.id, "b");
}

#[test]
fn pick_excluding_many_excludes_all() {
    let set = upstream_set(&["a", "b", "c"], 0);
    let mut excluded = HashSet::new();
    excluded.insert("a".to_string());
    excluded.insert("b".to_string());
    excluded.insert("c".to_string());
    assert!(
        set.pick_excluding_many_from_group("default", &excluded, false)
            .is_none()
    );
}

#[test]
fn tolerance_sticky_when_best_not_exceeding() {
    let set = upstream_set(&["a", "b"], 50);
    for u in set.iter() {
        set_tcp_score(u, 500);
        set_quic_uplink(u, 500);
    }
    // sticky to "a"
    {
        let mut cur = set.current.lock().unwrap();
        cur.insert("default".to_string(), Some("a".to_string()));
    }
    let picked = set.pick().unwrap();
    assert_eq!(picked.id, "a", "should stick because scores equal");
}

#[test]
fn tolerance_switches_when_best_exceeds() {
    fastrand::seed(42); // 固定随机种子，避免偶然选中低分 upstream
    let set = upstream_set(&["a", "b"], 100);
    // sticky to "a"
    {
        let mut cur = set.current.lock().unwrap();
        cur.insert("default".to_string(), Some("a".to_string()));
    }
    // "a" at 500
    for u in set.iter() {
        set_tcp_score(u, 500);
        set_quic_uplink(u, 500);
    }
    // "b" quic=850 => score=(500*60+850*40)/100=640, diff=140 > 100
    let up_b = set.find_by_id("b").unwrap();
    set_quic_uplink(&up_b, 850);
    let picked = set.pick().unwrap();
    assert_eq!(picked.id, "b");
}

#[test]
fn score_blends_tcp_and_quic() {
    let up = make_upstream("b");
    set_tcp_score(&up, 600);
    set_quic_uplink(&up, 800);
    // 默认 qw=40, tw=60
    let expected = (600 * 60 + 800 * 40) / 100; // 680
    assert_eq!(up.score(), expected);
}

#[test]
fn score_respects_custom_quic_weight() {
    let up = make_upstream("f");
    up.set_quic_weight(50); // 5:5
    set_tcp_score(&up, 600);
    set_quic_uplink(&up, 800);
    let expected = (600 * 50 + 800 * 50) / 100; // 700
    assert_eq!(up.score(), expected);
}

fn upstream_with_groups(id: &str, groups: Vec<String>) -> Arc<Upstream> {
    Upstream::new(id, "127.0.0.1:1080".parse().unwrap(), groups, 1.0)
}

#[test]
fn pick_from_group_nonexistent_returns_none() {
    let set = upstream_set(&["a", "b"], 0);
    assert!(set.pick_from_group("nonexistent", false).is_none());
}

#[test]
fn pick_from_group_sticky_isolated() {
    let items = vec![
        upstream_with_groups("a", vec!["default".to_string(), "office".to_string()]),
        upstream_with_groups("b", vec!["default".to_string()]),
        upstream_with_groups("c", vec!["office".to_string()]),
        upstream_with_groups("d", vec!["office".to_string()]),
    ];
    let set = UpstreamSet::new(items.clone(), 50, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();

    // 全部标记已初始化，否则 pick_score_based 的探索分支会以小概率
    // 无视 sticky 均匀随机选中 b/d，导致本测试偶发失败
    for u in &items {
        set_tcp_score(u, 500);
    }

    // sticky default -> a, office -> c
    {
        let mut cur = set.current.lock().unwrap();
        cur.insert("default".to_string(), Some("a".to_string()));
        cur.insert("office".to_string(), Some("c".to_string()));
    }

    let picked_default = set.pick_from_group("default", false).unwrap();
    assert_eq!(picked_default.id, "a");

    let picked_office = set.pick_from_group("office", false).unwrap();
    assert_eq!(picked_office.id, "c");
}

// ---------- 选路策略 ----------

fn strategies(pairs: &[(&str, UpstreamStrategy)]) -> HashMap<String, UpstreamStrategy> {
    pairs.iter().map(|(g, s)| ((*g).to_string(), *s)).collect()
}

fn strategy_pick_seq(set: &UpstreamSet, group: &str, n: usize) -> Vec<String> {
    (0..n)
        .map(|_| set.pick_from_group(group, false).unwrap().id.clone())
        .collect()
}

#[test]
fn strategy_for_falls_back_to_default_key() {
    let set = upstream_set(&["a", "b"], 0);
    assert_eq!(set.strategy_for("default"), UpstreamStrategy::Weighted);
    assert_eq!(set.strategy_for("missing"), UpstreamStrategy::Weighted);

    // `default` 键既给 default 分组，也给所有未列出的分组兜底
    let set = set.with_group_strategies(strategies(&[
        ("default", UpstreamStrategy::Lru),
        ("office", UpstreamStrategy::Rr),
    ]));
    assert_eq!(set.strategy_for("default"), UpstreamStrategy::Lru);
    assert_eq!(set.strategy_for("cn"), UpstreamStrategy::Lru);
    assert_eq!(set.strategy_for("office"), UpstreamStrategy::Rr);
}

#[test]
fn rr_strategy_cycles_in_order() {
    let set = upstream_set(&["a", "b", "c"], 0)
        .with_group_strategies(strategies(&[("default", UpstreamStrategy::Rr)]));
    assert_eq!(
        strategy_pick_seq(&set, "default", 7),
        vec!["a", "b", "c", "a", "b", "c", "a"]
    );
}

#[test]
fn rr_cursor_does_not_advance_on_single_candidate() {
    let set = upstream_set(&["a", "b", "c"], 0)
        .with_group_strategies(strategies(&[("default", UpstreamStrategy::Rr)]));

    // 只选一次：游标停在 1。选满三圈会让游标回到 3 的倍数，错误推进与
    // 错误重置都会得到同一个序列，测不出回归。
    assert_eq!(strategy_pick_seq(&set, "default", 1), vec!["a"]);

    // 把 a、c 判死，候选只剩 b：走 pick_by_strategy 的提前返回，游标不动
    let a = set.find_by_id("a").unwrap();
    let c = set.find_by_id("c").unwrap();
    a.penalize_by_health();
    c.penalize_by_health();
    let picked = set.pick_from_group("default", false).unwrap();
    assert_eq!(picked.id, "b");
    a.clear_health_penalty();
    c.clear_health_penalty();

    // 恢复后从游标 1 继续：b, c, a。错误重置（0）得到 a,b,c，
    // 错误推进（2）得到 c,a,b —— 两种回归都能被区分。
    assert_eq!(strategy_pick_seq(&set, "default", 3), vec!["b", "c", "a"]);
}

#[test]
fn random_strategy_ignores_scores() {
    let set = upstream_set(&["a", "b"], 0)
        .with_group_strategies(strategies(&[("default", UpstreamStrategy::Random)]));
    for u in set.iter() {
        set_tcp_score(u, if u.id == "a" { 900 } else { 100 });
    }
    let mut counts: HashMap<String, usize> = HashMap::new();
    for _ in 0..400 {
        *counts.entry(set.pick().unwrap().id.clone()).or_insert(0) += 1;
    }
    // 均匀随机：低分链路应拿到接近一半的选中次数，而不是被高分链路挤掉
    assert!(
        counts.get("b").copied().unwrap_or(0) > 100,
        "低分链路几乎没被选中: {counts:?}"
    );
}

#[test]
fn best_strategy_always_picks_top_score() {
    let set = upstream_set(&["a", "b"], 0)
        .with_group_strategies(strategies(&[("default", UpstreamStrategy::Best)]));
    for u in set.iter() {
        set_tcp_score(u, if u.id == "a" { 200 } else { 900 });
    }
    for _ in 0..50 {
        assert_eq!(set.pick().unwrap().id, "b");
    }
}

#[test]
fn draw_weights_are_squared_not_linear() {
    // 75 vs 225（gain 3）：平方权重 5625 : 50625 = 1:9。
    //
    // 抓线性权重回归靠两条断言，缺一不可：
    // 1. 总权重：平方 56250，线性只有 300；
    // 2. 边界：rand = 5624 必须落在下标 0。线性权重下（总 300）5624 % 300 = 224，
    //    已经跨过 75 的分界落到下标 1，断言失败。
    // 单看 rand = 5625 不够——取模后线性权重也可能恰好落到下标 1。
    let scores = [75, 225];
    let total = squared_weight_total(&scores);
    assert_eq!(total, 56_250, "平方权重的总权重");
    assert_eq!(draw_index_by_squared_score(&scores, total, 0), Some(0));
    assert_eq!(
        draw_index_by_squared_score(&scores, total, 5_624),
        Some(0),
        "5624 < 5625：平方权重下仍在下标 0 的区间里"
    );
    assert_eq!(draw_index_by_squared_score(&scores, total, 5_625), Some(1));
    assert_eq!(
        draw_index_by_squared_score(&scores, total, total - 1),
        Some(1)
    );

    // 分数全零：没有可加权项，交由调用方退化处理
    assert_eq!(draw_index_by_squared_score(&[0, 0], 0, 0), None);
}

#[test]
fn squared_weight_total_saturates_instead_of_overflowing() {
    // 两条最高分候选的平方权重相加会溢 u64；饱和后不 panic、仍可抽签。
    let scores = [4_000_000_000u64, 4_000_000_000u64];
    let total = squared_weight_total(&scores);
    assert_eq!(total, u64::MAX);
    assert_eq!(draw_index_by_squared_score(&scores, total, 0), Some(0));
    assert_eq!(
        draw_index_by_squared_score(&scores, total, total - 1),
        Some(1)
    );

    // 单个权重本身溢出也被饱和
    assert_eq!(squared_weight_total(&[u64::MAX]), u64::MAX);
}

#[test]
fn weighted_without_scores_is_uniform_when_gains_are_equal() {
    // 关闭评分时所有链路停在基础分：gain 相同 → 平方权重相同 → 组内均匀随机
    let set = upstream_set(&["a", "b"], 0);
    for u in set.iter() {
        set_tcp_score(u, DEFAULT_SCORE);
    }
    let mut counts: HashMap<String, usize> = HashMap::new();
    for _ in 0..400 {
        *counts.entry(set.pick().unwrap().id.clone()).or_insert(0) += 1;
    }
    assert!(
        counts.get("a").copied().unwrap_or(0) > 100 && counts.get("b").copied().unwrap_or(0) > 100,
        "gain 相同时应均摊: {counts:?}"
    );
}

#[test]
fn weighted_without_scores_still_follows_gain() {
    // 同为基础分，但 gain 不同 → 平方加权仍然生效，不是"均匀随机"。
    // 注意 set_tcp_score 会把链路标记为已测量，因此这里没有 5% 探索干扰，
    // 期望命中率就是平方权重的 90%；线性权重只有 75%，用 82% 作分界。
    let items = vec![
        Upstream::new(
            "plain",
            "127.0.0.1:1080".parse().unwrap(),
            vec!["default".to_string()],
            1.0,
        ),
        Upstream::new(
            "boosted",
            "127.0.0.1:1081".parse().unwrap(),
            vec!["default".to_string()],
            3.0,
        ),
    ];
    let set = UpstreamSet::new(items, 0, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();
    for u in set.iter() {
        set_tcp_score(u, DEFAULT_SCORE);
    }

    let mut boosted = 0usize;
    let rounds = 1000;
    for _ in 0..rounds {
        if set.pick().unwrap().id == "boosted" {
            boosted += 1;
        }
    }
    // 权重 75² : (75×3)² = 1:9，期望 900/1000；线性权重只会到 750
    assert!(
        boosted > 820,
        "gain 3 的命中率应接近平方权重的 90%，实际 {boosted}/{rounds}"
    );
}

#[test]
fn exploration_precedes_sticky_on_unmeasured_links() {
    // 两条都未测量、分数全等、tolerance > 0：探索分支排在粘性之前，
    // 因此两个 id 都会出现。若哪天把探索挪到粘性之后，新链路会被粘性饿死，
    // 这条断言就会失败——这正是顺序契约。
    let set = upstream_set(&["a", "b"], 50);
    let mut seen = HashSet::new();
    for _ in 0..800 {
        seen.insert(set.pick().unwrap().id.clone());
    }
    assert_eq!(seen.len(), 2, "探索应能绕过粘性给新链路引流: {seen:?}");
}

#[test]
fn tolerance_keeps_sticky_even_without_scores() {
    // 关闭评分 + 非零容忍度：分数全等也仍然粘住当前链路
    let set = upstream_set(&["a", "b"], 50);
    for u in set.iter() {
        set_tcp_score(u, DEFAULT_SCORE);
    }
    let first = set.pick().unwrap().id.clone();
    for _ in 0..20 {
        assert_eq!(
            set.pick().unwrap().id,
            first,
            "tolerance > 0 时分数全等也应粘住"
        );
    }
}

#[test]
fn best_strategy_breaks_ties_randomly() {
    let set = upstream_set(&["a", "b"], 0)
        .with_group_strategies(strategies(&[("default", UpstreamStrategy::Best)]));
    for u in set.iter() {
        set_tcp_score(u, 500);
    }
    let mut seen = HashSet::new();
    for _ in 0..200 {
        seen.insert(set.pick().unwrap().id.clone());
    }
    assert_eq!(
        seen.len(),
        2,
        "同分时应随机打破，而不是固定选同一条: {seen:?}"
    );
}

#[test]
fn lru_strategy_cycles_least_recently_used() {
    let set = upstream_set(&["a", "b", "c"], 0)
        .with_group_strategies(strategies(&[("default", UpstreamStrategy::Lru)]));
    let ids = strategy_pick_seq(&set, "default", 4);
    let mut first_round = ids[..3].to_vec();
    first_round.sort();
    assert_eq!(first_round, vec!["a", "b", "c"], "首轮应覆盖全部链路");
    assert_eq!(ids[3], ids[0], "第 4 次应回到最久未使用的链路");
}

#[test]
fn least_conn_prefers_idle_upstream() {
    let set = upstream_set(&["a", "b"], 0)
        .with_group_strategies(strategies(&[("default", UpstreamStrategy::LeastConn)]));
    let a = set.find_by_id("a").unwrap();
    let t1 = a.track(1);
    let t2 = a.track(2);
    assert_eq!(a.active_conns(), 2);
    for _ in 0..10 {
        assert_eq!(set.pick().unwrap().id, "b");
    }

    drop(t1);
    drop(t2);
    assert_eq!(a.active_conns(), 0);
    let mut counts: HashMap<String, usize> = HashMap::new();
    for _ in 0..200 {
        *counts.entry(set.pick().unwrap().id.clone()).or_insert(0) += 1;
    }
    assert!(
        counts.get("a").copied().unwrap_or(0) > 40,
        "负载相同时两条链路都应被选中: {counts:?}"
    );
}

#[test]
fn group_strategy_override_applies() {
    let items = vec![
        upstream_with_groups("a", vec!["default".to_string(), "office".to_string()]),
        upstream_with_groups("b", vec!["default".to_string(), "office".to_string()]),
        upstream_with_groups("c", vec!["office".to_string()]),
    ];
    let set = UpstreamSet::new(items, 0, 40, DEFAULT_QUIC_STALE_SECS, 0)
        .unwrap()
        .with_group_strategies(strategies(&[
            ("default", UpstreamStrategy::Random),
            ("office", UpstreamStrategy::Rr),
        ]));

    assert_eq!(set.strategy_for("default"), UpstreamStrategy::Random);
    assert_eq!(set.strategy_for("office"), UpstreamStrategy::Rr);
    assert_eq!(
        strategy_pick_seq(&set, "office", 3),
        vec!["a", "b", "c"],
        "office 组应走轮询"
    );
}

#[test]
fn penalized_upstream_skipped_when_alternative_exists() {
    let set = upstream_set(&["a", "b"], 0)
        .with_group_strategies(strategies(&[("default", UpstreamStrategy::Rr)]));
    set.find_by_id("a").unwrap().penalize();
    for _ in 0..4 {
        assert_eq!(set.pick().unwrap().id, "b");
    }

    // 全组都在冷却期时不做过滤，否则整组直接不可用
    set.find_by_id("b").unwrap().penalize();
    assert!(set.pick().is_some());
}

#[test]
fn penalize_cooldown_expires() {
    let up = upstream("a");
    // 固定基准，精确断言边界：冷却按单调毫秒计时，与墙钟无关
    let base = 1_000_000u64;
    assert!(!up.is_penalized_at(base));

    up.penalize_at(base);
    assert!(up.is_penalized_at(base));
    assert!(
        up.is_penalized_at(base + PENALIZE_COOLDOWN_MS - 1),
        "不到冷却时长仍应避让"
    );
    assert!(
        !up.is_penalized_at(base + PENALIZE_COOLDOWN_MS),
        "恰好到期即回池"
    );
}

#[test]
fn concurrent_penalize_keeps_the_latest_deadline() {
    let up = upstream("a");
    let base = 1_000_000u64;

    // 较晚的失败先写入，较早的失败后写入：截止时间必须留在更晚的那个
    up.penalize_at(base + 1_000);
    up.penalize_at(base);

    assert!(
        up.is_penalized_at(base + PENALIZE_COOLDOWN_MS),
        "较早的调用不得把冷却截短"
    );
    assert!(!up.is_penalized_at(base + 1_000 + PENALIZE_COOLDOWN_MS));
}

#[test]
fn health_recovery_only_clears_its_own_cooldown() {
    let up = upstream("a");
    let now = mono_ms();

    // 健康检查判死 → 恢复：解除
    up.penalize_by_health();
    assert!(up.is_penalized_at(now));
    up.clear_health_penalty();
    assert!(!up.is_penalized_at(now));

    // 业务失败 → 健康检查恢复：不得解除业务设置的冷却
    up.penalize();
    up.clear_health_penalty();
    assert!(
        up.is_penalized_at(now),
        "健康检查恢复不应替业务连接失败解除冷却"
    );
}

#[test]
fn health_dead_state_is_sticky_until_a_successful_check() {
    let up = upstream("a");
    let far_future = mono_ms() + PENALIZE_COOLDOWN_MS * 1000;

    up.penalize_by_health();
    assert!(
        up.is_penalized_at(far_future),
        "健康判死没有 TTL，不能因为时间流逝自动回池"
    );

    up.clear_health_penalty();
    assert!(!up.is_penalized_at(far_future), "成功探测后才回池");
}

#[test]
fn health_dead_link_is_avoided_until_cleared() {
    // 组内还有健康候选时一律避让判死链路；全组判死时回退到完整候选池
    let set = upstream_set(&["a", "b"], 0)
        .with_group_strategies(strategies(&[("default", UpstreamStrategy::Rr)]));
    let a = set.find_by_id("a").unwrap();
    let b = set.find_by_id("b").unwrap();

    a.penalize_by_health();
    for _ in 0..6 {
        assert_eq!(set.pick().unwrap().id, "b", "判死链路应被避开");
    }

    b.penalize_by_health();
    assert!(set.pick().is_some(), "全组判死时应回退到完整候选池");

    // a 解除判死后应是唯一未被避让的候选（b 仍判死），轮到它接流量
    a.clear_health_penalty();
    assert_eq!(set.pick().unwrap().id, "a", "恢复后的链路应重新参与选路");
}

#[test]
fn health_recovery_keeps_business_cooldown_interleaved() {
    // 交错场景：健康检查只失败一次（未达阈值、没设置冷却），随后业务连接失败
    // 设置冷却，下一轮健康检查成功。不能把业务设置的冷却一起清掉。
    let up = upstream("a");
    let now = mono_ms();

    up.health_failures.store(1, Ordering::Relaxed); // 未达阈值的失败
    up.penalize(); // 业务连接失败
    up.clear_health_penalty(); // 健康检查本轮成功
    assert!(
        up.is_penalized_at(now),
        "未达阈值的健康检查失败不应成为解除业务冷却的依据"
    );

    // 反过来：健康检查确实判死过，之后业务也失败，恢复只清健康检查那份
    up.penalize_by_health();
    up.penalize();
    up.clear_health_penalty();
    assert!(up.is_penalized_at(now), "业务失败设置的冷却仍在");
}

#[test]
fn track_prunes_dead_entries() {
    // 采样任务每 2 秒才清理一次，两次之间大量短连接来去；track() 必须自己回收，
    // 否则 least_conn 的扫描成本会随历史连接数无界增长。
    let up = upstream("a");
    for _ in 0..1000 {
        drop(up.track(1));
    }
    assert_eq!(up.active_conns(), 0);
    assert!(
        up.lock_registry().len() < REGISTRY_PRUNE_EVERY as usize * 2,
        "死条目未被回收: {}",
        up.lock_registry().len()
    );
}

// ---------- effective_score ----------

#[test]
fn effective_score_default_gain() {
    let up = make_upstream("a");
    set_tcp_score(&up, 500);
    // gain=1.0, effective = 500 * 1.0 = 500
    assert_eq!(up.effective_score(), 500);
}

#[test]
fn effective_score_with_gain_2x() {
    let up = Upstream::new(
        "b",
        "127.0.0.1:1080".parse().unwrap(),
        vec!["default".to_string()],
        2.0,
    );
    set_tcp_score(&up, 500);
    assert_eq!(up.effective_score(), 1000);
}

#[test]
fn effective_score_with_gain_half() {
    let up = Upstream::new(
        "c",
        "127.0.0.1:1080".parse().unwrap(),
        vec!["default".to_string()],
        0.5,
    );
    set_tcp_score(&up, 1000);
    assert_eq!(up.effective_score(), 500);
}

#[test]
fn effective_score_clamped_lower_bound() {
    let up = Upstream::new(
        "d",
        "127.0.0.1:1080".parse().unwrap(),
        vec!["default".to_string()],
        0.001,
    );
    set_tcp_score(&up, 1);
    // 1 * 0.001 = 0.001, clamped to 1
    assert_eq!(up.effective_score(), 1);
}

#[test]
fn effective_score_clamped_upper_bound() {
    let up = Upstream::new(
        "e",
        "127.0.0.1:1080".parse().unwrap(),
        vec!["default".to_string()],
        100_000.0,
    );
    set_tcp_score(&up, 1000);
    // 1000 * 100000 = 100_000_000, clamped to 10_000_000
    assert_eq!(up.effective_score(), 10_000_000);
}

#[test]
fn effective_score_raw_score_unchanged() {
    let up = Upstream::new(
        "f",
        "127.0.0.1:1080".parse().unwrap(),
        vec!["default".to_string()],
        3.0,
    );
    set_tcp_score(&up, 500);
    assert_eq!(up.effective_score(), 1500);
    // raw score unchanged
    assert_eq!(up.score(), 500);
}

// ---------- gain selection influence ----------

#[test]
fn gain_affects_weighted_selection() {
    fastrand::seed(42);
    let items = vec![
        Upstream::new(
            "high",
            "127.0.0.1:1080".parse().unwrap(),
            vec!["default".to_string()],
            2.0,
        ),
        Upstream::new(
            "low",
            "127.0.0.1:1080".parse().unwrap(),
            vec!["default".to_string()],
            0.5,
        ),
    ];
    // same raw score
    for u in &items {
        set_tcp_score(u, 500);
    }
    let set = UpstreamSet::new(items, 0, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();

    // effective: high=1000, low=250
    // weight: high=1000000, low=62500, ratio ~16:1
    let mut high_count = 0u32;
    let mut low_count = 0u32;
    for _ in 0..1000 {
        let picked = set.pick().unwrap();
        if picked.id == "high" {
            high_count += 1;
        } else {
            low_count += 1;
        }
    }
    // high should be picked much more often than low
    assert!(
        high_count > low_count * 5,
        "high gain should be picked much more often: high={}, low={}",
        high_count,
        low_count
    );
}

#[test]
fn gain_affects_tolerance_comparison() {
    fastrand::seed(42);
    let items = vec![
        Upstream::new(
            "a",
            "127.0.0.1:1080".parse().unwrap(),
            vec!["default".to_string()],
            1.0,
        ),
        Upstream::new(
            "b",
            "127.0.0.1:1080".parse().unwrap(),
            vec!["default".to_string()],
            1.0,
        ),
    ];
    for u in &items {
        set_tcp_score(u, 500);
        set_quic_uplink(u, 500);
    }
    let set = UpstreamSet::new(items, 50, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();

    // sticky to "a"
    {
        let mut cur = set.current.lock().unwrap();
        cur.insert("default".to_string(), Some("a".to_string()));
    }

    // Set "b" gain=3.0 so effective=1500, "a" gain=1.0 effective=500
    // diff=1000 > tolerance=50, should switch
    let items2 = vec![
        Upstream::new(
            "a",
            "127.0.0.1:1080".parse().unwrap(),
            vec!["default".to_string()],
            1.0,
        ),
        Upstream::new(
            "b",
            "127.0.0.1:1080".parse().unwrap(),
            vec!["default".to_string()],
            3.0,
        ),
    ];
    for u in &items2 {
        set_tcp_score(u, 500);
        set_quic_uplink(u, 500);
    }
    let set2 = UpstreamSet::new(items2, 50, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();
    {
        let mut cur = set2.current.lock().unwrap();
        cur.insert("default".to_string(), Some("a".to_string()));
    }
    // a effective=500, b effective=1500, diff=1000 > 50
    let picked = set2.pick().unwrap();
    assert_eq!(picked.id, "b", "should switch due to higher gain");
}

// ---------- QUIC 衰减逻辑一致性 ----------

/// 手动设置 QUIC 分数和时间戳（绕过冷却）
fn set_quic_uplink_at(up: &Upstream, score: u32, last_update: u64) {
    up.quic_uplink_score.store(score, Ordering::Relaxed);
    up.quic_uplink_last_update_secs
        .store(last_update, Ordering::Relaxed);
}

fn set_quic_downlink_at(up: &Upstream, score: u32, last_update: u64) {
    up.quic_downlink_score.store(score, Ordering::Relaxed);
    up.quic_downlink_last_update_secs
        .store(last_update, Ordering::Relaxed);
}

#[test]
fn quic_score_effective_at_averages_both_links() {
    let up = make_upstream("decay_test");
    let now = 1_000_000;

    set_tcp_score(&up, 500);
    set_quic_uplink_at(&up, 800, now);
    set_quic_downlink_at(&up, 600, now);

    let quic_eff = up.quic_score_effective_at(now);
    assert_eq!(quic_eff, 700, "expected (800+600)/2 = 700");

    // 验证综合分
    let score = up.score_at(now);
    assert_eq!(score, 580, "expected (500*60 + 700*40)/100 = 580");
}

#[test]
fn quic_score_effective_at_with_stale() {
    let up = make_upstream("stale_test");
    let now = 1_000_000;
    let old = now - DEFAULT_QUIC_STALE_SECS - 10;

    set_tcp_score(&up, 500);
    set_quic_uplink_at(&up, 800, old);
    set_quic_downlink_at(&up, 600, old);

    let quic_eff = up.quic_score_effective_at(now);
    // 超过过期阈值，应该降到 MINIMAL_SCORE
    assert_eq!(quic_eff, MINIMAL_SCORE, "expected MINIMAL_SCORE when stale");
}

#[test]
fn quic_score_effective_at_partial_decay() {
    let up = make_upstream("partial_decay");
    let now = 1_000_000;
    // 90 秒前更新（半衰期）
    let half_stale = now - DEFAULT_QUIC_STALE_SECS / 2;

    set_tcp_score(&up, 500);
    set_quic_uplink_at(&up, 800, half_stale);
    set_quic_downlink_at(&up, 800, half_stale);

    let quic_eff = up.quic_score_effective_at(now);
    // 半衰期：800 * 0.5 = 400
    assert_eq!(quic_eff, 400, "expected 800 * 0.5 = 400 at half stale");
}

#[test]
fn score_at_consistent_with_quic_effective() {
    let up = make_upstream("consistency_test");
    let now = 1_000_000;

    set_tcp_score(&up, 500);
    set_quic_uplink_at(&up, 800, now);

    let quic_eff = up.quic_score_effective_at(now);
    let score = up.score_at(now);

    // 只有 uplink 有效，quic = uplink = 800
    assert_eq!(quic_eff, 800);
    // (500 * 60 + 800 * 40) / 100 = 620
    assert_eq!(score, 620);
}

// ---------- effective_score_at ----------

#[test]
fn effective_score_at_uses_fixed_time() {
    let up = make_upstream("time_consistent");
    let now = 1_000_000;

    set_tcp_score(&up, 500);
    set_quic_uplink_at(&up, 500, now);

    let eff_at = up.effective_score_at(now);
    let score = up.score_at(now);

    // effective_score = score * gain = 500 * 1.0 = 500
    assert_eq!(eff_at, score as u64);
}

// ---------- interval_secs = 0 ----------

#[tokio::test]
async fn score_printer_exits_on_zero_interval() {
    let up = make_upstream("test");
    let upstreams = vec![up];
    let cancel = CancellationToken::new();

    // interval_secs = 0 应该立即返回
    let result = tokio::time::timeout(
        Duration::from_millis(100),
        run_score_printer(upstreams, 0, cancel),
    )
    .await;
    assert!(
        result.is_ok(),
        "should exit immediately when interval_secs = 0"
    );
}

#[tokio::test]
async fn score_printer_exits_on_cancel() {
    let up = make_upstream("test");
    let upstreams = vec![up];
    let cancel = CancellationToken::new();

    let cancel_clone = cancel.clone();
    let handle = tokio::spawn(async move {
        run_score_printer(upstreams, 5, cancel_clone).await;
    });

    // 立即取消，任务进入 select! 后会发现取消状态
    cancel.cancel();

    // 验证：1) 一秒内退出 2) 没有 panic
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("task should exit within timeout")
        .expect("task should not panic");
}

// ---------- format_score_table ----------

#[test]
fn score_table_renders_flags_columns_and_alignment() {
    let poe_default = vec!["poe".to_string(), "default".to_string()];
    let youtube = vec!["youtube".to_string()];
    let gemini = vec!["gemini".to_string()];
    let no_group: Vec<String> = Vec::new();
    let rows = vec![
        UpstreamScoreSnapshot {
            id: "fast",
            alias: None,
            tcp_raw: 942,
            tcp_init: true,
            quic_up_raw: 40,
            quic_up_age: 0,
            quic_up_init: true,
            quic_down_raw: 40,
            quic_down_age: 0,
            quic_down_init: true,
            rate_mibs: Some(12.345),
            eff_score: 491,
            gain: 0.85,
            groups: &poe_default,
            stale_secs: 180,
        },
        UpstreamScoreSnapshot {
            id: "stale_link",
            alias: None,
            tcp_raw: 75,
            tcp_init: true,
            quic_up_raw: 498,
            quic_up_age: 200,
            quic_up_init: true,
            quic_down_raw: 498,
            quic_down_age: 200,
            quic_down_init: true,
            rate_mibs: Some(0.5),
            eff_score: 212,
            gain: 1.1,
            groups: &youtube,
            stale_secs: 180,
        },
        UpstreamScoreSnapshot {
            id: "down_only",
            alias: None,
            tcp_raw: 75,
            tcp_init: false,
            quic_up_raw: 75,
            quic_up_age: 0,
            quic_up_init: false,
            quic_down_raw: 108,
            quic_down_age: 47,
            quic_down_init: true,
            rate_mibs: None,
            eff_score: 54,
            gain: 1.0,
            groups: &no_group,
            stale_secs: 180,
        },
        UpstreamScoreSnapshot {
            id: "up_only",
            alias: None,
            tcp_raw: 75,
            tcp_init: true,
            quic_up_raw: 301,
            quic_up_age: 47,
            quic_up_init: true,
            quic_down_raw: 75,
            quic_down_age: 0,
            quic_down_init: false,
            rate_mibs: Some(3.0),
            eff_score: 173,
            gain: 1.0,
            groups: &gemini,
            stale_secs: 180,
        },
        UpstreamScoreSnapshot {
            id: "no_sample",
            alias: None,
            tcp_raw: DEFAULT_SCORE,
            tcp_init: false,
            quic_up_raw: DEFAULT_SCORE,
            quic_up_age: 0,
            quic_up_init: false,
            quic_down_raw: DEFAULT_SCORE,
            quic_down_age: 0,
            quic_down_init: false,
            rate_mibs: None,
            eff_score: DEFAULT_SCORE as u64,
            gain: 1.0,
            groups: &poe_default,
            stale_secs: 180,
        },
    ];

    let table = format_score_table(&rows);
    let lines: Vec<&str> = table.lines().collect();
    assert_eq!(lines.len(), 6);

    // 所有行等宽，保证表头与各数值列对齐
    assert!(
        lines
            .iter()
            .all(|l| l.chars().count() == lines[0].chars().count()),
        "rows must share the same width:\n{table}"
    );
    assert!(lines[0].contains("flags") && lines[0].contains("score"));
    assert!(lines[0].contains("rate") && lines[0].contains("grp"));

    let fast: Vec<&str> = lines[1].split_whitespace().collect();
    assert_eq!(
        fast,
        [
            "fast",
            "TUD",
            "491",
            "942",
            "40",
            "40",
            "103.56",
            "0.85",
            "0",
            "poe,default"
        ]
    );

    // 超过 stale 阈值追加 !
    let stale: Vec<&str> = lines[2].split_whitespace().collect();
    assert_eq!(stale[1], "TUD!");
    assert_eq!(stale[5], "498");
    assert_eq!(stale[8], "200");

    // 只有下行样本：flags 无 T/U，age 固定 上行/下行 两段，`-` 占位
    let down_only: Vec<&str> = lines[3].split_whitespace().collect();
    assert_eq!(down_only[1], "D");
    assert_eq!(down_only[6], "-");
    assert_eq!(down_only[8], "-/47");

    // 只有上行样本：不能与"上下行同为 47 秒"混淆
    let up_only: Vec<&str> = lines[4].split_whitespace().collect();
    assert_eq!(up_only[1], "TU");
    assert_eq!(up_only[8], "47/-");

    // 无任何样本
    let no_sample: Vec<&str> = lines[5].split_whitespace().collect();
    assert_eq!(no_sample[1], "?");
    assert_eq!(no_sample[6], "-");
    assert_eq!(no_sample[8], "-");

    // 不属于任何组时与 rate/age 一致，用 `-` 占位
    assert_eq!(down_only[9], "-");
    assert_eq!(fast[9], "poe,default");
}

#[test]
fn score_table_shows_alias_column_only_when_configured() {
    fn snapshot<'a>(
        id: &'a str,
        alias: Option<&'a str>,
        groups: &'a [String],
    ) -> UpstreamScoreSnapshot<'a> {
        UpstreamScoreSnapshot {
            id,
            alias,
            tcp_raw: 500,
            tcp_init: true,
            quic_up_raw: 500,
            quic_up_age: 0,
            quic_up_init: true,
            quic_down_raw: 500,
            quic_down_age: 0,
            quic_down_init: true,
            rate_mibs: None,
            eff_score: 500,
            gain: 1.0,
            groups,
            stale_secs: 180,
        }
    }

    let groups = vec!["default".to_string()];

    // 一条 alias 都没有时整列省略，避免小屏路由上白占宽度
    let table = format_score_table(&[snapshot("combine_p20820", None, &groups)]);
    assert!(
        !table.contains("alias"),
        "unexpected alias column:\n{table}"
    );

    // 只要有一条配置了 alias，整列出现；未配置的行用 `-` 占位
    let table = format_score_table(&[
        snapshot("combine_p20820", Some("hk-01"), &groups),
        snapshot("combine_p20818", None, &groups),
    ]);
    let lines: Vec<&str> = table.lines().collect();
    assert!(lines[0].contains("alias"));
    assert!(
        lines
            .iter()
            .all(|l| l.chars().count() == lines[0].chars().count()),
        "rows must share the same width:\n{table}"
    );
    // alias 是最后一列，未配置 alias 的行用 `-` 占位
    assert_eq!(lines[1].split_whitespace().last(), Some("hk-01"));
    assert_eq!(lines[2].split_whitespace().last(), Some("-"));
}

// ---------- per-connection rate / relative scoring ----------

#[test]
fn byte_weighted_rate_tracks_the_fattest_connection() {
    let mib = 1024 * 1024u128;
    let kib = 1024u128;

    // 单连接：退化为它自己的速率
    assert!((byte_weighted_mib_per_sec(2 * mib, (2 * mib) * (2 * mib), 1) - 2.0).abs() < 1e-9);

    // 10 条各 1MiB/s：仍是 1MiB/s，不随并发数放大
    let d = mib;
    let (sum_d, sum_sq) = (10 * d, 10 * d * d);
    assert!((byte_weighted_mib_per_sec(sum_d, sum_sq, 1) - 1.0).abs() < 1e-9);

    // 1 条 2MiB/s + 9 条 5KiB/s：接近那条大流，而不是被拉低到 0.2
    let big = 2 * mib;
    let small = 5 * kib;
    let (sum_d, sum_sq) = (big + 9 * small, big * big + 9 * small * small);
    let r = byte_weighted_mib_per_sec(sum_d, sum_sq, 1);
    assert!(
        r > 1.9 && r < 2.0,
        "fat connection should dominate, got {r}"
    );

    // 无数据时不除零
    assert_eq!(byte_weighted_mib_per_sec(0, 0, 0), 0.0);
}

#[test]
fn unmeasured_cap_follows_group_best() {
    // 组内没有实测样本：用默认上限，让未测量链路彼此公平竞争
    assert_eq!(unmeasured_cap_for(None), UNMEASURED_SCORE_CAP);
    // 组内最佳实测 979 → 上限 326，平方加权下实测链路约拿 2/3 权重
    assert_eq!(unmeasured_cap_for(Some(979)), 979 / 3);
    // 组内唯一实测链路很差（18 分）：落到下限，否则探索空间被彻底掐死
    assert_eq!(unmeasured_cap_for(Some(18)), MIN_UNMEASURED_SCORE_CAP);
    // 不超过默认上限
    assert_eq!(unmeasured_cap_for(Some(10_000)), UNMEASURED_SCORE_CAP);
}

#[test]
fn probe_only_score_is_capped_until_throughput_is_measured() {
    let up = Upstream::new(
        "probe_only",
        "127.0.0.1:20808".parse().unwrap(),
        vec!["poe".to_string()],
        1.0,
    );
    up.set_quic_weight(100); // 让综合分完全由 quic 决定
    up.quic_downlink_score.store(1000, Ordering::Relaxed);
    up.quic_downlink_last_update_secs
        .store(now_secs(), Ordering::Relaxed);

    // 只有探针分：被限幅，不能拿到满权重
    assert_eq!(up.score(), UNMEASURED_SCORE_CAP);
    assert!(!up.tcp_score_initialized());

    // 有了真实吞吐样本后不再受限
    up.tcp_score.store(900, Ordering::Relaxed);
    up.tcp_score_initialized.store(true, Ordering::Relaxed);
    assert_eq!(up.score(), 1000);
}

#[test]
fn tcp_score_without_sample_keeps_old_value() {
    // 本轮无样本 = 无新证据，必须保留旧值（返回 None），不能当成 0 分
    assert_eq!(next_tcp_score(977, true, None), None);
    assert_eq!(next_tcp_score(0, false, None), None);
    // 首次拿到样本直接采用，不被默认分稀释
    assert_eq!(next_tcp_score(DEFAULT_SCORE, false, Some(800)), Some(800));
    // 已有样本时缓慢跟随，1/8 步长
    assert_eq!(next_tcp_score(800, true, Some(0)), Some(700));
    assert_eq!(next_tcp_score(0, true, Some(800)), Some(100));
    // 四舍五入：差值小于 8 时也要动，不能因整除截断卡死
    assert_eq!(next_tcp_score(993, true, Some(1000)), Some(994));
    assert_eq!(next_tcp_score(994, true, Some(1000)), Some(995));
}

#[test]
fn rate_ema_overrides_stale_sample_instead_of_blending() {
    // 新鲜样本：50/50 混合
    assert!((blend_rate_mibs(2.0, 100, 110, 480, 4.0) - 3.0).abs() < 1e-9);
    // 首次采样（从未更新过）：直接覆盖
    assert!((blend_rate_mibs(0.0, 0, 110, 480, 4.0) - 4.0).abs() < 1e-9);
    // 旧值已过期：直接覆盖，不被几小时前的速率拉偏一半
    assert!((blend_rate_mibs(2.0, 100, 100 + 480, 480, 4.0) - 4.0).abs() < 1e-9);
}

/// 速率记录与评分口径无关：绝对模式下分数表的 rate 列也必须有值。
///
/// 用一个真实的 loopback TCP 连接产生 `tcpi_bytes_received` 增量，靠暂停的
/// 虚拟时钟驱动采样周期。两处同步都不能省：
/// - 写数据前必须确认首轮基线已建立，否则首轮可能把 64 KiB 直接当成基线，增量恒为 0；
/// - 写完后必须在对端读出来，`read_exact` 返回才证明字节已计入 `tcpi_bytes_received`，
///   不能依赖 loopback 的投递时机（`write` 只保证进了发送缓冲）。
///
/// 环境读不到 `TCP_INFO` 时直接跳过：qemu-user 不支持结构体型 socket 选项，
/// cross 的 ARM 测试矩阵全部跑在 qemu 里。
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn rate_is_recorded_in_absolute_mode() {
    use std::os::fd::AsRawFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 轮询等待条件成立，期间不推进时钟；只给有限轮调度机会，超时直接失败。
    async fn wait_until(mut cond: impl FnMut() -> bool, what: &str) {
        for _ in 0..128 {
            if cond() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("等待超时：{what}");
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut server, _) = listener.accept().await.unwrap();

    if skip_without_tcp_info(client.as_raw_fd()) {
        return;
    }

    let up = Upstream::new("abs", addr, vec!["default".to_string()], 1.0);
    let _token = up.track(client.as_raw_fd());
    let cancel = CancellationToken::new();
    let task = tokio::spawn(Arc::clone(&up).run_score_task(false, cancel.clone()));

    // 首轮只建立字节基线：`last_check_secs` 被写入即说明这一轮跑过且 get_tcp_info 成功。
    tokio::time::advance(Duration::from_secs(2)).await;
    wait_until(
        || up.last_check_secs.load(Ordering::Relaxed) > 0,
        "首轮采样未执行",
    )
    .await;

    // 让下行真的收到字节，下一轮才有增量
    server.write_all(&[0u8; 64 * 1024]).await.unwrap();
    let mut sink = vec![0u8; 64 * 1024];
    client.read_exact(&mut sink).await.unwrap();

    tokio::time::advance(Duration::from_secs(2)).await;
    wait_until(
        || up.throughput_updated_secs.load(Ordering::Relaxed) > 0,
        "绝对模式未记录速率",
    )
    .await;

    cancel.cancel();
    let _ = task.await;

    assert!(
        load_f64(&up.throughput_rate_mibs) > 0.0,
        "绝对模式必须写入实测速率"
    );
    assert!(up.tcp_score_initialized(), "绝对模式仍应写 TCP 分");
}

#[test]
fn fd_sample_first_read_only_establishes_baseline() {
    // 新连接第一次采样时可能一个字节都没收到，0 必须是合法基线，
    // 不能被当成"未初始化"而把后续突发永久跳过。
    let sample = FdSample {
        fd: std::sync::Mutex::new(None),
        last_recv: AtomicU64::new(UNINIT_BYTES),
        last_acked: AtomicU64::new(UNINIT_BYTES),
    };
    assert_eq!(sample.last_recv.swap(0, Ordering::Relaxed), UNINIT_BYTES);
    assert_eq!(sample.last_recv.swap(2 * 1024 * 1024, Ordering::Relaxed), 0);
}

#[test]
fn relative_score_is_normalized_per_group() {
    let groups = vec!["poe".to_string(), "youtube".to_string()];
    let max_rate: HashMap<String, f64> = [
        // poe 组最强 10MiB/s，youtube 组最强 2MiB/s
        ("poe".to_string(), 10.0),
        ("youtube".to_string(), 2.0),
    ]
    .into_iter()
    .collect();
    // 同一速率在两组里的相对分不同：2MiB/s 在 poe 是 200，在 youtube 是 1000
    assert_eq!(
        avg_relative_over_groups(&groups, |g| max_rate
            .get(g)
            .map(|max| relative_score(2.0, *max))),
        Some((200 + 1000) / 2)
    );
    // 不在任何组里时没有相对分
    assert_eq!(avg_relative_over_groups(&[], |_| Some(500)), None);
    // 组内无 max（无样本）时返回 None，而不是 0
    let empty: HashMap<String, f64> = HashMap::new();
    assert_eq!(
        avg_relative_over_groups(&groups, |g| empty
            .get(g)
            .map(|max| relative_score(1.0, *max))),
        None
    );
}

#[test]
fn group_max_ema_ignores_empty_rounds() {
    let mut map: HashMap<String, f64> = HashMap::new();
    update_group_max_ema(&mut map, "poe", 10.0);
    assert_eq!(map.get("poe"), Some(&10.0));
    // 本轮无样本不得把 max 拉向 0
    update_group_max_ema(&mut map, "poe", 0.0);
    assert_eq!(map.get("poe"), Some(&10.0));
    // 有样本时按 9:1 向新值靠拢
    update_group_max_ema(&mut map, "poe", 20.0);
    assert!((map["poe"] - 11.0).abs() < 1e-9);
}

// ---------- PickStats ----------
#[test]
fn pick_stats_record_and_count() {
    let ids: Vec<String> = ["vmshell", "vmshell_1444"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let stats = PickStats::new(1800, ids);
    stats.record_at(100, 0);
    stats.record_at(101, 0);
    stats.record_at(102, 1);
    let counts = stats.counts();
    assert_eq!(counts.len(), 2);
    // 按次数降序
    assert_eq!(counts[0], ("vmshell".to_string(), 2));
    assert_eq!(counts[1], ("vmshell_1444".to_string(), 1));
}

#[test]
fn pick_stats_bucket_eviction() {
    // 桶宽 10 秒，窗口 30 秒
    let ids: Vec<String> = ["bbr", "brutal"].iter().map(|s| s.to_string()).collect();
    let stats = PickStats::new(30, ids);

    // t=1：0-9 秒桶，bbr 两次
    stats.record_at(1, 0);
    stats.record_at(8, 0);
    // t=12：10-19 秒桶，brutal 一次
    stats.record_at(12, 1);
    assert_eq!(
        stats.counts(),
        vec![("bbr".to_string(), 2), ("brutal".to_string(), 1)]
    );

    // t=41：窗口 30 秒，0-9 秒桶应被淘汰（end=10 <= cutoff=11）
    stats.record_at(41, 1);
    assert_eq!(stats.counts(), vec![("brutal".to_string(), 2)]);
}

#[test]
fn pick_stats_cross_multiple_buckets() {
    let ids: Vec<String> = ["a"].iter().map(|s| s.to_string()).collect();
    let stats = PickStats::new(100, ids);

    // 跨越多个桶
    for t in [5, 15, 25, 35, 45] {
        stats.record_at(t, 0);
    }
    assert_eq!(stats.counts(), vec![("a".to_string(), 5)]);
}

#[test]
fn pick_stats_long_gap_clears_all() {
    let ids: Vec<String> = ["x"].iter().map(|s| s.to_string()).collect();
    let stats = PickStats::new(30, ids);

    stats.record_at(100, 0);
    assert_eq!(stats.counts(), vec![("x".to_string(), 1)]);

    // 长时间无 pick 后，一次 record 清除所有旧桶
    stats.record_at(200, 0);
    assert_eq!(stats.counts(), vec![("x".to_string(), 1)]);
}

#[test]
fn pick_stats_clock_rollback_uses_latest_bucket() {
    let ids: Vec<String> = ["a", "b"].iter().map(|s| s.to_string()).collect();
    let stats = PickStats::new(100, ids);

    // 正常记录到 t=50 桶
    stats.record_at(50, 0);
    stats.record_at(55, 0);
    // 时钟回拨到 t=30，应归入 t=50 桶而非创建新桶
    stats.record_at(30, 1);

    let counts = stats.counts();
    // 只有一个桶，两个 upstream 都在其中
    assert_eq!(counts.len(), 2);
    assert_eq!(counts[0], ("a".to_string(), 2));
    assert_eq!(counts[1], ("b".to_string(), 1));

    // 内部只应有一个桶
    let inner = stats.inner.lock().unwrap();
    assert_eq!(inner.buckets.len(), 1);
}

#[test]
fn upstream_set_with_pick_stats() {
    let items: Vec<_> = ["a", "b"].iter().map(|id| upstream(id)).collect();
    let set = UpstreamSet::new(items, 0, 40, DEFAULT_QUIC_STALE_SECS, 1800).unwrap();
    // 多次 pick 应该记录统计
    for _ in 0..10 {
        set.pick().unwrap();
    }
    let stats = set.pick_stats.as_ref().unwrap();
    let counts = stats.counts();
    let total: u64 = counts.iter().map(|(_, c)| *c).sum();
    assert_eq!(total, 10);
}

#[test]
fn upstream_set_disables_pick_stats_when_window_is_zero() {
    let items = vec![upstream("a")];
    let set = UpstreamSet::new(items, 0, 40, DEFAULT_QUIC_STALE_SECS, 0).unwrap();
    assert!(set.pick_stats.is_none());
}

#[test]
fn single_upstream_pick_records_stats() {
    let items = vec![upstream("solo")];
    let set = UpstreamSet::new(items, 0, 40, DEFAULT_QUIC_STALE_SECS, 1800).unwrap();
    for _ in 0..5 {
        set.pick().unwrap();
    }
    let stats = set.pick_stats.as_ref().unwrap();
    let counts = stats.counts();
    let total: u64 = counts.iter().map(|(_, c)| *c).sum();
    assert_eq!(total, 5, "single upstream picks must be recorded");
    assert_eq!(counts[0], ("solo".to_string(), 5));
    let cur = set.current.lock().unwrap();
    assert_eq!(
        cur.get("default"),
        Some(&Some("solo".to_string())),
        "single upstream must be recorded in current"
    );
}

#[test]
fn sticky_keep_pick_records_stats() {
    let items: Vec<_> = ["a", "b"].iter().map(|id| upstream(id)).collect();
    // 标记已初始化，避开 5% 探索路径（基于 fastrand 熵种子，逐平台抖动非确定性）
    for up in &items {
        set_tcp_score(up, 500);
        set_quic_uplink(up, 500);
    }
    let set = UpstreamSet::new(items, 1000, 40, DEFAULT_QUIC_STALE_SECS, 1800).unwrap();
    // 所有 upstream 同分，sticky 到 "a"
    {
        let mut cur = set.current.lock().unwrap();
        cur.insert("default".to_string(), Some("a".to_string()));
    }
    for _ in 0..5 {
        set.pick().unwrap();
    }
    let stats = set.pick_stats.as_ref().unwrap();
    let counts = stats.counts();
    let total: u64 = counts.iter().map(|(_, c)| *c).sum();
    assert_eq!(total, 5, "sticky keep picks must be recorded");
    assert_eq!(counts[0], ("a".to_string(), 5));
}

// ---------- probe_quality / relative_score ----------

#[test]
fn probe_quality_rejects_invalid() {
    assert_eq!(probe_quality(f64::NAN, 0.0, 1450), None);
    assert_eq!(probe_quality(-1.0, 0.0, 1450), None);
    assert_eq!(probe_quality(10.0, 1.5, 1450), None);
    assert_eq!(probe_quality(10.0, f64::INFINITY, 1450), None);
}

#[test]
fn probe_quality_bounded_0_to_1() {
    let q = probe_quality(10.0, 0.0, 1450).unwrap();
    assert!((0.0..=1.0).contains(&q));
    let q_worst = probe_quality(10_000.0, 1.0, 100).unwrap();
    assert!((0.0..=1.0).contains(&q_worst));
}

#[test]
fn probe_quality_monotonic_worse_metric_lower_score() {
    // RTT 增大 → 质量下降
    let good = probe_quality(10.0, 0.0, 1450).unwrap();
    let bad = probe_quality(300.0, 0.0, 1450).unwrap();
    assert!(good > bad, "higher RTT must lower quality");

    // 丢包增大 → 质量下降
    let no_loss = probe_quality(50.0, 0.0, 1450).unwrap();
    let high_loss = probe_quality(50.0, 0.2, 1450).unwrap();
    assert!(no_loss > high_loss, "higher loss must lower quality");

    // MTU 减小 → 质量下降
    let full_mtu = probe_quality(50.0, 0.0, 1400).unwrap();
    let low_mtu = probe_quality(50.0, 0.0, 800).unwrap();
    assert!(full_mtu > low_mtu, "lower MTU must lower quality");
}

#[test]
fn relative_score_mapping() {
    assert_eq!(relative_score(50.0, 100.0), 500);
    assert_eq!(relative_score(100.0, 100.0), 1000);
    assert_eq!(relative_score(200.0, 100.0), 1000); // 超过 max 时 clamp
    assert_eq!(relative_score(0.0, 100.0), 0);
    assert_eq!(relative_score(50.0, 0.0), 0); // max 为 0 时返回 0
}

#[test]
fn relative_score_scale_independent() {
    // 相对评分与绝对量纲无关：1 MiB/s 与 500 MiB/s 两种网络，
    // 只要比值相同，相对分相同（解决阈值固化问题）。
    assert_eq!(relative_score(1.0, 2.0), relative_score(500.0, 1000.0));
}

// ---------- 相对归一化的上下行分离 ----------

#[test]
fn set_probe_quality_keeps_directions_separate() {
    let up = Upstream::new(
        "u",
        "127.0.0.1:1".parse().unwrap(),
        vec!["g".to_string()],
        1.0,
    );
    up.set_probe_quality(0.9, Some("uplink"));
    up.set_probe_quality(0.1, Some("downlink"));
    assert!((load_f64(&up.probe_quality_up) - 0.9).abs() < 1e-9);
    assert!((load_f64(&up.probe_quality_down) - 0.1).abs() < 1e-9);

    // 再报一次下行，上行质量不得被覆盖
    up.set_probe_quality(0.3, Some("downlink"));
    assert!((load_f64(&up.probe_quality_up) - 0.9).abs() < 1e-9);
    assert!((load_f64(&up.probe_quality_down) - 0.3).abs() < 1e-9);

    // 缺 link 字段的旧报告按上行处理，同样不影响下行
    up.set_probe_quality(0.5, None);
    assert!((load_f64(&up.probe_quality_up) - 0.5).abs() < 1e-9);
    assert!((load_f64(&up.probe_quality_down) - 0.3).abs() < 1e-9);
}

#[test]
fn rescore_round_normalizes_directions_separately() {
    let now = now_secs();
    let a = Upstream::new(
        "a",
        "127.0.0.1:1".parse().unwrap(),
        vec!["g".to_string()],
        1.0,
    );
    let b = Upstream::new(
        "b",
        "127.0.0.1:2".parse().unwrap(),
        vec!["g".to_string()],
        1.0,
    );

    // 速率：a 是 b 的两倍
    for (up, rate) in [(&a, 2.0), (&b, 1.0)] {
        store_f64(&up.throughput_rate_mibs, rate);
        up.throughput_updated_secs.store(now, Ordering::Relaxed);
    }
    // 上行 a 好于 b，下行反过来 b 好于 a——单标量存不下这种信息
    a.set_probe_quality(0.4, Some("uplink"));
    a.set_probe_quality(0.01, Some("downlink"));
    b.set_probe_quality(0.2, Some("uplink"));
    b.set_probe_quality(0.02, Some("downlink"));

    let mut rate_ema = HashMap::new();
    let mut up_ema = HashMap::new();
    let mut down_ema = HashMap::new();
    rescore_round(
        &[Arc::clone(&a), Arc::clone(&b)],
        now,
        180,
        &mut rate_ema,
        &mut up_ema,
        &mut down_ema,
    );

    assert_eq!(a.tcp_score_raw(), 1000);
    assert_eq!(b.tcp_score_raw(), 500);
    assert_eq!(a.quic_uplink_score_raw(), 1000);
    assert_eq!(b.quic_uplink_score_raw(), 500);
    assert_eq!(b.quic_downlink_score_raw(), 1000);
    assert_eq!(a.quic_downlink_score_raw(), 500);
}

/// 新鲜度也按方向独立判断：上行有新鲜样本、下行样本过期时只更新上行。
/// 这是"两向都新鲜"与"两向都过期"之间的混合场景，最容易写成共用一份新鲜度。
#[test]
fn rescore_round_updates_only_the_fresh_direction() {
    let now = now_secs();
    let a = Upstream::new(
        "a",
        "127.0.0.1:1".parse().unwrap(),
        vec!["g".to_string()],
        1.0,
    );
    let b = Upstream::new(
        "b",
        "127.0.0.1:2".parse().unwrap(),
        vec!["g".to_string()],
        1.0,
    );

    // 上行：两条都新鲜，a 是 b 的两倍
    a.set_probe_quality(0.4, Some("uplink"));
    b.set_probe_quality(0.2, Some("uplink"));
    // 下行：只有 a 报过，且已超出过期阈值；b 从未报过
    a.set_probe_quality(0.05, Some("downlink"));
    a.probe_quality_down_secs
        .store(now.saturating_sub(10_000), Ordering::Relaxed);
    // 给原来两向下行分一个可辨识的值，便于断言"没被写"
    a.quic_downlink_score.store(111, Ordering::Relaxed);
    b.quic_downlink_score.store(222, Ordering::Relaxed);

    let mut rate_ema = HashMap::new();
    let mut up_ema = HashMap::new();
    let mut down_ema = HashMap::new();
    rescore_round(
        &[Arc::clone(&a), Arc::clone(&b)],
        now,
        180,
        &mut rate_ema,
        &mut up_ema,
        &mut down_ema,
    );

    assert_eq!(a.quic_uplink_score_raw(), 1000);
    assert_eq!(b.quic_uplink_score_raw(), 500);
    assert_eq!(a.quic_downlink_score_raw(), 111, "过期的下行样本不得写入");
    assert_eq!(b.quic_downlink_score_raw(), 222, "无样本的下行不得写入");
}

/// 惩罚会把 quic 分数与衰减时间戳一起重置，但"质量是否新鲜"必须看上报时间：
/// 否则一份几小时前的质量会被当成新样本，立刻把分数写回相对值。
#[test]
fn penalize_does_not_make_stale_quality_fresh() {
    let now = now_secs();
    let up = Upstream::new(
        "u",
        "127.0.0.1:1".parse().unwrap(),
        vec!["g".to_string()],
        1.0,
    );
    up.set_probe_quality(0.5, Some("uplink"));
    up.probe_quality_up_secs
        .store(now.saturating_sub(10_000), Ordering::Relaxed);

    up.penalize_at(mono_ms());
    let before = (up.quic_uplink_score_raw(), up.quic_downlink_score_raw());

    let mut rate_ema = HashMap::new();
    let mut up_ema = HashMap::new();
    let mut down_ema = HashMap::new();
    rescore_round(
        &[Arc::clone(&up)],
        now,
        180,
        &mut rate_ema,
        &mut up_ema,
        &mut down_ema,
    );

    assert_eq!(
        (up.quic_uplink_score_raw(), up.quic_downlink_score_raw()),
        before,
        "过期的质量上报不得被当成新样本"
    );
}

/// 回归：相对评分快照收集之后、写回之前若发生惩罚，旧快照不得把默认分写回。
#[test]
fn rescore_discards_writeback_after_penalty_mid_round() {
    let now = now_secs();
    let up = Upstream::new(
        "u",
        "127.0.0.1:1".parse().unwrap(),
        vec!["g".to_string()],
        1.0,
    );
    store_f64(&up.throughput_rate_mibs, 10.0);
    up.throughput_updated_secs.store(now, Ordering::Relaxed);
    up.set_probe_quality(0.9, Some("uplink"));
    up.set_probe_quality(0.9, Some("downlink"));

    let ups = [Arc::clone(&up)];
    let snaps = collect_rescore_snaps(&ups, now, 180);
    up.penalize_at(mono_ms());

    let mut rate_ema = HashMap::new();
    let mut up_ema = HashMap::new();
    let mut down_ema = HashMap::new();
    apply_rescore_snaps(&snaps, now, &mut rate_ema, &mut up_ema, &mut down_ema);

    assert_eq!(
        up.tcp_score_raw(),
        DEFAULT_SCORE,
        "惩罚后旧快照不得写回 tcp 分"
    );
    assert_eq!(
        up.quic_uplink_score_raw(),
        DEFAULT_SCORE,
        "惩罚后旧快照不得写回上行探针分"
    );
    assert_eq!(
        up.quic_downlink_score_raw(),
        DEFAULT_SCORE,
        "惩罚后旧快照不得写回下行探针分"
    );
    assert_eq!(
        up.throughput_updated_secs.load(Ordering::Relaxed),
        0,
        "惩罚清掉的新鲜度时间戳不得被旧快照恢复"
    );
    assert!(rate_ema.is_empty(), "已被惩罚的旧快照不应参与组 max EMA");
}

/// 回归：采样窗口期间发生惩罚时，预占的旧代数写回必须被丢弃；新代数的
/// 写回正常生效。
#[test]
fn sample_writeback_discarded_after_penalty_mid_window() {
    let now = now_secs();
    let up = Upstream::new(
        "u",
        "127.0.0.1:1".parse().unwrap(),
        vec!["g".to_string()],
        1.0,
    );
    let stale_epoch = up.score_epoch.load(Ordering::Acquire);
    up.penalize_at(mono_ms());
    assert_ne!(
        up.score_epoch.load(Ordering::Acquire),
        stale_epoch,
        "惩罚必须递增分数代数"
    );

    up.commit_sample_metrics(stale_epoch, false, now, 2, 50.0, 1024 * 1024, 1, 1, "1.00");
    assert_eq!(
        up.tcp_score_raw(),
        DEFAULT_SCORE,
        "旧代数的 tcp 写回应被丢弃"
    );
    assert_eq!(
        up.throughput_updated_secs.load(Ordering::Relaxed),
        0,
        "旧代数的速率时间戳写回应被丢弃"
    );

    let current_epoch = up.score_epoch.load(Ordering::Acquire);
    up.commit_sample_metrics(
        current_epoch,
        false,
        now + 1,
        2,
        50.0,
        1024 * 1024,
        1,
        1,
        "1.00",
    );
    assert!(
        up.tcp_score_raw() > DEFAULT_SCORE,
        "当前代数的采样写回应正常生效"
    );
    assert_eq!(up.throughput_updated_secs.load(Ordering::Relaxed), now + 1);
}

/// 惩罚必须使故障前的新鲜速率与探针质量失效，避免相对评分在 2 秒后立刻把分数拉回高位；
/// 同时不得清空 `no_reply_since_secs`，以免削弱黑洞衰减惩罚。
#[test]
fn penalize_invalidates_fresh_samples_for_relative_rescore() {
    let now = now_secs();
    let up = Upstream::new(
        "u",
        "127.0.0.1:1".parse().unwrap(),
        vec!["g".to_string()],
        1.0,
    );
    store_f64(&up.throughput_rate_mibs, 20.0);
    up.throughput_updated_secs.store(now, Ordering::Relaxed);
    up.set_probe_quality(0.9, Some("uplink"));
    up.set_probe_quality(0.9, Some("downlink"));
    set_tcp_score(&up, 900);
    set_quic_uplink(&up, 900);
    set_quic_downlink(&up, 900);
    let blackhole_since = now.saturating_sub(10);
    up.no_reply_since_secs
        .store(blackhole_since, Ordering::Relaxed);

    up.penalize();

    let mut rate_ema = HashMap::new();
    let mut up_ema = HashMap::new();
    let mut down_ema = HashMap::new();
    rescore_round(
        &[Arc::clone(&up)],
        now + 2,
        180,
        &mut rate_ema,
        &mut up_ema,
        &mut down_ema,
    );

    assert_eq!(
        up.tcp_score_raw(),
        DEFAULT_SCORE,
        "故障前的吞吐样本不得在惩罚后把 TCP 分重新拉起"
    );
    assert_eq!(
        up.quic_uplink_score_raw(),
        DEFAULT_SCORE,
        "故障前的上行探针质量不得在惩罚后把 QUIC 分重新拉起"
    );
    assert_eq!(
        up.quic_downlink_score_raw(),
        DEFAULT_SCORE,
        "故障前的下行探针质量不得在惩罚后把 QUIC 分重新拉起"
    );
    assert_eq!(
        up.no_reply_since_secs.load(Ordering::Relaxed),
        blackhole_since,
        "惩罚不得清空黑洞衰减锚点"
    );
}

/// 未启用 QUIC 探针时，单次 penalize 不得捏造 QUIC 探针时间戳：否则 180 秒后
/// 假探针衰减到 MINIMAL_SCORE(10) 且永不更新，恢复满速后最高也被永久锁死在 604 分。
#[test]
fn penalize_does_not_fabricate_quic_probe_timestamps() {
    let now = now_secs();
    let no_quic = make_upstream("no-quic");
    assert_eq!(no_quic.quic_uplink_last_update_secs(), 0);
    assert_eq!(no_quic.quic_downlink_last_update_secs(), 0);

    no_quic.penalize();
    assert_eq!(
        no_quic.quic_uplink_last_update_secs(),
        0,
        "未收到过上行探针时不得写入假时间戳"
    );
    assert_eq!(
        no_quic.quic_downlink_last_update_secs(),
        0,
        "未收到过下行探针时不得写入假时间戳"
    );
    assert_eq!(no_quic.score_at(now), DEFAULT_SCORE);

    // 恢复满速并越过 quic_stale_secs 后，应按纯 TCP 拿到 1000 分而不是被压在 604 分
    set_tcp_score(&no_quic, 1000);
    assert_eq!(
        no_quic.score_at(now + DEFAULT_QUIC_STALE_SECS + 60),
        1000,
        "无 QUIC 探针的上游恢复后不应受假探针衰减影响"
    );

    // 对照：原本有上行探针、无下行探针的上游，惩罚后只刷新上行、不捏造下行
    let uplink_only = make_upstream("uplink-only");
    set_quic_uplink(&uplink_only, 900);
    uplink_only.penalize();
    assert!(uplink_only.quic_uplink_last_update_secs() > 0);
    assert_eq!(uplink_only.quic_downlink_last_update_secs(), 0);
}

#[test]
fn rescore_round_keeps_old_scores_and_caps_unmeasured() {
    let now = now_secs();
    let measured = Upstream::new(
        "m",
        "127.0.0.1:1".parse().unwrap(),
        vec!["g".to_string()],
        1.0,
    );
    let never = Upstream::new(
        "n",
        "127.0.0.1:2".parse().unwrap(),
        vec!["g".to_string()],
        1.0,
    );

    // 有过实测，但速率与探针样本都已过期（时间戳保持 0 / 未写入）
    measured.tcp_score.store(600, Ordering::Relaxed);
    measured
        .tcp_score_initialized
        .store(true, Ordering::Relaxed);
    measured.quic_uplink_score.store(300, Ordering::Relaxed);
    measured.quic_downlink_score.store(200, Ordering::Relaxed);

    let mut rate_ema = HashMap::new();
    let mut up_ema = HashMap::new();
    let mut down_ema = HashMap::new();
    rescore_round(
        &[Arc::clone(&measured), Arc::clone(&never)],
        now,
        180,
        &mut rate_ema,
        &mut up_ema,
        &mut down_ema,
    );

    // 无新鲜样本：保留旧值，不向 0 衰减
    assert_eq!(measured.tcp_score_raw(), 600);
    assert_eq!(measured.quic_uplink_score_raw(), 300);
    assert_eq!(measured.quic_downlink_score_raw(), 200);

    // 零吞吐证据链路的上限 = 组内最佳实测分 / 3
    assert_eq!(never.unmeasured_cap.load(Ordering::Relaxed), 200);
    assert!(!never.tcp_score_initialized());
    assert_eq!(never.tcp_score_raw(), DEFAULT_SCORE);
}

/// 健康检查恢复只清判死标记，不得改写分数。
///
/// 回归锁：曾有一版在恢复时把 tcp_score 直接写成 300（DEFAULT_SCORE 的 4 倍）
/// 并置 initialized，绕过 unmeasured_cap 限幅；在拿到第一次真实吞吐采样前，
/// 这条链路会一直占着不该有的权重。探测成功只证明端口能握手，不是吞吐证据。
#[test]
fn health_recovery_does_not_rewrite_scores() {
    let up = make_upstream("u1");

    // 先给它一个真实采到的分数，再判死（判死会把分数重置为中性起点）
    set_tcp_score(&up, 600);
    up.penalize_by_health();
    assert!(up.is_penalized(), "应被判死");
    assert_eq!(up.tcp_score_raw(), DEFAULT_SCORE, "判死应重置为中性起点");

    // 攒够失败次数后探测成功：走真实的恢复函数
    up.health_failures.fetch_add(3, Ordering::Relaxed);
    apply_health_recovery(&up, 2);

    assert!(!up.is_penalized(), "恢复应清判死标记");
    assert_eq!(
        up.health_failures.load(Ordering::Relaxed),
        0,
        "恢复应清零失败计数"
    );
    assert_eq!(
        up.tcp_score_raw(),
        DEFAULT_SCORE,
        "恢复不得把分数抬到某个固定高位"
    );
    assert_eq!(
        up.quic_uplink_score_raw(),
        DEFAULT_SCORE,
        "恢复不得改写 QUIC 分数"
    );
}

/// 恢复不得把链路标记成"有吞吐样本"。
///
/// 这是同一个缺陷的另一半：只要单独特把 `tcp_score_initialized` 置真，没有
/// 吞吐证据的链路就会绕过 rescore_round 的 unmeasured_cap 限幅，即使分数本身
/// 没被抬高。上面那条测试从已采样态出发，看不出这一点。
#[test]
fn health_recovery_does_not_mark_link_as_measured() {
    let up = make_upstream("u1");
    // 新链路初始就是未采样态，不调用 set_tcp_score
    assert!(!up.tcp_score_initialized(), "新链路应为未采样");

    up.health_failures.fetch_add(3, Ordering::Relaxed);
    apply_health_recovery(&up, 2);

    assert!(
        !up.tcp_score_initialized(),
        "恢复不得把一次成功握手当成吞吐样本"
    );
}
