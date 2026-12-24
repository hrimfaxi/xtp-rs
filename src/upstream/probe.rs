use arc_swap::ArcSwap;
use serde::Deserialize;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixDatagram;
use tokio::time::{Duration, timeout};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use super::Upstream;
use super::score::{calc_quic_score, probe_quality};
use crate::socks5::{Socks5Target, socks5_connect};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ShadowQuicReport {
    pub upstream_id: String,
    pub peer: String,
    pub rtt_ms: f64,
    pub loss_rate: f64,
    pub mtu: u16,
    #[serde(default)] // 兼容没有 link 的旧报告
    pub link: Option<String>,
}

/// 路径本身是不是 Unix socket。
///
/// 注意入参必须来自 `symlink_metadata`（不跟随符号链接），否则一个指向 socket
/// 的链接会被当成 socket 删掉。
///
/// 门控用 `cfg(unix)` 而不是 `cfg(target_os = "linux")`：非 Linux 分支返回 `false`
/// 会让遗留的陈旧 socket 被当成普通文件，监听器直接放弃监听，且下次启动依旧如此。
/// 本项目只在 Linux 上跑代理，但单测与本地调试会在别的 Unix 上跑。
#[cfg(unix)]
fn is_socket_file(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    meta.file_type().is_socket()
}

#[cfg(not(unix))]
fn is_socket_file(_meta: &std::fs::Metadata) -> bool {
    false
}

pub async fn run_upstream_stats_listener(
    state_swap: Arc<ArcSwap<AppState>>,
    cancel: CancellationToken,
) {
    let path = state_swap.load().config.stats_socket_path.clone();

    // 启动时清理上次异常退出留下的旧 socket（不删会让 bind 报 EADDRINUSE）。
    //
    // 只删 socket 本体：路径可配置后，误配成普通文件会在每次启动时被无声删掉，
    // 那是数据丢失。普通文件 / 符号链接 / 目录一律不动，只报错并放弃监听——
    // 上报是可选功能，不该替用户删东西，也不该阻断代理主流程。
    match std::fs::symlink_metadata(&path) {
        // NotFound 也走下面的 bind：父目录缺失时 bind 会给出更准确的 ENOENT。
        Ok(meta) => {
            let ty = meta.file_type();
            if is_socket_file(&meta) {
                let _ = tokio::fs::remove_file(&path).await;
            } else {
                let kind = if ty.is_symlink() {
                    "symlink"
                } else if ty.is_dir() {
                    "directory"
                } else {
                    "regular file"
                };
                error!(
                    path = %path,
                    file_type = kind,
                    "stats socket path is occupied by a non-socket; refusing to remove it, stats listener disabled"
                );
                return;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            error!(
                path = %path,
                error = format!("{:#}", e),
                "cannot stat stats socket path, stats listener disabled"
            );
            return;
        }
    }

    let sock = match UnixDatagram::bind(&path) {
        Ok(s) => s,
        Err(e) => {
            error!(
                path = %path,
                error = format!("{:#}", e),
                "stats listener bind failed (mkdir the parent dir, or set stats_socket_path)",
            );
            return;
        }
    };

    let mode = state_swap.load().config.stats_socket_mode;
    #[cfg(unix)]
    if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)) {
        error!(
            path = %path,
            mode = format!("{mode:#o}"),
            error = format!("{:#}", e),
            "stats listener chmod failed"
        );
        // chmod 失败但 socket 已创建，清理掉避免残留
        let _ = tokio::fs::remove_file(&path).await;
        return;
    }

    info!(
        path = %path,
        mode = format!("{mode:#o}"),
        "upstream stats listener bound"
    );

    let mut buf = vec![0u8; 2048];

    loop {
        tokio::select! {
           biased;
           _ = cancel.cancelled() => {
               info!("upstream stats listener shutting down");
               break;
           }
           res = sock.recv_from(&mut buf) => {
               match res {
                   Ok((n, _)) => {
                       let rep: ShadowQuicReport = match serde_json::from_slice(&buf[..n]) {
                           Ok(r) => r,
                           Err(e) => {
                                error!(error = format!("{:#}", e), "upstream stats JSON parse failed");
                               continue;
                           }
                       };

                        let loss_percent_cents = (rep.loss_rate * 100.0).round() as i32;

                        debug!(
                            upstream_id = %rep.upstream_id,
                            peer = %rep.peer,
                            rtt_ms = rep.rtt_ms,
                            loss_percent = loss_percent_cents,
                            mtu = rep.mtu,
                            link = %rep.link.as_deref().unwrap_or("none"),
                            "upstream stats report"
                        );

                       let state = state_swap.load();

                        if let Some(up) = state.upstreams.find_by_id(&rep.upstream_id) {
                            if state.config.enable_relative_scoring {
                                if let Some(q) = probe_quality(rep.rtt_ms, rep.loss_rate, rep.mtu) {
                                    up.set_probe_quality(q, rep.link.as_deref());
                                }
                            } else {
                                let score = calc_quic_score(rep.rtt_ms, rep.loss_rate, rep.mtu);
                                match rep.link.as_deref() {
                                    Some("downlink") => up.update_downlink_score(score),
                                    _ => up.update_uplink_score(score), // 默认按上行处理（兼容旧报告）
                                }
                            }
                        }
                   }
                   Err(e) => {
                        error!(
                            path = %path, error = format!("{:#}", e), "stats recv error"
                        );
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => {
                                info!("upstream stats listener shutting down");
                                break;
                            }
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        }
                   }
                }
            }
        }
    }

    let _ = tokio::fs::remove_file(&path).await;
    info!("upstream stats listener exited, socket removed");
}

async fn check_upstream_health(
    up: &Upstream,
    fwmark: u32,
    creds: Option<(&str, &str)>,
    check_host: &str,
    timeout_secs: u64,
    tcp_nodelay: bool,
) -> bool {
    let target = Socks5Target::Domain(check_host, 80);
    // 建连 + 写 + 读共用一个截止时间：每步各给 timeout_secs 会让最坏情况
    // 拖到 N×timeout，且没有截止时半开连接会挂死探测任务。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let remain = || deadline.saturating_duration_since(tokio::time::Instant::now());

    let Ok(Ok(mut stream)) = timeout(
        remain(),
        socks5_connect(target, up.addr, fwmark, creds, tcp_nodelay),
    )
    .await
    else {
        return false;
    };

    let req = format!(
        "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        check_host
    );

    if !matches!(
        timeout(remain(), stream.write_all(req.as_bytes())).await,
        Ok(Ok(()))
    ) {
        return false;
    }

    // 收到任何字节即算活：健康检查回答的是「路通不通」，不是「响应格式」。
    // 网络故障的典型表现是卡死收不到东西——超时/EOF/读错判死；
    // 半包（先到几个字节）恰恰说明链路是通的，不必拼齐 HTTP/1.1。
    let mut buf = [0u8; 1024];
    matches!(
        timeout(remain(), stream.read(&mut buf)).await,
        Ok(Ok(n)) if n > 0
    )
}

/// 一次健康探测成功后的处理。
///
/// 只清判死标记与失败计数，**不改写分数**：探测成功只证明"端口能握手"，不是
/// 吞吐证据。曾有一版在这里把 tcp_score 直接写成 300（DEFAULT_SCORE 的 4 倍）
/// 并置 initialized，绕过 unmeasured_cap 限幅——这条链路在拿到第一次真实采样
/// 之前会一直占着不该有的权重。判死期间 penalize_by_health 写下的
/// DEFAULT_SCORE 已是中性起点，后续交给采样或探索逻辑重新定分。
pub(crate) fn apply_health_recovery(up: &Upstream, fail_threshold: u32) {
    let failures = up.health_failures.swap(0, Ordering::Relaxed);
    // 只解除健康检查自己设置的冷却：业务建连失败设置的冷却由它自己的 TTL 过期。
    // 端口能握手不代表那条链路已经可用，别替它解除。
    up.clear_health_penalty();
    if failures >= fail_threshold {
        info!(
            id = %up.id,
            failures = failures,
            "upstream health recovered, dead flag cleared"
        );
    } else if failures > 0 {
        debug!(id = %up.id, failures = failures, "upstream health check ok (recovered)");
    } else {
        debug!(id = %up.id, "upstream health check ok");
    }
}

pub async fn run_health_check_task(state: Arc<AppState>, cancel: CancellationToken) {
    let interval_secs = state.config.health_check_interval_secs;
    info!(interval_secs = interval_secs, "health check task started");
    let mut interval = tokio::time::interval(Duration::from_secs(interval_secs));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                info!("health check task shutting down");
                break;
            }
            _ = interval.tick() => {},
        }

        let c = &state.config;
        let (timeout_secs, fail_threshold, check_host, fwmark, creds) = (
            c.health_check_timeout_secs,
            c.health_check_fail_threshold,
            c.health_check_host.clone(),
            c.fwmark,
            state
                .socks5_credentials()
                .map(|(u, p)| (u.to_string(), p.to_string())),
        );

        // 逐个检查，每检查一个前都先看 cancel 是否已触发
        'upstreams: for up in state.upstreams.iter() {
            let alive = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    info!("health check task shutting down");
                    break 'upstreams;
                }
                r = check_upstream_health(
                    up,
                    fwmark,
                    creds.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
                    &check_host,
                    timeout_secs,
                    c.tcp_nodelay,
                ) => r,
            };

            if alive {
                apply_health_recovery(up.as_ref(), fail_threshold);
            } else {
                let f = up.health_failures.fetch_add(1, Ordering::Relaxed) + 1;
                if f >= fail_threshold {
                    // 判死状态是粘住的，只会被成功探测清除，所以每轮重置分数即可。
                    // 首次跨阈值告警，之后只记 debug。
                    up.penalize_by_health();
                    if f == fail_threshold {
                        warn!(
                            id = %up.id,
                            failures = f,
                            threshold = fail_threshold,
                            "upstream health check dead, penalized"
                        );
                    } else {
                        debug!(
                            id = %up.id,
                            failures = f,
                            threshold = fail_threshold,
                            "upstream health check still dead"
                        );
                    }
                } else {
                    debug!(
                        id = %up.id,
                        failures = f,
                        threshold = fail_threshold,
                        "upstream health check failed"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;
    use std::net::SocketAddr;

    /// 监听器按 stats_socket_path 绑定，退出时清理 socket 文件。
    ///
    /// 只覆盖"目录已存在、当前用户可写"这一路径。默认部署能否真的收到上报
    /// 还取决于目录属主（OpenWrt 上 xtp-rs 以 nobody 运行），单测没有权限
    /// 模拟换用户，需要在路由器上验证。
    #[tokio::test]
    async fn stats_listener_binds_at_configured_path_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("xtp-probe-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("report.sock");
        let path_str = path.display().to_string();

        let state = AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
stats_socket_path = "{path_str}"

[[upstream]]
id = "u1"
addr = "127.0.0.1:1080"
"#
        ));
        let state_swap = Arc::new(ArcSwap::from_pointee(state));
        let cancel = CancellationToken::new();
        let handle = tokio::spawn(run_upstream_stats_listener(state_swap, cancel.clone()));

        // 等绑定完成
        for _ in 0..100 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(path.exists(), "socket should be bound at {}", path_str);

        cancel.cancel();
        // 断言任务确实在时限内自己结束：只等不查的话，监听任务 panic 也算"通过"。
        let joined = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("listener should exit within 2s after cancel");
        joined.expect("listener task must not panic");
        assert!(!path.exists(), "socket should be removed on shutdown");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 路径上已有普通文件时不许删：路径可配置后，误配会在每次启动时
    /// 无声删掉一个真实文件，那是数据丢失。
    #[tokio::test]
    async fn stats_listener_refuses_to_remove_regular_file() {
        let dir = std::env::temp_dir().join(format!("xtp-probe-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("occupied");
        std::fs::write(&path, b"important data").expect("write file");

        let state = AppState::for_test(&format!(
            r#"
listen = "127.0.0.1:10810"
stats_socket_path = "{}"

[[upstream]]
id = "u1"
addr = "127.0.0.1:1080"
"#,
            path.display()
        ));
        let state_swap = Arc::new(ArcSwap::from_pointee(state));
        let cancel = CancellationToken::new();
        let handle = tokio::spawn(run_upstream_stats_listener(state_swap, cancel.clone()));

        // 监听器应立刻 return（放弃监听），文件必须原样保留。
        // 断言返回本身，否则任务变成 panic 时文件没被动过、测试照样绿。
        let joined = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("listener should give up immediately when the path is occupied");
        joined.expect("listener task must not panic");
        assert!(path.exists(), "regular file must not be removed");
        assert_eq!(std::fs::read(&path).unwrap(), b"important data");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 假 SOCKS5 公共前奏：no-auth 握手 + CONNECT 解析 + 回成功。
    /// 返回 None 表示对端提前断开或 ATYP 不认识。
    async fn fake_socks5_handshake_ok(sock: &mut tokio::net::TcpStream) -> Option<()> {
        let mut head = [0u8; 2];
        sock.read_exact(&mut head).await.ok()?;
        let mut methods = vec![0u8; head[1] as usize];
        sock.read_exact(&mut methods).await.ok()?;
        sock.write_all(&[0x05, 0x00]).await.ok()?;

        let mut req = [0u8; 4];
        sock.read_exact(&mut req).await.ok()?;
        match req[3] {
            0x03 => {
                let mut len = [0u8; 1];
                sock.read_exact(&mut len).await.ok()?;
                let mut rest = vec![0u8; len[0] as usize + 2];
                sock.read_exact(&mut rest).await.ok()?;
            }
            0x01 => {
                let mut rest = [0u8; 6];
                sock.read_exact(&mut rest).await.ok()?;
            }
            0x04 => {
                let mut rest = [0u8; 18];
                sock.read_exact(&mut rest).await.ok()?;
            }
            _ => return None,
        }
        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .ok()?;
        Some(())
    }

    /// 假 SOCKS5：握手后把响应拆两段——首段先到即算活，不必等拼齐。
    async fn spawn_split_http_fake_socks5() -> SocketAddr {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let _ = async {
                        fake_socks5_handshake_ok(&mut sock).await?;

                        let mut buf = [0u8; 512];
                        let _ = sock.read(&mut buf).await;

                        sock.write_all(b"HTTP/").await.ok()?;
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        sock.write_all(b"1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .ok()?;
                        Some(())
                    }
                    .await;
                });
            }
        });
        addr
    }

    /// 回归：响应只到半包（首段几个字节）时，健康检查不得把活上游判死。
    /// 旧实现要求单次 read 拿到 ≥8 字节含 HTTP/1.1，首段只有 "HTTP/" 即误判。
    #[tokio::test]
    async fn health_check_tolerates_split_http_response() {
        let addr = spawn_split_http_fake_socks5().await;
        let up =
            crate::upstream::Upstream::new("split-test", addr, vec!["default".to_string()], 1.0);

        let alive = check_upstream_health(&up, 0, None, "example.com", 2, false).await;
        assert!(alive, "收到任何响应字节即应判活");
    }

    /// 卡死不回字节时必须在截止时间内返回 false，不得挂死。
    #[tokio::test]
    async fn health_check_times_out_when_no_response() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                if fake_socks5_handshake_ok(&mut sock).await.is_none() {
                    return;
                }
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                // 读走请求后保持连接但一个字节都不回——典型「卡住」故障
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let up =
            crate::upstream::Upstream::new("timeout-test", addr, vec!["default".to_string()], 1.0);
        let started = std::time::Instant::now();
        let alive = check_upstream_health(&up, 0, None, "example.com", 1, false).await;
        assert!(!alive, "收不到任何字节应判死");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "必须在截止时间附近返回，耗时 {:?}",
            started.elapsed()
        );
    }
}
