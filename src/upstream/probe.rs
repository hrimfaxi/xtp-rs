use arc_swap::ArcSwap;
use serde::Deserialize;
#[cfg(target_os = "linux")]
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

const STATS_SOCKET_PATH: &str = "/tmp/xtp-rs-report.sock";

pub async fn run_upstream_stats_listener(
    state_swap: Arc<ArcSwap<AppState>>,
    cancel: CancellationToken,
) {
    // 启动时清理可能存在的旧文件（仅进程启动时执行一次）
    let _ = tokio::fs::remove_file(STATS_SOCKET_PATH).await;

    let sock = match UnixDatagram::bind(STATS_SOCKET_PATH) {
        Ok(s) => s,
        Err(e) => {
            error!(
                path = %STATS_SOCKET_PATH,
                error = format!("{:#}", e),
                "stats listener bind failed"
            );
            return;
        }
    };

    let mode = state_swap.load().config.stats_socket_mode;
    #[cfg(target_os = "linux")]
    if let Err(e) =
        std::fs::set_permissions(STATS_SOCKET_PATH, std::fs::Permissions::from_mode(mode))
    {
        error!(
            path = %STATS_SOCKET_PATH,
            mode = format!("{mode:#o}"),
            error = format!("{:#}", e),
            "stats listener chmod failed"
        );
        // chmod 失败但 socket 已创建，清理掉避免残留
        let _ = tokio::fs::remove_file(STATS_SOCKET_PATH).await;
        return;
    }

    info!(
        path = %STATS_SOCKET_PATH,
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
                            path = %STATS_SOCKET_PATH, error = format!("{:#}", e), "stats recv error"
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

    let _ = tokio::fs::remove_file(STATS_SOCKET_PATH).await;
    info!("upstream stats listener exited, socket removed");
}

async fn check_upstream_health(
    up: &Upstream,
    fwmark: u32,
    creds: Option<(&str, &str)>,
    check_url: &str,
    timeout_secs: u64,
    tcp_nodelay: bool,
) -> bool {
    let target = Socks5Target::Domain(check_url, 80);

    let Ok(Ok(mut stream)) = timeout(
        Duration::from_secs(timeout_secs),
        socks5_connect(target, up.addr, fwmark, creds, tcp_nodelay),
    )
    .await
    else {
        return false;
    };

    let req = format!(
        "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        check_url
    );

    if stream.write_all(req.as_bytes()).await.is_err() {
        return false;
    }

    let mut buf = [0u8; 1024];
    let n = match timeout(Duration::from_secs(timeout_secs), stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => return false,
    };

    n >= 8 && buf[..n].windows(8).any(|w| w == b"HTTP/1.1")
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
        let (timeout_secs, fail_threshold, check_url, fwmark, creds) = (
            c.health_check_timeout_secs,
            c.health_check_fail_threshold,
            c.health_check_url.clone(),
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
                    &check_url,
                    timeout_secs,
                    c.tcp_nodelay,
                ) => r,
            };

            if alive {
                let failures = up.health_failures.swap(0, Ordering::Relaxed);
                // 只解除健康检查自己设置的冷却：业务建连失败设置的冷却由它自己的
                // TTL 过期。端口能握手不代表那条链路已经可用，别替它解除。
                up.clear_health_penalty();
                if failures > 0 {
                    debug!(
                        id = %up.id,
                        failures = failures,
                        "upstream health check ok (recovered)"
                    );
                } else {
                    debug!(id = %up.id, "upstream health check ok");
                }
                if failures >= fail_threshold {
                    up.tcp_score.store(300, Ordering::Relaxed);
                    up.tcp_score_initialized.store(true, Ordering::Relaxed);
                    info!(id = %up.id, "upstream health recovered, score reset to 300");
                }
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
