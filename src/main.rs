// mimalloc 分配器（默认启用，可用 --no-default-features 回退到系统 allocator）
// 32 位 MIPS 禁用：mimalloc 的 C 代码使用 64 位原子操作，链接 libatomic 在 cross 容器中不可用
#[cfg(all(feature = "mimalloc", not(target_arch = "mips")))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod cli;
#[cfg(feature = "geosite")]
mod geosite;
#[cfg(feature = "http-in")]
mod http_in;
mod relay;
mod sniff;
mod socket_factory;
mod socks5;
mod socks5_in;
mod state;
mod tcp;
mod udp;
mod upstream;
mod util;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use clap::Parser;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::signal::unix::SignalKind;
use tokio::signal::unix::signal;
use tracing::{debug, error, info, warn};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Registry, reload};

use crate::cli::{
    Cli, Config, ProxyMode, unknown_config_keys, warn_if_default_has_no_ipv6,
    warn_unknown_config_keys,
};
use crate::state::AppState;
use crate::upstream::run_upstream_stats_listener;
use crate::util::TaskGuard;

/// 全局保存，reload 时用来改日志级别
static LOG_RELOAD_HANDLE: std::sync::OnceLock<reload::Handle<EnvFilter, Registry>> =
    std::sync::OnceLock::new();

fn build_env_filter(config: &Config) -> Result<EnvFilter> {
    if let Some(ref level) = config.log_level {
        EnvFilter::try_new(level).with_context(|| format!("invalid log_level '{}'", level))
    } else {
        Ok(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
    }
}

/// `splice = true` 时半关闭静默超时不生效，这里在每次配置生效时提示一次。
///
/// 不是错误：splice 是用户显式开启的优化，我们不去静默改掉它，也不因为超时保护
/// 而拒绝启动。但“配置了 half_close_timeout 却完全没保护”必须让人看见。
fn warn_if_half_close_timeout_disabled_by_splice(config: &Config) {
    if config.splice && config.half_close_timeout > 0 {
        warn!(
            half_close_timeout = config.half_close_timeout,
            "splice = true: zero-copy relay bypasses the half-close timeout, \
             so half_close_timeout is NOT in effect; set splice = false to enable it"
        );
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let config_str = tokio::fs::read_to_string(&cli.config)
        .await
        .with_context(|| format!("failed to read config file {}", cli.config))?;
    let mut config: Config = toml::from_str(&config_str).context("invalid config")?;
    config.normalize_geosite_tags();
    config.validate()?;

    // --check / -T: 打印生效配置后退出，不启动服务
    if cli.check {
        // 此时 tracing 尚未初始化，未知键直接打到 stderr
        for key in unknown_config_keys(&config_str, &config) {
            eprintln!("warning: unknown config key '{key}' ignored; check spelling");
        }
        let output = toml::to_string_pretty(&config).context("failed to serialize config")?;
        print!("{}", output);
        return Ok(());
    }

    let env_filter = build_env_filter(&config)?;
    let (reload_layer, reload_handle) = reload::Layer::new(env_filter);

    tracing_subscriber::registry()
        .with(reload_layer) // 先包 reload
        .with(tracing_subscriber::fmt::layer().without_time()) // 再包 fmt
        // 强行把全局最大级别推到 TRACE，确保任何日志都能走到 Layer 内部
        .with(tracing_subscriber::filter::LevelFilter::TRACE)
        .init();

    let _ = LOG_RELOAD_HANDLE.set(reload_handle);

    debug!("xtp-rs started");

    warn_if_half_close_timeout_disabled_by_splice(&config);
    warn_unknown_config_keys(&config_str, &config);
    warn_if_default_has_no_ipv6(&config);

    // 在创建监听套接字与启动后台任务前先注册 SIGINT / SIGTERM 处理器：
    // 即使服务管理器在启动途中立刻发送 SIGTERM，信号也会被 tokio 信号队列缓存，
    // 不会按内核默认动作直接杀进程，确保后续 stats socket 清理与任务排空正常执行。
    let shutdown_signals = ShutdownSignals::install()?;

    let app_state = AppState::build(config, cli.config.clone()).await?;
    let state = Arc::new(ArcSwap::from(Arc::new(app_state)));

    {
        let initial = state.load_full();
        initial.spawn_all_tasks().await?;
    }

    // stats listener 全局单例，用独立 TaskGuard 管理
    let state_for_stats = Arc::clone(&state);
    let stats_guard = TaskGuard::new();
    stats_guard.spawn(|cancel| async move {
        run_upstream_stats_listener(state_for_stats, cancel).await;
    });

    // SIGHUP 热重载
    let sighup_guard = TaskGuard::new();
    let state_for_sighup = Arc::clone(&state);
    sighup_guard.spawn(move |cancel| async move {
        let mut sighup = match signal(SignalKind::hangup()) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = format!("{:#}", e), "SIGHUP handler install failed");
                return;
            }
        };
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    info!("SIGHUP handler shutting down");
                    break;
                }
                r = sighup.recv() => {
                    if r.is_none() {
                        info!("SIGHUP stream closed");
                        break;
                    }

                    info!("SIGHUP received, reloading config...");
                    if let Err(e) = reload_config(Arc::clone(&state_for_sighup)).await {
                        error!(error = format!("{:#}", e), "reload failed");
                    }
                }
            }
        }
    });

    // SIGUSR1: 循环切换代理模式 (smart -> global -> bypass -> smart)
    let usr1_guard = TaskGuard::new();
    let state_for_usr1 = Arc::clone(&state);
    usr1_guard.spawn(|cancel| async move {
        let mut stream = match signal(SignalKind::user_defined1()) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = format!("{:#}", e), "SIGUSR1 handler install failed");
                return;
            }
        };
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    info!("SIGUSR1 handler shutting down");
                    break;
                }
                Some(()) = stream.recv() => {
                    let current = state_for_usr1.load();
                    let old = ProxyMode::from_u8(current.runtime.proxy_mode.load(Ordering::Relaxed));
                    let new = old.next();
                    current.runtime.proxy_mode.store(new.as_u8(), Ordering::Relaxed);
                    info!(old = %old, new = %new, "Proxy mode rotated");
                }
            }
        }
    });

    let sig = shutdown_signals.wait().await;
    info!(signal = sig, "shutting down");

    // 先停全局 stats listener（它有 socket 文件要清理）
    if !stats_guard.shutdown(Duration::from_secs(1)).await {
        warn!("stats listener shutdown timed out");
    }

    // 停 SIGHUP handler
    if !sighup_guard.shutdown(Duration::from_secs(10)).await {
        warn!("sighup handler shutdown timed out");
    }

    // 停 SIGUSR1 handler
    if !usr1_guard.shutdown(Duration::from_secs(2)).await {
        warn!("SIGUSR1 handler shutdown timed out");
    }

    let current = state.load_full();
    if !current.shutdown_for_exit(Duration::from_secs(2)).await {
        warn!("shutdown timed out, some tasks aborted");
    }

    Ok(())
}

/// 退出信号接收器：同时监听 `SIGINT`（Ctrl-C）与 `SIGTERM`（systemd / OpenWrt procd 停服）。
///
/// 必须在创建监听与启动后台任务之前调用 [`ShutdownSignals::install`] 注册处理器，
/// 避免服务启动中途收到 `SIGTERM` 时被内核直接终止、遗留 socket 文件。
struct ShutdownSignals {
    sigint: tokio::signal::unix::Signal,
    sigterm: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    fn install() -> Result<Self> {
        let sigint = signal(SignalKind::interrupt()).context("failed to install SIGINT handler")?;
        let sigterm =
            signal(SignalKind::terminate()).context("failed to install SIGTERM handler")?;
        Ok(Self { sigint, sigterm })
    }

    async fn wait(mut self) -> &'static str {
        tokio::select! {
            _ = self.sigint.recv() => "SIGINT",
            _ = self.sigterm.recv() => "SIGTERM",
        }
    }
}

/// stats 监听器只在启动时绑定一次 socket，热重载无法安全地换绑：
/// 改 mode 会留下旧权限的 socket，改 path 会让监听器仍绑旧路径而
/// 上报进程按新配置写——报告静默丢失、旧文件残留。两者都要求重启。
fn check_reload_stats_socket_config(
    old_mode: u32,
    new_mode: u32,
    old_path: &str,
    new_path: &str,
) -> Result<()> {
    if new_mode != old_mode {
        anyhow::bail!(
            "stats_socket_mode cannot be changed on SIGHUP reload (current {old_mode:#o}, requested {new_mode:#o}); restart xtp-rs to apply"
        );
    }
    if new_path != old_path {
        anyhow::bail!(
            "stats_socket_path cannot be changed on SIGHUP reload (current {old_path}, requested {new_path}); restart xtp-rs to apply"
        );
    }
    Ok(())
}

async fn reload_config(state: Arc<ArcSwap<AppState>>) -> Result<()> {
    let old_snapshot = state.load_full();
    let path = old_snapshot.config_path.clone();
    let old_stats_mode = old_snapshot.config.stats_socket_mode;
    let old_stats_path = old_snapshot.config.stats_socket_path.clone();

    // 不要持有 old_snapshot 做太多事，这里只是拿 config path 与启动期只读配置。
    drop(old_snapshot);

    // 1. 先读取并构建新配置。失败时旧 generation 完全不动。
    let config_str = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read config file {}", path))?;

    let mut config: Config = toml::from_str(&config_str).context("invalid config")?;
    config.normalize_geosite_tags();
    config.validate()?;
    check_reload_stats_socket_config(
        old_stats_mode,
        config.stats_socket_mode,
        &old_stats_path,
        &config.stats_socket_path,
    )?;
    warn_unknown_config_keys(&config_str, &config);
    warn_if_default_has_no_ipv6(&config);
    // 提前校验 log filter，失败时旧 generation 不动
    let new_filter = build_env_filter(&config)?;
    let new_arc = Arc::new(AppState::build(config, path.clone()).await?);

    // 2. 尝试启动新 generation。失败时 rollback，新 generation 自己清理，旧服务不动。
    //
    // 注意：所有 listener 都需要 SO_REUSEADDR + SO_REUSEPORT，
    // 否则这里先启新 generation 时会因为旧 generation 还占着端口而 EADDRINUSE。
    if let Err(e) = new_arc.spawn_all_tasks().await {
        error!(
            error = format!("{:#}", e),
            "new generation spawn failed, rolling back"
        );
        new_arc.shutdown_for_exit(Duration::from_secs(1)).await;
        return Err(e);
    }

    // 3. 新 generation 启动成功后，原子切换全局 state。
    //
    // state.swap() 会返回被替换掉的旧 generation。
    // 这一步之后，stats listener 等全局任务会读到 new_arc。
    let old_arc = state.swap(new_arc.clone());

    let reset_mode = ProxyMode::from_u8(new_arc.runtime.proxy_mode.load(Ordering::Relaxed));
    info!(mode = %reset_mode, "Proxy mode reset to config value");

    // 4. 热更新 tracing filter。
    //
    // 提前构建好的 filter，swap 成功后直接应用
    if let Some(handle) = LOG_RELOAD_HANDLE.get() {
        if let Err(e) = handle.reload(new_filter) {
            error!(
                error = format!("{:#}", e),
                "failed to reload tracing filter"
            );
        } else {
            info!("tracing filter reloaded");
        }
    }

    // 5. 停旧 generation。
    //
    // 这里只停一次。
    if !old_arc.shutdown_for_reload(Duration::from_secs(2)).await {
        warn!("old generation shutdown timed out, some tasks aborted");
    }

    warn_if_half_close_timeout_disabled_by_splice(&new_arc.config);

    info!(path = %path, "config reloaded");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_signals_buffers_sigterm_sent_before_wait() {
        let shutdown = ShutdownSignals::install().expect("install signal handlers");

        // 模拟服务在启动途中（尚未进入 wait() 时）就收到 SIGTERM
        let rc = unsafe { libc::raise(libc::SIGTERM) };
        assert_eq!(rc, 0, "raise(SIGTERM) should succeed");

        let sig = tokio::time::timeout(Duration::from_secs(2), shutdown.wait())
            .await
            .expect("buffered SIGTERM should be delivered immediately");
        assert_eq!(sig, "SIGTERM");
    }

    #[test]
    fn reload_rejects_stats_socket_mode_change() {
        assert!(check_reload_stats_socket_config(0o666, 0o666, "/a.sock", "/a.sock").is_ok());
        let err = check_reload_stats_socket_config(0o666, 0o600, "/a.sock", "/a.sock")
            .unwrap_err()
            .to_string();
        assert!(err.contains("restart xtp-rs"), "{err}");
        assert!(err.contains("stats_socket_mode"), "{err}");
    }

    #[test]
    fn reload_rejects_stats_socket_path_change() {
        let err = check_reload_stats_socket_config(
            0o666,
            0o666,
            "/run/xtp-rs/report.sock",
            "/tmp/report.sock",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("restart xtp-rs"), "{err}");
        assert!(err.contains("stats_socket_path"), "{err}");
    }
}
