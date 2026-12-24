#[cfg(feature = "sniff-tls-common")]
pub mod tls_common;
pub mod udp;

#[cfg(feature = "sniff-tls")]
pub mod tls;

#[cfg(feature = "sniff-http")]
pub mod http;

#[cfg(feature = "sniff-quic")]
pub mod quic;

use crate::cli::Config;
use crate::sniff::udp::UdpSnifferEngine;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
#[allow(unused_imports)]
use tracing::{debug, warn};

pub trait Sniffer: Send + Sync {
    fn name(&self) -> &'static str;
    fn initial_peek_len(&self) -> usize;
    fn max_peek_len(&self) -> usize;
    fn max_retries(&self) -> usize;
    fn wait_more_duration(&self) -> Duration;
    fn timeout_duration(&self) -> Duration;
    fn classify(&self, buf: &[u8], max_len: usize) -> SniffAttempt;
    fn map_error_reason(&self, err: SniffError) -> &'static str;
}

#[allow(dead_code)]
pub enum SniffAttempt {
    Matched(String),
    NeedMore,
    Abort(SniffError),
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffError {
    PeekEmpty,
    ProtocolNotMatched,
    NoTarget,
    ParseError,
    InvalidHostname,
    TooLarge,
}

#[derive(Debug, Clone, Copy)]
pub struct SniffConfig {
    pub tcp_peek_buffer_size: usize,
}

trait PeekStream {
    async fn peek_prefix(&self, buf: &mut [u8]) -> std::io::Result<usize>;
}

impl PeekStream for TcpStream {
    async fn peek_prefix(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.peek(buf).await
    }
}

async fn peek_client_prefix_counted<S: PeekStream>(
    stream: &S,
    max_len: usize,
    peek_count: Option<&AtomicUsize>,
) -> anyhow::Result<Vec<u8>> {
    if let Some(counter) = peek_count {
        counter.fetch_add(1, Ordering::SeqCst);
    }
    let mut buf = vec![0u8; max_len];
    let n = stream.peek_prefix(&mut buf).await?;
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
pub async fn peek_client_prefix(stream: &TcpStream, max_len: usize) -> anyhow::Result<Vec<u8>> {
    peek_client_prefix_counted(stream, max_len, None).await
}

async fn wait_for_more_peek_data_counted<S: PeekStream>(
    stream: &S,
    max_len: usize,
    last_len: usize,
    wait: Duration,
    peek_count: Option<&AtomicUsize>,
) -> anyhow::Result<Option<Vec<u8>>> {
    let deadline = tokio::time::Instant::now() + wait;

    // 无增长时的重试间隔：指数退避（1→2→4→…→16ms）。
    // 不能用 readable() 事件驱动：MSG_PEEK 不消费字节，缓冲区非空时
    // readiness 恒为置位，readable() 会立刻返回变成忙等。固定 5ms 则
    // 让慢速对端在 100ms 窗口里被定时器唤醒 ~20 次；退避既减唤醒，
    // 又让首包就绪快的连接（1–2ms 内增长）比原来 5ms 更早被发现。
    let mut backoff = Duration::from_millis(1);
    let backoff_cap = Duration::from_millis(16);

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(None);
        }

        let remain = deadline.saturating_duration_since(now);

        let buf = match tokio::time::timeout(
            remain,
            peek_client_prefix_counted(stream, max_len, peek_count),
        )
        .await
        {
            Ok(r) => r?,
            Err(_) => return Ok(None),
        };

        if buf.len() > last_len {
            return Ok(Some(buf));
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(None);
        }

        let sleep_for = backoff.min(deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep_for).await;
        backoff = (backoff * 2).min(backoff_cap);
    }
}

#[cfg(test)]
pub async fn wait_for_more_peek_data(
    stream: &TcpStream,
    max_len: usize,
    last_len: usize,
    wait: Duration,
) -> anyhow::Result<Option<Vec<u8>>> {
    wait_for_more_peek_data_counted(stream, max_len, last_len, wait, None).await
}

pub fn should_retry_sniff(
    engine_name: &str,
    attempt: usize,
    max_retries: usize,
    cur_len: usize,
    last_peek_len: usize,
    orig_dst: SocketAddr,
) -> bool {
    if attempt >= max_retries {
        debug!(
            engine = engine_name,
            dst = %orig_dst,
            attempts = attempt + 1,
            peek_len = cur_len,
            "sniff stop: max_retries_exceeded"
        );
        return false;
    }

    if cur_len == 0 {
        debug!(engine = engine_name, dst = %orig_dst, "sniff stop: peek_empty");
        return false;
    }

    if cur_len <= last_peek_len {
        debug!(
            engine = engine_name,
            dst = %orig_dst,
            attempt = attempt,
            peek_len = cur_len,
            "sniff stop: no_progress"
        );
        return false;
    }

    true
}

async fn sniff_engine_with_shared_buf<S: PeekStream>(
    engine: &dyn Sniffer,
    client: &S,
    orig_dst: SocketAddr,
    cfg: &SniffConfig,
    shared_buf: &mut Vec<u8>,
    peek_count: Option<&AtomicUsize>,
) -> Option<String> {
    let hard_cap = cfg.tcp_peek_buffer_size.max(1);
    let max_len = engine.max_peek_len().max(1).min(hard_cap);
    let mut peek_len = engine
        .initial_peek_len()
        .max(1)
        .min(max_len)
        .max(shared_buf.len().min(max_len));
    let max_retries = engine.max_retries();
    let wait_more = engine.wait_more_duration();
    let total_timeout = engine.timeout_duration();
    // 每个嗅探器拥有独立的重试截止时间，不被首轮等待或前序嗅探器消耗掉预算。
    let deadline = tokio::time::Instant::now() + total_timeout;

    let mut attempt = 0usize;
    let mut last_peek_len = 0usize;

    loop {
        if tokio::time::Instant::now() >= deadline {
            debug!(
                engine = engine.name(),
                dst = %orig_dst,
                timeout_ms = total_timeout.as_millis(),
                "sniff failed: timeout"
            );
            return None;
        }

        let view = &shared_buf[..shared_buf.len().min(max_len)];
        let cur_len = view.len();

        match engine.classify(view, max_len) {
            SniffAttempt::Matched(host) => {
                debug!(
                    engine = engine.name(),
                    dst = %orig_dst,
                    host = %host,
                    attempt = attempt,
                    peek_len = cur_len,
                    "sniff success"
                );
                return Some(host);
            }
            SniffAttempt::NeedMore => {
                debug!(
                    engine = engine.name(),
                    dst = %orig_dst,
                    attempt = attempt,
                    peek_len = cur_len,
                    "sniff retryable failure: insufficient_prefix"
                );

                if !should_retry_sniff(
                    engine.name(),
                    attempt,
                    max_retries,
                    cur_len,
                    last_peek_len,
                    orig_dst,
                ) {
                    return None;
                }

                if cur_len >= max_len {
                    debug!(
                        engine = engine.name(),
                        dst = %orig_dst,
                        attempt = attempt,
                        peek_len = cur_len,
                        "sniff stop: max_peek_reached"
                    );
                    return None;
                }

                last_peek_len = cur_len;
                let next_len = (peek_len.saturating_mul(2)).min(max_len);

                let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remain.is_zero() {
                    debug!(
                        engine = engine.name(),
                        dst = %orig_dst,
                        timeout_ms = total_timeout.as_millis(),
                        "sniff failed: timeout"
                    );
                    return None;
                }

                let wait = wait_more.min(remain);
                // 直接复用 wait_for_more_peek_data 返回的缓冲，不再丢弃后重复 MSG_PEEK。
                match wait_for_more_peek_data_counted(
                    client,
                    next_len,
                    last_peek_len,
                    wait,
                    peek_count,
                )
                .await
                {
                    Ok(Some(more_buf)) => {
                        *shared_buf = more_buf;
                        peek_len = next_len;
                        attempt += 1;
                    }
                    Ok(None) => {
                        debug!(
                            engine = engine.name(),
                            dst = %orig_dst,
                            attempt = attempt,
                            peek_len = cur_len,
                            "sniff stop: no_more_peek_growth"
                        );
                        return None;
                    }
                    Err(e) => {
                        debug!(
                            engine = engine.name(),
                            dst = %orig_dst,
                            attempt = attempt,
                            error = format!("{:#}", e),
                            "sniff stop: wait_more_failed"
                        );
                        return None;
                    }
                }
            }
            SniffAttempt::Abort(err) => {
                debug!(
                    engine = engine.name(),
                    reason = engine.map_error_reason(err),
                    dst = %orig_dst,
                    attempt = attempt,
                    peek_len = cur_len,
                    "sniff failed",
                );
                return None;
            }
        }
    }
}

async fn sniff_domain_counted<S: PeekStream>(
    client: &S,
    orig_dst: SocketAddr,
    sniffers: &[Arc<dyn Sniffer>],
    cfg: &SniffConfig,
    peek_count: Option<&AtomicUsize>,
) -> Option<String> {
    if sniffers.is_empty() {
        return None;
    }

    let hard_cap = cfg.tcp_peek_buffer_size.max(1);
    let first_peek_len = sniffers
        .iter()
        .map(|s| {
            s.initial_peek_len()
                .max(1)
                .min(s.max_peek_len().max(1))
                .min(hard_cap)
        })
        .max()
        .unwrap_or(1);
    let initial_timeout = sniffers
        .iter()
        .map(|s| s.timeout_duration())
        .max()
        .unwrap_or(Duration::from_millis(1));

    // 所有嗅探器共享首轮 peek：客户端先等服务端说话（SSH/SMTP/MySQL 等）时只等一次超时，
    // 不再逐个嗅探器串行各等满一遍超时。
    let mut shared_buf = match tokio::time::timeout(
        initial_timeout,
        peek_client_prefix_counted(client, first_peek_len, peek_count),
    )
    .await
    {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => {
            debug!(
                dst = %orig_dst,
                error = format!("{:#}", e),
                "sniff failed: peek_failed"
            );
            return None;
        }
        Err(_) => {
            debug!(
                dst = %orig_dst,
                timeout_ms = initial_timeout.as_millis(),
                "sniff failed: timeout"
            );
            return None;
        }
    };

    if shared_buf.is_empty() {
        debug!(dst = %orig_dst, "sniff stop: peek_empty");
        return None;
    }

    for sniffer in sniffers {
        if let Some(host) = sniff_engine_with_shared_buf(
            sniffer.as_ref(),
            client,
            orig_dst,
            cfg,
            &mut shared_buf,
            peek_count,
        )
        .await
        {
            return Some(host);
        }
    }
    None
}

pub async fn sniff_domain(
    client: &TcpStream,
    orig_dst: SocketAddr,
    sniffers: &[Arc<dyn Sniffer>],
    cfg: &SniffConfig,
) -> Option<String> {
    sniff_domain_counted(client, orig_dst, sniffers, cfg, None).await
}

pub fn build_sniffers(config: &Config) -> Vec<Arc<dyn Sniffer>> {
    #[allow(unused_mut)]
    let mut sniffers: Vec<Arc<dyn Sniffer>> = Vec::new();
    #[cfg(feature = "sniff-tls")]
    if config.sniff_tls_sni {
        use crate::sniff::tls::TlsSniffer;
        sniffers.push(Arc::new(TlsSniffer::new(
            config.tls_sniff_peek_len,
            config.tls_sniff_max_len,
            config.tls_sniff_max_retries,
            config.tls_sniff_wait_more_ms,
            config.tls_sniff_timeout_ms,
        )));
    }
    #[cfg(not(feature = "sniff-tls"))]
    if config.sniff_tls_sni {
        _ = config.tls_sniff_peek_len;
        _ = config.tls_sniff_max_len;
        _ = config.tls_sniff_max_retries;
        _ = config.tls_sniff_wait_more_ms;
        _ = config.tls_sniff_timeout_ms;
        warn!(
            "config sniff_tls_sni=true but binary compiled without sniff-tls feature; \
             TLS SNI sniffing disabled"
        );
    }
    #[cfg(feature = "sniff-http")]
    if config.sniff_http_host {
        use crate::sniff::http::HttpSniffer;
        sniffers.push(Arc::new(HttpSniffer::new(
            config.http_sniff_peek_len,
            config.http_sniff_max_len,
            config.http_sniff_max_retries,
            config.http_sniff_wait_more_ms,
            config.http_sniff_timeout_ms,
        )));
    }
    #[cfg(not(feature = "sniff-http"))]
    if config.sniff_http_host {
        _ = config.http_sniff_peek_len;
        _ = config.http_sniff_max_len;
        _ = config.http_sniff_max_retries;
        _ = config.http_sniff_wait_more_ms;
        _ = config.http_sniff_timeout_ms;
        warn!(
            "config sniff_http_host=true but binary compiled without sniff-http feature; \
             HTTP Host sniffing disabled"
        );
    }
    sniffers
}

pub fn build_udp_sniffers(config: &Config) -> Vec<Arc<dyn UdpSnifferEngine>> {
    #[cfg(feature = "sniff-quic")]
    {
        use crate::cli::QuicSniffMode;
        use crate::sniff::quic::QuicSniUdpSniffer;
        let mut sniffers: Vec<Arc<dyn UdpSnifferEngine>> = Vec::new();
        if config.quic_sniff_mode != QuicSniffMode::None {
            sniffers.push(Arc::new(QuicSniUdpSniffer));
        }
        sniffers
    }
    #[cfg(not(feature = "sniff-quic"))]
    {
        use crate::cli::QuicSniffMode;
        if config.quic_sniff_mode != QuicSniffMode::None {
            warn!(
                "config quic_sniff_mode!=none but binary compiled without sniff-quic feature; \
                 QUIC SNI sniffing disabled"
            );
        }
        Vec::new()
    }
}

#[allow(dead_code)]
pub fn is_valid_sni_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.ends_with('.') {
        return false;
    }

    let mut has_alpha = false;

    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
        if label.chars().any(|c| c.is_ascii_alphabetic()) {
            has_alpha = true;
        }
    }

    has_alpha
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // ------ is_valid_sni_hostname ------
    #[test]
    fn valid_hostname() {
        assert!(is_valid_sni_hostname("example.com"));
        assert!(is_valid_sni_hostname("EXAMPLE.com"));
        assert!(is_valid_sni_hostname("a-b.example"));
        assert!(is_valid_sni_hostname("localhost"));
    }

    #[test]
    fn empty_or_too_long_hostname() {
        assert!(!is_valid_sni_hostname(""));
        let long = "a".repeat(254);
        assert!(!is_valid_sni_hostname(&long));
    }

    #[test]
    fn leading_or_trailing_dot() {
        assert!(!is_valid_sni_hostname(".example.com"));
        assert!(!is_valid_sni_hostname("example.com."));
    }

    #[test]
    fn double_dot() {
        assert!(!is_valid_sni_hostname("example..com"));
    }

    #[test]
    fn label_start_or_end_with_dash() {
        assert!(!is_valid_sni_hostname("-example.com"));
        assert!(!is_valid_sni_hostname("example-.com"));
    }

    #[test]
    fn non_ascii_or_underscore() {
        assert!(!is_valid_sni_hostname("exa_mple.com"));
        assert!(!is_valid_sni_hostname("例子.com"));
    }

    #[test]
    fn pure_ipv4_form() {
        assert!(!is_valid_sni_hostname("127.0.0.1"));
        assert!(!is_valid_sni_hostname("192.168.1.1"));
    }

    #[test]
    fn label_too_long() {
        let label = "a".repeat(64);
        let host = format!("{}.com", label);
        assert!(!is_valid_sni_hostname(&host));
    }

    // ------ should_retry_sniff ------
    #[test]
    fn retry_when_attempt_below_max_and_data_grew() {
        let orig = "127.0.0.1:1234".parse().unwrap();
        // attempt < max_retries, cur_len > last_peek_len => true
        assert!(should_retry_sniff("test", 0, 3, 100, 50, orig));
        // attempt >= max_retries => false
        assert!(!should_retry_sniff("test", 3, 3, 100, 50, orig));
        // cur_len == 0 => false
        assert!(!should_retry_sniff("test", 0, 3, 0, 0, orig));
        // cur_len <= last_peek_len => false
        assert!(!should_retry_sniff("test", 0, 3, 50, 100, orig));
    }

    // peek 测试可用本地 TcpListener + TcpStream（需 tokio runtime）
    #[tokio::test]
    async fn peek_does_not_consume() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();

        client.write_all(b"hello").await.unwrap();

        let peeked = peek_client_prefix(&server, 10).await.unwrap();
        assert_eq!(peeked, b"hello");

        let mut buf = [0u8; 5];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[tokio::test]
    async fn wait_for_more_peek_data_sees_growth() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        // 先发送 5 字节
        server.writable().await.unwrap();
        server.try_write(b"hello").unwrap();

        let peeked = peek_client_prefix(&client, 10).await.unwrap();
        assert_eq!(peeked.len(), 5);

        // 再发送更多
        server.try_write(b" world").unwrap();

        let more = wait_for_more_peek_data(&client, 100, 5, Duration::from_secs(1))
            .await
            .unwrap()
            .unwrap();
        assert!(more.len() > 5);
        assert_eq!(&more[..11], b"hello world");
    }

    #[tokio::test]
    async fn wait_for_more_peek_data_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (_server, _) = listener.accept().await.unwrap();

        let result = wait_for_more_peek_data(&client, 100, 0, Duration::from_millis(10)).await;
        // 超时应返回 Ok(None)
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), None);
    }

    struct MockSniffer {
        name: &'static str,
        initial_peek: usize,
        max_peek: usize,
        max_retries: usize,
        wait_more: Duration,
        timeout: Duration,
        calls: AtomicUsize,
        on_need_more: Option<Arc<tokio::sync::Notify>>,
        handler: fn(&[u8]) -> SniffAttempt,
    }

    impl Sniffer for MockSniffer {
        fn name(&self) -> &'static str {
            self.name
        }
        fn initial_peek_len(&self) -> usize {
            self.initial_peek
        }
        fn max_peek_len(&self) -> usize {
            self.max_peek
        }
        fn max_retries(&self) -> usize {
            self.max_retries
        }
        fn wait_more_duration(&self) -> Duration {
            self.wait_more
        }
        fn timeout_duration(&self) -> Duration {
            self.timeout
        }
        fn classify(&self, buf: &[u8], _max_len: usize) -> SniffAttempt {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let res = (self.handler)(buf);
            if matches!(res, SniffAttempt::NeedMore)
                && let Some(ref notify) = self.on_need_more
            {
                notify.notify_one();
            }
            res
        }
        fn map_error_reason(&self, _err: SniffError) -> &'static str {
            "mock_error"
        }
    }

    #[tokio::test]
    async fn sniff_domain_silent_client_waits_only_once_across_multiple_sniffers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let s1 = Arc::new(MockSniffer {
            name: "m1",
            initial_peek: 512,
            max_peek: 1024,
            max_retries: 2,
            wait_more: Duration::from_millis(50),
            timeout: Duration::from_millis(80),
            calls: AtomicUsize::new(0),
            on_need_more: None,
            handler: |_| SniffAttempt::Abort(SniffError::ProtocolNotMatched),
        });
        let s2 = Arc::new(MockSniffer {
            name: "m2",
            initial_peek: 512,
            max_peek: 1024,
            max_retries: 2,
            wait_more: Duration::from_millis(50),
            timeout: Duration::from_millis(80),
            calls: AtomicUsize::new(0),
            on_need_more: None,
            handler: |_| SniffAttempt::Abort(SniffError::ProtocolNotMatched),
        });
        let sniffers: Vec<Arc<dyn Sniffer>> = vec![s1.clone(), s2.clone()];
        let cfg = SniffConfig {
            tcp_peek_buffer_size: 4096,
        };

        let start = tokio::time::Instant::now();
        let res = sniff_domain(&server, addr, &sniffers, &cfg).await;
        let elapsed = start.elapsed();

        assert!(res.is_none());
        // 两个 80ms 嗅探器共享首轮超时，不应串行叠加到 160ms
        assert!(
            elapsed < Duration::from_millis(145),
            "silent client should wait once (~80ms), got {:?}",
            elapsed
        );
        assert_eq!(s1.calls.load(Ordering::SeqCst), 0);
        assert_eq!(s2.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn sniff_domain_shares_peek_buffer_and_avoids_redundant_peek_on_retry() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();

        // 预先把 16 字节全部写入缓冲，但首轮 initial_peek=8 只取前 8 字节，
        // 精确钉住应用层 TcpStream::peek 调用次数：1 次首轮共享 peek + 1 次 wait_for_more 扩容 peek = 2 次。
        client.write_all(b"HOST:split.test!").await.unwrap();

        let s1 = Arc::new(MockSniffer {
            name: "reject",
            initial_peek: 8,
            max_peek: 64,
            max_retries: 1,
            wait_more: Duration::from_millis(100),
            timeout: Duration::from_millis(500),
            calls: AtomicUsize::new(0),
            on_need_more: None,
            handler: |_| SniffAttempt::Abort(SniffError::ProtocolNotMatched),
        });
        let s2 = Arc::new(MockSniffer {
            name: "split",
            initial_peek: 8,
            max_peek: 64,
            max_retries: 2,
            wait_more: Duration::from_millis(200),
            timeout: Duration::from_millis(500),
            calls: AtomicUsize::new(0),
            on_need_more: None,
            handler: |buf| {
                if buf.len() < 16 {
                    SniffAttempt::NeedMore
                } else if let Some(rest) = buf.strip_prefix(b"HOST:") {
                    SniffAttempt::Matched(String::from_utf8_lossy(rest).to_string())
                } else {
                    SniffAttempt::Abort(SniffError::ProtocolNotMatched)
                }
            },
        });

        let peeks = AtomicUsize::new(0);
        let sniffers: Vec<Arc<dyn Sniffer>> = vec![s1.clone(), s2.clone()];
        let cfg = SniffConfig {
            tcp_peek_buffer_size: 4096,
        };
        let host = sniff_domain_counted(&server, addr, &sniffers, &cfg, Some(&peeks)).await;

        assert_eq!(host.as_deref(), Some("split.test!"));
        assert_eq!(s1.calls.load(Ordering::SeqCst), 1);
        assert_eq!(s2.calls.load(Ordering::SeqCst), 2);
        // 关键断言：统计应用层 TcpStream::peek 调用次数；若 s2 重做首轮 peek 或重试丢弃 wait_for_more 缓冲，peeks 将为 3 或 4
        assert_eq!(peeks.load(Ordering::SeqCst), 2);

        // 确认 peek 未消费任何字节
        let mut raw = [0u8; 16];
        server.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"HOST:split.test!");
    }

    /// 受控内存 peek 流：与 Tokio 暂停时钟配合，完全不经过内核 TCP 栈，
    /// 避免真实 loopback I/O 与虚拟截止时间竞争。
    struct FakePeekStream {
        buf: std::sync::Mutex<Vec<u8>>,
        notify: tokio::sync::Notify,
    }

    impl FakePeekStream {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                buf: std::sync::Mutex::new(Vec::new()),
                notify: tokio::sync::Notify::new(),
            })
        }

        fn push(&self, chunk: &[u8]) {
            self.buf.lock().unwrap().extend_from_slice(chunk);
            self.notify.notify_waiters();
        }
    }

    impl PeekStream for FakePeekStream {
        async fn peek_prefix(&self, dst: &mut [u8]) -> std::io::Result<usize> {
            loop {
                let notified = self.notify.notified();
                {
                    let guard = self.buf.lock().unwrap();
                    if !guard.is_empty() {
                        let n = guard.len().min(dst.len());
                        dst[..n].copy_from_slice(&guard[..n]);
                        return Ok(n);
                    }
                }
                notified.await;
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn sniff_domain_late_first_chunk_gives_second_sniffer_independent_retry_budget() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let stream = FakePeekStream::new();

        let need_more_notify = Arc::new(tokio::sync::Notify::new());
        let s1 = Arc::new(MockSniffer {
            name: "reject",
            initial_peek: 8,
            max_peek: 64,
            max_retries: 1,
            wait_more: Duration::from_millis(100),
            timeout: Duration::from_millis(100),
            calls: AtomicUsize::new(0),
            on_need_more: None,
            handler: |_| SniffAttempt::Abort(SniffError::ProtocolNotMatched),
        });
        let s2 = Arc::new(MockSniffer {
            name: "split",
            initial_peek: 8,
            max_peek: 64,
            max_retries: 2,
            wait_more: Duration::from_millis(100),
            timeout: Duration::from_millis(100),
            calls: AtomicUsize::new(0),
            on_need_more: Some(need_more_notify.clone()),
            handler: |buf| {
                if buf.len() < 16 {
                    SniffAttempt::NeedMore
                } else if let Some(rest) = buf.strip_prefix(b"HOST:") {
                    SniffAttempt::Matched(String::from_utf8_lossy(rest).to_string())
                } else {
                    SniffAttempt::Abort(SniffError::ProtocolNotMatched)
                }
            },
        });

        // 纯内存 FakePeekStream + Tokio 暂停虚拟时钟，完全确定性、无真实 I/O 竞态：
        // 首段在虚拟时刻 t=90ms 写入，等 s2 发出 NeedMore 后再推进 30ms（t=120ms > 100ms）
        // 写入第二段；s2 享有独立 100ms 重试预算（截止 t=190ms），确定性识别成功。
        let writer = tokio::spawn({
            let stream = Arc::clone(&stream);
            async move {
                tokio::time::sleep(Duration::from_millis(90)).await;
                stream.push(b"HOST:lat");
                need_more_notify.notified().await;
                tokio::time::sleep(Duration::from_millis(30)).await;
                stream.push(b"e.test!!");
            }
        });

        let sniffers: Vec<Arc<dyn Sniffer>> = vec![s1.clone(), s2.clone()];
        let cfg = SniffConfig {
            tcp_peek_buffer_size: 4096,
        };
        let host = tokio::time::timeout(
            Duration::from_secs(2),
            sniff_domain_counted(stream.as_ref(), addr, &sniffers, &cfg, None),
        )
        .await
        .expect("sniff_domain should finish within virtual test timeout");
        if host.is_none() {
            writer.abort();
        }
        assert_eq!(host.as_deref(), Some("late.test!!"));
        tokio::time::timeout(Duration::from_secs(1), writer)
            .await
            .expect("writer task should finish")
            .unwrap();
        assert_eq!(s1.calls.load(Ordering::SeqCst), 1);
        assert_eq!(s2.calls.load(Ordering::SeqCst), 2);
        assert_eq!(stream.buf.lock().unwrap().as_slice(), b"HOST:late.test!!");
    }
}
