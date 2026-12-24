//! HTTP 代理入站（mixed 模式的 HTTP 侧）：`CONNECT` 隧道 + 明文 `http://` 转发。
//!
//! 与 SOCKS5 共用 `socks5_listen` 与同一套认证凭据：首字节不是 `0x05` 就进这里
//! （分流见 [`crate::socks5_in::handle_socks5_in_connection`]）。
//!
//! 握手只负责解析出「要连的目标 + 要怎么回话」，建连与转发一律交给
//! [`crate::socks5_in::connect_inbound_target`] + [`crate::tcp::relay_established`]，
//! 保证同一端口上两种协议的分流结论完全一致。
//!
//! 刻意不做的事：
//! - **明文侧只做 GET / HEAD**，其余方法一律 405，带了 `Content-Length` /
//!   `Transfer-Encoding` 的请求一律 400。这是个最小 HTTP 代理，不是 HTTP 服务器，
//!   正文边界那套逻辑不值得维护；HTTPS 下的任何方法都走 CONNECT，不受影响。
//! - **不支持管线化**。一条连接只处理一条请求，请求头后面多出的字节一律 400。
//! - **响应方向单独拷**。明文转发只把上游的响应拷回客户端；客户端在响应之后继续
//!   发来的字节直接断开，绝不转发 —— 源站忽略 `Connection: close` 也偷不到下一条。
//! - **不宽松解析**。裸 `\r`/`\n`、非首行缺冒号、请求行多字段一律 400 ——
//!   走私靠的就是「同一段字节有两种读法」，代理和源站各读一种。

use anyhow::{Context, Result, anyhow, bail};
use std::net::{Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::socks5::Socks5ReplyError;
use crate::socks5_in::{Socks5InTarget, connect_inbound_target, target_from_host_port};
use crate::state::AppState;
use crate::tcp::relay_established;
use crate::upstream::Upstream;

/// 请求头上限。代理请求头不会有这么大的合法用途，超过即视为攻击/串流错位。
const MAX_HEAD_SIZE: usize = 32 * 1024;

/// 明文转发时每个方向的读写缓冲，与 `relay.rs` 的默认值一致。
const RELAY_BUF_SIZE: usize = 8 * 1024;

const CONNECT_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// 解析后的请求类型。
#[derive(Debug)]
enum HttpRequestKind {
    /// `CONNECT host:port`：建连成功后回 200，之后是裸字节隧道。
    Connect,
    /// 明文 HTTP：请求行/头已按「直接发给源站」重写，随建连一起送给上游。
    Forward { head: Vec<u8> },
}

#[derive(Debug)]
struct HttpProxyRequest {
    target: Socks5InTarget,
    kind: HttpRequestKind,
    /// 请求头之后已经读进缓冲的字节。只有 CONNECT 会有（客户端抢跑的隧道载荷）；
    /// 明文转发出现任何多余字节都在解析阶段 400 了。
    trailing: Vec<u8>,
}

pub(crate) async fn handle_http_in_connection(
    client: &mut TcpStream,
    peer_addr: SocketAddr,
    state: &Arc<AppState>,
    deadline: tokio::time::Instant,
) -> Result<()> {
    let creds = state.socks5_in_credentials();
    let req = tokio::time::timeout_at(deadline, read_http_request(client, creds))
        .await
        .map_err(|_| anyhow!("HTTP inbound handshake timeout"))??;

    // 空闲回收沿用 `half_close_timeout`（默认 600s，`0` = 关闭）：tproxy 路径用它
    // 回收「半关闭后静默」的会话，明文转发还要多收一类 —— 没半关闭就静默的。
    // `socks5_listen` 没有并发上限，漏一条就永久占着协程、两个 fd 和活跃连接计数。
    let idle = match state.config.half_close_timeout {
        0 => None,
        secs => Some(Duration::from_secs(secs)),
    };

    let connected = connect_inbound_target(client, peer_addr, &req.target, state).await;
    match connected {
        Ok((orig_dst, mut conn)) => {
            let HttpProxyRequest { kind, trailing, .. } = req;
            match kind {
                HttpRequestKind::Connect => {
                    // 200 必须等真正建连成功后再回：客户端拿它当「隧道可用」的信号，
                    // 提前回等于把失败伪装成成功。
                    client
                        .write_all(CONNECT_ESTABLISHED)
                        .await
                        .context("failed to send HTTP CONNECT reply")?;
                    if !trailing.is_empty() {
                        conn.upstream
                            .write_all(&trailing)
                            .await
                            .context("failed to forward early client payload upstream")?;
                    }
                    relay_established(
                        client,
                        &mut conn.upstream,
                        conn.up.as_ref(),
                        orig_dst,
                        state,
                    )
                    .await
                }
                HttpRequestKind::Forward { head } => {
                    // 明文 HTTP 没有隧道：重写后的请求头直接送给上游，然后只回传响应。
                    write_idle(&mut conn.upstream, &head, idle)
                        .await
                        .context("failed to send HTTP request upstream")?;
                    relay_forward_response(client, &mut conn.upstream, conn.up.as_ref(), idle).await
                }
            }
        }
        Err(e) => {
            let (status, reason) = http_status_for(&e);
            // 客户端可能已经走了，回写失败不该盖掉真正的错误。
            let _ = write_status(client, status, reason, None).await;
            Err(e)
        }
    }
}

/// 明文转发的收尾：只把响应拷回客户端。
///
/// 这个方向绝不转发客户端后续的字节 —— 那要么是第二条请求（带着代理凭据和别的
/// 站点的 Cookie），要么是我们明确不支持的请求正文，两种都不能到源站。
///
/// 读和写都按**进展**计空闲超时：慢速大响应不会被误杀，但停读的对端、以及拷完
/// 响应仍不关连接的源站会被回收（`socks5_listen` 没有并发上限，漏一条就永久占着
/// 协程、两个 fd 和活跃连接计数）。
async fn relay_forward_response(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    up: Option<&Arc<Upstream>>,
    idle: Option<Duration>,
) -> Result<()> {
    // 与 relay_established 一致：活跃连接计数与 TCP_INFO 采样覆盖整段转发，
    // 否则明文 HTTP 的连接完全不参与上游评分与黑洞检测。
    let _token = up.map(|up| up.track(upstream.as_raw_fd()));

    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    let (mut client_read, mut client_write) = client.split();

    // 响应回传是整个循环共用的一个 future，不能每轮重建：客户端合法半关闭时
    // select 会放弃另一分支，正在写的那一块会被连人带字节一起丢掉，后续读到的
    // 是下一块 —— 响应就出现空洞或截断。pin 在外面，探测到半关闭只是关掉探测
    // 分支，回传任务继续跑。
    let download = async {
        loop {
            let n = read_idle(upstream, &mut buf, idle)
                .await
                .context("failed to read the HTTP response")?;
            if n == 0 {
                return Ok(());
            }
            write_idle(&mut client_write, &buf[..n], idle)
                .await
                .context("failed to send the HTTP response to the client")?;
        }
    };
    tokio::pin!(download);

    let mut probe = [0u8; 1];
    let mut client_eof = false;
    loop {
        tokio::select! {
            // biased：已就绪的响应必须先写完。否则客户端多余字节与响应同时就绪时，
            // 客户端分支可能先赢并丢掉进行中的 download，响应被截断。
            biased;
            res = &mut download => return res,
            // 客户端半关闭写半边是合法的：只关掉这个分支，回传任务不受影响。
            probed = client_read.read(&mut probe), if !client_eof => {
                match probed {
                    Ok(0) => client_eof = true,
                    // 这条连接上的第二条请求：不转发，直接断开。
                    Ok(_) => bail!(
                        "client sent a second request on the same HTTP proxy connection"
                    ),
                    Err(e) => return Err(e).context("failed to read from the client"),
                }
            }
        }
    }
}

/// 带空闲超时的写：每写出一次字节就重新计时。
///
/// 只给读加超时是不够的：客户端请求大文件后停读（接收窗口降为 0）时，写方向会一直
/// 挂在 `write_all` 上，外层根本没有机会轮询那个超时。
async fn write_idle<W>(stream: &mut W, mut buf: &[u8], idle: Option<Duration>) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    while !buf.is_empty() {
        let written = match idle {
            Some(idle) => tokio::time::timeout(idle, stream.write(buf))
                .await
                .map_err(|_| {
                    anyhow!(
                        "inbound forward relay idle for {}s while writing, session reclaimed",
                        idle.as_secs()
                    )
                })?,
            None => stream.write(buf).await,
        };
        let n = written.context("failed to write to the peer")?;
        if n == 0 {
            bail!("peer stopped accepting bytes (write returned 0)");
        }
        buf = &buf[n..];
    }
    Ok(())
}

/// 带空闲超时的读：每读到一次字节就重新计时。
///
/// 判据是「进展」而不是「总时长」—— 慢速大响应只要求一直在动，不限制总耗时。
async fn read_idle(
    stream: &mut TcpStream,
    buf: &mut [u8],
    idle: Option<Duration>,
) -> Result<usize> {
    let read = stream.read(buf);
    let n = match idle {
        Some(idle) => tokio::time::timeout(idle, read).await.map_err(|_| {
            anyhow!(
                "inbound forward relay idle for {}s, session reclaimed",
                idle.as_secs()
            )
        })?,
        None => read.await,
    };
    n.context("failed to read from the peer")
}

/// 读请求头并解析成「目标 + 回复方式」。
///
/// `creds` 为 `Some` 时要求 `Proxy-Authorization: Basic`，与 SOCKS5 侧
/// 「配了凭据就只接受认证」的口径一致 —— 同一端口不能一边要密码一边放行。
async fn read_http_request(
    client: &mut TcpStream,
    creds: Option<(&str, &str)>,
) -> Result<HttpProxyRequest> {
    let (head, trailing) = read_head(client).await?;

    if has_bare_line_break(&head) {
        return reject(
            client,
            400,
            "Bad Request",
            None,
            "bare CR or LF in HTTP request head".to_string(),
        )
        .await;
    }

    let lines = head_lines(&head);
    let Some(request_line) = lines.first() else {
        return reject(
            client,
            400,
            "Bad Request",
            None,
            "empty HTTP request".to_string(),
        )
        .await;
    };
    let Some((method, request_target, version)) = parse_request_line(request_line) else {
        return reject(
            client,
            400,
            "Bad Request",
            None,
            "malformed HTTP request line".to_string(),
        )
        .await;
    };
    for line in lines.iter().skip(1) {
        let Some(name) = header_name(line) else {
            return reject(
                client,
                400,
                "Bad Request",
                None,
                "malformed HTTP header line".to_string(),
            )
            .await;
        };
        // 头值里只允许 HTAB、可见字符和 obs-text（>= 0x80）：NUL 之类的控制字节
        // 会让不同实现各读一种。高位字节是合法的（GBK 的 Cookie/Referer），保留。
        let value = &line[name.len() + 1..];
        if value
            .iter()
            .any(|b| (*b < 0x20 && *b != b'\t') || *b == 0x7f)
        {
            return reject(
                client,
                400,
                "Bad Request",
                None,
                "control byte in an HTTP header value".to_string(),
            )
            .await;
        }
    }

    if let Some((user, pass)) = creds
        && !check_basic_auth(&lines, user, pass)
    {
        return reject(
            client,
            407,
            "Proxy Authentication Required",
            Some("Proxy-Authenticate: Basic realm=\"xtp-rs\""),
            "HTTP proxy authentication failed".to_string(),
        )
        .await;
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = match parse_authority(request_target) {
            Ok(target) => target,
            Err(e) => return reject(client, 400, "Bad Request", None, format!("{e:#}")).await,
        };
        return Ok(HttpProxyRequest {
            target,
            kind: HttpRequestKind::Connect,
            trailing,
        });
    }

    // 明文侧只做 GET / HEAD：这是个最小 HTTP 代理，不是 HTTP 服务器。其他方法
    // 一律 405 —— 它们几乎都带正文，而正文的边界只能靠 Content-Length 或自己解析
    // 分块才能确定，且「正文」和「下一条请求」在字节流上长得一模一样。HTTPS 下的
    // 任何方法都走 CONNECT 隧道，不受这条限制影响。
    if !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")) {
        return reject(
            client,
            405,
            "Method Not Allowed",
            Some("Allow: GET, HEAD, CONNECT"),
            "unsupported method on the plain-HTTP forward path".to_string(),
        )
        .await;
    }
    // GET / HEAD 本来没有正文：带了 Content-Length / Transfer-Encoding 说明客户端
    // 对协议的理解和这条路径不一致，直接拒掉。
    if let Some(name) = body_framing_header(&lines) {
        return reject(
            client,
            400,
            "Bad Request",
            None,
            format!(
                "plain-HTTP forwarding only supports body-less requests ({} header)",
                String::from_utf8_lossy(name)
            ),
        )
        .await;
    }
    // 头之后还有字节：没有正文可解释，那只能是下一条请求（可能带代理凭据和别的
    // 站点的 Cookie），既不能转发也不该假装没看见。
    if !trailing.is_empty() {
        return reject(
            client,
            400,
            "Bad Request",
            None,
            "HTTP pipelining is not supported: bytes after the request head".to_string(),
        )
        .await;
    }

    let (target, head) = match rewrite_forward_request(method, request_target, version, &lines) {
        Ok(v) => v,
        Err(e) => return reject(client, 400, "Bad Request", None, format!("{e:#}")).await,
    };
    Ok(HttpProxyRequest {
        target,
        kind: HttpRequestKind::Forward { head },
        trailing,
    })
}

/// 回一个错误状态再返回 `Err`，让「写回复」和「报错」不会漏掉一半。
async fn reject(
    client: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_header: Option<&str>,
    why: String,
) -> Result<HttpProxyRequest> {
    let _ = write_status(client, status, reason, extra_header).await;
    Err(anyhow!(why))
}

/// 读到 `\r\n\r\n` 为止，返回 `(含空行的头, 头之后多读进来的字节)`。
async fn read_head(client: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        // 只重扫新到的字节（终止符可能跨读取边界，回退 3 字节），否则慢速客户端
        // 逐字节发满 32KB 会让这条连接做 O(n²) 的窗口比较 —— 这条监听没有并发上限，
        // 路由器那种算力下几十条连接就能打满 CPU。
        let resume = buf.len().saturating_sub(3);
        let n = client
            .read(&mut tmp)
            .await
            .context("failed to read HTTP request head")?;
        if n == 0 {
            bail!("connection closed before the HTTP request head completed");
        }
        buf.extend_from_slice(&tmp[..n]);

        if let Some(pos) = find_head_end(&buf[resume..]) {
            let end = resume + pos;
            // 先找终止符再判长度：单次 read 最多多带 1KB 的正文，用 buf 长度当阈值
            // 会误杀「小头 + 大正文」的正常请求，但终止符位置超限就是真的超限。
            if end > MAX_HEAD_SIZE {
                bail!("HTTP request head exceeds {MAX_HEAD_SIZE} bytes");
            }
            let trailing = buf.split_off(end);
            return Ok((buf, trailing));
        }
        if buf.len() > MAX_HEAD_SIZE {
            bail!("HTTP request head exceeds {MAX_HEAD_SIZE} bytes");
        }
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

/// 请求头里只允许成对的 CRLF。
///
/// 裸 `\r` 或裸 `\n` 会让同一段字节有两种解析方式（客户端发 `X: 1\nHost: evil`，
/// 我们读成一行、源站读成两行），这正是 HTTP 请求走私的入口，所以直接拒绝。
fn has_bare_line_break(head: &[u8]) -> bool {
    let mut i = 0;
    while i < head.len() {
        match head[i] {
            b'\r' => {
                if head.get(i + 1) != Some(&b'\n') {
                    return true;
                }
                i += 2;
            }
            b'\n' => return true,
            _ => i += 1,
        }
    }
    false
}

/// 按 CRLF 切成行，丢掉末尾空行。
///
/// 返回字节切片而不是 `&str`：HTTP/1.1 允许头值里出现非 UTF-8 字节（GBK 的
/// Cookie / Referer 很常见），强制整段 UTF-8 会把这类请求直接断连。只有请求行
/// 和 Basic 凭据需要当文本处理。
fn head_lines(head: &[u8]) -> Vec<&[u8]> {
    head.split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty())
        .collect()
}

fn parse_request_line(line: &[u8]) -> Option<(&str, &str, &str)> {
    let line = std::str::from_utf8(line).ok()?;
    // 严格三段：`GET / HTTP/1.1 EXTRA` 这种多字段请求行一律拒，别给走私留解释空间。
    let mut parts = line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if method.is_empty() || !method.bytes().all(is_token_byte) {
        return None;
    }
    // 空目标（`GET  HTTP/1.1`）与任何控制字符都不该进重写后的请求行：制表符之类
    // 的字符会让把它当分隔符的源站把一条请求读成两条。
    if target.is_empty() || target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    Some((method, target, version))
}

/// RFC 9110 token 字符（方法名与头名都只允许这些）。
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// 头行的名字部分；缺冒号或名字非法返回 `None`。
fn header_name(line: &[u8]) -> Option<&[u8]> {
    let idx = line.iter().position(|b| *b == b':')?;
    let name = &line[..idx];
    (!name.is_empty() && name.iter().all(|b| is_token_byte(*b))).then_some(name)
}

/// 请求是否声明了正文；是则返回那个头名（用来把原因写进错误里）。
///
/// 任何 `Content-Length` 和任何 `Transfer-Encoding` 都拒，包括 `0`：GET / HEAD
/// 本来没有正文，出现这两个头说明客户端对这条路径的理解和实现不一致，与其猜不如
/// 回 400 —— 含糊的框架就是走私的入口。
fn body_framing_header<'a>(lines: &[&'a [u8]]) -> Option<&'a [u8]> {
    for line in lines.iter().skip(1) {
        let Some(name) = header_name(line) else {
            continue;
        };
        if name.eq_ignore_ascii_case(b"transfer-encoding")
            || name.eq_ignore_ascii_case(b"content-length")
        {
            return Some(name);
        }
    }
    None
}

fn find_header_value<'a>(lines: &[&'a [u8]], name: &[u8]) -> Option<&'a [u8]> {
    lines.iter().skip(1).find_map(|line| {
        let idx = line.iter().position(|b| *b == b':')?;
        line[..idx]
            .eq_ignore_ascii_case(name)
            .then(|| line[idx + 1..].trim_ascii())
    })
}

/// `host:port` / `[v6]:port` / `[v6]` → `(host, 端口字符串)`。
///
/// CONNECT 的 authority 与明文 URI 的 authority 都走这里，校验必须一致 —— 否则
/// 同一个无效目标会因请求类型不同而被拒或进入选路。
///
/// - 带 zone id 的 IPv6 字面量（`[::1%1]`）拒：`Ipv6Addr` 解析不了它，目标会退化
///   成域名交给上游，由上游再解析一次连到它自己的环回 —— 环回拦截形同虚设。
/// - `user:pass@host` 拒：代理不做认证转发，凭据只该出现在 `Proxy-Authorization`。
/// - 端口只认十进制数字：`+80` 之类 `u16::from_str` 也收，但不是合法 authority。
///
/// 错误消息不带原始输入：调用方会把它写进日志，而 authority 里可能有凭据。
fn split_host_port(s: &str) -> Result<(&str, Option<u16>)> {
    let (host, port) = split_host_port_inner(s)?;
    if host.is_empty() {
        bail!("empty host in the target authority");
    }
    if host.contains('%') {
        bail!("IPv6 zone id or percent-encoded host is not supported");
    }
    if host.contains('@') {
        bail!("userinfo in the target authority is not supported");
    }
    // 普通主机里出现方括号或 URI 分隔符，说明客户端把整个 URI 塞进了 authority
    // （`example.com]`、`example.com/path`）：这些不会解析成功，早点 400 比让它
    // 进选路换一条误导性的建连错误好。方括号形式已在上面校验成 IPv6 字面量。
    if host.contains(['[', ']', '/', '?', '#']) {
        bail!("invalid character in the target host");
    }
    let port = match port {
        None => None,
        Some(port) => {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                bail!("port in the target authority must be decimal digits");
            }
            let port: u16 = port
                .parse()
                .context("port in the target authority is out of range")?;
            if port == 0 {
                bail!("port 0 is not a valid target");
            }
            Some(port)
        }
    };
    Ok((host, port))
}

/// 非括号形式里出现第二个冒号就是裸 IPv6（`CONNECT 2001:db8::1`）：主机与端口
/// 没法可靠区分，直接报错而不是猜 —— 猜错会把 `2001:db8:` 当域名发出去。
fn split_host_port_inner(s: &str) -> Result<(&str, Option<&str>)> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| anyhow!("unterminated IPv6 literal in the target authority"))?;
        let host = &rest[..end];
        // 方括号只用于 IPv6 字面量。`[example.com]` 这种写法当域名交给选路，只会
        // 换来一条误导性的建连错误。
        host.parse::<Ipv6Addr>()
            .map_err(|_| anyhow!("bracketed host is not an IPv6 literal"))?;
        let after = &rest[end + 1..];
        let port = match after {
            "" => None,
            _ => Some(
                after
                    .strip_prefix(':')
                    .ok_or_else(|| anyhow!("junk after the IPv6 literal"))?,
            ),
        };
        return Ok((host, port));
    }
    match s.split_once(':') {
        Some((host, port)) => {
            if port.contains(':') {
                bail!("bare IPv6 address must be bracketed");
            }
            Ok((host, Some(port)))
        }
        None => Ok((s, None)),
    }
}

/// `host:port` → 入站目标（CONNECT 用，端口必需）。
fn parse_authority(authority: &str) -> Result<Socks5InTarget> {
    let (host, port) = split_host_port(authority)?;
    let port = port.ok_or_else(|| anyhow!("missing port in the CONNECT authority"))?;
    Ok(target_from_host_port(host, port))
}

/// 明文 HTTP：把代理形式的请求改写成源站形式。
///
/// 只接受绝对 `http://` URI —— 目标主机藏在 URI 里，这是代理请求唯一可靠的目标
/// 来源。`https://` 必须走 CONNECT，origin-form（`GET /path`）是客户端把我们当
/// 源站了，没有主机名就没法分流，直接 400 比猜一个默认主机安全。
fn rewrite_forward_request(
    method: &str,
    request_target: &str,
    version: &str,
    lines: &[&[u8]],
) -> Result<(Socks5InTarget, Vec<u8>)> {
    let parsed = parse_absolute_http_uri(request_target)?;
    let named_by_connection = connection_tokens(lines);

    let mut out = Vec::with_capacity(1024);
    out.extend_from_slice(format!("{method} {} {version}\r\n", parsed.path_and_query).as_bytes());
    for line in lines.iter().skip(1) {
        let name = header_name(line).ok_or_else(|| anyhow!("malformed HTTP header line"))?;
        if is_hop_by_hop_header(name)
            || named_by_connection.contains(name.to_ascii_lowercase().as_slice())
        {
            continue;
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("Host: {}\r\n", parsed.host_header()).as_bytes());
    // 每条请求一条连接：我们不实现客户端侧的连接复用，明确告知源站比让对端
    // 等一个永远不会来的下一条请求更安全。
    out.extend_from_slice(b"Connection: close\r\n\r\n");

    Ok((target_from_host_port(&parsed.host, parsed.port), out))
}

/// 不能透给源站的头：`Host` 由我们按绝对 URI 重写，`Connection`/`Keep-Alive`
/// 与固定的 `Connection: close` 冲突，`Proxy-*` 只属于客户端与代理之间。
fn is_hop_by_hop_header(name: &[u8]) -> bool {
    [
        b"host".as_slice(),
        b"connection",
        b"keep-alive",
        b"proxy-connection",
        b"proxy-authorization",
        b"proxy-authenticate",
        // 这个前端不支持分块编码、拖挂头和协议升级：未被 `Connection` 点名时
        // 也不能透给源站，否则等于承诺了我们做不到的能力。
        b"te",
        b"trailer",
        b"upgrade",
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
}

/// `Connection` 点名的、只对这一跳有效的头名（小写集合）。
///
/// `Connection: Upgrade` + `Upgrade: websocket` 这种组合里，只删固定名单等于把
/// `Upgrade` 透给源站 —— 源站会以为这一跳支持升级，而我们并不转发升级。
fn connection_tokens(lines: &[&[u8]]) -> std::collections::HashSet<Vec<u8>> {
    let mut tokens = std::collections::HashSet::new();
    for line in lines.iter().skip(1) {
        let Some(name) = header_name(line) else {
            continue;
        };
        if !name.eq_ignore_ascii_case(b"connection") {
            continue;
        }
        for token in line[name.len() + 1..].split(|b| *b == b',') {
            let token = token.trim_ascii();
            if !token.is_empty() {
                tokens.insert(token.to_ascii_lowercase());
            }
        }
    }
    tokens
}

struct ParsedUri {
    host: String,
    port: u16,
    path_and_query: String,
}

impl ParsedUri {
    fn host_header(&self) -> String {
        let is_v6 = self.host.parse::<Ipv6Addr>().is_ok();
        match (is_v6, self.port) {
            (true, 80) => format!("[{}]", self.host),
            (true, port) => format!("[{}]:{port}", self.host),
            (false, 80) => self.host.clone(),
            (false, port) => format!("{}:{port}", self.host),
        }
    }
}

fn parse_absolute_http_uri(target: &str) -> Result<ParsedUri> {
    let rest = target.strip_prefix("http://").ok_or_else(|| {
        anyhow!("only absolute http:// URIs can be forwarded (use CONNECT for https)")
    })?;

    // 路径 / 查询 / 片段取最早出现的那个：没有 '/' 的 `http://host?q=1` 也必须把
    // 查询留住，否则主机名会被拼成 `host?q=1`，查询参数整段丢掉。
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let tail = &rest[end..];
    if authority.is_empty() {
        bail!("missing authority in the request target");
    }
    let (host, port) = split_host_port(authority)?;
    let port = port.unwrap_or(80);

    // 片段（`#...`）不发给源站；没有路径时补 '/'。
    let path_and_query = match tail.split_once('#').map_or(tail, |(before, _)| before) {
        "" => "/".to_string(),
        path if path.starts_with('/') => path.to_string(),
        query => format!("/{query}"),
    };

    Ok(ParsedUri {
        host: host.to_string(),
        port,
        path_and_query,
    })
}

/// 校验 `Proxy-Authorization: Basic`。
///
/// 比较用普通 `==`：与 SOCKS5 侧同样的取舍，不为此引入常量时间比较。
fn check_basic_auth(lines: &[&[u8]], user: &str, pass: &str) -> bool {
    let Some(value) = find_header_value(lines, b"proxy-authorization") else {
        return false;
    };
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let Some((scheme, encoded)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Some(decoded) = decode_base64(encoded.trim()) else {
        return false;
    };
    // RFC 7617：第一个冒号是分隔符，用户名本身不能含冒号。按协议拆开分别比较，
    // 而不是把整串拿去和 `user:pass` 比字节 —— 后者会让「用户名含冒号」的配置在
    // HTTP 侧被解释成另一组用户名/密码，与 SOCKS5 侧（有长度前缀）行为不一致。
    let Some(colon) = decoded.iter().position(|b| *b == b':') else {
        return false;
    };
    decoded[..colon] == *user.as_bytes() && decoded[colon + 1..] == *pass.as_bytes()
}

/// 解标准 Base64，容忍缺失的 `=` 填充。
///
/// 只为 `Proxy-Authorization: Basic` 服务，不值得引一个依赖：解码失败一律当认证
/// 失败，调用方不需要区分是填充错还是字符非法。
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn sextet(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for byte in input.bytes() {
        // 填充只在末尾有意义，直接跳过；中间的 '=' 会让后面解出垃圾，但那同样
        // 是认证失败，没必要单独报错。
        if byte == b'=' {
            continue;
        }
        acc = (acc << 6) | sextet(byte)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

async fn write_status(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_header: Option<&str>,
) -> Result<()> {
    let mut resp = format!("HTTP/1.1 {status} {reason}\r\n");
    if let Some(extra) = extra_header {
        resp.push_str(extra);
        resp.push_str("\r\n");
    }
    resp.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
    stream
        .write_all(resp.as_bytes())
        .await
        .context("failed to send HTTP error response")
}

/// 建连错误 → HTTP 状态码。
///
/// 环回/规则拒绝必须区别于「目标连不上」：前者是策略，回 403；后者是上游问题，
/// 回 502/504。否则客户端分不清「被墙了」还是「代理坏了」。
fn http_status_for(e: &anyhow::Error) -> (u16, &'static str) {
    // 域名本地解析超时要先判：强制直连的域名解析不出来时，错误链上套着一个
    // `Socks5ReplyError(0x04)`（SOCKS5 侧的语义），但那不是「网关坏」而是超时。
    if e.downcast_ref::<crate::socks5_in::ResolveTimeout>()
        .is_some()
    {
        return (504, "Gateway Timeout");
    }
    if let Some(reply) = e.downcast_ref::<Socks5ReplyError>() {
        return match reply.0 {
            0x02 => (403, "Forbidden"),
            0x06 => (504, "Gateway Timeout"),
            // 0x04 是「域名已判直连但本地解析不出 IP」：底层如果其实是超时，那是
            // 504 而不是「网关坏」——`lookup_host` 自己也可能直接回 ETIMEDOUT。
            0x04 if has_io_timeout(e) => (504, "Gateway Timeout"),
            _ => (502, "Bad Gateway"),
        };
    }
    if has_io_timeout(e) {
        return (504, "Gateway Timeout");
    }
    (502, "Bad Gateway")
}

/// 错误链里是否有底层 I/O 超时。
///
/// `downcast_ref` 会走完整个 context 链，所以套了 `Socks5ReplyError` 也能找到原始的
/// `io::Error`；`kind()` 同时覆盖内核 ETIMEDOUT 与应用层
/// `io::Error::new(TimedOut, ...)`。
fn has_io_timeout(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::TcpListener;

    /// 起一对 loopback 连接：返回 (服务端, 客户端)。
    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    /// 跑 `read_http_request`，客户端写 `send`，并按长度读回服务端写出的回复。
    async fn run(
        send: &[u8],
        expect_reply_len: usize,
        creds: Option<(&str, &str)>,
    ) -> (Result<HttpProxyRequest>, Vec<u8>) {
        let (mut server, mut client) = pair().await;
        client.write_all(send).await.unwrap();

        let result = read_http_request(&mut server, creds).await;
        // 先关服务端：该回而没回的路径上客户端会立刻读到 EOF，而不是等满超时。
        drop(server);

        let mut out = vec![0u8; expect_reply_len];
        if expect_reply_len > 0 {
            tokio::time::timeout(Duration::from_millis(500), client.read_exact(&mut out))
                .await
                .expect("server reply timed out")
                .expect("short server reply");
        }
        (result, out)
    }

    fn expected_status(status: u16, reason: &str, extra: Option<&str>) -> Vec<u8> {
        let mut resp = format!("HTTP/1.1 {status} {reason}\r\n");
        if let Some(extra) = extra {
            resp.push_str(extra);
            resp.push_str("\r\n");
        }
        resp.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
        resp.into_bytes()
    }

    /// 断言这次请求被回 `expected` 整段响应并返回错误。
    async fn assert_rejected_with(send: &[u8], expected: Vec<u8>, what: &str) {
        let (result, out) = run(send, expected.len(), None).await;
        assert!(result.is_err(), "{what} 应被拒");
        assert_eq!(
            out,
            expected,
            "{what} 应回 {:?}",
            String::from_utf8_lossy(&expected)
        );
    }

    /// 断言这次请求被回 `400` 并返回错误。
    async fn assert_bad_request(send: &[u8], what: &str) {
        assert_rejected_with(send, expected_status(400, "Bad Request", None), what).await;
    }

    #[tokio::test]
    async fn connect_request_is_parsed() {
        let (result, out) = run(
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            0,
            None,
        )
        .await;
        assert!(out.is_empty(), "握手成功时不应写任何回复：{out:?}");
        let req = result.unwrap();
        assert_eq!(
            req.target,
            Socks5InTarget::Domain {
                host: "example.com".to_string(),
                port: 443
            }
        );
        assert!(matches!(req.kind, HttpRequestKind::Connect));
        assert!(req.trailing.is_empty());
    }

    #[tokio::test]
    async fn connect_request_keeps_early_payload() {
        // 有些客户端在等 200 之前就把 ClientHello 发出去了，这些字节不能丢。
        let mut send = b"CONNECT example.com:443 HTTP/1.1\r\n\r\n".to_vec();
        send.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x05]);

        let (result, _) = run(&send, 0, None).await;
        assert_eq!(result.unwrap().trailing, vec![0x16, 0x03, 0x01, 0x00, 0x05]);
    }

    #[tokio::test]
    async fn connect_target_ip_literal_becomes_ip_target() {
        for (target, expect) in [
            ("127.0.0.1:80", "127.0.0.1:80"),
            ("0.0.0.0:80", "0.0.0.0:80"),
            ("[::1]:443", "[::1]:443"),
        ] {
            let req_line = format!("CONNECT {target} HTTP/1.1\r\n\r\n");
            let (result, _) = run(req_line.as_bytes(), 0, None).await;
            assert_eq!(
                result.unwrap().target,
                Socks5InTarget::Ip(expect.parse().unwrap()),
                "{target} 应转成 IP 目标"
            );
        }
    }

    #[tokio::test]
    async fn connect_without_port_is_rejected() {
        assert_bad_request(b"CONNECT example.com HTTP/1.1\r\n\r\n", "缺端口的 CONNECT").await;
    }

    #[tokio::test]
    async fn connect_with_bare_ipv6_is_rejected() {
        // 裸 IPv6 没法可靠区分主机与端口：猜错会把 "2001:db8:" 当域名发出去。
        assert_bad_request(
            b"CONNECT 2001:db8::1 HTTP/1.1\r\n\r\n",
            "无括号 IPv6 的 CONNECT",
        )
        .await;
    }

    #[tokio::test]
    async fn connect_with_port_zero_is_rejected() {
        assert_bad_request(b"CONNECT example.com:0 HTTP/1.1\r\n\r\n", "端口 0").await;
    }

    #[tokio::test]
    async fn forward_request_is_rewritten() {
        let send = concat!(
            "GET http://example.com/a?b=1 HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "Proxy-Connection: keep-alive\r\n",
            "Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n",
            "User-Agent: probe\r\n",
            "\r\n"
        );
        let (result, out) = run(send.as_bytes(), 0, None).await;
        assert!(out.is_empty(), "转发模式不回客户端：{out:?}");

        let req = result.unwrap();
        assert!(matches!(req.kind, HttpRequestKind::Forward { .. }));
        assert_eq!(
            req.target,
            Socks5InTarget::Domain {
                host: "example.com".to_string(),
                port: 80
            }
        );
        let HttpRequestKind::Forward { head, .. } = &req.kind else {
            unreachable!()
        };
        let head = String::from_utf8(head.clone()).unwrap();
        assert!(
            head.starts_with("GET /a?b=1 HTTP/1.1\r\n"),
            "请求行应改成 origin-form：{head}"
        );
        assert!(head.contains("Host: example.com\r\n"), "{head}");
        assert!(head.contains("User-Agent: probe\r\n"), "{head}");
        assert!(head.ends_with("Connection: close\r\n\r\n"), "{head}");
        assert!(!head.contains("Proxy-Connection"), "{head}");
        assert!(!head.contains("Proxy-Authorization"), "{head}");
    }

    #[tokio::test]
    async fn forward_request_keeps_non_default_port_in_host() {
        let send = "GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
        let (result, _) = run(send.as_bytes(), 0, None).await;
        let req = result.unwrap();
        assert_eq!(
            req.target,
            Socks5InTarget::Domain {
                host: "example.com".to_string(),
                port: 8080
            }
        );
        let HttpRequestKind::Forward { head, .. } = &req.kind else {
            unreachable!()
        };
        assert!(
            String::from_utf8(head.clone())
                .unwrap()
                .contains("Host: example.com:8080\r\n")
        );
    }

    #[tokio::test]
    async fn forward_request_without_path_keeps_query() {
        // 没有 '/' 的绝对 URI 是合法请求，查询参数不能丢。
        let send = "GET http://example.com?foo=1&bar=2 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (result, _) = run(send.as_bytes(), 0, None).await;
        let req = result.unwrap();
        assert_eq!(
            req.target,
            Socks5InTarget::Domain {
                host: "example.com".to_string(),
                port: 80
            }
        );
        let HttpRequestKind::Forward { head, .. } = &req.kind else {
            unreachable!()
        };
        assert!(
            String::from_utf8(head.clone())
                .unwrap()
                .starts_with("GET /?foo=1&bar=2 HTTP/1.1\r\n"),
            "查询参数应保留在路径里"
        );
    }

    #[tokio::test]
    async fn post_is_rejected_with_405() {
        // 明文侧只做 GET / HEAD：其他方法即使没带正文也一律 405。
        assert_rejected_with(
            b"POST http://example.com/submit HTTP/1.1\r\nHost: example.com\r\n\r\n",
            expected_status(405, "Method Not Allowed", Some("Allow: GET, HEAD, CONNECT")),
            "POST",
        )
        .await;
    }

    #[tokio::test]
    async fn head_request_is_forwarded() {
        let (result, out) = run(
            b"HEAD http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
            0,
            None,
        )
        .await;
        assert!(out.is_empty(), "{out:?}");
        let HttpRequestKind::Forward { head, .. } = &result.unwrap().kind else {
            unreachable!()
        };
        assert!(
            String::from_utf8(head.clone())
                .unwrap()
                .starts_with("HEAD /x HTTP/1.1\r\n"),
            "HEAD 应被转发"
        );
    }

    #[tokio::test]
    async fn get_with_declared_body_is_rejected() {
        // GET 本来没有正文，带 Content-Length 说明客户端和这条路径理解不一致。
        assert_bad_request(
            b"GET http://example.com/ HTTP/1.1\r\nContent-Length: 4\r\n\r\ndata",
            "GET 带正文",
        )
        .await;
    }

    #[tokio::test]
    async fn content_length_zero_is_rejected_too() {
        // GET / HEAD 本来没有正文：出现 Content-Length（哪怕是 0）说明客户端对
        // 这条路径的理解和实现不一致，不猜，直接 400。
        assert_bad_request(
            b"GET http://example.com/ HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
            "Content-Length: 0",
        )
        .await;
    }

    #[tokio::test]
    async fn pipelined_request_is_rejected() {
        // 没声明正文却多出字节 = 第二条请求（可能带代理凭据和别的站点 Cookie），
        // 绝不能当正文送给第一个目标。
        let mut send =
            b"GET http://a.example.com/1 HTTP/1.1\r\nHost: a.example.com\r\n\r\n".to_vec();
        send.extend_from_slice(
            b"GET http://b.example.com/2 HTTP/1.1\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n",
        );
        assert_bad_request(&send, "管线化请求").await;
    }

    #[tokio::test]
    async fn content_length_zero_with_extra_bytes_is_rejected() {
        // `Content-Length: 0` 说的是「没有正文」，紧跟其后的字节就是下一条请求。
        let mut send = b"GET http://a.example.com/1 HTTP/1.1\r\nContent-Length: 0\r\n\r\n".to_vec();
        send.extend_from_slice(
            b"GET http://b.example.com/2 HTTP/1.1\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n",
        );
        assert_bad_request(&send, "Content-Length: 0 后面还有请求").await;
    }

    #[tokio::test]
    async fn chunked_request_is_rejected() {
        assert_bad_request(
            b"GET http://example.com/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "chunked 正文",
        )
        .await;
    }

    #[tokio::test]
    async fn connect_with_userinfo_is_rejected() {
        // CONNECT 与明文 URI 走同一个 authority 解析：凭据只该出现在
        // Proxy-Authorization 里，不该藏在目标里被转发。
        assert_bad_request(
            b"CONNECT bob@example.com:443 HTTP/1.1\r\n\r\n",
            "带 userinfo 的 CONNECT",
        )
        .await;
        assert_bad_request(
            b"GET http://bob:pw@example.com/ HTTP/1.1\r\n\r\n",
            "带 userinfo 的 URI",
        )
        .await;
    }

    #[tokio::test]
    async fn bracketed_non_ipv6_is_rejected() {
        // 方括号只用于 IPv6 字面量：`[example.com]` 当域名交给选路只会换来一条
        // 误导性的建连错误。
        assert_bad_request(
            b"CONNECT [example.com]:443 HTTP/1.1\r\n\r\n",
            "括号里的域名",
        )
        .await;
        assert_bad_request(
            b"GET http://[example.com]/ HTTP/1.1\r\n\r\n",
            "URI 括号里的域名",
        )
        .await;
    }

    #[tokio::test]
    async fn signed_port_is_rejected() {
        // `u16::from_str` 收 `+443`，但那不是合法 authority。
        assert_bad_request(b"CONNECT example.com:+443 HTTP/1.1\r\n\r\n", "带符号的端口").await;
    }

    #[tokio::test]
    async fn connection_named_header_is_not_forwarded() {
        // 用自定义头：`Upgrade` 已在固定名单里，删掉动态过滤这条用例也照样会过。
        let send = concat!(
            "GET http://example.com/x HTTP/1.1\r\n",
            "Connection: X-Hop\r\n",
            "X-Hop: must-not-reach-origin\r\n",
            "User-Agent: probe\r\n",
            "\r\n"
        );
        let (result, _) = run(send.as_bytes(), 0, None).await;
        let HttpRequestKind::Forward { head } = &result.unwrap().kind else {
            unreachable!()
        };
        let head = String::from_utf8(head.clone()).unwrap();
        assert!(
            !head.contains("X-Hop"),
            "被 Connection 点名的头不该透传：{head}"
        );
        assert!(head.contains("User-Agent: probe\r\n"), "{head}");
        assert!(head.ends_with("Connection: close\r\n\r\n"), "{head}");
    }

    #[tokio::test]
    async fn control_byte_in_header_value_is_rejected() {
        assert_bad_request(
            b"GET http://example.com/ HTTP/1.1\r\nX-Test: a\x00b\r\n\r\n",
            "头值里的 NUL",
        )
        .await;
    }

    #[tokio::test]
    async fn unsupported_method_error_does_not_echo_the_method() {
        // 方法名是客户端可控的，不能拼进错误消息（错误会被写进日志）。
        let (result, _) = run(
            b"SECRETMETHOD http://example.com/ HTTP/1.1\r\n\r\n",
            expected_status(405, "Method Not Allowed", Some("Allow: GET, HEAD, CONNECT")).len(),
            None,
        )
        .await;
        let err = format!("{:#}", result.unwrap_err());
        assert!(!err.contains("SECRETMETHOD"), "错误里泄漏了方法名：{err}");
    }

    #[tokio::test]
    async fn te_trailer_and_upgrade_are_never_forwarded() {
        // 这个前端不支持分块编码、拖挂头和协议升级：即使没被 Connection 点名，
        // 也不能透给源站，否则等于承诺了我们做不到的能力。
        let send = concat!(
            "GET http://example.com/x HTTP/1.1\r\n",
            "TE: trailers\r\n",
            "Trailer: X-Checksum\r\n",
            "Upgrade: h2c\r\n",
            "User-Agent: probe\r\n",
            "\r\n"
        );
        let (result, _) = run(send.as_bytes(), 0, None).await;
        let HttpRequestKind::Forward { head } = &result.unwrap().kind else {
            unreachable!()
        };
        let head = String::from_utf8(head.clone()).unwrap();
        assert!(!head.contains("TE: trailers"), "{head}");
        assert!(!head.contains("Trailer"), "{head}");
        assert!(!head.contains("Upgrade"), "{head}");
        assert!(head.contains("User-Agent: probe\r\n"), "{head}");
    }

    #[tokio::test]
    async fn basic_auth_splits_on_the_first_colon() {
        // 密码里带冒号是合法的：按第一个冒号拆开，密码原样比较。
        let send = concat!(
            "CONNECT example.com:443 HTTP/1.1\r\n",
            "Proxy-Authorization: Basic YWxpY2U6czpjcmV0\r\n", // alice:s:cret
            "\r\n"
        );
        let (result, out) = run(send.as_bytes(), 0, Some(("alice", "s:cret"))).await;
        assert!(out.is_empty(), "{out:?}");
        assert!(result.is_ok(), "密码含冒号应通过");
    }

    #[tokio::test]
    async fn basic_auth_rejects_username_with_colon() {
        // RFC 7617 的用户名不能含冒号：配置里带冒号时 HTTP 侧永远认证不成功，
        // 不能把 "a:b:c" 解释成用户名 "a:b" + 密码 "c"。
        let expected = expected_status(
            407,
            "Proxy Authentication Required",
            Some("Proxy-Authenticate: Basic realm=\"xtp-rs\""),
        );
        let send = concat!(
            "CONNECT example.com:443 HTTP/1.1\r\n",
            "Proxy-Authorization: Basic YTpiOmM=\r\n", // a:b:c
            "\r\n"
        );
        let (result, out) = run(send.as_bytes(), expected.len(), Some(("a:b", "c"))).await;
        assert!(result.is_err(), "用户名含冒号时 HTTP 侧必须拒绝");
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn errors_do_not_echo_request_content() {
        // 错误会被调用方写进日志：不能带原始请求行、URI 或头值 —— authority 里
        // 可能藏着凭据。
        let (result, _) = run(
            b"CONNECT bob@example.com:443 HTTP/1.1\r\n\
              Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n",
            expected_status(400, "Bad Request", None).len(),
            Some(("alice", "secret")),
        )
        .await;
        let err = format!("{:#}", result.unwrap_err());
        for leaked in ["bob", "example.com", "YWxpY2U6"] {
            assert!(!err.contains(leaked), "错误里泄漏了 {leaked}: {err}");
        }
    }

    #[tokio::test]
    async fn zone_id_ipv6_is_rejected() {
        // `[::1%1]` 解析不出 IP 会退化成域名，由上游再解析一次连到它自己的环回。
        assert_bad_request(b"CONNECT [::1%1]:80 HTTP/1.1\r\n\r\n", "带 zone id 的 IPv6").await;
    }

    #[tokio::test]
    async fn tab_in_request_target_is_rejected() {
        // 制表符会让把 \t 当分隔符的源站把一条请求读成两条。
        assert_bad_request(
            b"GET http://example.com/a\tHTTP/1.0 HTTP/1.1\r\n\r\n",
            "目标里含制表符",
        )
        .await;
    }

    #[tokio::test]
    async fn empty_request_target_is_rejected() {
        assert_bad_request(b"GET  HTTP/1.1\r\n\r\n", "空目标").await;
    }

    #[tokio::test]
    async fn head_split_across_reads_is_reassembled() {
        // 头比一次 read 的缓冲还长，且终止符正好跨在 1024 字节边界上：续扫起点
        // （回退 3 字节）算错就会漏掉终止符，表现为超时或撞上 32KB 上限。
        let (mut server, mut client) = pair().await;
        let prefix = b"GET http://example.com/ HTTP/1.1\r\nX-Pad: ";
        let mut send = prefix.to_vec();
        send.extend(std::iter::repeat_n(b'a', 1021 - prefix.len()));
        send.extend_from_slice(b"\r\n\r\n");
        send.extend_from_slice(b"data");
        client.write_all(&send).await.unwrap();

        let (head, trailing) = tokio::time::timeout(Duration::from_secs(2), read_head(&mut server))
            .await
            .expect("read_head 超时：续扫起点算错了")
            .expect("read_head 失败");
        assert_eq!(head.len(), 1025);
        assert!(head.ends_with(b"\r\n\r\n"), "{:?}", &head[head.len() - 8..]);
        assert_eq!(trailing, b"data");
    }

    #[tokio::test]
    async fn bare_line_feed_is_rejected() {
        // 走私经典手法：客户端用裸 \n 分行，我们和源站各读一种。
        assert_bad_request(
            b"GET http://example.com/ HTTP/1.1\r\nX-Foo: 1\nHost: evil.example\r\n\r\n",
            "头值里的裸 \\n",
        )
        .await;
    }

    #[tokio::test]
    async fn request_line_with_extra_field_is_rejected() {
        assert_bad_request(
            b"GET http://example.com/ HTTP/1.1 EXTRA\r\n\r\n",
            "多字段请求行",
        )
        .await;
    }

    #[tokio::test]
    async fn unsupported_version_is_rejected() {
        assert_bad_request(
            b"GET http://example.com/ HTTP/2.0\r\n\r\n",
            "HTTP/2.0 请求行",
        )
        .await;
    }

    #[tokio::test]
    async fn header_line_without_colon_is_rejected() {
        assert_bad_request(
            b"GET http://example.com/ HTTP/1.1\r\nNoColonHere\r\n\r\n",
            "缺冒号的头行",
        )
        .await;
    }

    #[tokio::test]
    async fn origin_form_target_is_rejected() {
        // 客户端把我们当源站了：没有主机名无法分流。
        assert_bad_request(
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "origin-form",
        )
        .await;
    }

    #[tokio::test]
    async fn https_absolute_uri_is_rejected() {
        assert_bad_request(
            b"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "https 绝对 URI",
        )
        .await;
    }

    #[tokio::test]
    async fn malformed_request_line_is_rejected() {
        assert_bad_request(b"GARBAGE\r\n\r\n", "非请求行").await;
    }

    #[tokio::test]
    async fn userinfo_in_uri_is_rejected() {
        assert_bad_request(
            b"GET http://user:pw@example.com/ HTTP/1.1\r\n\r\n",
            "带 userinfo 的 URI",
        )
        .await;
    }

    #[tokio::test]
    async fn junk_after_ipv6_literal_is_rejected() {
        assert_bad_request(
            b"GET http://[::1]junk/ HTTP/1.1\r\n\r\n",
            "IPv6 字面量后的垃圾字节",
        )
        .await;
    }

    #[tokio::test]
    async fn port_zero_in_uri_is_rejected() {
        assert_bad_request(b"GET http://example.com:0/ HTTP/1.1\r\n\r\n", "URI 端口 0").await;
    }

    #[tokio::test]
    async fn non_utf8_header_value_is_forwarded_verbatim() {
        // HTTP/1.1 不要求头值是 UTF-8：GBK 的 Cookie 很常见，必须原样透传而不是断连。
        let mut send = b"GET http://example.com/ HTTP/1.1\r\nCookie: k=".to_vec();
        send.extend_from_slice(&[0x81, 0x40, 0xd6, 0xd0]); // GBK 字节
        send.extend_from_slice(b"\r\n\r\n");

        let (result, out) = run(&send, 0, None).await;
        assert!(out.is_empty(), "{out:?}");
        let HttpRequestKind::Forward { head, .. } = &result.unwrap().kind else {
            unreachable!()
        };
        assert!(head.windows(6).any(|w| w == b"Cookie"), "Cookie 头应被保留");
        assert!(
            head.windows(4).any(|w| w == [0x81, 0x40, 0xd6, 0xd0]),
            "非 UTF-8 字节应原样透传"
        );
    }

    #[tokio::test]
    async fn credentials_are_required_when_configured() {
        let expected = expected_status(
            407,
            "Proxy Authentication Required",
            Some("Proxy-Authenticate: Basic realm=\"xtp-rs\""),
        );
        let (result, out) = run(
            b"CONNECT example.com:443 HTTP/1.1\r\n\r\n",
            expected.len(),
            Some(("alice", "secret")),
        )
        .await;
        assert!(result.is_err(), "无 Proxy-Authorization 必须被拒");
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn correct_basic_credentials_are_accepted() {
        // "alice:secret" 的 Base64
        let send = concat!(
            "CONNECT example.com:443 HTTP/1.1\r\n",
            "Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n",
            "\r\n"
        );
        let (result, out) = run(send.as_bytes(), 0, Some(("alice", "secret"))).await;
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(
            result.unwrap().target,
            Socks5InTarget::Domain {
                host: "example.com".to_string(),
                port: 443
            }
        );
    }

    #[tokio::test]
    async fn wrong_basic_credentials_are_rejected() {
        let expected = expected_status(
            407,
            "Proxy Authentication Required",
            Some("Proxy-Authenticate: Basic realm=\"xtp-rs\""),
        );
        let send = concat!(
            "CONNECT example.com:443 HTTP/1.1\r\n",
            "Proxy-Authorization: Basic YWxpY2U6d3Jvbmc=\r\n",
            "\r\n"
        );
        let (result, out) = run(send.as_bytes(), expected.len(), Some(("alice", "secret"))).await;
        assert!(result.is_err());
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn oversized_head_is_rejected() {
        let mut send = b"GET http://example.com/ HTTP/1.1\r\nX: ".to_vec();
        send.extend(std::iter::repeat_n(b'a', MAX_HEAD_SIZE));
        send.extend_from_slice(b"\r\n\r\n");
        let (result, _) = run(&send, 0, None).await;
        assert!(result.is_err());
    }

    #[test]
    fn base64_decoder_handles_padding_and_errors() {
        assert_eq!(decode_base64("YWxpY2U6c2VjcmV0").unwrap(), b"alice:secret");
        assert_eq!(decode_base64("YWxpY2U6d3Jvbmc=").unwrap(), b"alice:wrong");
        assert_eq!(decode_base64("YQ==").unwrap(), b"a");
        assert_eq!(decode_base64("").unwrap(), Vec::<u8>::new());
        assert!(decode_base64("not base64!").is_none());
    }

    /// 每次最多只接受 `cap` 字节的 writer，用来验证 `write_idle` 会写完剩余部分。
    struct TrickleWriter {
        written: Vec<u8>,
        cap: usize,
    }

    impl tokio::io::AsyncWrite for TrickleWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let n = buf.len().min(self.cap);
            self.written.extend_from_slice(&buf[..n]);
            std::task::Poll::Ready(Ok(n))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// 永远写不进去的 writer，模拟对端停止读取。
    struct StalledWriter;

    impl tokio::io::AsyncWrite for StalledWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn write_idle_writes_partial_accepts_to_completion() {
        let mut writer = TrickleWriter {
            written: Vec::new(),
            cap: 3,
        };
        write_idle(&mut writer, b"0123456789", None).await.unwrap();
        assert_eq!(writer.written, b"0123456789");
    }

    #[tokio::test]
    async fn write_idle_reclaims_a_stalled_peer() {
        // 对端停读（接收窗口为 0）时 write 一直 Pending：必须按空闲超时回收，
        // 否则整条连接会永久挂在这里，外层的读超时根本没机会被轮询。
        let mut writer = StalledWriter;
        let err = write_idle(&mut writer, b"data", Some(Duration::from_millis(10)))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("idle"), "{err:#}");
    }

    #[tokio::test]
    async fn write_idle_treats_zero_write_as_closed() {
        let mut writer = TrickleWriter {
            written: Vec::new(),
            cap: 0,
        };
        let err = write_idle(&mut writer, b"data", None).await.unwrap_err();
        assert!(format!("{err:#}").contains("write returned 0"), "{err:#}");
    }

    #[test]
    fn io_timeout_under_0x04_maps_to_504() {
        // lookup_host 自己回 ETIMEDOUT 时不会带 ResolveTimeout：错误链是
        // 0x04 -> 消息 -> io::Error(TimedOut)，也要认成 504。
        let e = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::ETIMEDOUT))
            .context("resolve 'x' failed")
            .context("domain 'x' is force-direct but cannot be resolved locally")
            .context(Socks5ReplyError(0x04));
        assert_eq!(http_status_for(&e).0, 504);
        // 非超时的 0x04 仍然是 502：那是网关侧问题，不是超时。
        // （EAI_NONAME 是 getaddrinfo 的返回码、不是 errno，别拿它造 io::Error。）
        let e = anyhow::Error::from(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "name not found",
        ))
        .context("resolve 'x' failed")
        .context(Socks5ReplyError(0x04));
        assert_eq!(http_status_for(&e).0, 502);
    }

    #[test]
    fn resolve_timeout_maps_to_504_despite_the_socks5_reply_context() {
        // 强制直连的域名解析不出来时，错误链上层是 0x04（SOCKS5 的语义），
        // 底层是 ResolveTimeout：HTTP 侧要认出这是超时，回 504 而不是 502。
        let e = anyhow::Error::from(crate::socks5_in::ResolveTimeout)
            .context("resolve 'x' timeout")
            .context("domain 'x' is force-direct but cannot be resolved locally")
            .context(Socks5ReplyError(0x04));
        assert_eq!(http_status_for(&e).0, 504);
    }

    #[test]
    fn connect_errors_map_to_http_status() {
        let status = |e: anyhow::Error| http_status_for(&e).0;
        assert_eq!(status(Socks5ReplyError(0x02).into()), 403);
        assert_eq!(status(Socks5ReplyError(0x05).into()), 502);
        assert_eq!(status(Socks5ReplyError(0x06).into()), 504);
        assert_eq!(
            status(std::io::Error::from_raw_os_error(libc::ETIMEDOUT).into()),
            504
        );
        // 应用层构造的 TimedOut 没有 raw_os_error，也必须判成 504。
        assert_eq!(
            status(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout").into()),
            504
        );
        assert_eq!(
            status(std::io::Error::from_raw_os_error(libc::ECONNREFUSED).into()),
            502
        );
        assert_eq!(status(anyhow!("boom")), 502);
    }

    #[test]
    fn split_host_port_covers_ipv6_and_bare_hosts() {
        assert_eq!(
            split_host_port("example.com:443").unwrap(),
            ("example.com", Some(443))
        );
        assert_eq!(split_host_port("[::1]:80").unwrap(), ("::1", Some(80)));
        assert_eq!(split_host_port("[::1]").unwrap(), ("::1", None));
        assert_eq!(
            split_host_port("example.com").unwrap(),
            ("example.com", None)
        );
        assert!(split_host_port("2001:db8::1").is_err(), "裸 IPv6 必须报错");
        assert!(
            split_host_port("example.com]:80").is_err(),
            "普通主机里的方括号必须报错"
        );
        assert!(
            split_host_port("example.com/path:80").is_err(),
            "主机里混进路径必须报错"
        );
        assert!(split_host_port("example.com:0").is_err(), "端口 0 必须报错");
        assert!(
            split_host_port("example.com:70000").is_err(),
            "端口越界必须报错"
        );
        assert!(split_host_port("[::1%1]:80").is_err(), "zone id 必须报错");
        assert!(
            split_host_port("exa%mple.com:80").is_err(),
            "百分号主机名必须报错"
        );
        assert!(
            split_host_port("[::1]junk").is_err(),
            "括号后有垃圾必须报错"
        );
        assert!(split_host_port("[::1").is_err(), "未闭合的括号必须报错");
    }

    #[test]
    fn bare_line_break_detection() {
        assert!(!has_bare_line_break(b"A: 1\r\nB: 2\r\n\r\n"));
        assert!(has_bare_line_break(b"A: 1\nB: 2\r\n"));
        assert!(has_bare_line_break(b"A: 1\rB: 2\r\n"));
        assert!(has_bare_line_break(b"A: 1\r"));
    }
}
