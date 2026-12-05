//! SOCKS5 服务端（入站）：可选 RFC 1929 用户名/密码认证、仅 CONNECT。
//!
//! 握手完成后不自己转发，而是把客户端声明的目标交给
//! [`crate::tcp::connect_tcp_target`] + [`crate::tcp::relay_established`]，
//! 从而与 tproxy 路径共用同一套分流、分组路由、动态评分与故障切换。

use anyhow::{Context, Result, anyhow, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, trace};

use crate::socks5::Socks5ReplyError;
use crate::state::AppState;
use crate::tcp::{connect_tcp_target, relay_established};

/// 域名目标需要本地解析时的超时。
///
/// 不用 `connect_timeout_secs`（默认 20s）：那是等上游建连的预算，套在一次
/// getaddrinfo 上会让"DNS 卡住"表现为极长的首包延迟。
const DOMAIN_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

/// 本地解析失败时的目标 IP 占位。
///
/// 只参与 `lookup_upstream_group` 与 upstream 缓存 key，**不参与任何 IP 分流规则**
/// —— 用到它的分支必须同时给出 `direct_override`，否则 `direct_local_ip` 会把
/// unspecified 地址判成"必须直连"，变成去连 0.0.0.0（Linux 视同 127.0.0.1）。
const UNRESOLVED_IP: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// 回复里 BND.ADDR 的占位（客户端一般不读）。
const UNSPEC_ADDR: SocketAddr = SocketAddr::new(UNRESOLVED_IP, 0);

/// 客户端 CONNECT 声明的目标。
#[derive(Debug, PartialEq, Eq)]
pub enum Socks5InTarget {
    Ip(SocketAddr),
    Domain { host: String, port: u16 },
}

/// 只在本机可达的地址：环回与未指定。
///
/// Linux 把 `connect(0.0.0.0)` 当作 `127.0.0.1`，所以未指定地址必须一起拦。
/// 还要拆 IPv4-mapped IPv6（`::ffff:127.0.0.1`），它的 `is_loopback()` 是 false。
///
/// tproxy 路径永远看不到这类目标 —— 内核不会把 LAN 发往 127/8 的包转发进来。
/// 但 SOCKS5 入站的客户端可以直接指定它们，因此必须显式拒绝：否则开一个
/// `socks5_listen` 就等于把路由器所有只监听环回的管理/控制接口开放给 LAN。
fn is_local_only_addr(ip: IpAddr) -> bool {
    let v4_only = |v4: Ipv4Addr| v4.is_loopback() || v4.is_unspecified();
    match ip {
        IpAddr::V4(v4) => v4_only(v4),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(v4_only)
        }
    }
}

/// 拒绝一个落在环回/未指定地址的目标，REP 用 `0x02`（not allowed by ruleset）。
///
/// 带上域名作为上下文：拒绝只回一个码，日志里看不出客户端想访问什么。
/// anyhow 的 `downcast_ref` 能穿过 context 找到 `Socks5ReplyError`，所以调用方
/// 仍能取到 `0x02`。
fn reject_local_only(host: &str) -> anyhow::Error {
    anyhow::Error::from(Socks5ReplyError(0x02))
        .context(format!("refusing local-only target '{host}'"))
}

/// `localhost` / `*.localhost`（RFC 6761 保留给环回）。
///
/// best-effort 字符串判断，只做大小写不敏感与忽略末尾点；更绕的写法交给
/// 解析后的 IP 判定兜底。
fn is_loopback_name(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

pub async fn handle_socks5_in_connection(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<AppState>,
) -> Result<()> {
    // 握手期由 connect_timeout_secs 兜底：这条监听没有并发上限，慢速客户端
    // 至少不能无限期占着任务。
    let handshake_timeout = Duration::from_secs(state.config.connect_timeout_secs);
    let creds = state.socks5_in_credentials();
    let target = tokio::time::timeout(handshake_timeout, read_request(&mut client, creds))
        .await
        .map_err(|_| anyhow!("SOCKS5 inbound handshake timeout"))??;

    let (orig_dst, domain_hint, direct_override) = match &target {
        Socks5InTarget::Ip(addr) => {
            if is_local_only_addr(addr.ip()) {
                let _ = write_reply(&mut client, 0x02, UNSPEC_ADDR).await;
                bail!("refusing to connect to local-only address {addr}");
            }
            // SOCKS5 客户端在拿到 REP 之前不会发任何数据，嗅探必然白等满超时，
            // 所以这里把 IP 判定结果直接钉死、跳过整段嗅探。tproxy 路径能嗅到
            // SNI，是因为那时客户端载荷已经到了。
            let direct = state.should_direct(addr.ip(), None);
            (*addr, None, Some(direct))
        }
        Socks5InTarget::Domain { host, port } => {
            let (ip, forced) = match resolve_for_routing(host, *port, &state).await {
                Ok(v) => v,
                Err(e) => {
                    // 本地判定目标不可达时携带要回的 REP（如环回 → 0x02），
                    // 其余（解析失败）按 host unreachable 处理。
                    let rep = e
                        .downcast_ref::<Socks5ReplyError>()
                        .map_or(0x04, |reply| reply.0);
                    // 客户端可能已经走了，回写失败不该盖掉真正的错误。
                    let _ = write_reply(&mut client, rep, UNSPEC_ADDR).await;
                    return Err(e);
                }
            };
            (SocketAddr::new(ip, *port), Some(host.clone()), forced)
        }
    };

    trace!(
        peer = %peer_addr,
        target = ?target,
        orig_dst = %orig_dst,
        direct_override = ?direct_override,
        "SOCKS5 inbound request"
    );

    match connect_tcp_target(
        &client,
        peer_addr,
        orig_dst,
        domain_hint.as_deref(),
        direct_override,
        &state,
    )
    .await
    {
        Ok(mut conn) => {
            // 建连成功后才回 REP=0x00：SOCKS5 要求回复反映建连结果。
            let bnd = conn.upstream.local_addr().unwrap_or(UNSPEC_ADDR);
            write_reply(&mut client, 0x00, bnd).await?;
            relay_established(
                &mut client,
                &mut conn.upstream,
                conn.up.as_ref(),
                orig_dst,
                &state,
            )
            .await
        }
        Err(e) => {
            let rep = rep_code_for(&e);
            // 尽力回错误码；客户端可能已经走了，失败不影响这里的返回值。
            let _ = write_reply(&mut client, rep, UNSPEC_ADDR).await;
            Err(e)
        }
    }
}

/// 问候 + 认证 + 请求。
///
/// `creds` 为 `None` 时只接受 no-auth，为 `Some` 时只接受 RFC 1929 用户名/密码。
/// 两个方向都不接受"另一种方式"：配了凭据还允许 no-auth 等于没配；没配凭据却
/// 接受 0x02 会让客户端误以为认证生效了。
async fn read_request(
    stream: &mut TcpStream,
    creds: Option<(&str, &str)>,
) -> Result<Socks5InTarget> {
    // --- 问候 ---
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .await
        .context("failed to read SOCKS5 greeting")?;
    if head[0] != 0x05 {
        bail!("unsupported SOCKS version in greeting: {:#x}", head[0]);
    }
    let nmethods = head[1] as usize;
    if nmethods == 0 {
        bail!("SOCKS5 client offered no auth methods");
    }
    let mut methods = vec![0u8; nmethods];
    stream
        .read_exact(&mut methods)
        .await
        .context("failed to read SOCKS5 auth methods")?;

    let chosen = match creds {
        Some(_) if methods.contains(&0x02) => 0x02,
        None if methods.contains(&0x00) => 0x00,
        _ => {
            stream
                .write_all(&[0x05, 0xFF])
                .await
                .context("failed to send SOCKS5 method rejection")?;
            bail!("SOCKS5 client offered no acceptable auth method (methods: {methods:?})");
        }
    };
    stream
        .write_all(&[0x05, chosen])
        .await
        .context("failed to send SOCKS5 method selection")?;

    // --- RFC 1929 用户名/密码子协商 ---
    if let Some((user, pass)) = creds {
        let mut head = [0u8; 2];
        stream
            .read_exact(&mut head)
            .await
            .context("failed to read SOCKS5 auth version")?;
        if head[0] != 0x01 {
            bail!("unsupported SOCKS5 auth version: {:#x}", head[0]);
        }

        let mut uname = vec![0u8; head[1] as usize];
        stream
            .read_exact(&mut uname)
            .await
            .context("failed to read SOCKS5 username")?;
        let mut plen = [0u8; 1];
        stream
            .read_exact(&mut plen)
            .await
            .context("failed to read SOCKS5 password length")?;
        let mut passwd = vec![0u8; plen[0] as usize];
        stream
            .read_exact(&mut passwd)
            .await
            .context("failed to read SOCKS5 password")?;

        let ok = uname == user.as_bytes() && passwd == pass.as_bytes();
        stream
            .write_all(&[0x01, u8::from(!ok)])
            .await
            .context("failed to send SOCKS5 auth result")?;
        if !ok {
            bail!("SOCKS5 inbound authentication failed for user '{user}'");
        }
    }

    // --- 请求 ---
    let mut req = [0u8; 4];
    stream
        .read_exact(&mut req)
        .await
        .context("failed to read SOCKS5 request")?;
    if req[0] != 0x05 {
        bail!("invalid SOCKS version in request: {:#x}", req[0]);
    }
    if req[2] != 0x00 {
        bail!("invalid SOCKS5 reserved field in request: {:#x}", req[2]);
    }
    if req[1] != 0x01 {
        // 只支持 CONNECT。BIND / UDP ASSOCIATE 都按"命令不支持"回绝。
        stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .context("failed to send SOCKS5 command rejection")?;
        bail!("unsupported SOCKS5 command: {:#x}", req[1]);
    }

    let target = match req[3] {
        0x01 => {
            let mut buf = [0u8; 4 + 2];
            stream
                .read_exact(&mut buf)
                .await
                .context("failed to read SOCKS5 IPv4 target")?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Socks5InTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x04 => {
            let mut buf = [0u8; 16 + 2];
            stream
                .read_exact(&mut buf)
                .await
                .context("failed to read SOCKS5 IPv6 target")?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Socks5InTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .context("failed to read SOCKS5 domain length")?;
            let len = len[0] as usize;
            if len == 0 {
                bail!("empty SOCKS5 domain target");
            }
            let mut host = vec![0u8; len];
            stream
                .read_exact(&mut host)
                .await
                .context("failed to read SOCKS5 domain")?;
            let mut port = [0u8; 2];
            stream
                .read_exact(&mut port)
                .await
                .context("failed to read SOCKS5 domain port")?;
            let host = String::from_utf8(host).context("SOCKS5 domain is not valid UTF-8")?;
            let port = u16::from_be_bytes(port);

            // 客户端可能把 IP 直接写成域名串（"127.0.0.1"、"[::1]"）。不转成 IP
            // 目标的话，Global 模式会跳过本地解析、把这个串原样甩给上游，而上游
            // 多半就在本机，它按 IP 解读后连到路由器自己的环回 —— 环回拦截形同虚设。
            match host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
            {
                Ok(ip) => Socks5InTarget::Ip(SocketAddr::new(ip, port)),
                Err(_) => Socks5InTarget::Domain { host, port },
            }
        }
        other => {
            stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .context("failed to send SOCKS5 address-type rejection")?;
            bail!("unsupported SOCKS5 address type: {other:#x}");
        }
    };

    debug!(target = ?target, "SOCKS5 inbound request parsed");
    Ok(target)
}

async fn write_reply(stream: &mut TcpStream, rep: u8, bnd: SocketAddr) -> Result<()> {
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(&[0x05, rep, 0x00]);
    match bnd {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    out.extend_from_slice(&bnd.port().to_be_bytes());
    stream
        .write_all(&out)
        .await
        .context("failed to send SOCKS5 reply")
}

/// 把建连错误映射成 SOCKS5 reply code。
fn rep_code_for(e: &anyhow::Error) -> u8 {
    // 上游 SOCKS5 已经给出了明确的 REP，原样透传（0x02/0x03/0x04/0x05/...）。
    if let Some(reply) = e.downcast_ref::<crate::socks5::Socks5ReplyError>() {
        return reply.0;
    }

    if let Some(io) = e.downcast_ref::<std::io::Error>() {
        match io.raw_os_error() {
            Some(libc::ECONNREFUSED) => return 0x05,
            Some(libc::ENETUNREACH) => return 0x03,
            Some(libc::EHOSTUNREACH) => return 0x04,
            Some(libc::ETIMEDOUT) => return 0x06,
            _ => {}
        }
    }

    0x01
}

/// 域名目标的直连预判 + 按需本地解析。
///
/// 返回 `(用于路由的目标 IP, 直连结论覆盖)`。三种分支都把**已经算出来的结论**
/// 一并回传，不让 `connect_tcp_target` 拿 IP 重算一遍 —— 重算依赖
/// `need_geosite_sniff()` 恰好为真，那是跨模块的隐式约定，改一下就会静默变成
/// 「用 0.0.0.0 去跑 IP 规则」。
///
/// - 域名规则判为代理：不解析，上游用 ATYP=domain 自己解析。
/// - 域名规则判为直连：必须解析出 IP 才能直连，失败即 `Err`。
/// - 规则无法决定：本地解析后交给 IP 规则；解析失败则钉成代理。
///
/// 解析结果落在环回/未指定时回 `0x02`（见 [`is_local_only_addr`]），不改走代理
/// —— 上游多半与 xtp-rs 同机，它会再解析一次并"私有地址直连"，兜底等于没拦。
async fn resolve_for_routing(
    host: &str,
    port: u16,
    state: &Arc<AppState>,
) -> Result<(IpAddr, Option<bool>)> {
    // 名字先判：RFC 6761 把 localhost 与 *.localhost 保留给环回，任何解析器都会
    // 给出 127.0.0.1 / ::1。不能只靠解析结果 —— Global 模式与 force_socks5_domains
    // 根本不做本地解析，域名会直接交给上游；而上游很可能就跑在本机（配置模板就是
    // 127.0.0.1:20808），它按"私有地址直连"再解析一次，照样打到路由器环回。
    if is_loopback_name(host) {
        return Err(reject_local_only(host));
    }

    match state.domain_direct_verdict(host) {
        Some(false) => Ok((UNRESOLVED_IP, Some(false))),
        Some(true) => {
            let ip = resolve_host(host, port).await.with_context(|| {
                format!("domain '{host}' is force-direct but cannot be resolved locally")
            })?;
            if is_local_only_addr(ip) {
                return Err(reject_local_only(host));
            }
            Ok((ip, Some(true)))
        }
        None => match resolve_host(host, port).await {
            Ok(ip) if is_local_only_addr(ip) => Err(reject_local_only(host)),
            Ok(ip) => Ok((ip, None)),
            Err(e) => {
                debug!(
                    host = %host,
                    error = format!("{:#}", e),
                    "domain resolve failed, defaulting to proxy"
                );
                Ok((UNRESOLVED_IP, Some(false)))
            }
        },
    }
}

/// 解析域名到单个 IP，仅用于路由判定。
///
/// 优先 IPv4：`force_direct_ips_file` 常用的 chnroute 与 `force_*_ips` 都是 IPv4
/// 表，选到 IPv6 会让这些规则整体失效。
async fn resolve_host(host: &str, port: u16) -> Result<IpAddr> {
    let addrs = tokio::time::timeout(
        DOMAIN_RESOLVE_TIMEOUT,
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| anyhow!("resolve '{host}' timeout"))?
    .with_context(|| format!("resolve '{host}' failed"))?;

    let mut first_v6 = None;
    for addr in addrs {
        if addr.is_ipv4() {
            return Ok(addr.ip());
        }
        first_v6.get_or_insert(addr.ip());
    }
    first_v6.ok_or_else(|| anyhow!("resolve '{host}' returned no address"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// 起一对 loopback 连接：返回 (服务端, 客户端)。
    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    /// 跑 `read_request`，客户端侧写入 `send`，并从**客户端**读回服务端写出的
    /// `expect_reply_len` 字节。
    ///
    /// 必须按长度精确读：请求被拒时 `read_request` 只消费了问候与请求头，地址部分
    /// 还留在内核缓冲里，按"读到没数据为止"会把客户端自己的 payload 当成回复。
    ///
    /// payload 都很短（远小于 socket 缓冲），先写后读不会阻塞。
    async fn run_request(
        send: &[u8],
        expect_reply_len: usize,
    ) -> (Result<Socks5InTarget>, Vec<u8>) {
        run_request_with_creds(send, expect_reply_len, None).await
    }

    async fn run_request_with_creds(
        send: &[u8],
        expect_reply_len: usize,
        creds: Option<(&str, &str)>,
    ) -> (Result<Socks5InTarget>, Vec<u8>) {
        let (mut server, mut client) = pair().await;
        client.write_all(send).await.unwrap();

        let result = read_request(&mut server, creds).await;
        // 先关掉服务端：万一某条路径该回而没回，客户端会立刻读到 EOF，
        // 而不是等满下面的超时。已写出的字节留在客户端接收缓冲里，不受影响。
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

    #[tokio::test]
    async fn no_auth_greeting_is_accepted() {
        let (result, out) = run_request(
            &[
                0x05, 0x01, 0x00, // 问候：1 个方法，no-auth
                0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb,
            ],
            2,
        )
        .await;
        assert_eq!(out, [0x05, 0x00]);
        assert_eq!(
            result.unwrap(),
            Socks5InTarget::Ip("127.0.0.1:443".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn greeting_without_no_auth_is_rejected() {
        let (result, out) = run_request(&[0x05, 0x01, 0x02], 2).await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(out, [0x05, 0xFF]);
    }

    #[tokio::test]
    async fn zero_auth_methods_is_rejected() {
        let (result, _) = run_request(&[0x05, 0x00], 0).await;
        assert!(result.is_err(), "{result:?}");
    }

    #[tokio::test]
    async fn wrong_socks_version_is_rejected() {
        let (result, _) = run_request(&[0x04, 0x01, 0x00], 0).await;
        assert!(result.is_err(), "{result:?}");
    }

    #[tokio::test]
    async fn bind_command_is_rejected_with_rep_0x07() {
        let (result, out) = run_request(
            &[
                0x05, 0x01, 0x00, // 问候
                0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50, // CMD=BIND
            ],
            12,
        )
        .await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(out[..4], [0x05, 0x00, 0x05, 0x07]);
    }

    #[tokio::test]
    async fn unknown_address_type_is_rejected_with_rep_0x08() {
        let (result, out) = run_request(
            &[
                0x05, 0x01, 0x00, // 问候
                0x05, 0x01, 0x00, 0x05, // ATYP=0x05
            ],
            12,
        )
        .await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(out[..4], [0x05, 0x00, 0x05, 0x08]);
    }

    #[tokio::test]
    async fn domain_target_is_parsed() {
        let mut req = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03];
        req.push(11);
        req.extend_from_slice(b"example.com");
        req.extend_from_slice(&443u16.to_be_bytes());

        let (result, out) = run_request(&req, 2).await;
        assert_eq!(out, [0x05, 0x00]);
        assert_eq!(
            result.unwrap(),
            Socks5InTarget::Domain {
                host: "example.com".to_string(),
                port: 443
            }
        );
    }

    #[tokio::test]
    async fn ipv6_target_is_parsed() {
        let mut req = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x04];
        req.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        req.extend_from_slice(&80u16.to_be_bytes());

        let (result, out) = run_request(&req, 2).await;
        assert_eq!(out, [0x05, 0x00]);
        assert_eq!(
            result.unwrap(),
            Socks5InTarget::Ip("[::1]:80".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn empty_domain_is_rejected() {
        let (result, _) = run_request(
            &[0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50],
            2,
        )
        .await;
        assert!(result.is_err(), "{result:?}");
    }

    #[tokio::test]
    async fn ip_string_domain_target_becomes_ip_target() {
        // 客户端把 IP 写成域名串时必须转成 IP 目标：否则 Global 模式会跳过本地
        // 解析、把串原样甩给上游，上游按 IP 解读后连到它自己的环回。
        for (host, expect) in [
            ("127.0.0.1", "127.0.0.1:80"),
            ("0.0.0.0", "0.0.0.0:80"),
            ("[::1]", "[::1]:80"),
        ] {
            let mut req = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03];
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
            req.extend_from_slice(&80u16.to_be_bytes());

            let (result, _) = run_request(&req, 2).await;
            assert_eq!(
                result.unwrap(),
                Socks5InTarget::Ip(expect.parse().unwrap()),
                "{host} 应转成 IP 目标"
            );
        }
    }

    #[test]
    fn reject_local_only_keeps_reply_code_through_context() {
        // 拒绝要带上域名做上下文，但调用方仍必须能 downcast 出 REP 0x02。
        let e = reject_local_only("localhost");
        assert_eq!(
            e.downcast_ref::<Socks5ReplyError>().map(|reply| reply.0),
            Some(0x02)
        );
        assert!(format!("{e:#}").contains("localhost"), "{e:#}");
    }

    /// 构造"问候 + RFC 1929 认证 + CONNECT"的完整字节流。
    fn auth_request(offer: &[u8], user: &str, pass: &str, host: &str, port: u16) -> Vec<u8> {
        let mut v = vec![0x05, offer.len() as u8];
        v.extend_from_slice(offer);
        v.push(0x01); // auth version
        v.push(user.len() as u8);
        v.extend_from_slice(user.as_bytes());
        v.push(pass.len() as u8);
        v.extend_from_slice(pass.as_bytes());
        v.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
        v.extend_from_slice(host.as_bytes());
        v.extend_from_slice(&port.to_be_bytes());
        v
    }

    #[tokio::test]
    async fn credentials_accept_user_pass_and_parse_request() {
        // 客户端同时提供 no-auth 与用户名/密码（我们的出站客户端就是这么发的），
        // 配了凭据时必须选 0x02 而不是 0x00。
        let req = auth_request(&[0x00, 0x02], "alice", "secret", "example.com", 443);
        let (result, out) = run_request_with_creds(&req, 4, Some(("alice", "secret"))).await;
        assert_eq!(out, [0x05, 0x02, 0x01, 0x00], "应选 0x02 且认证成功");
        assert_eq!(
            result.unwrap(),
            Socks5InTarget::Domain {
                host: "example.com".to_string(),
                port: 443
            }
        );
    }

    #[tokio::test]
    async fn credentials_reject_client_offering_only_no_auth() {
        let (result, out) =
            run_request_with_creds(&[0x05, 0x01, 0x00], 2, Some(("alice", "secret"))).await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(out, [0x05, 0xFF], "配了凭据不得接受 no-auth");
    }

    #[tokio::test]
    async fn wrong_password_is_rejected() {
        let req = auth_request(&[0x02], "alice", "wrong", "example.com", 443);
        let (result, out) = run_request_with_creds(&req, 4, Some(("alice", "secret"))).await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(out, [0x05, 0x02, 0x01, 0x01], "STATUS 应为 0x01 失败");
    }

    #[tokio::test]
    async fn no_credentials_rejects_client_offering_only_user_pass() {
        // 没配凭据时不能接受 0x02：客户端会以为认证生效了。
        let (result, out) = run_request(&[0x05, 0x01, 0x02], 2).await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(out, [0x05, 0xFF]);
    }

    #[test]
    fn upstream_reply_code_is_passed_through() {
        let e: anyhow::Error = crate::socks5::Socks5ReplyError(0x05).into();
        assert_eq!(rep_code_for(&e), 0x05);
        let e: anyhow::Error = crate::socks5::Socks5ReplyError(0x02).into();
        assert_eq!(rep_code_for(&e), 0x02);
    }

    #[test]
    fn io_errors_map_to_socks5_reply_codes() {
        let map = |code| {
            rep_code_for(&anyhow::Error::from(std::io::Error::from_raw_os_error(
                code,
            )))
        };
        assert_eq!(map(libc::ECONNREFUSED), 0x05);
        assert_eq!(map(libc::ENETUNREACH), 0x03);
        assert_eq!(map(libc::EHOSTUNREACH), 0x04);
        assert_eq!(map(libc::ETIMEDOUT), 0x06);
        assert_eq!(map(libc::EACCES), 0x01);
    }

    #[test]
    fn context_wrapped_timeout_still_maps_to_0x06() {
        // 建连超时带 `direct connect timeout` 之类的上下文，底层是 ETIMEDOUT。
        // anyhow 的 downcast_ref 必须能穿过 context 找到 io::Error，否则客户端
        // 只会看到 0x01 general failure。
        let e = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::ETIMEDOUT))
            .context("direct connect timeout");
        assert_eq!(rep_code_for(&e), 0x06);
    }

    #[test]
    fn loopback_names_are_recognised() {
        for host in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "x.localhost",
            "a.b.localhost",
        ] {
            assert!(is_loopback_name(host), "{host} 应判为环回名");
        }
        for host in ["localhost.example", "notlocalhost", "example.com", ""] {
            assert!(!is_loopback_name(host), "{host} 不应判为环回名");
        }
    }

    #[test]
    fn unknown_error_maps_to_general_failure() {
        assert_eq!(rep_code_for(&anyhow!("boom")), 0x01);
    }
}
