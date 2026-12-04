use anyhow::{Context, Result, anyhow, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::{debug, trace};

use crate::socket_factory::{connect_tcp_stream, create_direct_udp_socket};
use crate::util::hex_encode;

#[derive(Debug)]
pub struct Socks5UdpAssoc {
    pub(crate) _control: TcpStream,
    pub(crate) relay_addr: SocketAddr,
    pub(crate) udp_socket: Arc<UdpSocket>,
}

pub enum Socks5Target<'a> {
    Ip(SocketAddr),
    Domain(&'a str, u16),
}

pub enum Socks5UdpTarget<'a> {
    Ip(SocketAddr),
    Domain { host: &'a str, port: u16 },
}

pub fn build_socks5_udp_packet(target: Socks5UdpTarget<'_>, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(3 + 1 + 255 + 2 + payload.len());

    out.extend_from_slice(&[0x00, 0x00, 0x00]);

    match target {
        Socks5UdpTarget::Ip(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        Socks5UdpTarget::Ip(SocketAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        Socks5UdpTarget::Domain { host, port } => {
            let host_bytes = host.as_bytes();

            if host_bytes.is_empty() || host_bytes.len() > 255 {
                bail!("invalid SOCKS5 UDP domain length: {}", host_bytes.len());
            }

            out.push(0x03);
            out.push(host_bytes.len() as u8);
            out.extend_from_slice(host_bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }

    out.extend_from_slice(payload);

    Ok(out)
}

pub fn parse_socks5_udp_packet_with_fallback_src(
    pkt: &[u8],
    fallback_src: SocketAddr,
) -> Result<(SocketAddr, &[u8])> {
    if pkt.len() < 4 {
        bail!("SOCKS5 UDP packet too short");
    }

    if pkt[0] != 0x00 || pkt[1] != 0x00 {
        bail!("invalid SOCKS5 UDP reserved fields");
    }

    if pkt[2] != 0x00 {
        bail!("fragmented SOCKS5 UDP not supported");
    }

    let atyp = pkt[3];
    let mut off = 4;

    let src = match atyp {
        0x01 => {
            if pkt.len() < off + 4 + 2 {
                bail!("short IPv4 SOCKS5 UDP packet");
            }

            let ip = Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]);
            off += 4;

            let port = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
            off += 2;

            SocketAddr::new(IpAddr::V4(ip), port)
        }
        0x04 => {
            if pkt.len() < off + 16 + 2 {
                bail!("short IPv6 SOCKS5 UDP packet");
            }

            let mut ip = [0u8; 16];
            ip.copy_from_slice(&pkt[off..off + 16]);
            off += 16;

            let port = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
            off += 2;

            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port)
        }
        0x03 => {
            if pkt.len() < off + 1 {
                bail!("short domain SOCKS5 UDP packet");
            }

            let name_len = pkt[off] as usize;
            off += 1;

            if pkt.len() < off + name_len + 2 {
                bail!("short domain SOCKS5 UDP packet address");
            }

            off += name_len;

            let _port = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
            off += 2;

            fallback_src
        }
        _ => bail!("invalid SOCKS5 UDP address type: {:#x}", atyp),
    };

    Ok((src, &pkt[off..]))
}

pub async fn socks5_auth(stream: &mut TcpStream, creds: Option<(&str, &str)>) -> Result<()> {
    if let Some((user, pass)) = creds {
        if user.is_empty() || user.len() > 255 || pass.is_empty() || pass.len() > 255 {
            bail!("invalid SOCKS5 username/password length");
        }

        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .await
            .context("failed to send SOCKS5 auth methods")?;

        let mut resp = [0u8; 2];
        stream
            .read_exact(&mut resp)
            .await
            .context("failed to read SOCKS5 method selection")?;

        if resp[0] != 0x05 {
            bail!("invalid SOCKS5 version in method selection");
        }

        match resp[1] {
            0x00 => bail!("SOCKS5 server chose no-auth, but username/password required"),
            0x02 => {
                let mut up_req = Vec::with_capacity(3 + user.len() + pass.len());
                up_req.push(0x01);
                up_req.push(user.len() as u8);
                up_req.extend_from_slice(user.as_bytes());
                up_req.push(pass.len() as u8);
                up_req.extend_from_slice(pass.as_bytes());

                stream
                    .write_all(&up_req)
                    .await
                    .context("failed to send SOCKS5 username/password")?;

                let mut up_resp = [0u8; 2];
                stream
                    .read_exact(&mut up_resp)
                    .await
                    .context("failed to read SOCKS5 username/password reply")?;

                if up_resp[0] != 0x01 || up_resp[1] != 0x00 {
                    bail!("SOCKS5 username/password authentication failed");
                }
            }
            _ => bail!("unsupported SOCKS5 auth method chosen: {:#x}", resp[1]),
        }
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .context("failed to send SOCKS5 no-auth request")?;

        let mut buf = [0u8; 2];
        stream
            .read_exact(&mut buf)
            .await
            .context("failed to read SOCKS5 no-auth response")?;

        if buf != [0x05, 0x00] {
            bail!("SOCKS5 no-auth negotiation failed, got {:?}", buf);
        }
    }
    Ok(())
}

/// SOCKS5 代理对 CONNECT 请求的拒绝（reply code 非 `0x00`）。
///
/// 与"代理自身不可达 / 鉴权失败 / 超时"不同，这类错误只说明**代理到目标**这段
/// 不通（拒绝连接、主机不可达、规则不允许等），不能据此判定上游本身有问题。
/// 调用方用 `anyhow::Error::downcast_ref::<Socks5ReplyError>()` 区分。
#[derive(Debug, Clone, Copy)]
pub struct Socks5ReplyError(pub u8);

impl Socks5ReplyError {
    /// 该回复码是否只说明"代理到目标"这段不通，而不是上游或协议本身有问题。
    ///
    /// 只把语义上明确指向目的地的码归入这一类：
    /// - `0x02` connection not allowed by ruleset：目标被规则拒绝
    /// - `0x04` host unreachable：目标主机不可达
    /// - `0x05` connection refused：目标端口拒绝
    ///
    /// 其余保持原有处理（触发上游冷却）：`0x01` 服务器一般故障、`0x03` network
    /// unreachable、`0x06` TTL expired 语义模糊，可能出在代理侧；`0x07` / `0x08`
    /// 是命令 / 地址类型不支持，属于上游能力或配置问题 —— 保留冷却是一项策略选择
    /// （这类上游通常整体不可用），但注意 `0x08` 可能只对本次请求的地址类型不适用，
    /// 换一种地址类型的目标未必失败。
    pub fn is_target_level(self) -> bool {
        matches!(self.0, 0x02 | 0x04 | 0x05)
    }

    /// `0x07`（Command not supported）：上游不支持该命令（如仅支持 TCP 的代理拒绝 UDP ASSOCIATE）。
    pub fn is_command_not_supported(self) -> bool {
        self.0 == 0x07
    }
}

impl std::fmt::Display for Socks5ReplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SOCKS5 connect failed, reply code {:#x}", self.0)
    }
}

impl std::error::Error for Socks5ReplyError {}

pub async fn socks5_connect(
    target: Socks5Target<'_>,
    socks5_addr: SocketAddr,
    fwmark: u32,
    creds: Option<(&str, &str)>,
    tcp_nodelay: bool,
) -> Result<TcpStream> {
    trace!(proxy = %socks5_addr, "SOCKS5 TCP connect");
    let mut stream = connect_tcp_stream(socks5_addr, fwmark, tcp_nodelay)
        .await
        .with_context(|| format!("SOCKS5 TCP connect to proxy {socks5_addr} failed"))?;

    socks5_auth(&mut stream, creds).await?;

    let mut req = vec![0x05, 0x01, 0x00];

    match target {
        Socks5Target::Ip(SocketAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
            trace!(addr = %SocketAddr::V4(v4), "SOCKS5 connect by IPv4");
        }
        Socks5Target::Ip(SocketAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
            trace!(addr = %SocketAddr::V6(v6), "SOCKS5 connect by IPv6");
        }
        Socks5Target::Domain(host, port) => {
            let host_bytes = host.as_bytes();
            if host_bytes.is_empty() || host_bytes.len() > 255 {
                bail!("invalid SOCKS5 domain length: {}", host_bytes.len());
            }

            req.push(0x03);
            req.push(host_bytes.len() as u8);
            req.extend_from_slice(host_bytes);
            req.extend_from_slice(&port.to_be_bytes());
            trace!(host = %host, port = port, "SOCKS5 connect by domain");
        }
    }

    stream
        .write_all(&req)
        .await
        .context("failed to send SOCKS5 connect request")?;

    let mut resp = [0u8; 4];
    stream
        .read_exact(&mut resp)
        .await
        .context("failed to read SOCKS5 connect response")?;

    if resp[0] != 0x05 {
        bail!("invalid SOCKS5 version in connect response: {:#x}", resp[0]);
    }

    // 先做协议合法性校验，再按 REP 分类：格式本就不合法的回复不能被当成"目标拒绝"，
    // 否则一个坏实现发的畸形包会让上游逃过冷却。
    if resp[2] != 0x00 {
        bail!(
            "invalid SOCKS5 reserved field in connect response: {:#x}",
            resp[2]
        );
    }

    // 先把 ATYP / BND.ADDR / BND.PORT 完整解析掉，再做 REP 分类：REP 非 0 但
    // 地址类型非法或回复被截断时，这是协议错误而不是"目标拒绝"，不能据此让上游
    // 逃过冷却。
    let skip_len = match resp[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .await
                .context("failed to read SOCKS5 bound address length")?;
            l[0] as usize + 2
        }
        _ => bail!("invalid SOCKS5 address type in response: {:#x}", resp[3]),
    };

    let mut dummy = vec![0u8; skip_len];
    stream
        .read_exact(&mut dummy)
        .await
        .context("failed to skip SOCKS5 address in response")?;

    if resp[1] != 0x00 {
        return Err(Socks5ReplyError(resp[1]).into());
    }

    Ok(stream)
}

pub async fn socks5_udp_associate_for_client(
    socks5_addr: SocketAddr,
    fwmark: u32,
    creds: Option<(&str, &str)>,
    tcp_nodelay: bool,
) -> Result<Socks5UdpAssoc> {
    trace!(proxy = %socks5_addr, "SOCKS5 UDP ASSOCIATE control connect");
    let mut control = connect_tcp_stream(socks5_addr, fwmark, tcp_nodelay)
        .await
        .with_context(|| {
            format!("SOCKS5 UDP ASSOCIATE control connect to proxy {socks5_addr} failed")
        })?;

    socks5_auth(&mut control, creds).await?;

    let req = if socks5_addr.is_ipv4() {
        vec![0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
    } else {
        let mut v = vec![0x05, 0x03, 0x00, 0x04];
        v.extend_from_slice(&[0u8; 16]);
        v.extend_from_slice(&[0u8; 2]);
        v
    };

    if tracing::enabled!(tracing::Level::TRACE) {
        trace!(hex = hex_encode(&req), "SOCKS5 UDP ASSOCIATE req");
    }
    control
        .write_all(&req)
        .await
        .context("failed to send SOCKS5 UDP ASSOCIATE request")?;

    let mut head = [0u8; 4];
    control
        .read_exact(&mut head)
        .await
        .context("failed to read SOCKS5 UDP ASSOCIATE reply header")?;

    if head[0] != 0x05 {
        bail!("invalid SOCKS5 version in UDP ASSOCIATE reply");
    }

    if head[2] != 0x00 {
        bail!(
            "invalid SOCKS5 reserved field in UDP ASSOCIATE reply: {:#x}",
            head[2]
        );
    }

    if head[1] != 0x00 {
        return Err(
            anyhow::Error::new(Socks5ReplyError(head[1])).context("SOCKS5 UDP ASSOCIATE failed")
        );
    }

    let trace_resp = |body: &[u8]| {
        if tracing::enabled!(tracing::Level::TRACE) {
            let mut full = Vec::with_capacity(head.len() + body.len());
            full.extend_from_slice(&head);
            full.extend_from_slice(body);
            trace!(hex = hex_encode(&full), "SOCKS5 UDP ASSOCIATE response");
        }
    };

    let relay_addr = match head[3] {
        0x01 => {
            let mut buf = [0u8; 6];
            control.read_exact(&mut buf).await?;
            trace_resp(&buf);
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            SocketAddr::new(IpAddr::V4(ip), port)
        }
        0x04 => {
            let mut buf = [0u8; 18];
            control.read_exact(&mut buf).await?;
            trace_resp(&buf);
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port)
        }
        0x03 => {
            let mut l = [0u8; 1];
            control.read_exact(&mut l).await?;
            let len = l[0] as usize;
            let mut rest = vec![0u8; len + 2];
            control.read_exact(&mut rest).await?;
            if tracing::enabled!(tracing::Level::TRACE) {
                let mut body = Vec::with_capacity(1 + rest.len());
                body.extend_from_slice(&l);
                body.extend_from_slice(&rest);
                trace_resp(&body);
            }
            let host = std::str::from_utf8(&rest[..len])
                .context("invalid relay domain name in SOCKS5 UDP ASSOCIATE reply")?;
            let port = u16::from_be_bytes([rest[len], rest[len + 1]]);

            let mut iter = tokio::net::lookup_host((host, port))
                .await
                .context("failed to resolve relay domain")?;

            iter.next()
                .ok_or_else(|| anyhow!("failed to resolve relay domain to an IP address"))?
        }
        _ => bail!(
            "invalid address type in SOCKS5 UDP ASSOCIATE reply: {:#x}",
            head[3]
        ),
    };

    // SOCKS5 服务器返回 0.0.0.0 / [::] 时，应 fallback 到 socks5 server 本身的地址
    let raw_relay_addr = relay_addr;
    let relay_addr = if relay_addr.ip().is_unspecified() {
        SocketAddr::new(socks5_addr.ip(), relay_addr.port())
    } else {
        relay_addr
    };

    debug!(
        proxy = %socks5_addr,
        raw_relay = %raw_relay_addr,
        effective_relay = %relay_addr,
        "SOCKS5 UDP ASSOCIATE resolved relay address"
    );

    let udp_socket = create_direct_udp_socket(relay_addr, fwmark).with_context(|| {
        format!("SOCKS5 UDP ASSOCIATE: failed to create/connect UDP relay socket to {relay_addr}")
    })?;

    Ok(Socks5UdpAssoc {
        _control: control,
        relay_addr,
        udp_socket,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    /// 假 SOCKS5 服务端：完成握手后按 `reply` 原样回包，然后关闭。
    async fn spawn_reply_server(reply: &'static [u8]) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut head = [0u8; 2];
            if sock.read_exact(&mut head).await.is_err() {
                return;
            }
            let mut methods = vec![0u8; head[1] as usize];
            if sock.read_exact(&mut methods).await.is_err() {
                return;
            }
            let _ = sock.write_all(&[0x05, 0x00]).await;
            let mut req = [0u8; 4];
            if sock.read_exact(&mut req).await.is_err() {
                return;
            }
            // 测试只用 IPv4 目标：ATYP(1) + addr(4) + port(2)
            let mut dst = [0u8; 6];
            if sock.read_exact(&mut dst).await.is_err() {
                return;
            }
            let _ = sock.write_all(reply).await;
        });
        addr
    }

    async fn connect_and_expect_reply(reply: &'static [u8]) -> anyhow::Error {
        let addr = spawn_reply_server(reply).await;
        let target = Socks5Target::Ip("1.2.3.4:80".parse().unwrap());
        socks5_connect(target, addr, 0, None, false)
            .await
            .expect_err("畸形或拒绝回复都应返回错误")
    }

    /// 用户名/密码分支（`0x02`）：此前所有假服务端都回 `0x00`，这条路径零覆盖。
    ///
    /// 服务端把收到的帧逐字节比对（方法列表、VER/ULEN、用户名、PLEN、密码），
    /// 任一不符就回认证失败 —— 把"ULEN/PLEN 写反""漏写长度"这类线上格式 bug
    /// 都变成测试失败，而不是静默上线。
    #[tokio::test]
    async fn username_password_auth_succeeds_with_correct_frame() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut head = [0u8; 2];
            if sock.read_exact(&mut head).await.is_err() {
                return;
            }
            let mut methods = vec![0u8; head[1] as usize];
            if sock.read_exact(&mut methods).await.is_err() {
                return;
            }
            let methods_ok = head[0] == 0x05 && methods == [0x00, 0x02];
            let _ = sock.write_all(&[0x05, 0x02]).await;

            let mut ver = [0u8; 2];
            if sock.read_exact(&mut ver).await.is_err() {
                return;
            }
            let mut user = vec![0u8; ver[1] as usize];
            if sock.read_exact(&mut user).await.is_err() {
                return;
            }
            let mut plen = [0u8; 1];
            if sock.read_exact(&mut plen).await.is_err() {
                return;
            }
            let mut pass = vec![0u8; plen[0] as usize];
            if sock.read_exact(&mut pass).await.is_err() {
                return;
            }

            let ok = methods_ok && ver[0] == 0x01 && user == b"alice" && pass == b"s3cr3t";
            let _ = sock.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]).await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        socks5_auth(&mut stream, Some(("alice", "s3cr3t")))
            .await
            .expect("凭据与线上格式都正确时应通过");
    }

    /// 配了凭据但服务端选 no-auth：必须报错，不能悄悄降级成无认证。
    #[tokio::test]
    async fn server_choosing_no_auth_is_rejected_when_credentials_required() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut head = [0u8; 2];
            if sock.read_exact(&mut head).await.is_err() {
                return;
            }
            let mut methods = vec![0u8; head[1] as usize];
            let _ = sock.read_exact(&mut methods).await;
            let _ = sock.write_all(&[0x05, 0x00]).await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let err = socks5_auth(&mut stream, Some(("alice", "s3cr3t")))
            .await
            .expect_err("服务端选 no-auth 时必须拒绝");
        assert!(format!("{err:#}").contains("chose no-auth"), "{err:#}");
    }

    /// 服务端回认证失败（`[0x01, 0x01]`）要报错，不能当成成功继续走。
    #[tokio::test]
    async fn username_password_rejection_is_an_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut head = [0u8; 2];
            if sock.read_exact(&mut head).await.is_err() {
                return;
            }
            let mut methods = vec![0u8; head[1] as usize];
            let _ = sock.read_exact(&mut methods).await;
            let _ = sock.write_all(&[0x05, 0x02]).await;
            let mut ver = [0u8; 2];
            if sock.read_exact(&mut ver).await.is_err() {
                return;
            }
            let mut user = vec![0u8; ver[1] as usize];
            let _ = sock.read_exact(&mut user).await;
            let mut plen = [0u8; 1];
            if sock.read_exact(&mut plen).await.is_err() {
                return;
            }
            let mut pass = vec![0u8; plen[0] as usize];
            let _ = sock.read_exact(&mut pass).await;
            let _ = sock.write_all(&[0x01, 0x01]).await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let err = socks5_auth(&mut stream, Some(("alice", "wrong")))
            .await
            .expect_err("服务端拒绝认证时应返回错误");
        assert!(
            format!("{err:#}").contains("authentication failed"),
            "{err:#}"
        );
    }

    /// 凭据长度非法时不发任何字节就报错（空用户名/密码、超过 255）。
    ///
    /// 两处都要硬：调用本身套超时（实现若"先发 greeting 再等回复"，挂在
    /// `socks5_auth().await` 上会表现为超时失败而不是测试进程挂死）；并用
    /// 客户端半关闭后的 EOF 统计服务端收到的字节数，而不是"等 200ms 没读到"。
    #[tokio::test]
    async fn invalid_credential_length_is_rejected_before_io() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        let too_long = "u".repeat(256);

        for creds in [
            ("", "p"),
            ("u", ""),
            (too_long.as_str(), "p"),
            ("u", too_long.as_str()),
        ] {
            let result = tokio::time::timeout(
                Duration::from_secs(1),
                socks5_auth(&mut stream, Some(creds)),
            )
            .await;
            let err = match result {
                Ok(Err(e)) => format!("{e:#}"),
                Ok(Ok(())) => panic!("非法长度应报错: {creds:?}"),
                Err(_) => panic!("非法长度应在任何 I/O 之前立刻报错，实际超时: {creds:?}"),
            };
            assert!(
                err.contains("invalid SOCKS5 username/password length"),
                "错误信息应点明长度问题: {err}"
            );
        }

        // 关写半边：服务端读到 EOF，统计此前收到的字节数
        stream.shutdown().await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), accepted.read_to_end(&mut buf))
            .await
            .expect("服务端应因 EOF 结束读取")
            .expect("读取失败");
        assert!(buf.is_empty(), "长度非法时不应发出任何字节，实际 {:?}", buf);
    }

    #[tokio::test]
    async fn valid_refusal_is_typed_as_reply_error() {
        // 05 05 00 01 + 0.0.0.0:0：格式完整的 connection refused
        let err = connect_and_expect_reply(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        let reply = err
            .downcast_ref::<Socks5ReplyError>()
            .expect("完整回复应被识别为 REP 错误");
        assert_eq!(reply.0, 0x05);
        assert!(reply.is_target_level());
    }

    #[tokio::test]
    async fn refusal_with_invalid_atyp_is_protocol_error() {
        // ATYP = 0xff：格式不合法，不能当成"目标拒绝"
        let err = connect_and_expect_reply(&[0x05, 0x05, 0x00, 0xff]).await;
        assert!(
            err.downcast_ref::<Socks5ReplyError>().is_none(),
            "非法 ATYP 不是目标级拒绝: {err:#}"
        );
    }

    #[tokio::test]
    async fn refusal_with_truncated_address_is_protocol_error() {
        // ATYP 合法但地址被截断：同样不是目标级拒绝
        let err = connect_and_expect_reply(&[0x05, 0x05, 0x00, 0x01]).await;
        assert!(
            err.downcast_ref::<Socks5ReplyError>().is_none(),
            "截断回复不是目标级拒绝: {err:#}"
        );
    }

    #[test]
    fn reply_code_classification_is_explicit() {
        // 语义上指向目的地的：换一条上游可能就好，不该冷却整条链路
        for code in [0x02, 0x04, 0x05] {
            assert!(
                Socks5ReplyError(code).is_target_level(),
                "{code:#x} 应归为目标级"
            );
        }
        // 代理侧故障 / 语义模糊 / 能力不匹配：保持原有处理
        for code in [0x01, 0x03, 0x06, 0x07, 0x08, 0x09] {
            assert!(
                !Socks5ReplyError(code).is_target_level(),
                "{code:#x} 不应归为目标级"
            );
        }
    }

    #[test]
    fn build_udp_ipv4() {
        let target =
            Socks5UdpTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443));
        let pkt = build_socks5_udp_packet(target, b"data").unwrap();
        // RSV 0x0000
        assert_eq!(&pkt[0..3], &[0x00, 0x00, 0x00]);
        assert_eq!(pkt[3], 0x01); // ATYP IPv4
        assert_eq!(&pkt[4..8], &[1, 2, 3, 4]);
        assert_eq!(u16::from_be_bytes([pkt[8], pkt[9]]), 443);
        assert_eq!(&pkt[10..], b"data");
    }

    #[test]
    fn build_udp_ipv6() {
        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let target = Socks5UdpTarget::Ip(SocketAddr::new(IpAddr::V6(ip), 8080));
        let pkt = build_socks5_udp_packet(target, b"hello").unwrap();
        assert_eq!(pkt[3], 0x04);
        assert_eq!(&pkt[4..20], &ip.octets());
        assert_eq!(u16::from_be_bytes([pkt[20], pkt[21]]), 8080);
        assert_eq!(&pkt[22..], b"hello");
    }

    #[test]
    fn build_udp_domain() {
        let target = Socks5UdpTarget::Domain {
            host: "example.com",
            port: 53,
        };
        let pkt = build_socks5_udp_packet(target, b"dns").unwrap();
        assert_eq!(pkt[3], 0x03);
        let len = pkt[4] as usize;
        assert_eq!(len, 11);
        assert_eq!(&pkt[5..5 + 11], b"example.com");
        assert_eq!(u16::from_be_bytes([pkt[16], pkt[17]]), 53);
        assert_eq!(&pkt[18..], b"dns");
    }

    #[test]
    fn build_udp_empty_domain_error() {
        let target = Socks5UdpTarget::Domain { host: "", port: 80 };
        assert!(build_socks5_udp_packet(target, b"").is_err());
    }

    #[test]
    fn parse_ipv4_packet() {
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let addr = SocketAddr::new(IpAddr::V4(ip), 9999);
        let mut raw = vec![0x00, 0x00, 0x00, 0x01];
        raw.extend_from_slice(&ip.octets());
        raw.extend_from_slice(&9999u16.to_be_bytes());
        raw.extend_from_slice(b"payload");
        let (src, payload) =
            parse_socks5_udp_packet_with_fallback_src(&raw, "192.168.1.1:0".parse().unwrap())
                .unwrap();
        assert_eq!(src, addr);
        assert_eq!(payload, b"payload");
    }

    #[test]
    fn parse_domain_fallback() {
        let fallback = "192.168.1.1:0".parse().unwrap();
        let mut raw = vec![0x00, 0x00, 0x00, 0x03]; // RSV FRAG ATYP=domain
        raw.push(7); // length
        raw.extend_from_slice(b"foo.com");
        raw.extend_from_slice(&443u16.to_be_bytes());
        raw.extend_from_slice(b"data");
        let (src, payload) = parse_socks5_udp_packet_with_fallback_src(&raw, fallback).unwrap();
        assert_eq!(src, fallback); // 应返回 fallback
        assert_eq!(payload, b"data");
    }

    #[test]
    fn parse_invalid_rsv() {
        let raw = vec![0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        assert!(
            parse_socks5_udp_packet_with_fallback_src(&raw, "0.0.0.0:0".parse().unwrap()).is_err()
        );
    }

    #[test]
    fn parse_frag_not_zero() {
        let raw = vec![0x00, 0x00, 0x01, 0x01, 0, 0, 0, 0, 0, 0];
        assert!(
            parse_socks5_udp_packet_with_fallback_src(&raw, "0.0.0.0:0".parse().unwrap()).is_err()
        );
    }

    #[test]
    fn build_udp_domain_too_long() {
        let host = "a".repeat(256);
        let target = Socks5UdpTarget::Domain {
            host: &host,
            port: 80,
        };
        assert!(build_socks5_udp_packet(target, b"").is_err());
    }

    #[test]
    fn parse_ipv6_packet() {
        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let addr = SocketAddr::new(IpAddr::V6(ip), 443);
        let mut raw = vec![0x00, 0x00, 0x00, 0x04];
        raw.extend_from_slice(&ip.octets());
        raw.extend_from_slice(&443u16.to_be_bytes());
        raw.extend_from_slice(b"data");
        let (src, payload) = parse_socks5_udp_packet_with_fallback_src(
            &raw,
            "[::]:0".parse().unwrap(), // 合法的 fallback 地址
        )
        .unwrap();
        assert_eq!(src, addr);
        assert_eq!(payload, b"data");
    }

    #[test]
    fn parse_unknown_atyp() {
        let raw = vec![0x00, 0x00, 0x00, 0x09];
        assert!(
            parse_socks5_udp_packet_with_fallback_src(&raw, "0.0.0.0:0".parse().unwrap()).is_err()
        );
    }

    #[test]
    fn parse_short_ipv4_packet() {
        let raw = vec![0x00, 0x00, 0x00, 0x01, 1, 2, 3]; // 缺少完整地址+端口
        assert!(
            parse_socks5_udp_packet_with_fallback_src(&raw, "0.0.0.0:0".parse().unwrap()).is_err()
        );
    }

    #[test]
    fn parse_short_domain_packet() {
        let raw = vec![0x00, 0x00, 0x00, 0x03, 20]; // 声称 name_len=20 但无数据
        assert!(
            parse_socks5_udp_packet_with_fallback_src(&raw, "0.0.0.0:0".parse().unwrap()).is_err()
        );
    }

    #[test]
    fn parse_short_ipv6_packet() {
        let raw = vec![0x00, 0x00, 0x00, 0x04, 0, 1, 2, 3];

        assert!(
            parse_socks5_udp_packet_with_fallback_src(&raw, "0.0.0.0:0".parse().unwrap()).is_err()
        );
    }

    /// 端到端测试 `socks5_udp_associate_for_client`：服务端返回 `0.0.0.0:<port>` 时
    /// 应回落到代理自身 IP，并能通过返回的 `udp_socket` 实际收发数据报。
    #[tokio::test]
    async fn udp_associate_resolves_unspecified_relay_and_transfers_datagram() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut head = [0u8; 2];
            if sock.read_exact(&mut head).await.is_err() {
                return;
            }
            let mut methods = vec![0u8; head[1] as usize];
            if sock.read_exact(&mut methods).await.is_err() {
                return;
            }
            let _ = sock.write_all(&[0x05, 0x00]).await;

            // 校验收到的确是 UDP ASSOCIATE（VER=0x05, CMD=0x03, RSV=0x00, ATYP=0x01）
            let mut req = [0u8; 10];
            if sock.read_exact(&mut req).await.is_err() {
                return;
            }
            assert_eq!(&req[..4], &[0x05, 0x03, 0x00, 0x01]);
            let p = relay_addr.port().to_be_bytes();
            let _ = sock
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, p[0], p[1]])
                .await;
            let mut hold = [0u8; 1];
            let _ = sock.read(&mut hold).await;
        });

        let assoc = tokio::time::timeout(
            Duration::from_secs(2),
            socks5_udp_associate_for_client(proxy_addr, 0, None, true),
        )
        .await
        .expect("UDP ASSOCIATE 超时")
        .expect("UDP ASSOCIATE 应成功");

        assert_eq!(
            assoc.relay_addr, relay_addr,
            "0.0.0.0 回包地址应回落到代理自身 IP"
        );

        assoc.udp_socket.send(b"hello-relay").await.unwrap();
        let mut buf = [0u8; 32];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay_sock.recv_from(&mut buf))
            .await
            .expect("relay 未收到数据包")
            .unwrap();
        assert_eq!(&buf[..n], b"hello-relay");
    }

    #[tokio::test]
    async fn udp_associate_rejects_nonzero_reply_code() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut head = [0u8; 2];
            if sock.read_exact(&mut head).await.is_err() {
                return;
            }
            let mut methods = vec![0u8; head[1] as usize];
            let _ = sock.read_exact(&mut methods).await;
            let _ = sock.write_all(&[0x05, 0x00]).await;
            let mut req = [0u8; 10];
            let _ = sock.read_exact(&mut req).await;
            // REP = 0x07 (Command not supported)
            let _ = sock
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        });

        let err = socks5_udp_associate_for_client(proxy_addr, 0, None, false)
            .await
            .expect_err("非 0 回复码应返回错误");
        assert!(format!("{err:#}").contains("0x7"), "{err:#}");
    }
}
