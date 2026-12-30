use aes::Aes128;
use aes::cipher::{Block, BlockCipherEncrypt, KeyInit as AesKeyInit};
use aes_gcm::aead::{Aead, Payload as AeadPayload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use tracing::trace;

use crate::sniff::tls_common::TlsSniffError;
use crate::sniff::tls_common::{be_u24, parse_sni_from_client_hello_body};
use crate::sniff::udp::{
    UdpSniffError, UdpSniffOutcome, UdpSniffProtocol, UdpSnifferEngine, UdpSnifferSessionEngine,
};

const QUIC_SNI_INPUT_CAP: usize = 16 * 1024;
const QUIC_CRYPTO_REASSEMBLY_CAP: usize = 32 * 1024;

const QUIC_VERSION_V1: u32 = 0x0000_0001;
const QUIC_VERSION_V2: u32 = 0x6b33_43cf;
const QUIC_VERSION_DRAFT29: u32 = 0xff00_001d;

const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const QUIC_DRAFT29_INITIAL_SALT: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];

#[derive(Debug, Clone)]
struct QuicInitialKeys {
    hp_key: [u8; 16],
    key: [u8; 16],
    iv: [u8; 12],
}

fn quic_initial_salt(version: u32) -> Option<&'static [u8; 20]> {
    match version {
        QUIC_VERSION_V1 => Some(&QUIC_V1_INITIAL_SALT),
        QUIC_VERSION_V2 => Some(&QUIC_V2_INITIAL_SALT),
        QUIC_VERSION_DRAFT29 => Some(&QUIC_DRAFT29_INITIAL_SALT),
        _ => None,
    }
}

fn hkdf_expand_label(
    secret: &[u8],
    label: &str,
    context: &[u8],
    out: &mut [u8],
) -> Result<(), UdpSniffError> {
    let hk = Hkdf::<Sha256>::from_prk(secret).map_err(|_| UdpSniffError::ParseError)?;
    hkdf_expand_label_from_hkdf(&hk, label, context, out)
}

fn hkdf_expand_label_from_hkdf(
    hk: &Hkdf<Sha256>,
    label: &str,
    context: &[u8],
    out: &mut [u8],
) -> Result<(), UdpSniffError> {
    let full_label = {
        let mut v = Vec::with_capacity("tls13 ".len() + label.len());
        v.extend_from_slice(b"tls13 ");
        v.extend_from_slice(label.as_bytes());
        v
    };

    if full_label.len() > u8::MAX as usize || context.len() > u8::MAX as usize {
        return Err(UdpSniffError::ParseError);
    }

    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1 + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(&full_label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    hk.expand(&info, out).map_err(|_| UdpSniffError::ParseError)
}

fn derive_quic_initial_keys(version: u32, dcid: &[u8]) -> Result<QuicInitialKeys, UdpSniffError> {
    let salt = quic_initial_salt(version).ok_or(UdpSniffError::ProtocolNotMatched)?;
    let (_, initial_hk) = Hkdf::<Sha256>::extract(Some(salt), dcid);

    let mut initial_secret = [0u8; 32];
    hkdf_expand_label_from_hkdf(&initial_hk, "client in", &[], &mut initial_secret)?;

    let mut hp_key = [0u8; 16];
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];

    // RFC 9369 §5.1：QUIC v2 的包保护与包头保护标签改用 "quicv2 *"，
    // v1 / draft-29 使用 "quic *"；"client in" 在各版本中不变。
    let (hp_label, key_label, iv_label) = if version == QUIC_VERSION_V2 {
        ("quicv2 hp", "quicv2 key", "quicv2 iv")
    } else {
        ("quic hp", "quic key", "quic iv")
    };

    hkdf_expand_label(&initial_secret, hp_label, &[], &mut hp_key)?;
    hkdf_expand_label(&initial_secret, key_label, &[], &mut key)?;
    hkdf_expand_label(&initial_secret, iv_label, &[], &mut iv)?;

    Ok(QuicInitialKeys { hp_key, key, iv })
}

fn quic_read_u32(buf: &[u8], off: usize) -> Result<u32, UdpSniffError> {
    if off + 4 > buf.len() {
        return Err(UdpSniffError::InsufficientPrefix);
    }
    Ok(u32::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn quic_varint_len(first: u8) -> usize {
    match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    }
}

fn quic_read_varint(buf: &[u8], off: &mut usize) -> Result<u64, UdpSniffError> {
    let first = *buf.get(*off).ok_or(UdpSniffError::InsufficientPrefix)?;
    let len = quic_varint_len(first);
    if *off + len > buf.len() {
        return Err(UdpSniffError::InsufficientPrefix);
    }
    let mut value = (first & 0x3f) as u64;
    for b in &buf[*off + 1..*off + len] {
        value = (value << 8) | (*b as u64);
    }
    *off += len;
    Ok(value)
}

pub struct QuicCryptoReassembly {
    buf: Vec<u8>,
    present: Vec<bool>,
    contiguous_len: usize,
    last_dcid: Option<Vec<u8>>,
}

impl QuicCryptoReassembly {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            present: Vec::new(),
            contiguous_len: 0,
            last_dcid: None,
        }
    }

    fn write(&mut self, offset: usize, data: &[u8]) -> Result<(), UdpSniffError> {
        let end = offset
            .checked_add(data.len())
            .ok_or(UdpSniffError::TooLarge)?;
        if end > QUIC_CRYPTO_REASSEMBLY_CAP {
            return Err(UdpSniffError::TooLarge);
        }
        if self.buf.len() < end {
            self.buf.resize(end, 0);
            self.present.resize(end, false);
        }
        self.buf[offset..end].copy_from_slice(data);
        for p in &mut self.present[offset..end] {
            *p = true;
        }
        while self.contiguous_len < self.present.len() && self.present[self.contiguous_len] {
            self.contiguous_len += 1;
        }
        Ok(())
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.present.clear();
        self.contiguous_len = 0;
        self.last_dcid = None;
    }

    fn contiguous(&self) -> &[u8] {
        &self.buf[..self.contiguous_len]
    }
}

fn quic_build_nonce(iv: &[u8; 12], packet_number: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pn = packet_number.to_be_bytes();
    for i in 0..8 {
        nonce[12 - 8 + i] ^= pn[i];
    }
    nonce
}

fn quic_parse_tls_client_hello_from_crypto(crypto: &[u8]) -> Result<String, UdpSniffError> {
    if crypto.len() < 4 {
        trace!(
            contiguous_len = crypto.len(),
            "QUIC crypto insufficient: need handshake header"
        );
        return Err(UdpSniffError::InsufficientPrefix);
    }
    if crypto[0] != 0x01 {
        return Err(UdpSniffError::ProtocolNotMatched);
    }
    let hs_len = be_u24(&crypto[1..4]).map_err(|_| UdpSniffError::ParseError)?;
    let total = 4usize.checked_add(hs_len).ok_or(UdpSniffError::TooLarge)?;
    trace!(
        contiguous_len = crypto.len(),
        needed_total = total,
        "QUIC crypto ClientHello progress"
    );
    if total > QUIC_CRYPTO_REASSEMBLY_CAP {
        return Err(UdpSniffError::TooLarge);
    }
    if crypto.len() < total {
        return Err(UdpSniffError::InsufficientPrefix);
    }
    let body = &crypto[4..total];
    parse_sni_from_client_hello_body(body).map_err(Into::into)
}

fn quic_remove_header_protection_and_decrypt(
    packet: &[u8],
    packet_start: usize,
    pn_offset: usize,
    packet_end: usize,
    keys: &QuicInitialKeys,
) -> Result<Vec<u8>, UdpSniffError> {
    if packet_end > packet.len() || packet_end <= pn_offset {
        return Err(UdpSniffError::InsufficientPrefix);
    }
    let sample_end = pn_offset
        .checked_add(4)
        .and_then(|v| v.checked_add(16))
        .ok_or(UdpSniffError::TooLarge)?;
    if sample_end > packet_end {
        return Err(UdpSniffError::InsufficientPrefix);
    }
    let sample = &packet[pn_offset + 4..pn_offset + 4 + 16];
    let hp_cipher = Aes128::new_from_slice(&keys.hp_key).map_err(|_| UdpSniffError::ParseError)?;
    let mut block = Block::<Aes128>::default();
    block.copy_from_slice(sample);
    hp_cipher.encrypt_block(&mut block);
    let mask: &[u8] = block.as_ref();
    let first_unprotected = packet[packet_start] ^ (mask[0] & 0x0f);
    let pn_len = ((first_unprotected & 0x03) + 1) as usize;
    if pn_len == 0 || pn_len > 4 {
        return Err(UdpSniffError::ProtocolNotMatched);
    }
    if pn_offset + pn_len > packet_end {
        return Err(UdpSniffError::InsufficientPrefix);
    }
    let mut pn_bytes = [0u8; 4];
    for i in 0..pn_len {
        pn_bytes[4 - pn_len + i] = packet[pn_offset + i] ^ mask[1 + i];
    }
    let packet_number = u32::from_be_bytes(pn_bytes) as u64;
    let mut header = Vec::with_capacity(pn_offset - packet_start + pn_len);
    header.extend_from_slice(&packet[packet_start..pn_offset]);
    header[0] = first_unprotected;
    for i in 0..pn_len {
        header.push(packet[pn_offset + i] ^ mask[1 + i]);
    }
    let ciphertext = &packet[pn_offset + pn_len..packet_end];
    if ciphertext.len() < 16 {
        return Err(UdpSniffError::InsufficientPrefix);
    }
    let nonce_bytes = quic_build_nonce(&keys.iv, packet_number);
    let aead = Aes128Gcm::new_from_slice(&keys.key).map_err(|_| UdpSniffError::ParseError)?;
    let nonce = Nonce::try_from(&nonce_bytes[..]).map_err(|_| UdpSniffError::ParseError)?;

    aead.decrypt(
        &nonce,
        AeadPayload {
            msg: ciphertext,
            aad: &header,
        },
    )
    .map_err(|_| UdpSniffError::ProtocolNotMatched)
}

fn quic_skip_ack_frame(
    frame_type: u64,
    frames: &[u8],
    off: &mut usize,
) -> Result<(), UdpSniffError> {
    let _largest_acknowledged = quic_read_varint(frames, off)?;
    let _ack_delay = quic_read_varint(frames, off)?;
    let ack_range_count = quic_read_varint(frames, off)?;
    let _first_ack_range = quic_read_varint(frames, off)?;

    for _ in 0..ack_range_count {
        let _gap = quic_read_varint(frames, off)?;
        let _ack_range_length = quic_read_varint(frames, off)?;
    }

    if frame_type == 0x03 {
        let _ect0 = quic_read_varint(frames, off)?;
        let _ect1 = quic_read_varint(frames, off)?;
        let _ce = quic_read_varint(frames, off)?;
    }

    Ok(())
}

fn quic_skip_connection_close_frame(frames: &[u8], off: &mut usize) -> Result<(), UdpSniffError> {
    let _error_code = quic_read_varint(frames, off)?;
    let _frame_type = quic_read_varint(frames, off)?;
    let reason_len =
        usize::try_from(quic_read_varint(frames, off)?).map_err(|_| UdpSniffError::TooLarge)?;

    let end = (*off)
        .checked_add(reason_len)
        .ok_or(UdpSniffError::TooLarge)?;
    if end > frames.len() {
        return Err(UdpSniffError::InsufficientPrefix);
    }

    *off = end;

    Ok(())
}

fn quic_parse_initial_frames(
    frames: &[u8],
    crypto: &mut QuicCryptoReassembly,
) -> Result<(), UdpSniffError> {
    let mut off = 0usize;

    while off < frames.len() {
        let frame_type = quic_read_varint(frames, &mut off)?;

        match frame_type {
            0x00 => {}
            0x01 => {}
            0x02 | 0x03 => {
                quic_skip_ack_frame(frame_type, frames, &mut off)?;
            }
            0x06 => {
                let crypto_offset = usize::try_from(quic_read_varint(frames, &mut off)?)
                    .map_err(|_| UdpSniffError::TooLarge)?;
                let crypto_len = usize::try_from(quic_read_varint(frames, &mut off)?)
                    .map_err(|_| UdpSniffError::TooLarge)?;

                let crypto_end = off.checked_add(crypto_len).ok_or(UdpSniffError::TooLarge)?;
                if crypto_end > frames.len() {
                    return Err(UdpSniffError::InsufficientPrefix);
                }

                crypto.write(crypto_offset, &frames[off..crypto_end])?;
                off = crypto_end;
            }
            0x1c => {
                quic_skip_connection_close_frame(frames, &mut off)?;
            }
            _ => {
                // AEAD 已证明是正确密钥的真实包；未知帧可能来自扩展或异常客户端，
                // 停止解析剩余帧、保留已写入的 CRYPTO，避免整包作废丢掉已获取的 SNI。
                break;
            }
        }
    }

    Ok(())
}

fn quic_parse_one_initial_packet(
    datagram: &[u8],
    packet_start: usize,
    crypto: &mut QuicCryptoReassembly,
) -> Result<usize, UdpSniffError> {
    if packet_start >= datagram.len() {
        return Err(UdpSniffError::InsufficientPrefix);
    }

    let first = datagram[packet_start];

    if first & 0x80 == 0 || first & 0x40 == 0 {
        return Err(UdpSniffError::ProtocolNotMatched);
    }

    let mut off = packet_start + 1;

    let version = quic_read_u32(datagram, off)?;
    off += 4;

    if quic_initial_salt(version).is_none() {
        return Err(UdpSniffError::ProtocolNotMatched);
    }

    let packet_type = (first & 0x30) >> 4;
    let is_initial = match version {
        QUIC_VERSION_V1 | QUIC_VERSION_DRAFT29 => packet_type == 0,
        QUIC_VERSION_V2 => packet_type == 1,
        _ => false,
    };

    if !is_initial {
        return Err(UdpSniffError::ProtocolNotMatched);
    }

    let dcid_len = *datagram.get(off).ok_or(UdpSniffError::InsufficientPrefix)? as usize;
    off += 1;

    if dcid_len > 20 {
        return Err(UdpSniffError::ProtocolNotMatched);
    }

    if off + dcid_len > datagram.len() {
        return Err(UdpSniffError::InsufficientPrefix);
    }

    let dcid = &datagram[off..off + dcid_len];
    off += dcid_len;

    // 检测到新 DCID 时重置 reassembly buffer，避免旧连接数据混入
    if let Some(ref last) = crypto.last_dcid
        && last.as_slice() != dcid
    {
        crypto.reset();
    }
    crypto.last_dcid = Some(dcid.to_vec());

    let scid_len = *datagram.get(off).ok_or(UdpSniffError::InsufficientPrefix)? as usize;
    off += 1;

    if scid_len > 20 {
        return Err(UdpSniffError::ProtocolNotMatched);
    }

    if off + scid_len > datagram.len() {
        return Err(UdpSniffError::InsufficientPrefix);
    }

    off += scid_len;

    let token_len = usize::try_from(quic_read_varint(datagram, &mut off)?)
        .map_err(|_| UdpSniffError::TooLarge)?;

    let token_end = off.checked_add(token_len).ok_or(UdpSniffError::TooLarge)?;
    if token_end > datagram.len() {
        return Err(UdpSniffError::InsufficientPrefix);
    }

    off = token_end;

    let protected_len = usize::try_from(quic_read_varint(datagram, &mut off)?)
        .map_err(|_| UdpSniffError::TooLarge)?;

    if protected_len == 0 {
        return Err(UdpSniffError::ProtocolNotMatched);
    }

    let pn_offset = off;

    let packet_end = pn_offset
        .checked_add(protected_len)
        .ok_or(UdpSniffError::TooLarge)?;

    if packet_end > datagram.len() {
        return Err(UdpSniffError::InsufficientPrefix);
    }

    let keys = derive_quic_initial_keys(version, dcid)?;

    let plaintext = quic_remove_header_protection_and_decrypt(
        datagram,
        packet_start,
        pn_offset,
        packet_end,
        &keys,
    )?;

    quic_parse_initial_frames(&plaintext, crypto)?;

    Ok(packet_end)
}

pub fn sniff_quic_sni_from_datagram_with_reassembly(
    datagram: &[u8],
    crypto: &mut QuicCryptoReassembly,
) -> Result<String, UdpSniffError> {
    if datagram.is_empty() {
        return Err(UdpSniffError::InsufficientPrefix);
    }

    let datagram = &datagram[..datagram.len().min(QUIC_SNI_INPUT_CAP)];

    let first = datagram[0];

    if first & 0x80 == 0 || first & 0x40 == 0 {
        return Err(UdpSniffError::ProtocolNotMatched);
    }

    let mut off = 0usize;
    let mut saw_initial = false;

    while off < datagram.len() {
        match quic_parse_one_initial_packet(datagram, off, crypto) {
            Ok(next_off) => {
                saw_initial = true;
                off = next_off;

                match quic_parse_tls_client_hello_from_crypto(crypto.contiguous()) {
                    Ok(host) => return Ok(host),
                    Err(UdpSniffError::InsufficientPrefix) => {
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(UdpSniffError::ProtocolNotMatched) if saw_initial => {
                break;
            }
            Err(e) => return Err(e),
        }
    }

    if saw_initial {
        Err(UdpSniffError::InsufficientPrefix)
    } else {
        Err(UdpSniffError::ProtocolNotMatched)
    }
}

pub struct QuicSniUdpSniffer;

impl UdpSnifferEngine for QuicSniUdpSniffer {
    fn name(&self) -> &'static str {
        "quic_sni"
    }

    fn new_session(&self) -> Box<dyn UdpSnifferSessionEngine> {
        Box::new(QuicSniUdpSnifferSession::new())
    }
}

pub struct QuicSniUdpSnifferSession {
    quic_crypto: QuicCryptoReassembly,
}

impl QuicSniUdpSnifferSession {
    pub fn new() -> Self {
        Self {
            quic_crypto: QuicCryptoReassembly::new(),
        }
    }
}

impl UdpSnifferSessionEngine for QuicSniUdpSnifferSession {
    fn feed(&mut self, payload: &[u8]) -> UdpSniffOutcome {
        match sniff_quic_sni_from_datagram_with_reassembly(payload, &mut self.quic_crypto) {
            Ok(host) => UdpSniffOutcome::Matched {
                protocol: UdpSniffProtocol::QuicSni,
                host,
            },
            Err(UdpSniffError::ProtocolNotMatched) => UdpSniffOutcome::NotMatched,
            Err(UdpSniffError::InsufficientPrefix) => UdpSniffOutcome::NeedMore {
                protocol: UdpSniffProtocol::QuicSni,
            },
            Err(error) => UdpSniffOutcome::Failed {
                protocol: UdpSniffProtocol::QuicSni,
                error,
            },
        }
    }
}

impl From<TlsSniffError> for UdpSniffError {
    fn from(err: TlsSniffError) -> Self {
        match err {
            TlsSniffError::PeekEmpty => UdpSniffError::InsufficientPrefix,
            TlsSniffError::InsufficientPrefix => UdpSniffError::InsufficientPrefix,
            TlsSniffError::ProtocolNotMatched => UdpSniffError::ProtocolNotMatched,
            TlsSniffError::TlsNoSni => UdpSniffError::NoTarget,
            TlsSniffError::ParseError => UdpSniffError::ParseError,
            TlsSniffError::InvalidHostname => UdpSniffError::InvalidHostname,
            TlsSniffError::TooLargeClientHello => UdpSniffError::TooLarge,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_varint_1byte() {
        let buf = [0x3fu8];
        let mut off = 0;
        assert_eq!(quic_read_varint(&buf, &mut off).unwrap(), 63);
        assert_eq!(off, 1);
    }

    #[test]
    fn quic_varint_2byte() {
        let buf = [0x40u8 | 0x3f, 0xff]; // 最大: 0x7fff
        let mut off = 0;
        let val = quic_read_varint(&buf, &mut off).unwrap();
        assert_eq!(val, 0x3fff);
        assert_eq!(off, 2);
    }

    #[test]
    fn quic_varint_4byte() {
        let buf = [0x80u8 | 0x3f, 0xff, 0xff, 0xff]; // 最大 4 字节
        let mut off = 0;
        let val = quic_read_varint(&buf, &mut off).unwrap();
        assert_eq!(val, 0x3fffffff);
        assert_eq!(off, 4);
    }

    #[test]
    fn quic_varint_8byte() {
        let buf = [0xc0u8, 0, 0, 0, 0, 0, 0, 1];
        let mut off = 0;
        let val = quic_read_varint(&buf, &mut off).unwrap();

        assert_eq!(val, 1);
        assert_eq!(off, 8);
    }

    #[test]
    fn quic_varint_insufficient() {
        let buf = [0x80u8]; // 需要 4 字节但只给 1
        let mut off = 0;
        assert_eq!(
            quic_read_varint(&buf, &mut off),
            Err(UdpSniffError::InsufficientPrefix)
        );
    }

    // ---- QuicCryptoReassembly ----
    #[test]
    fn reassembly_contiguous() {
        let mut r = QuicCryptoReassembly::new();
        r.write(0, b"hello").unwrap();
        assert_eq!(r.contiguous(), b"hello");
    }

    #[test]
    fn reassembly_out_of_order() {
        let mut r = QuicCryptoReassembly::new();
        r.write(3, b"lo").unwrap();
        r.write(0, b"hel").unwrap();
        assert_eq!(r.contiguous(), b"hello");
    }

    #[test]
    fn reassembly_gap() {
        let mut r = QuicCryptoReassembly::new();
        r.write(0, b"hel").unwrap();
        r.write(10, b"lo").unwrap();
        assert_eq!(r.contiguous(), b"hel");
    }

    #[test]
    fn reassembly_capacity_exceeded() {
        let mut r = QuicCryptoReassembly::new();
        assert!(r.write(QUIC_CRYPTO_REASSEMBLY_CAP, b"x").is_err());
    }

    // parse_tls_client_hello_from_crypto 的测试可结合已知 ClientHello 片段
    #[test]
    fn parse_crypto_handshake_not_client_hello() {
        let crypto = vec![0x02, 0x00, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
        assert_eq!(
            quic_parse_tls_client_hello_from_crypto(&crypto),
            Err(UdpSniffError::ProtocolNotMatched)
        );
    }

    // ---- QUIC Initial 端到端加密/解密与 SNI 提取 ----

    fn quic_write_varint(out: &mut Vec<u8>, v: u64) {
        if v < (1 << 6) {
            out.push(v as u8);
        } else if v < (1 << 14) {
            let b = (v as u16 | 0x4000).to_be_bytes();
            out.extend_from_slice(&b);
        } else {
            let b = (v as u32 | 0x8000_0000).to_be_bytes();
            out.extend_from_slice(&b);
        }
    }

    fn make_client_hello_crypto(host: &str) -> Vec<u8> {
        let body = crate::sniff::tls_common::tests::client_hello_body(Some(host), false);
        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // HandshakeType::ClientHello
        let len = body.len();
        hs.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        hs.extend_from_slice(&body);
        hs
    }

    const V1_LABELS: (&str, &str, &str) = ("quic hp", "quic key", "quic iv");
    const V2_LABELS: (&str, &str, &str) = ("quicv2 hp", "quicv2 key", "quicv2 iv");

    /// 独立构造并加密一个 QUIC Initial 报文：由调用方显式指定 HKDF 标签，
    /// 避免测试侧直接复用 `derive_quic_initial_keys` 而掩盖标签写错的 bug。
    fn build_encrypted_initial_packet(
        version: u32,
        dcid: &[u8],
        packet_number: u32,
        crypto_offset: u64,
        crypto_data: &[u8],
        labels: (&str, &str, &str),
    ) -> Vec<u8> {
        build_encrypted_initial_packet_with_trailing(
            version,
            dcid,
            packet_number,
            crypto_offset,
            crypto_data,
            labels,
            &[],
        )
    }

    fn build_encrypted_initial_packet_with_trailing(
        version: u32,
        dcid: &[u8],
        packet_number: u32,
        crypto_offset: u64,
        crypto_data: &[u8],
        labels: (&str, &str, &str),
        trailing_frames: &[u8],
    ) -> Vec<u8> {
        let (hp_label, key_label, iv_label) = labels;
        let salt = quic_initial_salt(version).expect("supported version");
        let (_, initial_hk) = Hkdf::<Sha256>::extract(Some(salt), dcid);
        let mut initial_secret = [0u8; 32];
        hkdf_expand_label_from_hkdf(&initial_hk, "client in", &[], &mut initial_secret).unwrap();

        let mut hp_key = [0u8; 16];
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        hkdf_expand_label(&initial_secret, hp_label, &[], &mut hp_key).unwrap();
        hkdf_expand_label(&initial_secret, key_label, &[], &mut key).unwrap();
        hkdf_expand_label(&initial_secret, iv_label, &[], &mut iv).unwrap();

        // 构造 CRYPTO 帧（type=0x06, offset, length, data）并补齐最小长度以保证
        // 包头保护 sample（pn_offset + 4..pn_offset + 20）落进密文区间内。
        let mut plaintext = Vec::new();
        plaintext.push(0x06);
        quic_write_varint(&mut plaintext, crypto_offset);
        quic_write_varint(&mut plaintext, crypto_data.len() as u64);
        plaintext.extend_from_slice(crypto_data);
        plaintext.extend_from_slice(trailing_frames);
        while plaintext.len() < 16 {
            plaintext.push(0x00); // PADDING
        }

        // 用 2 字节包号（pn_len = 2 => 低两位为 0x01）
        let pn_bytes = (packet_number as u16).to_be_bytes();
        let pkt_type: u8 = if version == QUIC_VERSION_V2 { 1 } else { 0 };
        let first_byte = 0xc0 | (pkt_type << 4) | 0x01;

        let mut header = Vec::new();
        header.push(first_byte);
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // SCID len = 0
        quic_write_varint(&mut header, 0); // token len = 0
        let protected_len = pn_bytes.len() + plaintext.len() + 16; // pn + payload + AEAD tag
        quic_write_varint(&mut header, protected_len as u64);
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let nonce_bytes = quic_build_nonce(&iv, packet_number as u64);
        let aead = Aes128Gcm::new_from_slice(&key).unwrap();
        let nonce = Nonce::try_from(&nonce_bytes[..]).unwrap();
        let ciphertext = aead
            .encrypt(
                &nonce,
                AeadPayload {
                    msg: &plaintext,
                    aad: &header,
                },
            )
            .unwrap();

        let mut packet = header;
        packet.extend_from_slice(&ciphertext);

        // 应用 AES-128-ECB 包头保护
        let sample = &packet[pn_offset + 4..pn_offset + 20];
        let hp_cipher = Aes128::new_from_slice(&hp_key).unwrap();
        let mut block = Block::<Aes128>::default();
        block.copy_from_slice(sample);
        hp_cipher.encrypt_block(&mut block);
        let mask: &[u8] = block.as_ref();

        packet[0] ^= mask[0] & 0x0f;
        for i in 0..pn_bytes.len() {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }

    #[test]
    fn sniff_quic_protected_len_overflow_rejected() {
        // 手工拼一个最小 Initial 前缀：v1、空 DCID/SCID/token，
        // protected_len 用 8 字节 varint 写成 2^32 + 1。
        let mut pkt = vec![0xc0, 0, 0, 0, 1, 0, 0, 0];
        let protected_len = 0x1_0000_0001u64;
        // QUIC 8 字节 varint：首字节高 2 位是长度标签 0b11，剩余 62 位承载值。
        // 直接 OR 成 8 字节整体写出；先 push 标签再写 8 字节会变成 9 字节。
        pkt.extend_from_slice(&(protected_len | (0b11u64 << 62)).to_be_bytes());
        pkt.extend_from_slice(&[0u8; 32]);

        // 先在 64 位宿主上也验证编码本身，避免 9 字节写法在 64 位分支被
        // InsufficientPrefix 掩盖（只有 32 位目标才会暴露）。
        let mut off = 8;
        assert_eq!(
            quic_read_varint(&pkt, &mut off).unwrap(),
            0x1_0000_0001,
            "protected_len 必须按 8 字节 varint 正确编码"
        );

        let mut crypto = QuicCryptoReassembly::new();
        let err = quic_parse_one_initial_packet(&pkt, 0, &mut crypto).unwrap_err();
        if cfg!(target_pointer_width = "32") {
            // 32 位：2^32 + 1 放不进 usize，必须拒绝而不是截断成 1。
            assert_eq!(err, UdpSniffError::TooLarge);
        } else {
            // 64 位：能表示但超出报文长度。
            assert_eq!(err, UdpSniffError::InsufficientPrefix);
        }
    }

    #[test]
    fn sniff_quic_v1_initial_extracts_sni() {
        let crypto = make_client_hello_crypto("v1.example.com");
        let pkt = build_encrypted_initial_packet(
            QUIC_VERSION_V1,
            &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
            1,
            0,
            &crypto,
            V1_LABELS,
        );

        let mut reassembly = QuicCryptoReassembly::new();
        let host = sniff_quic_sni_from_datagram_with_reassembly(&pkt, &mut reassembly).unwrap();
        assert_eq!(host, "v1.example.com");
    }

    #[test]
    fn sniff_quic_v2_initial_extracts_sni() {
        let crypto = make_client_hello_crypto("v2.example.com");
        let pkt = build_encrypted_initial_packet(
            QUIC_VERSION_V2,
            &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
            2,
            0,
            &crypto,
            V2_LABELS,
        );

        let mut reassembly = QuicCryptoReassembly::new();
        let host = sniff_quic_sni_from_datagram_with_reassembly(&pkt, &mut reassembly).unwrap();
        assert_eq!(host, "v2.example.com");
    }

    #[test]
    fn sniff_quic_v2_rejects_v1_hkdf_labels() {
        let crypto = make_client_hello_crypto("bad.example.com");
        let pkt = build_encrypted_initial_packet(
            QUIC_VERSION_V2,
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            3,
            0,
            &crypto,
            V1_LABELS,
        );

        let mut reassembly = QuicCryptoReassembly::new();
        assert_eq!(
            sniff_quic_sni_from_datagram_with_reassembly(&pkt, &mut reassembly),
            Err(UdpSniffError::ProtocolNotMatched)
        );
    }

    #[test]
    fn sniff_quic_unknown_frame_after_crypto_keeps_sni() {
        // CRYPTO 帧后跟非白名单帧（如 0x18 PATH_CHALLENGE）时，已解析的 ClientHello
        // 不能被丢弃：停止解析剩余帧，仍应提取出 SNI。
        let crypto = make_client_hello_crypto("unknown-frame.example.com");
        let pkt = build_encrypted_initial_packet_with_trailing(
            QUIC_VERSION_V1,
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            1,
            0,
            &crypto,
            V1_LABELS,
            &[0x18, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe],
        );

        let mut reassembly = QuicCryptoReassembly::new();
        let host = sniff_quic_sni_from_datagram_with_reassembly(&pkt, &mut reassembly).unwrap();
        assert_eq!(host, "unknown-frame.example.com");
    }

    #[test]
    fn sniff_quic_v2_reassembles_split_client_hello() {
        let crypto = make_client_hello_crypto("split.example.com");
        let mid = crypto.len() / 2;
        let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let pkt1 =
            build_encrypted_initial_packet(QUIC_VERSION_V2, &dcid, 1, 0, &crypto[..mid], V2_LABELS);
        let pkt2 = build_encrypted_initial_packet(
            QUIC_VERSION_V2,
            &dcid,
            2,
            mid as u64,
            &crypto[mid..],
            V2_LABELS,
        );

        let mut reassembly = QuicCryptoReassembly::new();
        assert_eq!(
            sniff_quic_sni_from_datagram_with_reassembly(&pkt1, &mut reassembly),
            Err(UdpSniffError::InsufficientPrefix)
        );
        let host = sniff_quic_sni_from_datagram_with_reassembly(&pkt2, &mut reassembly).unwrap();
        assert_eq!(host, "split.example.com");
    }
}
