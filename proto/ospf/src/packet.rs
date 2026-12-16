//! RFC 2328 OSPFv2 packet and LSA binary codec (Hello, DBD, LSR, LSU, LSAck, Type 1/2/5 LSAs).
//!
//! Analogous to BIRD's `proto/ospf/packet.c`, `hello.c`, `dbdes.c`, `lsreq.c`, and `lsupd.c`.

use std::net::Ipv4Addr;

use thiserror::Error;

pub const OSPF_VERSION: u8 = 2;
pub const OSPF_IP_PROTO: i32 = 89;
pub const OSPF_ALL_SPF_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
pub const OSPF_ALL_DR_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 6);

pub const OSPF_HEADER_LEN: usize = 24;
pub const LSA_HEADER_LEN: usize = 20;
pub const LSA_MAX_AGE: u16 = 3600;
pub const LSA_REFRESH_TIME: u16 = 1800;
pub const LSA_INITIAL_SEQ: u32 = 0x8000_0001;
pub const LSA_MAX_SEQ: u32 = 0x7FFF_FFFF;

pub const OSPF_TYPE_HELLO: u8 = 1;
pub const OSPF_TYPE_DBD: u8 = 2;
pub const OSPF_TYPE_LSR: u8 = 3;
pub const OSPF_TYPE_LSU: u8 = 4;
pub const OSPF_TYPE_LSACK: u8 = 5;

pub const LSA_TYPE_ROUTER: u8 = 1;
pub const LSA_TYPE_NETWORK: u8 = 2;
pub const LSA_TYPE_SUMMARY_NET: u8 = 3;
pub const LSA_TYPE_SUMMARY_ASBR: u8 = 4;
pub const LSA_TYPE_AS_EXTERNAL: u8 = 5;
pub const LSA_LS_INFINITY: u32 = 0x00FF_FFFF;

pub const LINK_TYPE_P2P: u8 = 1;
pub const LINK_TYPE_TRANSIT: u8 = 2;
pub const LINK_TYPE_STUB: u8 = 3;

pub const DBD_FLAG_INIT: u8 = 0x04;
pub const DBD_FLAG_MORE: u8 = 0x02;
pub const DBD_FLAG_MASTER: u8 = 0x01;

pub const OSPF_AUTH_NONE: u16 = 0;
pub const OSPF_AUTH_SIMPLE: u16 = 1;
pub const OSPF_AUTH_CRYPTO: u16 = 2;

/// RFC 2328 Appendix D OSPFv2 packet authentication mode.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum OspfAuth {
    #[default]
    None,
    /// RFC 2328 §D.1 cleartext password (up to 8 bytes, zero-padded; AuType = 1).
    Simple(String),
    /// RFC 2328 §D.2 cryptographic MD5 authentication (AuType = 2, 16-byte digest).
    Cryptographic { key_id: u8, key: String },
}

#[derive(Debug, Error)]
pub enum OspfCodecError {
    #[error("packet too short: {0} bytes")]
    TooShort(usize),
    #[error("unsupported OSPF version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid OSPF packet length: {0}")]
    InvalidLength(u16),
    #[error("unsupported OSPF packet type: {0}")]
    UnsupportedType(u8),
    #[error("OSPF checksum mismatch: expected 0x{expected:04x}, got 0x{actual:04x}")]
    InvalidChecksum { expected: u16, actual: u16 },
    #[error("OSPF authentication failed: {0}")]
    AuthFailed(String),
    #[error("malformed OSPF payload: {0}")]
    Malformed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfHello {
    pub network_mask: Ipv4Addr,
    pub hello_interval: u16,
    pub options: u8,
    pub priority: u8,
    pub dead_interval: u32,
    pub designated_router: Ipv4Addr,
    pub backup_dr: Ipv4Addr,
    pub neighbors: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfDbd {
    pub interface_mtu: u16,
    pub options: u8,
    pub flags: u8,
    pub dd_seq: u32,
    pub lsa_headers: Vec<LsaHeader>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LsrKey {
    pub lsa_type: u8,
    pub link_state_id: Ipv4Addr,
    pub advertising_router: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LsaHeader {
    pub age: u16,
    pub options: u8,
    pub lsa_type: u8,
    pub link_state_id: Ipv4Addr,
    pub advertising_router: Ipv4Addr,
    pub seq_num: u32,
    /// RFC 2328 / RFC 1008 Fletcher-16 checksum over the LSA (excluding `age`).
    pub checksum: u16,
    /// Total LSA length in bytes including the 20-byte header (RFC 2328 §A.4.1).
    pub length: u16,
}

/// RFC 2328 §12.1.6 signed 32-bit LSA sequence number comparison (`0x80000001` < ... < `0x7FFFFFFF`).
///
/// Matches BIRD `bird/proto/ospf/lsalib.c` (`lsa_comp`).
pub fn lsa_seq_cmp(a: u32, b: u32) -> std::cmp::Ordering {
    (a as i32).cmp(&(b as i32))
}

/// Advances an LSA sequence number safely within RFC 2328 signed 32-bit space.
pub fn lsa_next_seq(seq: u32) -> u32 {
    if seq == LSA_MAX_SEQ {
        LSA_MAX_SEQ
    } else {
        (seq as i32).saturating_add(1) as u32
    }
}

impl LsaHeader {
    pub fn key(&self) -> LsrKey {
        LsrKey {
            lsa_type: self.lsa_type,
            link_state_id: self.link_state_id,
            advertising_router: self.advertising_router,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterLink {
    pub link_id: Ipv4Addr,
    pub link_data: Ipv4Addr,
    pub link_type: u8,
    pub metric: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LsaBody {
    Router {
        flags: u8,
        links: Vec<RouterLink>,
    },
    Network {
        network_mask: Ipv4Addr,
        attached_routers: Vec<Ipv4Addr>,
    },
    /// Type 3 (Network Summary) or Type 4 (ASBR Summary) LSA (RFC 2328 §A.4.4).
    Summary {
        network_mask: Ipv4Addr,
        metric: u32,
    },
    AsExternal {
        network_mask: Ipv4Addr,
        /// `true` = Type 2 external metric (E2), `false` = Type 1 external metric (E1).
        e_bit: bool,
        metric: u32,
        forwarding_address: Ipv4Addr,
        external_tag: u32,
    },
    /// Uninterpreted LSA body (e.g. Type-3/4 Summary, Type-7 NSSA, Opaque LSAs) retained for proper LSAck.
    OpaqueRaw(Vec<u8>),
}

impl LsaBody {
    pub fn body_len(&self) -> u16 {
        match self {
            Self::Router { links, .. } => (4 + links.len() * 12) as u16,
            Self::Network {
                attached_routers, ..
            } => (4 + attached_routers.len() * 4) as u16,
            Self::Summary { .. } => 8,
            Self::AsExternal { .. } => 16,
            Self::OpaqueRaw(raw) => raw.len() as u16,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lsa {
    pub header: LsaHeader,
    pub body: LsaBody,
}

impl Lsa {
    /// Computes the RFC 2328 / RFC 1008 Fletcher-16 checksum for this LSA.
    pub fn compute_checksum(&self) -> u16 {
        let mut raw = Vec::new();
        encode_lsa_raw(self, &mut raw);
        lsa_fletcher16(&raw)
    }

    /// Populates `header.length` and `header.checksum` using the RFC 2328 Fletcher-16 checksum.
    pub fn with_checksum(mut self) -> Self {
        self.header.length = (LSA_HEADER_LEN as u16).saturating_add(self.body.body_len());
        self.header.checksum = self.compute_checksum();
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OspfPayload {
    Hello(OspfHello),
    DatabaseDescription(OspfDbd),
    LinkStateRequest(Vec<LsrKey>),
    LinkStateUpdate(Vec<Lsa>),
    LinkStateAck(Vec<LsaHeader>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfPacket {
    pub router_id: Ipv4Addr,
    pub area_id: Ipv4Addr,
    pub payload: OspfPayload,
}

/// Computes RFC 1071 16-bit one's complement checksum (skipping checksum 12..14 and auth 16..24).
pub fn ospf_checksum(pkt: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i < pkt.len() {
        if i == 12 || (16..24).contains(&i) {
            i += 2;
            continue;
        }
        let hi = u32::from(pkt[i]);
        let lo = if i + 1 < pkt.len() {
            u32::from(pkt[i + 1])
        } else {
            0
        };
        sum += (hi << 8) | lo;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the RFC 2328 / RFC 1008 Fletcher-16 checksum over a serialized LSA (`lsa_bytes`),
/// skipping the 2-byte `LS age` field and treating the checksum field at bytes `16..18` as zero.
pub fn lsa_fletcher16(lsa_bytes: &[u8]) -> u16 {
    if lsa_bytes.len() < LSA_HEADER_LEN {
        return 0;
    }
    let data = &lsa_bytes[2..];
    let csum_idx = 14usize; // offset 16 in full LSA minus 2-byte age
    let mut c0: i32 = 0;
    let mut c1: i32 = 0;
    for (idx, &b) in data.iter().enumerate() {
        let val = if idx == csum_idx || idx == csum_idx + 1 {
            0
        } else {
            i32::from(b)
        };
        c0 = (c0 + val) % 255;
        c1 = (c1 + c0) % 255;
    }
    let l = data.len() as i32;
    let offset = (csum_idx + 1) as i32; // 1-based position of first checksum byte (15)
    let mut x = ((l - offset) * c0 - c1) % 255;
    if x <= 0 {
        x += 255;
    }
    let mut y = 510 - c0 - x;
    if y > 255 {
        y -= 255;
    }
    ((x as u16) << 8) | (y as u16)
}

/// Verifies the RFC 2328 / RFC 1008 Fletcher-16 checksum of a serialized LSA.
pub fn lsa_verify_fletcher16(lsa_bytes: &[u8]) -> bool {
    if lsa_bytes.len() < LSA_HEADER_LEN {
        return false;
    }
    let mut c0: u32 = 0;
    let mut c1: u32 = 0;
    for &b in &lsa_bytes[2..] {
        c0 = (c0 + u32::from(b)) % 255;
        c1 = (c1 + c0) % 255;
    }
    c0 == 0 && c1 == 0
}

/// Standard RFC 1321 MD5 digest (used for RFC 2328 §D.2 OSPF Cryptographic Authentication).
pub fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
        5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (
        0x6745_2301u32,
        0xefcd_ab89u32,
        0x98ba_dcfeu32,
        0x1032_5476u32,
    );

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn pad_key_8(s: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    let b = s.as_bytes();
    let n = b.len().min(8);
    out[..n].copy_from_slice(&b[..n]);
    out
}

fn pad_key_16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let b = s.as_bytes();
    let n = b.len().min(16);
    out[..n].copy_from_slice(&b[..n]);
    out
}

pub fn encode_packet(pkt: &OspfPacket) -> Vec<u8> {
    encode_packet_with_auth(pkt, &OspfAuth::None, 0)
}

pub fn encode_packet_with_auth(pkt: &OspfPacket, auth: &OspfAuth, crypto_seq: u32) -> Vec<u8> {
    let (ptype, body) = match &pkt.payload {
        OspfPayload::Hello(h) => (OSPF_TYPE_HELLO, encode_hello(h)),
        OspfPayload::DatabaseDescription(dbd) => (OSPF_TYPE_DBD, encode_dbd(dbd)),
        OspfPayload::LinkStateRequest(reqs) => (OSPF_TYPE_LSR, encode_lsr(reqs)),
        OspfPayload::LinkStateUpdate(lsas) => (OSPF_TYPE_LSU, encode_lsu(lsas)),
        OspfPayload::LinkStateAck(hdrs) => (OSPF_TYPE_LSACK, encode_lsack(hdrs)),
    };

    let total_len = (OSPF_HEADER_LEN + body.len()) as u16;
    let extra = if matches!(auth, OspfAuth::Cryptographic { .. }) {
        16
    } else {
        0
    };
    let mut buf = Vec::with_capacity(usize::from(total_len) + extra);
    buf.push(OSPF_VERSION);
    buf.push(ptype);
    buf.extend_from_slice(&total_len.to_be_bytes());
    buf.extend_from_slice(&pkt.router_id.octets());
    buf.extend_from_slice(&pkt.area_id.octets());
    buf.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder

    match auth {
        OspfAuth::None => {
            buf.extend_from_slice(&OSPF_AUTH_NONE.to_be_bytes());
            buf.extend_from_slice(&[0u8; 8]);
            buf.extend_from_slice(&body);
            let csum = ospf_checksum(&buf);
            buf[12..14].copy_from_slice(&csum.to_be_bytes());
        }
        OspfAuth::Simple(pw) => {
            buf.extend_from_slice(&OSPF_AUTH_SIMPLE.to_be_bytes());
            buf.extend_from_slice(&pad_key_8(pw));
            buf.extend_from_slice(&body);
            let csum = ospf_checksum(&buf);
            buf[12..14].copy_from_slice(&csum.to_be_bytes());
        }
        OspfAuth::Cryptographic { key_id, key } => {
            buf.extend_from_slice(&OSPF_AUTH_CRYPTO.to_be_bytes());
            buf.extend_from_slice(&[0, 0, *key_id, 16]);
            buf.extend_from_slice(&crypto_seq.to_be_bytes());
            buf.extend_from_slice(&body);
            // RFC 2328 §D.3: MD5 over (packet_bytes || 16-byte padded key), appended after packet
            let mut hash_input = Vec::with_capacity(buf.len() + 16);
            hash_input.extend_from_slice(&buf);
            hash_input.extend_from_slice(&pad_key_16(key));
            let digest = md5_digest(&hash_input);
            buf.extend_from_slice(&digest);
        }
    }

    buf
}

pub fn decode_packet(buf: &[u8]) -> Result<OspfPacket, OspfCodecError> {
    decode_packet_with_auth(buf, &OspfAuth::None).map(|(p, _)| p)
}

pub fn decode_packet_with_auth(
    buf: &[u8],
    auth: &OspfAuth,
) -> Result<(OspfPacket, Option<u32>), OspfCodecError> {
    if buf.len() < OSPF_HEADER_LEN {
        return Err(OspfCodecError::TooShort(buf.len()));
    }
    if buf[0] != OSPF_VERSION {
        return Err(OspfCodecError::UnsupportedVersion(buf[0]));
    }
    let ptype = buf[1];
    let total_len = u16::from_be_bytes([buf[2], buf[3]]);
    let total_usize = usize::from(total_len);
    if total_usize < OSPF_HEADER_LEN || total_usize > buf.len() {
        return Err(OspfCodecError::InvalidLength(total_len));
    }
    let pkt_csum = u16::from_be_bytes([buf[12], buf[13]]);
    let auth_type = u16::from_be_bytes([buf[14], buf[15]]);
    let mut crypto_seq = None;

    match auth {
        OspfAuth::None => {
            if auth_type != OSPF_AUTH_NONE {
                return Err(OspfCodecError::AuthFailed(format!(
                    "expected auth type 0, got {auth_type}"
                )));
            }
            let expected = ospf_checksum(&buf[..total_usize]);
            if expected != pkt_csum {
                return Err(OspfCodecError::InvalidChecksum {
                    expected,
                    actual: pkt_csum,
                });
            }
        }
        OspfAuth::Simple(pw) => {
            if auth_type != OSPF_AUTH_SIMPLE {
                return Err(OspfCodecError::AuthFailed(format!(
                    "expected Simple auth type 1, got {auth_type}"
                )));
            }
            let expected = ospf_checksum(&buf[..total_usize]);
            if expected != pkt_csum {
                return Err(OspfCodecError::InvalidChecksum {
                    expected,
                    actual: pkt_csum,
                });
            }
            if buf[16..24] != pad_key_8(pw) {
                return Err(OspfCodecError::AuthFailed("simple password mismatch".into()));
            }
        }
        OspfAuth::Cryptographic { key_id, key } => {
            if auth_type != OSPF_AUTH_CRYPTO {
                return Err(OspfCodecError::AuthFailed(format!(
                    "expected Cryptographic auth type 2, got {auth_type}"
                )));
            }
            let rx_key_id = buf[18];
            let au_len = usize::from(buf[19]);
            if rx_key_id != *key_id {
                return Err(OspfCodecError::AuthFailed(format!(
                    "key_id mismatch: expected {key_id}, got {rx_key_id}"
                )));
            }
            if au_len != 16 || buf.len() < total_usize + 16 {
                return Err(OspfCodecError::AuthFailed(
                    "invalid or truncated MD5 digest".into(),
                ));
            }
            let seq = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);
            let mut hash_input = Vec::with_capacity(total_usize + 16);
            hash_input.extend_from_slice(&buf[..total_usize]);
            hash_input.extend_from_slice(&pad_key_16(key));
            let expected_digest = md5_digest(&hash_input);
            let rx_digest = &buf[total_usize..total_usize + 16];
            // Constant-time compare
            let diff = expected_digest
                .iter()
                .zip(rx_digest.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b));
            if diff != 0 {
                return Err(OspfCodecError::AuthFailed("MD5 digest mismatch".into()));
            }
            crypto_seq = Some(seq);
        }
    }

    let router_id = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
    let area_id = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    let body = &buf[OSPF_HEADER_LEN..total_usize];

    let payload = match ptype {
        OSPF_TYPE_HELLO => OspfPayload::Hello(decode_hello(body)?),
        OSPF_TYPE_DBD => OspfPayload::DatabaseDescription(decode_dbd(body)?),
        OSPF_TYPE_LSR => OspfPayload::LinkStateRequest(decode_lsr(body)?),
        OSPF_TYPE_LSU => OspfPayload::LinkStateUpdate(decode_lsu(body)?),
        OSPF_TYPE_LSACK => OspfPayload::LinkStateAck(decode_lsack(body)?),
        other => return Err(OspfCodecError::UnsupportedType(other)),
    };

    Ok((
        OspfPacket {
            router_id,
            area_id,
            payload,
        },
        crypto_seq,
    ))
}

fn encode_hello(h: &OspfHello) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + h.neighbors.len() * 4);
    out.extend_from_slice(&h.network_mask.octets());
    out.extend_from_slice(&h.hello_interval.to_be_bytes());
    out.push(h.options);
    out.push(h.priority);
    out.extend_from_slice(&h.dead_interval.to_be_bytes());
    out.extend_from_slice(&h.designated_router.octets());
    out.extend_from_slice(&h.backup_dr.octets());
    for nb in &h.neighbors {
        out.extend_from_slice(&nb.octets());
    }
    out
}

fn decode_hello(body: &[u8]) -> Result<OspfHello, OspfCodecError> {
    if body.len() < 20 || !(body.len() - 20).is_multiple_of(4) {
        return Err(OspfCodecError::Malformed("invalid Hello length".into()));
    }
    let mut neighbors = Vec::new();
    for chunk in body[20..].as_chunks::<4>().0 {
        neighbors.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
    }
    Ok(OspfHello {
        network_mask: Ipv4Addr::new(body[0], body[1], body[2], body[3]),
        hello_interval: u16::from_be_bytes([body[4], body[5]]),
        options: body[6],
        priority: body[7],
        dead_interval: u32::from_be_bytes([body[8], body[9], body[10], body[11]]),
        designated_router: Ipv4Addr::new(body[12], body[13], body[14], body[15]),
        backup_dr: Ipv4Addr::new(body[16], body[17], body[18], body[19]),
        neighbors,
    })
}

fn encode_dbd(dbd: &OspfDbd) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + dbd.lsa_headers.len() * LSA_HEADER_LEN);
    out.extend_from_slice(&dbd.interface_mtu.to_be_bytes());
    out.push(dbd.options);
    out.push(dbd.flags);
    out.extend_from_slice(&dbd.dd_seq.to_be_bytes());
    for h in &dbd.lsa_headers {
        let total_len = h.length.max(LSA_HEADER_LEN as u16);
        encode_lsa_header(h, total_len, &mut out);
    }
    out
}

fn decode_dbd(body: &[u8]) -> Result<OspfDbd, OspfCodecError> {
    if body.len() < 8 || !(body.len() - 8).is_multiple_of(LSA_HEADER_LEN) {
        return Err(OspfCodecError::Malformed("invalid DBD length".into()));
    }
    let mut lsa_headers = Vec::new();
    for chunk in body[8..].as_chunks::<LSA_HEADER_LEN>().0 {
        let (hdr, _) = decode_lsa_header(chunk)?;
        lsa_headers.push(hdr);
    }
    Ok(OspfDbd {
        interface_mtu: u16::from_be_bytes([body[0], body[1]]),
        options: body[2],
        flags: body[3],
        dd_seq: u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
        lsa_headers,
    })
}

fn encode_lsr(reqs: &[LsrKey]) -> Vec<u8> {
    let mut out = Vec::with_capacity(reqs.len() * 12);
    for r in reqs {
        out.extend_from_slice(&u32::from(r.lsa_type).to_be_bytes());
        out.extend_from_slice(&r.link_state_id.octets());
        out.extend_from_slice(&r.advertising_router.octets());
    }
    out
}

fn decode_lsr(body: &[u8]) -> Result<Vec<LsrKey>, OspfCodecError> {
    if !body.len().is_multiple_of(12) {
        return Err(OspfCodecError::Malformed("invalid LSR length".into()));
    }
    let mut out = Vec::with_capacity(body.len() / 12);
    for chunk in body.as_chunks::<12>().0 {
        let lsa_type = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u8;
        out.push(LsrKey {
            lsa_type,
            link_state_id: Ipv4Addr::new(chunk[4], chunk[5], chunk[6], chunk[7]),
            advertising_router: Ipv4Addr::new(chunk[8], chunk[9], chunk[10], chunk[11]),
        });
    }
    Ok(out)
}

fn encode_lsa_raw(lsa: &Lsa, out: &mut Vec<u8>) {
    let mut body = Vec::new();
    match &lsa.body {
        LsaBody::Router { flags, links } => {
            body.push(*flags);
            body.push(0);
            body.extend_from_slice(&(links.len() as u16).to_be_bytes());
            for link in links {
                body.extend_from_slice(&link.link_id.octets());
                body.extend_from_slice(&link.link_data.octets());
                body.push(link.link_type);
                body.push(0);
                body.extend_from_slice(&link.metric.to_be_bytes());
            }
        }
        LsaBody::Network {
            network_mask,
            attached_routers,
        } => {
            body.extend_from_slice(&network_mask.octets());
            for r in attached_routers {
                body.extend_from_slice(&r.octets());
            }
        }
        LsaBody::Summary {
            network_mask,
            metric,
        } => {
            body.extend_from_slice(&network_mask.octets());
            let m = *metric & 0x00FF_FFFF;
            body.extend_from_slice(&m.to_be_bytes());
        }
        LsaBody::AsExternal {
            network_mask,
            e_bit,
            metric,
            forwarding_address,
            external_tag,
        } => {
            body.extend_from_slice(&network_mask.octets());
            let m = *metric & 0x00FF_FFFF;
            let first_word = if *e_bit { 0x8000_0000 | m } else { m };
            body.extend_from_slice(&first_word.to_be_bytes());
            body.extend_from_slice(&forwarding_address.octets());
            body.extend_from_slice(&external_tag.to_be_bytes());
        }
        LsaBody::OpaqueRaw(raw) => {
            body.extend_from_slice(raw);
        }
    }
    let start = out.len();
    let lsa_len = (LSA_HEADER_LEN + body.len()) as u16;
    encode_lsa_header(&lsa.header, lsa_len, out);
    out.extend_from_slice(&body);
    let csum = lsa_fletcher16(&out[start..]);
    out[start + 16..start + 18].copy_from_slice(&csum.to_be_bytes());
}

fn encode_lsu(lsas: &[Lsa]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(lsas.len() as u32).to_be_bytes());
    for lsa in lsas {
        encode_lsa_raw(lsa, &mut out);
    }
    out
}

fn encode_lsack(hdrs: &[LsaHeader]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hdrs.len() * LSA_HEADER_LEN);
    for h in hdrs {
        let total_len = h.length.max(LSA_HEADER_LEN as u16);
        encode_lsa_header(h, total_len, &mut out);
    }
    out
}

fn encode_lsa_header(h: &LsaHeader, total_len: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&h.age.to_be_bytes());
    out.push(h.options);
    out.push(h.lsa_type);
    out.extend_from_slice(&h.link_state_id.octets());
    out.extend_from_slice(&h.advertising_router.octets());
    out.extend_from_slice(&h.seq_num.to_be_bytes());
    out.extend_from_slice(&h.checksum.to_be_bytes());
    out.extend_from_slice(&total_len.to_be_bytes());
}

fn decode_lsa_header(buf: &[u8]) -> Result<(LsaHeader, u16), OspfCodecError> {
    if buf.len() < LSA_HEADER_LEN {
        return Err(OspfCodecError::Malformed("LSA header too short".into()));
    }
    let len = u16::from_be_bytes([buf[18], buf[19]]);
    let hdr = LsaHeader {
        age: u16::from_be_bytes([buf[0], buf[1]]),
        options: buf[2],
        lsa_type: buf[3],
        link_state_id: Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]),
        advertising_router: Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]),
        seq_num: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
        checksum: u16::from_be_bytes([buf[16], buf[17]]),
        length: len,
    };
    Ok((hdr, len))
}

fn decode_lsu(body: &[u8]) -> Result<Vec<Lsa>, OspfCodecError> {
    if body.len() < 4 {
        return Err(OspfCodecError::Malformed("LSU too short".into()));
    }
    let count = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let mut pos = 4;
    let mut lsas = Vec::with_capacity(count.min(256));

    for _ in 0..count {
        if pos + LSA_HEADER_LEN > body.len() {
            return Err(OspfCodecError::Malformed("LSU LSA header truncated".into()));
        }
        let (hdr, lsa_len) = decode_lsa_header(&body[pos..pos + LSA_HEADER_LEN])?;
        let lsa_len = usize::from(lsa_len);
        if lsa_len < LSA_HEADER_LEN || pos + lsa_len > body.len() {
            return Err(OspfCodecError::Malformed("LSU LSA body truncated".into()));
        }
        let full_lsa_slice = &body[pos..pos + lsa_len];
        if !lsa_verify_fletcher16(full_lsa_slice) {
            return Err(OspfCodecError::Malformed("LSA Fletcher-16 checksum invalid".into()));
        }
        let lsa_body_slice = &body[pos + LSA_HEADER_LEN..pos + lsa_len];
        pos += lsa_len;

        match hdr.lsa_type {
            LSA_TYPE_ROUTER => {
                if lsa_body_slice.len() < 4 {
                    return Err(OspfCodecError::Malformed("Router-LSA too short".into()));
                }
                let flags = lsa_body_slice[0];
                let num_links = usize::from(u16::from_be_bytes([
                    lsa_body_slice[2],
                    lsa_body_slice[3],
                ]));
                let mut lpos = 4;
                let mut links = Vec::with_capacity(num_links);
                for _ in 0..num_links {
                    if lpos + 12 > lsa_body_slice.len() {
                        return Err(OspfCodecError::Malformed("Router-LSA link truncated".into()));
                    }
                    let link_id = Ipv4Addr::new(
                        lsa_body_slice[lpos],
                        lsa_body_slice[lpos + 1],
                        lsa_body_slice[lpos + 2],
                        lsa_body_slice[lpos + 3],
                    );
                    let link_data = Ipv4Addr::new(
                        lsa_body_slice[lpos + 4],
                        lsa_body_slice[lpos + 5],
                        lsa_body_slice[lpos + 6],
                        lsa_body_slice[lpos + 7],
                    );
                    let link_type = lsa_body_slice[lpos + 8];
                    let tos_count = usize::from(lsa_body_slice[lpos + 9]);
                    let metric =
                        u16::from_be_bytes([lsa_body_slice[lpos + 10], lsa_body_slice[lpos + 11]]);
                    lpos += 12 + tos_count * 4;
                    links.push(RouterLink {
                        link_id,
                        link_data,
                        link_type,
                        metric,
                    });
                }
                lsas.push(Lsa {
                    header: hdr,
                    body: LsaBody::Router { flags, links },
                });
            }
            LSA_TYPE_NETWORK => {
                if lsa_body_slice.len() < 4 || !(lsa_body_slice.len() - 4).is_multiple_of(4) {
                    return Err(OspfCodecError::Malformed("Network-LSA invalid len".into()));
                }
                let mask = Ipv4Addr::new(
                    lsa_body_slice[0],
                    lsa_body_slice[1],
                    lsa_body_slice[2],
                    lsa_body_slice[3],
                );
                let mut routers = Vec::new();
                for chunk in lsa_body_slice[4..].as_chunks::<4>().0 {
                    routers.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                }
                lsas.push(Lsa {
                    header: hdr,
                    body: LsaBody::Network {
                        network_mask: mask,
                        attached_routers: routers,
                    },
                });
            }
            LSA_TYPE_SUMMARY_NET | LSA_TYPE_SUMMARY_ASBR => {
                if lsa_body_slice.len() < 8 {
                    return Err(OspfCodecError::Malformed("Summary-LSA too short".into()));
                }
                let network_mask = Ipv4Addr::new(
                    lsa_body_slice[0],
                    lsa_body_slice[1],
                    lsa_body_slice[2],
                    lsa_body_slice[3],
                );
                let metric = u32::from_be_bytes([
                    0,
                    lsa_body_slice[5],
                    lsa_body_slice[6],
                    lsa_body_slice[7],
                ]);
                lsas.push(Lsa {
                    header: hdr,
                    body: LsaBody::Summary {
                        network_mask,
                        metric,
                    },
                });
            }
            LSA_TYPE_AS_EXTERNAL => {
                if lsa_body_slice.len() < 16 {
                    return Err(OspfCodecError::Malformed("AS-External-LSA too short".into()));
                }
                let network_mask = Ipv4Addr::new(
                    lsa_body_slice[0],
                    lsa_body_slice[1],
                    lsa_body_slice[2],
                    lsa_body_slice[3],
                );
                let e_bit = (lsa_body_slice[4] & 0x80) != 0;
                let metric =
                    u32::from_be_bytes([0, lsa_body_slice[5], lsa_body_slice[6], lsa_body_slice[7]]);
                let forwarding_address = Ipv4Addr::new(
                    lsa_body_slice[8],
                    lsa_body_slice[9],
                    lsa_body_slice[10],
                    lsa_body_slice[11],
                );
                let external_tag = u32::from_be_bytes([
                    lsa_body_slice[12],
                    lsa_body_slice[13],
                    lsa_body_slice[14],
                    lsa_body_slice[15],
                ]);
                lsas.push(Lsa {
                    header: hdr,
                    body: LsaBody::AsExternal {
                        network_mask,
                        e_bit,
                        metric,
                        forwarding_address,
                        external_tag,
                    },
                });
            }
            _ => {
                // Preserve unknown LSA types (e.g. Type-3/4/7/Opaque) so FSM can still ACK them
                lsas.push(Lsa {
                    header: hdr,
                    body: LsaBody::OpaqueRaw(lsa_body_slice.to_vec()),
                });
            }
        }
    }

    Ok(lsas)
}

fn decode_lsack(body: &[u8]) -> Result<Vec<LsaHeader>, OspfCodecError> {
    if !body.len().is_multiple_of(LSA_HEADER_LEN) {
        return Err(OspfCodecError::Malformed("LSAck invalid len".into()));
    }
    let mut out = Vec::with_capacity(body.len() / LSA_HEADER_LEN);
    for chunk in body.as_chunks::<LSA_HEADER_LEN>().0 {
        let (hdr, _) = decode_lsa_header(chunk)?;
        out.push(hdr);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ospf_dbd_lsr_and_type5_external_roundtrip() {
        let dbd = OspfPacket {
            router_id: Ipv4Addr::new(10, 0, 0, 1),
            area_id: Ipv4Addr::UNSPECIFIED,
            payload: OspfPayload::DatabaseDescription(OspfDbd {
                interface_mtu: 1500,
                options: 0x02,
                flags: DBD_FLAG_INIT | DBD_FLAG_MORE | DBD_FLAG_MASTER,
                dd_seq: 12345,
                lsa_headers: vec![LsaHeader {
                    age: 10,
                    options: 0x02,
                    lsa_type: LSA_TYPE_AS_EXTERNAL,
                    link_state_id: Ipv4Addr::new(203, 0, 113, 0),
                    advertising_router: Ipv4Addr::new(10, 0, 0, 2),
                    seq_num: 0x8000_0001,
                    checksum: 0x1234,
                    length: 36,
                }],
            }),
        };
        assert_eq!(decode_packet(&encode_packet(&dbd)).unwrap(), dbd);

        let lsr = OspfPacket {
            router_id: Ipv4Addr::new(10, 0, 0, 1),
            area_id: Ipv4Addr::UNSPECIFIED,
            payload: OspfPayload::LinkStateRequest(vec![LsrKey {
                lsa_type: LSA_TYPE_AS_EXTERNAL,
                link_state_id: Ipv4Addr::new(203, 0, 113, 0),
                advertising_router: Ipv4Addr::new(10, 0, 0, 2),
            }]),
        };
        assert_eq!(decode_packet(&encode_packet(&lsr)).unwrap(), lsr);

        let ext_lsa = Lsa {
            header: LsaHeader {
                age: 5,
                options: 0x02,
                lsa_type: LSA_TYPE_AS_EXTERNAL,
                link_state_id: Ipv4Addr::new(203, 0, 113, 0),
                advertising_router: Ipv4Addr::new(10, 0, 0, 2),
                seq_num: 0x8000_0001,
                checksum: 0,
                length: 0,
            },
            body: LsaBody::AsExternal {
                network_mask: Ipv4Addr::new(255, 255, 255, 0),
                e_bit: true,
                metric: 20,
                forwarding_address: Ipv4Addr::UNSPECIFIED,
                external_tag: 65001,
            },
        }
        .with_checksum();
        assert_ne!(ext_lsa.header.checksum, 0);

        let lsu_ext = OspfPacket {
            router_id: Ipv4Addr::new(10, 0, 0, 2),
            area_id: Ipv4Addr::UNSPECIFIED,
            payload: OspfPayload::LinkStateUpdate(vec![ext_lsa]),
        };
        let encoded = encode_packet(&lsu_ext);
        assert_eq!(decode_packet(&encoded).unwrap(), lsu_ext);

        // Signed RFC 2328 sequence space: 0x80000001 < 0xFFFFFFFF < 0x00000001 < 0x7FFFFFFF
        assert_eq!(lsa_seq_cmp(0x8000_0001, 0xFFFF_FFFF), std::cmp::Ordering::Less);
        assert_eq!(lsa_seq_cmp(0xFFFF_FFFF, 0x0000_0001), std::cmp::Ordering::Less);
        assert_eq!(lsa_seq_cmp(0x0000_0001, 0x7FFF_FFFF), std::cmp::Ordering::Less);

        // Verify LSA header length is preserved accurately (36 bytes for Type-5 External, NOT 20)
        let ack = OspfPacket {
            router_id: Ipv4Addr::new(10, 0, 0, 1),
            area_id: Ipv4Addr::UNSPECIFIED,
            payload: OspfPayload::LinkStateAck(vec![LsaHeader {
                age: 5,
                options: 0x02,
                lsa_type: LSA_TYPE_AS_EXTERNAL,
                link_state_id: Ipv4Addr::new(203, 0, 113, 0),
                advertising_router: Ipv4Addr::new(10, 0, 0, 2),
                seq_num: 0x8000_0001,
                checksum: 0x1234,
                length: 36,
            }]),
        };
        let decoded_ack = decode_packet(&encode_packet(&ack)).unwrap();
        assert_eq!(decoded_ack, ack);

        // Verify auth_type != 0 is rejected rather than bypassing checksum verification
        let mut tampered = encoded;
        tampered[15] = 1; // Simple password auth_type = 1
        tampered[12] ^= 0xFF; // corrupt checksum
        assert!(decode_packet(&tampered).is_err());
    }

    #[test]
    fn ospf_simple_and_md5_auth_verify_and_reject_tampering() {
        // RFC 1321 MD5 test vectors
        let hex = |d: [u8; 16]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(md5_digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(md5_digest(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(md5_digest(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );

        let pkt = OspfPacket {
            router_id: Ipv4Addr::new(10, 0, 0, 1),
            area_id: Ipv4Addr::UNSPECIFIED,
            payload: OspfPayload::LinkStateRequest(vec![LsrKey {
                lsa_type: LSA_TYPE_ROUTER,
                link_state_id: Ipv4Addr::new(10, 0, 0, 2),
                advertising_router: Ipv4Addr::new(10, 0, 0, 2),
            }]),
        };

        // Simple password auth
        let simple = OspfAuth::Simple("secret".into());
        let raw_simple = encode_packet_with_auth(&pkt, &simple, 0);
        let (dec_s, seq_s) = decode_packet_with_auth(&raw_simple, &simple).unwrap();
        assert_eq!(dec_s, pkt);
        assert_eq!(seq_s, None);
        assert!(decode_packet_with_auth(&raw_simple, &OspfAuth::Simple("wrong".into())).is_err());

        // Cryptographic MD5 auth
        let md5_auth = OspfAuth::Cryptographic {
            key_id: 5,
            key: "supersecretkey".into(),
        };
        let raw_md5 = encode_packet_with_auth(&pkt, &md5_auth, 42);
        let (dec_m, seq_m) = decode_packet_with_auth(&raw_md5, &md5_auth).unwrap();
        assert_eq!(dec_m, pkt);
        assert_eq!(seq_m, Some(42));
        // Wrong key rejected
        assert!(
            decode_packet_with_auth(
                &raw_md5,
                &OspfAuth::Cryptographic {
                    key_id: 5,
                    key: "otherkey".into(),
                }
            )
            .is_err()
        );
        // Bit flip in payload rejected
        let mut flipped = raw_md5.clone();
        flipped[25] ^= 0x01;
        assert!(decode_packet_with_auth(&flipped, &md5_auth).is_err());
    }
}
