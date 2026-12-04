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
pub const LSA_TYPE_AS_EXTERNAL: u8 = 5;

pub const LINK_TYPE_P2P: u8 = 1;
pub const LINK_TYPE_TRANSIT: u8 = 2;
pub const LINK_TYPE_STUB: u8 = 3;

pub const DBD_FLAG_INIT: u8 = 0x04;
pub const DBD_FLAG_MORE: u8 = 0x02;
pub const DBD_FLAG_MASTER: u8 = 0x01;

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
    AsExternal {
        network_mask: Ipv4Addr,
        /// `true` = Type 2 external metric (E2), `false` = Type 1 external metric (E1).
        e_bit: bool,
        metric: u32,
        forwarding_address: Ipv4Addr,
        external_tag: u32,
    },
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

    /// Populates `header.checksum` using the RFC 2328 Fletcher-16 checksum.
    pub fn with_checksum(mut self) -> Self {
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

pub fn encode_packet(pkt: &OspfPacket) -> Vec<u8> {
    let (ptype, body) = match &pkt.payload {
        OspfPayload::Hello(h) => (OSPF_TYPE_HELLO, encode_hello(h)),
        OspfPayload::DatabaseDescription(dbd) => (OSPF_TYPE_DBD, encode_dbd(dbd)),
        OspfPayload::LinkStateRequest(reqs) => (OSPF_TYPE_LSR, encode_lsr(reqs)),
        OspfPayload::LinkStateUpdate(lsas) => (OSPF_TYPE_LSU, encode_lsu(lsas)),
        OspfPayload::LinkStateAck(hdrs) => (OSPF_TYPE_LSACK, encode_lsack(hdrs)),
    };

    let total_len = (OSPF_HEADER_LEN + body.len()) as u16;
    let mut buf = Vec::with_capacity(usize::from(total_len));
    buf.push(OSPF_VERSION);
    buf.push(ptype);
    buf.extend_from_slice(&total_len.to_be_bytes());
    buf.extend_from_slice(&pkt.router_id.octets());
    buf.extend_from_slice(&pkt.area_id.octets());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&[0u8; 8]);
    buf.extend_from_slice(&body);

    let csum = ospf_checksum(&buf);
    buf[12..14].copy_from_slice(&csum.to_be_bytes());
    buf
}

pub fn decode_packet(buf: &[u8]) -> Result<OspfPacket, OspfCodecError> {
    if buf.len() < OSPF_HEADER_LEN {
        return Err(OspfCodecError::TooShort(buf.len()));
    }
    if buf[0] != OSPF_VERSION {
        return Err(OspfCodecError::UnsupportedVersion(buf[0]));
    }
    let ptype = buf[1];
    let total_len = u16::from_be_bytes([buf[2], buf[3]]);
    if usize::from(total_len) < OSPF_HEADER_LEN || usize::from(total_len) > buf.len() {
        return Err(OspfCodecError::InvalidLength(total_len));
    }
    let pkt_csum = u16::from_be_bytes([buf[12], buf[13]]);
    let auth_type = u16::from_be_bytes([buf[14], buf[15]]);
    if auth_type == 0 {
        let expected = ospf_checksum(&buf[..usize::from(total_len)]);
        if expected != pkt_csum {
            return Err(OspfCodecError::InvalidChecksum {
                expected,
                actual: pkt_csum,
            });
        }
    }
    let router_id = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
    let area_id = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    let body = &buf[OSPF_HEADER_LEN..usize::from(total_len)];

    let payload = match ptype {
        OSPF_TYPE_HELLO => OspfPayload::Hello(decode_hello(body)?),
        OSPF_TYPE_DBD => OspfPayload::DatabaseDescription(decode_dbd(body)?),
        OSPF_TYPE_LSR => OspfPayload::LinkStateRequest(decode_lsr(body)?),
        OSPF_TYPE_LSU => OspfPayload::LinkStateUpdate(decode_lsu(body)?),
        OSPF_TYPE_LSACK => OspfPayload::LinkStateAck(decode_lsack(body)?),
        other => return Err(OspfCodecError::UnsupportedType(other)),
    };

    Ok(OspfPacket {
        router_id,
        area_id,
        payload,
    })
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
    if body.len() < 20 || (body.len() - 20) % 4 != 0 {
        return Err(OspfCodecError::Malformed("invalid Hello length".into()));
    }
    let mut neighbors = Vec::new();
    for chunk in body[20..].chunks_exact(4) {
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
        encode_lsa_header(h, LSA_HEADER_LEN as u16, &mut out);
    }
    out
}

fn decode_dbd(body: &[u8]) -> Result<OspfDbd, OspfCodecError> {
    if body.len() < 8 || (body.len() - 8) % LSA_HEADER_LEN != 0 {
        return Err(OspfCodecError::Malformed("invalid DBD length".into()));
    }
    let mut lsa_headers = Vec::new();
    for chunk in body[8..].chunks_exact(LSA_HEADER_LEN) {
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
    if body.len() % 12 != 0 {
        return Err(OspfCodecError::Malformed("invalid LSR length".into()));
    }
    let mut out = Vec::with_capacity(body.len() / 12);
    for chunk in body.chunks_exact(12) {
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
        encode_lsa_header(h, LSA_HEADER_LEN as u16, &mut out);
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
    let hdr = LsaHeader {
        age: u16::from_be_bytes([buf[0], buf[1]]),
        options: buf[2],
        lsa_type: buf[3],
        link_state_id: Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]),
        advertising_router: Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]),
        seq_num: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
        checksum: u16::from_be_bytes([buf[16], buf[17]]),
    };
    let len = u16::from_be_bytes([buf[18], buf[19]]);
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
                if lsa_body_slice.len() < 4 || (lsa_body_slice.len() - 4) % 4 != 0 {
                    return Err(OspfCodecError::Malformed("Network-LSA invalid len".into()));
                }
                let mask = Ipv4Addr::new(
                    lsa_body_slice[0],
                    lsa_body_slice[1],
                    lsa_body_slice[2],
                    lsa_body_slice[3],
                );
                let mut routers = Vec::new();
                for chunk in lsa_body_slice[4..].chunks_exact(4) {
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
            _ => {}
        }
    }

    Ok(lsas)
}

fn decode_lsack(body: &[u8]) -> Result<Vec<LsaHeader>, OspfCodecError> {
    if body.len() % LSA_HEADER_LEN != 0 {
        return Err(OspfCodecError::Malformed("LSAck invalid len".into()));
    }
    let mut out = Vec::with_capacity(body.len() / LSA_HEADER_LEN);
    for chunk in body.chunks_exact(LSA_HEADER_LEN) {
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
    }
}
