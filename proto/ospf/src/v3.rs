//! RFC 5340 OSPFv3 (IPv6) packet/LSA binary codec, IPv6 ECMP SPF, and protocol engine.
//!
//! Analogous to BIRD's OSPFv3 support in `proto/ospf/` (version 3).

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use ipnet::Ipv6Net;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, RouteEvent};
use iris_types::{
    ExtAttrKey, ExtAttrValue, NetAddr, Nexthop, ProtoClass, RouteAttrs, RouteDest, RouteEntry,
    RouteSource, RouteSourceId,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::packet::{
    LSA_HEADER_LEN, LSA_INITIAL_SEQ, LSA_MAX_AGE, OSPF_TYPE_HELLO, OSPF_TYPE_LSACK, OSPF_TYPE_LSU,
    OspfCodecError, lsa_fletcher16, lsa_next_seq, lsa_seq_cmp,
};

pub const OSPFV3_VERSION: u8 = 3;
pub const OSPFV3_HEADER_LEN: usize = 16;

// RFC 5340 §A.4.2.1 16-bit LS Type codes (including U/S2/S1 scope bits)
pub const LSA3_ROUTER: u16 = 0x2001;
pub const LSA3_NETWORK: u16 = 0x2002;
pub const LSA3_LINK: u16 = 0x0008;
pub const LSA3_INTRA_AREA_PREFIX: u16 = 0x2009;
pub const LSA3_AS_EXTERNAL: u16 = 0x4005;

pub const LINK3_TYPE_P2P: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lsa3Key {
    pub lsa_type: u16,
    pub link_state_id: u32,
    pub advertising_router: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lsa3Header {
    pub age: u16,
    pub lsa_type: u16,
    pub link_state_id: u32,
    pub advertising_router: Ipv4Addr,
    pub seq_num: u32,
    pub checksum: u16,
    pub length: u16,
}

impl Lsa3Header {
    pub fn key(&self) -> Lsa3Key {
        Lsa3Key {
            lsa_type: self.lsa_type,
            link_state_id: self.link_state_id,
            advertising_router: self.advertising_router,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Router3Link {
    pub link_type: u8,
    pub metric: u16,
    pub interface_id: u32,
    pub neighbor_interface_id: u32,
    pub neighbor_router_id: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OspfV3Prefix {
    pub prefix: Ipv6Net,
    pub options: u8,
    pub metric: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lsa3Body {
    Router {
        flags: u8,
        options: u32,
        links: Vec<Router3Link>,
    },
    Link {
        priority: u8,
        options: u32,
        link_local: Ipv6Addr,
        prefixes: Vec<OspfV3Prefix>,
    },
    IntraAreaPrefix {
        ref_ls_type: u16,
        ref_ls_id: u32,
        ref_adv_router: Ipv4Addr,
        prefixes: Vec<OspfV3Prefix>,
    },
    AsExternal {
        e_bit: bool,
        metric: u32,
        prefix: Ipv6Net,
        prefix_options: u8,
    },
    OpaqueRaw(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lsa3 {
    pub header: Lsa3Header,
    pub body: Lsa3Body,
}

impl Lsa3 {
    pub fn with_checksum(mut self) -> Self {
        let mut raw = Vec::new();
        encode_lsa3(&self, &mut raw);
        self.header.length = raw.len() as u16;
        raw[18..20].copy_from_slice(&self.header.length.to_be_bytes());
        self.header.checksum = lsa_fletcher16(&raw);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfV3Hello {
    pub interface_id: u32,
    pub priority: u8,
    pub options: u32,
    pub hello_interval: u16,
    pub dead_interval: u16,
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    pub neighbors: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OspfV3Payload {
    Hello(OspfV3Hello),
    LinkStateUpdate(Vec<Lsa3>),
    LinkStateAck(Vec<Lsa3Header>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfV3Packet {
    pub router_id: Ipv4Addr,
    pub area_id: Ipv4Addr,
    pub instance_id: u8,
    pub payload: OspfV3Payload,
}

fn encode_v6_prefix_words(prefix: Ipv6Net, out: &mut Vec<u8>) {
    let plen = prefix.prefix_len();
    let word_bytes = usize::from(plen).div_ceil(32) * 4;
    let octets = prefix.network().octets();
    out.extend_from_slice(&octets[..word_bytes]);
}

fn decode_v6_prefix_words(plen: u8, data: &[u8]) -> Result<(Ipv6Net, usize), OspfCodecError> {
    if plen > 128 {
        return Err(OspfCodecError::Malformed(format!(
            "invalid IPv6 prefix length {plen}"
        )));
    }
    let word_bytes = usize::from(plen).div_ceil(32) * 4;
    if data.len() < word_bytes {
        return Err(OspfCodecError::Malformed("truncated OSPFv3 prefix".into()));
    }
    let mut octets = [0u8; 16];
    octets[..word_bytes].copy_from_slice(&data[..word_bytes]);
    let net = Ipv6Net::new(Ipv6Addr::from(octets), plen)
        .map_err(|e| OspfCodecError::Malformed(e.to_string()))?
        .trunc();
    Ok((net, word_bytes))
}

fn encode_lsa3_header(h: &Lsa3Header, out: &mut Vec<u8>) {
    out.extend_from_slice(&h.age.to_be_bytes());
    out.extend_from_slice(&h.lsa_type.to_be_bytes());
    out.extend_from_slice(&h.link_state_id.to_be_bytes());
    out.extend_from_slice(&h.advertising_router.octets());
    out.extend_from_slice(&h.seq_num.to_be_bytes());
    out.extend_from_slice(&h.checksum.to_be_bytes());
    out.extend_from_slice(&h.length.to_be_bytes());
}

fn decode_lsa3_header(b: &[u8]) -> Result<Lsa3Header, OspfCodecError> {
    if b.len() < LSA_HEADER_LEN {
        return Err(OspfCodecError::Malformed("short OSPFv3 LSA header".into()));
    }
    Ok(Lsa3Header {
        age: u16::from_be_bytes([b[0], b[1]]),
        lsa_type: u16::from_be_bytes([b[2], b[3]]),
        link_state_id: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        advertising_router: Ipv4Addr::new(b[8], b[9], b[10], b[11]),
        seq_num: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        checksum: u16::from_be_bytes([b[16], b[17]]),
        length: u16::from_be_bytes([b[18], b[19]]),
    })
}

pub fn encode_lsa3(lsa: &Lsa3, out: &mut Vec<u8>) {
    let mut body = Vec::new();
    match &lsa.body {
        Lsa3Body::Router {
            flags,
            options,
            links,
        } => {
            body.push(*flags);
            body.extend_from_slice(&options.to_be_bytes()[1..4]);
            for l in links {
                body.push(l.link_type);
                body.push(0);
                body.extend_from_slice(&l.metric.to_be_bytes());
                body.extend_from_slice(&l.interface_id.to_be_bytes());
                body.extend_from_slice(&l.neighbor_interface_id.to_be_bytes());
                body.extend_from_slice(&l.neighbor_router_id.octets());
            }
        }
        Lsa3Body::Link {
            priority,
            options,
            link_local,
            prefixes,
        } => {
            body.push(*priority);
            body.extend_from_slice(&options.to_be_bytes()[1..4]);
            body.extend_from_slice(&link_local.octets());
            body.extend_from_slice(&(prefixes.len() as u32).to_be_bytes());
            for p in prefixes {
                body.push(p.prefix.prefix_len());
                body.push(p.options);
                body.extend_from_slice(&0u16.to_be_bytes());
                encode_v6_prefix_words(p.prefix, &mut body);
            }
        }
        Lsa3Body::IntraAreaPrefix {
            ref_ls_type,
            ref_ls_id,
            ref_adv_router,
            prefixes,
        } => {
            body.extend_from_slice(&(prefixes.len() as u16).to_be_bytes());
            body.extend_from_slice(&ref_ls_type.to_be_bytes());
            body.extend_from_slice(&ref_ls_id.to_be_bytes());
            body.extend_from_slice(&ref_adv_router.octets());
            for p in prefixes {
                body.push(p.prefix.prefix_len());
                body.push(p.options);
                body.extend_from_slice(&p.metric.to_be_bytes());
                encode_v6_prefix_words(p.prefix, &mut body);
            }
        }
        Lsa3Body::AsExternal {
            e_bit,
            metric,
            prefix,
            prefix_options,
        } => {
            body.push(if *e_bit { 0x04 } else { 0 });
            body.extend_from_slice(&(*metric & 0x00FF_FFFF).to_be_bytes()[1..4]);
            body.push(prefix.prefix_len());
            body.push(*prefix_options);
            body.extend_from_slice(&0u16.to_be_bytes()); // referenced LS type
            encode_v6_prefix_words(*prefix, &mut body);
        }
        Lsa3Body::OpaqueRaw(raw) => body.extend_from_slice(raw),
    }

    let mut hdr = lsa.header;
    hdr.length = (LSA_HEADER_LEN + body.len()) as u16;
    let start = out.len();
    encode_lsa3_header(&hdr, out);
    out.extend_from_slice(&body);
    if hdr.checksum == 0 {
        let csum = lsa_fletcher16(&out[start..]);
        out[start + 16..start + 18].copy_from_slice(&csum.to_be_bytes());
    }
}

pub fn decode_lsa3(buf: &[u8]) -> Result<(Lsa3, usize), OspfCodecError> {
    let header = decode_lsa3_header(buf)?;
    let len = usize::from(header.length);
    if len < LSA_HEADER_LEN || len > buf.len() {
        return Err(OspfCodecError::Malformed("invalid OSPFv3 LSA length".into()));
    }
    let b = &buf[LSA_HEADER_LEN..len];
    let body = match header.lsa_type {
        LSA3_ROUTER => {
            if b.len() < 4 || !(b.len() - 4).is_multiple_of(16) {
                return Err(OspfCodecError::Malformed("invalid OSPFv3 Router-LSA".into()));
            }
            let flags = b[0];
            let options = u32::from_be_bytes([0, b[1], b[2], b[3]]);
            let mut links = Vec::new();
            for c in b[4..].as_chunks::<16>().0 {
                links.push(Router3Link {
                    link_type: c[0],
                    metric: u16::from_be_bytes([c[2], c[3]]),
                    interface_id: u32::from_be_bytes([c[4], c[5], c[6], c[7]]),
                    neighbor_interface_id: u32::from_be_bytes([c[8], c[9], c[10], c[11]]),
                    neighbor_router_id: Ipv4Addr::new(c[12], c[13], c[14], c[15]),
                });
            }
            Lsa3Body::Router {
                flags,
                options,
                links,
            }
        }
        LSA3_LINK => {
            if b.len() < 24 {
                return Err(OspfCodecError::Malformed("short OSPFv3 Link-LSA".into()));
            }
            let priority = b[0];
            let options = u32::from_be_bytes([0, b[1], b[2], b[3]]);
            let mut ll = [0u8; 16];
            ll.copy_from_slice(&b[4..20]);
            let count = u32::from_be_bytes([b[20], b[21], b[22], b[23]]) as usize;
            let mut pos = 24;
            let mut prefixes = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                if pos + 4 > b.len() {
                    return Err(OspfCodecError::Malformed("truncated Link-LSA prefix".into()));
                }
                let plen = b[pos];
                let popts = b[pos + 1];
                pos += 4;
                let (prefix, used) = decode_v6_prefix_words(plen, &b[pos..])?;
                pos += used;
                prefixes.push(OspfV3Prefix {
                    prefix,
                    options: popts,
                    metric: 0,
                });
            }
            Lsa3Body::Link {
                priority,
                options,
                link_local: Ipv6Addr::from(ll),
                prefixes,
            }
        }
        LSA3_INTRA_AREA_PREFIX => {
            if b.len() < 12 {
                return Err(OspfCodecError::Malformed(
                    "short OSPFv3 Intra-Area-Prefix-LSA".into(),
                ));
            }
            let count = usize::from(u16::from_be_bytes([b[0], b[1]]));
            let ref_ls_type = u16::from_be_bytes([b[2], b[3]]);
            let ref_ls_id = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
            let ref_adv_router = Ipv4Addr::new(b[8], b[9], b[10], b[11]);
            let mut pos = 12;
            let mut prefixes = Vec::with_capacity(count.min(128));
            for _ in 0..count {
                if pos + 4 > b.len() {
                    return Err(OspfCodecError::Malformed(
                        "truncated Intra-Area-Prefix entry".into(),
                    ));
                }
                let plen = b[pos];
                let popts = b[pos + 1];
                let metric = u16::from_be_bytes([b[pos + 2], b[pos + 3]]);
                pos += 4;
                let (prefix, used) = decode_v6_prefix_words(plen, &b[pos..])?;
                pos += used;
                prefixes.push(OspfV3Prefix {
                    prefix,
                    options: popts,
                    metric,
                });
            }
            Lsa3Body::IntraAreaPrefix {
                ref_ls_type,
                ref_ls_id,
                ref_adv_router,
                prefixes,
            }
        }
        LSA3_AS_EXTERNAL => {
            if b.len() < 8 {
                return Err(OspfCodecError::Malformed(
                    "short OSPFv3 AS-External-LSA".into(),
                ));
            }
            let e_bit = (b[0] & 0x04) != 0;
            let metric = u32::from_be_bytes([0, b[1], b[2], b[3]]);
            let plen = b[4];
            let prefix_options = b[5];
            let (prefix, _) = decode_v6_prefix_words(plen, &b[8..])?;
            Lsa3Body::AsExternal {
                e_bit,
                metric,
                prefix,
                prefix_options,
            }
        }
        _ => Lsa3Body::OpaqueRaw(b.to_vec()),
    };
    Ok((Lsa3 { header, body }, len))
}

pub fn encode_ospfv3_packet(pkt: &OspfV3Packet) -> Vec<u8> {
    let mut body = Vec::new();
    let ptype = match &pkt.payload {
        OspfV3Payload::Hello(h) => {
            body.extend_from_slice(&h.interface_id.to_be_bytes());
            body.push(h.priority);
            body.extend_from_slice(&h.options.to_be_bytes()[1..4]);
            body.extend_from_slice(&h.hello_interval.to_be_bytes());
            body.extend_from_slice(&h.dead_interval.to_be_bytes());
            body.extend_from_slice(&h.dr.octets());
            body.extend_from_slice(&h.bdr.octets());
            for nb in &h.neighbors {
                body.extend_from_slice(&nb.octets());
            }
            OSPF_TYPE_HELLO
        }
        OspfV3Payload::LinkStateUpdate(lsas) => {
            body.extend_from_slice(&(lsas.len() as u32).to_be_bytes());
            for lsa in lsas {
                encode_lsa3(lsa, &mut body);
            }
            OSPF_TYPE_LSU
        }
        OspfV3Payload::LinkStateAck(hdrs) => {
            for h in hdrs {
                encode_lsa3_header(h, &mut body);
            }
            OSPF_TYPE_LSACK
        }
    };

    let total_len = (OSPFV3_HEADER_LEN + body.len()) as u16;
    let mut buf = Vec::with_capacity(usize::from(total_len));
    buf.push(OSPFV3_VERSION);
    buf.push(ptype);
    buf.extend_from_slice(&total_len.to_be_bytes());
    buf.extend_from_slice(&pkt.router_id.octets());
    buf.extend_from_slice(&pkt.area_id.octets());
    buf.extend_from_slice(&0u16.to_be_bytes()); // checksum (IPv6 UDP/raw transport checksum)
    buf.push(pkt.instance_id);
    buf.push(0);
    buf.extend_from_slice(&body);
    buf
}

pub fn decode_ospfv3_packet(buf: &[u8]) -> Result<OspfV3Packet, OspfCodecError> {
    if buf.len() < OSPFV3_HEADER_LEN {
        return Err(OspfCodecError::TooShort(buf.len()));
    }
    if buf[0] != OSPFV3_VERSION {
        return Err(OspfCodecError::UnsupportedVersion(buf[0]));
    }
    let ptype = buf[1];
    let total_len = u16::from_be_bytes([buf[2], buf[3]]);
    let total_usize = usize::from(total_len);
    if total_usize < OSPFV3_HEADER_LEN || total_usize > buf.len() {
        return Err(OspfCodecError::InvalidLength(total_len));
    }
    let router_id = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
    let area_id = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    let instance_id = buf[14];
    let body = &buf[OSPFV3_HEADER_LEN..total_usize];

    let payload = match ptype {
        OSPF_TYPE_HELLO => {
            if body.len() < 20 || !(body.len() - 20).is_multiple_of(4) {
                return Err(OspfCodecError::Malformed("invalid OSPFv3 Hello".into()));
            }
            let mut neighbors = Vec::new();
            for c in body[20..].as_chunks::<4>().0 {
                neighbors.push(Ipv4Addr::new(c[0], c[1], c[2], c[3]));
            }
            OspfV3Payload::Hello(OspfV3Hello {
                interface_id: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                priority: body[4],
                options: u32::from_be_bytes([0, body[5], body[6], body[7]]),
                hello_interval: u16::from_be_bytes([body[8], body[9]]),
                dead_interval: u16::from_be_bytes([body[10], body[11]]),
                dr: Ipv4Addr::new(body[12], body[13], body[14], body[15]),
                bdr: Ipv4Addr::new(body[16], body[17], body[18], body[19]),
                neighbors,
            })
        }
        OSPF_TYPE_LSU => {
            if body.len() < 4 {
                return Err(OspfCodecError::Malformed("short OSPFv3 LSU".into()));
            }
            let count = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
            let mut pos = 4;
            let mut lsas = Vec::with_capacity(count.min(256));
            for _ in 0..count {
                let (lsa, used) = decode_lsa3(&body[pos..])?;
                lsas.push(lsa);
                pos += used;
            }
            OspfV3Payload::LinkStateUpdate(lsas)
        }
        OSPF_TYPE_LSACK => {
            if !body.len().is_multiple_of(LSA_HEADER_LEN) {
                return Err(OspfCodecError::Malformed("invalid OSPFv3 LSAck".into()));
            }
            let mut hdrs = Vec::new();
            for chunk in body.as_chunks::<LSA_HEADER_LEN>().0 {
                hdrs.push(decode_lsa3_header(chunk)?);
            }
            OspfV3Payload::LinkStateAck(hdrs)
        }
        _ => return Err(OspfCodecError::UnsupportedType(ptype)),
    };

    Ok(OspfV3Packet {
        router_id,
        area_id,
        instance_id,
        payload,
    })
}

/// OSPFv3 Link State Database (RFC 5340).
#[derive(Debug, Default)]
pub struct LsdbV3 {
    pub lsas: HashMap<Lsa3Key, Lsa3>,
}

impl LsdbV3 {
    pub fn install(&mut self, lsa: Lsa3) -> bool {
        let key = lsa.header.key();
        if lsa.header.age >= LSA_MAX_AGE {
            // OSPF3-1: Only flush on MaxAge if seq_num >= existing seq_num
            if let Some(cur) = self.lsas.get(&key)
                && lsa_seq_cmp(lsa.header.seq_num, cur.header.seq_num) == Ordering::Less
            {
                return false;
            }
            return self.lsas.remove(&key).is_some();
        }
        if let Some(cur) = self.lsas.get(&key)
            && lsa_seq_cmp(lsa.header.seq_num, cur.header.seq_num) != Ordering::Greater
        {
            return false;
        }
        self.lsas.insert(key, lsa);
        true
    }
}

#[derive(Debug, Clone)]
pub struct ComputedV3Route {
    pub prefix: Ipv6Net,
    pub cost: u32,
    pub metric2: Option<u32>,
    pub route_type: u32, // 1=Intra, 3=E1, 4=E2
    pub nexthops: Vec<Nexthop>,
}

#[derive(Clone, Eq, PartialEq)]
struct State3 {
    cost: u32,
    router: Ipv4Addr,
}

impl Ord for State3 {
    fn cmp(&self, other: &Self) -> Ordering {
        other.cost.cmp(&self.cost).then_with(|| self.router.cmp(&other.router))
    }
}

impl PartialOrd for State3 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Computes RFC 5340 OSPFv3 IPv6 ECMP routes (Intra-Area-Prefix-LSA + AS-External-LSA).
pub fn compute_ospfv3_spf(
    root: Ipv4Addr,
    lsdb: &LsdbV3,
    direct_hops: &HashMap<Ipv4Addr, (Ipv6Addr, Option<String>)>,
) -> Vec<ComputedV3Route> {
    let mut dist: HashMap<Ipv4Addr, u32> = HashMap::new();
    let mut first_hops: HashMap<Ipv4Addr, Vec<Nexthop>> = HashMap::new();
    let mut heap = BinaryHeap::new();

    dist.insert(root, 0);
    heap.push(State3 {
        cost: 0,
        router: root,
    });

    while let Some(State3 { cost, router }) = heap.pop() {
        if dist.get(&router).is_some_and(|&d| cost > d) {
            continue;
        }
        for lsa in lsdb.lsas.values() {
            if lsa.header.lsa_type != LSA3_ROUTER || lsa.header.advertising_router != router {
                continue;
            }
            if let Lsa3Body::Router { links, .. } = &lsa.body {
                for l in links {
                    if l.link_type != LINK3_TYPE_P2P {
                        continue;
                    }
                    let next_r = l.neighbor_router_id;
                    // OSPF3-1 / RFC 5340 §3.8.1: Verify bidirectional reverse link before traversing
                    let has_reverse = lsdb.lsas.values().any(|rev_lsa| {
                        rev_lsa.header.lsa_type == LSA3_ROUTER
                            && rev_lsa.header.advertising_router == next_r
                            && matches!(
                                &rev_lsa.body,
                                Lsa3Body::Router { links: rlinks, .. }
                                    if rlinks.iter().any(|rl| rl.link_type == LINK3_TYPE_P2P && rl.neighbor_router_id == router)
                            )
                    });
                    if !has_reverse {
                        continue;
                    }
                    let next_cost = cost.saturating_add(u32::from(l.metric));
                    let cand_nhs: Vec<Nexthop> = if router == root {
                        match direct_hops.get(&next_r) {
                            Some((gw, iface)) => vec![Nexthop {
                                gateway: Some(IpAddr::V6(*gw)),
                                interface: iface.clone(),
                                weight: 1,
                                onlink: false,
                            }],
                            None => Vec::new(),
                        }
                    } else {
                        first_hops.get(&router).cloned().unwrap_or_default()
                    };
                    if cand_nhs.is_empty() {
                        continue;
                    }
                    match dist.get(&next_r).copied() {
                        None => {
                            dist.insert(next_r, next_cost);
                            first_hops.insert(next_r, cand_nhs);
                            heap.push(State3 {
                                cost: next_cost,
                                router: next_r,
                            });
                        }
                        Some(old) if next_cost < old => {
                            dist.insert(next_r, next_cost);
                            first_hops.insert(next_r, cand_nhs);
                            heap.push(State3 {
                                cost: next_cost,
                                router: next_r,
                            });
                        }
                        Some(old) if next_cost == old => {
                            let entry = first_hops.entry(next_r).or_default();
                            for nh in cand_nhs {
                                if !entry.contains(&nh) {
                                    entry.push(nh);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let mut routes: HashMap<Ipv6Net, ComputedV3Route> = HashMap::new();

    // 1. Intra-Area-Prefix-LSAs (0x2009)
    for lsa in lsdb.lsas.values() {
        if let Lsa3Body::IntraAreaPrefix {
            ref_ls_type,
            ref_adv_router,
            prefixes,
            ..
        } = &lsa.body
        {
            if *ref_ls_type != LSA3_ROUTER || *ref_adv_router == root {
                continue;
            }
            let (Some(&r_cost), Some(nhs)) =
                (dist.get(ref_adv_router), first_hops.get(ref_adv_router))
            else {
                continue;
            };
            for p in prefixes {
                let total = r_cost.saturating_add(u32::from(p.metric));
                insert_v3_route(
                    &mut routes,
                    ComputedV3Route {
                        prefix: p.prefix,
                        cost: total,
                        metric2: None,
                        route_type: 1,
                        nexthops: nhs.clone(),
                    },
                );
            }
        }
    }

    // 2. AS-External-LSAs (0x4005)
    for lsa in lsdb.lsas.values() {
        if let Lsa3Body::AsExternal {
            e_bit,
            metric,
            prefix,
            ..
        } = &lsa.body
        {
            let adv = lsa.header.advertising_router;
            if adv == root {
                continue;
            }
            let (Some(&asbr_cost), Some(nhs)) = (dist.get(&adv), first_hops.get(&adv)) else {
                continue;
            };
            let cand = if *e_bit {
                ComputedV3Route {
                    prefix: *prefix,
                    cost: asbr_cost,
                    metric2: Some(*metric),
                    route_type: 4, // E2
                    nexthops: nhs.clone(),
                }
            } else {
                ComputedV3Route {
                    prefix: *prefix,
                    cost: asbr_cost.saturating_add(*metric),
                    metric2: None,
                    route_type: 3, // E1
                    nexthops: nhs.clone(),
                }
            };
            insert_v3_route(&mut routes, cand);
        }
    }

    routes.into_values().collect()
}

fn insert_v3_route(map: &mut HashMap<Ipv6Net, ComputedV3Route>, cand: ComputedV3Route) {
    match map.get_mut(&cand.prefix) {
        None => {
            map.insert(cand.prefix, cand);
        }
        Some(cur) => {
            let ord = cand
                .route_type
                .cmp(&cur.route_type)
                .then_with(|| cand.metric2.unwrap_or(0).cmp(&cur.metric2.unwrap_or(0)))
                .then_with(|| cand.cost.cmp(&cur.cost));
            if ord == Ordering::Less {
                *cur = cand;
            } else if ord == Ordering::Equal {
                for nh in cand.nexthops {
                    if !cur.nexthops.contains(&nh) {
                        cur.nexthops.push(nh);
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct OspfV3StubConfig {
    pub prefix: Ipv6Net,
    pub cost: u16,
}

#[derive(Debug, Clone)]
pub struct OspfV3PeerConfig {
    pub peer_router_id: Ipv4Addr,
    pub peer_endpoint: SocketAddr,
    pub gateway: Ipv6Addr,
    pub interface: Option<String>,
    pub cost: u16,
}

#[derive(Clone)]
pub struct OspfV3Config {
    pub name: String,
    pub table: String,
    pub area_id: Ipv4Addr,
    pub bind_addr: SocketAddr,
    pub hello_interval_secs: u16,
    pub dead_interval_secs: u16,
    pub preference: u16,
    pub stubs: Vec<OspfV3StubConfig>,
    pub peers: Vec<OspfV3PeerConfig>,
    pub in_filter: Arc<dyn RouteFilter>,
    pub export_filter: Option<Arc<dyn RouteFilter>>,
}

pub struct OspfV3Protocol {
    cfg: OspfV3Config,
}

impl OspfV3Protocol {
    pub fn new(cfg: OspfV3Config) -> Self {
        Self { cfg }
    }

    fn build_self_lsas(
        &self,
        router_id: Ipv4Addr,
        seq_num: u32,
        full_peers: &HashSet<Ipv4Addr>,
    ) -> Vec<Lsa3> {
        let mut links = Vec::new();
        for (idx, p) in self.cfg.peers.iter().enumerate() {
            if full_peers.contains(&p.peer_router_id) {
                links.push(Router3Link {
                    link_type: LINK3_TYPE_P2P,
                    metric: p.cost,
                    interface_id: (idx as u32) + 1,
                    neighbor_interface_id: 1,
                    neighbor_router_id: p.peer_router_id,
                });
            }
        }
        let flags = if self.cfg.export_filter.is_some() {
            0x02 // E-bit (ASBR)
        } else {
            0
        };
        let router_lsa = Lsa3 {
            header: Lsa3Header {
                age: 0,
                lsa_type: LSA3_ROUTER,
                link_state_id: 0,
                advertising_router: router_id,
                seq_num,
                checksum: 0,
                length: 0,
            },
            body: Lsa3Body::Router {
                flags,
                options: 0x00_0013, // V6 + E + R bits
                links,
            },
        }
        .with_checksum();

        let mut out = vec![router_lsa];
        if !self.cfg.stubs.is_empty() {
            let prefix_lsa = Lsa3 {
                header: Lsa3Header {
                    age: 0,
                    lsa_type: LSA3_INTRA_AREA_PREFIX,
                    link_state_id: 1,
                    advertising_router: router_id,
                    seq_num,
                    checksum: 0,
                    length: 0,
                },
                body: Lsa3Body::IntraAreaPrefix {
                    ref_ls_type: LSA3_ROUTER,
                    ref_ls_id: 0,
                    ref_adv_router: router_id,
                    prefixes: self
                        .cfg
                        .stubs
                        .iter()
                        .map(|s| OspfV3Prefix {
                            prefix: s.prefix,
                            options: 0,
                            metric: s.cost,
                        })
                        .collect(),
                },
            }
            .with_checksum();
            out.push(prefix_lsa);
        }
        out
    }

    async fn sync_spf(
        &self,
        ctx: &ProtocolContext,
        lsdb: &LsdbV3,
        direct_hops: &HashMap<Ipv4Addr, (Ipv6Addr, Option<String>)>,
    ) -> anyhow::Result<usize> {
        let computed = compute_ospfv3_spf(ctx.router_id, lsdb, direct_hops);
        ctx.channel.begin_refresh().await?;
        let mut count = 0usize;
        for r in computed {
            let mut attrs = RouteAttrs::new(
                self.cfg.preference,
                RouteSource::Ospf,
                RouteDest::Unicast(r.nexthops),
            );
            attrs.igp_metric = Some(r.cost);
            attrs
                .ext_attrs
                .insert(ExtAttrKey::OspfRouteType, ExtAttrValue::U32(r.route_type));
            attrs
                .ext_attrs
                .insert(ExtAttrKey::OspfMetric1, ExtAttrValue::U32(r.cost));
            if let Some(m2) = r.metric2 {
                attrs
                    .ext_attrs
                    .insert(ExtAttrKey::OspfMetric2, ExtAttrValue::U32(m2));
            }
            let entry = RouteEntry::new(
                NetAddr::V6(r.prefix),
                RouteSourceId::new(self.cfg.name.clone(), 0),
                ctx.interner.intern(attrs),
            );
            ctx.channel.update(entry).await?;
            count += 1;
        }
        ctx.channel.end_refresh().await?;
        Ok(count)
    }
}

/// P0-13: Chunks OSPFv3 LSAs into <= 1200-byte UDP LSU packets so large LSDBs never exceed MTU/UDP limits.
async fn send_chunked_v3_lsus(
    socket: &UdpSocket,
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    lsas: &[Lsa3],
    targets: &[SocketAddr],
) {
    if lsas.is_empty() || targets.is_empty() {
        return;
    }
    const MAX_CHUNK_BYTES: usize = 1200;
    let mut batch: Vec<Lsa3> = Vec::new();
    let mut batch_est_bytes: usize = 20;

    let flush = |chunk: &[Lsa3]| -> Vec<u8> {
        encode_ospfv3_packet(&OspfV3Packet {
            router_id,
            area_id,
            instance_id: 0,
            payload: OspfV3Payload::LinkStateUpdate(chunk.to_vec()),
        })
    };

    for lsa in lsas {
        let est = usize::from(lsa.header.length).max(64);
        if !batch.is_empty() && batch_est_bytes + est > MAX_CHUNK_BYTES {
            let pkt = flush(&batch);
            for ep in targets {
                let _ = socket.send_to(&pkt, ep).await;
            }
            batch.clear();
            batch_est_bytes = 20;
        }
        batch.push(lsa.clone());
        batch_est_bytes += est;
    }
    if !batch.is_empty() {
        let pkt = flush(&batch);
        for ep in targets {
            let _ = socket.send_to(&pkt, ep).await;
        }
    }
}

#[async_trait]
impl Protocol for OspfV3Protocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Ospf
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        let mut cfg = ChannelConfig::new(self.cfg.name.clone());
        cfg.in_filter = Arc::clone(&self.cfg.in_filter);
        if let Some(ref ef) = self.cfg.export_filter {
            cfg.out_filter = Arc::clone(ef);
            cfg.export_enabled = true;
        } else {
            cfg.export_enabled = false;
        }
        cfg
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let socket = UdpSocket::bind(self.cfg.bind_addr).await?;
        info!(
            protocol = %self.cfg.name,
            bind = %socket.local_addr()?,
            area = %self.cfg.area_id,
            "OSPFv3 (RFC 5340 IPv6) engine started"
        );

        let mut direct_hops: HashMap<Ipv4Addr, (Ipv6Addr, Option<String>)> = self
            .cfg
            .peers
            .iter()
            .map(|p| (p.peer_router_id, (p.gateway, p.interface.clone())))
            .collect();
        let mut peer_eps: HashMap<Ipv4Addr, SocketAddr> = self
            .cfg
            .peers
            .iter()
            .map(|p| (p.peer_router_id, p.peer_endpoint))
            .collect();

        let mut lsdb = LsdbV3::default();
        let mut seen_peers: HashMap<Ipv4Addr, Instant> = HashMap::new();
        let mut full_peers: HashSet<Ipv4Addr> = HashSet::new();
        let mut seq_num = LSA_INITIAL_SEQ;
        let mut ext_seq_num = LSA_INITIAL_SEQ;
        let mut ext_lsids: HashMap<Ipv6Net, u32> = HashMap::new();
        let mut active_ext_lsas: HashMap<u32, Lsa3> = HashMap::new();
        let mut next_ext_lsid: u32 = 1;
        let mut installed_routes = 0usize;

        for lsa in self.build_self_lsas(ctx.router_id, seq_num, &full_peers) {
            lsdb.install(lsa);
        }

        let hello_dur = Duration::from_secs(u64::from(self.cfg.hello_interval_secs.max(1)));
        let dead_dur = Duration::from_secs(u64::from(self.cfg.dead_interval_secs.max(3)));
        let mut hello_tick = tokio::time::interval(hello_dur);
        // P0-13: Use full 65535B UDP receive buffer so large LSUs never silently truncate
        let mut rx_buf = vec![0u8; 65535];

        loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => break,
                _ = hello_tick.tick() => {
                    let now = Instant::now();
                    let expired: Vec<Ipv4Addr> = seen_peers
                        .iter()
                        .filter_map(|(&rid, &t)| if now.duration_since(t) > dead_dur { Some(rid) } else { None })
                        .collect();
                    if !expired.is_empty() {
                        for rid in expired {
                            seen_peers.remove(&rid);
                            full_peers.remove(&rid);
                        }
                        seq_num = lsa_next_seq(seq_num);
                        let updated_self = self.build_self_lsas(ctx.router_id, seq_num, &full_peers);
                        for lsa in &updated_self {
                            lsdb.install(lsa.clone());
                        }
                        // OSPF3-2: Flood updated Router-LSA to all remaining Full peers on neighbor timeout!
                        let targets: Vec<SocketAddr> = full_peers
                            .iter()
                            .filter_map(|rid| peer_eps.get(rid).copied())
                            .collect();
                        send_chunked_v3_lsus(
                            &socket,
                            ctx.router_id,
                            self.cfg.area_id,
                            &updated_self,
                            &targets,
                        )
                        .await;
                        if let Ok(n) = self.sync_spf(&ctx, &lsdb, &direct_hops).await {
                            installed_routes = n;
                        }
                    }

                    let hello = encode_ospfv3_packet(&OspfV3Packet {
                        router_id: ctx.router_id,
                        area_id: self.cfg.area_id,
                        instance_id: 0,
                        payload: OspfV3Payload::Hello(OspfV3Hello {
                            interface_id: 1,
                            priority: 1,
                            options: 0x00_0013,
                            hello_interval: self.cfg.hello_interval_secs,
                            dead_interval: self.cfg.dead_interval_secs,
                            dr: Ipv4Addr::UNSPECIFIED,
                            bdr: Ipv4Addr::UNSPECIFIED,
                            neighbors: seen_peers.keys().copied().collect(),
                        }),
                    });
                    for ep in peer_eps.values() {
                        let _ = socket.send_to(&hello, ep).await;
                    }
                }
                ev = ctx.channel.recv_event(), if self.cfg.export_filter.is_some() => {
                    let Some(ev) = ev else { break; };
                    if let RouteEvent::RouteChanged { prefix: NetAddr::V6(v6net), new, .. } = ev {
                        let mut changed_lsa = None;
                        match new {
                            Some(route) if route.source.proto_name != self.cfg.name => {
                                let lsid = *ext_lsids.entry(v6net).or_insert_with(|| {
                                    let id = next_ext_lsid;
                                    next_ext_lsid = next_ext_lsid.wrapping_add(1).max(1);
                                    id
                                });
                                ext_seq_num = lsa_next_seq(ext_seq_num);
                                const MAX_OSPF_METRIC: u32 = 0x00FF_FFFE;
                                let (e_bit, raw_metric) = if let Some(ExtAttrValue::U32(m2)) =
                                    route.attrs.ext_attrs.get(&ExtAttrKey::OspfMetric2)
                                {
                                    (true, *m2)
                                } else if let Some(ExtAttrValue::U32(m1)) =
                                    route.attrs.ext_attrs.get(&ExtAttrKey::OspfMetric1)
                                {
                                    (false, *m1)
                                } else {
                                    (true, route.attrs.igp_metric.unwrap_or(10_000))
                                };
                                let lsa = Lsa3 {
                                    header: Lsa3Header {
                                        age: 0,
                                        lsa_type: LSA3_AS_EXTERNAL,
                                        link_state_id: lsid,
                                        advertising_router: ctx.router_id,
                                        seq_num: ext_seq_num,
                                        checksum: 0,
                                        length: 0,
                                    },
                                    body: Lsa3Body::AsExternal {
                                        e_bit,
                                        metric: raw_metric.min(MAX_OSPF_METRIC),
                                        prefix: v6net,
                                        prefix_options: 0,
                                    },
                                }
                                .with_checksum();
                                lsdb.install(lsa.clone());
                                active_ext_lsas.insert(lsid, lsa.clone());
                                changed_lsa = Some(lsa);
                            }
                            None => {
                                if let Some(lsid) = ext_lsids.remove(&v6net) {
                                    active_ext_lsas.remove(&lsid);
                                    ext_seq_num = lsa_next_seq(ext_seq_num);
                                    let maxage = Lsa3 {
                                        header: Lsa3Header {
                                            age: LSA_MAX_AGE,
                                            lsa_type: LSA3_AS_EXTERNAL,
                                            link_state_id: lsid,
                                            advertising_router: ctx.router_id,
                                            seq_num: ext_seq_num,
                                            checksum: 0,
                                            length: 0,
                                        },
                                        body: Lsa3Body::AsExternal {
                                            e_bit: true,
                                            metric: 20,
                                            prefix: v6net,
                                            prefix_options: 0,
                                        },
                                    }
                                    .with_checksum();
                                    lsdb.install(maxage.clone());
                                    changed_lsa = Some(maxage);
                                }
                            }
                            _ => {}
                        }
                        if let Some(lsa) = changed_lsa {
                            let lsu = encode_ospfv3_packet(&OspfV3Packet {
                                router_id: ctx.router_id,
                                area_id: self.cfg.area_id,
                                instance_id: 0,
                                payload: OspfV3Payload::LinkStateUpdate(vec![lsa]),
                            });
                            for rid in &full_peers {
                                if let Some(ep) = peer_eps.get(rid) {
                                    let _ = socket.send_to(&lsu, ep).await;
                                }
                            }
                        }
                    }
                }
                recv = socket.recv_from(&mut rx_buf) => {
                    if let Ok((n, src)) = recv {
                        let Ok(pkt) = decode_ospfv3_packet(&rx_buf[..n]) else {
                            continue;
                        };
                        if pkt.area_id != self.cfg.area_id || pkt.router_id == ctx.router_id {
                            continue;
                        }
                        match pkt.payload {
                            OspfV3Payload::Hello(h) => {
                                // OSPF3-1: Verify Hello & Dead intervals match before accepting peer
                                if h.hello_interval != self.cfg.hello_interval_secs
                                    || h.dead_interval != self.cfg.dead_interval_secs
                                {
                                    continue;
                                }
                                let is_new_peer = seen_peers.insert(pkt.router_id, Instant::now()).is_none();
                                peer_eps.insert(pkt.router_id, src);
                                if let IpAddr::V6(v6) = src.ip() {
                                    direct_hops.entry(pkt.router_id).or_insert((v6, None));
                                }
                                let sees_me = h.neighbors.contains(&ctx.router_id);
                                if is_new_peer && !sees_me {
                                    let reply_hello = encode_ospfv3_packet(&OspfV3Packet {
                                        router_id: ctx.router_id,
                                        area_id: self.cfg.area_id,
                                        instance_id: 0,
                                        payload: OspfV3Payload::Hello(OspfV3Hello {
                                            interface_id: 1,
                                            priority: 1,
                                            options: 0x00_0013,
                                            hello_interval: self.cfg.hello_interval_secs,
                                            dead_interval: self.cfg.dead_interval_secs,
                                            dr: Ipv4Addr::UNSPECIFIED,
                                            bdr: Ipv4Addr::UNSPECIFIED,
                                            neighbors: seen_peers.keys().copied().collect(),
                                        }),
                                    });
                                    let _ = socket.send_to(&reply_hello, src).await;
                                }
                                if !sees_me && full_peers.remove(&pkt.router_id) {
                                    // P0-12: 1-WayReceived (peer restarted) -> drop peer from full_peers,
                                    // regenerate & flood Router-LSA, and immediately reply with Hello so
                                    // the restarted peer re-establishes 2-Way and gets a fresh LSDB dump!
                                    info!(protocol = %self.cfg.name, peer = %pkt.router_id, "OSPFv3 1-WayReceived (peer restart) -> resetting adjacency");
                                    seq_num = lsa_next_seq(seq_num);
                                    let updated_self = self.build_self_lsas(ctx.router_id, seq_num, &full_peers);
                                    for lsa in &updated_self {
                                        lsdb.install(lsa.clone());
                                    }
                                    let targets: Vec<SocketAddr> = full_peers
                                        .iter()
                                        .filter_map(|rid| peer_eps.get(rid).copied())
                                        .collect();
                                    send_chunked_v3_lsus(
                                        &socket,
                                        ctx.router_id,
                                        self.cfg.area_id,
                                        &updated_self,
                                        &targets,
                                    )
                                    .await;
                                    let reply_hello = encode_ospfv3_packet(&OspfV3Packet {
                                        router_id: ctx.router_id,
                                        area_id: self.cfg.area_id,
                                        instance_id: 0,
                                        payload: OspfV3Payload::Hello(OspfV3Hello {
                                            interface_id: 1,
                                            priority: 1,
                                            options: 0x00_0013,
                                            hello_interval: self.cfg.hello_interval_secs,
                                            dead_interval: self.cfg.dead_interval_secs,
                                            dr: Ipv4Addr::UNSPECIFIED,
                                            bdr: Ipv4Addr::UNSPECIFIED,
                                            neighbors: seen_peers.keys().copied().collect(),
                                        }),
                                    });
                                    let _ = socket.send_to(&reply_hello, src).await;
                                    if let Ok(n) = self.sync_spf(&ctx, &lsdb, &direct_hops).await {
                                        installed_routes = n;
                                    }
                                } else if sees_me && full_peers.insert(pkt.router_id) {
                                    info!(protocol = %self.cfg.name, peer = %pkt.router_id, "OSPFv3 neighbor reached Full");
                                    seq_num = lsa_next_seq(seq_num);
                                    for lsa in self.build_self_lsas(ctx.router_id, seq_num, &full_peers) {
                                        lsdb.install(lsa);
                                    }
                                    // P0-13: Flood chunked full LSDB snapshot to all Full neighbors
                                    let all_lsas: Vec<Lsa3> = lsdb.lsas.values().cloned().collect();
                                    let targets: Vec<SocketAddr> = full_peers
                                        .iter()
                                        .filter_map(|rid| peer_eps.get(rid).copied())
                                        .collect();
                                    send_chunked_v3_lsus(
                                        &socket,
                                        ctx.router_id,
                                        self.cfg.area_id,
                                        &all_lsas,
                                        &targets,
                                    )
                                    .await;
                                    match self.sync_spf(&ctx, &lsdb, &direct_hops).await {
                                        Ok(n) => installed_routes = n,
                                        Err(e) => warn!(protocol = %self.cfg.name, error = %e, "OSPFv3 RIB sync failed"),
                                    }
                                }
                            }
                            OspfV3Payload::LinkStateUpdate(lsas) => {
                                let mut acks = Vec::new();
                                let mut newly = Vec::new();
                                let mut self_ext_updates = Vec::new();
                                let mut reoriginate_self = false;
                                for lsa in lsas {
                                    acks.push(lsa.header);
                                    // P0-12 / REV-1 / REV-28: Handle self-originated LSAs:
                                    // - Only re-originate Router/Intra LSAs on strictly newer seqno (prevent storm).
                                    // - For AS-External LSAs from a previous run: flush with MaxAge if no longer
                                    //   originated, or re-originate at higher seqno if still originated with newer/different body!
                                    if lsa.header.advertising_router == ctx.router_id {
                                        if lsa.header.lsa_type == LSA3_AS_EXTERNAL {
                                            if lsa_seq_cmp(lsa.header.seq_num, ext_seq_num)
                                                == Ordering::Greater
                                            {
                                                ext_seq_num = lsa.header.seq_num;
                                            }
                                            if let Some(cur) =
                                                active_ext_lsas.get_mut(&lsa.header.link_state_id)
                                            {
                                                let cmp = lsa_seq_cmp(
                                                    lsa.header.seq_num,
                                                    cur.header.seq_num,
                                                );
                                                if cmp == Ordering::Greater
                                                    || (cmp == Ordering::Equal
                                                        && (lsa.header.checksum
                                                            != cur.header.checksum
                                                            || lsa.header.age >= LSA_MAX_AGE))
                                                {
                                                    ext_seq_num = lsa_next_seq(ext_seq_num);
                                                    cur.header.age = 0;
                                                    cur.header.seq_num = ext_seq_num;
                                                    *cur = cur.clone().with_checksum();
                                                    lsdb.install(cur.clone());
                                                    self_ext_updates.push(cur.clone());
                                                }
                                            } else if lsa.header.age < LSA_MAX_AGE {
                                                // No longer originated after restart -> flush with MaxAge!
                                                ext_seq_num = lsa_next_seq(ext_seq_num);
                                                let mut flush = lsa.clone();
                                                flush.header.age = LSA_MAX_AGE;
                                                flush.header.seq_num = ext_seq_num;
                                                flush = flush.with_checksum();
                                                lsdb.install(flush.clone());
                                                self_ext_updates.push(flush);
                                            }
                                        } else if lsa_seq_cmp(lsa.header.seq_num, seq_num)
                                            == Ordering::Greater
                                        {
                                            seq_num = lsa.header.seq_num;
                                            reoriginate_self = true;
                                        }
                                        continue;
                                    }
                                    if lsdb.install(lsa.clone()) {
                                        newly.push(lsa);
                                    }
                                }
                                if !acks.is_empty() {
                                    let ack_pkt = encode_ospfv3_packet(&OspfV3Packet {
                                        router_id: ctx.router_id,
                                        area_id: self.cfg.area_id,
                                        instance_id: 0,
                                        payload: OspfV3Payload::LinkStateAck(acks),
                                    });
                                    let _ = socket.send_to(&ack_pkt, src).await;
                                }
                                if !self_ext_updates.is_empty() {
                                    // REV-28: Flood self external flushes/re-originations to ALL full
                                    // peers INCLUDING the sender holding the stale pre-restart LSA!
                                    let mut targets: Vec<SocketAddr> = full_peers
                                        .iter()
                                        .filter_map(|rid| peer_eps.get(rid).copied())
                                        .collect();
                                    if !targets.contains(&src) {
                                        targets.push(src);
                                    }
                                    send_chunked_v3_lsus(
                                        &socket,
                                        ctx.router_id,
                                        self.cfg.area_id,
                                        &self_ext_updates,
                                        &targets,
                                    )
                                    .await;
                                }
                                if reoriginate_self {
                                    seq_num = lsa_next_seq(seq_num);
                                    let fresh = self.build_self_lsas(ctx.router_id, seq_num, &full_peers);
                                    for fl in &fresh {
                                        lsdb.install(fl.clone());
                                        newly.push(fl.clone());
                                    }
                                }
                                if !newly.is_empty() {
                                    let targets: Vec<SocketAddr> = full_peers
                                        .iter()
                                        .filter(|&&rid| rid != pkt.router_id || reoriginate_self)
                                        .filter_map(|rid| peer_eps.get(rid).copied())
                                        .collect();
                                    send_chunked_v3_lsus(
                                        &socket,
                                        ctx.router_id,
                                        self.cfg.area_id,
                                        &newly,
                                        &targets,
                                    )
                                    .await;
                                    match self.sync_spf(&ctx, &lsdb, &direct_hops).await {
                                        Ok(n) => {
                                            installed_routes = n;
                                            debug!(protocol = %self.cfg.name, routes = n, "OSPFv3 SPF recomputed");
                                        }
                                        Err(e) => warn!(protocol = %self.cfg.name, error = %e, "OSPFv3 RIB sync failed"),
                                    }
                                }
                            }
                            OspfV3Payload::LinkStateAck(_) => {}
                        }
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let _ = reply.send(ProtoStatus {
                                name: self.cfg.name.clone(),
                                class: ProtoClass::Ospf,
                                table: self.cfg.table.clone(),
                                state: ProtoState::Up,
                                info: format!(
                                    "v3 area {} (full:{}, lsas:{}, routes:{})",
                                    self.cfg.area_id,
                                    full_peers.len(),
                                    lsdb.lsas.len(),
                                    installed_routes
                                ),
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => {
                            let res = self
                                .sync_spf(&ctx, &lsdb, &direct_hops)
                                .await
                                .map(|n| { installed_routes = n; })
                                .map_err(|e| e.to_string());
                            let _ = reply.send(res);
                        }
                        Some(ProtoCmd::Shutdown) | None => break,
                    }
                }
            }
        }

        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::IrisDaemon;
    use iris_filter::AcceptAllFilter;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::AddrFamily;
    use std::net::UdpSocket as StdUdp;
    use std::str::FromStr;

    #[test]
    fn ospfv3_codec_roundtrip_for_all_lsa_types() {
        let lsas = vec![
            Lsa3 {
                header: Lsa3Header {
                    age: 0,
                    lsa_type: LSA3_ROUTER,
                    link_state_id: 0,
                    advertising_router: Ipv4Addr::new(10, 0, 0, 1),
                    seq_num: LSA_INITIAL_SEQ,
                    checksum: 0,
                    length: 0,
                },
                body: Lsa3Body::Router {
                    flags: 0x02,
                    options: 0x00_0013,
                    links: vec![Router3Link {
                        link_type: LINK3_TYPE_P2P,
                        metric: 10,
                        interface_id: 1,
                        neighbor_interface_id: 2,
                        neighbor_router_id: Ipv4Addr::new(10, 0, 0, 2),
                    }],
                },
            }
            .with_checksum(),
            Lsa3 {
                header: Lsa3Header {
                    age: 0,
                    lsa_type: LSA3_INTRA_AREA_PREFIX,
                    link_state_id: 1,
                    advertising_router: Ipv4Addr::new(10, 0, 0, 1),
                    seq_num: LSA_INITIAL_SEQ,
                    checksum: 0,
                    length: 0,
                },
                body: Lsa3Body::IntraAreaPrefix {
                    ref_ls_type: LSA3_ROUTER,
                    ref_ls_id: 0,
                    ref_adv_router: Ipv4Addr::new(10, 0, 0, 1),
                    prefixes: vec![
                        OspfV3Prefix {
                            prefix: Ipv6Net::from_str("2001:db8:1::/48").unwrap(),
                            options: 0,
                            metric: 5,
                        },
                        OspfV3Prefix {
                            prefix: Ipv6Net::from_str("2001:db8:2::1/128").unwrap(),
                            options: 0,
                            metric: 1,
                        },
                    ],
                },
            }
            .with_checksum(),
            Lsa3 {
                header: Lsa3Header {
                    age: 0,
                    lsa_type: LSA3_AS_EXTERNAL,
                    link_state_id: 2,
                    advertising_router: Ipv4Addr::new(10, 0, 0, 1),
                    seq_num: LSA_INITIAL_SEQ,
                    checksum: 0,
                    length: 0,
                },
                body: Lsa3Body::AsExternal {
                    e_bit: true,
                    metric: 20,
                    prefix: Ipv6Net::from_str("2001:db8:dead::/48").unwrap(),
                    prefix_options: 0,
                },
            }
            .with_checksum(),
        ];
        let pkt = OspfV3Packet {
            router_id: Ipv4Addr::new(10, 0, 0, 1),
            area_id: Ipv4Addr::UNSPECIFIED,
            instance_id: 0,
            payload: OspfV3Payload::LinkStateUpdate(lsas),
        };
        let raw = encode_ospfv3_packet(&pkt);
        let decoded = decode_ospfv3_packet(&raw).unwrap();
        assert_eq!(decoded, pkt);
    }

    #[tokio::test]
    async fn two_ospfv3_routers_exchange_ipv6_intra_and_external_routes() {
        let ep1 = StdUdp::bind("[::1]:0").unwrap().local_addr().unwrap();
        let ep2 = StdUdp::bind("[::1]:0").unwrap().local_addr().unwrap();
        let r1 = Ipv4Addr::new(10, 0, 0, 1);
        let r2 = Ipv4Addr::new(10, 0, 0, 2);

        let d1 = IrisDaemon::new(r1, Arc::new(MemoryKernelBackend::new()));
        let d2 = IrisDaemon::new(r2, Arc::new(MemoryKernelBackend::new()));
        let t1 = d1.create_table("master6", AddrFamily::Ipv6).await.unwrap();
        let t2 = d2.create_table("master6", AddrFamily::Ipv6).await.unwrap();

        // Static IPv6 route on Router 2 redistributed into OSPFv3 as Type-5 AS-External
        let ch2 = t2
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("static6")
            })
            .await
            .unwrap();
        let ext6 = NetAddr::from_str("2001:db8:cafe::/48").unwrap();
        ch2.update(RouteEntry::new(
            ext6,
            RouteSourceId::new("static6", 0),
            Arc::new(RouteAttrs::new(
                200,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        ))
        .await
        .unwrap();

        let o1 = OspfV3Protocol::new(OspfV3Config {
            name: "ospf6_1".into(),
            table: "master6".into(),
            area_id: Ipv4Addr::UNSPECIFIED,
            bind_addr: ep1,
            hello_interval_secs: 1,
            dead_interval_secs: 5,
            preference: 150,
            stubs: vec![OspfV3StubConfig {
                prefix: Ipv6Net::from_str("2001:db8:1::/48").unwrap(),
                cost: 1,
            }],
            peers: vec![OspfV3PeerConfig {
                peer_router_id: r2,
                peer_endpoint: ep2,
                gateway: "fe80::2".parse().unwrap(),
                interface: Some("eth0".into()),
                cost: 10,
            }],
            in_filter: Arc::new(AcceptAllFilter),
            export_filter: None,
        });
        let o2 = OspfV3Protocol::new(OspfV3Config {
            name: "ospf6_2".into(),
            table: "master6".into(),
            area_id: Ipv4Addr::UNSPECIFIED,
            bind_addr: ep2,
            hello_interval_secs: 1,
            dead_interval_secs: 5,
            preference: 150,
            stubs: vec![OspfV3StubConfig {
                prefix: Ipv6Net::from_str("2001:db8:2::/48").unwrap(),
                cost: 5,
            }],
            peers: vec![OspfV3PeerConfig {
                peer_router_id: r1,
                peer_endpoint: ep1,
                gateway: "fe80::1".parse().unwrap(),
                interface: Some("eth0".into()),
                cost: 10,
            }],
            in_filter: Arc::new(AcceptAllFilter),
            export_filter: Some(Arc::new(AcceptAllFilter)),
        });

        d1.spawn_protocol(Box::new(o1)).await.unwrap();
        d2.spawn_protocol(Box::new(o2)).await.unwrap();

        tokio::time::sleep(Duration::from_millis(1200)).await;

        let stub2 = NetAddr::from_str("2001:db8:2::/48").unwrap();
        let r1_stub = t1.query_routes(Some(stub2)).await.unwrap();
        assert_eq!(r1_stub.len(), 1);
        assert_eq!(r1_stub[0].routes[0].attrs.source, RouteSource::Ospf);
        assert_eq!(r1_stub[0].routes[0].attrs.igp_metric, Some(15));

        let r1_ext = t1.query_routes(Some(ext6)).await.unwrap();
        assert_eq!(r1_ext.len(), 1);
        assert_eq!(r1_ext[0].routes[0].attrs.source, RouteSource::Ospf);

        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn rev28_ospfv3_restart_flushes_stale_external_and_reoriginates_active_external() {
        let ep1 = StdUdp::bind("[::1]:0").unwrap().local_addr().unwrap();
        let peer_sock = UdpSocket::bind("[::1]:0").await.unwrap();
        let ep2 = peer_sock.local_addr().unwrap();
        let r1 = Ipv4Addr::new(10, 0, 0, 1);
        let r2 = Ipv4Addr::new(10, 0, 0, 2);

        let d1 = IrisDaemon::new(r1, Arc::new(MemoryKernelBackend::new()));
        let t1 = d1.create_table("master6", AddrFamily::Ipv6).await.unwrap();
        let ch1 = t1
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("static6")
            })
            .await
            .unwrap();
        // R1 after restart still originates 2001:db8:active::/48 with NEW metric 42 (lsid = 1)
        let active_pfx = Ipv6Net::from_str("2001:db8:a::/48").unwrap();
        let mut active_attrs = RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole);
        active_attrs.ext_attrs.insert(
            ExtAttrKey::OspfMetric2,
            ExtAttrValue::U32(42),
        );
        ch1.update(RouteEntry::new(
            NetAddr::V6(active_pfx),
            RouteSourceId::new("static6", 0),
            Arc::new(active_attrs),
        ))
        .await
        .unwrap();

        let o1 = OspfV3Protocol::new(OspfV3Config {
            name: "ospf6_rev28".into(),
            table: "master6".into(),
            area_id: Ipv4Addr::UNSPECIFIED,
            bind_addr: ep1,
            hello_interval_secs: 1,
            dead_interval_secs: 5,
            preference: 150,
            stubs: Vec::new(),
            peers: vec![OspfV3PeerConfig {
                peer_router_id: r2,
                peer_endpoint: ep2,
                gateway: "fe80::2".parse().unwrap(),
                interface: Some("eth0".into()),
                cost: 10,
            }],
            in_filter: Arc::new(AcceptAllFilter),
            export_filter: Some(Arc::new(AcceptAllFilter)),
        });
        d1.spawn_protocol(Box::new(o1)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Establish Full adjacency from simulated peer R2
        let hello = encode_ospfv3_packet(&OspfV3Packet {
            router_id: r2,
            area_id: Ipv4Addr::UNSPECIFIED,
            instance_id: 0,
            payload: OspfV3Payload::Hello(OspfV3Hello {
                interface_id: 1,
                priority: 1,
                options: 0x00_0013,
                hello_interval: 1,
                dead_interval: 5,
                dr: Ipv4Addr::UNSPECIFIED,
                bdr: Ipv4Addr::UNSPECIFIED,
                neighbors: vec![r1],
            }),
        });
        peer_sock.send_to(&hello, ep1).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        // R2 floods TWO pre-restart self-originated Type-5 LSAs from R1 with high seqno:
        // 1) lsid=1 (still originated by R1, but R2 holds old metric 999 at higher seqno 0x8000_0010)
        // 2) lsid=2 (no longer originated by R1 after restart -> must be flushed with MaxAge!)
        let stale_active = Lsa3 {
            header: Lsa3Header {
                age: 20,
                lsa_type: LSA3_AS_EXTERNAL,
                link_state_id: 1,
                advertising_router: r1,
                seq_num: 0x8000_0010,
                checksum: 0,
                length: 0,
            },
            body: Lsa3Body::AsExternal {
                e_bit: true,
                metric: 999,
                prefix: active_pfx,
                prefix_options: 0,
            },
        }
        .with_checksum();
        let stale_gone = Lsa3 {
            header: Lsa3Header {
                age: 20,
                lsa_type: LSA3_AS_EXTERNAL,
                link_state_id: 2,
                advertising_router: r1,
                seq_num: 0x8000_0011,
                checksum: 0,
                length: 0,
            },
            body: Lsa3Body::AsExternal {
                e_bit: true,
                metric: 100,
                prefix: Ipv6Net::from_str("2001:db8:dead::/48").unwrap(),
                prefix_options: 0,
            },
        }
        .with_checksum();
        let lsu = encode_ospfv3_packet(&OspfV3Packet {
            router_id: r2,
            area_id: Ipv4Addr::UNSPECIFIED,
            instance_id: 0,
            payload: OspfV3Payload::LinkStateUpdate(vec![stale_active, stale_gone]),
        });
        peer_sock.send_to(&lsu, ep1).await.unwrap();

        let mut saw_reoriginated_active = false;
        let mut saw_flushed_gone = false;
        let mut buf = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline
            && !(saw_reoriginated_active && saw_flushed_gone)
        {
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(200), peer_sock.recv_from(&mut buf))
                    .await
                && let Ok(pkt) = decode_ospfv3_packet(&buf[..n])
                && let OspfV3Payload::LinkStateUpdate(lsas) = pkt.payload
            {
                for lsa in lsas {
                    if lsa.header.lsa_type == LSA3_AS_EXTERNAL
                        && lsa.header.advertising_router == r1
                    {
                        if lsa.header.link_state_id == 1
                            && lsa.header.seq_num > 0x8000_0010
                            && matches!(lsa.body, Lsa3Body::AsExternal { metric: 42, .. })
                        {
                            saw_reoriginated_active = true;
                        }
                        if lsa.header.link_state_id == 2
                            && lsa.header.age >= LSA_MAX_AGE
                            && lsa.header.seq_num > 0x8000_0011
                        {
                            saw_flushed_gone = true;
                        }
                    }
                }
            }
        }
        assert!(
            saw_reoriginated_active,
            "REV-28: active OSPFv3 external LSA must be re-originated at higher seqno with new metric 42"
        );
        assert!(
            saw_flushed_gone,
            "REV-28: discontinued OSPFv3 external LSA must be flushed with MaxAge back to sender"
        );
        d1.shutdown().await;
    }
}
