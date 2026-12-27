//! RFC 8966 Babel binary packet & TLV encoder/decoder.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use iris_types::NetAddr;
use thiserror::Error;

pub const BABEL_MAGIC: u8 = 42;
pub const BABEL_VERSION: u8 = 2;
pub const BABEL_DEFAULT_PORT: u16 = 6696;
pub const BABEL_INFINITY: u16 = 0xFFFF;
/// Safe Babel UDP payload size fitting comfortably below IPv6 1280-byte minimum MTU.
pub const BABEL_SAFE_MTU: usize = 1200;

pub const TLV_PAD1: u8 = 0;
pub const TLV_PADN: u8 = 1;
pub const TLV_HELLO: u8 = 4;
pub const TLV_IHU: u8 = 5;
pub const TLV_ROUTER_ID: u8 = 6;
pub const TLV_NEXT_HOP: u8 = 7;
pub const TLV_UPDATE: u8 = 8;
pub const TLV_ROUTE_REQUEST: u8 = 9;
pub const TLV_SEQNO_REQUEST: u8 = 10;

pub const AE_WILDCARD: u8 = 0;
pub const AE_IPV4: u8 = 1;
pub const AE_IPV6: u8 = 2;
/// RFC 8966 §4.1.5: Link-local IPv6 (`fe80::/64` + 8-byte interface identifier).
pub const AE_IPV6_LL: u8 = 3;
/// RFC 9229: an IPv4 prefix whose next hop is an IPv6 address.
pub const AE_IPV4_VIA_IPV6: u8 = 4;

/// RFC 9079: the sub-TLV with the source prefix of a source-specific route. It is a mandatory
/// one, so that others ignore the TLV around it.
const SUBTLV_SOURCE_PREFIX: u8 = 128;
/// RFC 9616
const SUBTLV_TIMESTAMP: u8 = 3;

/// How an address is written in a TLV: link-local ones without their constant part.
fn encode_address(address: IpAddr) -> (u8, Vec<u8>) {
    match address {
        IpAddr::V4(v4) => (AE_IPV4, v4.octets().to_vec()),
        IpAddr::V6(v6) if v6.segments()[..4] == [0xfe80, 0, 0, 0] => {
            (AE_IPV6_LL, v6.octets()[8..].to_vec())
        }
        IpAddr::V6(v6) => (AE_IPV6, v6.octets().to_vec()),
    }
}

#[derive(Debug, Error)]
pub enum BabelCodecError {
    #[error("packet too short: {0}")]
    TooShort(usize),
    #[error("invalid Babel magic/version: ({0}, {1})")]
    InvalidHeader(u8, u8),
    #[error("body length overflow: {0}")]
    InvalidBodyLen(u16),
    #[error("malformed TLV: {0}")]
    Malformed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BabelTlv {
    Hello {
        flags: u16,
        seqno: u16,
        interval_cs: u16,
        /// When it was sent (RFC 9616)
        timestamp: Option<u32>,
    },
    Ihu {
        rxcost: u16,
        interval_cs: u16,
        address: Option<IpAddr>,
        /// When the last Hello was sent and received (RFC 9616)
        timestamps: Option<(u32, u32)>,
    },
    RouterId(u64),
    NextHop(IpAddr),
    Update {
        ae: u8,
        flags: u8,
        plen: u8,
        omitted: u8,
        interval_cs: u16,
        seqno: u16,
        metric: u16,
        prefix: NetAddr,
    },
    /// RFC 8966 §4.6.9: Update TLV with `AE = 0` (`AE_WILDCARD`) and `metric = 0xFFFF`,
    /// retracting all routes previously advertised by the sending neighbor.
    WildcardRetraction {
        interval_cs: u16,
        seqno: u16,
    },
    RouteRequest {
        prefix: Option<NetAddr>,
    },
    SeqnoRequest {
        seqno: u16,
        hop_count: u8,
        router_id: u64,
        prefix: NetAddr,
    },
}

fn encode_tlv(tlv: &BabelTlv, body: &mut Vec<u8>) {
    let start = body.len();
    encode_plain_tlv(tlv, body);
    let prefix = match tlv {
        BabelTlv::Update { prefix, .. } | BabelTlv::SeqnoRequest { prefix, .. } => Some(prefix),
        BabelTlv::RouteRequest { prefix } => prefix.as_ref(),
        _ => None,
    };
    if let Some(source) = prefix.and_then(NetAddr::source) {
        let (_, bytes) = encode_prefix_bytes(NetAddr::V6(source));
        let len = 1 + bytes.len() as u8;
        body.extend([SUBTLV_SOURCE_PREFIX, len, source.prefix_len()]);
        body.extend(bytes);
        body[start + 1] += 2 + len;
    }
    let timestamps = match tlv {
        BabelTlv::Hello { timestamp, .. } => [*timestamp, None],
        BabelTlv::Ihu { timestamps, .. } => [timestamps.map(|t| t.0), timestamps.map(|t| t.1)],
        _ => [None; 2],
    };
    let timestamps: Vec<_> = timestamps.iter().flatten().collect();
    if !timestamps.is_empty() {
        let len = 4 * timestamps.len() as u8;
        body.extend([SUBTLV_TIMESTAMP, len]);
        body.extend(timestamps.iter().flat_map(|t| t.to_be_bytes()));
        body[start + 1] += 2 + len;
    }
}

fn encode_plain_tlv(tlv: &BabelTlv, body: &mut Vec<u8>) {
    match tlv {
        BabelTlv::Hello {
            flags,
            seqno,
            interval_cs,
            ..
        } => {
            body.push(TLV_HELLO);
            body.push(6);
            body.extend_from_slice(&flags.to_be_bytes());
            body.extend_from_slice(&seqno.to_be_bytes());
            body.extend_from_slice(&interval_cs.to_be_bytes());
        }
        BabelTlv::Ihu {
            rxcost,
            interval_cs,
            address,
            ..
        } => {
            let (ae, addr_bytes) = address.map_or((AE_WILDCARD, Vec::new()), encode_address);
            body.push(TLV_IHU);
            body.push((6 + addr_bytes.len()) as u8);
            body.push(ae);
            body.push(0);
            body.extend_from_slice(&rxcost.to_be_bytes());
            body.extend_from_slice(&interval_cs.to_be_bytes());
            body.extend_from_slice(&addr_bytes);
        }
        BabelTlv::RouterId(rid) => {
            body.push(TLV_ROUTER_ID);
            body.push(10);
            body.extend_from_slice(&0u16.to_be_bytes());
            body.extend_from_slice(&rid.to_be_bytes());
        }
        BabelTlv::NextHop(ip) => {
            let (ae, addr_bytes) = encode_address(*ip);
            body.extend([TLV_NEXT_HOP, 2 + addr_bytes.len() as u8, ae, 0]);
            body.extend(addr_bytes);
        }
        BabelTlv::Update {
            ae,
            flags,
            plen,
            omitted,
            interval_cs,
            seqno,
            metric,
            prefix,
        } => {
            let (own_ae, pfx_bytes) = encode_prefix_bytes(*prefix);
            let eff_ae = if own_ae == AE_IPV4 && *ae == AE_IPV4_VIA_IPV6 {
                AE_IPV4_VIA_IPV6
            } else {
                own_ae
            };
            body.push(TLV_UPDATE);
            body.push((10 + pfx_bytes.len()) as u8);
            body.push(eff_ae);
            body.push(*flags);
            body.push(*plen);
            body.push(*omitted);
            body.extend_from_slice(&interval_cs.to_be_bytes());
            body.extend_from_slice(&seqno.to_be_bytes());
            body.extend_from_slice(&metric.to_be_bytes());
            body.extend_from_slice(&pfx_bytes);
        }
        BabelTlv::WildcardRetraction { interval_cs, seqno } => {
            body.push(TLV_UPDATE);
            body.push(10);
            body.push(AE_WILDCARD);
            body.push(0);
            body.push(0);
            body.push(0);
            body.extend_from_slice(&interval_cs.to_be_bytes());
            body.extend_from_slice(&seqno.to_be_bytes());
            body.extend_from_slice(&BABEL_INFINITY.to_be_bytes());
        }
        BabelTlv::RouteRequest { prefix } => {
            body.push(TLV_ROUTE_REQUEST);
            match prefix {
                None => {
                    body.push(2);
                    body.push(AE_WILDCARD);
                    body.push(0);
                }
                Some(net) => {
                    let (ae, pfx_bytes) = encode_prefix_bytes(*net);
                    body.push((2 + pfx_bytes.len()) as u8);
                    body.push(ae);
                    body.push(net.prefix_len());
                    body.extend_from_slice(&pfx_bytes);
                }
            }
        }
        BabelTlv::SeqnoRequest {
            seqno,
            hop_count,
            router_id,
            prefix,
        } => {
            let (ae, pfx_bytes) = encode_prefix_bytes(*prefix);
            body.push(TLV_SEQNO_REQUEST);
            body.push((14 + pfx_bytes.len()) as u8);
            body.push(ae);
            body.push(prefix.prefix_len());
            body.extend_from_slice(&seqno.to_be_bytes());
            body.push(*hop_count);
            body.push(0);
            body.extend_from_slice(&router_id.to_be_bytes());
            body.extend_from_slice(&pfx_bytes);
        }
    }
}

pub(crate) fn wrap_babel_packet(body: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(4 + body.len());
    pkt.push(BABEL_MAGIC);
    pkt.push(BABEL_VERSION);
    pkt.extend_from_slice(&(body.len() as u16).to_be_bytes());
    pkt.extend_from_slice(body);
    pkt
}

pub fn encode_packet(tlvs: &[BabelTlv]) -> Vec<u8> {
    let mut body = Vec::new();
    for tlv in tlvs {
        encode_tlv(tlv, &mut body);
    }
    wrap_babel_packet(&body)
}

/// Encodes `tlvs` into one or more Babel UDP packets each at most `max_packet_bytes` long,
/// automatically repeating the active `RouterId` and `NextHop` TLVs at the start of any
/// continuation packet that begins with an `Update` TLV (RFC 8966 §4.5).
pub fn encode_packets_chunked(tlvs: &[BabelTlv], max_packet_bytes: usize) -> Vec<Vec<u8>> {
    let limit = max_packet_bytes.max(64);
    let mut packets = Vec::new();
    let mut body = Vec::new();
    let mut active_rid: Option<u64> = None;
    let mut active_nh: Option<IpAddr> = None;

    for tlv in tlvs {
        match tlv {
            BabelTlv::RouterId(rid) => active_rid = Some(*rid),
            BabelTlv::NextHop(nh) => active_nh = Some(*nh),
            _ => {}
        }

        let mut tlv_bytes = Vec::new();
        encode_tlv(tlv, &mut tlv_bytes);

        if !body.is_empty() && 4 + body.len() + tlv_bytes.len() > limit {
            packets.push(wrap_babel_packet(&body));
            body.clear();
            if matches!(tlv, BabelTlv::Update { .. }) {
                if let Some(rid) = active_rid {
                    encode_tlv(&BabelTlv::RouterId(rid), &mut body);
                }
                if let Some(nh) = active_nh {
                    encode_tlv(&BabelTlv::NextHop(nh), &mut body);
                }
            }
        }
        body.extend_from_slice(&tlv_bytes);
    }

    if !body.is_empty() {
        packets.push(wrap_babel_packet(&body));
    }
    packets
}

pub fn decode_packet(buf: &[u8]) -> Result<Vec<BabelTlv>, BabelCodecError> {
    if buf.len() < 4 {
        return Err(BabelCodecError::TooShort(buf.len()));
    }
    if buf[0] != BABEL_MAGIC || buf[1] != BABEL_VERSION {
        return Err(BabelCodecError::InvalidHeader(buf[0], buf[1]));
    }
    let body_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    if 4 + body_len > buf.len() {
        return Err(BabelCodecError::InvalidBodyLen(body_len as u16));
    }

    let body = &buf[4..4 + body_len];
    let mut tlvs = Vec::new();
    let mut pos = 0;
    // RFC 8966 §4.6.9 parser state for omitted-octet prefix compression per AE
    let mut last_v4_prefix = [0u8; 4];
    let mut last_v4_via_v6_prefix = [0u8; 4];
    let mut last_v6_prefix = [0u8; 16];

    while pos < body.len() {
        let tlv_type = body[pos];
        if tlv_type == TLV_PAD1 {
            pos += 1;
            continue;
        }
        if pos + 2 > body.len() {
            return Err(BabelCodecError::Malformed("TLV header truncated".into()));
        }
        let len = usize::from(body[pos + 1]);
        pos += 2;
        if pos + len > body.len() {
            return Err(BabelCodecError::Malformed("TLV payload truncated".into()));
        }
        let data = &body[pos..pos + len];
        pos += len;

        match tlv_type {
            TLV_PADN => {}
            TLV_HELLO if data.len() >= 6 => {
                // BABEL-3 / RFC 8966 §4.4: if any trailing sub-TLV has mandatory bit 0x80, ignore parent TLV
                if !has_plain_subtlvs(&data[6..]) {
                    continue;
                }
                tlvs.push(BabelTlv::Hello {
                    flags: u16::from_be_bytes([data[0], data[1]]),
                    seqno: u16::from_be_bytes([data[2], data[3]]),
                    interval_cs: u16::from_be_bytes([data[4], data[5]]),
                    timestamp: read_timestamps(&data[6..]).map(|[t]| t),
                });
            }
            TLV_IHU if data.len() >= 6 => {
                let ae = data[0];
                let (addr_len, address) = match ae {
                    AE_WILDCARD => (0usize, None),
                    AE_IPV4 if data.len() >= 10 => (
                        4,
                        Some(IpAddr::V4(Ipv4Addr::new(
                            data[6], data[7], data[8], data[9],
                        ))),
                    ),
                    AE_IPV6 if data.len() >= 22 => {
                        let mut o = [0u8; 16];
                        o.copy_from_slice(&data[6..22]);
                        (16, Some(IpAddr::V6(Ipv6Addr::from(o))))
                    }
                    AE_IPV6_LL if data.len() >= 14 => {
                        let mut o = [0u8; 16];
                        o[0] = 0xfe;
                        o[1] = 0x80;
                        o[8..16].copy_from_slice(&data[6..14]);
                        (8, Some(IpAddr::V6(Ipv6Addr::from(o))))
                    }
                    _ => continue,
                };
                if !has_plain_subtlvs(&data[6 + addr_len..]) {
                    continue;
                }
                tlvs.push(BabelTlv::Ihu {
                    rxcost: u16::from_be_bytes([data[2], data[3]]),
                    interval_cs: u16::from_be_bytes([data[4], data[5]]),
                    address,
                    timestamps: read_timestamps(&data[6 + addr_len..]).map(|[a, b]| (a, b)),
                });
            }
            TLV_ROUTER_ID if data.len() >= 10 => {
                let rid = u64::from_be_bytes([
                    data[2], data[3], data[4], data[5], data[6], data[7], data[8], data[9],
                ]);
                tlvs.push(BabelTlv::RouterId(rid));
            }
            TLV_NEXT_HOP if data.len() >= 2 => {
                let ae = data[0];
                if ae == AE_IPV4 && data.len() >= 6 {
                    tlvs.push(BabelTlv::NextHop(IpAddr::V4(Ipv4Addr::new(
                        data[2], data[3], data[4], data[5],
                    ))));
                } else if ae == AE_IPV6 && data.len() >= 18 {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(&data[2..18]);
                    tlvs.push(BabelTlv::NextHop(IpAddr::V6(Ipv6Addr::from(o))));
                } else if ae == AE_IPV6_LL && data.len() >= 10 {
                    let mut o = [0u8; 16];
                    o[0] = 0xfe;
                    o[1] = 0x80;
                    o[8..16].copy_from_slice(&data[2..10]);
                    tlvs.push(BabelTlv::NextHop(IpAddr::V6(Ipv6Addr::from(o))));
                }
            }
            TLV_UPDATE if data.len() >= 10 => {
                let ae = data[0];
                let flags = data[1];
                let plen = data[2];
                let omitted = data[3];
                let interval_cs = u16::from_be_bytes([data[4], data[5]]);
                let seqno = u16::from_be_bytes([data[6], data[7]]);
                let metric = u16::from_be_bytes([data[8], data[9]]);
                if ae == AE_WILDCARD && metric == BABEL_INFINITY {
                    if !has_plain_subtlvs(&data[10..]) {
                        continue;
                    }
                    tlvs.push(BabelTlv::WildcardRetraction { interval_cs, seqno });
                } else {
                    let wire_pfx_len = usize::from(plen)
                        .div_ceil(8)
                        .saturating_sub(usize::from(omitted));
                    if 10 + wire_pfx_len > data.len() {
                        continue;
                    }
                    // The state for later TLVs changes even if this one is ignored.
                    let plain = decode_update_prefix_bytes(
                        ae,
                        flags,
                        plen,
                        omitted,
                        &data[10..10 + wire_pfx_len],
                        if ae == AE_IPV4_VIA_IPV6 {
                            &mut last_v4_via_v6_prefix
                        } else {
                            &mut last_v4_prefix
                        },
                        &mut last_v6_prefix,
                    );
                    let sub = &data[10 + wire_pfx_len..];
                    let prefix = plain.and_then(|prefix| with_source(prefix, sub));
                    if let (Some(NetAddr::V6(net)), None, true) = (plain, prefix, flags & 0x40 != 0)
                    {
                        let id = u128::from(net.network()) as u64;
                        tlvs.push(BabelTlv::RouterId(id));
                    }
                    if let Some(prefix) = prefix {
                        tlvs.push(BabelTlv::Update {
                            ae,
                            flags,
                            plen,
                            omitted,
                            interval_cs,
                            seqno,
                            metric,
                            prefix,
                        });
                    }
                }
            }
            TLV_ROUTE_REQUEST if data.len() >= 2 => {
                let ae = data[0];
                let plen = data[1];
                let prefix = if ae == AE_WILDCARD {
                    if !has_plain_subtlvs(&data[2..]) {
                        continue;
                    }
                    None
                } else {
                    let wl = usize::from(plen).div_ceil(8);
                    if 2 + wl > data.len() {
                        continue;
                    }
                    let prefix = decode_prefix_bytes(ae, plen, &data[2..2 + wl]);
                    let prefix = prefix.and_then(|p| with_source(p, &data[2 + wl..]));
                    if prefix.is_none() {
                        continue;
                    }
                    prefix
                };
                tlvs.push(BabelTlv::RouteRequest { prefix });
            }
            TLV_SEQNO_REQUEST if data.len() >= 14 => {
                let ae = data[0];
                let plen = data[1];
                let seqno = u16::from_be_bytes([data[2], data[3]]);
                let hop_count = data[4];
                let router_id = u64::from_be_bytes([
                    data[6], data[7], data[8], data[9], data[10], data[11], data[12], data[13],
                ]);
                let wl = usize::from(plen).div_ceil(8);
                if 14 + wl > data.len() {
                    continue;
                }
                let prefix = decode_prefix_bytes(ae, plen, &data[14..14 + wl]);
                if let Some(prefix) = prefix.and_then(|p| with_source(p, &data[14 + wl..])) {
                    tlvs.push(BabelTlv::SeqnoRequest {
                        seqno,
                        hop_count,
                        router_id,
                        prefix,
                    });
                }
            }
            _ => {}
        }
    }

    Ok(tlvs)
}

/// Reads the sub-TLVs of a TLV, of which only the source prefix matters. `None` means that the
/// whole TLV has to be ignored: one is malformed, or mandatory and unknown (RFC 8966 4.4).
fn read_subtlvs(mut sub: &[u8]) -> Option<Option<Ipv6Net>> {
    let mut source = None;
    while let [kind, rest @ ..] = sub {
        if *kind == TLV_PAD1 {
            sub = rest;
            continue;
        }
        let (len, rest) = rest.split_first()?;
        let (value, rest) = rest.split_at_checked((*len).into())?;
        if *kind == SUBTLV_SOURCE_PREFIX && source.is_none() {
            let (plen, bytes) = value.split_first()?;
            let bytes = bytes.get(..usize::from(*plen).div_ceil(8))?;
            match decode_prefix_bytes(AE_IPV6, *plen, bytes)? {
                NetAddr::V6(net) if *plen > 0 => source = Some(net),
                _ => return None,
            }
        } else if *kind & 0x80 != 0 {
            return None;
        }
        sub = rest;
    }
    Some(source)
}

/// The timestamps among well-formed sub-TLVs
fn read_timestamps<const N: usize>(mut sub: &[u8]) -> Option<[u32; N]> {
    while let [kind, rest @ ..] = sub {
        if *kind == TLV_PAD1 {
            sub = rest;
            continue;
        }
        let (len, rest) = rest.split_first()?;
        let (value, rest) = rest.split_at_checked((*len).into())?;
        if *kind == SUBTLV_TIMESTAMP && value.len() >= 4 * N {
            let at = |i: usize| [value[i], value[i + 1], value[i + 2], value[i + 3]];
            return Some(std::array::from_fn(|i| u32::from_be_bytes(at(4 * i))));
        }
        sub = rest;
    }
    None
}

/// Whether a TLV that cannot be source-specific may be used.
fn has_plain_subtlvs(sub: &[u8]) -> bool {
    read_subtlvs(sub) == Some(None)
}

fn with_source(prefix: NetAddr, sub: &[u8]) -> Option<NetAddr> {
    match read_subtlvs(sub)? {
        Some(source) => prefix.from_source(source),
        None => Some(prefix),
    }
}

fn encode_prefix_bytes(prefix: NetAddr) -> (u8, Vec<u8>) {
    match prefix {
        NetAddr::V4(v4) => {
            let nbytes = usize::from(v4.prefix_len()).div_ceil(8);
            (AE_IPV4, v4.network().octets()[..nbytes].to_vec())
        }
        NetAddr::V6(v6) | NetAddr::V6From(v6, _) => {
            let nbytes = usize::from(v6.prefix_len()).div_ceil(8);
            (AE_IPV6, v6.network().octets()[..nbytes].to_vec())
        }
    }
}

fn decode_update_prefix_bytes(
    ae: u8,
    flags: u8,
    plen: u8,
    omitted: u8,
    raw: &[u8],
    last_v4: &mut [u8; 4],
    last_v6: &mut [u8; 16],
) -> Option<NetAddr> {
    let omitted = usize::from(omitted);
    // RFC 8966 §4.5: default prefix state is updated ONLY when flag bit 0x80 is set
    let update_default_prefix = (flags & 0x80) != 0;
    match ae {
        AE_IPV4 | AE_IPV4_VIA_IPV6 if plen <= 32 => {
            let total_bytes = usize::from(plen).div_ceil(8);
            if omitted > 4 || omitted > total_bytes {
                return None;
            }
            let carried = total_bytes - omitted;
            if raw.len() < carried {
                return None;
            }
            let mut o = [0u8; 4];
            o[..omitted].copy_from_slice(&last_v4[..omitted]);
            o[omitted..total_bytes].copy_from_slice(&raw[..carried]);
            if update_default_prefix {
                *last_v4 = o;
            }
            Ipv4Net::new(Ipv4Addr::from(o), plen)
                .ok()
                .map(|n| NetAddr::V4(n.trunc()))
        }
        AE_IPV6 if plen <= 128 => {
            let total_bytes = usize::from(plen).div_ceil(8);
            if omitted > 16 || omitted > total_bytes {
                return None;
            }
            let carried = total_bytes - omitted;
            if raw.len() < carried {
                return None;
            }
            let mut o = [0u8; 16];
            o[..omitted].copy_from_slice(&last_v6[..omitted]);
            o[omitted..total_bytes].copy_from_slice(&raw[..carried]);
            if update_default_prefix {
                *last_v6 = o;
            }
            Ipv6Net::new(Ipv6Addr::from(o), plen)
                .ok()
                .map(|n| NetAddr::V6(n.trunc()))
        }
        AE_IPV6_LL if (64..=128).contains(&plen) => {
            let total_bytes = usize::from(plen).div_ceil(8);
            let carried = total_bytes.saturating_sub(8);
            if raw.len() < carried {
                return None;
            }
            let mut o = [0u8; 16];
            o[0] = 0xfe;
            o[1] = 0x80;
            o[8..8 + carried].copy_from_slice(&raw[..carried]);
            Ipv6Net::new(Ipv6Addr::from(o), plen)
                .ok()
                .map(|n| NetAddr::V6(n.trunc()))
        }
        _ => None,
    }
}

fn decode_prefix_bytes(ae: u8, plen: u8, raw: &[u8]) -> Option<NetAddr> {
    let mut dummy_v4 = [0u8; 4];
    let mut dummy_v6 = [0u8; 16];
    decode_update_prefix_bytes(ae, 0, plen, 0, raw, &mut dummy_v4, &mut dummy_v6)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn babel_tlvs_roundtrip() {
        let tlvs = vec![
            BabelTlv::Hello {
                flags: 0x8000,
                seqno: 12,
                interval_cs: 400,
                timestamp: Some(0x0102_0304),
            },
            BabelTlv::Ihu {
                rxcost: 96,
                interval_cs: 400,
                address: Some("10.0.0.2".parse().unwrap()),
                timestamps: Some((7, u32::MAX)),
            },
            BabelTlv::Ihu {
                rxcost: 96,
                interval_cs: 400,
                address: Some("fe80::1:2".parse().unwrap()),
                timestamps: None,
            },
            BabelTlv::RouterId(0x0102_0304_0506_0708),
            BabelTlv::NextHop("10.0.0.2".parse().unwrap()),
            BabelTlv::Update {
                ae: AE_IPV4,
                flags: 0,
                plen: 24,
                omitted: 0,
                interval_cs: 400,
                seqno: 7,
                metric: 128,
                prefix: NetAddr::from_str("192.168.50.0/24").unwrap(),
            },
            BabelTlv::Update {
                ae: AE_IPV4_VIA_IPV6,
                flags: 0,
                plen: 17,
                omitted: 0,
                interval_cs: 400,
                seqno: 7,
                metric: 128,
                prefix: NetAddr::from_str("192.168.128.0/17").unwrap(),
            },
        ];

        let pkt = encode_packet(&tlvs);
        let decoded = decode_packet(&pkt).unwrap();
        assert_eq!(tlvs, decoded);
    }

    #[test]
    fn rfc9079_source_prefixes() {
        let prefix = NetAddr::from_str("2001:db8:1::/48 from 2001:db8:f0::/44").unwrap();
        let update = BabelTlv::Update {
            ae: AE_IPV6,
            flags: 0,
            plen: 48,
            omitted: 0,
            interval_cs: 400,
            seqno: 7,
            metric: 128,
            prefix,
        };
        let request = BabelTlv::RouteRequest {
            prefix: Some(prefix),
        };
        let seqno = BabelTlv::SeqnoRequest {
            seqno: 1,
            hop_count: 2,
            router_id: 3,
            prefix,
        };
        let tlvs = [update.clone(), request, seqno];
        assert_eq!(decode_packet(&encode_packet(&tlvs)).unwrap(), tlvs);

        let decode = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut body = Vec::new();
            encode_tlv(&update, &mut body);
            change(&mut body);
            body[1] = body.len() as u8 - 2;
            decode_packet(&wrap_babel_packet(&body)).unwrap()
        };
        assert_eq!(decode(&|_| {}).len(), 1);
        assert_eq!(decode(&|b| b.extend([128, 2, 8, 0x20])), [], "two sources");
        assert_eq!(decode(&|b| b[20] = 0), [], "an empty source prefix");
        assert_eq!(decode(&|b| b.extend([200, 0])), [], "unknown and mandatory");
        let ignored = decode(&|b| {
            b[3] = 0x40;
            b.extend([200, 0]);
        });
        assert_eq!(
            ignored,
            [BabelTlv::RouterId(0)],
            "it still sets the router ID"
        );
    }

    #[test]
    fn decodes_omitted_prefix_compression_and_ae3_link_local() {
        // Manually craft a Babel packet with:
        // 1) NextHop AE=3 (fe80::1)
        // 2) Update 192.168.1.0/24 (omitted=0)
        // 3) Update 192.168.2.0/24 (omitted=2, only carrying byte 0x02)
        let mut body = Vec::new();
        // NextHop AE=3 (fe80::1)
        body.extend_from_slice(&[TLV_NEXT_HOP, 10, AE_IPV6_LL, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        // Update 192.168.1.0/24 with flags=0x80 (RFC 8966 §4.5 default-prefix flag set)
        body.extend_from_slice(&[
            TLV_UPDATE, 13, AE_IPV4, 0x80, 24, 0, 0x01, 0x90, 0, 1, 0, 96, 192, 168, 1,
        ]);
        // Update 192.168.2.0/24 with omitted=2
        body.extend_from_slice(&[
            TLV_UPDATE, 11, AE_IPV4, 0, 24, 2, 0x01, 0x90, 0, 1, 0, 96, 2,
        ]);

        let mut pkt = vec![BABEL_MAGIC, BABEL_VERSION];
        pkt.extend_from_slice(&(body.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&body);

        let tlvs = decode_packet(&pkt).unwrap();
        assert_eq!(tlvs.len(), 3);
        assert_eq!(tlvs[0], BabelTlv::NextHop("fe80::1".parse().unwrap()));
        match &tlvs[2] {
            BabelTlv::Update { prefix, .. } => {
                assert_eq!(*prefix, NetAddr::from_str("192.168.2.0/24").unwrap());
            }
            other => panic!("expected Update, got {other:?}"),
        }
    }

    #[test]
    fn wildcard_retraction_and_mtu_chunking_roundtrip() {
        let retract = encode_packet(&[BabelTlv::WildcardRetraction {
            interval_cs: 400,
            seqno: 9,
        }]);
        assert_eq!(
            decode_packet(&retract).unwrap(),
            vec![BabelTlv::WildcardRetraction {
                interval_cs: 400,
                seqno: 9
            }]
        );

        let mut tlvs = vec![BabelTlv::RouterId(0xAABB_CCDD_EEFF_0011)];
        for i in 0..120u8 {
            tlvs.push(BabelTlv::Update {
                ae: AE_IPV4,
                flags: 0,
                plen: 24,
                omitted: 0,
                interval_cs: 400,
                seqno: 1,
                metric: 96,
                prefix: NetAddr::V4(Ipv4Net::new(Ipv4Addr::new(10, 10, i, 0), 24).unwrap()),
            });
        }
        let chunks = encode_packets_chunked(&tlvs, BABEL_SAFE_MTU);
        assert!(chunks.len() >= 2, "expected multiple MTU-safe chunks");
        let mut seen_updates = 0usize;
        for chunk in &chunks {
            assert!(chunk.len() <= BABEL_SAFE_MTU);
            let decoded = decode_packet(chunk).unwrap();
            assert_eq!(decoded[0], BabelTlv::RouterId(0xAABB_CCDD_EEFF_0011));
            seen_updates += decoded
                .iter()
                .filter(|t| matches!(t, BabelTlv::Update { .. }))
                .count();
        }
        assert_eq!(seen_updates, 120);
    }
}
