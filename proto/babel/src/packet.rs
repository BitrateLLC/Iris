//! RFC 8966 Babel binary packet & TLV encoder/decoder.
//!
//! Analogous to BIRD's `proto/babel/packets.c`.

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
    },
    Ihu {
        ae: u8,
        rxcost: u16,
        interval_cs: u16,
        address: Option<IpAddr>,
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
    match tlv {
        BabelTlv::Hello {
            flags,
            seqno,
            interval_cs,
        } => {
            body.push(TLV_HELLO);
            body.push(6);
            body.extend_from_slice(&flags.to_be_bytes());
            body.extend_from_slice(&seqno.to_be_bytes());
            body.extend_from_slice(&interval_cs.to_be_bytes());
        }
        BabelTlv::Ihu {
            ae,
            rxcost,
            interval_cs,
            address,
        } => {
            let addr_bytes: Vec<u8> = match address {
                Some(IpAddr::V4(v4)) => v4.octets().to_vec(),
                Some(IpAddr::V6(v6)) => v6.octets().to_vec(),
                None => Vec::new(),
            };
            body.push(TLV_IHU);
            body.push((6 + addr_bytes.len()) as u8);
            body.push(*ae);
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
            body.push(TLV_NEXT_HOP);
            match ip {
                IpAddr::V4(v4) => {
                    body.push(6);
                    body.push(AE_IPV4);
                    body.push(0);
                    body.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    body.push(18);
                    body.push(AE_IPV6);
                    body.push(0);
                    body.extend_from_slice(&v6.octets());
                }
            }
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
            let (eff_ae, pfx_bytes) = encode_prefix_bytes(*prefix);
            let _ = ae;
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

fn wrap_babel_packet(body: &[u8]) -> Vec<u8> {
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
                if has_unknown_mandatory_subtlv(&data[6..]) {
                    continue;
                }
                tlvs.push(BabelTlv::Hello {
                    flags: u16::from_be_bytes([data[0], data[1]]),
                    seqno: u16::from_be_bytes([data[2], data[3]]),
                    interval_cs: u16::from_be_bytes([data[4], data[5]]),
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
                if has_unknown_mandatory_subtlv(&data[6 + addr_len..]) {
                    continue;
                }
                tlvs.push(BabelTlv::Ihu {
                    ae,
                    rxcost: u16::from_be_bytes([data[2], data[3]]),
                    interval_cs: u16::from_be_bytes([data[4], data[5]]),
                    address,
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
                    if has_unknown_mandatory_subtlv(&data[10..]) {
                        continue;
                    }
                    tlvs.push(BabelTlv::WildcardRetraction { interval_cs, seqno });
                } else {
                    let wire_pfx_len = usize::from(plen).div_ceil(8).saturating_sub(usize::from(omitted));
                    if 10 + wire_pfx_len > data.len() {
                        continue;
                    }
                    if has_unknown_mandatory_subtlv(&data[10 + wire_pfx_len..]) {
                        continue;
                    }
                    if let Some(prefix) = decode_update_prefix_bytes(
                        ae,
                        flags,
                        plen,
                        omitted,
                        &data[10..10 + wire_pfx_len],
                        &mut last_v4_prefix,
                        &mut last_v6_prefix,
                    ) {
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
                let (wire_len, prefix) = if ae == AE_WILDCARD {
                    (0, None)
                } else {
                    let wl = usize::from(plen).div_ceil(8);
                    if 2 + wl > data.len() {
                        continue;
                    }
                    (wl, decode_prefix_bytes(ae, plen, &data[2..2 + wl]))
                };
                if has_unknown_mandatory_subtlv(&data[2 + wire_len..]) {
                    continue;
                }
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
                if has_unknown_mandatory_subtlv(&data[14 + wl..]) {
                    continue;
                }
                if let Some(prefix) = decode_prefix_bytes(ae, plen, &data[14..14 + wl]) {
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

/// RFC 8966 §4.4: scans trailing sub-TLVs; returns `true` if any unknown mandatory sub-TLV
/// (type >= 128, i.e. high bit `0x80` set) is present, requiring the parent TLV to be ignored.
fn has_unknown_mandatory_subtlv(sub: &[u8]) -> bool {
    let mut i = 0;
    while i < sub.len() {
        let stype = sub[i];
        if stype == TLV_PAD1 {
            i += 1;
            continue;
        }
        if i + 2 > sub.len() {
            return true;
        }
        let slen = usize::from(sub[i + 1]);
        i += 2;
        if i + slen > sub.len() {
            return true;
        }
        if (stype & 0x80) != 0 {
            return true;
        }
        i += slen;
    }
    false
}

fn encode_prefix_bytes(prefix: NetAddr) -> (u8, Vec<u8>) {
    match prefix {
        NetAddr::V4(v4) => {
            let nbytes = usize::from(v4.prefix_len()).div_ceil(8);
            (AE_IPV4, v4.network().octets()[..nbytes].to_vec())
        }
        NetAddr::V6(v6) => {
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
        AE_IPV4 if plen <= 32 => {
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
            },
            BabelTlv::Ihu {
                ae: AE_IPV4,
                rxcost: 96,
                interval_cs: 400,
                address: Some("10.0.0.2".parse().unwrap()),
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
        ];

        let pkt = encode_packet(&tlvs);
        let decoded = decode_packet(&pkt).unwrap();
        assert_eq!(tlvs, decoded);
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
