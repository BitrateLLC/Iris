//! BGP-4 / MP-BGP wire protocol encoder & decoder (RFC 4271, RFC 4456, RFC 4724, RFC 4760, RFC 6793, RFC 8092).
//!
//! Analogous to BIRD's `proto/bgp/packets.c` and `proto/bgp/attrs.c`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
pub use iris_types::AsPathSegment as AsSegment;
use iris_types::NetAddr;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const BGP_HEADER_LEN: usize = 19;
pub const BGP_MAX_MESSAGE_LEN: usize = 4096;
pub const BGP_VERSION: u8 = 4;
pub const AS_TRANS: u16 = 23456;

pub const AFI_IPV4: u16 = 1;
pub const AFI_IPV6: u16 = 2;
pub const SAFI_UNICAST: u8 = 1;

// Well-known BGP communities (RFC 1997)
pub const COMM_NO_EXPORT: (u16, u16) = (0xFFFF, 0xFF01);
pub const COMM_NO_ADVERTISE: (u16, u16) = (0xFFFF, 0xFF02);
pub const COMM_NO_EXPORT_SUBCONFED: (u16, u16) = (0xFFFF, 0xFF03);

// Message type codes
pub const MSG_OPEN: u8 = 1;
pub const MSG_UPDATE: u8 = 2;
pub const MSG_NOTIFICATION: u8 = 3;
pub const MSG_KEEPALIVE: u8 = 4;
pub const MSG_ROUTE_REFRESH: u8 = 5;

// Capability codes
pub const CAP_MULTIPROTOCOL: u8 = 1;
pub const CAP_ROUTE_REFRESH: u8 = 2;
pub const CAP_GRACEFUL_RESTART: u8 = 64;
pub const CAP_FOUR_OCTET_ASN: u8 = 65;

// Path attribute flags
pub const ATTR_FLAG_OPTIONAL: u8 = 0x80;
pub const ATTR_FLAG_TRANSITIVE: u8 = 0x40;
pub const ATTR_FLAG_PARTIAL: u8 = 0x20;
pub const ATTR_FLAG_EXTENDED_LEN: u8 = 0x10;

// Path attribute type codes
pub const ATTR_ORIGIN: u8 = 1;
pub const ATTR_AS_PATH: u8 = 2;
pub const ATTR_NEXT_HOP: u8 = 3;
pub const ATTR_MED: u8 = 4;
pub const ATTR_LOCAL_PREF: u8 = 5;
pub const ATTR_ATOMIC_AGGREGATE: u8 = 6;
pub const ATTR_AGGREGATOR: u8 = 7;
pub const ATTR_COMMUNITIES: u8 = 8;
pub const ATTR_ORIGINATOR_ID: u8 = 9;
pub const ATTR_CLUSTER_LIST: u8 = 10;
pub const ATTR_MP_REACH_NLRI: u8 = 14;
pub const ATTR_MP_UNREACH_NLRI: u8 = 15;
pub const ATTR_AS4_PATH: u8 = 17;
pub const ATTR_LARGE_COMMUNITIES: u8 = 32;

#[derive(Debug, Error)]
pub enum BgpCodecError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid BGP marker")]
    InvalidMarker,
    #[error("invalid BGP message length: {0}")]
    InvalidLength(u16),
    #[error("unknown BGP message type: {0}")]
    UnknownMessageType(u8),
    #[error("malformed packet: {0}")]
    Malformed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgpCapability {
    Multiprotocol { afi: u16, safi: u8 },
    RouteRefresh,
    GracefulRestart {
        restart_time: u16,
        /// Per-AFI `(afi, safi, forwarding_state_preserved)`. Cold start sets `false`.
        afis: Vec<(u16, u8, bool)>,
    },
    FourOctetAsn(u32),
    Unknown { code: u8, data: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenMessage {
    pub version: u8,
    pub my_as: u16,
    pub hold_time: u16,
    pub bgp_id: Ipv4Addr,
    pub capabilities: Vec<BgpCapability>,
}

impl OpenMessage {
    pub fn effective_as(&self) -> u32 {
        for cap in &self.capabilities {
            if let BgpCapability::FourOctetAsn(asn) = cap {
                return *asn;
            }
        }
        u32::from(self.my_as)
    }

    pub fn supports_4byte_asn(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| matches!(c, BgpCapability::FourOctetAsn(_)))
    }

    pub fn supports_route_refresh(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| matches!(c, BgpCapability::RouteRefresh))
    }

    pub fn supports_mp(&self, afi: u16, safi: u8) -> bool {
        self.capabilities.iter().any(|c| {
            matches!(
                c,
                BgpCapability::Multiprotocol { afi: a, safi: s } if *a == afi && *s == safi
            )
        })
    }

    pub fn graceful_restart_time(&self) -> Option<u16> {
        for cap in &self.capabilities {
            if let BgpCapability::GracefulRestart { restart_time, .. } = cap {
                return Some(*restart_time);
            }
        }
        None
    }

    /// Returns `true` if peer advertised Graceful Restart with the Forwarding State bit (`F=1`)
    /// preserved for `(afi, safi)` (RFC 4724 §4.2).
    pub fn graceful_restart_fwd_preserved(&self, afi: u16, safi: u8) -> bool {
        for cap in &self.capabilities {
            if let BgpCapability::GracefulRestart { afis, .. } = cap {
                if afis
                    .iter()
                    .any(|&(a, s, fwd)| a == afi && s == safi && fwd)
                {
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BgpOrigin {
    Igp = 0,
    Egp = 1,
    Incomplete = 2,
}

impl TryFrom<u8> for BgpOrigin {
    type Error = BgpCodecError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Igp),
            1 => Ok(Self::Egp),
            2 => Ok(Self::Incomplete),
            other => Err(BgpCodecError::Malformed(format!("invalid ORIGIN {other}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathAttribute {
    Origin(BgpOrigin),
    AsPath(Vec<AsSegment>),
    As4Path(Vec<AsSegment>),
    NextHop(Ipv4Addr),
    Med(u32),
    LocalPref(u32),
    AtomicAggregate,
    Aggregator {
        asn: u32,
        ip: Ipv4Addr,
    },
    Communities(Vec<(u16, u16)>),
    LargeCommunities(Vec<(u32, u32, u32)>),
    OriginatorId(Ipv4Addr),
    ClusterList(Vec<Ipv4Addr>),
    MpReachNlri {
        afi: u16,
        safi: u8,
        nexthop: IpAddr,
        nlri: Vec<NetAddr>,
    },
    MpUnreachNlri {
        afi: u16,
        safi: u8,
        withdrawn: Vec<NetAddr>,
    },
    Unknown {
        flags: u8,
        type_code: u8,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateMessage {
    pub withdrawn_routes: Vec<Ipv4Net>,
    pub attributes: Vec<PathAttribute>,
    pub nlri: Vec<Ipv4Net>,
}

impl UpdateMessage {
    /// Returns true if this UPDATE is an RFC 4724 End-of-RIB marker.
    pub fn is_end_of_rib(&self) -> bool {
        if self.withdrawn_routes.is_empty() && self.nlri.is_empty() && self.attributes.is_empty() {
            return true;
        }
        if self.withdrawn_routes.is_empty() && self.nlri.is_empty() && self.attributes.len() == 1 {
            if let PathAttribute::MpUnreachNlri { withdrawn, .. } = &self.attributes[0] {
                return withdrawn.is_empty();
            }
        }
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationMessage {
    pub code: u8,
    pub subcode: u8,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgpMessage {
    Open(OpenMessage),
    Update(UpdateMessage),
    Notification(NotificationMessage),
    Keepalive,
    RouteRefresh { afi: u16, safi: u8 },
}

pub async fn read_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    use_4byte_asn: bool,
) -> Result<BgpMessage, BgpCodecError> {
    let mut header = [0u8; BGP_HEADER_LEN];
    reader.read_exact(&mut header).await?;

    if header[0..16] != [0xFF; 16] {
        return Err(BgpCodecError::InvalidMarker);
    }
    let total_len = u16::from_be_bytes([header[16], header[17]]);
    if usize::from(total_len) < BGP_HEADER_LEN || usize::from(total_len) > BGP_MAX_MESSAGE_LEN {
        return Err(BgpCodecError::InvalidLength(total_len));
    }
    let msg_type = header[18];
    let body_len = usize::from(total_len) - BGP_HEADER_LEN;
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader.read_exact(&mut body).await?;
    }

    decode_body(msg_type, &body, use_4byte_asn)
}

pub async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &BgpMessage,
    use_4byte_asn: bool,
) -> Result<(), BgpCodecError> {
    let bytes = encode_message(msg, use_4byte_asn)?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub fn encode_message(msg: &BgpMessage, use_4byte_asn: bool) -> Result<Vec<u8>, BgpCodecError> {
    let (msg_type, body) = match msg {
        BgpMessage::Open(open) => (MSG_OPEN, encode_open(open)),
        BgpMessage::Update(upd) => (MSG_UPDATE, encode_update(upd, use_4byte_asn)),
        BgpMessage::Notification(n) => {
            let mut b = Vec::with_capacity(2 + n.data.len());
            b.push(n.code);
            b.push(n.subcode);
            b.extend_from_slice(&n.data);
            (MSG_NOTIFICATION, b)
        }
        BgpMessage::Keepalive => (MSG_KEEPALIVE, Vec::new()),
        BgpMessage::RouteRefresh { afi, safi } => {
            let mut b = Vec::with_capacity(4);
            b.extend_from_slice(&afi.to_be_bytes());
            b.push(0);
            b.push(*safi);
            (MSG_ROUTE_REFRESH, b)
        }
    };

    let total_len = BGP_HEADER_LEN + body.len();
    if total_len > BGP_MAX_MESSAGE_LEN {
        return Err(BgpCodecError::InvalidLength(total_len as u16));
    }

    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(&[0xFF; 16]);
    frame.extend_from_slice(&(total_len as u16).to_be_bytes());
    frame.push(msg_type);
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub fn decode_body(
    msg_type: u8,
    body: &[u8],
    use_4byte_asn: bool,
) -> Result<BgpMessage, BgpCodecError> {
    match msg_type {
        MSG_OPEN => Ok(BgpMessage::Open(decode_open(body)?)),
        MSG_UPDATE => Ok(BgpMessage::Update(decode_update(body, use_4byte_asn)?)),
        MSG_NOTIFICATION => {
            if body.len() < 2 {
                return Err(BgpCodecError::Malformed("short NOTIFICATION".into()));
            }
            Ok(BgpMessage::Notification(NotificationMessage {
                code: body[0],
                subcode: body[1],
                data: body[2..].to_vec(),
            }))
        }
        MSG_KEEPALIVE => Ok(BgpMessage::Keepalive),
        MSG_ROUTE_REFRESH => {
            if body.len() < 4 {
                return Err(BgpCodecError::Malformed("short ROUTE_REFRESH".into()));
            }
            let afi = u16::from_be_bytes([body[0], body[1]]);
            let safi = body[3];
            Ok(BgpMessage::RouteRefresh { afi, safi })
        }
        other => Err(BgpCodecError::UnknownMessageType(other)),
    }
}

fn encode_open(open: &OpenMessage) -> Vec<u8> {
    let mut opt_params = Vec::new();
    for cap in &open.capabilities {
        let mut cap_bytes = Vec::new();
        match cap {
            BgpCapability::Multiprotocol { afi, safi } => {
                cap_bytes.push(CAP_MULTIPROTOCOL);
                cap_bytes.push(4);
                cap_bytes.extend_from_slice(&afi.to_be_bytes());
                cap_bytes.push(0);
                cap_bytes.push(*safi);
            }
            BgpCapability::RouteRefresh => {
                cap_bytes.push(CAP_ROUTE_REFRESH);
                cap_bytes.push(0);
            }
            BgpCapability::GracefulRestart { restart_time, afis } => {
                let clen = 2 + afis.len() * 4;
                cap_bytes.push(CAP_GRACEFUL_RESTART);
                cap_bytes.push(clen as u8);
                cap_bytes.extend_from_slice(&(restart_time & 0x0FFF).to_be_bytes());
                for &(afi, safi, fwd_preserved) in afis {
                    cap_bytes.extend_from_slice(&afi.to_be_bytes());
                    cap_bytes.push(safi);
                    cap_bytes.push(if fwd_preserved { 0x80 } else { 0x00 });
                }
            }
            BgpCapability::FourOctetAsn(asn) => {
                cap_bytes.push(CAP_FOUR_OCTET_ASN);
                cap_bytes.push(4);
                cap_bytes.extend_from_slice(&asn.to_be_bytes());
            }
            BgpCapability::Unknown { code, data } => {
                cap_bytes.push(*code);
                cap_bytes.push(data.len() as u8);
                cap_bytes.extend_from_slice(data);
            }
        }
        opt_params.push(2);
        opt_params.push(cap_bytes.len() as u8);
        opt_params.extend_from_slice(&cap_bytes);
    }

    let mut out = Vec::with_capacity(10 + opt_params.len());
    out.push(open.version);
    out.extend_from_slice(&open.my_as.to_be_bytes());
    out.extend_from_slice(&open.hold_time.to_be_bytes());
    out.extend_from_slice(&open.bgp_id.octets());
    out.push(opt_params.len() as u8);
    out.extend_from_slice(&opt_params);
    out
}

fn decode_open(body: &[u8]) -> Result<OpenMessage, BgpCodecError> {
    if body.len() < 10 {
        return Err(BgpCodecError::Malformed("OPEN too short".into()));
    }
    let version = body[0];
    let my_as = u16::from_be_bytes([body[1], body[2]]);
    let hold_time = u16::from_be_bytes([body[3], body[4]]);
    let bgp_id = Ipv4Addr::new(body[5], body[6], body[7], body[8]);
    let opt_len = usize::from(body[9]);
    if body.len() < 10 + opt_len {
        return Err(BgpCodecError::Malformed("OPEN opt_params truncated".into()));
    }

    let mut capabilities = Vec::new();
    let mut pos = 10;
    let end = 10 + opt_len;
    while pos + 2 <= end {
        let param_type = body[pos];
        let param_len = usize::from(body[pos + 1]);
        pos += 2;
        if pos + param_len > end {
            return Err(BgpCodecError::Malformed("OPEN opt_param overflow".into()));
        }
        if param_type == 2 {
            let mut cpos = pos;
            let cend = pos + param_len;
            while cpos + 2 <= cend {
                let code = body[cpos];
                let clen = usize::from(body[cpos + 1]);
                cpos += 2;
                if cpos + clen > cend {
                    return Err(BgpCodecError::Malformed("OPEN capability overflow".into()));
                }
                let cdata = &body[cpos..cpos + clen];
                let cap = match (code, clen) {
                    (CAP_MULTIPROTOCOL, 4) => BgpCapability::Multiprotocol {
                        afi: u16::from_be_bytes([cdata[0], cdata[1]]),
                        safi: cdata[3],
                    },
                    (CAP_ROUTE_REFRESH, 0) => BgpCapability::RouteRefresh,
                    (CAP_GRACEFUL_RESTART, n) if n >= 2 && (n - 2) % 4 == 0 => {
                        let restart_time = u16::from_be_bytes([cdata[0], cdata[1]]) & 0x0FFF;
                        let mut afis = Vec::new();
                        for chunk in cdata[2..].chunks_exact(4) {
                            afis.push((
                                u16::from_be_bytes([chunk[0], chunk[1]]),
                                chunk[2],
                                (chunk[3] & 0x80) != 0,
                            ));
                        }
                        BgpCapability::GracefulRestart { restart_time, afis }
                    }
                    (CAP_FOUR_OCTET_ASN, 4) => BgpCapability::FourOctetAsn(u32::from_be_bytes([
                        cdata[0], cdata[1], cdata[2], cdata[3],
                    ])),
                    _ => BgpCapability::Unknown {
                        code,
                        data: cdata.to_vec(),
                    },
                };
                capabilities.push(cap);
                cpos += clen;
            }
        }
        pos += param_len;
    }

    Ok(OpenMessage {
        version,
        my_as,
        hold_time,
        bgp_id,
        capabilities,
    })
}

fn encode_update(upd: &UpdateMessage, use_4byte_asn: bool) -> Vec<u8> {
    let mut withdrawn = Vec::new();
    for pfx in &upd.withdrawn_routes {
        encode_v4_prefix(*pfx, &mut withdrawn);
    }

    let mut attrs = Vec::new();
    for attr in &upd.attributes {
        encode_path_attr(attr, use_4byte_asn, &mut attrs);
    }

    let mut nlri = Vec::new();
    for pfx in &upd.nlri {
        encode_v4_prefix(*pfx, &mut nlri);
    }

    let mut out = Vec::with_capacity(4 + withdrawn.len() + attrs.len() + nlri.len());
    out.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    out.extend_from_slice(&withdrawn);
    out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    out.extend_from_slice(&attrs);
    out.extend_from_slice(&nlri);
    out
}

fn decode_update(body: &[u8], use_4byte_asn: bool) -> Result<UpdateMessage, BgpCodecError> {
    if body.len() < 4 {
        return Err(BgpCodecError::Malformed("UPDATE too short".into()));
    }
    let withdrawn_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if body.len() < 2 + withdrawn_len + 2 {
        return Err(BgpCodecError::Malformed("UPDATE withdrawn truncated".into()));
    }
    let withdrawn_routes = decode_v4_prefixes(&body[2..2 + withdrawn_len])?;

    let attr_len_pos = 2 + withdrawn_len;
    let attr_len = usize::from(u16::from_be_bytes([
        body[attr_len_pos],
        body[attr_len_pos + 1],
    ]));
    let attr_start = attr_len_pos + 2;
    let attr_end = attr_start + attr_len;
    if body.len() < attr_end {
        return Err(BgpCodecError::Malformed("UPDATE attributes truncated".into()));
    }

    let attributes = decode_path_attrs(&body[attr_start..attr_end], use_4byte_asn)?;
    let nlri = decode_v4_prefixes(&body[attr_end..])?;

    Ok(UpdateMessage {
        withdrawn_routes,
        attributes,
        nlri,
    })
}

fn encode_as_segments(segments: &[AsSegment], use_4byte_asn: bool) -> Vec<u8> {
    let mut v = Vec::new();
    for seg in segments {
        let (seg_type, asns) = match seg {
            AsSegment::AsSet(s) => (1u8, s),
            AsSegment::AsSequence(s) => (2u8, s),
        };
        // RFC 4271 §4.3: split segments exceeding 255 ASNs into multiple segments
        for chunk in asns.chunks(255) {
            if chunk.is_empty() {
                continue;
            }
            v.push(seg_type);
            v.push(chunk.len() as u8);
            for &asn in chunk {
                if use_4byte_asn {
                    v.extend_from_slice(&asn.to_be_bytes());
                } else {
                    let a16 = u16::try_from(asn).unwrap_or(AS_TRANS);
                    v.extend_from_slice(&a16.to_be_bytes());
                }
            }
        }
    }
    v
}

fn encode_path_attr(attr: &PathAttribute, use_4byte_asn: bool, out: &mut Vec<u8>) {
    let (base_flags, type_code, value) = match attr {
        PathAttribute::Origin(orig) => (ATTR_FLAG_TRANSITIVE, ATTR_ORIGIN, vec![*orig as u8]),
        PathAttribute::AsPath(segments) => (
            ATTR_FLAG_TRANSITIVE,
            ATTR_AS_PATH,
            encode_as_segments(segments, use_4byte_asn),
        ),
        PathAttribute::As4Path(segments) => (
            ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE,
            ATTR_AS4_PATH,
            encode_as_segments(segments, true),
        ),
        PathAttribute::NextHop(ip) => (ATTR_FLAG_TRANSITIVE, ATTR_NEXT_HOP, ip.octets().to_vec()),
        PathAttribute::Med(med) => (ATTR_FLAG_OPTIONAL, ATTR_MED, med.to_be_bytes().to_vec()),
        PathAttribute::LocalPref(lp) => (
            ATTR_FLAG_TRANSITIVE,
            ATTR_LOCAL_PREF,
            lp.to_be_bytes().to_vec(),
        ),
        PathAttribute::AtomicAggregate => (ATTR_FLAG_TRANSITIVE, ATTR_ATOMIC_AGGREGATE, Vec::new()),
        PathAttribute::Aggregator { asn, ip } => {
            let mut v = Vec::with_capacity(8);
            if use_4byte_asn {
                v.extend_from_slice(&asn.to_be_bytes());
            } else {
                v.extend_from_slice(&u16::try_from(*asn).unwrap_or(AS_TRANS).to_be_bytes());
            }
            v.extend_from_slice(&ip.octets());
            (ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE, ATTR_AGGREGATOR, v)
        }
        PathAttribute::Communities(comms) => {
            let mut v = Vec::with_capacity(comms.len() * 4);
            for (hi, lo) in comms {
                v.extend_from_slice(&hi.to_be_bytes());
                v.extend_from_slice(&lo.to_be_bytes());
            }
            (ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE, ATTR_COMMUNITIES, v)
        }
        PathAttribute::LargeCommunities(comms) => {
            let mut v = Vec::with_capacity(comms.len() * 12);
            for (ga, ld1, ld2) in comms {
                v.extend_from_slice(&ga.to_be_bytes());
                v.extend_from_slice(&ld1.to_be_bytes());
                v.extend_from_slice(&ld2.to_be_bytes());
            }
            (
                ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE,
                ATTR_LARGE_COMMUNITIES,
                v,
            )
        }
        PathAttribute::OriginatorId(id) => {
            (ATTR_FLAG_OPTIONAL, ATTR_ORIGINATOR_ID, id.octets().to_vec())
        }
        PathAttribute::ClusterList(ids) => {
            let mut v = Vec::with_capacity(ids.len() * 4);
            for id in ids {
                v.extend_from_slice(&id.octets());
            }
            (ATTR_FLAG_OPTIONAL, ATTR_CLUSTER_LIST, v)
        }
        PathAttribute::MpReachNlri {
            afi,
            safi,
            nexthop,
            nlri,
        } => {
            let mut v = Vec::new();
            v.extend_from_slice(&afi.to_be_bytes());
            v.push(*safi);
            match nexthop {
                IpAddr::V4(v4) => {
                    v.push(4);
                    v.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    v.push(16);
                    v.extend_from_slice(&v6.octets());
                }
            }
            v.push(0);
            for net in nlri {
                encode_net_prefix(*net, &mut v);
            }
            (ATTR_FLAG_OPTIONAL, ATTR_MP_REACH_NLRI, v)
        }
        PathAttribute::MpUnreachNlri {
            afi,
            safi,
            withdrawn,
        } => {
            let mut v = Vec::new();
            v.extend_from_slice(&afi.to_be_bytes());
            v.push(*safi);
            for net in withdrawn {
                encode_net_prefix(*net, &mut v);
            }
            (ATTR_FLAG_OPTIONAL, ATTR_MP_UNREACH_NLRI, v)
        }
        PathAttribute::Unknown {
            flags,
            type_code,
            data,
        } => (*flags & !ATTR_FLAG_EXTENDED_LEN, *type_code, data.clone()),
    };

    if value.len() > 255 {
        out.push(base_flags | ATTR_FLAG_EXTENDED_LEN);
        out.push(type_code);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    } else {
        out.push(base_flags & !ATTR_FLAG_EXTENDED_LEN);
        out.push(type_code);
        out.push(value.len() as u8);
    }
    out.extend_from_slice(&value);
}

fn decode_path_attrs(
    buf: &[u8],
    use_4byte_asn: bool,
) -> Result<Vec<PathAttribute>, BgpCodecError> {
    let mut attrs = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        if pos + 2 > buf.len() {
            return Err(BgpCodecError::Malformed("attribute header truncated".into()));
        }
        let flags = buf[pos];
        let type_code = buf[pos + 1];
        pos += 2;
        let len = if (flags & ATTR_FLAG_EXTENDED_LEN) != 0 {
            if pos + 2 > buf.len() {
                return Err(BgpCodecError::Malformed("extended attr len truncated".into()));
            }
            let l = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
            pos += 2;
            l
        } else {
            if pos + 1 > buf.len() {
                return Err(BgpCodecError::Malformed("attr len truncated".into()));
            }
            let l = usize::from(buf[pos]);
            pos += 1;
            l
        };
        if pos + len > buf.len() {
            return Err(BgpCodecError::Malformed("attr payload truncated".into()));
        }
        let data = &buf[pos..pos + len];
        pos += len;

        let attr = match type_code {
            ATTR_ORIGIN if data.len() == 1 => PathAttribute::Origin(BgpOrigin::try_from(data[0])?),
            ATTR_AS_PATH => PathAttribute::AsPath(decode_as_path(data, use_4byte_asn)?),
            ATTR_AS4_PATH => PathAttribute::As4Path(decode_as_path(data, true)?),
            ATTR_NEXT_HOP if data.len() == 4 => {
                PathAttribute::NextHop(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
            }
            ATTR_MED if data.len() == 4 => {
                PathAttribute::Med(u32::from_be_bytes([data[0], data[1], data[2], data[3]]))
            }
            ATTR_LOCAL_PREF if data.len() == 4 => {
                PathAttribute::LocalPref(u32::from_be_bytes([data[0], data[1], data[2], data[3]]))
            }
            ATTR_ATOMIC_AGGREGATE if data.is_empty() => PathAttribute::AtomicAggregate,
            ATTR_AGGREGATOR if use_4byte_asn && data.len() == 8 => PathAttribute::Aggregator {
                asn: u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
                ip: Ipv4Addr::new(data[4], data[5], data[6], data[7]),
            },
            ATTR_AGGREGATOR if !use_4byte_asn && data.len() == 6 => PathAttribute::Aggregator {
                asn: u32::from(u16::from_be_bytes([data[0], data[1]])),
                ip: Ipv4Addr::new(data[2], data[3], data[4], data[5]),
            },
            ATTR_COMMUNITIES if data.len() % 4 == 0 => {
                let mut comms = Vec::with_capacity(data.len() / 4);
                for chunk in data.chunks_exact(4) {
                    comms.push((
                        u16::from_be_bytes([chunk[0], chunk[1]]),
                        u16::from_be_bytes([chunk[2], chunk[3]]),
                    ));
                }
                PathAttribute::Communities(comms)
            }
            ATTR_LARGE_COMMUNITIES if data.len() % 12 == 0 => {
                let mut comms = Vec::with_capacity(data.len() / 12);
                for chunk in data.chunks_exact(12) {
                    comms.push((
                        u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                        u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
                        u32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]),
                    ));
                }
                PathAttribute::LargeCommunities(comms)
            }
            ATTR_ORIGINATOR_ID if data.len() == 4 => {
                PathAttribute::OriginatorId(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
            }
            ATTR_CLUSTER_LIST if data.len() % 4 == 0 => {
                let mut ids = Vec::with_capacity(data.len() / 4);
                for chunk in data.chunks_exact(4) {
                    ids.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                }
                PathAttribute::ClusterList(ids)
            }
            ATTR_MP_REACH_NLRI => decode_mp_reach(data)?,
            ATTR_MP_UNREACH_NLRI => decode_mp_unreach(data)?,
            _ => PathAttribute::Unknown {
                flags,
                type_code,
                data: data.to_vec(),
            },
        };
        attrs.push(attr);
    }
    Ok(attrs)
}

fn decode_as_path(data: &[u8], use_4byte_asn: bool) -> Result<Vec<AsSegment>, BgpCodecError> {
    let mut segments = Vec::new();
    let asn_width = if use_4byte_asn { 4 } else { 2 };
    let mut pos = 0;
    while pos < data.len() {
        if pos + 2 > data.len() {
            return Err(BgpCodecError::Malformed("AS_PATH segment header truncated".into()));
        }
        let seg_type = data[pos];
        let count = usize::from(data[pos + 1]);
        pos += 2;
        let bytes_needed = count * asn_width;
        if pos + bytes_needed > data.len() {
            return Err(BgpCodecError::Malformed("AS_PATH segment truncated".into()));
        }
        let mut asns = Vec::with_capacity(count);
        for _ in 0..count {
            let asn = if use_4byte_asn {
                u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
            } else {
                u32::from(u16::from_be_bytes([data[pos], data[pos + 1]]))
            };
            asns.push(asn);
            pos += asn_width;
        }
        match seg_type {
            1 => segments.push(AsSegment::AsSet(asns)),
            2 => segments.push(AsSegment::AsSequence(asns)),
            other => {
                return Err(BgpCodecError::Malformed(format!(
                    "unknown AS_PATH segment type {other}"
                )));
            }
        }
    }
    Ok(segments)
}

fn decode_mp_reach(data: &[u8]) -> Result<PathAttribute, BgpCodecError> {
    if data.len() < 5 {
        return Err(BgpCodecError::Malformed("MP_REACH_NLRI too short".into()));
    }
    let afi = u16::from_be_bytes([data[0], data[1]]);
    let safi = data[2];
    let nh_len = usize::from(data[3]);
    if data.len() < 4 + nh_len + 1 {
        return Err(BgpCodecError::Malformed("MP_REACH_NLRI nexthop truncated".into()));
    }
    let nh_slice = &data[4..4 + nh_len];
    let nexthop = match (afi, nh_len) {
        (AFI_IPV4, 4) => IpAddr::V4(Ipv4Addr::new(
            nh_slice[0],
            nh_slice[1],
            nh_slice[2],
            nh_slice[3],
        )),
        (AFI_IPV6, 16) | (AFI_IPV6, 32) => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&nh_slice[0..16]);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => {
            return Err(BgpCodecError::Malformed(format!(
                "unsupported MP_REACH nexthop afi={afi} len={nh_len}"
            )));
        }
    };
    let nlri_start = 4 + nh_len + 1;
    let nlri = decode_net_prefixes(afi, &data[nlri_start..])?;
    Ok(PathAttribute::MpReachNlri {
        afi,
        safi,
        nexthop,
        nlri,
    })
}

fn decode_mp_unreach(data: &[u8]) -> Result<PathAttribute, BgpCodecError> {
    if data.len() < 3 {
        return Err(BgpCodecError::Malformed("MP_UNREACH_NLRI too short".into()));
    }
    let afi = u16::from_be_bytes([data[0], data[1]]);
    let safi = data[2];
    let withdrawn = decode_net_prefixes(afi, &data[3..])?;
    Ok(PathAttribute::MpUnreachNlri {
        afi,
        safi,
        withdrawn,
    })
}

fn encode_v4_prefix(net: Ipv4Net, out: &mut Vec<u8>) {
    let plen = net.prefix_len();
    let byte_len = usize::from(plen).div_ceil(8);
    out.push(plen);
    out.extend_from_slice(&net.network().octets()[..byte_len]);
}

fn encode_net_prefix(net: NetAddr, out: &mut Vec<u8>) {
    match net {
        NetAddr::V4(v4) => encode_v4_prefix(v4, out),
        NetAddr::V6(v6) => {
            let plen = v6.prefix_len();
            let byte_len = usize::from(plen).div_ceil(8);
            out.push(plen);
            out.extend_from_slice(&v6.network().octets()[..byte_len]);
        }
    }
}

fn decode_v4_prefixes(buf: &[u8]) -> Result<Vec<Ipv4Net>, BgpCodecError> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let plen = buf[pos];
        pos += 1;
        if plen > 32 {
            return Err(BgpCodecError::Malformed(format!("invalid IPv4 plen {plen}")));
        }
        let byte_len = usize::from(plen).div_ceil(8);
        if pos + byte_len > buf.len() {
            return Err(BgpCodecError::Malformed("IPv4 prefix truncated".into()));
        }
        let mut octets = [0u8; 4];
        octets[..byte_len].copy_from_slice(&buf[pos..pos + byte_len]);
        pos += byte_len;
        let net = Ipv4Net::new(Ipv4Addr::from(octets), plen)
            .map_err(|e| BgpCodecError::Malformed(e.to_string()))?
            .trunc();
        out.push(net);
    }
    Ok(out)
}

fn decode_net_prefixes(afi: u16, buf: &[u8]) -> Result<Vec<NetAddr>, BgpCodecError> {
    match afi {
        AFI_IPV4 => Ok(decode_v4_prefixes(buf)?.into_iter().map(NetAddr::V4).collect()),
        AFI_IPV6 => {
            let mut out = Vec::new();
            let mut pos = 0;
            while pos < buf.len() {
                let plen = buf[pos];
                pos += 1;
                if plen > 128 {
                    return Err(BgpCodecError::Malformed(format!("invalid IPv6 plen {plen}")));
                }
                let byte_len = usize::from(plen).div_ceil(8);
                if pos + byte_len > buf.len() {
                    return Err(BgpCodecError::Malformed("IPv6 prefix truncated".into()));
                }
                let mut octets = [0u8; 16];
                octets[..byte_len].copy_from_slice(&buf[pos..pos + byte_len]);
                pos += byte_len;
                let net = Ipv6Net::new(Ipv6Addr::from(octets), plen)
                    .map_err(|e| BgpCodecError::Malformed(e.to_string()))?
                    .trunc();
                out.push(NetAddr::V6(net));
            }
            Ok(out)
        }
        other => Err(BgpCodecError::Malformed(format!("unsupported AFI {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn open_4byte_asn_and_mp_capabilities_roundtrip() {
        let open = BgpMessage::Open(OpenMessage {
            version: BGP_VERSION,
            my_as: AS_TRANS,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 1),
            capabilities: vec![
                BgpCapability::Multiprotocol {
                    afi: AFI_IPV4,
                    safi: SAFI_UNICAST,
                },
                BgpCapability::Multiprotocol {
                    afi: AFI_IPV6,
                    safi: SAFI_UNICAST,
                },
                BgpCapability::RouteRefresh,
                BgpCapability::GracefulRestart {
                    restart_time: 120,
                    afis: vec![(AFI_IPV4, SAFI_UNICAST, false)],
                },
                BgpCapability::FourOctetAsn(4200000001),
            ],
        });

        let raw = encode_message(&open, true).unwrap();
        let decoded = decode_body(raw[18], &raw[19..], true).unwrap();
        assert_eq!(open, decoded);
    }

    #[test]
    fn update_preserves_as_set_atomic_aggregate_and_large_communities() {
        let upd = BgpMessage::Update(UpdateMessage {
            withdrawn_routes: vec![Ipv4Net::from_str("198.51.100.0/24").unwrap()],
            attributes: vec![
                PathAttribute::Origin(BgpOrigin::Incomplete),
                PathAttribute::AsPath(vec![
                    AsSegment::AsSequence(vec![65001, 4200000002]),
                    AsSegment::AsSet(vec![65010, 65011]),
                ]),
                PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
                PathAttribute::Med(50),
                PathAttribute::LocalPref(120),
                PathAttribute::AtomicAggregate,
                PathAttribute::Aggregator {
                    asn: 65001,
                    ip: Ipv4Addr::new(10, 0, 0, 1),
                },
                PathAttribute::Communities(vec![(65001, 100)]),
                PathAttribute::LargeCommunities(vec![(65001, 1, 100)]),
            ],
            nlri: vec![Ipv4Net::from_str("10.10.0.0/16").unwrap()],
        });

        let raw = encode_message(&upd, true).unwrap();
        let decoded = decode_body(raw[18], &raw[19..], true).unwrap();
        assert_eq!(upd, decoded);
    }
}
