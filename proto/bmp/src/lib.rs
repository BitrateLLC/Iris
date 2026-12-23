//! RFC 7854 BGP Monitoring Protocol (BMP v3) streaming exporter.
//!
//! Analogous to BIRD's `proto/bmp`. Connects to an external BMP collector (e.g. OpenBMP,
//! GoBMP, pmacct) and streams live RIB/BGP Route Monitoring frames wrapped in BMP v3 headers.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use iris_bgp::packet::{
    AFI_IPV4, AFI_IPV6, BgpCapability, BgpMessage, BgpOrigin, OpenMessage, PathAttribute,
    SAFI_UNICAST, UpdateMessage, encode_message,
};
use iris_core::{
    BgpSessionEvent, BgpSessionInfo, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext,
};
use iris_rib::{ChannelConfig, RouteEvent};
use iris_types::{
    AddrFamily, ExtAttrKey, ExtAttrValue, NetAddr, ProtoClass, RouteDest, RouteEntry, RouteSource,
    as_path_first_as,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

pub const BMP_VERSION: u8 = 3;
pub const BMP_TYPE_ROUTE_MONITORING: u8 = 0;
pub const BMP_TYPE_PEER_DOWN: u8 = 2;
pub const BMP_TYPE_PEER_UP: u8 = 3;
pub const BMP_TYPE_INITIATION: u8 = 4;
pub const BMP_TYPE_TERMINATION: u8 = 5;
/// RFC 7854 §4.9 Peer Down Reason 4: Remote system closed session without a notification.
pub const BMP_PEER_DOWN_REMOTE_NO_NOTIFY: u8 = 4;
/// RFC 9069 §5.3
pub const BMP_PEER_DOWN_LOCAL_TLV: u8 = 6;

/// Encodes a BMP v3 Common Header (6 bytes) + payload.
pub fn encode_bmp_message(msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (6 + payload.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.push(BMP_VERSION);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.push(msg_type);
    out.extend_from_slice(payload);
    out
}

/// Encodes an RFC 7854 BMP Initiation message with sysName and sysDescr TLVs.
pub fn encode_initiation(sys_name: &str, sys_descr: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    // TLV Type 1 = sysDescr
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload.extend_from_slice(&(sys_descr.len() as u16).to_be_bytes());
    payload.extend_from_slice(sys_descr.as_bytes());
    // TLV Type 2 = sysName
    payload.extend_from_slice(&2u16.to_be_bytes());
    payload.extend_from_slice(&(sys_name.len() as u16).to_be_bytes());
    payload.extend_from_slice(sys_name.as_bytes());
    encode_bmp_message(BMP_TYPE_INITIATION, &payload)
}

/// Encodes an RFC 7854 BMP Termination message (Reason = 0: Administratively closed).
pub fn encode_termination() -> Vec<u8> {
    let mut payload = Vec::new();
    // TLV Type 1 = Reason (2 bytes)
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload.extend_from_slice(&2u16.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes());
    encode_bmp_message(BMP_TYPE_TERMINATION, &payload)
}

const BMP_IO_TIMEOUT: Duration = Duration::from_secs(10);

async fn write_bmp_timeout(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    match tokio::time::timeout(BMP_IO_TIMEOUT, stream.write_all(data)).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "BMP collector write timeout (BMP-1)",
        )),
    }
}

fn extract_peer_meta(
    router_id: Ipv4Addr,
    local_as: u32,
    route: Option<&RouteEntry>,
) -> (IpAddr, Ipv4Addr, u32) {
    let Some(r) = route else {
        return (IpAddr::V4(router_id), router_id, 0);
    };
    let peer_ip = r.attrs.from.unwrap_or(IpAddr::V4(router_id));
    let peer_bgp_id = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpPeerRouterId) {
        Some(ExtAttrValue::Ipv4(rid)) => *rid,
        _ => match peer_ip {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => router_id,
        },
    };
    // BMP-4 / REV-19: Prefer exact negotiated `BgpPeerAs`; otherwise on iBGP use `local_as`
    let is_ebgp = matches!(
        r.attrs.ext_attrs.get(&ExtAttrKey::BgpIsEbgp),
        Some(ExtAttrValue::Bool(true))
    );
    let peer_as = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpPeerAs) {
        Some(ExtAttrValue::U32(asn)) => *asn,
        _ if !is_ebgp && local_as != 0 => local_as,
        _ => match r.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
            Some(ExtAttrValue::AsPath(segs)) => as_path_first_as(segs).unwrap_or(local_as),
            _ => local_as,
        },
    };
    (peer_ip, peer_bgp_id, peer_as)
}

fn push_per_peer_header(
    payload: &mut Vec<u8>,
    peer_ip: IpAddr,
    peer_bgp_id: Ipv4Addr,
    peer_as: u32,
) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ts_sec = now.as_secs() as u32;
    let ts_usec = now.subsec_micros();

    payload.push(0); // Peer Type: Global Instance Peer
    let peer_flags = match peer_ip {
        IpAddr::V6(_) => 0x80 | 0x40, // V-flag (IPv6) + L-flag (Post-Policy)
        IpAddr::V4(_) => 0x40,        // L-flag (Post-Policy)
    };
    payload.push(peer_flags);
    payload.extend_from_slice(&[0u8; 8]); // Peer Distinguisher
    match peer_ip {
        IpAddr::V4(v4) => {
            payload.extend_from_slice(&[0u8; 12]);
            payload.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            payload.extend_from_slice(&v6.octets());
        }
    }
    payload.extend_from_slice(&peer_as.to_be_bytes());
    payload.extend_from_slice(&peer_bgp_id.octets());
    payload.extend_from_slice(&ts_sec.to_be_bytes());
    payload.extend_from_slice(&ts_usec.to_be_bytes());
}

/// Encodes an RFC 7854 §4.10 BMP Peer Up Notification (Type 3).
///
/// Uses a Local Address matching `peer_ip`'s address family (IPv4-in-16-bytes for V4 peers,
/// native 16-byte IPv6 for V6 peers), a non-zero `local_as`, and RFC 4760/6793/2918 OPEN
/// capabilities (Multiprotocol, Route Refresh, 4-Octet ASN) so collectors parse 4-byte ASNs
/// and AFI/SAFI accurately (REV-20).
pub fn encode_peer_up(
    router_id: Ipv4Addr,
    local_addr: IpAddr,
    local_as: u32,
    peer_ip: IpAddr,
    peer_bgp_id: Ipv4Addr,
    peer_as: u32,
) -> Option<Vec<u8>> {
    let effective_local_as = if local_as != 0 { local_as } else { 65535 };
    let default_afi = match peer_ip {
        IpAddr::V4(_) => AFI_IPV4,
        IpAddr::V6(_) => AFI_IPV6,
    };
    let sent_caps = vec![
        BgpCapability::Multiprotocol {
            afi: default_afi,
            safi: SAFI_UNICAST,
        },
        BgpCapability::RouteRefresh,
        BgpCapability::FourOctetAsn(effective_local_as),
    ];
    let recv_caps = vec![
        BgpCapability::Multiprotocol {
            afi: default_afi,
            safi: SAFI_UNICAST,
        },
        BgpCapability::RouteRefresh,
        BgpCapability::FourOctetAsn(peer_as),
    ];
    let sent_open = encode_message(
        &BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: u16::try_from(effective_local_as).unwrap_or(23456),
            hold_time: 90,
            bgp_id: router_id,
            capabilities: sent_caps,
        }),
        true,
    )
    .ok()?;
    let recv_open = encode_message(
        &BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: u16::try_from(peer_as).unwrap_or(23456),
            hold_time: 90,
            bgp_id: peer_bgp_id,
            capabilities: recv_caps,
        }),
        true,
    )
    .ok()?;

    let mut payload = Vec::with_capacity(42 + 20 + sent_open.len() + recv_open.len());
    push_per_peer_header(&mut payload, peer_ip, peer_bgp_id, peer_as);
    // RFC 7854 §4.10: Local Address MUST match Per-Peer Header V-flag (IPv4 vs IPv6)
    match (peer_ip, local_addr) {
        (IpAddr::V6(_), IpAddr::V6(v6)) => {
            payload.extend_from_slice(&v6.octets());
        }
        (IpAddr::V6(_), IpAddr::V4(_)) => {
            payload.extend_from_slice(&std::net::Ipv6Addr::UNSPECIFIED.octets());
        }
        (IpAddr::V4(_), IpAddr::V4(v4)) => {
            payload.extend_from_slice(&[0u8; 12]);
            payload.extend_from_slice(&v4.octets());
        }
        (IpAddr::V4(_), IpAddr::V6(_)) => {
            payload.extend_from_slice(&[0u8; 12]);
            payload.extend_from_slice(&router_id.octets());
        }
    }
    payload.extend_from_slice(&179u16.to_be_bytes()); // Local Port
    payload.extend_from_slice(&179u16.to_be_bytes()); // Remote Port
    payload.extend_from_slice(&sent_open);
    payload.extend_from_slice(&recv_open);

    Some(encode_bmp_message(BMP_TYPE_PEER_UP, &payload))
}

/// Encodes an RFC 7854 §4.10 BMP Peer Up Notification using actual BGP session handshake data
/// (real wire Sent/Received OPEN messages and real TCP ports — REV-30).
pub fn encode_peer_up_from_session(router_id: Ipv4Addr, info: &BgpSessionInfo) -> Vec<u8> {
    let mut payload =
        Vec::with_capacity(42 + 20 + info.sent_open.len() + info.recv_open.len());
    push_per_peer_header(
        &mut payload,
        info.peer_addr,
        info.peer_bgp_id,
        info.peer_as,
    );
    match (info.peer_addr, info.local_addr) {
        (IpAddr::V6(_), IpAddr::V6(v6)) => payload.extend_from_slice(&v6.octets()),
        (IpAddr::V6(_), IpAddr::V4(_)) => {
            payload.extend_from_slice(&std::net::Ipv6Addr::UNSPECIFIED.octets());
        }
        (IpAddr::V4(_), IpAddr::V4(v4)) => {
            payload.extend_from_slice(&[0u8; 12]);
            payload.extend_from_slice(&v4.octets());
        }
        (IpAddr::V4(_), IpAddr::V6(_)) => {
            payload.extend_from_slice(&[0u8; 12]);
            payload.extend_from_slice(&router_id.octets());
        }
    }
    payload.extend_from_slice(&info.local_port.to_be_bytes());
    payload.extend_from_slice(&info.peer_port.to_be_bytes());
    payload.extend_from_slice(&info.sent_open);
    payload.extend_from_slice(&info.recv_open);
    encode_bmp_message(BMP_TYPE_PEER_UP, &payload)
}

/// Encodes an RFC 7854 §4.9 BMP Peer Down Notification (Type 2), optionally carrying the BGP
/// NOTIFICATION PDU for reasons 1 (local notify) and 3 (remote notify).
pub fn encode_peer_down_with_notify(
    peer_ip: IpAddr,
    peer_bgp_id: Ipv4Addr,
    peer_as: u32,
    reason: u8,
    notify_pdu: Option<&[u8]>,
) -> Vec<u8> {
    let extra = notify_pdu.map_or(0, <[u8]>::len);
    let mut payload = Vec::with_capacity(43 + extra);
    push_per_peer_header(&mut payload, peer_ip, peer_bgp_id, peer_as);
    payload.push(reason);
    if let Some(pdu) = notify_pdu
        && matches!(reason, 1 | 3)
    {
        payload.extend_from_slice(pdu);
    }
    encode_bmp_message(BMP_TYPE_PEER_DOWN, &payload)
}

/// Encodes an RFC 7854 §4.9 BMP Peer Down Notification (Type 2) without a NOTIFICATION PDU.
pub fn encode_peer_down(
    peer_ip: IpAddr,
    peer_bgp_id: Ipv4Addr,
    peer_as: u32,
    reason: u8,
) -> Vec<u8> {
    encode_peer_down_with_notify(peer_ip, peer_bgp_id, peer_as, reason, None)
}

fn end_of_rib(family: AddrFamily) -> UpdateMessage {
    match family {
        AddrFamily::Ipv4 => UpdateMessage::default(),
        AddrFamily::Ipv6 => UpdateMessage {
            attributes: vec![PathAttribute::MpUnreachNlri {
                afi: AFI_IPV6,
                safi: SAFI_UNICAST,
                withdrawn: Vec::new(),
                path_ids: Vec::new(),
            }],
            ..UpdateMessage::default()
        },
    }
}

/// Encodes an RFC 7854 §4.6 / §5 End-of-RIB Route Monitoring marker for `family`.
pub fn encode_end_of_rib(
    peer_ip: IpAddr,
    peer_bgp_id: Ipv4Addr,
    peer_as: u32,
    family: AddrFamily,
) -> Option<Vec<u8>> {
    let bgp_bytes = encode_message(&BgpMessage::Update(end_of_rib(family)), true).ok()?;
    let mut payload = Vec::with_capacity(42 + bgp_bytes.len());
    push_per_peer_header(&mut payload, peer_ip, peer_bgp_id, peer_as);
    payload.extend_from_slice(&bgp_bytes);
    Some(encode_bmp_message(BMP_TYPE_ROUTE_MONITORING, &payload))
}

/// Encodes an RFC 7854 BMP Route Monitoring message (42-byte Per-Peer Header + BGP UPDATE PDU).
///
/// For withdrawals (`route = None`), `old_route` is used to populate the original peer's IP,
/// BGP Identifier, and ASN in the Per-Peer Header.
pub fn encode_route_monitoring(
    router_id: Ipv4Addr,
    prefix: NetAddr,
    route: Option<&RouteEntry>,
    old_route: Option<&RouteEntry>,
) -> Option<Vec<u8>> {
    encode_route_monitoring_with_as(router_id, 0, prefix, route, old_route)
}

pub fn encode_route_monitoring_with_as(
    router_id: Ipv4Addr,
    local_as: u32,
    prefix: NetAddr,
    route: Option<&RouteEntry>,
    old_route: Option<&RouteEntry>,
) -> Option<Vec<u8>> {
    let (peer_ip, peer_bgp_id, peer_as) =
        extract_peer_meta(router_id, local_as, route.or(old_route));
    let mut payload = Vec::new();
    push_per_peer_header(&mut payload, peer_ip, peer_bgp_id, peer_as);
    let update = build_update(router_id, prefix, route);
    payload.extend(encode_message(&BgpMessage::Update(update), true).ok()?);
    Some(encode_bmp_message(BMP_TYPE_ROUTE_MONITORING, &payload))
}

/// The UPDATE that announces `route`, or withdraws `prefix` if there is none.
fn build_update(router_id: Ipv4Addr, prefix: NetAddr, route: Option<&RouteEntry>) -> UpdateMessage {
    match route {
        Some(r) => {
            let origin = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpOrigin) {
                Some(ExtAttrValue::U32(1)) => BgpOrigin::Egp,
                Some(ExtAttrValue::U32(2)) => BgpOrigin::Incomplete,
                _ => BgpOrigin::Igp,
            };
            let mut attrs = vec![PathAttribute::Origin(origin)];
            let as_segs = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
                Some(ExtAttrValue::AsPath(segs)) => segs.clone(),
                _ => Vec::new(),
            };
            attrs.push(PathAttribute::AsPath(as_segs));
            if let Some(ExtAttrValue::U32(lp)) = r.attrs.ext_attrs.get(&ExtAttrKey::BgpLocalPref) {
                attrs.push(PathAttribute::LocalPref(*lp));
            }
            if let Some(ExtAttrValue::U32(med)) = r.attrs.ext_attrs.get(&ExtAttrKey::BgpMed) {
                attrs.push(PathAttribute::Med(*med));
            }
            // BMP-5: Preserve ATOMIC_AGGREGATE, AGGREGATOR, Extended Communities, ORIGINATOR_ID,
            // CLUSTER_LIST, OTC, and unknown transitive attributes in BMP UPDATE frames
            if matches!(
                r.attrs.ext_attrs.get(&ExtAttrKey::BgpAtomicAggregate),
                Some(ExtAttrValue::Bool(true))
            ) {
                attrs.push(PathAttribute::AtomicAggregate);
            }
            if let Some(ExtAttrValue::Aggregator(asn, ip)) =
                r.attrs.ext_attrs.get(&ExtAttrKey::BgpAggregator)
            {
                attrs.push(PathAttribute::Aggregator { asn: *asn, ip: *ip });
            }
            if let Some(ExtAttrValue::Communities(comms)) =
                r.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity)
                && !comms.is_empty()
            {
                attrs.push(PathAttribute::Communities(comms.clone()));
            }
            if let Some(ExtAttrValue::ExtCommunities(ecomms)) =
                r.attrs.ext_attrs.get(&ExtAttrKey::BgpExtCommunity)
                && !ecomms.is_empty()
            {
                attrs.push(PathAttribute::ExtCommunities(ecomms.clone()));
            }
            if let Some(ExtAttrValue::LargeCommunities(lcomms)) =
                r.attrs.ext_attrs.get(&ExtAttrKey::BgpLargeCommunity)
                && !lcomms.is_empty()
            {
                attrs.push(PathAttribute::LargeCommunities(lcomms.clone()));
            }
            if let Some(ExtAttrValue::Ipv4(oid)) =
                r.attrs.ext_attrs.get(&ExtAttrKey::BgpOriginatorId)
            {
                attrs.push(PathAttribute::OriginatorId(*oid));
            }
            if let Some(ExtAttrValue::Ipv4List(cl)) =
                r.attrs.ext_attrs.get(&ExtAttrKey::BgpClusterList)
                && !cl.is_empty()
            {
                attrs.push(PathAttribute::ClusterList(cl.clone()));
            }
            if let Some(ExtAttrValue::U32(otc)) = r.attrs.ext_attrs.get(&ExtAttrKey::BgpOtc) {
                attrs.push(PathAttribute::Otc(*otc));
            }
            if let Some(ExtAttrValue::RawAttrs(raw)) =
                r.attrs.ext_attrs.get(&ExtAttrKey::BgpUnknownTransitive)
            {
                for (flags, type_code, data) in raw {
                    attrs.push(PathAttribute::Unknown {
                        flags: *flags,
                        type_code: *type_code,
                        data: data.clone(),
                    });
                }
            }

            // BMP-2: Prefer the original BGP NEXT_HOP over recursively resolved IGP gateway!
            let orig_bgp_nh = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHop) {
                Some(ExtAttrValue::Ip(ip)) => Some(*ip),
                Some(ExtAttrValue::Ipv4(v4)) => Some(IpAddr::V4(*v4)),
                _ => None,
            };

            match prefix {
                NetAddr::V4(v4) => {
                    let gw = match orig_bgp_nh {
                        Some(IpAddr::V4(ip)) => ip,
                        _ => match &r.attrs.dest {
                            RouteDest::Unicast(nhs) => nhs
                                .first()
                                .and_then(|n| match n.gateway {
                                    Some(IpAddr::V4(ip)) => Some(ip),
                                    _ => None,
                                })
                                .unwrap_or(router_id),
                            _ => router_id,
                        },
                    };
                    attrs.push(PathAttribute::NextHop(gw));
                    UpdateMessage {
                        withdrawn_routes: Vec::new(),
                        withdrawn_path_ids: Vec::new(),
                        attributes: attrs,
                        nlri: vec![v4],
                        nlri_path_ids: Vec::new(),
                    }
                }
                NetAddr::V6(_) => {
                    let gw = orig_bgp_nh
                        .filter(|ip| ip.is_ipv6())
                        .or_else(|| match &r.attrs.dest {
                            RouteDest::Unicast(nhs) => nhs.first().and_then(|n| n.gateway),
                            _ => None,
                        })
                        .unwrap_or(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
                    attrs.push(PathAttribute::MpReachNlri {
                        afi: AFI_IPV6,
                        safi: SAFI_UNICAST,
                        nexthop: gw,
                        nexthop_ll: None,
                        nlri: vec![prefix],
                        path_ids: Vec::new(),
                    });
                    UpdateMessage {
                        withdrawn_routes: Vec::new(),
                        withdrawn_path_ids: Vec::new(),
                        attributes: attrs,
                        nlri: Vec::new(),
                        nlri_path_ids: Vec::new(),
                    }
                }
            }
        }
        None => {
            match prefix {
                NetAddr::V4(v4) => UpdateMessage {
                    withdrawn_routes: vec![v4],
                    withdrawn_path_ids: Vec::new(),
                    attributes: Vec::new(),
                    nlri: Vec::new(),
                    nlri_path_ids: Vec::new(),
                },
                NetAddr::V6(_) => UpdateMessage {
                    withdrawn_routes: Vec::new(),
                    withdrawn_path_ids: Vec::new(),
                    attributes: vec![PathAttribute::MpUnreachNlri {
                        afi: AFI_IPV6,
                        safi: SAFI_UNICAST,
                        withdrawn: vec![prefix],
                        path_ids: Vec::new(),
                    }],
                    nlri: Vec::new(),
                    nlri_path_ids: Vec::new(),
                },
            }
        }
    }
}

/// The Loc-RIB of one table, which RFC 9069 reports like a peer of its own.
struct LocRib {
    router_id: Ipv4Addr,
    local_as: u32,
    family: AddrFamily,
    /// Zero for the default tables, else a value of its own for each table.
    distinguisher: u64,
    name: String,
    routes: HashMap<NetAddr, RouteEntry>,
}

impl LocRib {
    fn new(router_id: Ipv4Addr, local_as: u32, family: AddrFamily, table: &str) -> Self {
        let is_default = matches!(table, "master4" | "master6");
        Self {
            router_id,
            local_as,
            family,
            distinguisher: if is_default {
                0
            } else {
                // FNV-1a: must not change between restarts.
                table.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
                    (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
                })
            },
            name: if is_default { "global" } else { table }.to_string(),
            routes: HashMap::new(),
        }
    }

    fn message(&self, msg_type: u8, body: &[u8]) -> Vec<u8> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut payload = vec![3, 0]; // Loc-RIB Instance Peer, not filtered
        payload.extend_from_slice(&self.distinguisher.to_be_bytes());
        payload.extend_from_slice(&[0; 16]); // Peer Address
        payload.extend_from_slice(&self.local_as.to_be_bytes());
        payload.extend_from_slice(&self.router_id.octets());
        payload.extend_from_slice(&(now.as_secs() as u32).to_be_bytes());
        payload.extend_from_slice(&now.subsec_micros().to_be_bytes());
        payload.extend_from_slice(body);
        encode_bmp_message(msg_type, &payload)
    }

    /// VRF/Table Name TLV
    fn name_tlv(&self) -> Vec<u8> {
        let end = self.name.floor_char_boundary(255);
        let mut tlv = vec![0, 3, 0, end as u8];
        tlv.extend_from_slice(&self.name.as_bytes()[..end]);
        tlv
    }

    fn peer_up(&self) -> Option<Vec<u8>> {
        let open = BgpMessage::Open(OpenMessage {
            version: 4,
            my_as: u16::try_from(self.local_as).unwrap_or(23456),
            hold_time: 0,
            bgp_id: self.router_id,
            capabilities: vec![
                BgpCapability::Multiprotocol {
                    afi: match self.family {
                        AddrFamily::Ipv4 => AFI_IPV4,
                        AddrFamily::Ipv6 => AFI_IPV6,
                    },
                    safi: SAFI_UNICAST,
                },
                BgpCapability::FourOctetAsn(self.local_as),
            ],
        });
        let open = encode_message(&open, true).ok()?;
        let mut body = vec![0; 16 + 2 + 2]; // Local Address and both ports do not apply
        body.extend_from_slice(&open);
        body.extend_from_slice(&open);
        body.extend(self.name_tlv());
        Some(self.message(BMP_TYPE_PEER_UP, &body))
    }

    fn peer_down(&self) -> Vec<u8> {
        let mut body = vec![BMP_PEER_DOWN_LOCAL_TLV];
        body.extend(self.name_tlv());
        self.message(BMP_TYPE_PEER_DOWN, &body)
    }

    fn route_monitoring(&self, prefix: NetAddr) -> Option<Vec<u8>> {
        let update = build_update(self.router_id, prefix, self.routes.get(&prefix));
        let update = encode_message(&BgpMessage::Update(update), true).ok()?;
        Some(self.message(BMP_TYPE_ROUTE_MONITORING, &update))
    }

    /// Everything a collector needs to know when it connects.
    async fn send_all(&self, stream: &mut TcpStream) -> std::io::Result<()> {
        let end = encode_message(&BgpMessage::Update(end_of_rib(self.family)), true).ok();
        let end = end.map(|m| self.message(BMP_TYPE_ROUTE_MONITORING, &m));
        let routes = self.routes.keys().filter_map(|&p| self.route_monitoring(p));
        for frame in self.peer_up().into_iter().chain(routes).chain(end) {
            write_bmp_timeout(stream, &frame).await?;
        }
        Ok(())
    }

    fn record(&mut self, prefix: NetAddr, best: Option<&RouteEntry>) {
        match best {
            Some(r) => self.routes.insert(prefix, r.clone()),
            None => self.routes.remove(&prefix),
        };
    }
}

/// The last messages before closing the connection.
async fn terminate(stream: &mut TcpStream, loc_rib: Option<&LocRib>) {
    if let Some(l) = loc_rib {
        let _ = write_bmp_timeout(stream, &l.peer_down()).await;
    }
    let _ = write_bmp_timeout(stream, &encode_termination()).await;
}

#[derive(Debug, Clone)]
pub struct BmpConfig {
    pub name: String,
    pub table: String,
    pub collector: SocketAddr,
    pub sys_name: String,
    /// Optional local BGP ASN reported in RFC 7854 `Peer Up` Sent OPEN (`my_as`).
    pub local_as: Option<u32>,
    /// Also report the best routes of `table`, whatever their source, as a Loc-RIB (RFC 9069).
    pub loc_rib: bool,
}

pub struct BmpProtocol {
    cfg: BmpConfig,
}

impl BmpProtocol {
    pub fn new(cfg: BmpConfig) -> Self {
        Self { cfg }
    }
}

#[async_trait]
impl Protocol for BmpProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Bmp
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: self.cfg.name.clone(),
            export_enabled: true,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let mut sent_events = 0u64;
        // Local mirror of live RIB routes, kept fresh even while disconnected so BMP never
        // stalls the RIB export channel and can replay a full snapshot upon every reconnect.
        let mut current_routes: HashMap<NetAddr, RouteEntry> = HashMap::new();
        let mut loc_rib = match ctx.tables.get(&self.cfg.table).await {
            Some(table) if self.cfg.loc_rib => Some(LocRib::new(
                ctx.router_id,
                self.cfg.local_as.unwrap_or(0),
                table.family(),
                &self.cfg.table,
            )),
            _ => None,
        };

        'outer: loop {
            let mut retry_delay = tokio::time::interval(Duration::from_secs(3));
            retry_delay.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut stream = loop {
                tokio::select! {
                    _ = ctx.cancel.cancelled() => break 'outer,
                    ev = ctx.channel.recv_event() => {
                        let Some(ev) = ev else { break 'outer; };
                        if let RouteEvent::RouteChanged { prefix, new, .. } = ev {
                            if let Some(l) = &mut loc_rib {
                                l.record(prefix, new.as_ref());
                            }
                            // BMP-3: Only mirror BGP-sourced routes (skip Static/OSPF/Direct/Kernel)
                            match new.filter(|r| r.attrs.source == RouteSource::Bgp) {
                                Some(r) => { current_routes.insert(prefix, r); }
                                None => { current_routes.remove(&prefix); }
                            }
                        }
                    }
                    _ = retry_delay.tick() => {
                        // BMP-1: Bounded connect timeout so unreachable collectors never block shutdown/commands
                        match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(self.cfg.collector)).await {
                            Ok(Ok(s)) => break s,
                            Ok(Err(err)) => {
                                debug!(protocol = %self.cfg.name, collector = %self.cfg.collector, error = %err, "BMP connect failed, retrying");
                            }
                            Err(_) => {
                                debug!(protocol = %self.cfg.name, collector = %self.cfg.collector, "BMP connect timed out, retrying");
                            }
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ProtoCmd::GetStatus(reply)) => {
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Bmp,
                                    table: self.cfg.table.clone(),
                                    state: ProtoState::Start,
                                    info: format!("Connecting {}", self.cfg.collector),
                                    since,
                                });
                            }
                            Some(ProtoCmd::Reload(reply)) => { let _ = reply.send(Ok(())); }
                            Some(ProtoCmd::Shutdown) | None => break 'outer,
                        }
                    }
                }
            };

            info!(protocol = %self.cfg.name, collector = %self.cfg.collector, "BMP collector connected");
            let local_sock_ip = stream
                .local_addr()
                .map(|a| a.ip())
                .unwrap_or(IpAddr::V4(ctx.router_id));
            let init_frame = encode_initiation(&self.cfg.sys_name, "Iris Routing Daemon");
            if write_bmp_timeout(&mut stream, &init_frame).await.is_err() {
                continue;
            }
            if let Some(l) = &loc_rib
                && l.send_all(&mut stream).await.is_err()
            {
                continue;
            }

            // REV-30 / REV-32: Subscribe to real BGP session Up/Down lifecycle events so:
            // - Peer Up carries actual wire OPEN frames & real TCP ports.
            // - Peer Down is ONLY emitted when a BGP session truly drops.
            // - Route withdrawals for an already-down peer NEVER synthesize a fake Peer Up or
            //   redundant withdraw (RFC 7854 §4.9: Peer Down already invalidates all peer routes).
            // - Broadcast lag triggers a full snapshot diff resync so no Up/Down is ever lost.
            let (active_sessions, mut bgp_sess_rx) = ctx.bgp_sessions.snapshot_and_subscribe();
            let mut announced_peers: HashMap<(IpAddr, Ipv4Addr), u32> = HashMap::new();
            let mut replay_peer_families: HashMap<(IpAddr, Ipv4Addr, u32), HashSet<AddrFamily>> =
                HashMap::new();

            let local_as = self.cfg.local_as.unwrap_or(0);
            let mut replay_ok = true;
            for sess in &active_sessions {
                let pkey = (sess.peer_addr, sess.peer_bgp_id);
                if announced_peers.insert(pkey, sess.peer_as).is_none() {
                    let up = encode_peer_up_from_session(ctx.router_id, sess);
                    if write_bmp_timeout(&mut stream, &up).await.is_err() {
                        replay_ok = false;
                        break;
                    }
                    let default_fam = match sess.peer_addr {
                        IpAddr::V4(_) => AddrFamily::Ipv4,
                        IpAddr::V6(_) => AddrFamily::Ipv6,
                    };
                    replay_peer_families
                        .entry((sess.peer_addr, sess.peer_bgp_id, sess.peer_as))
                        .or_default()
                        .insert(default_fam);
                }
            }
            // Replay mirrored routes on every new connection / reconnect
            if replay_ok {
                let real_sessions_mode = ctx.bgp_sessions.has_ever_seen_sessions();
                for (prefix, route) in &current_routes {
                    let peer_meta = extract_peer_meta(ctx.router_id, local_as, Some(route));
                    let pkey = (peer_meta.0, peer_meta.1);
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        announced_peers.entry(pkey)
                    {
                        if real_sessions_mode {
                            // Peer's real BGP session is not Established -> skip stale route
                            continue;
                        }
                        if let Some(up) = encode_peer_up(
                            ctx.router_id,
                            local_sock_ip,
                            local_as,
                            peer_meta.0,
                            peer_meta.1,
                            peer_meta.2,
                        ) {
                            if write_bmp_timeout(&mut stream, &up).await.is_err() {
                                replay_ok = false;
                                break;
                            }
                            e.insert(peer_meta.2);
                        }
                    }
                    if let Some(frame) = encode_route_monitoring_with_as(
                        ctx.router_id,
                        local_as,
                        *prefix,
                        Some(route),
                        None,
                    ) {
                        if write_bmp_timeout(&mut stream, &frame).await.is_err() {
                            replay_ok = false;
                            break;
                        }
                        replay_peer_families
                            .entry(peer_meta)
                            .or_default()
                            .insert(prefix.family());
                        sent_events += 1;
                    }
                }
            }
            // REV-20 / RFC 7854 §5: Emit End-of-RIB marker per peer/family after initial replay
            if replay_ok {
                for ((pip, pbid, pas), families) in replay_peer_families {
                    for fam in families {
                        if let Some(eor) = encode_end_of_rib(pip, pbid, pas, fam)
                            && write_bmp_timeout(&mut stream, &eor).await.is_err()
                        {
                            replay_ok = false;
                            break;
                        }
                    }
                    if !replay_ok {
                        break;
                    }
                }
            }
            if !replay_ok {
                continue;
            }

            // REV-36: After emitting Peer Up for a (re)connected peer (e.g. Graceful Restart
            // reconnect where the RIB preserved unchanged routes without emitting new RouteChanged
            // events), replay all currently mirrored routes belonging to that peer plus End-of-RIB.
            #[allow(clippy::too_many_arguments)]
            async fn replay_peer_routes(
                router_id: Ipv4Addr,
                local_as: u32,
                peer_addr: IpAddr,
                peer_bgp_id: Ipv4Addr,
                peer_as: u32,
                current_routes: &HashMap<NetAddr, RouteEntry>,
                stream: &mut TcpStream,
                sent_events: &mut u64,
            ) -> bool {
                let mut replayed_families: HashSet<AddrFamily> = HashSet::new();
                for (prefix, route) in current_routes {
                    let meta = extract_peer_meta(router_id, local_as, Some(route));
                    if (meta.0, meta.1) != (peer_addr, peer_bgp_id) {
                        continue;
                    }
                    if let Some(frame) = encode_route_monitoring_with_as(
                        router_id,
                        local_as,
                        *prefix,
                        Some(route),
                        None,
                    ) {
                        if write_bmp_timeout(stream, &frame).await.is_err() {
                            return false;
                        }
                        replayed_families.insert(prefix.family());
                        *sent_events += 1;
                    }
                }
                // RFC 7854 §5 / REV-37: Always emit End-of-RIB after Peer Up (matching BIRD),
                // even on an initial Peer Up when no routes are present yet for this peer.
                if replayed_families.is_empty() {
                    let default_fam = match peer_addr {
                        IpAddr::V4(_) => AddrFamily::Ipv4,
                        IpAddr::V6(_) => AddrFamily::Ipv6,
                    };
                    replayed_families.insert(default_fam);
                }
                for fam in replayed_families {
                    if let Some(eor) = encode_end_of_rib(peer_addr, peer_bgp_id, peer_as, fam)
                        && write_bmp_timeout(stream, &eor).await.is_err()
                    {
                        return false;
                    }
                }
                true
            }

            // Helper closure-style resync for `BgpSessionRegistry` broadcast lag (REV-32 / REV-36)
            #[allow(clippy::too_many_arguments)]
            async fn resync_bmp_sessions(
                router_id: Ipv4Addr,
                local_as: u32,
                ctx: &ProtocolContext,
                stream: &mut TcpStream,
                announced_peers: &mut HashMap<(IpAddr, Ipv4Addr), u32>,
                current_routes: &HashMap<NetAddr, RouteEntry>,
                sent_events: &mut u64,
                bgp_sess_rx: &mut tokio::sync::broadcast::Receiver<BgpSessionEvent>,
            ) -> bool {
                let (live_sessions, new_rx) = ctx.bgp_sessions.snapshot_and_subscribe();
                *bgp_sess_rx = new_rx;
                let live_map: HashMap<(IpAddr, Ipv4Addr), &BgpSessionInfo> = live_sessions
                    .iter()
                    .map(|s| ((s.peer_addr, s.peer_bgp_id), s))
                    .collect();

                // 1. Emit Peer Down for any previously announced peer no longer live
                let gone: Vec<((IpAddr, Ipv4Addr), u32)> = announced_peers
                    .iter()
                    .filter(|(k, _)| !live_map.contains_key(*k))
                    .map(|(&k, &pas)| (k, pas))
                    .collect();
                for (pkey, pas) in gone {
                    announced_peers.remove(&pkey);
                    let down = encode_peer_down(
                        pkey.0,
                        pkey.1,
                        pas,
                        BMP_PEER_DOWN_REMOTE_NO_NOTIFY,
                    );
                    if write_bmp_timeout(stream, &down).await.is_err() {
                        return false;
                    }
                }

                // 2. Emit Peer Up + replay any preserved routes for newly live peers (REV-36)
                for (pkey, info) in live_map {
                    if announced_peers.insert(pkey, info.peer_as).is_none() {
                        let up = encode_peer_up_from_session(router_id, info);
                        if write_bmp_timeout(stream, &up).await.is_err() {
                            return false;
                        }
                        if !replay_peer_routes(
                            router_id,
                            local_as,
                            info.peer_addr,
                            info.peer_bgp_id,
                            info.peer_as,
                            current_routes,
                            stream,
                            sent_events,
                        )
                        .await
                        {
                            return false;
                        }
                    }
                }
                true
            }

            async fn apply_session_event(
                router_id: Ipv4Addr,
                local_as: u32,
                ev: BgpSessionEvent,
                stream: &mut TcpStream,
                announced_peers: &mut HashMap<(IpAddr, Ipv4Addr), u32>,
                current_routes: &HashMap<NetAddr, RouteEntry>,
                sent_events: &mut u64,
            ) -> bool {
                match ev {
                    BgpSessionEvent::Up(info) => {
                        let pkey = (info.peer_addr, info.peer_bgp_id);
                        if announced_peers.insert(pkey, info.peer_as).is_none() {
                            let up = encode_peer_up_from_session(router_id, &info);
                            if write_bmp_timeout(stream, &up).await.is_err() {
                                return false;
                            }
                            if !replay_peer_routes(
                                router_id,
                                local_as,
                                info.peer_addr,
                                info.peer_bgp_id,
                                info.peer_as,
                                current_routes,
                                stream,
                                sent_events,
                            )
                            .await
                            {
                                return false;
                            }
                        }
                    }
                    BgpSessionEvent::Down {
                        peer_addr,
                        peer_bgp_id,
                        peer_as,
                        reason,
                        notify_pdu,
                        ..
                    } => {
                        let pkey = (peer_addr, peer_bgp_id);
                        if announced_peers.remove(&pkey).is_some() {
                            let down = encode_peer_down_with_notify(
                                peer_addr,
                                peer_bgp_id,
                                peer_as,
                                reason,
                                notify_pdu.as_deref(),
                            );
                            if write_bmp_timeout(stream, &down).await.is_err() {
                                return false;
                            }
                        }
                    }
                }
                true
            }

            // REV-39: Drain all queued BGP session events (including lag resync) before processing
            // a route delta or emitting BMP Termination on shutdown.
            #[allow(clippy::too_many_arguments)]
            async fn drain_session_events(
                router_id: Ipv4Addr,
                local_as: u32,
                ctx: &ProtocolContext,
                stream: &mut TcpStream,
                announced_peers: &mut HashMap<(IpAddr, Ipv4Addr), u32>,
                current_routes: &HashMap<NetAddr, RouteEntry>,
                sent_events: &mut u64,
                bgp_sess_rx: &mut tokio::sync::broadcast::Receiver<BgpSessionEvent>,
            ) -> bool {
                loop {
                    match bgp_sess_rx.try_recv() {
                        Ok(sev) => {
                            if !apply_session_event(
                                router_id,
                                local_as,
                                sev,
                                stream,
                                announced_peers,
                                current_routes,
                                sent_events,
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                            if !resync_bmp_sessions(
                                router_id,
                                local_as,
                                ctx,
                                stream,
                                announced_peers,
                                current_routes,
                                sent_events,
                                bgp_sess_rx,
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        Err(
                            tokio::sync::broadcast::error::TryRecvError::Empty
                            | tokio::sync::broadcast::error::TryRecvError::Closed,
                        ) => return true,
                    }
                }
            }

            loop {
                tokio::select! {
                    _ = ctx.cancel.cancelled() => {
                        let _ = drain_session_events(
                            ctx.router_id,
                            local_as,
                            &ctx,
                            &mut stream,
                            &mut announced_peers,
                            &current_routes,
                            &mut sent_events,
                            &mut bgp_sess_rx,
                        )
                        .await;
                        terminate(&mut stream, loc_rib.as_ref()).await;
                        break 'outer;
                    }
                    sess_ev = bgp_sess_rx.recv() => {
                        match sess_ev {
                            Ok(ev) => {
                                if !apply_session_event(
                                    ctx.router_id,
                                    local_as,
                                    ev,
                                    &mut stream,
                                    &mut announced_peers,
                                    &current_routes,
                                    &mut sent_events,
                                )
                                .await
                                {
                                    warn!(protocol = %self.cfg.name, "BMP session event write failed, reconnecting");
                                    break;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                warn!(protocol = %self.cfg.name, skipped, "REV-32: BMP session event receiver lagged -> resyncing from live BGP snapshot");
                                if !resync_bmp_sessions(
                                    ctx.router_id,
                                    local_as,
                                    &ctx,
                                    &mut stream,
                                    &mut announced_peers,
                                    &current_routes,
                                    &mut sent_events,
                                    &mut bgp_sess_rx,
                                )
                                .await
                                {
                                    warn!(protocol = %self.cfg.name, "BMP session resync write failed, reconnecting");
                                    break;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {}
                        }
                    }
                    ev = ctx.channel.recv_event() => {
                        let Some(ev) = ev else { break 'outer; };
                        // REV-32: Drain any queued BGP session Up/Down events BEFORE processing
                        // route changes so `announced_peers` always reflects true session state!
                        if !drain_session_events(
                            ctx.router_id,
                            local_as,
                            &ctx,
                            &mut stream,
                            &mut announced_peers,
                            &current_routes,
                            &mut sent_events,
                            &mut bgp_sess_rx,
                        )
                        .await
                        {
                            warn!(protocol = %self.cfg.name, "BMP session drain write failed, reconnecting");
                            break;
                        }

                        if let RouteEvent::RouteChanged { prefix, old, new } = ev {
                            if let Some(l) = &mut loc_rib {
                                l.record(prefix, new.as_ref());
                                if let Some(frame) = l.route_monitoring(prefix) {
                                    if let Err(err) = write_bmp_timeout(&mut stream, &frame).await {
                                        warn!(protocol = %self.cfg.name, error = %err, "BMP write failed, reconnecting");
                                        break;
                                    }
                                    sent_events += 1;
                                }
                            }
                            // BMP-3: Filter to BGP-sourced routes only
                            let new_bgp = new.filter(|r| r.attrs.source == RouteSource::Bgp);
                            let old_bgp_ev = old.filter(|r| r.attrs.source == RouteSource::Bgp);
                            let prev_entry = match &new_bgp {
                                Some(r) => current_routes.insert(prefix, r.clone()),
                                None => current_routes.remove(&prefix),
                            };
                            let old_ref = old_bgp_ev.as_ref().or(prev_entry.as_ref());

                            // Ignore coalesced no-op deltas or non-BGP route events
                            if new_bgp.is_none() && old_ref.is_none() {
                                continue;
                            }

                            let real_sessions_mode = ctx.bgp_sessions.has_ever_seen_sessions();

                            // If optimal path switched from Peer A -> Peer B, withdraw from Peer A
                            // ONLY if Peer A is still Up (if Peer A already sent Peer Down, RFC 7854
                            // already invalidated all of Peer A's routes — NEVER send a fake Peer Up!).
                            if let (Some(old_r), Some(new_r)) = (old_ref, new_bgp.as_ref()) {
                                let old_meta = extract_peer_meta(ctx.router_id, local_as, Some(old_r));
                                let new_meta = extract_peer_meta(ctx.router_id, local_as, Some(new_r));
                                if (old_meta.0, old_meta.1) != (new_meta.0, new_meta.1) {
                                    let old_pkey = (old_meta.0, old_meta.1);
                                    if announced_peers.contains_key(&old_pkey)
                                        && let Some(wd) = encode_route_monitoring_with_as(
                                            ctx.router_id,
                                            local_as,
                                            prefix,
                                            None,
                                            Some(old_r),
                                        )
                                    {
                                        if let Err(err) = write_bmp_timeout(&mut stream, &wd).await {
                                            warn!(protocol = %self.cfg.name, error = %err, "BMP withdraw write failed, reconnecting");
                                            break;
                                        }
                                        sent_events += 1;
                                    }
                                }
                            }

                            let peer_meta = extract_peer_meta(
                                ctx.router_id,
                                local_as,
                                new_bgp.as_ref().or(old_ref),
                            );
                            let pkey = (peer_meta.0, peer_meta.1);

                            if new_bgp.is_none() {
                                // REV-32: Pure withdrawal. NEVER emit a fake Peer Up for a peer
                                // that is already Down (Peer Down already invalidated its routes!).
                                if !announced_peers.contains_key(&pkey) {
                                    continue;
                                }
                            } else if let std::collections::hash_map::Entry::Vacant(e) =
                                announced_peers.entry(pkey)
                            {
                                // Announcement for a peer not yet in `announced_peers`:
                                // - With real BGP sessions active, only real Peer Up transitions
                                //   may bring a peer online (skip stale events for Down sessions).
                                // - Without any BGP sessions (standalone synthetic RIB test), emit
                                //   fallback Peer Up once before announcing.
                                if real_sessions_mode {
                                    continue;
                                }
                                if let Some(up) = encode_peer_up(
                                    ctx.router_id,
                                    local_sock_ip,
                                    local_as,
                                    peer_meta.0,
                                    peer_meta.1,
                                    peer_meta.2,
                                ) {
                                    if let Err(err) = write_bmp_timeout(&mut stream, &up).await {
                                        warn!(protocol = %self.cfg.name, error = %err, "BMP Peer Up write failed, reconnecting");
                                        break;
                                    }
                                    e.insert(peer_meta.2);
                                }
                            }

                            if let Some(frame) = encode_route_monitoring_with_as(
                                ctx.router_id,
                                local_as,
                                prefix,
                                new_bgp.as_ref(),
                                old_ref,
                            ) {
                                if let Err(err) = write_bmp_timeout(&mut stream, &frame).await {
                                    warn!(protocol = %self.cfg.name, error = %err, "BMP write failed, reconnecting");
                                    break;
                                }
                                sent_events += 1;
                            }
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ProtoCmd::GetStatus(reply)) => {
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Bmp,
                                    table: self.cfg.table.clone(),
                                    state: ProtoState::Up,
                                    info: format!("Connected {} ({sent_events} msgs)", self.cfg.collector),
                                    since,
                                });
                            }
                            Some(ProtoCmd::Reload(reply)) => { let _ = reply.send(Ok(())); }
                            Some(ProtoCmd::Shutdown) | None => {
                                let _ = drain_session_events(
                                    ctx.router_id,
                                    local_as,
                                    &ctx,
                                    &mut stream,
                                    &mut announced_peers,
                                    &current_routes,
                                    &mut sent_events,
                                    &mut bgp_sess_rx,
                                )
                                .await;
                                terminate(&mut stream, loc_rib.as_ref()).await;
                                break 'outer;
                            }
                        }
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
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{AddrFamily, RouteAttrs, RouteSource, RouteSourceId};
    use std::str::FromStr;
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn bmp_streams_initiation_and_route_monitoring_to_collector() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let collector_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 6];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], BMP_VERSION);
            assert_eq!(hdr[5], BMP_TYPE_INITIATION);
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; len - 6];
            sock.read_exact(&mut body).await.unwrap();

            // Next frame should be Peer Up Notification (RFC 7854 §4.10)
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], BMP_VERSION);
            assert_eq!(hdr[5], BMP_TYPE_PEER_UP);
            let pu_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut pu_body = vec![0u8; pu_len - 6];
            sock.read_exact(&mut pu_body).await.unwrap();

            // Followed by Route Monitoring
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], BMP_VERSION);
            assert_eq!(hdr[5], BMP_TYPE_ROUTE_MONITORING);
        });

        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let table = daemon
            .create_table("master4", AddrFamily::Ipv4)
            .await
            .unwrap();

        let bmp = BmpProtocol::new(BmpConfig {
            name: "bmp1".into(),
            table: "master4".into(),
            collector: addr,
            sys_name: "iris-test".into(),
            local_as: Some(65000),
            loc_rib: false,
        });
        daemon.spawn_protocol(Box::new(bmp)).await.unwrap();

        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("src1")
            })
            .await
            .unwrap();
        // BMP-3: Non-BGP (Static) route must NOT be exported to BMP collector
        ch.update(RouteEntry::new(
            NetAddr::from_str("198.51.100.0/24").unwrap(),
            RouteSourceId::new("static1", 0),
            Arc::new(RouteAttrs::new(
                200,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        ))
        .await
        .unwrap();

        let mut bgp_attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        bgp_attrs.from = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        bgp_attrs.ext_attrs.insert(
            ExtAttrKey::BgpNextHop,
            ExtAttrValue::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        );
        ch.update(RouteEntry::new(
            NetAddr::from_str("203.0.113.0/24").unwrap(),
            RouteSourceId::new("bgp1", 0),
            Arc::new(bgp_attrs),
        ))
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(2), collector_task)
            .await
            .unwrap()
            .unwrap();
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn loc_rib_is_reported_with_routes_of_any_source() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_id = Ipv4Addr::new(10, 0, 0, 9);
        let daemon = IrisDaemon::new(router_id, Arc::new(MemoryKernelBackend::new()));
        let table = daemon.create_table("cust4", AddrFamily::Ipv4).await.unwrap();
        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("static1")
            })
            .await
            .unwrap();
        let route = |prefix: &str| {
            let attrs = RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole);
            RouteEntry::new(
                prefix.parse().unwrap(),
                RouteSourceId::new("static1", 0),
                Arc::new(attrs),
            )
        };
        ch.update(route("192.0.2.0/24")).await.unwrap();
        daemon
            .spawn_protocol(Box::new(BmpProtocol::new(BmpConfig {
                name: "bmp".into(),
                table: "cust4".into(),
                collector: listener.local_addr().unwrap(),
                sys_name: "iris".into(),
                local_as: Some(65001),
                loc_rib: true,
            })))
            .await
            .unwrap();
        let (mut sock, _) = listener.accept().await.unwrap();
        // Message type and body after the common header
        let mut next = async || {
            let mut hdr = [0u8; 6];
            sock.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; len - 6];
            sock.read_exact(&mut body).await.unwrap();
            (hdr[5], body)
        };
        let update = |body: &[u8]| {
            let pdu = &body[42..];
            match iris_bgp::packet::decode_body(pdu[18], &pdu[19..], true).unwrap() {
                BgpMessage::Update(u) => u,
                other => panic!("expected UPDATE, got {other:?}"),
            }
        };

        assert_eq!(next().await.0, BMP_TYPE_INITIATION);
        let (kind, up) = next().await;
        assert_eq!((kind, up[0], up[1]), (BMP_TYPE_PEER_UP, 3, 0));
        assert_ne!(up[2..10], [0; 8], "not the default table");
        assert_eq!(up[10..26], [0; 16]);
        assert_eq!(up[26..30], 65001u32.to_be_bytes());
        assert_eq!(up[30..34], router_id.octets());
        assert!(up.ends_with(b"\0\x03\0\x05cust4"));

        // The route may already be there or follow after End-of-RIB.
        let first = [next().await, next().await].map(|(kind, body)| {
            assert_eq!((kind, body[0]), (BMP_TYPE_ROUTE_MONITORING, 3));
            update(&body).nlri.len()
        });
        assert_eq!(first.iter().sum::<usize>(), 1);

        ch.update(route("198.51.100.0/24")).await.unwrap();
        assert_eq!(update(&next().await.1).nlri[0].to_string(), "198.51.100.0/24");
        ch.withdraw("198.51.100.0/24".parse().unwrap(), RouteSourceId::new("static1", 0))
            .await
            .unwrap();
        let gone = update(&next().await.1).withdrawn_routes;
        assert_eq!(gone[0].to_string(), "198.51.100.0/24");

        daemon.shutdown().await;
        let (kind, down) = next().await;
        assert_eq!((kind, down[42]), (BMP_TYPE_PEER_DOWN, BMP_PEER_DOWN_LOCAL_TLV));
        assert_eq!(next().await.0, BMP_TYPE_TERMINATION);
    }

    #[test]
    fn rev20_bmp_peer_up_capabilities_eor_and_peer_down() {
        let up = encode_peer_up(
            Ipv4Addr::new(10, 0, 0, 1),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            65001,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            Ipv4Addr::new(10, 0, 0, 2),
            4_200_000_002,
        )
        .expect("Peer Up encodes");
        assert_eq!(up[5], BMP_TYPE_PEER_UP);
        // Sent OPEN starts at offset 6 (hdr) + 42 (per-peer) + 20 (local addr + ports) = 68
        // Byte 68 + 28 = opt_param_len of Sent OPEN -> must be non-zero (carries real capabilities!)
        assert!(up[68 + 28] > 0, "REV-20: Sent OPEN must carry BGP capabilities");

        let eor = encode_end_of_rib(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            Ipv4Addr::new(10, 0, 0, 2),
            65002,
            AddrFamily::Ipv4,
        )
        .expect("EoR encodes");
        assert_eq!(eor[5], BMP_TYPE_ROUTE_MONITORING);
        // 6 hdr + 42 per-peer + 23 empty BGP IPv4 UPDATE = 71 bytes
        assert_eq!(eor.len(), 71);

        let down = encode_peer_down(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            Ipv4Addr::new(10, 0, 0, 2),
            65002,
            BMP_PEER_DOWN_REMOTE_NO_NOTIFY,
        );
        assert_eq!(down[5], BMP_TYPE_PEER_DOWN);
        assert_eq!(down.len(), 6 + 42 + 1);
        assert_eq!(*down.last().unwrap(), BMP_PEER_DOWN_REMOTE_NO_NOTIFY);
    }

    #[tokio::test]
    async fn rev30_bmp_does_not_emit_peer_down_when_route_beaten_by_another_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let collector_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut msg_types = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
            while tokio::time::Instant::now() < deadline {
                let mut hdr = [0u8; 6];
                if let Ok(Ok(_)) =
                    tokio::time::timeout(Duration::from_millis(100), sock.read_exact(&mut hdr))
                        .await
                {
                    let total = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    let mut body = vec![0u8; total.saturating_sub(6)];
                    sock.read_exact(&mut body).await.unwrap();
                    msg_types.push(hdr[5]);
                }
            }
            msg_types
        });

        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let table = daemon
            .create_table("master4", AddrFamily::Ipv4)
            .await
            .unwrap();
        let bmp = BmpProtocol::new(BmpConfig {
            name: "bmp_rev30".into(),
            table: "master4".into(),
            collector: addr,
            sys_name: "iris-rev30".into(),
            local_as: Some(65001),
            loc_rib: false,
        });
        daemon.spawn_protocol(Box::new(bmp)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("bgp_feed")
            })
            .await
            .unwrap();
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        // Peer A installs route (pref 100)
        let mut attrs_a = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        attrs_a.from = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        attrs_a.ext_attrs.insert(
            ExtAttrKey::BgpPeerRouterId,
            ExtAttrValue::Ipv4(Ipv4Addr::new(10, 0, 0, 2)),
        );
        ch.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("peer_a", 0),
            Arc::new(attrs_a),
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Peer B beats Peer A on the same prefix (pref 150) — Peer A's best-route count drops to 0,
        // but Peer A's BGP session did NOT go down!
        let mut attrs_b = RouteAttrs::new(150, RouteSource::Bgp, RouteDest::Blackhole);
        attrs_b.from = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));
        attrs_b.ext_attrs.insert(
            ExtAttrKey::BgpPeerRouterId,
            ExtAttrValue::Ipv4(Ipv4Addr::new(10, 0, 0, 3)),
        );
        ch.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("peer_b", 0),
            Arc::new(attrs_b),
        ))
        .await
        .unwrap();

        let msg_types = collector_task.await.unwrap();
        assert!(
            !msg_types.contains(&BMP_TYPE_PEER_DOWN),
            "REV-30: BMP must NOT emit Peer Down when a peer's route is merely beaten by another peer, got {msg_types:?}"
        );
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn rev32_bmp_never_synthesizes_fake_peer_up_after_peer_down_and_sends_real_up_on_reconnect()
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let collector_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut frames: Vec<(u8, Vec<u8>)> = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_millis(800);
            while tokio::time::Instant::now() < deadline {
                let mut hdr = [0u8; 6];
                if let Ok(Ok(_)) =
                    tokio::time::timeout(Duration::from_millis(80), sock.read_exact(&mut hdr)).await
                {
                    let total = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    let mut body = vec![0u8; total.saturating_sub(6)];
                    sock.read_exact(&mut body).await.unwrap();
                    frames.push((hdr[5], body));
                }
            }
            frames
        });

        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let table = daemon
            .create_table("master4", AddrFamily::Ipv4)
            .await
            .unwrap();
        let bmp = BmpProtocol::new(BmpConfig {
            name: "bmp_rev32".into(),
            table: "master4".into(),
            collector: addr,
            sys_name: "iris-rev32".into(),
            local_as: Some(65001),
            loc_rib: false,
        });
        daemon.spawn_protocol(Box::new(bmp)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("bgp_real")
            })
            .await
            .unwrap();
        let peer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let peer_id = Ipv4Addr::new(10, 0, 0, 10);
        let dummy_open = encode_message(
            &BgpMessage::Open(OpenMessage {
                version: 4,
                my_as: 65002,
                hold_time: 90,
                bgp_id: peer_id,
                capabilities: Vec::new(),
            }),
            true,
        )
        .unwrap();

        // 1. Real session Up (local_port = 41234)
        daemon.bgp_sessions().report_up(BgpSessionInfo {
            proto_name: "bgp_peer10".into(),
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            local_port: 41234,
            peer_addr: peer_ip,
            peer_port: 179,
            local_as: 65001,
            peer_as: 65002,
            peer_bgp_id: peer_id,
            sent_open: dummy_open.clone(),
            recv_open: dummy_open.clone(),
        });
        tokio::time::sleep(Duration::from_millis(40)).await;

        // 2. Peer installs route
        let pfx = NetAddr::from_str("198.51.100.0/24").unwrap();
        let mut attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        attrs.from = Some(peer_ip);
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpPeerRouterId, ExtAttrValue::Ipv4(peer_id));
        ch.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("bgp_peer10", 0),
            Arc::new(attrs),
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;

        // 3. Peer session goes Down, THEN route is withdrawn from RIB
        daemon
            .bgp_sessions()
            .report_down("bgp_peer10", BMP_PEER_DOWN_REMOTE_NO_NOTIFY, None);
        tokio::time::sleep(Duration::from_millis(40)).await;
        ch.withdraw(pfx, RouteSourceId::new("bgp_peer10", 0))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;

        // 4. Peer reconnects with new ephemeral port (local_port = 45678)
        daemon.bgp_sessions().report_up(BgpSessionInfo {
            proto_name: "bgp_peer10".into(),
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            local_port: 45678,
            peer_addr: peer_ip,
            peer_port: 179,
            local_as: 65001,
            peer_as: 65002,
            peer_bgp_id: peer_id,
            sent_open: dummy_open.clone(),
            recv_open: dummy_open,
        });

        let frames = collector_task.await.unwrap();
        let peer_ups: Vec<u16> = frames
            .iter()
            .filter(|(t, _)| *t == BMP_TYPE_PEER_UP)
            .map(|(_, body)| u16::from_be_bytes([body[42 + 16], body[42 + 17]]))
            .collect();
        let peer_downs = frames.iter().filter(|(t, _)| *t == BMP_TYPE_PEER_DOWN).count();
        let non_eor_route_mons = frames
            .iter()
            .filter(|(t, body)| *t == BMP_TYPE_ROUTE_MONITORING && body.len().saturating_sub(42) != 23)
            .count();
        let eor_route_mons = frames
            .iter()
            .filter(|(t, body)| *t == BMP_TYPE_ROUTE_MONITORING && body.len().saturating_sub(42) == 23)
            .count();

        assert_eq!(peer_downs, 1, "expected exactly 1 Peer Down");
        assert_eq!(
            peer_ups,
            vec![41234, 45678],
            "REV-32: must emit ONLY the two real Peer Ups (no fake 179/179 Peer Up after Down!)"
        );
        assert_eq!(
            non_eor_route_mons, 1,
            "REV-32: withdrawal after Peer Down must NOT be sent (Peer Down already invalidates routes)"
        );
        assert_eq!(
            eor_route_mons, 2,
            "RFC 7854 §5 / REV-37: every Peer Up (initial and reconnect) must emit an End-of-RIB marker"
        );
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn rev36_bmp_replays_preserved_routes_and_eor_after_gr_reconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let collector_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut frames: Vec<(u8, Vec<u8>)> = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_millis(900);
            while tokio::time::Instant::now() < deadline {
                let mut hdr = [0u8; 6];
                if let Ok(Ok(_)) =
                    tokio::time::timeout(Duration::from_millis(80), sock.read_exact(&mut hdr)).await
                {
                    let total = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    let mut body = vec![0u8; total.saturating_sub(6)];
                    sock.read_exact(&mut body).await.unwrap();
                    frames.push((hdr[5], body));
                }
            }
            frames
        });

        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        let table = daemon
            .create_table("master4", AddrFamily::Ipv4)
            .await
            .unwrap();
        let bmp = BmpProtocol::new(BmpConfig {
            name: "bmp_rev36".into(),
            table: "master4".into(),
            collector: addr,
            sys_name: "iris-rev36".into(),
            local_as: Some(65001),
            loc_rib: false,
        });
        daemon.spawn_protocol(Box::new(bmp)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let ch = table
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("bgp_gr")
            })
            .await
            .unwrap();
        let peer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 36));
        let peer_id = Ipv4Addr::new(10, 0, 0, 36);
        let dummy_open = encode_message(
            &BgpMessage::Open(OpenMessage {
                version: 4,
                my_as: 65002,
                hold_time: 90,
                bgp_id: peer_id,
                capabilities: Vec::new(),
            }),
            true,
        )
        .unwrap();

        // 1. Peer comes Up and installs 2 BGP routes
        daemon.bgp_sessions().report_up(BgpSessionInfo {
            proto_name: "bgp_gr_peer".into(),
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            local_port: 41111,
            peer_addr: peer_ip,
            peer_port: 179,
            local_as: 65001,
            peer_as: 65002,
            peer_bgp_id: peer_id,
            sent_open: dummy_open.clone(),
            recv_open: dummy_open.clone(),
        });
        tokio::time::sleep(Duration::from_millis(40)).await;

        for pfx_str in ["198.51.100.0/24", "198.51.101.0/24"] {
            let pfx = NetAddr::from_str(pfx_str).unwrap();
            let mut attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
            attrs.from = Some(peer_ip);
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpPeerRouterId, ExtAttrValue::Ipv4(peer_id));
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpPeerAs, ExtAttrValue::U32(65002));
            ch.update(RouteEntry::new(
                pfx,
                RouteSourceId::new("bgp_gr_peer", 0),
                Arc::new(attrs),
            ))
            .await
            .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(60)).await;

        // 2. Graceful Restart drop: Peer Down reported while routes stay preserved in RIB!
        daemon
            .bgp_sessions()
            .report_down("bgp_gr_peer", BMP_PEER_DOWN_REMOTE_NO_NOTIFY, None);
        tokio::time::sleep(Duration::from_millis(60)).await;

        // 3. Peer reconnects (same routes re-advertised -> RIB emits NO RouteChanged event)
        daemon.bgp_sessions().report_up(BgpSessionInfo {
            proto_name: "bgp_gr_peer".into(),
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            local_port: 42222,
            peer_addr: peer_ip,
            peer_port: 179,
            local_as: 65001,
            peer_as: 65002,
            peer_bgp_id: peer_id,
            sent_open: dummy_open.clone(),
            recv_open: dummy_open,
        });

        let frames = collector_task.await.unwrap();
        // Find index of the second Peer Up (the GR reconnect)
        let peer_up_indices: Vec<usize> = frames
            .iter()
            .enumerate()
            .filter_map(|(idx, (t, _))| (*t == BMP_TYPE_PEER_UP).then_some(idx))
            .collect();
        assert_eq!(
            peer_up_indices.len(),
            2,
            "expected initial Peer Up and GR reconnect Peer Up"
        );
        let after_reconnect = &frames[peer_up_indices[1] + 1..];
        let replayed_rms: Vec<&Vec<u8>> = after_reconnect
            .iter()
            .filter_map(|(t, body)| (*t == BMP_TYPE_ROUTE_MONITORING).then_some(body))
            .collect();
        // Expect 2 replayed route announcements + 1 End-of-RIB marker = 3 Route Monitoring frames
        assert_eq!(
            replayed_rms.len(),
            3,
            "REV-36: BMP must replay both preserved routes + End-of-RIB immediately after GR reconnect Peer Up, got {}",
            replayed_rms.len()
        );
        // Verify the final replayed Route Monitoring frame is an IPv4 End-of-RIB (23-byte empty UPDATE)
        let last_bgp_pdu = &replayed_rms[2][42..];
        assert_eq!(
            last_bgp_pdu.len(),
            23,
            "REV-36: expected 23-byte IPv4 End-of-RIB marker after replayed routes"
        );
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn rev39_daemon_shutdown_flushes_all_bgp_peer_downs_before_bmp_termination() {
        struct DelayedDownBgpProto {
            name: String,
            peer_ip: IpAddr,
            peer_id: Ipv4Addr,
            delay_ms: u64,
        }

        #[async_trait]
        impl Protocol for DelayedDownBgpProto {
            fn name(&self) -> &str {
                &self.name
            }
            fn proto_class(&self) -> ProtoClass {
                ProtoClass::Bgp
            }
            fn table_name(&self) -> &str {
                "master4"
            }
            fn channel_config(&self) -> ChannelConfig {
                ChannelConfig {
                    export_enabled: false,
                    ..ChannelConfig::new(self.name.clone())
                }
            }
            async fn run(
                self: Box<Self>,
                ctx: ProtocolContext,
                mut cmd_rx: mpsc::Receiver<ProtoCmd>,
            ) -> anyhow::Result<()> {
                let open = encode_message(
                    &BgpMessage::Open(OpenMessage {
                        version: 4,
                        my_as: 65002,
                        hold_time: 90,
                        bgp_id: self.peer_id,
                        capabilities: Vec::new(),
                    }),
                    true,
                )
                .unwrap();
                ctx.bgp_sessions.report_up(BgpSessionInfo {
                    proto_name: self.name.clone(),
                    local_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    local_port: 40000,
                    peer_addr: self.peer_ip,
                    peer_port: 179,
                    local_as: 65001,
                    peer_as: 65002,
                    peer_bgp_id: self.peer_id,
                    sent_open: open.clone(),
                    recv_open: open,
                });
                tokio::select! {
                    _ = ctx.cancel.cancelled() => {}
                    _ = cmd_rx.recv() => {}
                }
                // Deliberately delay report_down to simulate BGP TCP Cease NOTIFICATION flush
                tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
                ctx.bgp_sessions.report_down(&self.name, 1, None);
                let _ = ctx.channel.detach().await;
                Ok(())
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let collector_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut msg_types = Vec::new();
            loop {
                let mut hdr = [0u8; 6];
                if sock.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let total = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                let mut body = vec![0u8; total.saturating_sub(6)];
                if sock.read_exact(&mut body).await.is_err() {
                    break;
                }
                msg_types.push(hdr[5]);
                if hdr[5] == BMP_TYPE_TERMINATION {
                    break;
                }
            }
            msg_types
        });

        let daemon = IrisDaemon::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Arc::new(MemoryKernelBackend::new()),
        );
        daemon
            .create_table("master4", AddrFamily::Ipv4)
            .await
            .unwrap();
        daemon
            .spawn_protocol(Box::new(BmpProtocol::new(BmpConfig {
                name: "bmp_rev39".into(),
                table: "master4".into(),
                collector: addr,
                sys_name: "iris-rev39".into(),
                local_as: Some(65001),
                loc_rib: false,
            })))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        daemon
            .spawn_protocol(Box::new(DelayedDownBgpProto {
                name: "bgp_p1".into(),
                peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
                peer_id: Ipv4Addr::new(10, 0, 0, 11),
                delay_ms: 20,
            }))
            .await
            .unwrap();
        daemon
            .spawn_protocol(Box::new(DelayedDownBgpProto {
                name: "bgp_p2".into(),
                peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12)),
                peer_id: Ipv4Addr::new(10, 0, 0, 12),
                delay_ms: 60,
            }))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        daemon.shutdown().await;

        let msg_types = tokio::time::timeout(Duration::from_secs(3), collector_task)
            .await
            .unwrap()
            .unwrap();
        let term_pos = msg_types
            .iter()
            .position(|&t| t == BMP_TYPE_TERMINATION)
            .expect("REV-39: expected BMP Termination on daemon shutdown");
        let peer_downs_before_term = msg_types[..term_pos]
            .iter()
            .filter(|&&t| t == BMP_TYPE_PEER_DOWN)
            .count();
        assert_eq!(
            peer_downs_before_term, 2,
            "REV-39: BMP must emit BOTH Peer Downs strictly before Termination on shutdown, got {msg_types:?}"
        );
    }
}
