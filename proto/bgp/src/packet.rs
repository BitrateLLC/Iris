//! BGP-4 / MP-BGP wire protocol encoder & decoder (RFC 4271, RFC 4456, RFC 4724, RFC 4760, RFC 6793, RFC 8092).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use ipnet::{Ipv4Net, Ipv6Net};
pub use iris_types::AsPathSegment as AsSegment;
use iris_types::{
    BgpRole, FastMap, FlowRule, Ipv6ExtCommunity, NetAddr, OverlayFamily, OverlayInfo, OverlayKey,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const BGP_HEADER_LEN: usize = 19;
pub const BGP_MAX_MESSAGE_LEN: usize = 4096;
/// RFC 8654.
pub const BGP_MAX_EXTENDED_MESSAGE_LEN: usize = 65535;
pub const BGP_VERSION: u8 = 4;
pub const AS_TRANS: u16 = 23456;

pub const AFI_IPV4: u16 = 1;
pub const AFI_IPV6: u16 = 2;
pub const SAFI_UNICAST: u8 = 1;
/// RFC 8277: unicast prefixes with MPLS labels.
pub const SAFI_LABELED: u8 = 4;
/// RFC 9552: BGP-LS.
pub const AFI_LINK_STATE: u16 = 16388;
pub const SAFI_LINK_STATE: u8 = 71;
/// RFC 8955: rules for packets.
pub const SAFI_FLOW_SPEC: u8 = 133;
/// The router before the one that says this removes the label (RFC 3032).
pub(crate) const IMPLICIT_NULL: u32 = iris_core::IMPLICIT_NULL;

// Well-known BGP communities (RFC 1997, RFC 8326)
pub const COMM_GRACEFUL_SHUTDOWN: (u16, u16) = (0xFFFF, 0x0000);
pub const COMM_NO_EXPORT: (u16, u16) = (0xFFFF, 0xFF01);
pub const COMM_NO_ADVERTISE: (u16, u16) = (0xFFFF, 0xFF02);
pub const COMM_NO_EXPORT_SUBCONFED: (u16, u16) = (0xFFFF, 0xFF03);
/// RFC 7999: the neighbor asks to discard traffic to the prefix.
pub const COMM_BLACKHOLE: (u16, u16) = (0xFFFF, 0x029A);
/// RFC 9494: the route is stale, but kept as a last resort.
pub const COMM_LLGR_STALE: (u16, u16) = (0xFFFF, 0x0006);
/// RFC 9494: do not keep the route when it is stale.
pub const COMM_NO_LLGR: (u16, u16) = (0xFFFF, 0x0007);

// Message type codes
pub const MSG_OPEN: u8 = 1;
pub const MSG_UPDATE: u8 = 2;
pub const MSG_NOTIFICATION: u8 = 3;
pub const MSG_KEEPALIVE: u8 = 4;
pub const MSG_ROUTE_REFRESH: u8 = 5;

// Capability codes
pub const CAP_MULTIPROTOCOL: u8 = 1;
pub const CAP_ROUTE_REFRESH: u8 = 2;
pub const CAP_ORF: u8 = 3;
pub const CAP_EXTENDED_NEXT_HOP: u8 = 5;
pub const CAP_EXTENDED_MESSAGES: u8 = 6;
pub const CAP_BGP_ROLE: u8 = 9;
pub const CAP_GRACEFUL_RESTART: u8 = 64;
pub const CAP_FOUR_OCTET_ASN: u8 = 65;
pub const CAP_ADD_PATH: u8 = 69;
pub const CAP_ENHANCED_ROUTE_REFRESH: u8 = 70;
pub const CAP_LONG_LIVED_GR: u8 = 71;

// OPEN optional parameter types
const OPEN_PARAM_CAPABILITIES: u8 = 2;
/// RFC 9072: lengths of optional parameters have two bytes.
const OPEN_PARAM_EXTENDED_LEN: u8 = 255;

/// RFC 8538 "N" bit of the Graceful Restart capability.
const GR_FLAG_RESTART: u16 = 0x8000;
const GR_FLAG_NOTIFICATION: u16 = 0x4000;

// RFC 5291 / RFC 5292
pub const ORF_RECEIVE: u8 = 1;
pub const ORF_SEND: u8 = 2;
const ORF_TYPE_PREFIX: u8 = 64;
const ORF_IMMEDIATE: u8 = 1;
const ORF_DEFER: u8 = 2;

// RFC 4486 / RFC 8538 / RFC 9384 Cease subcodes
pub const NOTIFY_CEASE: u8 = 6;
pub const CEASE_MAX_PREFIXES: u8 = 1;
pub const CEASE_ADMIN_SHUTDOWN: u8 = 2;
pub const CEASE_HARD_RESET: u8 = 9;
pub const CEASE_BFD_DOWN: u8 = 10;

// RFC 7911 Add-Path send/receive capability flags
pub const ADD_PATH_RX: u8 = 1;
pub const ADD_PATH_TX: u8 = 2;
pub const ADD_PATH_BOTH: u8 = 3;

/// Wire encoding/decoding options negotiated per BGP session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BgpCodecOpts {
    pub use_4byte_asn: bool,
    pub add_path: bool,
    pub add_path_v4: bool,
    pub add_path_v6: bool,
    /// RFC 8654: both sides take messages of up to 65535 bytes.
    pub extended_messages: bool,
}

impl BgpCodecOpts {
    pub const fn new(use_4byte_asn: bool, add_path: bool) -> Self {
        Self {
            use_4byte_asn,
            add_path,
            add_path_v4: add_path,
            add_path_v6: add_path,
            extended_messages: false,
        }
    }

    pub const fn with_per_family(
        use_4byte_asn: bool,
        add_path_v4: bool,
        add_path_v6: bool,
    ) -> Self {
        Self {
            use_4byte_asn,
            add_path: add_path_v4 || add_path_v6,
            add_path_v4,
            add_path_v6,
            extended_messages: false,
        }
    }

    pub const fn with_extended_messages(mut self, on: bool) -> Self {
        self.extended_messages = on;
        self
    }

    /// The longest UPDATE, NOTIFICATION or ROUTE-REFRESH; others never get longer than 4096.
    pub const fn max_message_len(self) -> usize {
        if self.extended_messages {
            BGP_MAX_EXTENDED_MESSAGE_LEN
        } else {
            BGP_MAX_MESSAGE_LEN
        }
    }

    pub const fn add_path_for(self, afi: u16) -> bool {
        match afi {
            AFI_IPV4 => self.add_path_v4,
            AFI_IPV6 => self.add_path_v6,
            _ => self.add_path,
        }
    }
}

// Route Refresh subtypes (RFC 7313)
pub const RR_SUBTYPE_NORMAL: u8 = 0;
pub const RR_SUBTYPE_BORR: u8 = 1;
pub const RR_SUBTYPE_EORR: u8 = 2;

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
pub const ATTR_EXT_COMMUNITIES: u8 = 16;
pub const ATTR_IPV6_EXT_COMMUNITIES: u8 = 25;
pub const ATTR_AS4_PATH: u8 = 17;
pub const ATTR_AS4_AGGREGATOR: u8 = 18;
pub const ATTR_LARGE_COMMUNITIES: u8 = 32;
/// RFC 9234 Only-To-Customer (OTC) attribute (Optional Transitive, 4-byte ASN).
pub const ATTR_OTC: u8 = 35;
/// RFC 7311 Accumulated IGP Metric (optional, not transitive).
pub const ATTR_AIGP: u8 = 26;
pub const ATTR_LINK_STATE: u8 = 29;
const AIGP_TLV_METRIC: u8 = 1;
const AIGP_TLV_METRIC_LEN: usize = 11;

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
    Multiprotocol {
        afi: u16,
        safi: u8,
    },
    RouteRefresh,
    EnhancedRouteRefresh,
    /// RFC 5291: list of `(afi, safi, send_receive_flags)` for Address Prefix ORFs.
    PrefixOrf(Vec<(u16, u8, u8)>),
    GracefulRestart {
        restart_time: u16,
        /// RFC 8538: a NOTIFICATION other than a Hard Reset is handled like a restart, too.
        notification: bool,
        /// The sender has just restarted, and does not wait for the End-of-RIB of others.
        restarting: bool,
        /// Per-AFI `(afi, safi, forwarding_state_preserved)`. Cold start sets `false`.
        afis: Vec<(u16, u8, bool)>,
    },
    FourOctetAsn(u32),
    /// RFC 8950 Extended Next Hop Encoding: list of `(nlri_afi, nlri_safi, nexthop_afi)`.
    ExtendedNextHop(Vec<(u16, u16, u16)>),
    /// RFC 9234 BGP Role capability (1-byte role code).
    Role(BgpRole),
    /// RFC 7911 Add-Path capability: list of `(afi, safi, send_receive_flags)`.
    AddPath(Vec<(u16, u8, u8)>),
    /// RFC 8654.
    ExtendedMessages,
    /// RFC 9494: list of `(afi, safi, forwarding_state_preserved, stale_time_secs)`.
    LongLivedGracefulRestart(Vec<(u16, u8, bool, u32)>),
    Unknown {
        code: u8,
        data: Vec<u8>,
    },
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

    pub fn supports_enhanced_route_refresh(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| matches!(c, BgpCapability::EnhancedRouteRefresh))
    }

    /// Returns the peer's RFC 7911 Add-Path flags (`1=RX, 2=TX, 3=Both`) for `(afi, safi)`.
    pub fn add_path_flags(&self, afi: u16, safi: u8) -> u8 {
        let mut flags = 0u8;
        for cap in &self.capabilities {
            if let BgpCapability::AddPath(entries) = cap {
                for &(a, s, f) in entries {
                    if a == afi && s == safi {
                        flags |= f & 0x03;
                    }
                }
            }
        }
        flags
    }

    /// Returns `true` if the peer negotiated RFC 8950 Extended Next Hop for `(nlri_afi, nlri_safi, nh_afi)`.
    pub fn supports_extended_next_hop(&self, nlri_afi: u16, nlri_safi: u8, nh_afi: u16) -> bool {
        self.capabilities.iter().any(|c| match c {
            BgpCapability::ExtendedNextHop(entries) => entries
                .iter()
                .any(|&(a, s, nh)| a == nlri_afi && s == u16::from(nlri_safi) && nh == nh_afi),
            _ => false,
        })
    }

    /// Returns the peer's RFC 9234 BGP Role capability if advertised.
    pub fn bgp_role(&self) -> Option<BgpRole> {
        self.capabilities.iter().find_map(|c| match c {
            BgpCapability::Role(r) => Some(*r),
            _ => None,
        })
    }

    pub fn supports_mp(&self, afi: u16, safi: u8) -> bool {
        self.capabilities.iter().any(|c| {
            matches!(
                c,
                BgpCapability::Multiprotocol { afi: a, safi: s } if *a == afi && *s == safi
            )
        })
    }

    /// How long to keep this peer's routes when it restarts. `None` if it lists no address
    /// family, which means it only helps others to restart (RFC 4724 §3).
    pub fn graceful_restart_time(&self) -> Option<u16> {
        for cap in &self.capabilities {
            if let BgpCapability::GracefulRestart {
                restart_time, afis, ..
            } = cap
                && !afis.is_empty()
            {
                return Some(*restart_time);
            }
        }
        None
    }

    /// The same for a single address family
    pub fn graceful_restart_time_of(&self, afi: u16, safi: u8) -> Option<u16> {
        self.capabilities.iter().find_map(|c| match c {
            BgpCapability::GracefulRestart {
                restart_time, afis, ..
            } => {
                let is_listed = afis.iter().any(|&(a, s, _)| (a, s) == (afi, safi));
                is_listed.then_some(*restart_time)
            }
            _ => None,
        })
    }

    pub fn supports_extended_messages(&self) -> bool {
        self.capabilities.contains(&BgpCapability::ExtendedMessages)
    }

    /// Whether the peer knows what the LLGR_STALE community means.
    pub fn supports_long_lived_gr(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| matches!(c, BgpCapability::LongLivedGracefulRestart(_)))
    }

    /// How long to keep the routes of an address family after the graceful restart time, and
    /// whether the peer kept forwarding. `None` if they are not to be kept.
    pub fn long_lived_gr(&self, afi: u16, safi: u8) -> Option<(Duration, bool)> {
        // RFC 9494 §4.2: without graceful restart, the capability does not count.
        self.capabilities
            .iter()
            .find(|c| matches!(c, BgpCapability::GracefulRestart { .. }))?;
        self.capabilities
            .iter()
            .filter_map(|c| match c {
                BgpCapability::LongLivedGracefulRestart(afis) => Some(afis),
                _ => None,
            })
            .flatten()
            .find(|&&(a, s, _, secs)| (a, s) == (afi, safi) && secs > 0)
            .map(|&(_, _, fwd, secs)| (Duration::from_secs(secs.into()), fwd))
    }

    /// `None` if the peer does not send an End-of-RIB, else whether it has just restarted.
    pub fn sends_end_of_rib(&self) -> Option<bool> {
        self.capabilities.iter().find_map(|c| match c {
            // Without any families, there is nothing that it could wait for.
            BgpCapability::GracefulRestart {
                restarting, afis, ..
            } => Some(*restarting && !afis.is_empty()),
            _ => None,
        })
    }

    pub fn supports_graceful_notification(&self) -> bool {
        self.capabilities.iter().any(|c| {
            matches!(
                c,
                BgpCapability::GracefulRestart {
                    notification: true,
                    ..
                }
            )
        })
    }

    /// What the sender wants to do with Address Prefix ORFs: [`ORF_RECEIVE`], [`ORF_SEND`] or both.
    pub fn prefix_orf_flags(&self, afi: u16, safi: u8) -> u8 {
        self.capabilities
            .iter()
            .filter_map(|c| match c {
                BgpCapability::PrefixOrf(entries) => Some(entries),
                _ => None,
            })
            .flatten()
            .find(|&&(a, s, _)| (a, s) == (afi, safi))
            .map_or(0, |&(_, _, flags)| flags)
    }

    /// Returns `true` if peer advertised Graceful Restart with the Forwarding State bit (`F=1`)
    /// preserved for `(afi, safi)` (RFC 4724 §4.2).
    pub fn graceful_restart_fwd_preserved(&self, afi: u16, safi: u8) -> bool {
        for cap in &self.capabilities {
            if let BgpCapability::GracefulRestart { afis, .. } = cap
                && afis.iter().any(|&(a, s, fwd)| a == afi && s == safi && fwd)
            {
                return true;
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
    /// RFC 4360 8-octet Extended Communities (attribute type 16).
    ExtCommunities(Vec<u64>),
    /// RFC 5701
    Ipv6ExtCommunities(Vec<Ipv6ExtCommunity>),
    LargeCommunities(Vec<(u32, u32, u32)>),
    As4Aggregator {
        asn: u32,
        ip: Ipv4Addr,
    },
    OriginatorId(Ipv4Addr),
    ClusterList(Vec<Ipv4Addr>),
    /// RFC 9234 Only-To-Customer (OTC) AS number.
    Otc(u32),
    /// RFC 7311 Accumulated IGP Metric.
    Aigp(u64),
    MpReachNlri {
        afi: u16,
        safi: u8,
        nexthop: IpAddr,
        /// Optional RFC 2545 IPv6 link-local next-hop when wire NH length is 32.
        nexthop_ll: Option<Ipv6Addr>,
        nlri: Vec<NetAddr>,
        /// Optional RFC 7911 Add-Path IDs parallel to `nlri` (empty when Add-Path is off).
        path_ids: Vec<u32>,
        /// RFC 8277: the label of each prefix, only with `SAFI_LABELED`.
        labels: Vec<u32>,
    },
    MpUnreachNlri {
        afi: u16,
        safi: u8,
        withdrawn: Vec<NetAddr>,
        /// Optional RFC 7911 Add-Path IDs parallel to `withdrawn` (empty when Add-Path is off).
        path_ids: Vec<u32>,
    },
    /// `MP_REACH_NLRI` for BGP-LS, whose NLRIs have their type and length in front.
    LinkStateReach {
        next_hop: IpAddr,
        nlri: Vec<Vec<u8>>,
    },
    LinkStateUnreach(Vec<Vec<u8>>),
    /// `MP_REACH_NLRI` with rules for packets, which have no next hop
    FlowReach {
        v6: bool,
        rules: Vec<FlowRule>,
    },
    FlowUnreach {
        v6: bool,
        rules: Vec<FlowRule>,
    },
    /// `MP_REACH_NLRI` with routes into virtual networks and the like
    OverlayReach {
        family: OverlayFamily,
        next_hop: IpAddr,
        routes: Vec<(OverlayKey, OverlayInfo)>,
    },
    OverlayUnreach {
        family: OverlayFamily,
        routes: Vec<OverlayKey>,
    },
    /// The attributes of the objects in `LinkStateReach`, as TLVs
    LinkState(Vec<u8>),
    /// Known path attribute whose payload violated RFC length/value rules (RFC 7606 treat-as-withdraw).
    MalformedKnown {
        type_code: u8,
        reason: String,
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
    /// Optional RFC 7911 Add-Path IDs parallel to `withdrawn_routes`.
    pub withdrawn_path_ids: Vec<u32>,
    pub attributes: Vec<PathAttribute>,
    pub nlri: Vec<Ipv4Net>,
    /// Optional RFC 7911 Add-Path IDs parallel to `nlri`.
    pub nlri_path_ids: Vec<u32>,
}

impl UpdateMessage {
    /// Returns true if this UPDATE is an RFC 4724 End-of-RIB marker for any AFI/SAFI.
    pub fn is_end_of_rib(&self) -> bool {
        if self.withdrawn_routes.is_empty() && self.nlri.is_empty() && self.attributes.is_empty() {
            return true;
        }
        if self.withdrawn_routes.is_empty()
            && self.nlri.is_empty()
            && self.attributes.len() == 1
            && let PathAttribute::MpUnreachNlri { withdrawn, .. } = &self.attributes[0]
        {
            return withdrawn.is_empty();
        }
        false
    }

    /// Returns true if this UPDATE is an RFC 4724 End-of-RIB marker matching `(afi, safi)`.
    /// The family that this message is the End-of-RIB for, if it is one
    pub fn end_of_rib(&self) -> Option<(u16, u8)> {
        if !self.withdrawn_routes.is_empty() || !self.nlri.is_empty() {
            return None;
        }
        match &self.attributes[..] {
            [] => Some((AFI_IPV4, SAFI_UNICAST)),
            [
                PathAttribute::MpUnreachNlri {
                    afi,
                    safi,
                    withdrawn,
                    ..
                },
            ] => withdrawn.is_empty().then_some((*afi, *safi)),
            [PathAttribute::FlowUnreach { v6, rules }] => {
                let afi = if *v6 { AFI_IPV6 } else { AFI_IPV4 };
                rules.is_empty().then_some((afi, SAFI_FLOW_SPEC))
            }
            [PathAttribute::OverlayUnreach { family, routes }] => {
                routes.is_empty().then(|| family.afi_safi())
            }
            _ => None,
        }
    }

    pub fn is_end_of_rib_for(&self, expected_afi: u16, expected_safi: u8) -> bool {
        if expected_afi == AFI_IPV4
            && expected_safi == SAFI_UNICAST
            && self.withdrawn_routes.is_empty()
            && self.nlri.is_empty()
            && self.attributes.is_empty()
        {
            return true;
        }
        if self.withdrawn_routes.is_empty()
            && self.nlri.is_empty()
            && self.attributes.len() == 1
            && let PathAttribute::MpUnreachNlri {
                afi,
                safi,
                withdrawn,
                ..
            } = &self.attributes[0]
        {
            return *afi == expected_afi && *safi == expected_safi && withdrawn.is_empty();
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

impl NotificationMessage {
    /// RFC 8203 / RFC 9003: builds a BGP Cease NOTIFICATION (subcode 2 = Administrative Shutdown,
    /// subcode 4 = Administrative Reset) carrying a length-prefixed UTF-8 shutdown communication.
    pub fn shutdown_comm_message(subcode: u8, reason: &str) -> Self {
        let mut bytes = reason.as_bytes();
        if bytes.len() > 255 {
            // Truncate at a valid UTF-8 boundary <= 255 bytes
            let mut end = 255;
            while !reason.is_char_boundary(end) {
                end -= 1;
            }
            bytes = &bytes[..end];
        }
        let mut data = Vec::with_capacity(1 + bytes.len());
        data.push(bytes.len() as u8);
        data.extend_from_slice(bytes);
        Self {
            code: 6, // Cease
            subcode,
            data,
        }
    }

    /// RFC 8538: wraps the message in a Hard Reset, which ends the session for good even if both
    /// sides handle other NOTIFICATION messages like a restart.
    pub fn into_hard_reset(self) -> Self {
        let mut data = vec![self.code, self.subcode];
        data.extend(self.data);
        Self {
            code: NOTIFY_CEASE,
            subcode: CEASE_HARD_RESET,
            data,
        }
    }

    pub fn is_hard_reset(&self) -> bool {
        (self.code, self.subcode) == (NOTIFY_CEASE, CEASE_HARD_RESET)
    }

    /// The message inside a Hard Reset, else the message itself.
    pub fn reason(&self) -> Self {
        match self.data[..] {
            [code, subcode, ref data @ ..] if self.is_hard_reset() => Self {
                code,
                subcode,
                data: data.to_vec(),
            },
            _ => self.clone(),
        }
    }

    /// RFC 8203 / RFC 9003: extracts the UTF-8 Administrative Shutdown Communication if present.
    pub fn shutdown_comm(&self) -> Option<&str> {
        if self.code != 6 || (self.subcode != 2 && self.subcode != 4) || self.data.is_empty() {
            return None;
        }
        let len = usize::from(self.data[0]);
        if len == 0 || 1 + len > self.data.len() {
            return None;
        }
        std::str::from_utf8(&self.data[1..1 + len]).ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgpMessage {
    Open(OpenMessage),
    Update(UpdateMessage),
    Notification(NotificationMessage),
    Keepalive,
    RouteRefresh {
        afi: u16,
        subtype: u8,
        safi: u8,
    },
    /// ROUTE-REFRESH that changes the receiver's outbound route filter (RFC 5291).
    OrfRefresh {
        afi: u16,
        safi: u8,
        /// Whether to announce the routes again now, not only after the next ROUTE-REFRESH.
        immediate: bool,
        /// Changes to the Address Prefix ORF. Empty if the message only has ORFs of other types.
        changes: Vec<OrfChange>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrfChange {
    Add(OrfEntry),
    Remove(OrfEntry),
    RemoveAll,
}

/// Address Prefix ORF entry (RFC 5292). A length limit of 0 is unspecified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrfEntry {
    pub seq: u32,
    pub permit: bool,
    pub prefix: NetAddr,
    pub min_len: u8,
    pub max_len: u8,
}

fn encode_orf_changes(changes: &[OrfChange]) -> Vec<u8> {
    let mut out = Vec::new();
    for change in changes {
        let (action, e) = match change {
            OrfChange::Add(e) => (0, e),
            OrfChange::Remove(e) => (1, e),
            OrfChange::RemoveAll => {
                out.push(2 << 6);
                continue;
            }
        };
        out.push(action << 6 | u8::from(!e.permit) << 5);
        out.extend_from_slice(&e.seq.to_be_bytes());
        let len = e.prefix.prefix_len();
        out.extend_from_slice(&[e.min_len, e.max_len, len]);
        let octets = match e.prefix {
            NetAddr::V4(n) => n.network().octets().to_vec(),
            NetAddr::V6(n) | NetAddr::V6From(n, _) => n.network().octets().to_vec(),
        };
        out.extend_from_slice(&octets[..usize::from(len).div_ceil(8)]);
    }
    out
}

/// `None` if an entry has an unknown or invalid value, or is cut off.
fn decode_orf_changes(afi: u16, mut body: &[u8]) -> Option<Vec<OrfChange>> {
    let mut changes = Vec::new();
    while let [common, rest @ ..] = body {
        let action = common >> 6;
        if action == 2 {
            changes.push(OrfChange::RemoveAll);
            body = rest;
            continue;
        }
        let (fixed, rest) = rest.split_first_chunk::<7>()?;
        let [s0, s1, s2, s3, min_len, max_len, len] = *fixed;
        let (octets, rest) = rest.split_at_checked(usize::from(len).div_ceil(8))?;
        let prefix = if afi == AFI_IPV4 {
            let mut buf = [0; 4];
            buf.get_mut(..octets.len())?.copy_from_slice(octets);
            NetAddr::V4(Ipv4Net::new(buf.into(), len).ok()?.trunc())
        } else {
            let mut buf = [0; 16];
            buf.get_mut(..octets.len())?.copy_from_slice(octets);
            NetAddr::V6(Ipv6Net::new(buf.into(), len).ok()?.trunc())
        };
        let entry = OrfEntry {
            seq: u32::from_be_bytes([s0, s1, s2, s3]),
            permit: common & 0x20 == 0,
            prefix,
            min_len,
            max_len,
        };
        changes.push(match action {
            0 => OrfChange::Add(entry),
            1 => OrfChange::Remove(entry),
            _ => return None,
        });
        body = rest;
    }
    Some(changes)
}

fn decode_orf_refresh(afi: u16, safi: u8, body: &[u8]) -> Option<BgpMessage> {
    let (&when, mut body) = body.split_first()?;
    let mut changes = Vec::new();
    while !body.is_empty() {
        let (&[orf_type, l0, l1], rest) = body.split_first_chunk::<3>()?;
        let (entries, rest) = rest.split_at_checked(u16::from_be_bytes([l0, l1]).into())?;
        if orf_type == ORF_TYPE_PREFIX {
            // RFC 5291 §6: an invalid entry removes everything received so far.
            changes.extend(
                decode_orf_changes(afi, entries).unwrap_or_else(|| vec![OrfChange::RemoveAll]),
            );
        }
        body = rest;
    }
    Some(BgpMessage::OrfRefresh {
        afi,
        safi,
        immediate: when != ORF_DEFER,
        changes,
    })
}

pub async fn read_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    use_4byte_asn: bool,
) -> Result<BgpMessage, BgpCodecError> {
    read_message_opts(reader, BgpCodecOpts::new(use_4byte_asn, false)).await
}

const fn max_len_of(msg_type: u8, opts: BgpCodecOpts) -> usize {
    match msg_type {
        MSG_OPEN | MSG_KEEPALIVE => BGP_MAX_MESSAGE_LEN,
        _ => opts.max_message_len(),
    }
}

pub async fn read_message_opts<R: AsyncRead + Unpin>(
    reader: &mut R,
    opts: BgpCodecOpts,
) -> Result<BgpMessage, BgpCodecError> {
    let mut header = [0u8; BGP_HEADER_LEN];
    reader.read_exact(&mut header).await?;

    if header[0..16] != [0xFF; 16] {
        return Err(BgpCodecError::InvalidMarker);
    }
    let total_len = u16::from_be_bytes([header[16], header[17]]);
    let msg_type = header[18];
    let max_len = max_len_of(msg_type, opts);
    if usize::from(total_len) < BGP_HEADER_LEN || usize::from(total_len) > max_len {
        return Err(BgpCodecError::InvalidLength(total_len));
    }
    let body_len = usize::from(total_len) - BGP_HEADER_LEN;
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader.read_exact(&mut body).await?;
    }

    decode_body_opts(msg_type, &body, opts)
}

pub async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &BgpMessage,
    use_4byte_asn: bool,
) -> Result<(), BgpCodecError> {
    write_message_opts(writer, msg, BgpCodecOpts::new(use_4byte_asn, false)).await
}

pub async fn write_message_opts<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &BgpMessage,
    opts: BgpCodecOpts,
) -> Result<(), BgpCodecError> {
    let bytes = encode_message_opts(msg, opts)?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub fn encode_message(msg: &BgpMessage, use_4byte_asn: bool) -> Result<Vec<u8>, BgpCodecError> {
    encode_message_opts(msg, BgpCodecOpts::new(use_4byte_asn, false))
}

pub fn encode_message_opts(msg: &BgpMessage, opts: BgpCodecOpts) -> Result<Vec<u8>, BgpCodecError> {
    let (msg_type, body) = match msg {
        BgpMessage::Open(open) => (MSG_OPEN, encode_open(open)?),
        BgpMessage::Update(upd) => (MSG_UPDATE, encode_update(upd, opts)),
        BgpMessage::Notification(n) => {
            let mut b = Vec::with_capacity(2 + n.data.len());
            b.push(n.code);
            b.push(n.subcode);
            b.extend_from_slice(&n.data);
            (MSG_NOTIFICATION, b)
        }
        BgpMessage::Keepalive => (MSG_KEEPALIVE, Vec::new()),
        BgpMessage::RouteRefresh { afi, subtype, safi } => {
            let mut b = Vec::with_capacity(4);
            b.extend_from_slice(&afi.to_be_bytes());
            b.push(*subtype);
            b.push(*safi);
            (MSG_ROUTE_REFRESH, b)
        }
        BgpMessage::OrfRefresh {
            afi,
            safi,
            immediate,
            changes,
        } => {
            let entries = encode_orf_changes(changes);
            let len = u16::try_from(entries.len())
                .map_err(|_| BgpCodecError::InvalidLength(u16::MAX))?
                .to_be_bytes();
            let when = if *immediate { ORF_IMMEDIATE } else { ORF_DEFER };
            let mut b = afi.to_be_bytes().to_vec();
            b.extend_from_slice(&[0, *safi, when, ORF_TYPE_PREFIX, len[0], len[1]]);
            b.extend(entries);
            (MSG_ROUTE_REFRESH, b)
        }
    };

    let total_len = BGP_HEADER_LEN + body.len();
    if total_len > max_len_of(msg_type, opts) {
        return Err(BgpCodecError::InvalidLength(
            u16::try_from(total_len).unwrap_or(u16::MAX),
        ));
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
    decode_body_opts(msg_type, body, BgpCodecOpts::new(use_4byte_asn, false))
}

pub fn decode_body_opts(
    msg_type: u8,
    body: &[u8],
    opts: BgpCodecOpts,
) -> Result<BgpMessage, BgpCodecError> {
    match msg_type {
        MSG_OPEN => Ok(BgpMessage::Open(decode_open(body)?)),
        MSG_UPDATE => Ok(BgpMessage::Update(decode_update(body, opts)?)),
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
        MSG_KEEPALIVE => {
            if !body.is_empty() {
                return Err(BgpCodecError::InvalidLength(
                    (BGP_HEADER_LEN + body.len()) as u16,
                ));
            }
            Ok(BgpMessage::Keepalive)
        }
        MSG_ROUTE_REFRESH => {
            let invalid = || BgpCodecError::InvalidLength((BGP_HEADER_LEN + body.len()) as u16);
            let (&[a0, a1, subtype, safi], rest) =
                body.split_first_chunk::<4>().ok_or_else(invalid)?;
            let afi = u16::from_be_bytes([a0, a1]);
            if rest.is_empty() {
                Ok(BgpMessage::RouteRefresh { afi, subtype, safi })
            } else if subtype == RR_SUBTYPE_NORMAL && matches!(afi, AFI_IPV4 | AFI_IPV6) {
                decode_orf_refresh(afi, safi, rest).ok_or_else(invalid)
            } else {
                Err(invalid())
            }
        }
        other => Err(BgpCodecError::UnknownMessageType(other)),
    }
}

fn decode_orf_capability(mut data: &[u8]) -> Option<Vec<(u16, u8, u8)>> {
    let mut entries = Vec::new();
    while !data.is_empty() {
        let (&[a0, a1, _, safi, count], rest) = data.split_first_chunk::<5>()?;
        let (types, rest) = rest.split_at_checked(usize::from(count) * 2)?;
        for &[orf_type, flags] in types.as_chunks::<2>().0 {
            if orf_type == ORF_TYPE_PREFIX {
                entries.push((u16::from_be_bytes([a0, a1]), safi, flags));
            }
        }
        data = rest;
    }
    Some(entries)
}

fn encode_open(open: &OpenMessage) -> Result<Vec<u8>, BgpCodecError> {
    let mut params = Vec::new();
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
            BgpCapability::EnhancedRouteRefresh => {
                cap_bytes.push(CAP_ENHANCED_ROUTE_REFRESH);
                cap_bytes.push(0);
            }
            BgpCapability::PrefixOrf(entries) => {
                cap_bytes.push(CAP_ORF);
                cap_bytes.push((entries.len() * 7) as u8);
                for &(afi, safi, flags) in entries {
                    cap_bytes.extend_from_slice(&afi.to_be_bytes());
                    cap_bytes.extend_from_slice(&[0, safi, 1, ORF_TYPE_PREFIX, flags]);
                }
            }
            BgpCapability::GracefulRestart {
                restart_time,
                notification,
                restarting,
                afis,
            } => {
                let clen = 2 + afis.len() * 4;
                cap_bytes.push(CAP_GRACEFUL_RESTART);
                cap_bytes.push(clen as u8);
                let flags = if *notification {
                    GR_FLAG_NOTIFICATION
                } else {
                    0
                } | if *restarting { GR_FLAG_RESTART } else { 0 };
                cap_bytes.extend_from_slice(&(restart_time & 0x0FFF | flags).to_be_bytes());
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
            BgpCapability::ExtendedNextHop(entries) => {
                cap_bytes.push(CAP_EXTENDED_NEXT_HOP);
                cap_bytes.push((entries.len() * 6) as u8);
                for &(nlri_afi, nlri_safi, nh_afi) in entries {
                    cap_bytes.extend_from_slice(&nlri_afi.to_be_bytes());
                    cap_bytes.extend_from_slice(&nlri_safi.to_be_bytes());
                    cap_bytes.extend_from_slice(&nh_afi.to_be_bytes());
                }
            }
            BgpCapability::Role(role) => {
                cap_bytes.push(CAP_BGP_ROLE);
                cap_bytes.push(1);
                cap_bytes.push(*role as u8);
            }
            BgpCapability::AddPath(entries) => {
                cap_bytes.push(CAP_ADD_PATH);
                cap_bytes.push((entries.len() * 4) as u8);
                for &(afi, safi, flags) in entries {
                    cap_bytes.extend_from_slice(&afi.to_be_bytes());
                    cap_bytes.push(safi);
                    cap_bytes.push(flags);
                }
            }
            BgpCapability::ExtendedMessages => {
                cap_bytes.extend_from_slice(&[CAP_EXTENDED_MESSAGES, 0]);
            }
            BgpCapability::LongLivedGracefulRestart(entries) => {
                cap_bytes.push(CAP_LONG_LIVED_GR);
                cap_bytes.push((entries.len() * 7) as u8);
                for &(afi, safi, fwd_preserved, secs) in entries {
                    cap_bytes.extend_from_slice(&afi.to_be_bytes());
                    cap_bytes.push(safi);
                    cap_bytes.push(if fwd_preserved { 0x80 } else { 0x00 });
                    cap_bytes.extend_from_slice(&secs.to_be_bytes()[1..]);
                }
            }
            BgpCapability::Unknown { code, data } => {
                cap_bytes.push(*code);
                cap_bytes.push(data.len() as u8);
                cap_bytes.extend_from_slice(data);
            }
        }
        params.push(cap_bytes);
    }

    // RFC 9072: more than 255 bytes of parameters need two-byte lengths.
    let short_len: usize = params.iter().map(|p| 2 + p.len()).sum();
    let extended = short_len > usize::from(u8::MAX);

    let mut out = Vec::with_capacity(13 + short_len + params.len());
    out.push(open.version);
    out.extend_from_slice(&open.my_as.to_be_bytes());
    out.extend_from_slice(&open.hold_time.to_be_bytes());
    out.extend_from_slice(&open.bgp_id.octets());
    if extended {
        let len = u16::try_from(short_len + params.len())
            .map_err(|_| BgpCodecError::InvalidLength(u16::MAX))?;
        out.extend_from_slice(&[u8::MAX, OPEN_PARAM_EXTENDED_LEN]);
        out.extend_from_slice(&len.to_be_bytes());
    } else {
        out.push(short_len as u8);
    }
    for param in params {
        out.push(OPEN_PARAM_CAPABILITIES);
        if extended {
            out.extend_from_slice(&(param.len() as u16).to_be_bytes());
        } else {
            out.push(param.len() as u8);
        }
        out.extend_from_slice(&param);
    }
    Ok(out)
}

fn decode_open(body: &[u8]) -> Result<OpenMessage, BgpCodecError> {
    if body.len() < 10 {
        return Err(BgpCodecError::Malformed("OPEN too short".into()));
    }
    let version = body[0];
    let my_as = u16::from_be_bytes([body[1], body[2]]);
    let hold_time = u16::from_be_bytes([body[3], body[4]]);
    let bgp_id = Ipv4Addr::new(body[5], body[6], body[7], body[8]);
    // RFC 9072 §2: a parameter of type 255 in front tells that the lengths have two bytes.
    let (mut pos, opt_len, extended) = match body[9..] {
        [n, OPEN_PARAM_EXTENDED_LEN, hi, lo, ..] if n != 0 => {
            (13, usize::from(u16::from_be_bytes([hi, lo])), true)
        }
        _ => (10, usize::from(body[9]), false),
    };
    let end = pos + opt_len;
    if body.len() < end {
        return Err(BgpCodecError::Malformed("OPEN opt_params truncated".into()));
    }

    let mut capabilities = Vec::new();
    let param_header = if extended { 3 } else { 2 };
    while pos + param_header <= end {
        let param_type = body[pos];
        let param_len = if extended {
            usize::from(u16::from_be_bytes([body[pos + 1], body[pos + 2]]))
        } else {
            usize::from(body[pos + 1])
        };
        pos += param_header;
        if pos + param_len > end {
            return Err(BgpCodecError::Malformed("OPEN opt_param overflow".into()));
        }
        if param_type == OPEN_PARAM_CAPABILITIES {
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
                    (CAP_ENHANCED_ROUTE_REFRESH, 0) => BgpCapability::EnhancedRouteRefresh,
                    (CAP_GRACEFUL_RESTART, n) if n >= 2 && (n - 2) % 4 == 0 => {
                        let flags_and_time = u16::from_be_bytes([cdata[0], cdata[1]]);
                        let mut afis = Vec::new();
                        for chunk in cdata[2..].as_chunks::<4>().0 {
                            afis.push((
                                u16::from_be_bytes([chunk[0], chunk[1]]),
                                chunk[2],
                                (chunk[3] & 0x80) != 0,
                            ));
                        }
                        BgpCapability::GracefulRestart {
                            restart_time: flags_and_time & 0x0FFF,
                            notification: flags_and_time & GR_FLAG_NOTIFICATION != 0,
                            restarting: flags_and_time & GR_FLAG_RESTART != 0,
                            afis,
                        }
                    }
                    (CAP_ORF, _) => match decode_orf_capability(cdata) {
                        Some(entries) => BgpCapability::PrefixOrf(entries),
                        None => BgpCapability::Unknown {
                            code,
                            data: cdata.to_vec(),
                        },
                    },
                    (CAP_FOUR_OCTET_ASN, 4) => BgpCapability::FourOctetAsn(u32::from_be_bytes([
                        cdata[0], cdata[1], cdata[2], cdata[3],
                    ])),
                    (CAP_EXTENDED_NEXT_HOP, n) if n > 0 && n % 6 == 0 => {
                        let mut entries = Vec::with_capacity(n / 6);
                        for chunk in cdata.as_chunks::<6>().0 {
                            entries.push((
                                u16::from_be_bytes([chunk[0], chunk[1]]),
                                u16::from_be_bytes([chunk[2], chunk[3]]),
                                u16::from_be_bytes([chunk[4], chunk[5]]),
                            ));
                        }
                        BgpCapability::ExtendedNextHop(entries)
                    }
                    (CAP_BGP_ROLE, 1) => match BgpRole::from_u8(cdata[0]) {
                        Some(role) => BgpCapability::Role(role),
                        None => BgpCapability::Unknown {
                            code,
                            data: cdata.to_vec(),
                        },
                    },
                    (CAP_ADD_PATH, n) if n > 0 && n % 4 == 0 => {
                        let mut entries = Vec::with_capacity(n / 4);
                        for chunk in cdata.as_chunks::<4>().0 {
                            entries.push((
                                u16::from_be_bytes([chunk[0], chunk[1]]),
                                chunk[2],
                                chunk[3],
                            ));
                        }
                        BgpCapability::AddPath(entries)
                    }
                    (CAP_EXTENDED_MESSAGES, 0) => BgpCapability::ExtendedMessages,
                    (CAP_LONG_LIVED_GR, n) if n % 7 == 0 => {
                        let entry = |&[a0, a1, safi, flags, t0, t1, t2]: &[u8; 7]| {
                            (
                                u16::from_be_bytes([a0, a1]),
                                safi,
                                flags & 0x80 != 0,
                                u32::from_be_bytes([0, t0, t1, t2]),
                            )
                        };
                        BgpCapability::LongLivedGracefulRestart(
                            cdata.as_chunks::<7>().0.iter().map(entry).collect(),
                        )
                    }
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

fn encode_update(upd: &UpdateMessage, opts: BgpCodecOpts) -> Vec<u8> {
    let mut withdrawn = Vec::new();
    for (idx, pfx) in upd.withdrawn_routes.iter().enumerate() {
        if opts.add_path_for(AFI_IPV4) {
            let pid = upd.withdrawn_path_ids.get(idx).copied().unwrap_or(0);
            withdrawn.extend_from_slice(&pid.to_be_bytes());
        }
        encode_v4_prefix(*pfx, &mut withdrawn);
    }

    let mut attrs = Vec::new();
    for attr in &upd.attributes {
        encode_path_attr(attr, opts, &mut attrs);
    }

    let mut nlri = Vec::new();
    for (idx, pfx) in upd.nlri.iter().enumerate() {
        if opts.add_path_for(AFI_IPV4) {
            let pid = upd.nlri_path_ids.get(idx).copied().unwrap_or(0);
            nlri.extend_from_slice(&pid.to_be_bytes());
        }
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

fn decode_update(body: &[u8], opts: BgpCodecOpts) -> Result<UpdateMessage, BgpCodecError> {
    if body.len() < 4 {
        return Err(BgpCodecError::Malformed("UPDATE too short".into()));
    }
    let withdrawn_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if body.len() < 2 + withdrawn_len + 2 {
        return Err(BgpCodecError::Malformed(
            "UPDATE withdrawn truncated".into(),
        ));
    }
    let (withdrawn_routes, withdrawn_path_ids) =
        decode_v4_prefixes_opts(&body[2..2 + withdrawn_len], opts.add_path_for(AFI_IPV4))?;

    let attr_len_pos = 2 + withdrawn_len;
    let attr_len = usize::from(u16::from_be_bytes([
        body[attr_len_pos],
        body[attr_len_pos + 1],
    ]));
    let attr_start = attr_len_pos + 2;
    let attr_end = attr_start + attr_len;
    if body.len() < attr_end {
        return Err(BgpCodecError::Malformed(
            "UPDATE attributes truncated".into(),
        ));
    }

    let attributes = decode_path_attrs(&body[attr_start..attr_end], opts)?;
    let (nlri, nlri_path_ids) =
        decode_v4_prefixes_opts(&body[attr_end..], opts.add_path_for(AFI_IPV4))?;

    Ok(UpdateMessage {
        withdrawn_routes,
        withdrawn_path_ids,
        attributes,
        nlri,
        nlri_path_ids,
    })
}

/// The bytes that a prefix takes in a message
fn nlri_len(prefix_len: u8, afi: u16, safi: u8, opts: BgpCodecOpts) -> usize {
    let path_id = if opts.add_path_for(afi) { 4 } else { 0 };
    path_id + label_len(safi) + 1 + usize::from(prefix_len).div_ceil(8)
}

/// Puts announcements with the same attributes into as few UPDATEs as the longest message that the
/// session allows makes possible.
pub struct Packer {
    opts: BgpCodecOpts,
    messages: Vec<PackedMessage>,
    groups: Vec<PackedGroup>,
    /// By the encoded attributes, and what `MP_REACH_NLRI` has in front of the prefixes
    by_content: FastMap<(Vec<u8>, Option<Vec<u8>>), usize>,
}

struct PackedMessage {
    group: usize,
    /// The encoded prefixes
    nlri: Vec<u8>,
}

/// Announcements with the same attributes
struct PackedGroup {
    /// The message that the next prefix goes into
    message: usize,
    /// The length of a message without any prefixes
    base_len: usize,
    /// Whether the prefixes are in `MP_REACH_NLRI`
    has_reach: bool,
    afi: u16,
    safi: u8,
}

impl Packer {
    pub fn new(opts: BgpCodecOpts) -> Self {
        Self {
            opts,
            messages: Vec::new(),
            groups: Vec::new(),
            by_content: FastMap::default(),
        }
    }

    /// Adds an announcement of one prefix. Returns a number for its attributes, or `None` if it is
    /// too long to be sent.
    pub fn push(&mut self, update: &UpdateMessage) -> Option<usize> {
        let mut encoded = Vec::with_capacity(128);
        let mut reach = None;
        for attribute in &update.attributes {
            if let PathAttribute::MpReachNlri { .. } = attribute {
                reach = Some(attribute);
            } else {
                encode_path_attr(attribute, self.opts, &mut encoded);
            }
        }
        let (family, start, prefix, path_id, label) = match reach {
            Some(PathAttribute::MpReachNlri {
                afi,
                safi,
                nexthop,
                nexthop_ll,
                nlri,
                path_ids,
                labels,
            }) => (
                (*afi, *safi),
                Some(reach_start(*afi, *safi, *nexthop, *nexthop_ll)),
                *nlri.first()?,
                path_ids.first(),
                labels.first(),
            ),
            _ => (
                (AFI_IPV4, SAFI_UNICAST),
                None,
                NetAddr::V4(*update.nlri.first()?),
                update.nlri_path_ids.first(),
                None,
            ),
        };
        let key = (encoded, start);
        let group = if let Some(&group) = self.by_content.get(&key) {
            group
        } else {
            let (afi, safi) = family;
            let mut base_len = BGP_HEADER_LEN + 4 + key.0.len();
            if let Some(start) = &key.1 {
                // The length of an attribute only takes two bytes if one is not enough.
                let is_short = self.opts.max_message_len() <= base_len + 3 + 255;
                base_len += if is_short { 3 } else { 4 } + start.len();
            }
            let len = base_len + nlri_len(prefix.prefix_len(), afi, safi, self.opts);
            if len > self.opts.max_message_len() {
                return None;
            }
            let group = self.groups.len();
            self.groups.push(PackedGroup {
                message: self.messages.len(),
                base_len,
                has_reach: key.1.is_some(),
                afi,
                safi,
            });
            self.messages.push(PackedMessage {
                group,
                nlri: Vec::new(),
            });
            self.by_content.insert(key, group);
            group
        };
        self.push_to(group, prefix, path_id.copied(), label.copied())
            .then_some(group)
    }

    /// Adds a prefix to those with the same attributes, and returns whether there is room for it.
    /// `path_id` and `label` are only for where these are sent.
    pub fn push_to(
        &mut self,
        group: usize,
        prefix: NetAddr,
        path_id: Option<u32>,
        label: Option<u32>,
    ) -> bool {
        let number = group;
        let group = &mut self.groups[number];
        if !group.has_reach && !matches!(prefix, NetAddr::V4(_)) {
            return false;
        }
        let more = nlri_len(prefix.prefix_len(), group.afi, group.safi, self.opts);
        let most = self.opts.max_message_len() - group.base_len;
        let is_full = |message: &PackedMessage| message.nlri.len() + more > most;
        if is_full(&self.messages[group.message]) {
            if more > most {
                return false;
            }
            group.message = self.messages.len();
            self.messages.push(PackedMessage {
                group: number,
                nlri: Vec::new(),
            });
        }
        let nlri = &mut self.messages[group.message].nlri;
        encode_nlri(
            prefix, path_id, label, group.afi, group.safi, self.opts, nlri,
        );
        true
    }

    /// The encoded messages
    pub fn finish(self) -> Vec<Vec<u8>> {
        let mut attributes = vec![(&[][..], None); self.groups.len()];
        for ((encoded, start), group) in &self.by_content {
            attributes[*group] = (encoded, start.as_ref());
        }
        let encode = |message: &PackedMessage| {
            let (encoded, start) = attributes[message.group];
            let len = self.groups[message.group].base_len + message.nlri.len();
            let mut out = Vec::with_capacity(len);
            out.extend([0xFF; 16]);
            // The lengths of the message, of what is withdrawn, and of the attributes
            out.extend([0, 0, MSG_UPDATE, 0, 0, 0, 0]);
            let first = out.len();
            out.extend_from_slice(encoded);
            if let Some(start) = start {
                let len = start.len() + message.nlri.len();
                push_attr_header(ATTR_FLAG_OPTIONAL, ATTR_MP_REACH_NLRI, len, &mut out);
                out.extend_from_slice(start);
                out.extend_from_slice(&message.nlri);
            }
            let attributes_len = (out.len() - first) as u16;
            out[first - 2..first].copy_from_slice(&attributes_len.to_be_bytes());
            if start.is_none() {
                out.extend_from_slice(&message.nlri);
            }
            let len = out.len() as u16;
            out[16..18].copy_from_slice(&len.to_be_bytes());
            out
        };
        self.messages.iter().map(encode).collect()
    }
}

/// What `MP_REACH_NLRI` has in front of the prefixes
fn reach_start(afi: u16, safi: u8, next_hop: IpAddr, link_local: Option<Ipv6Addr>) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + 32);
    out.extend_from_slice(&afi.to_be_bytes());
    out.push(safi);
    match (next_hop, link_local) {
        (IpAddr::V4(v4), _) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        (IpAddr::V6(v6), Some(ll)) => {
            out.push(32);
            out.extend_from_slice(&v6.octets());
            out.extend_from_slice(&ll.octets());
        }
        (IpAddr::V6(v6), None) => {
            out.push(16);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.push(0);
    out
}

/// Adds an announced prefix. `path_id` and `label` are only for where these are sent.
fn encode_nlri(
    prefix: NetAddr,
    path_id: Option<u32>,
    label: Option<u32>,
    afi: u16,
    safi: u8,
    opts: BgpCodecOpts,
    out: &mut Vec<u8>,
) {
    if opts.add_path_for(afi) {
        out.extend_from_slice(&path_id.unwrap_or(0).to_be_bytes());
    }
    let label = (safi == SAFI_LABELED).then(|| label_field(label.unwrap_or(IMPLICIT_NULL)));
    encode_net_prefix(prefix, label, out);
}

/// The UPDATEs that withdraw these prefixes with their path IDs, which all belong to the same
/// address family. They are as few as the longest message that the session allows makes possible.
pub fn withdraw_updates(
    afi: u16,
    safi: u8,
    paths: &[(NetAddr, u32)],
    opts: BgpCodecOpts,
) -> Vec<UpdateMessage> {
    // Two lengths; for MP_UNREACH_NLRI also the attribute header, AFI and SAFI
    let base_len = BGP_HEADER_LEN + 4 + 4 + 3;
    let mut updates = Vec::new();
    let mut rest = paths;
    while !rest.is_empty() {
        let mut len = base_len;
        let fits = |(prefix, _): &&(NetAddr, u32)| {
            len += nlri_len(prefix.prefix_len(), afi, safi, opts);
            len <= opts.max_message_len()
        };
        let count = rest.iter().take_while(fits).count().max(1);
        let (now, later) = rest.split_at(count);
        rest = later;
        let path_ids = now
            .iter()
            .filter(|_| opts.add_path_for(afi))
            .map(|(_, id)| *id)
            .collect();
        let withdrawn = now.iter().map(|(prefix, _)| *prefix);
        updates.push(if (afi, safi) == (AFI_IPV4, SAFI_UNICAST) {
            let ipv4 = withdrawn.filter_map(|prefix| match prefix {
                NetAddr::V4(net) => Some(net),
                _ => None,
            });
            UpdateMessage {
                withdrawn_routes: ipv4.collect(),
                withdrawn_path_ids: path_ids,
                ..UpdateMessage::default()
            }
        } else {
            UpdateMessage {
                attributes: vec![PathAttribute::MpUnreachNlri {
                    afi,
                    safi,
                    withdrawn: withdrawn.collect(),
                    path_ids,
                }],
                ..UpdateMessage::default()
            }
        });
    }
    updates
}

fn encode_as_segments(segments: &[AsSegment], use_4byte_asn: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(64);
    for seg in segments {
        let (seg_type, asns) = match seg {
            AsSegment::AsSet(s) => (1u8, s),
            AsSegment::AsSequence(s) => (2u8, s),
            AsSegment::ConfedSequence(s) => (3u8, s),
            AsSegment::ConfedSet(s) => (4u8, s),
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

fn encode_path_attr(attr: &PathAttribute, opts: BgpCodecOpts, out: &mut Vec<u8>) {
    let use_4byte_asn = opts.use_4byte_asn;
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
            (
                ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE,
                ATTR_AGGREGATOR,
                v,
            )
        }
        PathAttribute::Communities(comms) => {
            let mut v = Vec::with_capacity(comms.len() * 4);
            for (hi, lo) in comms {
                v.extend_from_slice(&hi.to_be_bytes());
                v.extend_from_slice(&lo.to_be_bytes());
            }
            (
                ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE,
                ATTR_COMMUNITIES,
                v,
            )
        }
        PathAttribute::ExtCommunities(comms) => {
            let mut v = Vec::with_capacity(comms.len() * 8);
            for ec in comms {
                v.extend_from_slice(&ec.to_be_bytes());
            }
            (
                ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE,
                ATTR_EXT_COMMUNITIES,
                v,
            )
        }
        PathAttribute::Ipv6ExtCommunities(all) => (
            ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE,
            ATTR_IPV6_EXT_COMMUNITIES,
            all.iter().flat_map(Ipv6ExtCommunity::octets).collect(),
        ),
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
        PathAttribute::As4Aggregator { asn, ip } => {
            let mut v = Vec::with_capacity(8);
            v.extend_from_slice(&asn.to_be_bytes());
            v.extend_from_slice(&ip.octets());
            (
                ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE,
                ATTR_AS4_AGGREGATOR,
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
        PathAttribute::Otc(asn) => (
            ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE,
            ATTR_OTC,
            asn.to_be_bytes().to_vec(),
        ),
        PathAttribute::Aigp(metric) => {
            let mut v = vec![AIGP_TLV_METRIC, 0, AIGP_TLV_METRIC_LEN as u8];
            v.extend_from_slice(&metric.to_be_bytes());
            (ATTR_FLAG_OPTIONAL, ATTR_AIGP, v)
        }
        PathAttribute::MpReachNlri {
            afi,
            safi,
            nexthop,
            nexthop_ll,
            nlri,
            path_ids,
            labels,
        } => {
            let mut v = reach_start(*afi, *safi, *nexthop, *nexthop_ll);
            for (idx, net) in nlri.iter().enumerate() {
                let (path_id, label) = (path_ids.get(idx).copied(), labels.get(idx).copied());
                encode_nlri(*net, path_id, label, *afi, *safi, opts, &mut v);
            }
            (ATTR_FLAG_OPTIONAL, ATTR_MP_REACH_NLRI, v)
        }
        PathAttribute::MpUnreachNlri {
            afi,
            safi,
            withdrawn,
            path_ids,
        } => {
            let mut v = Vec::new();
            v.extend_from_slice(&afi.to_be_bytes());
            v.push(*safi);
            for (idx, net) in withdrawn.iter().enumerate() {
                if opts.add_path_for(*afi) {
                    let pid = path_ids.get(idx).copied().unwrap_or(0);
                    v.extend_from_slice(&pid.to_be_bytes());
                }
                // RFC 8277 §2.4: a value that receivers ignore.
                let label = (*safi == SAFI_LABELED).then_some([0x80, 0, 0]);
                encode_net_prefix(*net, label, &mut v);
            }
            (ATTR_FLAG_OPTIONAL, ATTR_MP_UNREACH_NLRI, v)
        }
        PathAttribute::LinkStateReach { next_hop, nlri } => {
            let mut v = AFI_LINK_STATE.to_be_bytes().to_vec();
            v.push(SAFI_LINK_STATE);
            match next_hop {
                IpAddr::V4(ip) => {
                    v.push(4);
                    v.extend(ip.octets());
                }
                IpAddr::V6(ip) => {
                    v.push(16);
                    v.extend(ip.octets());
                }
            }
            v.push(0);
            v.extend(nlri.iter().flatten());
            (ATTR_FLAG_OPTIONAL, ATTR_MP_REACH_NLRI, v)
        }
        PathAttribute::FlowReach { v6, rules } => {
            let mut v = flow_family(*v6).to_vec();
            // No next hop, and a reserved field
            v.extend([0, 0]);
            rules.iter().for_each(|rule| rule.write_nlri(&mut v));
            (ATTR_FLAG_OPTIONAL, ATTR_MP_REACH_NLRI, v)
        }
        PathAttribute::FlowUnreach { v6, rules } => {
            let mut v = flow_family(*v6).to_vec();
            rules.iter().for_each(|rule| rule.write_nlri(&mut v));
            (ATTR_FLAG_OPTIONAL, ATTR_MP_UNREACH_NLRI, v)
        }
        PathAttribute::OverlayReach {
            family,
            next_hop,
            routes,
        } => {
            let mut v = overlay_family(*family).to_vec();
            v.push(0);
            if family.has_long_next_hop() {
                v.extend([0; 8]);
            }
            match next_hop {
                // RFC 4659 3.2.1.2
                IpAddr::V4(ip) if *family == OverlayFamily::Vpn6 => {
                    v.extend(ip.to_ipv6_mapped().octets());
                }
                IpAddr::V4(ip) => v.extend(ip.octets()),
                IpAddr::V6(ip) => v.extend(ip.octets()),
            }
            v[3] = v.len() as u8 - 4;
            v.push(0);
            routes
                .iter()
                .for_each(|(key, info)| key.write(Some(info), &mut v));
            (ATTR_FLAG_OPTIONAL, ATTR_MP_REACH_NLRI, v)
        }
        PathAttribute::OverlayUnreach { family, routes } => {
            let mut v = overlay_family(*family).to_vec();
            routes.iter().for_each(|key| key.write(None, &mut v));
            (ATTR_FLAG_OPTIONAL, ATTR_MP_UNREACH_NLRI, v)
        }
        PathAttribute::LinkStateUnreach(nlri) => {
            let mut v = AFI_LINK_STATE.to_be_bytes().to_vec();
            v.push(SAFI_LINK_STATE);
            v.extend(nlri.iter().flatten());
            (ATTR_FLAG_OPTIONAL, ATTR_MP_UNREACH_NLRI, v)
        }
        PathAttribute::LinkState(tlvs) => (ATTR_FLAG_OPTIONAL, ATTR_LINK_STATE, tlvs.clone()),
        PathAttribute::MalformedKnown { .. } => return,
        PathAttribute::Unknown {
            flags,
            type_code,
            data,
        } => (*flags & !ATTR_FLAG_EXTENDED_LEN, *type_code, data.clone()),
    };

    push_attr_header(base_flags, type_code, value.len(), out);
    out.extend_from_slice(&value);
}

fn push_attr_header(flags: u8, type_code: u8, len: usize, out: &mut Vec<u8>) {
    if len > 255 {
        out.push(flags | ATTR_FLAG_EXTENDED_LEN);
        out.push(type_code);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(flags & !ATTR_FLAG_EXTENDED_LEN);
        out.push(type_code);
        out.push(len as u8);
    }
}

fn decode_path_attrs(buf: &[u8], opts: BgpCodecOpts) -> Result<Vec<PathAttribute>, BgpCodecError> {
    let use_4byte_asn = opts.use_4byte_asn;
    let mut attrs = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        if pos + 2 > buf.len() {
            // BGP-9 / RFC 7606 §4: truncated attribute inside valid attr_len -> treat-as-withdraw
            attrs.push(PathAttribute::MalformedKnown {
                type_code: 0,
                reason: "attribute header truncated".into(),
            });
            break;
        }
        let flags = buf[pos];
        let type_code = buf[pos + 1];
        pos += 2;
        let len = if (flags & ATTR_FLAG_EXTENDED_LEN) != 0 {
            if pos + 2 > buf.len() {
                attrs.push(PathAttribute::MalformedKnown {
                    type_code,
                    reason: "extended attr len truncated".into(),
                });
                break;
            }
            let l = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
            pos += 2;
            l
        } else {
            if pos + 1 > buf.len() {
                attrs.push(PathAttribute::MalformedKnown {
                    type_code,
                    reason: "attr len truncated".into(),
                });
                break;
            }
            let l = usize::from(buf[pos]);
            pos += 1;
            l
        };
        if pos + len > buf.len() {
            attrs.push(PathAttribute::MalformedKnown {
                type_code,
                reason: "attr payload truncated".into(),
            });
            break;
        }
        let data = &buf[pos..pos + len];
        pos += len;

        // RFC 7606: Never let malformed known attributes fall through to UnknownTransitive!
        let attr = match type_code {
            ATTR_ORIGIN => {
                if data.len() == 1 {
                    match BgpOrigin::try_from(data[0]) {
                        Ok(o) => PathAttribute::Origin(o),
                        Err(e) => PathAttribute::MalformedKnown {
                            type_code,
                            reason: e.to_string(),
                        },
                    }
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid ORIGIN len {}", data.len()),
                    }
                }
            }
            ATTR_AS_PATH => match decode_as_path(data, use_4byte_asn) {
                Ok(segs) => PathAttribute::AsPath(segs),
                Err(e) => PathAttribute::MalformedKnown {
                    type_code,
                    reason: e.to_string(),
                },
            },
            ATTR_AS4_PATH => match decode_as_path(data, true) {
                Ok(segs) => PathAttribute::As4Path(segs),
                Err(e) => PathAttribute::MalformedKnown {
                    type_code,
                    reason: e.to_string(),
                },
            },
            ATTR_NEXT_HOP => {
                if data.len() == 4 {
                    PathAttribute::NextHop(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid NEXT_HOP len {}", data.len()),
                    }
                }
            }
            ATTR_MED => {
                if data.len() == 4 {
                    PathAttribute::Med(u32::from_be_bytes([data[0], data[1], data[2], data[3]]))
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid MED len {}", data.len()),
                    }
                }
            }
            ATTR_LOCAL_PREF => {
                if data.len() == 4 {
                    PathAttribute::LocalPref(u32::from_be_bytes([
                        data[0], data[1], data[2], data[3],
                    ]))
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid LOCAL_PREF len {}", data.len()),
                    }
                }
            }
            ATTR_ATOMIC_AGGREGATE => {
                if data.is_empty() {
                    PathAttribute::AtomicAggregate
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid ATOMIC_AGGREGATE len {}", data.len()),
                    }
                }
            }
            ATTR_AGGREGATOR => {
                if use_4byte_asn && data.len() == 8 {
                    PathAttribute::Aggregator {
                        asn: u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
                        ip: Ipv4Addr::new(data[4], data[5], data[6], data[7]),
                    }
                } else if !use_4byte_asn && data.len() == 6 {
                    PathAttribute::Aggregator {
                        asn: u32::from(u16::from_be_bytes([data[0], data[1]])),
                        ip: Ipv4Addr::new(data[2], data[3], data[4], data[5]),
                    }
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid AGGREGATOR len {}", data.len()),
                    }
                }
            }
            ATTR_AS4_AGGREGATOR => {
                if data.len() == 8 {
                    PathAttribute::As4Aggregator {
                        asn: u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
                        ip: Ipv4Addr::new(data[4], data[5], data[6], data[7]),
                    }
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid AS4_AGGREGATOR len {}", data.len()),
                    }
                }
            }
            ATTR_COMMUNITIES => {
                if !data.is_empty() && data.len().is_multiple_of(4) {
                    let mut comms = Vec::with_capacity(data.len() / 4);
                    for chunk in data.as_chunks::<4>().0 {
                        comms.push((
                            u16::from_be_bytes([chunk[0], chunk[1]]),
                            u16::from_be_bytes([chunk[2], chunk[3]]),
                        ));
                    }
                    PathAttribute::Communities(comms)
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid COMMUNITIES len {}", data.len()),
                    }
                }
            }
            ATTR_EXT_COMMUNITIES => {
                if !data.is_empty() && data.len().is_multiple_of(8) {
                    let mut comms = Vec::with_capacity(data.len() / 8);
                    for chunk in data.as_chunks::<8>().0 {
                        comms.push(u64::from_be_bytes([
                            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                            chunk[7],
                        ]));
                    }
                    PathAttribute::ExtCommunities(comms)
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid EXT_COMMUNITIES len {}", data.len()),
                    }
                }
            }
            ATTR_IPV6_EXT_COMMUNITIES => match data.as_chunks::<{ Ipv6ExtCommunity::LEN }>() {
                (all, []) if !all.is_empty() => PathAttribute::Ipv6ExtCommunities(
                    all.iter().map(Ipv6ExtCommunity::from_octets).collect(),
                ),
                _ => PathAttribute::MalformedKnown {
                    type_code,
                    reason: format!("invalid length {} of IPv6 extended communities", data.len()),
                },
            },
            ATTR_LARGE_COMMUNITIES => {
                if !data.is_empty() && data.len().is_multiple_of(12) {
                    let mut comms = Vec::with_capacity(data.len() / 12);
                    for chunk in data.as_chunks::<12>().0 {
                        comms.push((
                            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                            u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
                            u32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]),
                        ));
                    }
                    PathAttribute::LargeCommunities(comms)
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid LARGE_COMMUNITIES len {}", data.len()),
                    }
                }
            }
            ATTR_ORIGINATOR_ID => {
                if data.len() == 4 {
                    PathAttribute::OriginatorId(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid ORIGINATOR_ID len {}", data.len()),
                    }
                }
            }
            ATTR_CLUSTER_LIST => {
                if !data.is_empty() && data.len().is_multiple_of(4) {
                    let mut ids = Vec::with_capacity(data.len() / 4);
                    for chunk in data.as_chunks::<4>().0 {
                        ids.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                    }
                    PathAttribute::ClusterList(ids)
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid CLUSTER_LIST len {}", data.len()),
                    }
                }
            }
            ATTR_LINK_STATE if flags & ATTR_FLAG_OPTIONAL != 0 => {
                PathAttribute::LinkState(data.to_vec())
            }
            ATTR_MP_REACH_NLRI => decode_mp_reach(data, opts)?,
            ATTR_MP_UNREACH_NLRI => decode_mp_unreach(data, opts)?,
            ATTR_OTC => {
                if data.len() == 4 {
                    PathAttribute::Otc(u32::from_be_bytes([data[0], data[1], data[2], data[3]]))
                } else {
                    PathAttribute::MalformedKnown {
                        type_code,
                        reason: format!("invalid OTC len {}", data.len()),
                    }
                }
            }
            // RFC 7311 §3: it is not transitive, so with that flag it is malformed.
            ATTR_AIGP if flags & ATTR_FLAG_TRANSITIVE == 0 => match decode_aigp(data) {
                Some(metric) => PathAttribute::Aigp(metric),
                None => PathAttribute::MalformedKnown {
                    type_code,
                    reason: "invalid AIGP TLVs".into(),
                },
            },
            ATTR_AIGP => PathAttribute::MalformedKnown {
                type_code,
                reason: "transitive AIGP".into(),
            },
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

/// The value of the first AIGP TLV; others are skipped.
fn decode_aigp(mut data: &[u8]) -> Option<u64> {
    let mut metric = None;
    while !data.is_empty() {
        let &[tlv_type, l0, l1] = data.first_chunk()?;
        let (tlv, rest) = data.split_at_checked(u16::from_be_bytes([l0, l1]).into())?;
        let value = tlv.get(3..)?;
        if tlv_type == AIGP_TLV_METRIC && metric.is_none() {
            metric = Some(u64::from_be_bytes(value.try_into().ok()?));
        }
        data = rest;
    }
    metric
}

fn decode_as_path(data: &[u8], use_4byte_asn: bool) -> Result<Vec<AsSegment>, BgpCodecError> {
    let mut segments = Vec::new();
    let asn_width = if use_4byte_asn { 4 } else { 2 };
    let mut pos = 0;
    while pos < data.len() {
        if pos + 2 > data.len() {
            return Err(BgpCodecError::Malformed(
                "AS_PATH segment header truncated".into(),
            ));
        }
        let seg_type = data[pos];
        let count = usize::from(data[pos + 1]);
        if count == 0 {
            // BGP-9 / RFC 7606: zero-length AS_PATH segment -> treat-as-withdraw
            return Err(BgpCodecError::Malformed(
                "zero-length AS_PATH segment".into(),
            ));
        }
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
            3 => segments.push(AsSegment::ConfedSequence(asns)),
            4 => segments.push(AsSegment::ConfedSet(asns)),
            other => {
                return Err(BgpCodecError::Malformed(format!(
                    "unknown AS_PATH segment type {other}"
                )));
            }
        }
    }
    Ok(segments)
}

fn decode_mp_reach(data: &[u8], opts: BgpCodecOpts) -> Result<PathAttribute, BgpCodecError> {
    if data.len() < 5 {
        return Err(BgpCodecError::Malformed("MP_REACH_NLRI too short".into()));
    }
    let afi = u16::from_be_bytes([data[0], data[1]]);
    let safi = data[2];
    let nh_len = usize::from(data[3]);
    if data.len() < 4 + nh_len + 1 {
        return Err(BgpCodecError::Malformed(
            "MP_REACH_NLRI nexthop truncated".into(),
        ));
    }
    let nh_slice = &data[4..4 + nh_len];
    if (afi, safi) == (AFI_LINK_STATE, SAFI_LINK_STATE) {
        let next_hop = if let Some(v6) = nh_slice.first_chunk::<16>() {
            IpAddr::from(*v6)
        } else if let Some(v4) = nh_slice.first_chunk::<4>() {
            IpAddr::from(*v4)
        } else {
            return Err(BgpCodecError::Malformed("BGP-LS next hop too short".into()));
        };
        let nlri = decode_link_state(&data[4 + nh_len + 1..])?;
        return Ok(PathAttribute::LinkStateReach { next_hop, nlri });
    }
    if let Some(v6) = is_flow_family(afi, safi) {
        let rules = decode_flows(v6, &data[4 + nh_len + 1..])?;
        return Ok(PathAttribute::FlowReach { v6, rules });
    }
    if let Some(family) = OverlayFamily::from_afi_safi(afi, safi) {
        let mut next_hop = nh_slice;
        if family.has_long_next_hop() {
            // The route distinguisher has to be 0. A link-local address may follow.
            next_hop = next_hop.get(8..).unwrap_or_default();
        }
        let next_hop = match (next_hop.first_chunk::<4>(), next_hop.first_chunk::<16>()) {
            (_, Some(v6)) => IpAddr::from(*v6).to_canonical(),
            (Some(v4), _) => IpAddr::from(*v4),
            _ => return Err(BgpCodecError::Malformed("next hop too short".into())),
        };
        let routes = decode_overlay(family, &data[4 + nh_len + 1..], false)?;
        return Ok(PathAttribute::OverlayReach {
            family,
            next_hop,
            routes,
        });
    }
    let (nexthop, nexthop_ll) = match (afi, nh_len) {
        (AFI_IPV4, 4) => (
            IpAddr::V4(Ipv4Addr::new(
                nh_slice[0],
                nh_slice[1],
                nh_slice[2],
                nh_slice[3],
            )),
            None,
        ),
        (AFI_IPV4 | AFI_IPV6, 16) => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&nh_slice[0..16]);
            (IpAddr::V6(Ipv6Addr::from(octets)), None)
        }
        (AFI_IPV4 | AFI_IPV6, 32) => {
            let mut global = [0u8; 16];
            let mut ll = [0u8; 16];
            global.copy_from_slice(&nh_slice[0..16]);
            ll.copy_from_slice(&nh_slice[16..32]);
            let (global, ll) = (Ipv6Addr::from(global), Ipv6Addr::from(ll));
            // Some speakers send this if they only have a link-local address.
            if global.is_unspecified() && ll.is_unicast_link_local() {
                (IpAddr::V6(ll), None)
            } else {
                (IpAddr::V6(global), Some(ll))
            }
        }
        _ => {
            return Err(BgpCodecError::Malformed(format!(
                "unsupported MP_REACH nexthop afi={afi} len={nh_len}"
            )));
        }
    };
    let nlri_start = 4 + nh_len + 1;
    let (nlri, path_ids, labels) =
        decode_net_prefixes_opts(afi, safi, &data[nlri_start..], opts.add_path_for(afi))?;
    Ok(PathAttribute::MpReachNlri {
        afi,
        safi,
        nexthop,
        nexthop_ll,
        nlri,
        path_ids,
        labels,
    })
}

fn overlay_family(family: OverlayFamily) -> [u8; 3] {
    let (afi, safi) = family.afi_safi();
    let [a, b] = afi.to_be_bytes();
    [a, b, safi]
}

/// Routes that make no sense are left out: their length still tells where the next one starts.
fn decode_overlay(
    family: OverlayFamily,
    mut field: &[u8],
    is_withdrawn: bool,
) -> Result<Vec<(OverlayKey, OverlayInfo)>, BgpCodecError> {
    let mut routes = Vec::new();
    while !field.is_empty() {
        let route = OverlayKey::read(family, &mut field, is_withdrawn).ok_or_else(|| {
            BgpCodecError::Malformed(format!("{} route truncated", family.name()))
        })?;
        match route {
            Some(route) => routes.push(route),
            None => tracing::warn!(family = family.name(), "discarding a malformed route"),
        }
    }
    Ok(routes)
}

fn flow_family(v6: bool) -> [u8; 3] {
    [0, if v6 { 2 } else { 1 }, SAFI_FLOW_SPEC]
}

/// Whether these are rules for IPv4 or IPv6
fn is_flow_family(afi: u16, safi: u8) -> Option<bool> {
    let is_known = safi == SAFI_FLOW_SPEC && [AFI_IPV4, AFI_IPV6].contains(&afi);
    is_known.then_some(afi == AFI_IPV6)
}

/// Rules that make no sense are left out: their length still tells where the next one starts.
fn decode_flows(v6: bool, mut field: &[u8]) -> Result<Vec<FlowRule>, BgpCodecError> {
    let mut rules = Vec::new();
    while !field.is_empty() {
        let nlri = FlowRule::split_nlri(&mut field)
            .ok_or_else(|| BgpCodecError::Malformed("flow specification truncated".into()))?;
        match FlowRule::decode(v6, nlri) {
            Some(rule) => rules.push(rule),
            None => tracing::warn!(?nlri, "discarding a malformed flow specification"),
        }
    }
    Ok(rules)
}

fn decode_link_state(field: &[u8]) -> Result<Vec<Vec<u8>>, BgpCodecError> {
    let nlris = iris_core::link_state::split_nlris(field);
    nlris.ok_or_else(|| BgpCodecError::Malformed("BGP-LS NLRI truncated".into()))
}

fn decode_mp_unreach(data: &[u8], opts: BgpCodecOpts) -> Result<PathAttribute, BgpCodecError> {
    if data.len() < 3 {
        return Err(BgpCodecError::Malformed("MP_UNREACH_NLRI too short".into()));
    }
    let afi = u16::from_be_bytes([data[0], data[1]]);
    let safi = data[2];
    if (afi, safi) == (AFI_LINK_STATE, SAFI_LINK_STATE) {
        return Ok(PathAttribute::LinkStateUnreach(decode_link_state(
            &data[3..],
        )?));
    }
    if let Some(v6) = is_flow_family(afi, safi) {
        let rules = decode_flows(v6, &data[3..])?;
        return Ok(PathAttribute::FlowUnreach { v6, rules });
    }
    if let Some(family) = OverlayFamily::from_afi_safi(afi, safi) {
        let routes = decode_overlay(family, &data[3..], true)?;
        let routes = routes.into_iter().map(|(key, _)| key).collect();
        return Ok(PathAttribute::OverlayUnreach { family, routes });
    }
    let (withdrawn, path_ids, _) =
        decode_net_prefixes_opts(afi, safi, &data[3..], opts.add_path_for(afi))?;
    Ok(PathAttribute::MpUnreachNlri {
        afi,
        safi,
        withdrawn,
        path_ids,
    })
}

fn encode_v4_prefix(net: Ipv4Net, out: &mut Vec<u8>) {
    encode_net_prefix(NetAddr::V4(net), None, out);
}

/// The bytes that a label takes in front of each prefix
const fn label_len(safi: u8) -> usize {
    if safi == SAFI_LABELED { 3 } else { 0 }
}

/// RFC 8277 §2.2: a label with the bit that marks the last one of a stack.
fn label_field(label: u32) -> [u8; 3] {
    let [_, field @ ..] = ((label & 0xf_ffff) << 4 | 1).to_be_bytes();
    field
}

fn encode_net_prefix(net: NetAddr, label: Option<[u8; 3]>, out: &mut Vec<u8>) {
    let (v4, v6);
    let (plen, octets) = match net {
        NetAddr::V4(net) => {
            v4 = net.network().octets();
            (net.prefix_len(), &v4[..])
        }
        NetAddr::V6(net) | NetAddr::V6From(net, _) => {
            v6 = net.network().octets();
            (net.prefix_len(), &v6[..])
        }
    };
    out.push(plen + if label.is_some() { 24 } else { 0 });
    out.extend(label.into_iter().flatten());
    out.extend_from_slice(&octets[..usize::from(plen).div_ceil(8)]);
}

fn decode_v4_prefixes_opts(
    buf: &[u8],
    add_path: bool,
) -> Result<(Vec<Ipv4Net>, Vec<u32>), BgpCodecError> {
    let mut out = Vec::new();
    let mut path_ids = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        if add_path {
            if pos + 4 > buf.len() {
                return Err(BgpCodecError::Malformed(
                    "Add-Path IPv4 path_id truncated".into(),
                ));
            }
            path_ids.push(u32::from_be_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            ]));
            pos += 4;
            if pos >= buf.len() {
                return Err(BgpCodecError::Malformed(
                    "Add-Path IPv4 prefix missing".into(),
                ));
            }
        }
        let plen = buf[pos];
        pos += 1;
        if plen > 32 {
            return Err(BgpCodecError::Malformed(format!(
                "invalid IPv4 plen {plen}"
            )));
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
    Ok((out, path_ids))
}

/// Prefixes with their path IDs and labels, which are left empty if there are none.
type Prefixes = (Vec<NetAddr>, Vec<u32>, Vec<u32>);

fn decode_net_prefixes_opts(
    afi: u16,
    safi: u8,
    mut buf: &[u8],
    add_path: bool,
) -> Result<Prefixes, BgpCodecError> {
    let error = |what: &str| BgpCodecError::Malformed(format!("AFI {afi} SAFI {safi}: {what}"));
    if !matches!(afi, AFI_IPV4 | AFI_IPV6) {
        return Err(BgpCodecError::Malformed(format!("unsupported AFI {afi}")));
    }
    let max_len = if afi == AFI_IPV4 { 32 } else { 128 };
    let (mut nets, mut path_ids, mut labels) = Prefixes::default();
    while !buf.is_empty() {
        if add_path {
            let (id, rest) = buf
                .split_first_chunk()
                .ok_or_else(|| error("path ID truncated"))?;
            path_ids.push(u32::from_be_bytes(*id));
            buf = rest;
        }
        let (&bits, rest) = buf.split_first().ok_or_else(|| error("prefix missing"))?;
        buf = rest;
        let mut plen = bits;
        if safi == SAFI_LABELED {
            // One label, as nobody was told that there may be more (RFC 8277 §2.1).
            let (label, rest) = buf
                .split_first_chunk::<3>()
                .ok_or_else(|| error("label truncated"))?;
            plen = bits.checked_sub(24).ok_or_else(|| error("no label"))?;
            labels.push(u32::from_be_bytes([0, label[0], label[1], label[2]]) >> 4);
            buf = rest;
        }
        if plen > max_len {
            return Err(error(&format!("invalid prefix length {plen}")));
        }
        let (bytes, rest) = buf
            .split_at_checked(usize::from(plen).div_ceil(8))
            .ok_or_else(|| error("prefix truncated"))?;
        buf = rest;
        let mut octets = [0u8; 16];
        octets[..bytes.len()].copy_from_slice(bytes);
        let ip = if afi == AFI_IPV4 {
            IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
        } else {
            IpAddr::V6(Ipv6Addr::from(octets))
        };
        let net = ipnet::IpNet::new(ip, plen).map_err(|e| error(&e.to_string()))?;
        nets.push(NetAddr::from(net));
    }
    Ok((nets, path_ids, labels))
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
                BgpCapability::PrefixOrf(vec![(AFI_IPV6, SAFI_UNICAST, ORF_SEND)]),
                BgpCapability::GracefulRestart {
                    restart_time: 120,
                    notification: true,
                    restarting: true,
                    afis: vec![(AFI_IPV4, SAFI_UNICAST, false)],
                },
                BgpCapability::FourOctetAsn(4200000001),
            ],
        });

        let raw = encode_message(&open, true).unwrap();
        let decoded = decode_body(raw[18], &raw[19..], true).unwrap();
        assert_eq!(open, decoded);

        // A peer that lists no family is only aware of graceful restart; its routes must go.
        let BgpMessage::Open(mut open) = decoded else {
            panic!("expected OPEN")
        };
        assert_eq!(open.graceful_restart_time(), Some(120));
        assert!(open.supports_graceful_notification());
        assert_eq!(open.prefix_orf_flags(AFI_IPV6, SAFI_UNICAST), ORF_SEND);
        assert_eq!(open.prefix_orf_flags(AFI_IPV4, SAFI_UNICAST), 0);
        for cap in &mut open.capabilities {
            if let BgpCapability::GracefulRestart { afis, .. } = cap {
                afis.clear();
            }
        }
        assert_eq!(open.graceful_restart_time(), None);
    }

    #[test]
    fn update_preserves_as_set_atomic_aggregate_and_large_communities() {
        let upd = BgpMessage::Update(UpdateMessage {
            withdrawn_routes: vec![Ipv4Net::from_str("198.51.100.0/24").unwrap()],
            withdrawn_path_ids: Vec::new(),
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
                PathAttribute::ExtCommunities(vec![iris_types::encode_ext_comm_as2(
                    0x02, 65001, 100,
                )]),
                PathAttribute::LargeCommunities(vec![(65001, 1, 100)]),
                PathAttribute::Ipv6ExtCommunities(vec![Ipv6ExtCommunity::new(
                    2,
                    "2001:db8::1".parse().unwrap(),
                    100,
                )]),
            ],
            nlri: vec![Ipv4Net::from_str("10.10.0.0/16").unwrap()],
            nlri_path_ids: Vec::new(),
        });

        let raw = encode_message(&upd, true).unwrap();
        let decoded = decode_body(raw[18], &raw[19..], true).unwrap();
        assert_eq!(upd, decoded);
    }

    #[test]
    fn rfc7606_malformed_known_attr_is_flagged_not_unknown_transitive() {
        // Construct an UPDATE carrying a malformed COMMUNITIES (3 bytes, not multiple of 4)
        let mut body = Vec::new();
        body.extend_from_slice(&0u16.to_be_bytes()); // withdrawn_len = 0
        // attr: flags=0xC0 (optional+transitive), type=8 (COMMUNITIES), len=3, payload=[1,2,3]
        let attr_bytes = [0xC0u8, ATTR_COMMUNITIES, 3, 1, 2, 3];
        body.extend_from_slice(&(attr_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(&attr_bytes);
        body.extend_from_slice(&[24, 10, 1, 2]); // 10.1.2.0/24

        let msg = decode_body(MSG_UPDATE, &body, true).unwrap();
        let BgpMessage::Update(upd) = msg else {
            panic!("expected UPDATE");
        };
        assert!(matches!(
            upd.attributes.as_slice(),
            [PathAttribute::MalformedKnown {
                type_code: ATTR_COMMUNITIES,
                ..
            }]
        ));
        assert_eq!(upd.nlri.len(), 1);
    }

    #[test]
    fn ipv6_32byte_nexthop_preserves_link_local() {
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let upd = BgpMessage::Update(UpdateMessage {
            withdrawn_routes: Vec::new(),
            withdrawn_path_ids: Vec::new(),
            attributes: vec![PathAttribute::MpReachNlri {
                afi: AFI_IPV6,
                safi: SAFI_UNICAST,
                nexthop: IpAddr::V6(global),
                nexthop_ll: Some(ll),
                nlri: vec![NetAddr::from_str("2001:db8:1::/48").unwrap()],
                path_ids: Vec::new(),
                labels: Vec::new(),
            }],
            nlri: Vec::new(),
            nlri_path_ids: Vec::new(),
        });
        let raw = encode_message(&upd, true).unwrap();
        let decoded = decode_body(raw[18], &raw[19..], true).unwrap();
        assert_eq!(upd, decoded);
    }

    #[test]
    fn link_local_nexthop_replaces_an_unspecified_global_one() {
        // IPv4 unicast, 32-byte next hop `::` and `fe80::1`, reserved byte, 10.0.0.0/8
        let mut data = vec![0, 1, 1, 32];
        data.extend(Ipv6Addr::UNSPECIFIED.octets());
        data.extend("fe80::1".parse::<Ipv6Addr>().unwrap().octets());
        data.extend([0, 8, 10]);
        let decoded = decode_mp_reach(&data, BgpCodecOpts::new(true, false)).unwrap();
        assert!(matches!(
            decoded,
            PathAttribute::MpReachNlri { nexthop, nexthop_ll: None, .. }
                if nexthop.to_string() == "fe80::1"
        ));
    }

    fn pack(
        updates: impl IntoIterator<Item = UpdateMessage>,
        opts: BgpCodecOpts,
    ) -> Vec<UpdateMessage> {
        let mut packer = Packer::new(opts);
        for update in updates {
            assert!(packer.push(&update).is_some());
        }
        decode_all(packer.finish(), opts)
    }

    fn decode_all(messages: Vec<Vec<u8>>, opts: BgpCodecOpts) -> Vec<UpdateMessage> {
        let decode = |message: Vec<u8>| {
            assert!(message.len() <= opts.max_message_len());
            let len = usize::from(u16::from_be_bytes([message[16], message[17]]));
            assert_eq!(len, message.len());
            let decoded = decode_body_opts(message[18], &message[19..], opts).unwrap();
            // The same as when it is encoded in the other way
            assert_eq!(encode_message_opts(&decoded, opts).unwrap(), message);
            let BgpMessage::Update(update) = decoded else {
                panic!("not an UPDATE");
            };
            update
        };
        messages.into_iter().map(decode).collect()
    }

    #[test]
    fn prefixes_of_any_family_are_packed() {
        let families = [
            (AFI_IPV6, SAFI_UNICAST, "2001:db8::1", None),
            (AFI_IPV6, SAFI_UNICAST, "2001:db8::1", Some("fe80::1")),
            (AFI_IPV4, SAFI_UNICAST, "2001:db8::1", None),
            (AFI_IPV4, SAFI_LABELED, "192.0.2.1", None),
        ];
        for (has_path_ids, (afi, safi, next_hop, link_local)) in [false, true]
            .into_iter()
            .flat_map(|b| families.map(|f| (b, f)))
        {
            let mut opts = BgpCodecOpts::new(true, has_path_ids);
            opts.add_path_v6 = has_path_ids;
            let prefixes: Vec<NetAddr> = (0..2000)
                .map(|i| match afi {
                    AFI_IPV4 => format!("10.{}.{}.0/24", i / 256, i % 256),
                    _ => format!("2001:db8:{i:x}::/48"),
                })
                .map(|prefix| prefix.parse().unwrap())
                .collect();
            let is_labeled = safi == SAFI_LABELED;
            let update = |(i, prefix): (usize, &NetAddr)| UpdateMessage {
                attributes: vec![
                    PathAttribute::Origin(BgpOrigin::Igp),
                    PathAttribute::MpReachNlri {
                        afi,
                        safi,
                        nexthop: next_hop.parse().unwrap(),
                        nexthop_ll: link_local.map(|ip| ip.parse().unwrap()),
                        nlri: vec![*prefix],
                        path_ids: has_path_ids.then_some(i as u32).into_iter().collect(),
                        labels: is_labeled.then_some(16 + i as u32).into_iter().collect(),
                    },
                ],
                ..UpdateMessage::default()
            };
            let packed = pack(prefixes.iter().enumerate().map(update), opts);
            assert!((2..15).contains(&packed.len()));
            let mut found = (Vec::new(), Vec::new(), Vec::new());
            for message in packed {
                let Some(PathAttribute::MpReachNlri {
                    nlri,
                    path_ids,
                    labels,
                    ..
                }) = message.attributes.into_iter().nth(1)
                else {
                    panic!("no prefixes");
                };
                found.0.extend(nlri);
                found.1.extend(path_ids);
                found.2.extend(labels);
            }
            assert_eq!(found.0, prefixes);
            assert!(!has_path_ids || found.1.iter().copied().eq(0..2000));
            assert!(!is_labeled || found.2.iter().copied().eq(16..2016));
        }
    }

    /// Attributes that nearly fill a message leave no room for a prefix.
    #[test]
    fn what_is_too_long_is_not_packed() {
        let opts = BgpCodecOpts::new(true, false);
        let update = |communities: usize| UpdateMessage {
            attributes: vec![PathAttribute::Communities(vec![(1, 1); communities])],
            nlri: vec!["192.0.2.0/24".parse().unwrap()],
            ..UpdateMessage::default()
        };
        let most = (opts.max_message_len() - BGP_HEADER_LEN - 4 - 4 - 4) / 4;
        let mut packer = Packer::new(opts);
        assert_eq!(packer.push(&update(most + 1)), None);
        assert_eq!(packer.push(&update(most)), Some(0));
        // Another prefix needs another message, unless it is even longer than the first.
        assert!(packer.push_to(0, "198.51.100.0/24".parse().unwrap(), None, None));
        let messages = decode_all(packer.finish(), opts);
        assert_eq!(messages.len(), 2);
        for message in messages {
            assert_eq!(message.nlri.len(), 1);
            encode_message_opts(&BgpMessage::Update(message), opts).unwrap();
        }
    }

    #[test]
    fn add_path_wire_codec_and_nlri_packing_roundtrip() {
        let opts = BgpCodecOpts::new(true, true);
        let u1 = UpdateMessage {
            withdrawn_routes: Vec::new(),
            withdrawn_path_ids: Vec::new(),
            attributes: vec![
                PathAttribute::Origin(BgpOrigin::Igp),
                PathAttribute::AsPath(vec![AsSegment::AsSequence(vec![65001])]),
                PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
            ],
            nlri: vec![Ipv4Net::from_str("10.1.0.0/24").unwrap()],
            nlri_path_ids: vec![11],
        };
        let u2 = UpdateMessage {
            withdrawn_routes: Vec::new(),
            withdrawn_path_ids: Vec::new(),
            attributes: u1.attributes.clone(),
            nlri: vec![Ipv4Net::from_str("10.2.0.0/24").unwrap()],
            nlri_path_ids: vec![22],
        };
        let packed = pack([u1, u2], opts);
        assert_eq!(packed.len(), 1);
        assert_eq!(packed[0].nlri.len(), 2);
        assert_eq!(packed[0].nlri_path_ids, vec![11, 22]);

        let raw = encode_message_opts(&BgpMessage::Update(packed[0].clone()), opts).unwrap();
        let decoded = decode_body_opts(raw[18], &raw[19..], opts).unwrap();
        assert_eq!(decoded, BgpMessage::Update(packed[0].clone()));
    }

    #[test]
    fn rfc8203_shutdown_communication_roundtrip() {
        let n = NotificationMessage::shutdown_comm_message(2, "Maintenance window");
        assert_eq!(n.code, 6);
        assert_eq!(n.subcode, 2);
        assert_eq!(n.shutdown_comm(), Some("Maintenance window"));
        let raw = encode_message(&BgpMessage::Notification(n.clone()), true).unwrap();
        let decoded = decode_body(raw[18], &raw[19..], true).unwrap();
        assert_eq!(decoded, BgpMessage::Notification(n));
    }

    #[test]
    fn rfc8950_extended_nexthop_and_rfc9234_role_otc_roundtrip() {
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
                BgpCapability::ExtendedNextHop(vec![(AFI_IPV4, u16::from(SAFI_UNICAST), AFI_IPV6)]),
                BgpCapability::Role(BgpRole::Provider),
                BgpCapability::FourOctetAsn(65001),
            ],
        });
        let raw_open = encode_message(&open, true).unwrap();
        let dec_open = decode_body(raw_open[18], &raw_open[19..], true).unwrap();
        assert_eq!(dec_open, open);
        if let BgpMessage::Open(o) = dec_open {
            assert!(o.supports_extended_next_hop(AFI_IPV4, SAFI_UNICAST, AFI_IPV6));
            assert_eq!(o.bgp_role(), Some(BgpRole::Provider));
        }

        // RFC 8950 IPv4 NLRI with IPv6 Next-Hop + RFC 9234 OTC attribute
        let upd = BgpMessage::Update(UpdateMessage {
            withdrawn_routes: Vec::new(),
            withdrawn_path_ids: Vec::new(),
            attributes: vec![
                PathAttribute::Origin(BgpOrigin::Igp),
                PathAttribute::AsPath(vec![AsSegment::AsSequence(vec![65001])]),
                PathAttribute::Otc(65001),
                PathAttribute::MpReachNlri {
                    afi: AFI_IPV4,
                    safi: SAFI_UNICAST,
                    nexthop: IpAddr::V6("2001:db8::1".parse().unwrap()),
                    nexthop_ll: None,
                    nlri: vec![NetAddr::from_str("203.0.113.0/24").unwrap()],
                    path_ids: Vec::new(),
                    labels: Vec::new(),
                },
            ],
            nlri: Vec::new(),
            nlri_path_ids: Vec::new(),
        });
        let raw_upd = encode_message(&upd, true).unwrap();
        let dec_upd = decode_body(raw_upd[18], &raw_upd[19..], true).unwrap();
        assert_eq!(dec_upd, upd);
    }

    #[test]
    fn bulk_nlri_packing_packs_1200_prefixes_within_4096_byte_frames() {
        let opts = BgpCodecOpts::new(true, false);
        let attrs = vec![
            PathAttribute::Origin(BgpOrigin::Igp),
            PathAttribute::AsPath(vec![AsSegment::AsSequence(vec![65001, 65002])]),
            PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
        ];
        let mut updates = Vec::with_capacity(1200);
        for i in 0..1200u32 {
            let b2 = ((i >> 8) & 0xFF) as u8;
            let b3 = (i & 0xFF) as u8;
            updates.push(UpdateMessage {
                withdrawn_routes: Vec::new(),
                withdrawn_path_ids: Vec::new(),
                attributes: attrs.clone(),
                nlri: vec![Ipv4Net::new(Ipv4Addr::new(10, b2, b3, 0), 24).unwrap()],
                nlri_path_ids: Vec::new(),
            });
        }
        let packed = pack(updates, opts);
        assert!(
            packed.len() <= 3,
            "1200 /24 prefixes (4B each = 4800B) should pack into <= 3 BGP UPDATEs, got {}",
            packed.len()
        );
        let mut total_nlri = 0usize;
        for u in &packed {
            let wire = encode_message_opts(&BgpMessage::Update(u.clone()), opts).unwrap();
            assert!(wire.len() <= opts.max_message_len());
            total_nlri += u.nlri.len();
        }
        assert_eq!(total_nlri, 1200);
    }

    #[test]
    fn rev38_pack_withdraw_updates_packs_ipv4_and_ipv6_within_4096_bytes() {
        let opts = BgpCodecOpts::new(true, false);
        // 1. 2,500 IPv4 /24 withdrawals (4B each = 10,000B -> packs into 3 <= 4096B PDUs!)
        let v4 = (0..2500u32).map(|i| {
            let net = Ipv4Net::new(Ipv4Addr::new(10, (i >> 8) as u8, i as u8, 0), 24).unwrap();
            (NetAddr::V4(net), 0)
        });
        let packed_v4 = withdraw_updates(AFI_IPV4, SAFI_UNICAST, &v4.collect::<Vec<_>>(), opts);
        assert!(
            packed_v4.len() <= 3,
            "REV-38: 2500 IPv4 /24 withdrawals should pack into <= 3 UPDATEs, got {}",
            packed_v4.len()
        );
        let mut recovered_v4 = 0usize;
        for u in &packed_v4 {
            let wire = encode_message_opts(&BgpMessage::Update(u.clone()), opts).unwrap();
            assert!(wire.len() <= opts.max_message_len());
            let dec = decode_body_opts(wire[18], &wire[19..], opts).unwrap();
            let BgpMessage::Update(du) = dec else {
                panic!("expected Update");
            };
            recovered_v4 += du.withdrawn_routes.len();
        }
        assert_eq!(recovered_v4, 2500);

        // 2. 1,000 IPv6 /48 Add-Path withdrawals (11B each = 11,000B -> packs into <= 3 PDUs!)
        let ap_opts = BgpCodecOpts::new(true, true);
        let v6 = (0..1000u32).map(|i| {
            let ip = std::net::Ipv6Addr::new(0x2001, 0x0db8, i as u16, 0, 0, 0, 0, 0);
            (NetAddr::V6(ipnet::Ipv6Net::new(ip, 48).unwrap()), i + 1)
        });
        let v6: Vec<_> = v6.collect();
        let packed_v6 = withdraw_updates(AFI_IPV6, SAFI_UNICAST, &v6, ap_opts);
        assert!(
            packed_v6.len() <= 4,
            "REV-38: 1000 IPv6 /48 Add-Path withdrawals should pack into <= 4 UPDATEs, got {}",
            packed_v6.len()
        );
        let mut recovered_v6 = 0usize;
        for u in &packed_v6 {
            let wire = encode_message_opts(&BgpMessage::Update(u.clone()), ap_opts).unwrap();
            assert!(wire.len() <= opts.max_message_len());
            let dec = decode_body_opts(wire[18], &wire[19..], ap_opts).unwrap();
            let BgpMessage::Update(du) = dec else {
                panic!("expected Update");
            };
            for a in du.attributes {
                if let PathAttribute::MpUnreachNlri {
                    withdrawn,
                    path_ids,
                    ..
                } = a
                {
                    assert_eq!(withdrawn.len(), path_ids.len());
                    recovered_v6 += withdrawn.len();
                }
            }
        }
        assert_eq!(recovered_v6, 1000);
    }

    #[tokio::test]
    async fn long_opens_and_messages_only_go_where_they_are_understood() {
        // RFC 9072: 300 bytes of capabilities
        let mut open = OpenMessage {
            version: 4,
            my_as: 65001,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 1),
            capabilities: vec![
                BgpCapability::ExtendedMessages,
                BgpCapability::GracefulRestart {
                    restart_time: 0,
                    notification: false,
                    restarting: false,
                    afis: Vec::new(),
                },
                BgpCapability::LongLivedGracefulRestart(vec![(AFI_IPV6, 1, true, 0x12_3456)]),
            ],
        };
        let short = encode_message(&BgpMessage::Open(open.clone()), true).unwrap();
        assert_ne!(short[29], 255);
        open.capabilities
            .extend((0..3).map(|i| BgpCapability::Unknown {
                code: 200 + i,
                data: vec![i; 100],
            }));
        let msg = BgpMessage::Open(open.clone());
        let bytes = encode_message(&msg, true).unwrap();
        assert_eq!(bytes[28..30], [255, 255]);
        assert_eq!(read_message(&mut &bytes[..], true).await.unwrap(), msg);
        assert!(open.supports_extended_messages());
        assert_eq!(
            open.long_lived_gr(AFI_IPV6, 1),
            Some((Duration::from_secs(0x12_3456), true))
        );
        assert_eq!(open.long_lived_gr(AFI_IPV4, 1), None);
        open.capabilities.remove(1);
        assert_eq!(open.long_lived_gr(AFI_IPV6, 1), None, "needs RFC 4724");

        // RFC 8654
        let msg = BgpMessage::Update(UpdateMessage {
            attributes: vec![
                PathAttribute::AsPath(vec![
                    AsSegment::ConfedSequence(vec![65101, 65102]),
                    AsSegment::ConfedSet(vec![65103]),
                    AsSegment::AsSequence(vec![65002]),
                ]),
                PathAttribute::LargeCommunities(vec![(1, 2, 3); 1000]),
                PathAttribute::Aigp(1 << 40),
            ],
            nlri: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        });
        let opts = BgpCodecOpts::new(true, false);
        assert!(encode_message_opts(&msg, opts).is_err());
        let long = opts.with_extended_messages(true);
        let bytes = encode_message_opts(&msg, long).unwrap();
        assert!(read_message_opts(&mut &bytes[..], opts).await.is_err());
        assert_eq!(read_message_opts(&mut &bytes[..], long).await.unwrap(), msg);
    }

    #[test]
    fn rfc7311_aigp_skips_unknown_tlvs_and_rejects_broken_ones() {
        let metric = [1, 0, 11, 0, 0, 0, 0, 0, 0, 0, 7];
        let decode = |tlvs: &[&[u8]]| decode_aigp(&tlvs.concat());
        assert_eq!(decode(&[&[9, 0, 4, 1], &metric]), Some(7));
        for bad in [
            &[&metric[..10]][..],
            &[&metric, &[1, 0]],
            &[&[1, 0, 2]],
            &[&[1, 0, 4, 0]],
            &[&[9, 0, 3]],
        ] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn rfc8277_labels_are_part_of_the_prefix() {
        let net: NetAddr = "2001:db8::/32".parse().unwrap();
        let reach = |labels| PathAttribute::MpReachNlri {
            afi: AFI_IPV6,
            safi: SAFI_LABELED,
            nexthop: "2001:db8::1".parse().unwrap(),
            nexthop_ll: None,
            nlri: vec![net],
            path_ids: Vec::new(),
            labels,
        };
        let unreach = PathAttribute::MpUnreachNlri {
            afi: AFI_IPV6,
            safi: SAFI_LABELED,
            withdrawn: vec![net],
            path_ids: Vec::new(),
        };
        let encode = |attr| {
            let attributes = vec![attr];
            let upd = UpdateMessage {
                attributes,
                ..UpdateMessage::default()
            };
            encode_message(&BgpMessage::Update(upd), true).unwrap()
        };
        for (attr, nlri) in [
            (
                reach(vec![24_001]),
                [56, 0x05, 0xdc, 0x11, 0x20, 0x01, 0x0d, 0xb8],
            ),
            (unreach, [56, 0x80, 0, 0, 0x20, 0x01, 0x0d, 0xb8]),
        ] {
            let raw = encode(attr.clone());
            assert_eq!(raw[raw.len() - 8..], nlri);
            let BgpMessage::Update(upd) = decode_body(raw[18], &raw[19..], true).unwrap() else {
                panic!("not an UPDATE");
            };
            assert_eq!(upd.attributes, [attr]);
        }
        // Several routes with the same attributes share a message and keep their labels.
        let updates = [100, 200].map(|label| UpdateMessage {
            attributes: vec![reach(vec![label])],
            ..UpdateMessage::default()
        });
        let packed = pack(updates, BgpCodecOpts::new(true, false));
        assert!(matches!(
            &packed[..],
            [UpdateMessage { attributes, .. }]
                if matches!(&attributes[..], [PathAttribute::MpReachNlri { labels, .. }] if *labels == [100, 200])
        ));
    }
}
