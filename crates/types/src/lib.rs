//! Core routing primitives shared across all Iris crates.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::SystemTime;

mod advertisement;
mod aspa;
mod bare_route;
mod communities;
pub mod csid;
mod ext_attrs;
mod few;
mod flow;
mod hash;
mod hops;
mod name;
mod numbered;
mod one_or_more;
mod overlay;
mod prefix_map;
mod roa;
mod router_keys;
pub mod te;
mod tight_map;

pub use advertisement::{
    AdvertisedPrefix, AdvertisedRoute, AdvertisementConfig, RouterPreference, is_domain_name,
};
pub use aspa::{AspaRecord, Direction};
pub use bare_route::{BareRoute, Moment};
pub use communities::{
    ExtCommunity, ExtCommunityPattern, Ipv6ExtCommunity, as_color, as_link_bandwidth,
    color_community, link_bandwidth_community,
};
pub use ext_attrs::{CommonAttrs, ExtAttrs};
pub use few::Few;
pub use flow::{FlowActions, FlowField, FlowPart, FlowPrefix, FlowRule, FlowTest};
pub use hash::{FastMap, FastSet, FastState, Mixed, Mixer, shrink_sparse};
pub use hops::Hops;
pub use name::ProtoName;
pub use numbered::Numbered;
pub use one_or_more::OneOrMore;
pub use overlay::{Esi, Mac, OverlayFamily, OverlayInfo, OverlayKey, Rd, Stream};
pub use prefix_map::PrefixMap;
pub use roa::{RoaRecord, RoaStatus, RoaTable};
pub use router_keys::{RouterKeyRecord, RouterKeys};
pub use tight_map::TightMap;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TypeError {
    #[error("invalid network prefix: {0}")]
    InvalidPrefix(String),
}

/// Address family supported by a routing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AddrFamily {
    Ipv4,
    Ipv6,
}

impl fmt::Display for AddrFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4 => write!(f, "ipv4"),
            Self::Ipv6 => write!(f, "ipv6"),
        }
    }
}

/// Typed network prefix key stored in a routing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NetAddr {
    V4(Ipv4Net),
    V6(Ipv6Net),
    /// The destination and the source prefix of a source-specific route (RFC 9079), which is only
    /// for packets that match both. Channels only get them if they ask for it.
    V6From(Ipv6Net, Ipv6Net),
}

impl NetAddr {
    pub fn family(&self) -> AddrFamily {
        match self {
            Self::V4(_) => AddrFamily::Ipv4,
            Self::V6(_) | Self::V6From(..) => AddrFamily::Ipv6,
        }
    }

    pub fn prefix_len(&self) -> u8 {
        match self {
            Self::V4(n) => n.prefix_len(),
            Self::V6(n) | Self::V6From(n, _) => n.prefix_len(),
        }
    }

    /// The source prefix of a source-specific route.
    pub fn source(&self) -> Option<Ipv6Net> {
        match self {
            Self::V6From(_, source) => Some(*source),
            _ => None,
        }
    }

    /// The same destination, only for packets from `source`.
    pub fn from_source(self, source: Ipv6Net) -> Option<Self> {
        match self {
            Self::V6(n) if source.prefix_len() > 0 => Some(Self::V6From(n, source.trunc())),
            _ => None,
        }
    }

    /// Normalize host bits (e.g. `10.0.0.1/24` -> `10.0.0.0/24`).
    pub fn trunc(self) -> Self {
        match self {
            Self::V4(n) => Self::V4(n.trunc()),
            Self::V6(n) => Self::V6(n.trunc()),
            Self::V6From(n, source) => Self::V6From(n.trunc(), source.trunc()),
        }
    }

    /// Returns true if `self` contains `other` (i.e. `other` is a subnet of or equal to `self`).
    pub fn contains_net(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::V4(a), Self::V4(b)) => a.contains(b),
            (Self::V6(a), Self::V6(b)) => a.contains(b),
            _ => false,
        }
    }

    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(n), IpAddr::V4(a)) => n.contains(&a),
            (Self::V6(n), IpAddr::V6(a)) => n.contains(&a),
            _ => false,
        }
    }
}

impl From<IpAddr> for NetAddr {
    fn from(ip: IpAddr) -> Self {
        IpNet::from(ip).into()
    }
}

impl From<IpNet> for NetAddr {
    fn from(value: IpNet) -> Self {
        match value {
            IpNet::V4(v4) => Self::V4(v4.trunc()),
            IpNet::V6(v6) => Self::V6(v6.trunc()),
        }
    }
}

/// The destination prefix.
impl From<NetAddr> for IpNet {
    fn from(value: NetAddr) -> Self {
        match value {
            NetAddr::V4(v4) => Self::V4(v4),
            NetAddr::V6(v6) | NetAddr::V6From(v6, _) => Self::V6(v6),
        }
    }
}

impl FromStr for NetAddr {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || TypeError::InvalidPrefix(s.to_string());
        let parse = |s: &str| s.trim().parse::<IpNet>().map_err(|_| invalid());
        let Some((net, source)) = s.split_once(" from ") else {
            return Ok(Self::from(parse(s)?));
        };
        match (parse(net)?, parse(source)?) {
            (net, IpNet::V6(source)) => Self::from(net).from_source(source).ok_or_else(invalid),
            _ => Err(invalid()),
        }
    }
}

impl fmt::Display for NetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(n) => write!(f, "{n}"),
            Self::V6(n) => write!(f, "{n}"),
            Self::V6From(n, source) => write!(f, "{n} from {source}"),
        }
    }
}

/// Protocol class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtoClass {
    Static,
    Direct,
    Kernel,
    Pipe,
    Bgp,
    Ospf,
    Bfd,
    Rpki,
    Mrt,
    Bmp,
    Aggregator,
    Babel,
    Vrrp,
    Radv,
    Ldp,
    Flowspec,
    L3vpn,
    Evpn,
    Srpolicy,
    Rsvp,
    Pcep,
    Rip,
    Isis,
    Pim,
    Msdp,
    Nhrp,
    Rift,
    Device,
}

impl fmt::Display for ProtoClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Static => "static",
            Self::Direct => "direct",
            Self::Kernel => "kernel",
            Self::Pipe => "pipe",
            Self::Bgp => "bgp",
            Self::Ospf => "ospf",
            Self::Bfd => "bfd",
            Self::Rpki => "rpki",
            Self::Mrt => "mrt",
            Self::Bmp => "bmp",
            Self::Aggregator => "aggregator",
            Self::Babel => "babel",
            Self::Vrrp => "vrrp",
            Self::Radv => "radv",
            Self::Ldp => "ldp",
            Self::Flowspec => "flowspec",
            Self::L3vpn => "l3vpn",
            Self::Evpn => "evpn",
            Self::Srpolicy => "sr-policy",
            Self::Rsvp => "rsvp",
            Self::Pcep => "pcep",
            Self::Rip => "rip",
            Self::Isis => "isis",
            Self::Pim => "pim",
            Self::Msdp => "msdp",
            Self::Nhrp => "nhrp",
            Self::Rift => "rift",
            Self::Device => "device",
        };
        write!(f, "{s}")
    }
}

/// Route origin source type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteSource {
    Static,
    Direct,
    Kernel,
    Bgp,
    Ospf,
    Pipe,
    Babel,
    Aggregated,
    Rsvp,
    Rip,
    Isis,
    Nhrp,
    Rift,
}

impl fmt::Display for RouteSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Static => "static",
            Self::Direct => "direct",
            Self::Kernel => "kernel",
            Self::Bgp => "bgp",
            Self::Ospf => "ospf",
            Self::Pipe => "pipe",
            Self::Babel => "babel",
            Self::Aggregated => "aggregated",
            Self::Rsvp => "rsvp",
            Self::Rip => "rip",
            Self::Isis => "isis",
            Self::Nhrp => "nhrp",
            Self::Rift => "rift",
        };
        write!(f, "{s}")
    }
}

/// Unique identifier for the origin of a route within a table.
/// At most one route entry exists per `(NetAddr, RouteSourceId)` pair in a routing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RouteSourceId {
    pub proto_name: ProtoName,
    pub path_id: u64,
}

impl RouteSourceId {
    pub fn new(proto_name: impl Into<ProtoName>, path_id: u64) -> Self {
        Self {
            proto_name: proto_name.into(),
            path_id,
        }
    }
}

impl fmt::Display for RouteSourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path_id == 0 {
            write!(f, "{}", self.proto_name)
        } else {
            write!(f, "{}#{}", self.proto_name, self.path_id)
        }
    }
}

/// Single next-hop target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Nexthop {
    pub gateway: Option<IpAddr>,
    pub interface: Option<String>,
    pub weight: u8,
    pub onlink: bool,
    /// MPLS labels to put on the packet, the outermost first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<u32>,
    /// SRv6 segments to send the packet along, encapsulated in IPv6, in the order of travel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segments: Vec<Ipv6Addr>,
    /// The segments go into the packet itself, before its own destination, instead of a new one
    /// around it. That works for IPv6 if the last segment takes them out again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inserted: bool,
}

impl Default for Nexthop {
    fn default() -> Self {
        Self {
            gateway: None,
            interface: None,
            weight: 1,
            onlink: false,
            labels: Vec::new(),
            segments: Vec::new(),
            inserted: false,
        }
    }
}

impl Nexthop {
    pub fn via(gateway: IpAddr) -> Self {
        Self {
            gateway: Some(gateway),
            ..Self::default()
        }
    }

    pub fn dev(interface: impl Into<String>) -> Self {
        Self {
            interface: Some(interface.into()),
            ..Self::default()
        }
    }

    pub fn via_dev(gateway: IpAddr, interface: impl Into<String>) -> Self {
        Self {
            interface: Some(interface.into()),
            ..Self::via(gateway)
        }
    }
}

impl fmt::Display for Nexthop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.gateway, &self.interface) {
            (Some(gw), Some(iface)) => write!(f, "via {gw} dev {iface}"),
            (Some(gw), None) => write!(f, "via {gw}"),
            (None, Some(iface)) => write!(f, "dev {iface}"),
            (None, None) => write!(f, "none"),
        }?;
        if !self.labels.is_empty() {
            write!(f, " label {}", label_stack(&self.labels))?;
        }
        if !self.segments.is_empty() {
            let segments: Vec<_> = self.segments.iter().map(Ipv6Addr::to_string).collect();
            let kind = if self.inserted {
                "inserted"
            } else {
                "segments"
            };
            write!(f, " {kind} {}", segments.join(","))?;
        }
        Ok(())
    }
}

/// What happens to packets that are sent to an SRv6 segment of this router (RFC 8986).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SidAction {
    /// On to the next segment
    End,
    /// The same, but through this neighbor
    EndX(Nexthop),
    /// Unwrap an IPv4 or IPv6 packet, and pass it on to this neighbor.
    EndDx4(Nexthop),
    EndDx6(Nexthop),
    /// Unwrap the packet, and look its destination up in the table of this VRF.
    EndDt4(u32),
    /// The same with any table
    EndDt6(u32),
    /// With the table of this VRF, for both address families
    EndDt46(u32),
    /// Wrap the packet once more, and send it along these segments.
    EndB6(Vec<Ipv6Addr>),
}

impl SidAction {
    /// The number of the behavior, as protocols announce it.
    pub fn behavior(&self) -> u16 {
        match self {
            Self::End => 1,
            Self::EndX(_) => 5,
            Self::EndDx6(_) => 16,
            Self::EndDx4(_) => 17,
            Self::EndDt6(_) => 18,
            Self::EndDt4(_) => 19,
            Self::EndDt46(_) => 20,
            Self::EndB6(_) => 14,
        }
    }

    /// Whether it unwraps packets of this family.
    pub fn unwraps(&self, family: AddrFamily) -> bool {
        match self {
            Self::End | Self::EndX(_) | Self::EndB6(_) => false,
            Self::EndDx4(_) | Self::EndDt4(_) => family == AddrFamily::Ipv4,
            Self::EndDx6(_) | Self::EndDt6(_) => family == AddrFamily::Ipv6,
            Self::EndDt46(_) => true,
        }
    }
}

impl fmt::Display for SidAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::End => write!(f, "end"),
            Self::EndX(hop) => write!(f, "end-x {hop}"),
            Self::EndDx4(hop) => write!(f, "end-dx4 {hop}"),
            Self::EndDx6(hop) => write!(f, "end-dx6 {hop}"),
            Self::EndDt4(table) => write!(f, "end-dt4 table {table}"),
            Self::EndDt6(table) => write!(f, "end-dt6 table {table}"),
            Self::EndDt46(table) => write!(f, "end-dt46 table {table}"),
            Self::EndB6(segments) => {
                f.write_str("end-b6-encaps")?;
                segments.iter().try_for_each(|sid| write!(f, " {sid}"))
            }
        }
    }
}

/// An SRv6 segment of this router
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sid {
    pub address: Ipv6Addr,
    pub action: SidAction,
    /// For `End` and `EndX`: other segments can follow in the argument (RFC 9800 4.1).
    pub next: Option<csid::SidStructure>,
    /// For `End`: takes the segments out of the packet if there are no others (RFC 8986 4.16.1).
    #[serde(default)]
    pub psp: bool,
}

impl Sid {
    /// The number of the behavior, as protocols announce it
    pub fn behavior(&self) -> u16 {
        match (&self.action, self.next) {
            (SidAction::End, Some(_)) => csid::Flavor::END_WITH_NEXT,
            (SidAction::EndX(_), Some(_)) => csid::Flavor::END_X_WITH_NEXT,
            (SidAction::End, None) if self.psp => csid::END_WITH_PSP,
            (action, _) => action.behavior(),
        }
    }

    /// The addresses that belong to it
    pub fn prefix(&self) -> Ipv6Net {
        let len = self.next.map_or(128, |s| 128 - s.argument);
        Ipv6Net::new(self.address, len)
            .expect("not longer than an address")
            .trunc()
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let psp = if self.psp { " psp" } else { "" };
        write!(f, "{} {}{psp}", self.address, self.action)?;
        self.next.map_or(Ok(()), |s| write!(f, " next-csid {s}"))
    }
}

/// Labels as in `100/200`, the outermost first.
pub fn label_stack(labels: &[u32]) -> String {
    let labels: Vec<_> = labels.iter().map(u32::to_string).collect();
    labels.join("/")
}

/// How long a link-state protocol waits before it calculates routes (RFC 8405), in milliseconds
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpfDelay {
    /// After a single change
    pub initial_ms: u32,
    /// After further ones, which may have the same reason if they follow within `learn_ms`
    pub short_ms: u32,
    /// While the network does not come to rest
    pub long_ms: u32,
    pub learn_ms: u32,
    /// Without any change for that long, the network is stable again.
    pub hold_down_ms: u32,
}

impl Default for SpfDelay {
    fn default() -> Self {
        Self {
            initial_ms: 50,
            short_ms: 200,
            long_ms: 5000,
            learn_ms: 500,
            hold_down_ms: 10_000,
        }
    }
}

/// How often two sides of a BFD session hear from each other
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BfdTimers {
    pub min_tx_ms: u32,
    pub min_rx_ms: u32,
    /// The session is down when so many packets in a row are missing.
    pub multiplier: u8,
}

impl Default for BfdTimers {
    fn default() -> Self {
        Self {
            min_tx_ms: 100,
            min_rx_ms: 100,
            multiplier: 3,
        }
    }
}

/// Whether a network can mean the same to other routers
pub fn is_routable(prefix: &IpNet) -> bool {
    match prefix {
        // 0.0.0.0/0 is the default route.
        IpNet::V4(net) if net.prefix_len() == 0 => true,
        IpNet::V4(net) => !matches!(net.addr().octets()[0], 0 | 127 | 224..),
        IpNet::V6(net) if net.prefix_len() == 0 => true,
        IpNet::V6(net) => {
            let addr = net.addr();
            !addr.is_multicast()
                && !addr.is_unicast_link_local()
                && !addr.is_loopback()
                && !addr.is_unspecified()
        }
    }
}

/// Whether an interface name matches a pattern in which each `*` stands for anything.
pub fn interface_matches(pattern: &str, name: &str) -> bool {
    let Some((start, rest)) = pattern.split_once('*') else {
        return pattern == name;
    };
    let Some(mut name) = name.strip_prefix(start) else {
        return false;
    };
    let mut parts = rest.split('*');
    let end = parts.next_back().unwrap_or("");
    for part in parts {
        match name.find(part) {
            Some(at) => name = &name[at + part.len()..],
            None => return false,
        }
    }
    name.ends_with(end)
}

/// Route forwarding action.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteDest {
    Unicast(Hops),
    Blackhole,
    Unreachable,
    Prohibit,
}

impl fmt::Display for RouteDest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unicast(nhs) => {
                let parts: Vec<String> = nhs.iter().map(ToString::to_string).collect();
                write!(f, "{}", parts.join(", "))
            }
            Self::Blackhole => write!(f, "blackhole"),
            Self::Unreachable => write!(f, "unreachable"),
            Self::Prohibit => write!(f, "prohibit"),
        }
    }
}

/// BGP AS_PATH segment preserving RFC 4271 `AS_SET` vs `AS_SEQUENCE` distinction.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AsPathSegment {
    AsSet(Vec<u32>),
    AsSequence(Vec<u32>),
    /// Members of the own confederation (RFC 5065), never seen outside of it.
    ConfedSequence(Vec<u32>),
    ConfedSet(Vec<u32>),
}

impl AsPathSegment {
    pub fn asns(&self) -> &[u32] {
        match self {
            Self::AsSet(v) | Self::AsSequence(v) | Self::ConfedSequence(v) | Self::ConfedSet(v) => {
                v
            }
        }
    }

    pub fn asns_mut(&mut self) -> &mut Vec<u32> {
        match self {
            Self::AsSet(v) | Self::AsSequence(v) | Self::ConfedSequence(v) | Self::ConfedSet(v) => {
                v
            }
        }
    }

    pub fn is_confed(&self) -> bool {
        matches!(self, Self::ConfedSequence(_) | Self::ConfedSet(_))
    }

    pub fn is_set(&self) -> bool {
        matches!(self, Self::AsSet(_) | Self::ConfedSet(_))
    }

    /// RFC 4271 §9.1.2.2(a): An `AS_SET` counts as 1 regardless of how many ASNs it contains.
    /// RFC 5065 §5.3: a confederation is one AS to the outside, so its members do not count.
    pub fn rfc_len(&self) -> usize {
        match self {
            Self::AsSet(v) => usize::from(!v.is_empty()),
            Self::AsSequence(v) => v.len(),
            Self::ConfedSequence(_) | Self::ConfedSet(_) => 0,
        }
    }
}

/// Computes RFC 4271 AS_PATH length over segments.
pub fn as_path_len(segs: &[AsPathSegment]) -> usize {
    segs.iter().map(AsPathSegment::rfc_len).sum()
}

/// Returns the leftmost neighboring ASN if the first segment is an `AS_SEQUENCE` (RFC 4271 §9.1.2.2(c)),
/// not counting members of the own confederation.
pub fn as_path_first_as(segs: &[AsPathSegment]) -> Option<u32> {
    match segs.iter().find(|s| !s.is_confed()) {
        Some(AsPathSegment::AsSequence(v)) => v.first().copied(),
        _ => None,
    }
}

/// Returns the origin ASN (rightmost ASN of the last `AS_SEQUENCE`, used for RFC 6811 ROA checks).
pub fn as_path_origin_as(segs: &[AsPathSegment]) -> Option<u32> {
    match segs.last() {
        Some(AsPathSegment::AsSequence(v)) => v.last().copied(),
        _ => None,
    }
}

/// Returns true if `asn` appears anywhere in the AS_PATH segments.
pub fn as_path_contains(segs: &[AsPathSegment], asn: u32) -> bool {
    segs.iter().any(|s| s.asns().contains(&asn))
}

/// Prepends `asn` to the front of an AS_PATH, coalescing into an existing leading `AS_SEQUENCE`.
pub fn as_path_prepend(segs: &mut Vec<AsPathSegment>, asn: u32) {
    match segs.first_mut() {
        Some(AsPathSegment::AsSequence(v)) if v.len() < 255 => v.insert(0, asn),
        _ => segs.insert(0, AsPathSegment::AsSequence(vec![asn])),
    }
}

/// Like [`as_path_prepend`], for the path to another member of the confederation (RFC 5065 §5.1).
pub fn as_path_prepend_confed(segs: &mut Vec<AsPathSegment>, member_as: u32) {
    match segs.first_mut() {
        Some(AsPathSegment::ConfedSequence(v)) if v.len() < 255 => v.insert(0, member_as),
        _ => segs.insert(0, AsPathSegment::ConfedSequence(vec![member_as])),
    }
}

/// Extended protocol-specific attribute key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ExtAttrKey {
    BgpLocalPref,
    BgpMed,
    BgpAsPath,
    BgpOrigin,
    BgpNextHop,
    /// Marker set when a filter explicitly assigns `bgp_next_hop` (cleared on RIB import so it
    /// distinguishes export-filter overrides from received BGP NEXT_HOP on eBGP).
    BgpNextHopExplicit,
    /// Marker set when a filter explicitly assigns `bgp_med` (cleared on RIB import so only
    /// export-filter assignments send MED on regular eBGP).
    BgpMedExplicit,
    BgpMedExternal,
    /// Marker set on RIB import for BGP routes that carry RFC 1997 `NO_EXPORT`/`NO_EXPORT_SUBCONFED`,
    /// so dynamic `neighbor range` sessions (with `peer_as == 0`) still block eBGP leakage after
    /// negotiating the peer's AS while allowing export filters to add `NO_EXPORT` on egress.
    BgpHasNoExport,
    BgpCommunity,
    BgpExtCommunity,
    /// RFC 5701
    BgpIpv6ExtCommunity,
    BgpLargeCommunity,
    BgpOriginatorId,
    BgpClusterList,
    BgpAtomicAggregate,
    BgpAggregator,
    BgpPeerRouterId,
    /// Negotiated BGP peer ASN (on iBGP equals local AS; used by MRT & BMP exporters).
    BgpPeerAs,
    /// The number of our role towards the neighbor (RFC 9234), if there is one.
    BgpOwnRole,
    BgpIsEbgp,
    /// Set for routes from another member AS of the own confederation (RFC 5065).
    BgpFromConfed,
    BgpFromRrClient,
    /// Marker of sessions with `prefer-older` (RFC 5004).
    BgpPreferOlder,
    /// RFC 7311 Accumulated IGP Metric as received, without the distance to the next hop.
    BgpAigp,
    /// RFC 9234 Only-To-Customer (OTC) AS number for route leak prevention.
    BgpOtc,
    /// RFC 8277: the MPLS label that the neighbor wants to see.
    BgpLabel,
    /// RFC 9252: the attribute with the SRv6 segment for the packets.
    BgpPrefixSid,
    /// RFC 8205: the signed path as it was received
    BgpsecPath,
    /// Whether all signatures of that path are right
    BgpsecValid,
    BgpUnknownTransitive,
    OspfRouteType,
    OspfMetric1,
    OspfMetric2,
    OspfTag,
    RipMetric,
    RipTag,
    IsisMetric,
    /// 1 or 2
    IsisLevel,
    IsisTag,
    RiftMetric,
    RiftTag,
    KernelMetric,
    PipeTrace,
}

/// Extended attribute value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExtAttrValue {
    Bool(bool),
    U32(u32),
    U64(u64),
    Ip(IpAddr),
    Ipv4(std::net::Ipv4Addr),
    Ipv4List(Vec<std::net::Ipv4Addr>),
    AsPath(Vec<AsPathSegment>),
    Communities(Vec<(u16, u16)>),
    /// RFC 4360 8-octet BGP Extended Communities encoded in network byte order (`u64`).
    ExtCommunities(Vec<u64>),
    Ipv6ExtCommunities(Vec<Ipv6ExtCommunity>),
    LargeCommunities(Vec<(u32, u32, u32)>),
    Aggregator(u32, std::net::Ipv4Addr),
    RawAttrs(Vec<(u8, u8, Vec<u8>)>),
    StringList(Vec<String>),
    Text(String),
}

/// Encodes an RFC 4360 2-octet AS-Specific Extended Community `(sub_type, asn, local_admin)`.
/// Common `sub_type`: `0x02` = Route Target (`rt`), `0x03` = Route Origin (`ro`).
pub fn encode_ext_comm_as2(sub_type: u8, asn: u16, local_admin: u32) -> u64 {
    (u64::from(sub_type) << 48) | (u64::from(asn) << 32) | u64::from(local_admin)
}

/// Encodes an RFC 4360 IPv4-Address-Specific Extended Community `(sub_type, ip, local_admin)`.
pub fn encode_ext_comm_ipv4(sub_type: u8, ip: std::net::Ipv4Addr, local_admin: u16) -> u64 {
    ((0x01u64) << 56)
        | (u64::from(sub_type) << 48)
        | (u64::from(u32::from(ip)) << 16)
        | u64::from(local_admin)
}

/// Encodes an origin validation state as an extended community (RFC 8097).
pub fn ext_comm_validation_state(state: RoaStatus) -> u64 {
    let value = match state {
        RoaStatus::Valid => 0,
        RoaStatus::Unknown => 1,
        RoaStatus::Invalid => 2,
    };
    0x4300 << 48 | value
}

/// Encodes an RFC 5668 4-octet AS-Specific Extended Community `(sub_type, asn, local_admin)`.
pub fn encode_ext_comm_as4(sub_type: u8, asn: u32, local_admin: u16) -> u64 {
    ((0x02u64) << 56)
        | (u64::from(sub_type) << 48)
        | (u64::from(asn) << 16)
        | u64::from(local_admin)
}

/// Formats an RFC 4360 8-octet extended community in human-readable form.
pub fn format_ext_community(ec: u64) -> String {
    if let Some((scope, color)) = as_color(ec) {
        return format!("(color, {scope}, {color})");
    }
    if let Some(bytes) = as_link_bandwidth(ec) {
        let kind = if ec >> 62 & 1 == 0 {
            "link_bandwidth_transitive"
        } else {
            "link_bandwidth"
        };
        return format!("({kind}, {}, {bytes})", (ec >> 32) as u16);
    }
    let type_hi = ((ec >> 56) & 0xFF) as u8;
    let type_lo = ((ec >> 48) & 0xFF) as u8;
    let kind = match type_lo {
        0x02 => "rt",
        0x03 => "ro",
        _ => "",
    };
    match type_hi & 0x3F {
        0x00 if !kind.is_empty() => {
            let asn = ((ec >> 32) & 0xFFFF) as u16;
            let val = (ec & 0xFFFF_FFFF) as u32;
            format!("({kind}, {asn}, {val})")
        }
        0x01 if !kind.is_empty() => {
            let ip = std::net::Ipv4Addr::from(((ec >> 16) & 0xFFFF_FFFF) as u32);
            let val = (ec & 0xFFFF) as u16;
            format!("({kind}, {ip}, {val})")
        }
        0x02 if !kind.is_empty() => {
            let asn = ((ec >> 16) & 0xFFFF_FFFF) as u32;
            let val = (ec & 0xFFFF) as u16;
            format!("({kind}, {asn}, {val})")
        }
        _ => format!(
            "(unknown, 0x{type_hi:02x}{type_lo:02x}, 0x{:012x})",
            ec & 0xFFFF_FFFF_FFFF
        ),
    }
}

/// How far a BGP speaker takes part in graceful restart (RFC 4724).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GracefulRestart {
    Off,
    /// Keep the routes of a neighbor that restarts, but do not ask the same of it.
    Aware,
    On,
}

/// Whether a BGP session exchanges flow specifications (RFC 8955).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FlowSpecMode {
    #[default]
    Off,
    /// Rules of the neighbor have to be about traffic that goes there (RFC 9117).
    On,
    /// The neighbor may have rules for any traffic.
    Unchecked,
}

/// The BGP routes that an option for the next hop applies to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NextHopScope {
    #[default]
    Never,
    Always,
    /// From neighbors in other networks
    FromEbgp,
    /// From neighbors in this network
    FromIbgp,
}

impl NextHopScope {
    /// `from_ebgp` is `None` for routes that are not from BGP.
    pub fn applies(self, from_ebgp: Option<bool>) -> bool {
        match self {
            Self::Never => false,
            Self::Always => true,
            Self::FromEbgp => from_ebgp == Some(true),
            Self::FromIbgp => from_ebgp == Some(false),
        }
    }
}

/// Whether a BGP session exchanges the accumulated IGP metric (RFC 7311).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AigpMode {
    Off,
    On,
    /// Also start with the IGP metric for routes that are not from BGP.
    Originate,
}

/// Outbound route filtering for one address family (RFC 5291, RFC 5292).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrfConfig {
    /// Apply the filter that the neighbor sends to what is announced to it.
    pub receive: bool,
    /// The only prefixes the neighbor is asked to announce; empty to ask for nothing.
    pub send: Vec<OrfPrefix>,
}

/// Matches `prefix` itself or, with a length limit, the more specific prefixes within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrfPrefix {
    pub prefix: NetAddr,
    pub min_len: Option<u8>,
    pub max_len: Option<u8>,
}

/// Signed paths on a BGP session (RFC 8205)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BgpsecConfig {
    /// The file with the private key; without it, nothing is signed.
    pub key: Option<String>,
    /// Do not ask the neighbor for signed paths.
    pub send_only: bool,
    /// The neighbor is a route server that does not count in paths.
    pub transparent_neighbor: bool,
}

/// RFC 9616: what the delay to a neighbor adds to the cost of a link
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelayCost {
    /// At a round-trip time of `max_ms` or more
    pub penalty: u16,
    /// Up to here, it adds nothing.
    pub min_ms: u32,
    pub max_ms: u32,
}

/// Parameters of BGP route flap damping (RFC 2439).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DampingConfig {
    /// Penalty from which on a route is suppressed.
    pub suppress: u32,
    /// Penalty at which a suppressed route is used again.
    pub reuse: u32,
    /// Time in which a penalty drops to half.
    pub half_life_secs: u32,
    /// Longest time a route stays suppressed after its last flap.
    pub max_suppress_secs: u32,
    /// Count and report, but suppress nothing.
    pub monitor_only: bool,
}

impl Default for DampingConfig {
    /// RFC 7196 §6 asks for a suppress threshold of at least 6000; the rest is common to vendors.
    fn default() -> Self {
        Self {
            suppress: 6000,
            reuse: 750,
            half_life_secs: 15 * 60,
            max_suppress_secs: 60 * 60,
            monitor_only: false,
        }
    }
}

impl DampingConfig {
    /// The penalty that takes exactly `max_suppress_secs` to decay to `reuse`.
    pub fn max_penalty(&self) -> f64 {
        let half_lives = f64::from(self.max_suppress_secs) / f64::from(self.half_life_secs);
        f64::from(self.reuse) * half_lives.exp2()
    }
}

/// RFC 9234 BGP peering role negotiated via Capability 9 and enforced via OTC (Attribute 35).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum BgpRole {
    Provider = 0,
    RsServer = 1,
    RsClient = 2,
    Customer = 3,
    Peer = 4,
}

impl BgpRole {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Provider),
            1 => Some(Self::RsServer),
            2 => Some(Self::RsClient),
            3 => Some(Self::Customer),
            4 => Some(Self::Peer),
            _ => None,
        }
    }

    /// RFC 9234 §4.2: returns the only valid remote peer role compatible with `self`.
    pub fn expected_peer_role(self) -> Self {
        match self {
            Self::Provider => Self::Customer,
            Self::Customer => Self::Provider,
            Self::RsServer => Self::RsClient,
            Self::RsClient => Self::RsServer,
            Self::Peer => Self::Peer,
        }
    }
}

impl fmt::Display for BgpRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Provider => "provider",
            Self::RsServer => "rs_server",
            Self::RsClient => "rs_client",
            Self::Customer => "customer",
            Self::Peer => "peer",
        };
        write!(f, "{s}")
    }
}

/// Shared, immutable route attribute block.
/// Interned in `iris-rib` and shared across routes via `Arc<RouteAttrs>` with COW semantics.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteAttrs {
    pub preference: u16,
    pub source: RouteSource,
    pub dest: RouteDest,
    pub igp_metric: Option<u32>,
    pub from: Option<IpAddr>,
    pub ext_attrs: ExtAttrs,
}

// There are many of them. The allocator rounds up what they take together with the counters.
const _: () = assert!(size_of::<RouteAttrs>() == 88);

impl RouteAttrs {
    pub fn new(preference: u16, source: RouteSource, dest: RouteDest) -> Self {
        Self {
            preference,
            source,
            dest,
            igp_metric: None,
            from: None,
            ext_attrs: ExtAttrs::new(),
        }
    }

    /// Returns `true` if this route has a resolvable forwarding action.
    ///
    /// `Blackhole` and `Prohibit` are valid, resolvable actions; only `Unreachable` or an empty
    /// `Unicast` next-hop list is considered unreachable.
    pub fn is_reachable(&self) -> bool {
        match &self.dest {
            RouteDest::Unicast(nhs) => !nhs.is_empty(),
            RouteDest::Blackhole | RouteDest::Prohibit => true,
            RouteDest::Unreachable => false,
        }
    }

    /// Returns `true` only for non-empty `RouteDest::Unicast` routes (eligible for ECMP merging).
    pub fn is_unicast_reachable(&self) -> bool {
        matches!(self.dest, RouteDest::Unicast(ref nhs) if !nhs.is_empty())
    }
}

/// Route entry flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteFlags {
    pub filtered: bool,
    pub stale: bool,
}

/// A single route entry inside a routing table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    pub prefix: NetAddr,
    pub source: RouteSourceId,
    pub attrs: Arc<RouteAttrs>,
    pub flags: RouteFlags,
    pub last_modified: SystemTime,
}

impl RouteEntry {
    pub fn new(prefix: NetAddr, source: RouteSourceId, attrs: Arc<RouteAttrs>) -> Self {
        Self {
            prefix: prefix.trunc(),
            source,
            attrs,
            flags: RouteFlags::default(),
            last_modified: SystemTime::now(),
        }
    }

    /// Valid for best-path selection and export propagation.
    pub fn is_valid(&self) -> bool {
        !self.flags.filtered
    }

    /// Copy-on-write mutable access to route attributes.
    pub fn attrs_mut(&mut self) -> &mut RouteAttrs {
        Arc::make_mut(&mut self.attrs)
    }
}

/// Network interface metadata discovered from the OS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub index: u32,
    pub name: String,
    pub up: bool,
    pub mtu: u32,
    /// Whether it is connected to something, such as by a plugged-in cable.
    #[serde(default)]
    pub carrier: bool,
    pub addrs: Vec<NetAddr>,
    /// Point-to-point peer prefixes (`IFA_ADDRESS != IFA_LOCAL` on `/32` or `/128`, REV-17)
    /// so `direct` knows these are remote peer addresses rather than our own local IPs.
    #[serde(default)]
    pub peer_addrs: Vec<NetAddr>,
    /// Our own addresses on the links that have `peer_addrs`.
    #[serde(default)]
    pub own_addrs: Vec<IpAddr>,
    /// There can only be one other end, such as in a tunnel.
    #[serde(default)]
    pub point_to_point: bool,
    #[serde(default)]
    pub loopback: bool,
    /// Of Ethernet and similar links
    #[serde(default)]
    pub mac: Option<[u8; 6]>,
    /// The VRF that it belongs to, or that it is
    #[serde(default)]
    pub vrf: Option<String>,
    /// If it is a VRF: the kernel's number for its routing table
    #[serde(default)]
    pub vrf_table: Option<u32>,
}

impl InterfaceInfo {
    /// Our own addresses there
    pub fn own_addresses(&self) -> impl Iterator<Item = IpAddr> {
        let networks = self.addrs.iter().filter(|a| !self.peer_addrs.contains(a));
        let addresses = networks.map(|a| match a {
            NetAddr::V4(net) => IpAddr::V4(net.addr()),
            NetAddr::V6(net) | NetAddr::V6From(net, _) => IpAddr::V6(net.addr()),
        });
        addresses.chain(self.own_addrs.iter().copied())
    }
}

/// The part of the network that a protocol works in
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Vrf {
    /// Sees all interfaces, but can only talk outside of VRFs.
    #[default]
    Any,
    /// What is in no VRF
    Outside,
    Named(String),
}

impl Vrf {
    pub fn has(&self, interface: &InterfaceInfo) -> bool {
        match self {
            Self::Any => true,
            Self::Outside => interface.vrf.is_none(),
            Self::Named(name) => interface.vrf.as_ref() == Some(name),
        }
    }

    /// The interface that sockets have to be bound to
    pub fn device(&self) -> Option<&str> {
        match self {
            Self::Any | Self::Outside => None,
            Self::Named(name) => Some(name),
        }
    }
}

/// How the names of the interfaces start that `iris-vrrp` creates for virtual addresses.
pub const VIRTUAL_LINK_V4: &str = "iris4-";
pub const VIRTUAL_LINK_V6: &str = "iris6-";

/// The name of the interface with the addresses of a virtual router
pub fn virtual_link_name(parent_index: u32, vrid: u8, is_ipv6: bool) -> String {
    let prefix = if is_ipv6 {
        VIRTUAL_LINK_V6
    } else {
        VIRTUAL_LINK_V4
    };
    format!("{prefix}{parent_index:x}-{vrid}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpki_as0_never_validates_and_bounds_checked() {
        let roa = RoaTable::new();
        let rec = RoaRecord {
            prefix: NetAddr::from_str("203.0.113.0/24").unwrap(),
            max_len: 24,
            asn: 0, // AS0 ROA: explicitly forbids origination by any AS
        };
        assert!(rec.has_valid_bounds());
        roa.insert(rec);

        // RFC 7607: AS0 must NEVER match as Valid, even when querying with origin_asn=0
        assert_eq!(
            roa.validate(NetAddr::from_str("203.0.113.0/24").unwrap(), 0),
            RoaStatus::Invalid
        );
        assert_eq!(
            roa.validate(NetAddr::from_str("203.0.113.0/24").unwrap(), 65001),
            RoaStatus::Invalid
        );
        assert_eq!(
            roa.validate(NetAddr::from_str("198.51.100.0/24").unwrap(), 0),
            RoaStatus::Unknown
        );

        let bad_rec = RoaRecord {
            prefix: NetAddr::from_str("203.0.113.0/24").unwrap(),
            max_len: 16,
            asn: 65001,
        };
        assert!(!bad_rec.has_valid_bounds());
    }

    #[test]
    fn ext_community_format_roundtrip() {
        let rt_as2 = encode_ext_comm_as2(0x02, 65001, 100);
        assert_eq!(format_ext_community(rt_as2), "(rt, 65001, 100)");
        let ro_as4 = encode_ext_comm_as4(0x03, 4_200_000_001, 42);
        assert_eq!(format_ext_community(ro_as4), "(ro, 4200000001, 42)");
        let color = color_community(1, 100);
        assert_eq!(
            (color, as_color(color)),
            (0x030b_4000_0000_0064, Some((1, 100)))
        );
        assert_eq!(format_ext_community(color), "(color, 1, 100)");
    }
}
