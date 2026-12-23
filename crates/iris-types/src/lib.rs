//! Core routing primitives shared across all Iris crates.
//!
//! Analogous to BIRD's `lib/net.h`, `nest/route.h`, and `nest/attrs.h`.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TypeError {
    #[error("invalid network prefix: {0}")]
    InvalidPrefix(String),
}

/// Address family supported by a routing table (analogous to BIRD's `NET_*`).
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

/// Typed network prefix key stored in a routing table (analogous to BIRD's `net_addr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NetAddr {
    V4(Ipv4Net),
    V6(Ipv6Net),
}

impl NetAddr {
    pub fn family(&self) -> AddrFamily {
        match self {
            Self::V4(_) => AddrFamily::Ipv4,
            Self::V6(_) => AddrFamily::Ipv6,
        }
    }

    pub fn prefix_len(&self) -> u8 {
        match self {
            Self::V4(n) => n.prefix_len(),
            Self::V6(n) => n.prefix_len(),
        }
    }

    /// Normalize host bits (e.g. `10.0.0.1/24` -> `10.0.0.0/24`).
    pub fn trunc(self) -> Self {
        match self {
            Self::V4(n) => Self::V4(n.trunc()),
            Self::V6(n) => Self::V6(n.trunc()),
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

impl From<IpNet> for NetAddr {
    fn from(value: IpNet) -> Self {
        match value {
            IpNet::V4(v4) => Self::V4(v4.trunc()),
            IpNet::V6(v6) => Self::V6(v6.trunc()),
        }
    }
}

impl FromStr for NetAddr {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let net: IpNet = s
            .parse()
            .map_err(|_| TypeError::InvalidPrefix(s.to_string()))?;
        Ok(Self::from(net))
    }
}

impl fmt::Display for NetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(n) => write!(f, "{n}"),
            Self::V6(n) => write!(f, "{n}"),
        }
    }
}

/// Protocol class (analogous to BIRD's `enum protocol_class`).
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
            Self::Device => "device",
        };
        write!(f, "{s}")
    }
}

/// Route origin source type (analogous to BIRD's `RTS_*`).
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
        };
        write!(f, "{s}")
    }
}

/// Unique identifier for the origin of a route within a table (analogous to BIRD's `rte_src`).
/// At most one route entry exists per `(NetAddr, RouteSourceId)` pair in a routing table.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RouteSourceId {
    pub proto_name: String,
    pub path_id: u64,
}

impl RouteSourceId {
    pub fn new(proto_name: impl Into<String>, path_id: u64) -> Self {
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

/// Single next-hop target (analogous to BIRD's `struct nexthop`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Nexthop {
    pub gateway: Option<IpAddr>,
    pub interface: Option<String>,
    pub weight: u8,
    pub onlink: bool,
}

impl Nexthop {
    pub fn via(gateway: IpAddr) -> Self {
        Self {
            gateway: Some(gateway),
            interface: None,
            weight: 1,
            onlink: false,
        }
    }

    pub fn dev(interface: impl Into<String>) -> Self {
        Self {
            gateway: None,
            interface: Some(interface.into()),
            weight: 1,
            onlink: false,
        }
    }

    pub fn via_dev(gateway: IpAddr, interface: impl Into<String>) -> Self {
        Self {
            gateway: Some(gateway),
            interface: Some(interface.into()),
            weight: 1,
            onlink: false,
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
        }
    }
}

/// Route forwarding action (analogous to BIRD's `RTD_*`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteDest {
    Unicast(Vec<Nexthop>),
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
}

impl AsPathSegment {
    pub fn asns(&self) -> &[u32] {
        match self {
            Self::AsSet(v) | Self::AsSequence(v) => v,
        }
    }

    /// RFC 4271 §9.1.2.2(a): An `AS_SET` counts as 1 regardless of how many ASNs it contains.
    pub fn rfc_len(&self) -> usize {
        match self {
            Self::AsSet(v) => usize::from(!v.is_empty()),
            Self::AsSequence(v) => v.len(),
        }
    }
}

/// Computes RFC 4271 AS_PATH length over segments.
pub fn as_path_len(segs: &[AsPathSegment]) -> usize {
    segs.iter().map(AsPathSegment::rfc_len).sum()
}

/// Returns the leftmost neighboring ASN if the first segment is an `AS_SEQUENCE` (RFC 4271 §9.1.2.2(c)).
pub fn as_path_first_as(segs: &[AsPathSegment]) -> Option<u32> {
    match segs.first() {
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

/// Extended protocol-specific attribute key (analogous to BIRD's `eattr.id`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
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
    /// export-filter assignments send MED on regular eBGP, matching BIRD2 `attrs.c:2020`).
    BgpMedExplicit,
    BgpMedExternal,
    /// Marker set on RIB import for BGP routes that carry RFC 1997 `NO_EXPORT`/`NO_EXPORT_SUBCONFED`,
    /// so dynamic `neighbor range` sessions (with `peer_as == 0`) still block eBGP leakage after
    /// negotiating the peer's AS while allowing export filters to add `NO_EXPORT` on egress.
    BgpHasNoExport,
    BgpCommunity,
    BgpExtCommunity,
    BgpLargeCommunity,
    BgpOriginatorId,
    BgpClusterList,
    BgpAtomicAggregate,
    BgpAggregator,
    BgpPeerRouterId,
    /// Negotiated BGP peer ASN (on iBGP equals local AS; used by MRT & BMP exporters).
    BgpPeerAs,
    BgpIsEbgp,
    BgpFromRrClient,
    /// RFC 9234 Only-To-Customer (OTC) AS number for route leak prevention.
    BgpOtc,
    BgpUnknownTransitive,
    OspfRouteType,
    OspfMetric1,
    OspfMetric2,
    OspfTag,
    KernelMetric,
    PipeTrace,
    Custom(String),
}

/// Extended attribute value (analogous to BIRD's `eattr.u`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExtAttrValue {
    Bool(bool),
    U32(u32),
    Ip(IpAddr),
    Ipv4(std::net::Ipv4Addr),
    Ipv4List(Vec<std::net::Ipv4Addr>),
    AsPath(Vec<AsPathSegment>),
    Communities(Vec<(u16, u16)>),
    /// RFC 4360 8-octet BGP Extended Communities encoded in network byte order (`u64`).
    ExtCommunities(Vec<u64>),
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

/// Formats an RFC 4360 8-octet extended community in BIRD-like human-readable form.
pub fn format_ext_community(ec: u64) -> String {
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
        _ => format!("(unknown, 0x{type_hi:02x}{type_lo:02x}, 0x{:012x})", ec & 0xFFFF_FFFF_FFFF),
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

/// Shared, immutable route attribute block (analogous to BIRD's `struct rta`).
/// Interned in `iris-rib` and shared across routes via `Arc<RouteAttrs>` with COW semantics.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteAttrs {
    pub preference: u16,
    pub source: RouteSource,
    pub dest: RouteDest,
    pub igp_metric: Option<u32>,
    pub from: Option<IpAddr>,
    pub ext_attrs: BTreeMap<ExtAttrKey, ExtAttrValue>,
}

impl RouteAttrs {
    pub fn new(preference: u16, source: RouteSource, dest: RouteDest) -> Self {
        Self {
            preference,
            source,
            dest,
            igp_metric: None,
            from: None,
            ext_attrs: BTreeMap::new(),
        }
    }

    /// Returns `true` if this route has a resolvable forwarding action (BIRD `rte_resolvable`).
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

/// Route entry flags (analogous to BIRD's `REF_*`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteFlags {
    pub filtered: bool,
    pub stale: bool,
}

/// A single route entry inside a routing table (analogous to BIRD's `struct rte`).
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

    /// Copy-on-write mutable access to route attributes (analogous to BIRD's `rte_cow_rta`).
    pub fn attrs_mut(&mut self) -> &mut RouteAttrs {
        Arc::make_mut(&mut self.attrs)
    }
}

/// Network interface metadata discovered from the OS (analogous to BIRD's `struct iface`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

/// How the names of the interfaces start that `iris-vrrp` creates for virtual addresses.
pub const VIRTUAL_LINK_V4: &str = "iris4-";
pub const VIRTUAL_LINK_V6: &str = "iris6-";

/// RPKI Route Origin Authorization (ROA) record (RFC 6811).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RoaRecord {
    pub prefix: NetAddr,
    pub max_len: u8,
    pub asn: u32,
}

impl RoaRecord {
    /// Returns true if `prefix.prefix_len() <= max_len <= 32 (IPv4) / 128 (IPv6)`.
    pub fn has_valid_bounds(&self) -> bool {
        let max_bits = match self.prefix {
            NetAddr::V4(_) => 32,
            NetAddr::V6(_) => 128,
        };
        let plen = self.prefix.prefix_len();
        self.max_len >= plen && self.max_len <= max_bits
    }
}

/// Result of RFC 6811 ROA validation (analogous to BIRD's `ROA_UNKNOWN` / `ROA_VALID` / `ROA_INVALID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoaStatus {
    Unknown,
    Valid,
    Invalid,
}

impl fmt::Display for RoaStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => write!(f, "unknown"),
            Self::Valid => write!(f, "valid"),
            Self::Invalid => write!(f, "invalid"),
        }
    }
}

#[derive(Debug, Default)]
struct RoaTableInner {
    sources: BTreeMap<String, Vec<RoaRecord>>,
    /// RIB-5: Prefix-length bucketed index for O(prefix_len) ROA validation instead of O(VRPs).
    v4_index: std::collections::HashMap<(u32, u8), Vec<(u8, u32)>>,
    v6_index: std::collections::HashMap<(u128, u8), Vec<(u8, u32)>>,
}

impl RoaTableInner {
    fn rebuild_index(&mut self) {
        self.v4_index.clear();
        self.v6_index.clear();
        for list in self.sources.values() {
            for vrp in list {
                match vrp.prefix.trunc() {
                    NetAddr::V4(v4) => {
                        let bits = u32::from(v4.network());
                        let entry = self.v4_index.entry((bits, v4.prefix_len())).or_default();
                        let pair = (vrp.max_len, vrp.asn);
                        if !entry.contains(&pair) {
                            entry.push(pair);
                        }
                    }
                    NetAddr::V6(v6) => {
                        let bits = u128::from(v6.network());
                        let entry = self.v6_index.entry((bits, v6.prefix_len())).or_default();
                        let pair = (vrp.max_len, vrp.asn);
                        if !entry.contains(&pair) {
                            entry.push(pair);
                        }
                    }
                }
            }
        }
    }
}

/// Thread-safe shared ROA table supporting multiple redundant RPKI-RTR sources.
#[derive(Debug, Default, Clone)]
pub struct RoaTable {
    inner: Arc<RwLock<RoaTableInner>>,
    generation: Arc<std::sync::atomic::AtomicU64>,
}

impl RoaTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn replace_source(&self, source: impl Into<String>, mut next: Vec<RoaRecord>) {
        next.sort();
        next.dedup();
        let mut guard = self.inner.write().expect("roa table lock poisoned");
        guard.sources.insert(source.into(), next);
        guard.rebuild_index();
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    pub fn insert_for_source(&self, source: &str, record: RoaRecord) {
        let mut guard = self.inner.write().expect("roa table lock poisoned");
        let list = guard.sources.entry(source.to_string()).or_default();
        if let Err(idx) = list.binary_search(&record) {
            list.insert(idx, record);
            match record.prefix.trunc() {
                NetAddr::V4(v4) => {
                    let entry = guard
                        .v4_index
                        .entry((u32::from(v4.network()), v4.prefix_len()))
                        .or_default();
                    let pair = (record.max_len, record.asn);
                    if !entry.contains(&pair) {
                        entry.push(pair);
                    }
                }
                NetAddr::V6(v6) => {
                    let entry = guard
                        .v6_index
                        .entry((u128::from(v6.network()), v6.prefix_len()))
                        .or_default();
                    let pair = (record.max_len, record.asn);
                    if !entry.contains(&pair) {
                        entry.push(pair);
                    }
                }
            }
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
    }

    pub fn remove_for_source(&self, source: &str, record: &RoaRecord) {
        let mut guard = self.inner.write().expect("roa table lock poisoned");
        if let Some(list) = guard.sources.get_mut(source)
            && let Ok(idx) = list.binary_search(record)
        {
            list.remove(idx);
            guard.rebuild_index();
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
    }

    pub fn clear_source(&self, source: &str) {
        let mut guard = self.inner.write().expect("roa table lock poisoned");
        if guard.sources.remove(source).is_some() {
            guard.rebuild_index();
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
    }

    pub fn replace_all(&self, next: Vec<RoaRecord>) {
        self.replace_source("default", next);
    }

    pub fn insert(&self, record: RoaRecord) {
        self.insert_for_source("default", record);
    }

    pub fn remove(&self, record: &RoaRecord) {
        self.remove_for_source("default", record);
    }

    pub fn snapshot(&self) -> Vec<RoaRecord> {
        let guard = self.inner.read().expect("roa table lock poisoned");
        let mut merged: Vec<RoaRecord> = guard.sources.values().flatten().copied().collect();
        merged.sort();
        merged.dedup();
        merged
    }

    pub fn len(&self) -> usize {
        let guard = self.inner.read().expect("roa table lock poisoned");
        if guard.sources.len() <= 1 {
            return guard.sources.values().next().map_or(0, Vec::len);
        }
        let mut merged: Vec<RoaRecord> = guard.sources.values().flatten().copied().collect();
        merged.sort();
        merged.dedup();
        merged.len()
    }

    pub fn is_empty(&self) -> bool {
        let guard = self.inner.read().expect("roa table lock poisoned");
        guard.sources.values().all(Vec::is_empty)
    }

    /// Evaluates RFC 6811 + RFC 7607 origin validation across all active RPKI sources in O(prefix_len) (RIB-5).
    ///
    /// Per RFC 6483/6811/7607 and BIRD2 (`nest/rt-table.c`), `origin_asn == 0` (AS0 ROA or
    /// indeterminate origin AS) can NEVER yield `RoaStatus::Valid` — if any covering VRP exists,
    /// the outcome is `RoaStatus::Invalid`.
    pub fn validate(&self, prefix: NetAddr, origin_asn: u32) -> RoaStatus {
        let guard = self.inner.read().expect("roa table lock poisoned");
        let mut covered = false;
        let plen = prefix.prefix_len();
        match prefix.trunc() {
            NetAddr::V4(v4) => {
                if guard.v4_index.is_empty() {
                    return RoaStatus::Unknown;
                }
                let addr_bits = u32::from(v4.network());
                for len in 0..=plen {
                    let mask = if len == 0 { 0u32 } else { u32::MAX << (32 - len) };
                    if let Some(vrps) = guard.v4_index.get(&(addr_bits & mask, len)) {
                        covered = true;
                        if origin_asn != 0
                            && vrps
                                .iter()
                                .any(|&(max_len, asn)| asn == origin_asn && plen <= max_len)
                        {
                            return RoaStatus::Valid;
                        }
                    }
                }
            }
            NetAddr::V6(v6) => {
                if guard.v6_index.is_empty() {
                    return RoaStatus::Unknown;
                }
                let addr_bits = u128::from(v6.network());
                for len in 0..=plen {
                    let mask = if len == 0 {
                        0u128
                    } else {
                        u128::MAX << (128 - len)
                    };
                    if let Some(vrps) = guard.v6_index.get(&(addr_bits & mask, len)) {
                        covered = true;
                        if origin_asn != 0
                            && vrps
                                .iter()
                                .any(|&(max_len, asn)| asn == origin_asn && plen <= max_len)
                        {
                            return RoaStatus::Valid;
                        }
                    }
                }
            }
        }
        if covered {
            RoaStatus::Invalid
        } else {
            RoaStatus::Unknown
        }
    }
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

        // RFC 7607 / BIRD2: AS0 must NEVER match as Valid, even when querying with origin_asn=0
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
    }
}

