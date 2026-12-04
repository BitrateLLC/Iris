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
    BgpMedExternal,
    BgpCommunity,
    BgpLargeCommunity,
    BgpOriginatorId,
    BgpClusterList,
    BgpAtomicAggregate,
    BgpAggregator,
    BgpPeerRouterId,
    BgpIsEbgp,
    BgpFromRrClient,
    BgpUnknownTransitive,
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
    LargeCommunities(Vec<(u32, u32, u32)>),
    Aggregator(u32, std::net::Ipv4Addr),
    RawAttrs(Vec<(u8, u8, Vec<u8>)>),
    StringList(Vec<String>),
    Text(String),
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
    pub addrs: Vec<NetAddr>,
}

/// RPKI Route Origin Authorization (ROA) record (RFC 6811).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RoaRecord {
    pub prefix: NetAddr,
    pub max_len: u8,
    pub asn: u32,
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

/// Thread-safe shared ROA table supporting multiple redundant RPKI-RTR sources.
#[derive(Debug, Default, Clone)]
pub struct RoaTable {
    sources: Arc<RwLock<BTreeMap<String, Vec<RoaRecord>>>>,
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
        let mut guard = self.sources.write().expect("roa table lock poisoned");
        guard.insert(source.into(), next);
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    pub fn insert_for_source(&self, source: &str, record: RoaRecord) {
        let mut guard = self.sources.write().expect("roa table lock poisoned");
        let list = guard.entry(source.to_string()).or_default();
        if !list.contains(&record) {
            list.push(record);
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
    }

    pub fn remove_for_source(&self, source: &str, record: &RoaRecord) {
        let mut guard = self.sources.write().expect("roa table lock poisoned");
        if let Some(list) = guard.get_mut(source) {
            let before = list.len();
            list.retain(|r| r != record);
            if list.len() != before {
                self.generation
                    .fetch_add(1, std::sync::atomic::Ordering::Release);
            }
        }
    }

    pub fn clear_source(&self, source: &str) {
        let mut guard = self.sources.write().expect("roa table lock poisoned");
        if guard.remove(source).is_some() {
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
        let guard = self.sources.read().expect("roa table lock poisoned");
        let mut merged: Vec<RoaRecord> = guard.values().flatten().copied().collect();
        merged.sort();
        merged.dedup();
        merged
    }

    pub fn len(&self) -> usize {
        self.snapshot().len()
    }

    pub fn is_empty(&self) -> bool {
        let guard = self.sources.read().expect("roa table lock poisoned");
        guard.values().all(Vec::is_empty)
    }

    /// Evaluates RFC 6811 origin validation across all active RPKI sources.
    pub fn validate(&self, prefix: NetAddr, origin_asn: u32) -> RoaStatus {
        let guard = self.sources.read().expect("roa table lock poisoned");
        let mut covered = false;
        let plen = prefix.prefix_len();
        for list in guard.values() {
            for vrp in list {
                if vrp.prefix.contains_net(&prefix) {
                    covered = true;
                    if vrp.asn == origin_asn && plen <= vrp.max_len {
                        return RoaStatus::Valid;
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

