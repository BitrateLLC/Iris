//! Protocols whose settings have the same frame: a name, a VRF, and up to a channel per family

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use iris_auth::{IsisAuth, MacAlgorithm, RipAuth, TcpAuth};
use iris_types::csid::Segment;
use iris_types::te::{Algorithms, Groups, LinkTe, SegmentRouting};
use iris_types::{AddrFamily, BfdTimers, Esi, NetAddr, Rd, Sid, SpfDelay, Vrf};

#[derive(Debug, Clone)]
pub struct MoreProtoConfig {
    pub name: String,
    pub disabled: bool,
    pub vrf: Vrf,
    /// Empty for protocols that do not deal with routes
    pub channels: Vec<MoreChannelConfig>,
    pub kind: MoreKind,
}

#[derive(Debug, Clone)]
pub struct MoreChannelConfig {
    pub family: AddrFamily,
    pub table: String,
    pub preference: u16,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

#[derive(Debug, Clone)]
pub enum MoreKind {
    L3vpn(L3vpnSettings),
    Evpn(EvpnSettings),
    Srpolicy(Vec<PolicyPath>),
    Rsvp(RsvpSettings),
    Pcep(PcepSettings),
    Rip(RipSettings),
    Isis(IsisSettings),
    Pim(PimSettings),
    Nhrp(NhrpSettings),
    Rift(RiftSettings),
}

#[derive(Debug, Clone)]
pub struct L3vpnSettings {
    pub rd: Rd,
    pub import_targets: BTreeSet<u64>,
    pub export_targets: BTreeSet<u64>,
    pub sid: Option<Sid>,
    /// The device to use with EVPN instead of MPLS or SRv6
    pub vxlan: Option<String>,
    pub without_tunnels: bool,
}

#[derive(Debug, Clone, Default)]
pub struct EvpnSettings {
    pub interfaces: Vec<String>,
    pub asn: Option<u32>,
    pub advertise_gateway: bool,
    /// Send labeled packets to neighbors even if no tunnel leads there.
    pub without_tunnels: bool,
    /// Tell others who wants which packets for many receivers.
    pub proxy: bool,
    /// By VNI, or any other number for networks over MPLS
    pub networks: BTreeMap<u32, EvpnNetwork>,
    /// Links that other routers share, by interface
    pub segments: BTreeMap<String, EvpnSegment>,
}

/// How the router is found that sends packets for everybody to a shared link
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EvpnElection {
    #[default]
    Modulo,
    HighestWeight,
    Preference(u16),
}

#[derive(Debug, Clone, Default)]
pub struct EvpnSegment {
    pub esi: Esi,
    pub single_active: bool,
    pub election: EvpnElection,
}

#[derive(Debug, Clone, Default)]
pub struct EvpnNetwork {
    pub rd: Option<Rd>,
    pub import_targets: BTreeSet<u64>,
    pub export_targets: BTreeSet<u64>,
    pub vlan: Option<u16>,
    /// The interface to use with MPLS instead of VXLAN
    pub mpls: Option<String>,
}

/// A path of an SR policy
#[derive(Debug, Clone)]
pub struct PolicyPath {
    pub policy: String,
    pub color: u32,
    pub endpoint: IpAddr,
    /// Its place among those of the policy, from 1
    pub number: u32,
    pub name: Option<String>,
    pub preference: u32,
    pub binding: Option<PolicyBinding>,
    pub binding_only: bool,
    pub drop_if_invalid: bool,
    /// With their weights
    pub lists: Vec<(u32, PolicySegments)>,
    /// What a PCE should look for instead
    pub computed: Option<PolicyComputation>,
    pub headends: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyComputation {
    /// With SRv6 segments, and not with labels
    pub srv6: bool,
    pub groups: LinkGroups,
}

/// The groups of the links that a path takes
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkGroups {
    pub exclude: Groups,
    pub include_any: Groups,
    pub include_all: Groups,
}

/// What leads packets into a policy
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyBinding {
    Label(u32),
    Sid(Ipv6Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySegments {
    Labels(Vec<u32>),
    Sids(Vec<Segment>),
}

#[derive(Debug, Clone)]
pub struct RsvpSettings {
    /// The router ID if there is none
    pub address: Option<Ipv4Addr>,
    /// Patterns, and what LSPs can have there in megabits per second
    pub interfaces: Vec<(String, Option<u64>)>,
    /// In seconds
    pub refresh: u32,
    pub hello: Option<u32>,
    /// Whether to use RFC 2961 and RFC 8370 with neighbors that know them
    pub refresh_reduction: bool,
    /// How often to check whether routers with their own addresses are there
    pub node_hello: u32,
    pub tunnels: Vec<RsvpTunnel>,
}

/// What a tunnel should have in case that something on its path fails
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsvpProtection {
    /// Ways around the next router, and not only around the link to it
    pub node: bool,
    pub bandwidth: bool,
}

#[derive(Debug, Clone)]
pub struct RsvpTunnel {
    pub name: String,
    pub to: Ipv4Addr,
    /// In megabits per second
    pub bandwidth: u64,
    pub setup: u8,
    pub hold: u8,
    pub path: Vec<RsvpHop>,
    /// Whether PCEP should ask for a path
    pub ask: bool,
    pub exclude: Groups,
    pub include_any: Groups,
    pub include_all: Groups,
    pub protection: Option<RsvpProtection>,
    pub routes: Vec<Ipv4Net>,
}

/// A router on the way of a tunnel
#[derive(Debug, Clone, Copy)]
pub struct RsvpHop {
    pub address: Ipv4Addr,
    /// There can be others before it.
    pub loose: bool,
}

#[derive(Debug, Clone)]
pub struct PcepSettings {
    pub address: Option<IpAddr>,
    pub servers: Vec<(IpAddr, TcpAuth)>,
    pub clients: Vec<(NetAddr, TcpAuth)>,
    /// In seconds
    pub keepalive: u8,
    /// Whether servers can create LSPs that begin here
    pub accept_initiated: bool,
    /// What clients should have
    pub lsps: Vec<PcepLsp>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PcepLspKind {
    #[default]
    Rsvp,
    Labels,
    Srv6,
}

/// An LSP that a server creates on one of its clients
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcepLsp {
    pub name: String,
    pub client: IpAddr,
    pub from: Option<IpAddr>,
    pub to: IpAddr,
    pub kind: PcepLspKind,
    /// In megabits per second
    pub bandwidth: u64,
    pub setup: u8,
    pub hold: u8,
    pub groups: LinkGroups,
    pub via: Vec<IpAddr>,
    pub color: Option<u32>,
    pub preference: Option<u32>,
}

/// The times are in seconds.
#[derive(Debug, Clone)]
pub struct RipSettings {
    pub interfaces: Vec<RipInterface>,
    pub update: u32,
    pub timeout: u32,
    pub garbage: u32,
}

#[derive(Debug, Clone)]
pub struct RipInterface {
    pub pattern: String,
    pub metric: u8,
    pub passive: bool,
    pub split_horizon: RipSplitHorizon,
    pub auth: RipAuth,
}

/// What to say about a route to those who it leads to
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RipSplitHorizon {
    /// That it is unreachable
    #[default]
    Poison,
    Quiet,
    Off,
}

/// The times are in seconds.
#[derive(Debug, Clone)]
pub struct IsisSettings {
    pub areas: Vec<Vec<u8>>,
    /// Made from the router ID if not set
    pub system: Option<[u8; 6]>,
    /// Whether it is in level 1 and in level 2
    pub levels: (bool, bool),
    pub hostname: Option<String>,
    pub multi_topology: bool,
    pub metric_style: IsisMetricStyle,
    pub interfaces: Vec<IsisInterface>,
    pub auth: IsisAuth,
    /// For level 1, if it is another one there
    pub area_auth: Option<IsisAuth>,
    pub overload: bool,
    pub overload_at_start: u32,
    pub lifetime: u16,
    pub refresh: u16,
    pub lsp_size: usize,
    /// Networks of level 2 that level 1 gets to know
    pub leak: Vec<NetAddr>,
    pub traffic_engineering: Option<Ipv4Addr>,
    /// RFC 8667
    pub segment_routing: Option<SegmentRouting>,
    /// RFC 9350: those that this router takes part in, and what it says about them
    pub algorithms: Algorithms,
    /// RFC 9352: prefixes for the addresses of the segments in the `srv6` block, with their
    /// algorithms
    pub locators: Vec<(Ipv6Net, u8)>,
    /// Has a backup path ready for every route (RFC 5286, RFC 7490, RFC 9855).
    pub fast_reroute: bool,
    pub spf_delay: SpfDelay,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IsisMetricStyle {
    #[default]
    Wide,
    Narrow,
    Both,
}

#[derive(Debug, Clone)]
pub struct IsisInterface {
    pub pattern: String,
    /// Those of the router if not set
    pub levels: Option<(bool, bool)>,
    pub is_link: bool,
    pub metric: Option<u32>,
    pub priority: u8,
    pub hello_interval: u16,
    pub multiplier: u8,
    pub passive: bool,
    pub padding: bool,
    pub bfd: Option<BfdTimers>,
    pub auth: IsisAuth,
    pub te: LinkTe,
}

/// The times are in seconds.
#[derive(Debug, Clone)]
pub struct PimSettings {
    /// Rendezvous points and their groups; everything if there are none
    pub points: Vec<(IpAddr, Vec<NetAddr>)>,
    /// Groups where hosts name the sources; the usual ones if empty
    pub source_specific: Vec<NetAddr>,
    pub interfaces: Vec<PimInterface>,
    /// Go over to the shortest way from a source.
    pub shortest_path: bool,
    pub join_interval: u16,
    pub keepalive: u16,
    pub register_source: Option<IpAddr>,
    pub msdp: Option<Msdp>,
}

#[derive(Debug, Clone)]
pub struct PimInterface {
    pub pattern: String,
    pub priority: u32,
    pub hello_interval: u16,
    pub passive: bool,
    /// Asks hosts for their groups
    pub querier: Option<Querier>,
}

impl PimInterface {
    pub fn new(pattern: String) -> Self {
        Self {
            pattern,
            priority: 1,
            hello_interval: 30,
            passive: false,
            querier: None,
        }
    }
}

/// IGMP or MLD
#[derive(Debug, Clone)]
pub struct Querier {
    pub version: u8,
    pub query_interval: u16,
    pub response_interval: u16,
    pub robustness: u8,
    pub last_member_interval: u16,
}

impl Querier {
    pub fn new(is_v6: bool) -> Self {
        Self {
            version: if is_v6 { 2 } else { 3 },
            query_interval: 125,
            response_interval: 10,
            robustness: 2,
            last_member_interval: 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Msdp {
    pub address: Ipv4Addr,
    /// The same if not set
    pub originator: Option<Ipv4Addr>,
    pub peers: Vec<MsdpPeer>,
}

#[derive(Debug, Clone)]
pub struct MsdpPeer {
    pub address: Ipv4Addr,
    pub mesh_group: Option<String>,
    pub is_default: bool,
    pub auth: TcpAuth,
}

#[derive(Debug, Clone)]
pub struct NhrpSettings {
    /// A tunnel with many other ends
    pub interface: String,
    /// Addresses in the tunnel, and where they are on the outside
    pub servers: Vec<(IpAddr, Ipv4Addr)>,
    pub peers: Vec<(IpAddr, Ipv4Addr)>,
    /// Our address on the outside
    pub source: Option<Ipv4Addr>,
    /// In seconds
    pub holding_time: u16,
    pub password: Option<String>,
    pub unique: bool,
    pub shortcut: bool,
    pub redirect: bool,
}

impl NhrpSettings {
    /// What others use as well
    pub const HOLDING_TIME: u16 = 7200;
}

/// Where a node is in the fabric
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RiftLevel {
    /// One below the highest neighbor
    #[default]
    Auto,
    Leaf,
    /// With links to other leaves
    LeafToLeaf,
    Top,
    Number(u8),
}

/// The times are in seconds.
#[derive(Debug, Clone)]
pub struct RiftSettings {
    /// Made from the router ID if not set
    pub system: Option<u64>,
    pub level: RiftLevel,
    pub hostname: Option<String>,
    pub pod: u32,
    pub overload: bool,
    pub flood_reduction: bool,
    pub discard: bool,
    pub holding_time: u16,
    pub lifetime: u32,
    /// Between neighbors
    pub auth: Vec<RiftKey>,
    /// All over the fabric
    pub origin_auth: Vec<RiftKey>,
    pub interfaces: Vec<RiftInterface>,
}

impl RiftSettings {
    /// What the standard says
    pub const HOLDING_TIME: u16 = 3;
    pub const LIFETIME: u32 = 604_800;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiftKey {
    pub id: u32,
    pub algorithm: MacAlgorithm,
    pub key: String,
}

#[derive(Debug, Clone)]
pub struct RiftInterface {
    pub pattern: String,
    pub metric: u32,
    /// In megabits per second
    pub bandwidth: u32,
    pub passive: bool,
    pub bfd: Option<BfdTimers>,
}

impl RiftInterface {
    pub const BANDWIDTH: u32 = 100;
}

/// Every kind of block that is in this module
pub(crate) const KINDS: [&str; 10] = [
    "l3vpn",
    "evpn",
    "sr-policy",
    "rsvp",
    "pcep",
    "rip",
    "isis",
    "pim",
    "nhrp",
    "rift",
];

impl MoreKind {
    pub fn name(&self) -> &'static str {
        match self {
            Self::L3vpn(_) => "l3vpn",
            Self::Evpn(_) => "evpn",
            Self::Srpolicy(_) => "sr-policy",
            Self::Rsvp(_) => "rsvp",
            Self::Pcep(_) => "pcep",
            Self::Rip(_) => "rip",
            Self::Isis(_) => "isis",
            Self::Pim(_) => "pim",
            Self::Nhrp(_) => "nhrp",
            Self::Rift(_) => "rift",
        }
    }

    pub(crate) fn default_preference(&self) -> u16 {
        match self {
            Self::L3vpn(_) => 100,
            // Better than the way of the protocol that knows the network
            Self::Rsvp(_) => 170,
            Self::Rip(_) => 120,
            Self::Isis(_) => 115,
            Self::Rift(_) => 125,
            // Better than the way through a server that a routing protocol knows
            Self::Nhrp(_) => 210,
            Self::Evpn(_) | Self::Srpolicy(_) | Self::Pcep(_) | Self::Pim(_) => 0,
        }
    }

    /// Whether it only has routes for IPv4
    pub(crate) fn is_ipv4_only(&self) -> bool {
        matches!(self, Self::Rsvp(_))
    }

    /// Whether it exchanges routes with tables
    pub(crate) fn has_channels(&self) -> bool {
        !matches!(
            self,
            Self::Evpn(_) | Self::Srpolicy(_) | Self::Pcep(_) | Self::Pim(_)
        )
    }
}

impl MoreProtoConfig {
    pub fn table(&self) -> &str {
        self.channels
            .first()
            .map_or(crate::NO_TABLE_NAME, |c| &c.table)
    }

    pub(crate) fn sid_mut(&mut self) -> Option<&mut Sid> {
        match &mut self.kind {
            MoreKind::L3vpn(c) => c.sid.as_mut(),
            _ => None,
        }
    }
}
