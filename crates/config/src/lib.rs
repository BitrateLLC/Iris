//! Configuration loader, schema, validation, and protocol fingerprinting.

mod diff;
mod emit;
mod include;
pub mod more;
mod native;
mod syntax;

pub use diff::differences;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use ipnet::{Ipv4Net, Ipv6Net};
use iris_auth::{BabelAuth, BfdAuth, OspfAuth, TcpAuth};
use iris_filter::{AcceptAllFilter, DslFilter, FilterAction, RejectAllFilter, RouteFilter};
use iris_rib::ChannelLimit;
use iris_types::te::{Algorithms, LinkTe, SegmentRouting};
use iris_types::{
    AddrFamily, AdvertisementConfig, AigpMode, BfdTimers, BgpRole, BgpsecConfig, DampingConfig,
    DelayCost, FlowActions, FlowRule, FlowSpecMode, GracefulRestart, NetAddr, NextHopScope,
    Nexthop, OrfConfig, OverlayFamily, RoaRecord, RoaTable, RouteDest, Sid, SpfDelay, Vrf,
    interface_matches,
};
use more::MoreProtoConfig;
use thiserror::Error;

/// Built-in filters behind `receive all` and `send nothing`; both names are reserved.
const ACCEPT_ALL_FILTER: &str = "all";
const REJECT_ALL_FILTER: &str = "nothing";

fn main_table(tables: &[TableConfig], family: AddrFamily) -> Option<&str> {
    let mut tables = tables.iter();
    tables.find(|t| t.family == family).map(|t| t.name.as_str())
}

/// In place of the name of a table, for protocols that have nothing to do with any
pub const NO_TABLE_NAME: &str = "";

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("{file}:{line}: {msg}")]
    Syntax {
        file: String,
        line: usize,
        msg: String,
    },
    #[error("{0}")]
    Validation(String),
    /// A validation error in one protocol; the parser uses the name to point at its line.
    #[error("{msg}")]
    Protocol { name: String, msg: String },
}

#[derive(Debug, Clone)]
pub struct IrisConfig {
    pub router_id: Ipv4Addr,
    pub control_socket: String,
    pub mpls: Option<MplsConfig>,
    pub srv6: Option<Srv6Config>,
    pub tables: Vec<TableConfig>,
    pub functions: Vec<String>,
    pub filters: BTreeMap<String, FilterConfig>,
    pub protocols: Vec<ProtocolConfig>,
}

/// The labels that Iris assigns by default. Those below are for segment routing and by hand.
pub const DEFAULT_LABELS: (u32, u32) = (24_000, 65_535);

#[derive(Debug, Clone)]
pub struct MplsConfig {
    /// Patterns for the interfaces on which labeled packets are accepted
    pub interfaces: Vec<String>,
    /// The first and the last label that Iris may assign
    pub labels: (u32, u32),
    pub routes: Vec<MplsRouteConfig>,
}

/// SRv6 (RFC 8986)
#[derive(Debug, Clone)]
pub struct Srv6Config {
    /// Patterns for the interfaces on which segment routing headers are accepted
    pub interfaces: Vec<String>,
    pub sids: Vec<Sid>,
}

#[derive(Debug, Clone)]
pub struct MplsRouteConfig {
    pub label: u32,
    /// None: the packets are for this router.
    pub nexthops: Vec<StaticNexthopConfig>,
}

#[derive(Debug, Clone)]
pub struct TableConfig {
    pub name: String,
    pub family: AddrFamily,
}

#[derive(Debug, Clone)]
pub struct FilterConfig {
    /// Filter DSL source. A route that reaches the end without `accept` is rejected.
    pub script: String,
}

#[derive(Debug, Clone)]
pub enum ProtocolConfig {
    Static(StaticProtoConfig),
    Direct(DirectProtoConfig),
    Pipe(PipeProtoConfig),
    Bgp(Box<BgpProtoConfig>),
    Ospf(OspfProtoConfig),
    Bfd(BfdProtoConfig),
    Rpki(RpkiProtoConfig),
    Mrt(MrtProtoConfig),
    Bmp(BmpProtoConfig),
    Aggregator(AggregatorProtoConfig),
    Babel(BabelProtoConfig),
    Kernel(KernelProtoConfig),
    Vrrp(VrrpProtoConfig),
    Radv(RadvProtoConfig),
    Ldp(LdpProtoConfig),
    Flowspec(FlowspecProtoConfig),
    More(Box<MoreProtoConfig>),
}

impl ProtocolConfig {
    /// The word that its block begins with
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Static(_) => "static",
            Self::Direct(_) => "direct",
            Self::Pipe(_) => "pipe",
            Self::Bgp(_) => "bgp",
            Self::Ospf(_) => "ospf",
            Self::Bfd(_) => "bfd",
            Self::Rpki(_) => "rpki",
            Self::Mrt(_) => "mrt",
            Self::Bmp(_) => "bmp",
            Self::Aggregator(_) => "aggregate",
            Self::Babel(_) => "babel",
            Self::Vrrp(_) => "vrrp",
            Self::Radv(_) => "radv",
            Self::Ldp(_) => "ldp",
            Self::Flowspec(_) => "flowspec",
            Self::More(c) => c.kind.name(),
            Self::Kernel(_) => "kernel",
        }
    }

    /// Whether it asks for BFD sessions with its neighbors.
    pub fn uses_bfd(&self) -> bool {
        match self {
            Self::Bgp(c) => c.bfd.is_some(),
            Self::Ospf(c) => {
                let links = |a: &OspfAreaConfig| {
                    let virtual_links = a.virtual_links.iter().map(|(_, i)| i);
                    a.interfaces
                        .iter()
                        .chain(virtual_links)
                        .any(|i| i.bfd.is_some())
                };
                c.areas.iter().any(links)
            }
            Self::More(c) => match &c.kind {
                more::MoreKind::Isis(c) => c.interfaces.iter().any(|i| i.bfd.is_some()),
                more::MoreKind::Rift(c) => c.interfaces.iter().any(|i| i.bfd.is_some()),
                _ => false,
            },
            _ => false,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Static(c) => &c.name,
            Self::Direct(c) => &c.name,
            Self::Pipe(c) => &c.name,
            Self::Bgp(c) => &c.name,
            Self::Ospf(c) => &c.name,
            Self::Bfd(c) => &c.name,
            Self::Rpki(c) => &c.name,
            Self::Mrt(c) => &c.name,
            Self::Bmp(c) => &c.name,
            Self::Aggregator(c) => &c.name,
            Self::Babel(c) => &c.name,
            Self::Kernel(c) => &c.name,
            Self::Vrrp(c) => &c.name,
            Self::Radv(c) => &c.name,
            Self::Ldp(c) => &c.name,
            Self::Flowspec(c) => &c.name,
            Self::More(c) => &c.name,
        }
    }

    pub fn table(&self) -> &str {
        match self {
            Self::Static(c) => &c.table,
            Self::Direct(c) => &c.table,
            Self::Pipe(c) => &c.table,
            Self::Bgp(c) => &c.table,
            Self::Ospf(c) => &c.table,
            Self::Bfd(c) => &c.table,
            Self::Rpki(c) => &c.table,
            Self::Mrt(c) => &c.table,
            Self::Bmp(c) => &c.table,
            Self::Aggregator(c) => &c.table,
            Self::Babel(c) => &c.channel.table,
            Self::Kernel(c) => &c.table,
            Self::Vrrp(c) => &c.table,
            Self::Radv(c) => &c.table,
            Self::Ldp(c) => &c.channels[0].table,
            Self::Flowspec(c) => &c.table,
            Self::More(c) => c.table(),
        }
    }

    pub fn is_disabled(&self) -> bool {
        match self {
            Self::Static(c) => c.disabled,
            Self::Direct(c) => c.disabled,
            Self::Pipe(c) => c.disabled,
            Self::Bgp(c) => c.disabled,
            Self::Ospf(c) => c.disabled,
            Self::Bfd(c) => c.disabled,
            Self::Rpki(c) => c.disabled,
            Self::Mrt(c) => c.disabled,
            Self::Bmp(c) => c.disabled,
            Self::Aggregator(c) => c.disabled,
            Self::Babel(c) => c.disabled,
            Self::Kernel(c) => c.disabled,
            Self::Vrrp(c) => c.disabled,
            Self::Radv(c) => c.disabled,
            Self::Ldp(c) => c.disabled,
            Self::Flowspec(c) => c.disabled,
            Self::More(c) => c.disabled,
        }
    }

    /// `None` for those that VRFs mean nothing to
    fn vrf_mut(&mut self) -> Option<&mut Vrf> {
        match self {
            Self::Static(c) => Some(&mut c.vrf),
            Self::Direct(c) => Some(&mut c.vrf),
            Self::Bgp(c) => Some(&mut c.vrf),
            Self::Ospf(c) => Some(&mut c.vrf),
            Self::Bfd(c) => Some(&mut c.vrf),
            Self::Babel(c) => Some(&mut c.vrf),
            Self::Kernel(c) => Some(&mut c.vrf),
            Self::More(c) => Some(&mut c.vrf),
            _ => None,
        }
    }

    pub fn vrf(&self) -> Vrf {
        let mut copy = self.clone();
        copy.vrf_mut().map(std::mem::take).unwrap_or_default()
    }

    /// Every filter reference this protocol has, set or not.
    fn filter_refs_mut(&mut self) -> Vec<&mut Option<String>> {
        match self {
            Self::Static(c) => vec![&mut c.import_filter],
            Self::Direct(c) => vec![&mut c.import_filter],
            Self::Pipe(c) => vec![&mut c.import_filter, &mut c.export_filter],
            Self::Bgp(c) => vec![
                &mut c.import_filter,
                &mut c.export_filter,
                &mut c.secondary_import_filter,
                &mut c.secondary_export_filter,
            ],
            Self::Ospf(c) => vec![&mut c.import_filter, &mut c.export_filter],
            Self::Aggregator(c) => vec![&mut c.import_filter, &mut c.export_filter],
            Self::Babel(c) => std::iter::once(&mut c.channel)
                .chain(&mut c.second)
                .flat_map(|c| [&mut c.import_filter, &mut c.export_filter])
                .collect(),
            Self::Kernel(c) => vec![&mut c.import_filter, &mut c.export_filter],
            Self::More(c) => (c.channels.iter_mut())
                .flat_map(|c| [&mut c.import_filter, &mut c.export_filter])
                .collect(),
            Self::Ldp(c) => c
                .channels
                .iter_mut()
                .map(|c| &mut c.export_filter)
                .collect(),
            Self::Bfd(_)
            | Self::Rpki(_)
            | Self::Mrt(_)
            | Self::Bmp(_)
            | Self::Vrrp(_)
            | Self::Radv(_)
            | Self::Flowspec(_) => Vec::new(),
        }
    }

    fn referenced_filters(&self) -> Vec<String> {
        let mut copy = self.clone();
        copy.filter_refs_mut()
            .into_iter()
            .filter_map(Option::take)
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct StaticProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub vrf: Vrf,
    pub preference: u16,
    pub keep_filtered: bool,
    pub import_limit: Option<ChannelLimit>,
    pub import_filter: Option<String>,
    pub routes: Vec<StaticRouteConfig>,
}

#[derive(Debug, Clone)]
pub struct StaticNexthopConfig {
    pub nexthop: Option<IpAddr>,
    pub interface: Option<String>,
    pub weight: u8,
    pub onlink: bool,
    /// MPLS labels to put on the packets, the outermost first
    pub labels: Vec<u32>,
    /// SRv6 segments to send the packets along
    pub segments: Vec<Ipv6Addr>,
}

impl StaticNexthopConfig {
    pub fn to_nexthop(&self) -> Nexthop {
        Nexthop {
            gateway: self.nexthop,
            interface: self.interface.clone(),
            weight: self.weight.max(1),
            onlink: self.onlink,
            labels: self.labels.clone(),
            segments: self.segments.clone(),
            inserted: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StaticRouteConfig {
    pub prefix: String,
    /// One entry per `via`; more than one makes the route ECMP.
    pub nexthops: Vec<StaticNexthopConfig>,
    /// Optional special destination: `blackhole`, `unreachable`, `prohibit`.
    pub dest: Option<String>,
    pub preference: Option<u16>,
}

impl StaticRouteConfig {
    pub fn to_prefix_and_dest(&self) -> Result<(NetAddr, RouteDest), ConfigError> {
        let prefix = NetAddr::from_str(&self.prefix).map_err(|e| {
            ConfigError::Validation(format!("invalid static prefix '{}': {e}", self.prefix))
        })?;
        // CFG-15: Reject non-zero host bits (e.g. `10.0.0.1/24`)
        let has_host_bits = if let Ok(v4) = Ipv4Net::from_str(&self.prefix) {
            v4.addr() != v4.network()
        } else if let Ok(v6) = Ipv6Net::from_str(&self.prefix) {
            v6.addr() != v6.network()
        } else {
            false
        };
        if has_host_bits {
            return Err(ConfigError::Validation(format!(
                "static prefix '{}' has non-zero host bits (did you mean '{}'?)",
                self.prefix,
                prefix.trunc()
            )));
        }

        let dest = match self.dest.as_deref() {
            Some("blackhole") => RouteDest::Blackhole,
            Some("unreachable") => RouteDest::Unreachable,
            Some("prohibit") => RouteDest::Prohibit,
            Some(other) => {
                return Err(ConfigError::Validation(format!(
                    "unknown static dest '{other}' for prefix {}",
                    self.prefix
                )));
            }
            None => {
                if self.nexthops.is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "static route {} needs a next hop or a destination such as blackhole",
                        self.prefix
                    )));
                }
                let mut nhs = Vec::with_capacity(self.nexthops.len());
                for nh in &self.nexthops {
                    if nh.nexthop.is_none() && nh.interface.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "static route {} next hop needs a gateway or an interface",
                            self.prefix
                        )));
                    }
                    nhs.push(nh.to_nexthop());
                }
                RouteDest::Unicast(nhs.into())
            }
        };

        Ok((prefix, dest))
    }
}

#[derive(Debug, Clone)]
pub struct DirectProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub vrf: Vrf,
    pub preference: u16,
    pub scan_interval_secs: u64,
    pub interfaces: Vec<String>,
    pub exclude: Vec<String>,
    pub import_filter: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PipeProtoConfig {
    pub name: String,
    pub table: String,
    pub peer_table: String,
    pub disabled: bool,
    pub transparent: bool,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BgpProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub vrf: Vrf,
    pub local_as: u32,
    /// 0 if it is not known before
    pub peer_as: u32,
    /// With 0: any AS but this one
    pub peer_external: bool,
    pub peer_addr: IpAddr,
    /// The interface that a link-local `peer_addr` is on.
    pub peer_interface: Option<String>,
    pub peer_port: u16,
    /// Passive listening socket; see [`BgpProtoConfig::effective_listen_addr`] for the default.
    pub listen_addr: Option<SocketAddr>,
    pub passive: bool,
    pub local_addr: Option<IpAddr>,
    /// TCP MD5 signatures (RFC 2385) or TCP-AO (RFC 5925).
    pub tcp_auth: TcpAuth,
    pub hold_time: u16,
    pub preference: u16,
    pub next_hop_self: NextHopScope,
    /// Keep original NEXT_HOP on export.
    pub next_hop_keep: NextHopScope,
    /// Route Server client mode (implies `next_hop_keep`, no own AS prepend).
    pub rs_client: bool,
    /// Enforce first AS in eBGP AS_PATH matches peer AS (default false — BGP-1).
    pub enforce_first_as: bool,
    pub igp_table: Option<String>,
    pub rr_client: bool,
    pub rr_cluster_id: Option<Ipv4Addr>,
    pub graceful_restart: GracefulRestart,
    pub gr_time: u16,
    /// RFC 9494: keep the routes of a lost neighbor as a last resort (needs `graceful_restart`).
    pub long_lived_gr: GracefulRestart,
    pub long_lived_gr_time: u32,
    pub bfd: Option<BfdTimers>,
    pub rpki_reload: bool,
    /// RFC 8538: handle NOTIFICATION messages like a restart (needs `graceful_restart`).
    pub graceful_notification: bool,
    /// RFC 7999: discard traffic to prefixes that the neighbor tags with BLACKHOLE.
    pub honor_blackhole: bool,
    /// RFC 8097: tell iBGP neighbors the origin validation state of routes.
    pub send_validation_state: bool,
    pub orf: OrfConfig,
    pub secondary_orf: OrfConfig,
    /// Route flap damping (RFC 2439).
    pub damping: Option<DampingConfig>,
    pub keep_filtered: bool,
    pub add_path_rx: bool,
    pub add_path_tx: bool,
    pub multihop: Option<u8>,
    pub ttl_security: bool,
    pub extended_next_hop: bool,
    /// RFC 8654: messages of up to 65535 bytes.
    pub extended_messages: bool,
    /// RFC 9552
    pub link_state: bool,
    pub flow_spec: FlowSpecMode,
    pub overlays: Vec<OverlayFamily>,
    /// RFC 5065: the AS that the confederation of `local_as` shows to others.
    pub confederation: Option<u32>,
    /// Whether the neighbor is in the same confederation.
    pub confederation_member: bool,
    /// RFC 7311; `None` for on within the network only.
    pub aigp: Option<AigpMode>,
    /// RFC 5004: keep the older one of two external routes that only differ in the router ID.
    pub prefer_older: bool,
    pub local_role: Option<BgpRole>,
    /// Maximum allowed occurrences of `local_as` in received eBGP `AS_PATH` (`allow local as`).
    pub allow_local_as: u8,
    /// RFC 9774: accept and send paths with AS_SETs.
    pub allow_as_sets: bool,
    /// RFC 7705: what `local_as` was before, for neighbors that still expect it.
    pub previous_as: Option<u32>,
    /// RFC 8205
    pub bgpsec: Option<BgpsecConfig>,
    /// For BMP
    pub labels: Vec<String>,
    /// RFC 9687, in seconds; zero for none.
    pub send_hold_time: Option<u16>,
    /// RFC 8326 Graceful Shutdown: tag exported routes with `(65535, 0)`.
    pub graceful_shutdown: bool,
    /// Opt-in automatic `LOCAL_PREF = 0` on ingress when `(65535, 0)` is received (default false — BGP-18).
    pub graceful_shutdown_auto_lp: bool,
    /// Optional CIDR range for dynamic passive BGP peering (`neighbor range <prefix>`).
    pub peer_range: Option<String>,
    /// RFC 8277: exchange routes with MPLS labels instead of plain ones.
    pub labeled: bool,
    pub secondary_labeled: bool,
    /// RFC 8669: labels from a global block for the labeled routes, for neighbors in the same
    /// segment routing domain
    pub segment_routing: Option<SegmentRouting>,
    /// RFC 4364 10 b: become the next hop of the routes into VPNs that are passed on.
    pub vpn_next_hop_self: bool,
    /// RFC 9252: use the SRv6 segments of routes, and pass them on.
    pub srv6: bool,
    /// The segment for the packets of the routes that this router announces as its own
    pub srv6_sid: Option<Sid>,
    pub secondary_srv6_sid: Option<Sid>,
    /// The table for the other address family, if the session has routes for both
    pub secondary_table: Option<String>,
    /// If not: the main table of the other address family. Next hops can belong to that.
    pub other_table: Option<String>,
    pub secondary_local_addr: Option<IpAddr>,
    pub secondary_igp_table: Option<String>,
    pub secondary_preference: Option<u16>,
    pub secondary_next_hop_self: Option<NextHopScope>,
    pub secondary_next_hop_keep: Option<NextHopScope>,
    pub secondary_add_path_rx: Option<bool>,
    pub secondary_add_path_tx: Option<bool>,
    pub secondary_keep_filtered: Option<bool>,
    pub secondary_import_limit: Option<ChannelLimit>,
    pub secondary_receive_limit: Option<ChannelLimit>,
    pub secondary_export_limit: Option<ChannelLimit>,
    pub secondary_import_filter: Option<String>,
    pub secondary_export_filter: Option<String>,
    pub import_limit: Option<ChannelLimit>,
    pub receive_limit: Option<ChannelLimit>,
    pub export_limit: Option<ChannelLimit>,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

impl BgpProtoConfig {
    /// Address to accept inbound sessions on. Defaults to the wildcard address of the
    /// peer's family on port 179, so two speakers with plain configs can reach each other.
    pub fn effective_listen_addr(&self) -> SocketAddr {
        self.listen_addr.unwrap_or_else(|| {
            let ip = match self.peer_addr {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            SocketAddr::new(ip, 179)
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OspfAreaKind {
    #[default]
    Normal,
    Stub,
    /// RFC 3101
    Nssa,
}

/// Networks that a border router announces to other areas as one.
#[derive(Debug, Clone)]
pub struct OspfRangeConfig {
    pub prefix: NetAddr,
    pub cost: Option<u32>,
    pub hide: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OspfNetworkType {
    Broadcast,
    PointToPoint,
    NonBroadcast,
    PointToMultipoint,
}

impl OspfNetworkType {
    pub const ALL: [(&str, Self); 4] = [
        ("broadcast", Self::Broadcast),
        ("ptp", Self::PointToPoint),
        ("nbma", Self::NonBroadcast),
        ("ptmp", Self::PointToMultipoint),
    ];
}

#[derive(Debug, Clone)]
pub struct OspfInterfaceConfig {
    /// May end in `*`.
    pub name: String,
    /// `None`: depends on the interface.
    pub network_type: Option<OspfNetworkType>,
    /// The neighbors that multicast does not reach
    pub neighbors: Vec<IpAddr>,
    /// Another area for a link that already has one (RFC 5185)
    pub multi_area: bool,
    pub cost: u16,
    pub hello_interval_secs: u16,
    pub dead_interval_secs: u32,
    pub priority: u8,
    pub passive: bool,
    pub bfd: Option<BfdTimers>,
    /// RFC 9355
    pub bfd_strict: bool,
    /// RFC 8379
    pub graceful_shutdown: bool,
    /// Avoids the link until LDP has its labels (RFC 5443).
    pub ldp_sync: bool,
    pub auth: OspfAuth,
    /// Only in version 3
    pub instance: u8,
    pub te: LinkTe,
}

impl OspfInterfaceConfig {
    pub fn new(name: String) -> Self {
        Self {
            name,
            network_type: None,
            neighbors: Vec::new(),
            multi_area: false,
            cost: 10,
            hello_interval_secs: 10,
            dead_interval_secs: 40,
            priority: 1,
            passive: false,
            bfd: None,
            bfd_strict: false,
            graceful_shutdown: false,
            ldp_sync: false,
            auth: OspfAuth::None,
            instance: 0,
            te: LinkTe::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OspfAreaConfig {
    pub id: Ipv4Addr,
    pub kind: OspfAreaKind,
    /// Whether a border router tells a stub area or an NSSA about the networks of other areas.
    pub summary: bool,
    /// Metric of the default route that a border router announces into a stub area or an NSSA
    pub default_cost: Option<u32>,
    pub always_translate: bool,
    pub ranges: Vec<OspfRangeConfig>,
    /// Further networks to announce, with their costs
    pub networks: Vec<(NetAddr, u16)>,
    /// RFC 9513: prefixes for the addresses of the segments in the `srv6` block
    /// with their algorithms
    pub locators: Vec<(Ipv6Net, u8)>,
    pub interfaces: Vec<OspfInterfaceConfig>,
    /// The router IDs at the other ends; of their options, only some matter.
    pub virtual_links: Vec<(Ipv4Addr, OspfInterfaceConfig)>,
}

/// The labels for prefixes if nothing else is set
pub(crate) const SR_LABELS: (u32, u32) = (16_000, 23_999);

#[derive(Debug, Clone)]
pub struct OspfProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub vrf: Vrf,
    /// 2 (RFC 2328) or 3 (RFC 5340)
    pub version: u8,
    /// Version 3 can be for IPv4 too (RFC 5838).
    pub family: AddrFamily,
    /// RFC 6987
    pub stub_router: bool,
    /// Has a backup path ready for every route (RFC 5286, RFC 7490, RFC 9855).
    pub fast_reroute: bool,
    /// RFC 8665, RFC 8666
    pub segment_routing: Option<SegmentRouting>,
    /// RFC 9350: those that this router takes part in, and what it says about them
    pub algorithms: Algorithms,
    /// RFC 3630, RFC 5329: an address of this router that is always there
    pub traffic_engineering: Option<IpAddr>,
    /// RFC 8405
    pub spf_delay: SpfDelay,
    /// The instance ID of the network for BGP-LS
    pub link_state: Option<u64>,
    pub areas: Vec<OspfAreaConfig>,
    pub preference: u16,
    pub import_filter: Option<String>,
    /// Which routes to announce as external ones
    pub export_filter: Option<String>,
}

impl OspfProtoConfig {
    /// The first of those for the family
    pub fn default_instance(&self) -> u8 {
        match (self.version, self.family) {
            (3, AddrFamily::Ipv4) => 64,
            _ => 0,
        }
    }

    pub(crate) fn use_default_instance(&mut self) {
        let instance = self.default_instance();
        for area in &mut self.areas {
            let links = area.virtual_links.iter_mut().map(|(_, i)| i);
            for i in area.interfaces.iter_mut().chain(links) {
                if i.instance == 0 {
                    i.instance = instance;
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct BfdNeighborEntryConfig {
    pub peer_addr: SocketAddr,
    pub timers: BfdTimers,
    /// `None` uses that of the protocol.
    pub auth: Option<BfdAuth>,
    /// Demand mode, and how often to check the path in it (seconds).
    pub demand_secs: Option<u32>,
    /// The neighbor has no BFD, but sends packets back (RFC 9747).
    pub echo: bool,
    pub interface: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BfdProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub vrf: Vrf,
    pub bind_addr: SocketAddr,
    pub neighbors: Vec<BfdNeighborEntryConfig>,
    pub auth: Option<BfdAuth>,
    /// Demand mode, and how often to check the path in it (seconds).
    pub demand_secs: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct StaticRoaEntryConfig {
    pub prefix: String,
    pub max_len: u8,
    pub asn: u32,
}

impl StaticRoaEntryConfig {
    pub fn to_record(&self) -> Result<RoaRecord, ConfigError> {
        let prefix = NetAddr::from_str(&self.prefix).map_err(|e| {
            ConfigError::Validation(format!("invalid ROA prefix '{}': {e}", self.prefix))
        })?;
        let rec = RoaRecord {
            prefix,
            max_len: self.max_len,
            asn: self.asn,
        };
        if !rec.has_valid_bounds() {
            return Err(ConfigError::Validation(format!(
                "invalid ROA max length {} for prefix {}",
                self.max_len, self.prefix
            )));
        }
        Ok(rec)
    }
}

/// How often to do something, unless the server of an `rpki` block asks for something else
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpkiInterval {
    pub secs: u64,
    /// Whatever the server asks for
    pub keep: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpkiSshConfig {
    pub user: String,
    pub private_key: String,
    pub known_hosts: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RpkiProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    /// The name or the address of the server, and its port
    pub server: Option<(String, u16)>,
    pub ssh: Option<RpkiSshConfig>,
    pub refresh: RpkiInterval,
    pub retry: RpkiInterval,
    pub expire: RpkiInterval,
    pub min_version: u8,
    pub max_version: u8,
    pub ignore_max_length: bool,
    /// Names by which filters can refer to just these ROAs
    pub roa_tables: Vec<String>,
    pub static_roas: Vec<StaticRoaEntryConfig>,
    /// ASes with their providers
    pub static_aspas: Vec<(u32, Vec<u32>)>,
    /// The keys that routers sign with: the AS and the file with the public key
    pub router_keys: Vec<(u32, String)>,
}

/// The newest version of the RTR protocol that Iris speaks
pub const RTR_VERSION: u8 = 2;

/// Whether the text of a filter checks ROAs or ASPAs, itself or in a function it calls.
fn uses_roa(functions: &[String], script: &str) -> bool {
    let mut names = vec!["roa_check", "aspa_check"];
    // Functions are defined before they are used, so one pass finds all of them.
    for function in functions {
        if names.iter().any(|n| function.contains(n)) {
            let signature = function.trim_start_matches("function ");
            names.extend(signature.split('(').next().map(str::trim));
        }
    }
    names.iter().any(|n| script.contains(n))
}

#[derive(Debug, Clone)]
pub struct MrtProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub filename: String,
    pub period_secs: u64,
    /// Optional local ASN reported for iBGP peers in MRT PEER_INDEX_TABLE (REV-19).
    pub local_as: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct BmpProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub collector: SocketAddr,
    pub sys_name: String,
    /// Optional local BGP ASN reported in RFC 7854 Peer Up Sent OPEN messages.
    pub local_as: Option<u32>,
    /// Also report the best routes of the table (RFC 9069); needs `local_as`.
    pub loc_rib: bool,
    /// Also report what neighbors send, before the import filter.
    pub adj_rib_in: bool,
    /// Also report what they get (RFC 8671).
    pub adj_rib_out: bool,
    /// Seconds between two reports of statistics
    pub statistics_interval: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct AggregateSummaryConfig {
    pub prefix: String,
    pub preference: Option<u16>,
    pub as_set: bool,
    /// Suppress contributing more-specific routes (RFC 4271 summary-only semantics).
    pub summary_only: bool,
    pub min_contributors: usize,
}

#[derive(Debug, Clone)]
pub struct AggregatorProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub preference: u16,
    /// Optional local ASN written into the RFC 4271 `AGGREGATOR` path attribute.
    pub local_as: Option<u32>,
    pub summaries: Vec<AggregateSummaryConfig>,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

/// `TCP_MD5SIG_MAXKEYLEN` of Linux.
const MAX_TCP_PASSWORD: usize = 80;
/// Default of `long-lived-stale-time` in seconds
const LONG_LIVED_STALE_TIME: u32 = 3600;

/// So that an advertisement fits into one packet.
const MAX_VRRP_ADDRESSES: usize = 64;

#[derive(Debug, Clone)]
pub struct VrrpProtoConfig {
    pub name: String,
    /// Not used: VRRP does not deal with routes.
    pub table: String,
    pub disabled: bool,
    pub interface: String,
    pub vrid: u8,
    pub addresses: Vec<IpAddr>,
    pub priority: u8,
    pub interval_ms: u32,
    pub preempt: bool,
    pub version: u8,
}

/// Rules for packets (RFC 8955)
#[derive(Debug, Clone)]
pub struct FlowspecProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub rules: Vec<(FlowRule, FlowActions)>,
    /// Apply the rules, also those from neighbors, to the packets of this router.
    pub nftables: bool,
}

#[derive(Debug, Clone)]
pub struct RadvProtoConfig {
    pub name: String,
    /// Not used, as with VRRP
    pub table: String,
    pub disabled: bool,
    pub interfaces: Vec<AdvertisementConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdpInterfaceConfig {
    /// Its name, or the start of it and `*`
    pub name: String,
    pub hello_interval: u16,
    pub hold_time: u16,
}

#[derive(Debug, Clone)]
pub struct LdpChannelConfig {
    pub table: String,
    pub transport_address: Option<IpAddr>,
    /// Which routes get labels; all of them if not set
    pub export_filter: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LdpProtoConfig {
    pub name: String,
    pub disabled: bool,
    /// One for each address family, and at least one
    pub channels: Vec<LdpChannelConfig>,
    pub interfaces: Vec<LdpInterfaceConfig>,
    pub keepalive_time: u16,
    /// Sessions over IPv4 even with neighbors that also have IPv6
    pub prefer_ipv4: bool,
    /// Also talks to routers further away that ask for it, for their backup paths
    pub targeted: bool,
    /// By router ID
    pub passwords: BTreeMap<Ipv4Addr, String>,
}

#[derive(Debug, Clone)]
pub struct BabelPeerEntryConfig {
    pub endpoint: SocketAddr,
    pub gateway: IpAddr,
    pub interface: Option<String>,
    pub rxcost: u16,
    pub delay_cost: Option<DelayCost>,
}

#[derive(Debug, Clone)]
pub struct BabelInterfaceEntryConfig {
    /// A name, in which `*` stands for anything
    pub pattern: String,
    pub rxcost: u16,
    pub delay_cost: Option<DelayCost>,
}

#[derive(Debug, Clone)]
pub struct BabelChannelConfig {
    pub table: String,
    pub preference: u16,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BabelProtoConfig {
    pub name: String,
    pub disabled: bool,
    pub vrf: Vrf,
    pub bind_addr: SocketAddr,
    pub hello_interval_secs: u16,
    pub update_interval_secs: u16,
    pub channel: BabelChannelConfig,
    /// For the other address family
    pub second: Option<BabelChannelConfig>,
    pub peers: Vec<BabelPeerEntryConfig>,
    /// Where to look for neighbors
    pub interfaces: Vec<BabelInterfaceEntryConfig>,
    pub auth: BabelAuth,
}

#[derive(Debug, Clone)]
pub struct KernelProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub vrf: Vrf,
    pub kernel_table: u32,
    pub preference: u16,
    /// Fixed Linux route metric (`RTA_PRIORITY`), defaulting to 32 (P0-1 / KRT-6).
    pub metric: u32,
    /// Periodic kernel table scan interval in seconds (`scan time`).
    pub scan_time_secs: u64,
    pub learn: bool,
    /// Keep Iris routes in the Linux kernel when shutting down.
    pub persist: bool,
    /// Optional ECMP multipath merge limit (e.g. `ecmp_limit = 8` enables `RA_MERGED`).
    pub ecmp_limit: Option<usize>,
    /// Source address for this host's own traffic along the routes (`RTA_PREFSRC`).
    pub preferred_source: Option<IpAddr>,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

fn validate_ospf_areas(ospf: &OspfProtoConfig, family: AddrFamily) -> Result<(), ConfigError> {
    let err = |msg: String| {
        Err(ConfigError::Validation(format!(
            "ospf '{}': {msg}",
            ospf.name
        )))
    };
    if ospf.areas.is_empty() {
        return err("needs an `area`".into());
    }
    if ospf.version == 3 && family == AddrFamily::Ipv4 {
        if ospf.areas.iter().any(|a| !a.virtual_links.is_empty()) {
            return err("a `virtual-link` cannot carry IPv4 in version 3".into());
        }
        if ospf.areas.iter().any(|a| !a.locators.is_empty()) {
            return err("a `locator` needs an `ipv6` block".into());
        }
    }
    let has_link = |name: &str, other: Ipv4Addr| {
        let areas = ospf.areas.iter().filter(|a| a.id != other);
        let mut interfaces = areas.flat_map(|a| &a.interfaces);
        interfaces.any(|i| i.name == name && !i.multi_area)
    };
    let mut areas = BTreeSet::new();
    let mut names = BTreeSet::new();
    for area in &ospf.areas {
        let id = area.id;
        if !areas.insert(id) {
            return err(format!("area {id} is there twice"));
        }
        if id.is_unspecified() && area.kind != OspfAreaKind::Normal {
            return err("area 0 can be neither a `stub-area` nor an `nssa`".into());
        }
        let networks = area.networks.iter().map(|(net, _)| net);
        let mut prefixes = networks.chain(area.ranges.iter().map(|r| &r.prefix));
        if let Some(prefix) = prefixes.find(|p| p.family() != family) {
            return err(format!("area {id}: {prefix} is not an {family} prefix"));
        }
        if area.interfaces.is_empty() {
            return err(format!("area {id} needs an `interface`"));
        }
        if !area.virtual_links.is_empty()
            && (id.is_unspecified() || area.kind != OspfAreaKind::Normal)
        {
            return err(format!(
                "area {id}: a `virtual-link` only works through an ordinary area other than 0"
            ));
        }
        let links = area.virtual_links.iter().map(|(_, i)| i);
        for i in area.interfaces.iter().chain(links) {
            let name = &i.name;
            if !names.insert((name, i.multi_area.then_some(id))) {
                return err(format!("interface {name} is there twice"));
            }
            if i.multi_area && !has_link(name, id) {
                return err(format!(
                    "interface {name} is `multi-area` in area {id}, so another area needs it too"
                ));
            }
            // Version 3 only knows link-local ones.
            let fits = |ip: &IpAddr| ip.is_ipv4() == (ospf.version == 2);
            if let Some(ip) = i.neighbors.iter().find(|ip| !fits(ip)) {
                return err(format!("interface {name}: {ip} is of the wrong family"));
            }
            let has_instance = matches!(i.instance, 64..=95);
            if ospf.version == 3 && ospf.family == AddrFamily::Ipv4 && !has_instance {
                return err(format!("interface {name}: `instance` is 64-95 for IPv4"));
            }
            if i.dead_interval_secs <= u32::from(i.hello_interval_secs) {
                return err(format!(
                    "interface {name}: dead-interval ({}) must exceed hello-interval ({})",
                    i.dead_interval_secs, i.hello_interval_secs
                ));
            }
            if ospf.version == 3 && i.dead_interval_secs > u16::MAX.into() {
                return err(format!("interface {name}: dead-interval is at most 65535"));
            }
        }
    }
    Ok(())
}

impl IrisConfig {
    /// Loads the native `iris.conf` format, resolving `include` relative to the file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        native::parse(&std::fs::read_to_string(path)?, path)
    }

    /// The same for text that is not in the file, or not yet.
    pub fn from_text_for(path: impl AsRef<Path>, text: &str) -> Result<Self, ConfigError> {
        native::parse(text, path.as_ref())
    }

    /// The configuration in the native format, without comments
    pub fn to_text(&self) -> String {
        emit::emit(self)
    }

    /// Parses native configuration text; `include` is relative to the working directory.
    pub fn from_text(text: &str) -> Result<Self, ConfigError> {
        native::parse(text, Path::new("<config>"))
    }

    /// The main table of an address family, if there is any table for it. It is the first one, and
    /// leads to other routers.
    pub fn main_table(&self, family: AddrFamily) -> Option<&str> {
        main_table(&self.tables, family)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut table_families = BTreeMap::new();
        for t in &self.tables {
            if table_families.insert(t.name.as_str(), t.family).is_some() {
                return Err(ConfigError::Validation(format!(
                    "duplicate routing table '{}'",
                    t.name
                )));
            }
        }

        let rpki = self.protocols.iter().filter_map(|p| match p {
            ProtocolConfig::Rpki(c) => Some(&c.roa_tables),
            _ => None,
        });
        let roa_tables: HashSet<&str> = rpki.flatten().map(String::as_str).collect();
        for (fname, fcfg) in &self.filters {
            let filter = self.compile_filter(fname, fcfg, None)?;
            let mut named = filter.roa_tables().iter();
            if let Some(table) = named.find(|t| !roa_tables.contains(t.as_str())) {
                return Err(ConfigError::Validation(format!(
                    "filter '{fname}': no `rpki` block has `roa-table {table};` for `roa_check({table}, ...)`"
                )));
            }
        }

        let mut proto_names = HashSet::new();
        let mut kernel_tables_used: HashSet<(AddrFamily, u32)> = HashSet::new();
        for p in &self.protocols {
            self.validate_protocol(
                p,
                &table_families,
                &mut proto_names,
                &mut kernel_tables_used,
            )
            .map_err(|e| ConfigError::Protocol {
                name: p.name().to_string(),
                msg: e.to_string(),
            })?;
        }
        Ok(())
    }

    fn validate_protocol<'a>(
        &'a self,
        p: &'a ProtocolConfig,
        table_families: &BTreeMap<&str, AddrFamily>,
        proto_names: &mut HashSet<&'a str>,
        kernel_tables_used: &mut HashSet<(AddrFamily, u32)>,
    ) -> Result<(), ConfigError> {
        if !proto_names.insert(p.name()) {
            return Err(ConfigError::Validation(format!(
                "duplicate protocol '{}'",
                p.name()
            )));
        }
        for fname in p.referenced_filters() {
            if !self.filters.contains_key(&fname) {
                return Err(ConfigError::Validation(format!(
                    "protocol '{}' references unknown filter '{fname}'",
                    p.name()
                )));
            }
        }
        let table_fam = match (p.table(), table_families.get(p.table())) {
            (_, Some(family)) => *family,
            // Only for protocols without tables, which do not look at it
            (NO_TABLE_NAME, None) => AddrFamily::Ipv4,
            (name, None) => {
                return Err(ConfigError::Validation(format!(
                    "protocol '{}' references unknown table '{name}'",
                    p.name()
                )));
            }
        };
        match p {
            ProtocolConfig::Static(s) => {
                for r in &s.routes {
                    let (pfx, _) = r.to_prefix_and_dest()?;
                    if pfx.family() != table_fam {
                        return Err(ConfigError::Validation(format!(
                            "static '{}' route '{}' family ({}) mismatches table '{}' ({})",
                            s.name,
                            pfx,
                            pfx.family(),
                            s.table,
                            table_fam
                        )));
                    }
                }
            }
            ProtocolConfig::Pipe(pipe) => {
                if pipe.table == pipe.peer_table {
                    return Err(ConfigError::Validation(format!(
                        "pipe '{}' cannot connect table '{}' to itself",
                        pipe.name, pipe.table
                    )));
                }
                let Some(&peer_fam) = table_families.get(pipe.peer_table.as_str()) else {
                    return Err(ConfigError::Validation(format!(
                        "pipe '{}' references unknown table '{}'",
                        pipe.name, pipe.peer_table
                    )));
                };
                if table_fam != peer_fam {
                    return Err(ConfigError::Validation(format!(
                        "pipe '{}': the tables '{}' and '{}' have different address families",
                        pipe.name, pipe.table, pipe.peer_table
                    )));
                }
            }
            ProtocolConfig::Bgp(bgp) => {
                if bgp.local_as == 0
                    || (bgp.peer_as == 0 && bgp.peer_range.is_none() && !bgp.peer_external)
                {
                    return Err(ConfigError::Validation(format!(
                        "bgp '{}' AS numbers must be non-zero (only `neighbor range` may leave out the peer AS)",
                        bgp.name
                    )));
                }
                // P0-2: eBGP requires explicit import & export policies
                // A range without a peer AS takes peers from any AS, so it is not iBGP either.
                // Confederation members are one network, too.
                let is_ebgp = bgp.local_as != bgp.peer_as && !bgp.confederation_member;
                if is_ebgp {
                    if bgp.import_filter.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' (eBGP) needs a `receive` policy, such as `receive all;`",
                            bgp.name
                        )));
                    }
                    if bgp.export_filter.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' (eBGP) needs a `send` policy, such as `send nothing;`",
                            bgp.name
                        )));
                    }
                    if let Some(table) = &bgp.secondary_table {
                        if bgp.secondary_import_filter.is_none() {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' (eBGP) table '{}' needs a `receive` policy, such as `receive all;`",
                                bgp.name, table
                            )));
                        }
                        if bgp.secondary_export_filter.is_none() {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' (eBGP) table '{}' needs a `send` policy, such as `send nothing;`",
                                bgp.name, table
                            )));
                        }
                    }
                }
                if let Some(local) = bgp.local_addr
                    && local.is_ipv4() != bgp.peer_addr.is_ipv4()
                {
                    return Err(ConfigError::Validation(format!(
                        "bgp '{}' local address {local} and its neighbor must both be IPv4 or both be IPv6",
                        bgp.name
                    )));
                }
                if bgp.peer_interface.is_some()
                    && !matches!(bgp.peer_addr, IpAddr::V6(ip) if ip.is_unicast_link_local())
                {
                    return Err(ConfigError::Validation(format!(
                        "bgp '{}' only a link-local neighbor (fe80::/10) can name its interface",
                        bgp.name
                    )));
                }
                if let Some(ref rng) = bgp.peer_range {
                    NetAddr::from_str(rng).map_err(|e| {
                        ConfigError::Validation(format!(
                            "bgp '{}' invalid neighbor range '{rng}': {e}",
                            bgp.name
                        ))
                    })?;
                }
                if let Some(problem) = self.bgp_session_problem(bgp) {
                    return Err(ConfigError::Validation(format!(
                        "bgp '{}' {problem}",
                        bgp.name
                    )));
                }
                if bgp.graceful_notification && bgp.graceful_restart == GracefulRestart::Off {
                    return Err(ConfigError::Validation(format!(
                        "bgp '{}' `graceful-notification` needs `graceful-restart`",
                        bgp.name
                    )));
                }
                if let Some(bgpsec) = &bgp.bgpsec {
                    let problem = if bgp.confederation.is_some() {
                        Some("does not work in a confederation")
                    } else if bgp.labeled
                        && (bgp.secondary_table.is_none() || bgp.secondary_labeled)
                    {
                        Some("does not work with `labeled`")
                    } else if bgpsec.send_only && bgpsec.key.is_none() && is_ebgp {
                        Some("needs a `key` to send signed paths")
                    } else {
                        None
                    };
                    if let Some(problem) = problem {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' `bgpsec` {problem}",
                            bgp.name
                        )));
                    }
                }
                if let Some(sr) = &bgp.segment_routing {
                    if !bgp.labeled && !bgp.secondary_labeled {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' `segment-routing` is for `labeled` routes",
                            bgp.name
                        )));
                    }
                    self.validate_global_block(&bgp.name, sr)?;
                }
                if bgp.send_validation_state && bgp.local_as != bgp.peer_as {
                    return Err(ConfigError::Validation(format!(
                        "bgp '{}' `send-validation-state` only works with iBGP; other networks \
                         would ignore it",
                        bgp.name
                    )));
                }
                if let Some(damping) = &bgp.damping {
                    let max = damping.max_penalty();
                    let problem = if !is_ebgp {
                        "only works with eBGP; suppressing iBGP routes can cause routing loops"
                            .to_string()
                    } else if damping.reuse >= damping.suppress {
                        "needs `reuse` to be less than `suppress`".to_string()
                    } else if f64::from(damping.suppress) > max {
                        format!(
                            "would never suppress a route: with this `reuse`, `half-life` and \
                             `max-suppress-time`, `suppress` can be at most {}",
                            max as u32
                        )
                    } else {
                        String::new()
                    };
                    if !problem.is_empty() {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' damping {problem}",
                            bgp.name
                        )));
                    }
                }
                if bgp.hold_time == 1 || bgp.hold_time == 2 {
                    return Err(ConfigError::Validation(format!(
                        "bgp '{}' hold-time {} is invalid per RFC 4271 (must be 0 or >= 3)",
                        bgp.name, bgp.hold_time
                    )));
                }
                if bgp.multihop == Some(0) {
                    return Err(ConfigError::Validation(format!(
                        "bgp '{}' multihop TTL must be >= 1",
                        bgp.name
                    )));
                }
                if let Some(ref sec_tbl) = bgp.secondary_table {
                    let Some(&sec_fam) = table_families.get(sec_tbl.as_str()) else {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' references unknown table '{sec_tbl}'",
                            bgp.name
                        )));
                    };
                    if sec_fam == table_fam {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' tables '{sec_tbl}' and '{}' must have different address families",
                            bgp.name, bgp.table
                        )));
                    }
                    if let Some(ref sec_igp) = bgp.secondary_igp_table {
                        let Some(&igp_fam) = table_families.get(sec_igp.as_str()) else {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' references unknown igp-table '{sec_igp}'",
                                bgp.name
                            )));
                        };
                        if igp_fam != sec_fam {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' igp-table '{sec_igp}' ({igp_fam}) mismatches table '{sec_tbl}' ({sec_fam})",
                                bgp.name
                            )));
                        }
                    }
                }
                if let Some(ref igp) = bgp.igp_table {
                    let Some(&igp_fam) = table_families.get(igp.as_str()) else {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' references unknown igp-table '{igp}'",
                            bgp.name
                        )));
                    };
                    if igp_fam != table_fam {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' igp-table '{igp}' ({igp_fam}) mismatches table '{}' ({table_fam})",
                            bgp.name, bgp.table
                        )));
                    }
                }
            }
            ProtocolConfig::Ospf(ospf) => {
                if ospf.version != 2 && ospf.version != 3 {
                    return Err(ConfigError::Validation(format!(
                        "ospf '{}' unsupported version {} (expected 2 or 3)",
                        ospf.name, ospf.version
                    )));
                }
                let expected_fam = ospf.family;
                if table_fam != expected_fam {
                    return Err(ConfigError::Validation(format!(
                        "ospf '{}' (OSPFv{}) requires an {} table, got '{table_fam}'",
                        ospf.name, ospf.version, expected_fam
                    )));
                }
                validate_ospf_areas(ospf, table_fam)?;
                if let Some(sr) = &ospf.segment_routing {
                    self.validate_global_block(&ospf.name, sr)?;
                }
            }
            ProtocolConfig::Aggregator(agg) => {
                for s in &agg.summaries {
                    let pfx = NetAddr::from_str(&s.prefix).map_err(|e| {
                        ConfigError::Validation(format!(
                            "aggregator '{}' invalid summary prefix '{}': {e}",
                            agg.name, s.prefix
                        ))
                    })?;
                    if pfx.family() != table_fam {
                        return Err(ConfigError::Validation(format!(
                            "aggregator '{}' summary '{}' family ({}) mismatches table '{}' ({table_fam})",
                            agg.name,
                            pfx,
                            pfx.family(),
                            agg.table
                        )));
                    }
                }
            }
            ProtocolConfig::Rpki(rpki) => {
                for r in &rpki.static_roas {
                    r.to_record()?;
                }
            }
            ProtocolConfig::Kernel(k) => {
                if let Some(src) = k.preferred_source
                    && src.is_ipv4() != (table_fam == AddrFamily::Ipv4)
                {
                    return Err(ConfigError::Validation(format!(
                        "kernel '{}' installs {table_fam} routes, so `preferred-source` cannot be {src}",
                        k.name
                    )));
                }
                // CFG-15: Reject two kernel protocols syncing the same (family, kernel_table)
                if k.vrf.device().is_some() && k.kernel_table == 254 {
                    return Err(ConfigError::Validation(format!(
                        "kernel '{}' needs the `kernel-table` of its VRF, which `ip vrf` shows",
                        k.name
                    )));
                }
                if !kernel_tables_used.insert((table_fam, k.kernel_table)) {
                    return Err(ConfigError::Validation(format!(
                        "duplicate kernel protocol '{}' for ({table_fam}, kernel table {})",
                        k.name, k.kernel_table
                    )));
                }
            }
            ProtocolConfig::Direct(_)
            | ProtocolConfig::Bfd(_)
            | ProtocolConfig::Mrt(_)
            | ProtocolConfig::Bmp(_)
            | ProtocolConfig::Babel(_) => {}
            ProtocolConfig::More(m) => {
                if let more::MoreKind::Isis(isis) = &m.kind {
                    if let Some(sr) = &isis.segment_routing {
                        self.validate_global_block(&m.name, sr)?;
                    }
                    let has_v6 = m.channels.iter().any(|c| c.family == AddrFamily::Ipv6);
                    if !isis.locators.is_empty() && !has_v6 {
                        return Err(ConfigError::Protocol {
                            name: m.name.clone(),
                            msg: "a `locator` needs an `ipv6` block".into(),
                        });
                    }
                }
            }
            ProtocolConfig::Vrrp(v) => self.validate_vrrp(v)?,
            ProtocolConfig::Radv(r) => self.validate_radv(r)?,
            ProtocolConfig::Flowspec(_) => {
                let applies =
                    |p: &&ProtocolConfig| matches!(p, ProtocolConfig::Flowspec(f) if f.nftables);
                if self.protocols.iter().filter(applies).count() > 1 {
                    return Err(ConfigError::Validation(
                        "only one `flowspec` block can have `nftables`: it is for all rules".into(),
                    ));
                }
            }
            // There is only one port, and neighbors know this router by its ID.
            ProtocolConfig::Ldp(ldp) => {
                let others = self
                    .protocols
                    .iter()
                    .filter(|p| matches!(p, ProtocolConfig::Ldp(_)));
                if others.count() > 1 {
                    return Err(ConfigError::Protocol {
                        name: ldp.name.clone(),
                        msg: "there can only be one `ldp`; it can have both `ipv4` and `ipv6`"
                            .into(),
                    });
                }
            }
        }

        Ok(())
    }

    fn bgp_session_problem(&self, bgp: &BgpProtoConfig) -> Option<String> {
        // The kernel finds the password by the address alone.
        let namesake = self.protocols.iter().find_map(|p| match p {
            ProtocolConfig::Bgp(o)
                if o.name != bgp.name
                    && o.vrf.device() == bgp.vrf.device()
                    && (o.peer_addr, o.effective_listen_addr(), &o.peer_range)
                        == (bgp.peer_addr, bgp.effective_listen_addr(), &bgp.peer_range)
                    && o.tcp_auth != bgp.tcp_auth =>
            {
                Some(&o.name)
            }
            _ => None,
        });
        let mut passwords = match &bgp.tcp_auth {
            TcpAuth::None => Vec::new(),
            TcpAuth::Md5(password) => vec![password],
            TcpAuth::Ao(keys) => keys.iter().map(|k| &k.key).collect(),
        }
        .into_iter();
        let same_id = match &bgp.tcp_auth {
            TcpAuth::Ao(keys) => keys.iter().enumerate().any(|(i, k)| {
                keys[..i]
                    .iter()
                    .any(|o| o.send_id == k.send_id || o.receive_id == k.receive_id)
            }),
            _ => false,
        };
        if passwords.any(|p| p.is_empty() || p.len() > MAX_TCP_PASSWORD) {
            Some(format!(
                "a password must have 1 to {MAX_TCP_PASSWORD} bytes"
            ))
        } else if same_id {
            Some("every `tcp-ao` key needs an ID of its own".to_string())
        } else if let Some(other) = namesake {
            Some(format!(
                "has the same neighbor address as '{other}', so it needs the same `password` or `tcp-ao` keys"
            ))
        } else if bgp.confederation_member && bgp.confederation.is_none() {
            Some("`confederation-member` needs `confederation <asn>`".to_string())
        } else if bgp.confederation_member && bgp.local_role.is_some() {
            Some("`role` is for neighbors outside of the confederation".to_string())
        } else if bgp.long_lived_gr != GracefulRestart::Off
            && bgp.graceful_restart == GracefulRestart::Off
        {
            Some("`long-lived-graceful-restart` needs `graceful-restart`".to_string())
        } else {
            None
        }
    }

    fn validate_vrrp(&self, v: &VrrpProtoConfig) -> Result<(), ConfigError> {
        let is_ipv6 = |v: &VrrpProtoConfig| v.addresses.first().is_some_and(IpAddr::is_ipv6);
        let twin = self.protocols.iter().find_map(|p| match p {
            ProtocolConfig::Vrrp(o)
                if o.name != v.name
                    && (&o.interface, o.vrid) == (&v.interface, v.vrid)
                    && is_ipv6(o) == is_ipv6(v) =>
            {
                Some(&o.name)
            }
            _ => None,
        });
        let problem = if v.addresses.is_empty() || v.addresses.len() > MAX_VRRP_ADDRESSES {
            format!("needs 1 to {MAX_VRRP_ADDRESSES} addresses")
        } else if v.addresses.iter().any(|a| a.is_ipv6() != is_ipv6(v)) {
            "has both IPv4 and IPv6 addresses; use a `vrrp` block for each family".to_string()
        } else if v.version == 2 && is_ipv6(v) {
            "`version 2` only works with IPv4".to_string()
        } else if v.version == 2 && (!v.interval_ms.is_multiple_of(1000) || v.interval_ms > 255_000)
        {
            "with `version 2`, `interval` must be 1s to 255s in whole seconds".to_string()
        } else if v.version != 2 && (!v.interval_ms.is_multiple_of(10) || v.interval_ms > 40_950) {
            "`interval` must be a multiple of 10ms and at most 40950ms".to_string()
        } else if let Some(twin) = twin {
            format!("has the same interface, vrid and family as '{twin}'")
        } else {
            return Ok(());
        };
        Err(ConfigError::Validation(format!(
            "vrrp '{}' {problem}",
            v.name
        )))
    }

    fn validate_radv(&self, r: &RadvProtoConfig) -> Result<(), ConfigError> {
        for i in &r.interfaces {
            let is_on = |v: &VrrpProtoConfig, vrid| {
                v.vrid == vrid
                    && v.addresses.iter().any(IpAddr::is_ipv6)
                    && interface_matches(&i.interface, &v.interface)
            };
            let long_enough = |lifetime: u16| lifetime == 0 || lifetime >= i.max_interval;
            let problem = if !(4..=1800).contains(&i.max_interval) {
                "`max-interval` must be from 4s to 1800s".to_string()
            } else if i.min_interval < 3 || i.min_interval > (i.max_interval * 3 / 4).max(3) {
                "`min-interval` must be at least 3s and at most three quarters of `max-interval`"
                    .to_string()
            } else if i.lifetime > 9000 || !long_enough(i.lifetime) {
                "`lifetime` must be 0 or from `max-interval` to 9000s".to_string()
            } else if i.preferred > i.valid || i.prefixes.iter().any(|p| p.preferred > p.valid) {
                "`preferred-lifetime` must not be longer than `valid-lifetime`".to_string()
            } else if i.mtu.is_some_and(|mtu| mtu < 1280) {
                "`mtu` must be at least 1280 with IPv6".to_string()
            } else if let Some(vrid) = i.vrrp
                && !self
                    .protocols
                    .iter()
                    .any(|p| matches!(p, ProtocolConfig::Vrrp(v) if is_on(v, vrid)))
            {
                format!("there is no `vrrp` block for IPv6 with vrid {vrid} on this interface")
            } else {
                continue;
            };
            return Err(ConfigError::Validation(format!(
                "radv '{}' interface {}: {problem}",
                r.name, i.interface
            )));
        }
        Ok(())
    }

    /// Whether any filter of the protocol depends on the ROAs.
    pub fn checks_roas(&self, proto: &ProtocolConfig) -> bool {
        let filters = proto.referenced_filters();
        let mut scripts = filters.iter().filter_map(|name| self.filters.get(name));
        scripts.any(|f| uses_roa(&self.functions, &f.script))
    }

    /// Prepends global `function ... { ... }` definitions ahead of a filter DSL script.
    fn compose_dsl_script(&self, script: &str) -> String {
        if self.functions.is_empty() {
            return script.to_string();
        }
        let mut full = String::new();
        for f in &self.functions {
            full.push_str(f);
            full.push('\n');
        }
        full.push_str(script);
        full
    }

    /// Computes a deterministic canonical fingerprint for a protocol including its referenced filters.
    pub fn protocol_fingerprint(&self, proto: &ProtocolConfig) -> String {
        let mut s = format!("{proto:?}{}", self.main_table_mark(proto));
        if !self.functions.is_empty() && !proto.referenced_filters().is_empty() {
            for f in &self.functions {
                s.push_str("\n#fn:\n");
                s.push_str(f);
            }
        }
        for fname in proto.referenced_filters() {
            if let Some(fcfg) = self.filters.get(&fname) {
                s.push_str("\n#filter:");
                s.push_str(&fname);
                s.push('\n');
                s.push_str(&fcfg.script);
            }
        }
        s
    }

    /// Computes a canonical fingerprint for a protocol EXCLUDING its filter definitions/names and
    /// options such as `damping`, allowing `irisd` to detect changes to only these and apply them hitlessly
    /// without restarting active sessions (e.g. BGP TCP connections).
    pub fn protocol_core_fingerprint(&self, proto: &ProtocolConfig) -> String {
        // LDP cannot replace its filters while it runs.
        if matches!(proto, ProtocolConfig::Ldp(_)) {
            return self.protocol_fingerprint(proto);
        }
        let mut stripped = proto.clone();
        // Whether OSPF exports at all decides if it is an ASBR, and changing that needs a restart.
        let is_asbr = matches!(proto, ProtocolConfig::Ospf(o) if o.export_filter.is_some());
        for filter in stripped.filter_refs_mut() {
            *filter = None;
        }
        if let ProtocolConfig::Bgp(b) = &mut stripped {
            b.damping = None;
        }
        if let ProtocolConfig::Ospf(o) = &mut stripped {
            o.stub_router = false;
            o.spf_delay = SpfDelay::default();
            for i in o.areas.iter_mut().flat_map(|a| &mut a.interfaces) {
                i.cost = 0;
                i.graceful_shutdown = false;
            }
        }
        let mark = self.main_table_mark(proto);
        format!("{stripped:?} asbr={is_asbr}{mark}")
    }

    /// Tells main tables from others for BMP, which reports them as something else.
    fn main_table_mark(&self, proto: &ProtocolConfig) -> &'static str {
        let is_main = |name| {
            self.tables
                .iter()
                .any(|t| t.name == name && self.main_table(t.family) == Some(name))
        };
        match proto {
            ProtocolConfig::Bmp(c) if is_main(c.table.as_str()) => " main",
            _ => "",
        }
    }

    /// Checks that nothing else uses the labels of a global block.
    fn validate_global_block(&self, name: &str, sr: &SegmentRouting) -> Result<(), ConfigError> {
        let (first, last) = (*sr.global_block.start(), *sr.global_block.end());
        let error = |msg| {
            Err(ConfigError::Protocol {
                name: name.to_string(),
                msg,
            })
        };
        let overlaps = |(a, b): (u32, u32)| a <= last && first <= b;
        let is_bgp = self
            .protocols
            .iter()
            .any(|p| p.name() == name && matches!(p, ProtocolConfig::Bgp(_)));
        let mpls = self.mpls.as_ref();
        let (a, b) = mpls.map_or(DEFAULT_LABELS, |m| m.labels);
        if overlaps((a, b)) {
            return error(format!(
                "`global-block {first}-{last}` overlaps with the labels that Iris assigns \
                 itself, {a}-{b}; that range is set with `mpls {{ labels ...; }}`"
            ));
        }
        let mut routes = mpls.iter().flat_map(|m| &m.routes);
        if let Some(route) = routes.find(|r| overlaps((r.label, r.label))) {
            let label = route.label;
            return error(format!(
                "`mpls` has a route for label {label} of the global block"
            ));
        }
        for p in &self.protocols {
            let other = match p {
                ProtocolConfig::Ospf(o) => &o.segment_routing,
                // Labeled routes have the same labels in all sessions.
                ProtocolConfig::Bgp(b) if !is_bgp => &b.segment_routing,
                ProtocolConfig::More(m) => match &m.kind {
                    more::MoreKind::Isis(i) => &i.segment_routing,
                    _ => continue,
                },
                _ => continue,
            };
            if p.name() != name
                && let Some(sr) = other
                && overlaps((*sr.global_block.start(), *sr.global_block.end()))
            {
                return error(format!(
                    "its global block overlaps with that of `{}`",
                    p.name()
                ));
            }
        }
        Ok(())
    }

    /// Compiles a named filter with an explicit fallback when `name` is `None`.
    pub fn build_filter_with_default(
        &self,
        name: Option<&str>,
        roa_table: Option<RoaTable>,
        default_accept: bool,
    ) -> Result<Arc<dyn RouteFilter>, ConfigError> {
        let Some(fname) = name else {
            return Ok(if default_accept {
                Arc::new(AcceptAllFilter)
            } else {
                Arc::new(RejectAllFilter)
            });
        };
        let cfg = self
            .filters
            .get(fname)
            .ok_or_else(|| ConfigError::Validation(format!("unknown filter '{fname}'")))?;

        Ok(self.compile_filter(fname, cfg, roa_table)?.into_arc())
    }

    fn compile_filter(
        &self,
        name: &str,
        cfg: &FilterConfig,
        roa_table: Option<RoaTable>,
    ) -> Result<DslFilter, ConfigError> {
        let script = self.compose_dsl_script(&cfg.script);
        DslFilter::compile(name, &script, FilterAction::Reject, roa_table)
            .map_err(|e| ConfigError::Validation(format!("filter '{name}': {e}")))
    }

    /// Compiles an import filter (defaults to `AcceptAllFilter` when unspecified).
    pub fn build_filter(
        &self,
        name: Option<&str>,
        roa_table: Option<RoaTable>,
    ) -> Result<Arc<dyn RouteFilter>, ConfigError> {
        self.build_filter_with_default(name, roa_table, true)
    }

    /// Compiles an export filter (defaults to `RejectAllFilter` when unspecified — P0-2).
    pub fn build_export_filter(
        &self,
        name: Option<&str>,
        roa_table: Option<RoaTable>,
    ) -> Result<Arc<dyn RouteFilter>, ConfigError> {
        self.build_filter_with_default(name, roa_table, false)
    }
}

#[cfg(test)]
mod tests;
