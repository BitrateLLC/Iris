//! Configuration loader, schema, validation, and protocol fingerprinting (analogous to BIRD's `conf/`).

mod bird_conf;
mod convert;
mod emit;
mod include;
mod native;
mod syntax;

pub use convert::{Conversion, Note, convert_bird_file};

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use ipnet::{Ipv4Net, Ipv6Net};
use iris_filter::{AcceptAllFilter, DslFilter, FilterAction, RejectAllFilter, RouteFilter};
use iris_rib::ChannelLimit;
use iris_types::{
    AddrFamily, BgpRole, DampingConfig, GracefulRestart, NetAddr, Nexthop, OrfConfig, RoaRecord,
    RoaTable, RouteDest,
};
use thiserror::Error;

/// Built-in filters behind `import all` / `export none`; the native format reserves both names.
const ACCEPT_ALL_FILTER: &str = "all";
const REJECT_ALL_FILTER: &str = "none";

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
    BirdConfParse(String),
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
    pub tables: Vec<TableConfig>,
    pub functions: Vec<String>,
    pub filters: BTreeMap<String, FilterConfig>,
    pub protocols: Vec<ProtocolConfig>,
}

#[derive(Debug, Clone)]
pub struct TableConfig {
    pub name: String,
    pub family: AddrFamily,
}

#[derive(Debug, Clone)]
pub struct FilterConfig {
    /// Filter DSL source. A route that reaches the end without `accept` is rejected, as in BIRD.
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
}

impl ProtocolConfig {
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
            Self::Babel(c) => &c.table,
            Self::Kernel(c) => &c.table,
            Self::Vrrp(c) => &c.table,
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
        }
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
            Self::Babel(c) => vec![&mut c.import_filter, &mut c.export_filter],
            Self::Kernel(c) => vec![&mut c.import_filter, &mut c.export_filter],
            Self::Bfd(_) | Self::Rpki(_) | Self::Mrt(_) | Self::Bmp(_) | Self::Vrrp(_) => {
                Vec::new()
            }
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
        // CFG-15: Reject non-zero host bits (e.g. `10.0.0.1/24`), matching BIRD2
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
                    nhs.push(Nexthop {
                        gateway: nh.nexthop,
                        interface: nh.interface.clone(),
                        weight: nh.weight.max(1),
                        onlink: nh.onlink,
                    });
                }
                RouteDest::Unicast(nhs)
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
    pub local_as: u32,
    pub peer_as: u32,
    pub peer_addr: IpAddr,
    /// The interface that a link-local `peer_addr` is on.
    pub peer_interface: Option<String>,
    pub peer_port: u16,
    /// Passive listening socket; see [`BgpProtoConfig::effective_listen_addr`] for the default.
    pub listen_addr: Option<SocketAddr>,
    pub passive: bool,
    pub local_addr: Option<IpAddr>,
    pub hold_time: u16,
    pub preference: u16,
    pub next_hop_self: bool,
    /// Keep original NEXT_HOP on export (BIRD2 `next hop keep`).
    pub next_hop_keep: bool,
    /// Route Server client mode (BIRD2 `rs client`, implies `next_hop_keep`, no own AS prepend).
    pub rs_client: bool,
    /// Enforce first AS in eBGP AS_PATH matches peer AS (BIRD2 `enforce first as`, default false — BGP-1).
    pub enforce_first_as: bool,
    pub igp_table: Option<String>,
    pub rr_client: bool,
    pub rr_cluster_id: Option<Ipv4Addr>,
    pub graceful_restart: GracefulRestart,
    pub gr_time: u16,
    pub bfd: bool,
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
    pub local_role: Option<BgpRole>,
    /// Maximum allowed occurrences of `local_as` in received eBGP `AS_PATH` (`allow local as`).
    pub allow_local_as: u8,
    /// RFC 8326 Graceful Shutdown: tag exported routes with `(65535, 0)`.
    pub graceful_shutdown: bool,
    /// Opt-in automatic `LOCAL_PREF = 0` on ingress when `(65535, 0)` is received (default false, matching BIRD2 — BGP-18).
    pub graceful_shutdown_auto_lp: bool,
    /// Optional CIDR range for dynamic passive BGP peering (`neighbor range <prefix>`).
    pub peer_range: Option<String>,
    /// Optional secondary routing table for dual-stack single-session MP-BGP (e.g. `master6`).
    pub secondary_table: Option<String>,
    pub secondary_local_addr: Option<IpAddr>,
    pub secondary_igp_table: Option<String>,
    pub secondary_preference: Option<u16>,
    pub secondary_next_hop_self: Option<bool>,
    pub secondary_next_hop_keep: Option<bool>,
    pub secondary_add_path_rx: Option<bool>,
    pub secondary_add_path_tx: Option<bool>,
    pub secondary_keep_filtered: Option<bool>,
    pub secondary_import_limit: Option<ChannelLimit>,
    pub secondary_import_filter: Option<String>,
    pub secondary_export_filter: Option<String>,
    pub import_limit: Option<ChannelLimit>,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

impl BgpProtoConfig {
    /// Address to accept inbound sessions on. Like BIRD, defaults to the wildcard address of the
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

#[derive(Debug, Clone)]
pub struct OspfStubEntryConfig {
    pub prefix: String,
    pub cost: u16,
}

#[derive(Debug, Clone)]
pub struct OspfPeerEntryConfig {
    pub peer_router_id: Ipv4Addr,
    pub peer_endpoint: SocketAddr,
    pub gateway: IpAddr,
    pub interface: Option<String>,
    pub cost: u16,
}

#[derive(Debug, Clone)]
pub struct OspfProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    /// OSPF protocol version: `2` = OSPFv2 (IPv4, default), `3` = OSPFv3 (IPv6, RFC 5340).
    pub version: u8,
    pub area_id: Ipv4Addr,
    /// UDP socket bind address (used when `raw_local_ip` is unset).
    pub bind_addr: Option<SocketAddr>,
    /// Native Linux IP Protocol 89 Raw Socket local IPv4 address (joins `224.0.0.5`).
    pub raw_local_ip: Option<Ipv4Addr>,
    /// Optional interface name bound to the Linux Raw Socket (`SO_BINDTODEVICE`).
    pub raw_interface: Option<String>,
    pub hello_interval_secs: u16,
    pub dead_interval_secs: u32,
    pub preference: u16,
    pub router_priority: u8,
    pub broadcast: bool,
    /// Optional explicit broadcast subnet mask (e.g. `255.255.254.0`); if omitted, allows any non-zero mask.
    pub network_mask: Option<Ipv4Addr>,
    pub bfd: bool,
    /// RFC 2328 §3.6 stub area flag (disallows Type-5 LSAs, clears Hello/LSA E-bit).
    pub stub_area: bool,
    /// RFC 2328 §12.4.3 ABR default route metric (`0.0.0.0/0` Type-3 Summary LSA) for stub areas.
    pub default_cost: Option<u32>,
    /// Optional OSPF authentication password (Simple auth when `auth_key_id` is None,
    /// RFC 2328 Cryptographic MD5 when `auth_key_id` is `Some(id)`).
    pub auth_password: Option<String>,
    pub auth_key_id: Option<u8>,
    pub stubs: Vec<OspfStubEntryConfig>,
    /// Optional ABR Type-3 Network Summary prefixes originated into this area.
    pub summaries: Vec<OspfStubEntryConfig>,
    pub peers: Vec<OspfPeerEntryConfig>,
    pub import_filter: Option<String>,
    /// Optional export filter enabling Type-5 AS-External LSA redistribution into OSPF.
    pub export_filter: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BfdNeighborEntryConfig {
    pub peer_addr: SocketAddr,
    pub min_tx_ms: u32,
    pub min_rx_ms: u32,
    pub multiplier: u8,
}

#[derive(Debug, Clone)]
pub struct BfdProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub bind_addr: SocketAddr,
    pub neighbors: Vec<BfdNeighborEntryConfig>,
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

#[derive(Debug, Clone)]
pub struct RpkiProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub remote: Option<SocketAddr>,
    pub refresh_secs: u64,
    pub retry_secs: u64,
    pub static_roas: Vec<StaticRoaEntryConfig>,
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

#[derive(Debug, Clone)]
pub struct BabelPeerEntryConfig {
    pub endpoint: SocketAddr,
    pub gateway: IpAddr,
    pub interface: Option<String>,
    pub rxcost: u16,
}

#[derive(Debug, Clone)]
pub struct BabelProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub bind_addr: SocketAddr,
    pub hello_interval_secs: u16,
    pub update_interval_secs: u16,
    pub preference: u16,
    pub peers: Vec<BabelPeerEntryConfig>,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

#[derive(Debug, Clone)]
pub struct KernelProtoConfig {
    pub name: String,
    pub table: String,
    pub disabled: bool,
    pub kernel_table: u32,
    pub preference: u16,
    /// Fixed Linux route metric (`RTA_PRIORITY`), defaulting to 32 like BIRD2 (P0-1 / KRT-6).
    pub metric: u32,
    /// Periodic kernel table scan interval in seconds (`scan time`).
    pub scan_time_secs: u64,
    pub learn: bool,
    /// Keep Iris routes in the Linux kernel when shutting down.
    pub persist: bool,
    /// Optional ECMP multipath merge limit (e.g. `ecmp_limit = 8` enables `RA_MERGED`).
    pub ecmp_limit: Option<usize>,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

impl IrisConfig {
    /// Loads the native `iris.conf` format, resolving `include` relative to the file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        native::parse(&std::fs::read_to_string(path)?, path)
    }

    /// Parses native configuration text; `include` is relative to the working directory.
    pub fn from_text(text: &str) -> Result<Self, ConfigError> {
        native::parse(text, Path::new("<config>"))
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

        for (fname, fcfg) in &self.filters {
            self.compile_filter(fname, fcfg, None)?;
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
        if !table_families.contains_key(p.table()) {
            return Err(ConfigError::Validation(format!(
                "protocol '{}' references unknown table '{}'",
                p.name(),
                p.table()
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
        let table_fam = table_families[p.table()];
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
                        "pipe '{}' references unknown peer-table '{}'",
                        pipe.name, pipe.peer_table
                    )));
                };
                if table_fam != peer_fam {
                    return Err(ConfigError::Validation(format!(
                        "pipe '{}' table '{}' and peer-table '{}' have different address families",
                        pipe.name, pipe.table, pipe.peer_table
                    )));
                }
            }
            ProtocolConfig::Bgp(bgp) => {
                if bgp.local_as == 0 || (bgp.peer_as == 0 && bgp.peer_range.is_none()) {
                    return Err(ConfigError::Validation(format!(
                        "bgp '{}' AS numbers must be non-zero (only `neighbor range` may leave out the peer AS)",
                        bgp.name
                    )));
                }
                // P0-2 / BIRD2 `proto/bgp/bgp.c:3002,3009`: eBGP requires explicit import & export policies
                // A range without a peer AS takes peers from any AS, so it is not iBGP either.
                let is_ebgp = bgp.local_as != bgp.peer_as;
                if is_ebgp {
                    if bgp.import_filter.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' (eBGP) requires explicit import policy",
                            bgp.name
                        )));
                    }
                    if bgp.export_filter.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' (eBGP) requires explicit export policy",
                            bgp.name
                        )));
                    }
                    if bgp.secondary_table.is_some() {
                        if bgp.secondary_import_filter.is_none() {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' (eBGP) second channel requires explicit import policy",
                                bgp.name
                            )));
                        }
                        if bgp.secondary_export_filter.is_none() {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' (eBGP) second channel requires explicit export policy",
                                bgp.name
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
                if bgp.graceful_notification && bgp.graceful_restart == GracefulRestart::Off {
                    return Err(ConfigError::Validation(format!(
                        "bgp '{}' `graceful-notification` needs `graceful-restart`",
                        bgp.name
                    )));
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
                    let problem = if bgp.local_as == bgp.peer_as {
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
                let expected_fam = if ospf.version == 3 {
                    AddrFamily::Ipv6
                } else {
                    AddrFamily::Ipv4
                };
                if table_fam != expected_fam {
                    return Err(ConfigError::Validation(format!(
                        "ospf '{}' (OSPFv{}) requires an {} table, got '{table_fam}'",
                        ospf.name, ospf.version, expected_fam
                    )));
                }
                if ospf.hello_interval_secs == 0 {
                    return Err(ConfigError::Validation(format!(
                        "ospf '{}' hello-interval must be > 0",
                        ospf.name
                    )));
                }
                if ospf.dead_interval_secs <= u32::from(ospf.hello_interval_secs) {
                    return Err(ConfigError::Validation(format!(
                        "ospf '{}' dead-interval ({}) must exceed hello-interval ({})",
                        ospf.name, ospf.dead_interval_secs, ospf.hello_interval_secs
                    )));
                }
                if ospf.version == 3 && ospf.bind_addr.is_none() {
                    return Err(ConfigError::Validation(format!(
                        "ospf '{}' (OSPFv3) needs `transport udp`",
                        ospf.name
                    )));
                }
                if ospf.bind_addr.is_none() && ospf.raw_local_ip.is_none() {
                    return Err(ConfigError::Validation(format!(
                        "ospf '{}' needs `transport raw <address>` or `transport udp <address> port <port>`",
                        ospf.name
                    )));
                }
                for stub in &ospf.stubs {
                    if ospf.version == 3 {
                        Ipv6Net::from_str(&stub.prefix).map_err(|e| {
                            ConfigError::Validation(format!(
                                "ospf '{}' invalid IPv6 stub prefix '{}': {e}",
                                ospf.name, stub.prefix
                            ))
                        })?;
                    } else {
                        Ipv4Net::from_str(&stub.prefix).map_err(|e| {
                            ConfigError::Validation(format!(
                                "ospf '{}' invalid stub prefix '{}': {e}",
                                ospf.name, stub.prefix
                            ))
                        })?;
                    }
                }
                if ospf.stub_area && ospf.area_id.is_unspecified() {
                    return Err(ConfigError::Validation(format!(
                        "ospf '{}' backbone area 0.0.0.0 cannot be configured as a stub area (RFC 2328 §3.6)",
                        ospf.name
                    )));
                }
                for sum in &ospf.summaries {
                    Ipv4Net::from_str(&sum.prefix).map_err(|e| {
                        ConfigError::Validation(format!(
                            "ospf '{}' invalid summary prefix '{}': {e}",
                            ospf.name, sum.prefix
                        ))
                    })?;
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
                // CFG-15: Reject two kernel protocols syncing the same (family, kernel_table)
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
            ProtocolConfig::Vrrp(v) => self.validate_vrrp(v)?,
        }

        Ok(())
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
        let mut s = format!("{proto:?}");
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
    /// `damping`, allowing `irisd` to detect changes to only these and apply them hitlessly
    /// without restarting active sessions (e.g. BGP TCP connections).
    pub fn protocol_core_fingerprint(&self, proto: &ProtocolConfig) -> String {
        let mut stripped = proto.clone();
        // Whether OSPF exports at all decides if it is an ASBR, and changing that needs a restart.
        let is_asbr = matches!(proto, ProtocolConfig::Ospf(o) if o.export_filter.is_some());
        for filter in stripped.filter_refs_mut() {
            *filter = None;
        }
        if let ProtocolConfig::Bgp(b) = &mut stripped {
            b.damping = None;
        }
        format!("{stripped:?} asbr={is_asbr}")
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

    /// Compiles an import filter (defaults to `AcceptAllFilter` when unspecified, matching BIRD2).
    pub fn build_filter(
        &self,
        name: Option<&str>,
        roa_table: Option<RoaTable>,
    ) -> Result<Arc<dyn RouteFilter>, ConfigError> {
        self.build_filter_with_default(name, roa_table, true)
    }

    /// Compiles an export filter (defaults to `RejectAllFilter` when unspecified, matching BIRD2 — P0-2).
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
