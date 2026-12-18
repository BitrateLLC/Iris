//! Configuration loader, schema, validation, and protocol fingerprinting (analogous to BIRD's `conf/`).

pub mod bird_conf;

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use ipnet::{Ipv4Net, Ipv6Net};
use iris_filter::{
    AcceptAllFilter, DslFilter, FilterAction, FilterRule, RejectAllFilter, RouteFilter, RuleFilter,
};
use iris_rib::ChannelLimit;
use iris_sys::{KRT_DEFAULT_METRIC, RT_TABLE_MAIN};
use iris_types::{AddrFamily, BgpRole, NetAddr, Nexthop, RoaRecord, RoaTable, RouteDest, RouteSource};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse TOML config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("failed to parse BIRD2 config: {0}")]
    BirdConfParse(String),
    #[error("validation error: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrisConfig {
    pub router_id: Ipv4Addr,
    #[serde(default = "default_control_socket")]
    pub control_socket: String,
    #[serde(default = "default_tables")]
    pub tables: Vec<TableConfig>,
    #[serde(default)]
    pub functions: Vec<String>,
    #[serde(default)]
    pub filters: BTreeMap<String, FilterConfig>,
    #[serde(default)]
    pub protocols: Vec<ProtocolConfig>,
}

fn default_control_socket() -> String {
    "/run/iris/iris.ctl".to_string()
}

fn default_tables() -> Vec<TableConfig> {
    vec![
        TableConfig {
            name: "master4".to_string(),
            family: AddrFamily::Ipv4,
        },
        TableConfig {
            name: "master6".to_string(),
            family: AddrFamily::Ipv6,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableConfig {
    pub name: String,
    pub family: AddrFamily,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterConfig {
    #[serde(default = "default_filter_action")]
    pub default_action: FilterAction,
    /// Optional BIRD-like filter DSL script (takes precedence over `rules` when set).
    pub script: Option<String>,
    #[serde(default)]
    pub rules: Vec<FilterRuleConfig>,
}

fn default_filter_action() -> FilterAction {
    // P2-19: Match BIRD2 default action (reject when no rule matches)
    FilterAction::Reject
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterRuleConfig {
    pub match_prefix: Option<String>,
    pub min_prefix_len: Option<u8>,
    pub max_prefix_len: Option<u8>,
    pub match_source: Option<RouteSource>,
    pub match_proto: Option<String>,
    pub set_preference: Option<u16>,
    pub action: FilterAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ProtocolConfig {
    Static(StaticProtoConfig),
    Direct(DirectProtoConfig),
    Pipe(PipeProtoConfig),
    Bgp(BgpProtoConfig),
    Ospf(OspfProtoConfig),
    Bfd(BfdProtoConfig),
    Rpki(RpkiProtoConfig),
    Mrt(MrtProtoConfig),
    Bmp(BmpProtoConfig),
    Aggregator(AggregatorProtoConfig),
    Babel(BabelProtoConfig),
    Kernel(KernelProtoConfig),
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
        }
    }

    fn referenced_filters(&self) -> Vec<&str> {
        let mut out = Vec::new();
        match self {
            Self::Static(c) => {
                if let Some(ref f) = c.import_filter {
                    out.push(f.as_str());
                }
            }
            Self::Direct(c) => {
                if let Some(ref f) = c.import_filter {
                    out.push(f.as_str());
                }
            }
            Self::Ospf(c) => {
                if let Some(ref f) = c.import_filter {
                    out.push(f.as_str());
                }
                if let Some(ref f) = c.export_filter {
                    out.push(f.as_str());
                }
            }
            Self::Aggregator(c) => {
                if let Some(ref f) = c.import_filter {
                    out.push(f.as_str());
                }
                if let Some(ref f) = c.export_filter {
                    out.push(f.as_str());
                }
            }
            Self::Babel(c) => {
                if let Some(ref f) = c.import_filter {
                    out.push(f.as_str());
                }
                if let Some(ref f) = c.export_filter {
                    out.push(f.as_str());
                }
            }
            Self::Pipe(c) => {
                if let Some(ref f) = c.import_filter {
                    out.push(f.as_str());
                }
                if let Some(ref f) = c.export_filter {
                    out.push(f.as_str());
                }
            }
            Self::Bgp(c) => {
                if let Some(ref f) = c.import_filter {
                    out.push(f.as_str());
                }
                if let Some(ref f) = c.export_filter {
                    out.push(f.as_str());
                }
                if let Some(ref f) = c.secondary_import_filter {
                    out.push(f.as_str());
                }
                if let Some(ref f) = c.secondary_export_filter {
                    out.push(f.as_str());
                }
            }
            Self::Kernel(c) => {
                if let Some(ref f) = c.import_filter {
                    out.push(f.as_str());
                }
                if let Some(ref f) = c.export_filter {
                    out.push(f.as_str());
                }
            }
            Self::Bfd(_) | Self::Rpki(_) | Self::Mrt(_) | Self::Bmp(_) => {}
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticProtoConfig {
    pub name: String,
    pub table: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default = "default_static_pref")]
    pub preference: u16,
    #[serde(default)]
    pub keep_filtered: bool,
    pub import_limit: Option<ChannelLimit>,
    pub import_filter: Option<String>,
    #[serde(default)]
    pub routes: Vec<StaticRouteConfig>,
}

fn default_static_pref() -> u16 {
    200
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticNexthopConfig {
    pub nexthop: Option<IpAddr>,
    pub interface: Option<String>,
    #[serde(default = "default_weight")]
    pub weight: u8,
    #[serde(default)]
    pub onlink: bool,
}

fn default_weight() -> u8 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticRouteConfig {
    pub prefix: String,
    pub nexthop: Option<IpAddr>,
    pub interface: Option<String>,
    /// Optional ECMP/rich nexthop list (`via A via B dev "eth0" onlink weight 2`, CFG-4).
    #[serde(default)]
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
                if !self.nexthops.is_empty() {
                    let mut nhs = Vec::with_capacity(self.nexthops.len());
                    for nh in &self.nexthops {
                        if nh.nexthop.is_none() && nh.interface.is_none() {
                            return Err(ConfigError::Validation(format!(
                                "static route {} nexthop must specify gateway or interface",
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
                } else {
                    if self.nexthop.is_none() && self.interface.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "static route {} must specify nexthop, interface, or dest",
                            self.prefix
                        )));
                    }
                    RouteDest::Unicast(vec![Nexthop {
                        gateway: self.nexthop,
                        interface: self.interface.clone(),
                        weight: 1,
                        onlink: false,
                    }])
                }
            }
        };

        Ok((prefix, dest))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectProtoConfig {
    pub name: String,
    pub table: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default = "default_direct_pref")]
    pub preference: u16,
    #[serde(default = "default_scan_interval_secs")]
    pub scan_interval_secs: u64,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default = "default_direct_exclude")]
    pub exclude: Vec<String>,
    pub import_filter: Option<String>,
}

fn default_direct_pref() -> u16 {
    240
}

fn default_scan_interval_secs() -> u64 {
    10
}

fn default_direct_exclude() -> Vec<String> {
    // DEV-3: Do NOT exclude `lo` by default; BIRD2 imports non-127/8 loopback addresses on `lo`
    // while `iris-proto-direct` skips `127.0.0.0/8` and `::1/128`.
    Vec::new()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipeProtoConfig {
    pub name: String,
    pub table: String,
    pub peer_table: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default = "default_true")]
    pub transparent: bool,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgpProtoConfig {
    pub name: String,
    pub table: String,
    #[serde(default)]
    pub disabled: bool,
    pub local_as: u32,
    pub peer_as: u32,
    pub peer_addr: IpAddr,
    #[serde(default = "default_bgp_port")]
    pub peer_port: u16,
    /// Passive listening socket; see [`BgpProtoConfig::effective_listen_addr`] for the default.
    pub listen_addr: Option<SocketAddr>,
    #[serde(default)]
    pub passive: bool,
    pub local_addr: Option<IpAddr>,
    #[serde(default = "default_bgp_hold_time")]
    pub hold_time: u16,
    #[serde(default = "default_bgp_pref")]
    pub preference: u16,
    #[serde(default)]
    pub next_hop_self: bool,
    /// Keep original NEXT_HOP on export (BIRD2 `next hop keep`).
    #[serde(default)]
    pub next_hop_keep: bool,
    /// Route Server client mode (BIRD2 `rs client`, implies `next_hop_keep`, no own AS prepend).
    #[serde(default)]
    pub rs_client: bool,
    /// Enforce first AS in eBGP AS_PATH matches peer AS (BIRD2 `enforce first as`, default false — BGP-1).
    #[serde(default)]
    pub enforce_first_as: bool,
    pub igp_table: Option<String>,
    #[serde(default)]
    pub rr_client: bool,
    pub rr_cluster_id: Option<Ipv4Addr>,
    #[serde(default = "default_true")]
    pub graceful_restart: bool,
    #[serde(default = "default_gr_time")]
    pub gr_time: u16,
    #[serde(default)]
    pub bfd: bool,
    #[serde(default)]
    pub rpki_reload: bool,
    #[serde(default)]
    pub keep_filtered: bool,
    #[serde(default)]
    pub add_path_rx: bool,
    #[serde(default)]
    pub add_path_tx: bool,
    pub multihop: Option<u8>,
    #[serde(default)]
    pub ttl_security: bool,
    #[serde(default)]
    pub extended_next_hop: bool,
    pub local_role: Option<BgpRole>,
    /// Maximum allowed occurrences of `local_as` in received eBGP `AS_PATH` (`allow local as`).
    #[serde(default)]
    pub allow_local_as: u8,
    /// RFC 8326 Graceful Shutdown: tag exported routes with `(65535, 0)`.
    #[serde(default)]
    pub graceful_shutdown: bool,
    /// Opt-in automatic `LOCAL_PREF = 0` on ingress when `(65535, 0)` is received (default false, matching BIRD2 — BGP-18).
    #[serde(default)]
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
            SocketAddr::new(ip, default_bgp_port())
        })
    }
}

fn default_true() -> bool {
    true
}

fn default_gr_time() -> u16 {
    120
}

fn default_bgp_port() -> u16 {
    179
}

fn default_bgp_hold_time() -> u16 {
    90
}

fn default_bgp_pref() -> u16 {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OspfStubEntryConfig {
    pub prefix: String,
    #[serde(default = "default_ospf_cost")]
    pub cost: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OspfPeerEntryConfig {
    pub peer_router_id: Ipv4Addr,
    pub peer_endpoint: SocketAddr,
    pub gateway: IpAddr,
    pub interface: Option<String>,
    #[serde(default = "default_ospf_cost")]
    pub cost: u16,
}

fn default_ospf_cost() -> u16 {
    10
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OspfProtoConfig {
    pub name: String,
    pub table: String,
    #[serde(default)]
    pub disabled: bool,
    /// OSPF protocol version: `2` = OSPFv2 (IPv4, default), `3` = OSPFv3 (IPv6, RFC 5340).
    #[serde(default = "default_ospf_version")]
    pub version: u8,
    #[serde(default = "default_ospf_area")]
    pub area_id: Ipv4Addr,
    /// UDP socket bind address (used when `raw_local_ip` is unset).
    pub bind_addr: Option<SocketAddr>,
    /// Native Linux IP Protocol 89 Raw Socket local IPv4 address (joins `224.0.0.5`).
    pub raw_local_ip: Option<Ipv4Addr>,
    /// Optional interface name bound to the Linux Raw Socket (`SO_BINDTODEVICE`).
    pub raw_interface: Option<String>,
    #[serde(default = "default_ospf_hello")]
    pub hello_interval_secs: u16,
    #[serde(default = "default_ospf_dead")]
    pub dead_interval_secs: u32,
    #[serde(default = "default_ospf_pref")]
    pub preference: u16,
    #[serde(default = "default_ospf_priority")]
    pub router_priority: u8,
    #[serde(default = "default_ospf_cost")]
    pub interface_cost: u16,
    #[serde(default)]
    pub broadcast: bool,
    /// Optional explicit broadcast subnet mask (e.g. `255.255.254.0`); if omitted, allows any non-zero mask.
    pub network_mask: Option<Ipv4Addr>,
    #[serde(default)]
    pub bfd: bool,
    /// RFC 2328 §3.6 stub area flag (disallows Type-5 LSAs, clears Hello/LSA E-bit).
    #[serde(default)]
    pub stub_area: bool,
    /// RFC 2328 §12.4.3 ABR default route metric (`0.0.0.0/0` Type-3 Summary LSA) for stub areas.
    #[serde(default)]
    pub default_cost: Option<u32>,
    /// Optional OSPF authentication password (Simple auth when `auth_key_id` is None,
    /// RFC 2328 Cryptographic MD5 when `auth_key_id` is `Some(id)`).
    pub auth_password: Option<String>,
    pub auth_key_id: Option<u8>,
    #[serde(default)]
    pub stubs: Vec<OspfStubEntryConfig>,
    /// Optional ABR Type-3 Network Summary prefixes originated into this area.
    #[serde(default)]
    pub summaries: Vec<OspfStubEntryConfig>,
    #[serde(default)]
    pub peers: Vec<OspfPeerEntryConfig>,
    pub import_filter: Option<String>,
    /// Optional export filter enabling Type-5 AS-External LSA redistribution into OSPF.
    pub export_filter: Option<String>,
}

fn default_ospf_version() -> u8 {
    2
}

fn default_ospf_priority() -> u8 {
    1
}

fn default_ospf_area() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}

fn default_ospf_hello() -> u16 {
    10
}

fn default_ospf_dead() -> u32 {
    40
}

fn default_ospf_pref() -> u16 {
    150
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BfdNeighborEntryConfig {
    pub peer_addr: SocketAddr,
    #[serde(default = "default_bfd_interval_ms")]
    pub min_tx_ms: u32,
    #[serde(default = "default_bfd_interval_ms")]
    pub min_rx_ms: u32,
    #[serde(default = "default_bfd_mult")]
    pub multiplier: u8,
}

fn default_bfd_interval_ms() -> u32 {
    100
}

fn default_bfd_mult() -> u8 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BfdProtoConfig {
    pub name: String,
    pub table: String,
    #[serde(default)]
    pub disabled: bool,
    pub bind_addr: SocketAddr,
    #[serde(default)]
    pub neighbors: Vec<BfdNeighborEntryConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
                "invalid ROA max_len {} for prefix {}",
                self.max_len, self.prefix
            )));
        }
        Ok(rec)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpkiProtoConfig {
    pub name: String,
    pub table: String,
    #[serde(default)]
    pub disabled: bool,
    pub remote: Option<SocketAddr>,
    #[serde(default = "default_rpki_refresh")]
    pub refresh_secs: u64,
    #[serde(default = "default_rpki_retry")]
    pub retry_secs: u64,
    #[serde(default)]
    pub static_roas: Vec<StaticRoaEntryConfig>,
}

fn default_rpki_refresh() -> u64 {
    600
}

fn default_rpki_retry() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MrtProtoConfig {
    pub name: String,
    pub table: String,
    #[serde(default)]
    pub disabled: bool,
    pub filename: String,
    #[serde(default = "default_mrt_period")]
    pub period_secs: u64,
    /// Optional local ASN reported for iBGP peers in MRT PEER_INDEX_TABLE (REV-19).
    #[serde(default)]
    pub local_as: Option<u32>,
}

fn default_mrt_period() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BmpProtoConfig {
    pub name: String,
    pub table: String,
    #[serde(default)]
    pub disabled: bool,
    pub collector: SocketAddr,
    #[serde(default = "default_bmp_sys_name")]
    pub sys_name: String,
    /// Optional local BGP ASN reported in RFC 7854 Peer Up Sent OPEN messages.
    pub local_as: Option<u32>,
}

fn default_bmp_sys_name() -> String {
    "irisd".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregateSummaryConfig {
    pub prefix: String,
    pub preference: Option<u16>,
    #[serde(default)]
    pub as_set: bool,
    /// Suppress contributing more-specific routes (RFC 4271 summary-only semantics).
    #[serde(default)]
    pub summary_only: bool,
    #[serde(default = "default_min_contributors")]
    pub min_contributors: usize,
}

fn default_min_contributors() -> usize {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatorProtoConfig {
    pub name: String,
    pub table: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default = "default_agg_pref")]
    pub preference: u16,
    /// Optional local ASN written into the RFC 4271 `AGGREGATOR` path attribute.
    pub local_as: Option<u32>,
    #[serde(default)]
    pub summaries: Vec<AggregateSummaryConfig>,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

fn default_agg_pref() -> u16 {
    190
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BabelPeerEntryConfig {
    pub endpoint: SocketAddr,
    pub gateway: IpAddr,
    pub interface: Option<String>,
    #[serde(default = "default_babel_rxcost")]
    pub rxcost: u16,
}

fn default_babel_rxcost() -> u16 {
    96
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BabelProtoConfig {
    pub name: String,
    pub table: String,
    #[serde(default)]
    pub disabled: bool,
    pub bind_addr: SocketAddr,
    #[serde(default = "default_babel_hello")]
    pub hello_interval_secs: u16,
    #[serde(default = "default_babel_update")]
    pub update_interval_secs: u16,
    #[serde(default = "default_babel_pref")]
    pub preference: u16,
    #[serde(default)]
    pub peers: Vec<BabelPeerEntryConfig>,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

fn default_babel_hello() -> u16 {
    4
}

fn default_babel_update() -> u16 {
    16
}

fn default_babel_pref() -> u16 {
    130
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelProtoConfig {
    pub name: String,
    pub table: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default = "default_kernel_table")]
    pub kernel_table: u32,
    #[serde(default = "default_kernel_pref")]
    pub preference: u16,
    /// Fixed Linux route metric (`RTA_PRIORITY`), defaulting to 32 like BIRD2 (P0-1 / KRT-6).
    #[serde(default = "default_kernel_metric")]
    pub metric: u32,
    /// Periodic kernel table scan interval in seconds (`scan time`).
    #[serde(default = "default_kernel_scan_time")]
    pub scan_time_secs: u64,
    #[serde(default)]
    pub learn: bool,
    /// Keep Iris routes in the Linux kernel when shutting down.
    #[serde(default)]
    pub persist: bool,
    /// Optional ECMP multipath merge limit (e.g. `ecmp_limit = 8` enables `RA_MERGED`).
    pub ecmp_limit: Option<usize>,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

fn default_kernel_metric() -> u32 {
    KRT_DEFAULT_METRIC
}

fn default_kernel_scan_time() -> u64 {
    20
}

fn default_kernel_table() -> u32 {
    RT_TABLE_MAIN
}

fn default_kernel_pref() -> u16 {
    10
}

impl IrisConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)?;
        if bird_conf::looks_like_bird_conf(Some(path), &text) {
            bird_conf::parse_bird_conf(&text, path.parent())
        } else {
            Self::from_toml_str(&text)
        }
    }

    pub fn from_bird_conf_str(content: &str) -> Result<Self, ConfigError> {
        bird_conf::parse_bird_conf(content, None)
    }

    pub fn from_toml_str(content: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(content)?;
        cfg.validate()?;
        Ok(cfg)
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
            if let Some(ref script) = fcfg.script {
                let full_script = self.compose_dsl_script(script);
                DslFilter::compile(fname, &full_script, fcfg.default_action, None).map_err(|e| {
                    ConfigError::Validation(format!("DSL error in filter '{fname}': {e}"))
                })?;
            }
            for r in &fcfg.rules {
                let mut max_bits = 128u8;
                if let Some(ref p) = r.match_prefix {
                    let net = NetAddr::from_str(p).map_err(|e| {
                        ConfigError::Validation(format!(
                            "invalid match_prefix '{p}' in filter '{fname}': {e}"
                        ))
                    })?;
                    max_bits = match net {
                        NetAddr::V4(_) => 32,
                        NetAddr::V6(_) => 128,
                    };
                }
                if let (Some(min), Some(max)) = (r.min_prefix_len, r.max_prefix_len)
                    && min > max {
                        return Err(ConfigError::Validation(format!(
                            "filter '{fname}' rule has min_prefix_len ({min}) > max_prefix_len ({max})"
                        )));
                    }
                if let Some(min) = r.min_prefix_len
                    && min > max_bits {
                        return Err(ConfigError::Validation(format!(
                            "filter '{fname}' rule min_prefix_len ({min}) exceeds {max_bits}"
                        )));
                    }
                if let Some(max) = r.max_prefix_len
                    && max > max_bits {
                        return Err(ConfigError::Validation(format!(
                            "filter '{fname}' rule max_prefix_len ({max}) exceeds {max_bits}"
                        )));
                    }
            }
        }

        let mut proto_names = HashSet::new();
        let mut kernel_tables_used: HashSet<(AddrFamily, u32)> = HashSet::new();
        for p in &self.protocols {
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
                self.check_filter_ref(p.name(), Some(fname))?;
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
                            "pipe '{}' references unknown peer_table '{}'",
                            pipe.name, pipe.peer_table
                        )));
                    };
                    if table_fam != peer_fam {
                        return Err(ConfigError::Validation(format!(
                            "pipe '{}' table '{}' and peer_table '{}' have different address families",
                            pipe.name, pipe.table, pipe.peer_table
                        )));
                    }
                }
                ProtocolConfig::Bgp(bgp) => {
                    if bgp.local_as == 0 || (bgp.peer_as == 0 && bgp.peer_range.is_none()) {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' local_as and peer_as must be non-zero (peer_as may be 0 only with peer_range)",
                            bgp.name
                        )));
                    }
                    // P0-2 / BIRD2 `proto/bgp/bgp.c:3002,3009`: eBGP requires explicit import & export policies
                    let is_ebgp = bgp.peer_as != 0 && bgp.local_as != bgp.peer_as;
                    if is_ebgp {
                        if bgp.import_filter.is_none() {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' (eBGP) requires explicit import policy (P0-2)",
                                bgp.name
                            )));
                        }
                        if bgp.export_filter.is_none() {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' (eBGP) requires explicit export policy (P0-2)",
                                bgp.name
                            )));
                        }
                        if bgp.secondary_table.is_some() {
                            if bgp.secondary_import_filter.is_none() {
                                return Err(ConfigError::Validation(format!(
                                    "bgp '{}' (eBGP) secondary channel requires explicit import policy",
                                    bgp.name
                                )));
                            }
                            if bgp.secondary_export_filter.is_none() {
                                return Err(ConfigError::Validation(format!(
                                    "bgp '{}' (eBGP) secondary channel requires explicit export policy",
                                    bgp.name
                                )));
                            }
                        }
                    }
                    if let Some(ref rng) = bgp.peer_range {
                        NetAddr::from_str(rng).map_err(|e| {
                            ConfigError::Validation(format!(
                                "bgp '{}' invalid peer_range '{rng}': {e}",
                                bgp.name
                            ))
                        })?;
                    }
                    if bgp.hold_time == 1 || bgp.hold_time == 2 {
                        return Err(ConfigError::Validation(format!(
                            "bgp '{}' hold_time {} is invalid per RFC 4271 (must be 0 or >= 3)",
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
                                "bgp '{}' references unknown secondary_table '{sec_tbl}'",
                                bgp.name
                            )));
                        };
                        if sec_fam == table_fam {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' secondary_table '{sec_tbl}' must have opposite address family from '{}'",
                                bgp.name, bgp.table
                            )));
                        }
                        if let Some(ref sec_igp) = bgp.secondary_igp_table {
                            let Some(&igp_fam) = table_families.get(sec_igp.as_str()) else {
                                return Err(ConfigError::Validation(format!(
                                    "bgp '{}' references unknown secondary_igp_table '{sec_igp}'",
                                    bgp.name
                                )));
                            };
                            if igp_fam != sec_fam {
                                return Err(ConfigError::Validation(format!(
                                    "bgp '{}' secondary_igp_table '{sec_igp}' ({igp_fam}) mismatches secondary_table '{sec_tbl}' ({sec_fam})",
                                    bgp.name
                                )));
                            }
                        }
                    }
                    if let Some(ref igp) = bgp.igp_table {
                        let Some(&igp_fam) = table_families.get(igp.as_str()) else {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' references unknown igp_table '{igp}'",
                                bgp.name
                            )));
                        };
                        if igp_fam != table_fam {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' igp_table '{igp}' ({igp_fam}) mismatches table '{}' ({table_fam})",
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
                            "ospf '{}' hello_interval_secs must be > 0",
                            ospf.name
                        )));
                    }
                    if ospf.dead_interval_secs <= u32::from(ospf.hello_interval_secs) {
                        return Err(ConfigError::Validation(format!(
                            "ospf '{}' dead_interval_secs ({}) must exceed hello_interval_secs ({})",
                            ospf.name, ospf.dead_interval_secs, ospf.hello_interval_secs
                        )));
                    }
                    if ospf.version == 3 && ospf.bind_addr.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "ospf '{}' (OSPFv3) requires explicit bind_addr (UDP transport) (CFG-14)",
                            ospf.name
                        )));
                    }
                    if ospf.bind_addr.is_none() && ospf.raw_local_ip.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "ospf '{}' must configure either bind_addr (UDP) or raw_local_ip (Raw IP 89)",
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
            }
        }

        Ok(())
    }

    fn check_filter_ref(&self, proto: &str, name: Option<&str>) -> Result<(), ConfigError> {
        if let Some(fname) = name
            && !self.filters.contains_key(fname) {
                return Err(ConfigError::Validation(format!(
                    "protocol '{proto}' references unknown filter '{fname}'"
                )));
            }
        Ok(())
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
        let mut s = toml::to_string(proto).unwrap_or_default();
        if !self.functions.is_empty() && !proto.referenced_filters().is_empty() {
            for f in &self.functions {
                s.push_str("\n#fn:\n");
                s.push_str(f);
            }
        }
        for fname in proto.referenced_filters() {
            if let Some(fcfg) = self.filters.get(fname) {
                s.push_str("\n#filter:");
                s.push_str(fname);
                s.push('\n');
                s.push_str(&toml::to_string(fcfg).unwrap_or_default());
            }
        }
        s
    }

    /// Computes a canonical fingerprint for a protocol EXCLUDING its filter definitions/names,
    /// allowing `irisd` to detect filter-only changes and perform hitless channel filter reload
    /// without restarting active sessions (e.g. BGP TCP connections).
    pub fn protocol_core_fingerprint(&self, proto: &ProtocolConfig) -> String {
        let mut stripped = proto.clone();
        match &mut stripped {
            ProtocolConfig::Static(c) => {
                c.import_filter = None;
            }
            ProtocolConfig::Direct(c) => {
                c.import_filter = None;
            }
            ProtocolConfig::Pipe(c) => {
                c.import_filter = None;
                c.export_filter = None;
            }
            ProtocolConfig::Bgp(c) => {
                c.import_filter = None;
                c.export_filter = None;
                c.secondary_import_filter = None;
                c.secondary_export_filter = None;
            }
            ProtocolConfig::Ospf(c) => {
                c.import_filter = None;
                // Preserve Some vs None for OSPF export_filter because toggling ASBR mode requires restart
                if c.export_filter.is_some() {
                    c.export_filter = Some("__enabled__".to_string());
                }
            }
            ProtocolConfig::Aggregator(c) => {
                c.import_filter = None;
                c.export_filter = None;
            }
            ProtocolConfig::Babel(c) => {
                c.import_filter = None;
                c.export_filter = None;
            }
            ProtocolConfig::Kernel(c) => {
                c.import_filter = None;
                c.export_filter = None;
            }
            ProtocolConfig::Bfd(_)
            | ProtocolConfig::Rpki(_)
            | ProtocolConfig::Mrt(_)
            | ProtocolConfig::Bmp(_) => {}
        }
        toml::to_string(&stripped).unwrap_or_default()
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

        if let Some(ref script) = cfg.script {
            let full_script = self.compose_dsl_script(script);
            let dsl = DslFilter::compile(fname, &full_script, cfg.default_action, roa_table)
                .map_err(|e| {
                    ConfigError::Validation(format!("DSL error in filter '{fname}': {e}"))
                })?;
            return Ok(dsl.into_arc());
        }

        let mut rules = Vec::with_capacity(cfg.rules.len());
        for r in &cfg.rules {
            let match_prefix = match &r.match_prefix {
                Some(p) => Some(NetAddr::from_str(p).map_err(|e| {
                    ConfigError::Validation(format!("invalid prefix '{p}': {e}"))
                })?),
                None => None,
            };
            rules.push(FilterRule {
                match_prefix,
                min_prefix_len: r.min_prefix_len,
                max_prefix_len: r.max_prefix_len,
                match_source: r.match_source,
                match_proto: r.match_proto.clone(),
                set_preference: r.set_preference,
                action: r.action,
            });
        }
        Ok(RuleFilter::new(fname, rules, cfg.default_action).into_arc())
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
mod tests {
    use super::*;

    #[test]
    fn parses_all_protocols_and_dsl_filter() {
        let raw = r#"
router_id = "10.0.0.1"
[[tables]]
name = "master4"
family = "ipv4"

[filters.bgp_in_dsl]
default_action = "reject"
script = """
if roa_check() == ROA_INVALID then reject;
if net ~ [ 10.0.0.0/8+ ] then {
    bgp_local_pref = 150;
    accept;
}
accept;
"""

[[protocols]]
name = "rpki1"
type = "rpki"
table = "master4"
[[protocols.static_roas]]
prefix = "203.0.113.0/24"
max_len = 24
asn = 65001

[[protocols]]
name = "bfd1"
type = "bfd"
table = "master4"
bind_addr = "0.0.0.0:3784"

[[protocols]]
name = "ospf1"
type = "ospf"
table = "master4"
bind_addr = "0.0.0.0:10089"
[[protocols.stubs]]
prefix = "10.1.0.0/24"
cost = 5

[[protocols]]
name = "bgp1"
type = "bgp"
table = "master4"
local_as = 65001
peer_as = 65002
peer_addr = "192.0.2.2"
import_filter = "bgp_in_dsl"
export_filter = "bgp_in_dsl"

[[protocols]]
name = "kernel4"
type = "kernel"
table = "master4"
ecmp_limit = 8
"#;
        let cfg = IrisConfig::from_toml_str(raw).unwrap();
        assert_eq!(cfg.protocols.len(), 5);
        let f = cfg.build_filter(Some("bgp_in_dsl"), Some(RoaTable::new())).unwrap();
        assert_eq!(f.name(), "bgp_in_dsl");
    }

    #[test]
    fn rejects_invalid_families_hold_time_and_roa_bounds() {
        // Static IPv6 route in IPv4 table
        let bad_static = r#"
router_id = "10.0.0.1"
[[tables]]
name = "master4"
family = "ipv4"
[[protocols]]
name = "s1"
type = "static"
table = "master4"
[[protocols.routes]]
prefix = "2001:db8::/32"
dest = "blackhole"
"#;
        assert!(IrisConfig::from_toml_str(bad_static).is_err());

        // BGP hold_time = 2 (invalid per RFC 4271)
        let bad_bgp = r#"
router_id = "10.0.0.1"
[[tables]]
name = "master4"
family = "ipv4"
[[protocols]]
name = "b1"
type = "bgp"
table = "master4"
local_as = 65001
peer_as = 65002
peer_addr = "192.0.2.2"
hold_time = 2
"#;
        assert!(IrisConfig::from_toml_str(bad_bgp).is_err());

        // ROA max_len < prefix_len
        let bad_roa = r#"
router_id = "10.0.0.1"
[[tables]]
name = "master4"
family = "ipv4"
[[protocols]]
name = "r1"
type = "rpki"
table = "master4"
[[protocols.static_roas]]
prefix = "203.0.113.0/24"
max_len = 16
asn = 65001
"#;
        assert!(IrisConfig::from_toml_str(bad_roa).is_err());
    }
}
