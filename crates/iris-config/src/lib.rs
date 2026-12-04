//! Configuration loader, schema, validation, and protocol fingerprinting (analogous to BIRD's `conf/`).

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use ipnet::Ipv4Net;
use iris_filter::{AcceptAllFilter, DslFilter, FilterAction, FilterRule, RouteFilter, RuleFilter};
use iris_rib::ChannelLimit;
use iris_sys::RT_TABLE_MAIN;
use iris_types::{AddrFamily, NetAddr, Nexthop, RoaRecord, RoaTable, RouteDest, RouteSource};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse TOML config: {0}")]
    Parse(#[from] toml::de::Error),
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
    FilterAction::Accept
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
    #[serde(default = "default_static_pref")]
    pub preference: u16,
    pub import_filter: Option<String>,
    #[serde(default)]
    pub routes: Vec<StaticRouteConfig>,
}

fn default_static_pref() -> u16 {
    200
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticRouteConfig {
    pub prefix: String,
    pub nexthop: Option<IpAddr>,
    pub interface: Option<String>,
    /// Optional special destination: `blackhole`, `unreachable`, `prohibit`.
    pub dest: Option<String>,
    pub preference: Option<u16>,
}

impl StaticRouteConfig {
    pub fn to_prefix_and_dest(&self) -> Result<(NetAddr, RouteDest), ConfigError> {
        let prefix = NetAddr::from_str(&self.prefix).map_err(|e| {
            ConfigError::Validation(format!("invalid static prefix '{}': {e}", self.prefix))
        })?;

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
        };

        Ok((prefix, dest))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectProtoConfig {
    pub name: String,
    pub table: String,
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
    vec!["lo".to_string()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipeProtoConfig {
    pub name: String,
    pub table: String,
    pub peer_table: String,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgpProtoConfig {
    pub name: String,
    pub table: String,
    pub local_as: u32,
    pub peer_as: u32,
    pub peer_addr: IpAddr,
    #[serde(default = "default_bgp_port")]
    pub peer_port: u16,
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
    pub import_limit: Option<ChannelLimit>,
    pub import_filter: Option<String>,
    pub export_filter: Option<String>,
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
    pub gateway: Ipv4Addr,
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
    #[serde(default)]
    pub broadcast: bool,
    /// Optional explicit broadcast subnet mask (e.g. `255.255.254.0`); if omitted, allows any non-zero mask.
    pub network_mask: Option<Ipv4Addr>,
    #[serde(default)]
    pub bfd: bool,
    #[serde(default)]
    pub stubs: Vec<OspfStubEntryConfig>,
    #[serde(default)]
    pub peers: Vec<OspfPeerEntryConfig>,
    pub import_filter: Option<String>,
    /// Optional export filter enabling Type-5 AS-External LSA redistribution into OSPF.
    pub export_filter: Option<String>,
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
        Ok(RoaRecord {
            prefix,
            max_len: self.max_len,
            asn: self.asn,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpkiProtoConfig {
    pub name: String,
    pub table: String,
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
    pub filename: String,
    #[serde(default = "default_mrt_period")]
    pub period_secs: u64,
}

fn default_mrt_period() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BmpProtoConfig {
    pub name: String,
    pub table: String,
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
    #[serde(default = "default_kernel_table")]
    pub kernel_table: u32,
    #[serde(default = "default_kernel_pref")]
    pub preference: u16,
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

fn default_kernel_table() -> u32 {
    RT_TABLE_MAIN
}

fn default_kernel_pref() -> u16 {
    10
}

impl IrisConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)?;
        Self::from_toml_str(&text)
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
                DslFilter::compile(fname, script, fcfg.default_action, None).map_err(|e| {
                    ConfigError::Validation(format!("DSL error in filter '{fname}': {e}"))
                })?;
            }
            for r in &fcfg.rules {
                if let Some(ref p) = r.match_prefix {
                    NetAddr::from_str(p).map_err(|e| {
                        ConfigError::Validation(format!(
                            "invalid match_prefix '{p}' in filter '{fname}': {e}"
                        ))
                    })?;
                }
            }
        }

        let mut proto_names = HashSet::new();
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
            match p {
                ProtocolConfig::Static(s) => {
                    for r in &s.routes {
                        r.to_prefix_and_dest()?;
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
                    if table_families[pipe.table.as_str()] != peer_fam {
                        return Err(ConfigError::Validation(format!(
                            "pipe '{}' table '{}' and peer_table '{}' have different address families",
                            pipe.name, pipe.table, pipe.peer_table
                        )));
                    }
                }
                ProtocolConfig::Bgp(bgp) => {
                    if let Some(ref igp) = bgp.igp_table {
                        if !table_families.contains_key(igp.as_str()) {
                            return Err(ConfigError::Validation(format!(
                                "bgp '{}' references unknown igp_table '{igp}'",
                                bgp.name
                            )));
                        }
                    }
                }
                ProtocolConfig::Ospf(ospf) => {
                    if ospf.bind_addr.is_none() && ospf.raw_local_ip.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "ospf '{}' must configure either bind_addr (UDP) or raw_local_ip (Raw IP 89)",
                            ospf.name
                        )));
                    }
                    for stub in &ospf.stubs {
                        Ipv4Net::from_str(&stub.prefix).map_err(|e| {
                            ConfigError::Validation(format!(
                                "ospf '{}' invalid stub prefix '{}': {e}",
                                ospf.name, stub.prefix
                            ))
                        })?;
                    }
                }
                ProtocolConfig::Aggregator(agg) => {
                    for s in &agg.summaries {
                        NetAddr::from_str(&s.prefix).map_err(|e| {
                            ConfigError::Validation(format!(
                                "aggregator '{}' invalid summary prefix '{}': {e}",
                                agg.name, s.prefix
                            ))
                        })?;
                    }
                }
                ProtocolConfig::Rpki(rpki) => {
                    for r in &rpki.static_roas {
                        r.to_record()?;
                    }
                }
                ProtocolConfig::Direct(_)
                | ProtocolConfig::Bfd(_)
                | ProtocolConfig::Mrt(_)
                | ProtocolConfig::Bmp(_)
                | ProtocolConfig::Babel(_)
                | ProtocolConfig::Kernel(_) => {}
            }
        }

        Ok(())
    }

    fn check_filter_ref(&self, proto: &str, name: Option<&str>) -> Result<(), ConfigError> {
        if let Some(fname) = name {
            if !self.filters.contains_key(fname) {
                return Err(ConfigError::Validation(format!(
                    "protocol '{proto}' references unknown filter '{fname}'"
                )));
            }
        }
        Ok(())
    }

    /// Computes a deterministic canonical fingerprint for a protocol including its referenced filters.
    pub fn protocol_fingerprint(&self, proto: &ProtocolConfig) -> String {
        let mut s = toml::to_string(proto).unwrap_or_default();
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

    /// Compiles a named filter (DSL script or structured rule chain; defaults to `AcceptAllFilter`).
    pub fn build_filter(
        &self,
        name: Option<&str>,
        roa_table: Option<RoaTable>,
    ) -> Result<Arc<dyn RouteFilter>, ConfigError> {
        let Some(fname) = name else {
            return Ok(Arc::new(AcceptAllFilter));
        };
        let cfg = self
            .filters
            .get(fname)
            .ok_or_else(|| ConfigError::Validation(format!("unknown filter '{fname}'")))?;

        if let Some(ref script) = cfg.script {
            let dsl = DslFilter::compile(fname, script, cfg.default_action, roa_table).map_err(
                |e| ConfigError::Validation(format!("DSL error in filter '{fname}': {e}")),
            )?;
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
}
