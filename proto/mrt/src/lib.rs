//! RFC 6396 MRT (`TABLE_DUMP_V2`) binary routing table snapshot exporter.
//!
//! Produces standard binary MRT dump files compatible with `bgpdump` and `mrtparse`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use iris_bgp::packet::{
    ATTR_FLAG_OPTIONAL, ATTR_MP_REACH_NLRI, BgpCodecOpts, PathAttribute, UpdateMessage,
    encode_message_opts,
};
use iris_bgp::record::{attributes_of, next_hop_of};
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_rib::{ChannelConfig, PrefixRoutes, RoutingTableHandle};
use iris_types::{ExtAttrKey, ExtAttrValue, NetAddr, ProtoClass, RouteSource, as_path_first_as};
use tokio::fs::File;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

pub const MRT_TYPE_TABLE_DUMP_V2: u16 = 13;
pub const MRT_SUBTYPE_PEER_INDEX_TABLE: u16 = 1;
pub const MRT_SUBTYPE_RIB_IPV4_UNICAST: u16 = 2;
pub const MRT_SUBTYPE_RIB_IPV6_UNICAST: u16 = 4;
/// RFC 8050: the same records with a path identifier in each entry.
pub const MRT_SUBTYPE_RIB_IPV4_UNICAST_ADDPATH: u16 = 8;
pub const MRT_SUBTYPE_RIB_IPV6_UNICAST_ADDPATH: u16 = 10;

/// Wraps a payload with a 12-byte RFC 6396 MRT Common Header.
pub fn encode_mrt_record(timestamp: u32, mrt_type: u16, subtype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&mrt_type.to_be_bytes());
    out.extend_from_slice(&subtype.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// The key of the peer that all routes from elsewhere are listed under (MRT-4)
const NON_BGP_PEER_KEY: &str = "__iris_non_bgp__";

/// Encodes a table as RFC 6396 `TABLE_DUMP_V2` a few routes at a time. The list of peers belongs
/// at the beginning of the file, but is only known at the end.
pub struct TableDump {
    collector_id: Ipv4Addr,
    /// For iBGP peers without `BgpPeerAs` in their routes (REV-19 / MRT-1)
    local_as: u32,
    timestamp: u32,
    peer_index: HashMap<String, u16>,
    peers: Vec<(IpAddr, Ipv4Addr, u32)>,
    sequence: u32,
}

impl TableDump {
    pub fn new(collector_id: Ipv4Addr, local_as: u32) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        Self {
            collector_id,
            local_as,
            timestamp: now.unwrap_or_default().as_secs() as u32,
            peer_index: HashMap::new(),
            peers: Vec::new(),
            sequence: 0,
        }
    }

    /// The record with all peers that the routes so far have come from
    pub fn peer_table(&self, view_name: &str) -> Vec<u8> {
        // Encode PEER_INDEX_TABLE (Type 13, Subtype 1)
        let mut pit = Vec::new();
        pit.extend_from_slice(&self.collector_id.octets());
        let view_bytes = view_name.as_bytes();
        pit.extend_from_slice(&(view_bytes.len() as u16).to_be_bytes());
        pit.extend_from_slice(view_bytes);
        pit.extend_from_slice(&(self.peers.len() as u16).to_be_bytes());
        for (peer_ip, peer_bgp_id, peer_as) in &self.peers {
            match peer_ip {
                IpAddr::V4(v4) => {
                    pit.push(0x02); // Peer Type: IPv4 (bit 0 = 0) + 4-byte ASN (bit 1 = 1)
                    pit.extend_from_slice(&peer_bgp_id.octets());
                    pit.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    pit.push(0x03); // Peer Type: IPv6 (bit 0 = 1) + 4-byte ASN (bit 1 = 1)
                    pit.extend_from_slice(&peer_bgp_id.octets());
                    pit.extend_from_slice(&v6.octets());
                }
            }
            pit.extend_from_slice(&peer_as.to_be_bytes());
        }

        encode_mrt_record(
            self.timestamp,
            MRT_TYPE_TABLE_DUMP_V2,
            MRT_SUBTYPE_PEER_INDEX_TABLE,
            &pit,
        )
    }

    fn add_peers(&mut self, routes: &[PrefixRoutes]) {
        for pr in routes {
            for r in &pr.routes {
                if r.attrs.source != RouteSource::Bgp {
                    if !self.peer_index.contains_key(NON_BGP_PEER_KEY) {
                        let idx = self.peers.len() as u16;
                        self.peer_index.insert(NON_BGP_PEER_KEY.to_string(), idx);
                        self.peers.push((
                            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                            Ipv4Addr::UNSPECIFIED,
                            0,
                        ));
                    }
                    continue;
                }
                if !self.peer_index.contains_key(r.source.proto_name.as_str()) {
                    let idx = self.peers.len() as u16;
                    self.peer_index.insert(r.source.proto_name.to_string(), idx);
                    let peer_ip = r.attrs.from.unwrap_or(IpAddr::V4(self.collector_id));
                    let peer_bgp_id = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpPeerRouterId) {
                        Some(ExtAttrValue::Ipv4(rid)) => *rid,
                        _ => match peer_ip {
                            IpAddr::V4(v4) => v4,
                            IpAddr::V6(_) => self.collector_id,
                        },
                    };
                    // MRT-1 / REV-19: Prefer exact negotiated `BgpPeerAs`; otherwise on iBGP use
                    // `local_as` (not 0!), and on eBGP infer from leftmost AS_PATH.
                    let is_ebgp = !matches!(
                        r.attrs.ext_attrs.get(&ExtAttrKey::BgpIsEbgp),
                        Some(ExtAttrValue::Bool(false))
                    );
                    let peer_as = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpPeerAs) {
                        Some(ExtAttrValue::U32(asn)) => *asn,
                        _ if is_ebgp => match r.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
                            Some(ExtAttrValue::AsPath(path)) => as_path_first_as(path).unwrap_or(0),
                            _ => 0,
                        },
                        _ => self.local_as,
                    };
                    self.peers.push((peer_ip, peer_bgp_id, peer_as));
                }
            }
        }
    }

    /// The records of the next routes
    pub fn add_routes(&mut self, routes: &[PrefixRoutes]) -> Vec<u8> {
        self.add_peers(routes);
        let mut out = Vec::new();
        // Each prefix becomes RIB_IPV4_UNICAST or RIB_IPV6_UNICAST.
        for pr in routes {
            let (subtype, addpath_subtype) = match pr.prefix {
                NetAddr::V4(_) => (
                    MRT_SUBTYPE_RIB_IPV4_UNICAST,
                    MRT_SUBTYPE_RIB_IPV4_UNICAST_ADDPATH,
                ),
                NetAddr::V6(_) | NetAddr::V6From(..) => (
                    MRT_SUBTYPE_RIB_IPV6_UNICAST,
                    MRT_SUBTYPE_RIB_IPV6_UNICAST_ADDPATH,
                ),
            };
            let mut body = Vec::new();
            body.extend_from_slice(&self.sequence.to_be_bytes());
            match pr.prefix {
                NetAddr::V4(v4) => {
                    let plen = v4.prefix_len();
                    let nbytes = usize::from(plen).div_ceil(8);
                    body.push(plen);
                    body.extend_from_slice(&v4.network().octets()[..nbytes]);
                }
                NetAddr::V6(v6) | NetAddr::V6From(v6, _) => {
                    let plen = v6.prefix_len();
                    let nbytes = usize::from(plen).div_ceil(8);
                    body.push(plen);
                    body.extend_from_slice(&v6.network().octets()[..nbytes]);
                }
            }
            // MRT-3: Pre-encode entries so any route with oversized attributes (> 4096B) is skipped
            // cleanly instead of emitting a corrupt empty-attribute RIB entry.
            let mut plain: Vec<(u16, u32, u32, Vec<u8>)> = Vec::with_capacity(pr.routes.len());
            let mut addpath = Vec::new();
            for r in &pr.routes {
                let Some(raw_attrs) = serialize_route_bgp_attrs(r) else {
                    warn!(prefix = %pr.prefix, proto = %r.source.proto_name, "MRT-3: skipping route with oversized BGP attributes");
                    continue;
                };
                let peer_key = if r.attrs.source == RouteSource::Bgp {
                    r.source.proto_name.as_str()
                } else {
                    NON_BGP_PEER_KEY
                };
                let pidx = *self.peer_index.get(peer_key).unwrap_or(&0);
                let orig_ts = r
                    .last_modified
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as u32;
                let path_id = if r.attrs.source == RouteSource::Bgp {
                    r.source.path_id as u32
                } else {
                    0
                };
                let entries = if path_id == 0 {
                    &mut plain
                } else {
                    &mut addpath
                };
                entries.push((pidx, orig_ts, path_id, raw_attrs));
            }

            for (subtype, entries) in [(subtype, plain), (addpath_subtype, addpath)] {
                if entries.is_empty() {
                    continue;
                }
                let mut record = body.clone();
                record.extend_from_slice(&(entries.len() as u16).to_be_bytes());
                for (pidx, orig_ts, path_id, raw_attrs) in entries {
                    record.extend_from_slice(&pidx.to_be_bytes());
                    record.extend_from_slice(&orig_ts.to_be_bytes());
                    if subtype == addpath_subtype {
                        record.extend_from_slice(&path_id.to_be_bytes());
                    }
                    record.extend_from_slice(&(raw_attrs.len() as u16).to_be_bytes());
                    record.extend_from_slice(&raw_attrs);
                }
                out.extend_from_slice(&encode_mrt_record(
                    self.timestamp,
                    MRT_TYPE_TABLE_DUMP_V2,
                    subtype,
                    &record,
                ));
            }
            self.sequence = self.sequence.wrapping_add(1);
        }
        out
    }
}

/// Extracts raw RFC 4271 + RFC 6396 §4.3.4 Path Attributes bytes for MRT RIB entry embedding.
/// Returns `None` if attribute encoding exceeds the limit of a BGP message (MRT-3).
fn serialize_route_bgp_attrs(route: &iris_types::RouteEntry) -> Option<Vec<u8>> {
    let mut attrs = attributes_of(route);
    match (route.prefix, next_hop_of(route)) {
        (NetAddr::V4(_), Some(IpAddr::V4(gw))) => {
            attrs.push(PathAttribute::NextHop(gw));
        }
        (NetAddr::V6(_), Some(IpAddr::V6(v6))) => {
            // RFC 6396 §4.3.4: Inside RIB_IPV6_UNICAST, MP_REACH_NLRI (type 14) MUST be
            // abbreviated to ONLY `[nh_len (16), nexthop (16 bytes)]` (no AFI/SAFI/Reserved/NLRI).
            let mut abbr = Vec::with_capacity(17);
            abbr.push(16u8);
            abbr.extend_from_slice(&v6.octets());
            attrs.push(PathAttribute::Unknown {
                flags: ATTR_FLAG_OPTIONAL,
                type_code: ATTR_MP_REACH_NLRI,
                data: abbr,
            });
        }
        _ => {}
    }
    // Reuse BGP UPDATE encoder to get exact RFC 4271 attribute wire bytes
    let dummy_upd = iris_bgp::BgpMessage::Update(UpdateMessage {
        withdrawn_routes: Vec::new(),
        withdrawn_path_ids: Vec::new(),
        attributes: attrs,
        nlri: Vec::new(),
        nlri_path_ids: Vec::new(),
    });
    let opts = BgpCodecOpts::new(true, false).with_extended_messages(true);
    if let Ok(frame) = encode_message_opts(&dummy_upd, opts) {
        // BGP header (19) + withdrawn_len (2) + attr_len (2) = 23
        if frame.len() >= 23 {
            return Some(frame[23..].to_vec());
        }
    }
    None
}

/// MRT-2: Expands MRT filename templates (`%Y`, `%m`, `%d`, `%H`, `%M`, `%S`, `%N`, `%%`)
/// using pure-Rust UTC civil calendar conversion (Howard Hinnant's algorithm, zero external crates).
pub fn format_mrt_filename(
    template: &std::path::Path,
    table_name: &str,
    now: SystemTime,
) -> PathBuf {
    let raw = template.to_string_lossy();
    if !raw.contains('%') {
        return template.to_path_buf();
    }
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Civil date from Unix epoch days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    let mut out = String::with_capacity(raw.len() + 16);
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('Y') => out.push_str(&format!("{year:04}")),
                Some('m') => out.push_str(&format!("{month:02}")),
                Some('d') => out.push_str(&format!("{day:02}")),
                Some('H') => out.push_str(&format!("{hour:02}")),
                Some('M') => out.push_str(&format!("{min:02}")),
                Some('S') => out.push_str(&format!("{sec:02}")),
                Some('N') => out.push_str(table_name),
                Some('%') => out.push('%'),
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    PathBuf::from(out)
}

#[derive(Debug, Clone)]
pub struct MrtConfig {
    pub name: String,
    pub table: String,
    pub filename: PathBuf,
    pub period_secs: u64,
    /// Optional local ASN used for iBGP peers in `PEER_INDEX_TABLE` (REV-19).
    pub local_as: Option<u32>,
}

pub struct MrtProtocol {
    cfg: MrtConfig,
}

impl MrtProtocol {
    pub fn new(cfg: MrtConfig) -> Self {
        Self { cfg }
    }
}

/// A file that must not stay
struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Writes one file with the whole table.
async fn dump(
    cfg: MrtConfig,
    table: RoutingTableHandle,
    router_id: Ipv4Addr,
) -> anyhow::Result<()> {
    let dest = format_mrt_filename(&cfg.filename, &cfg.table, SystemTime::now());
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let sibling = |suffix: &str| {
        let mut name = dest
            .file_name()
            .unwrap_or("iris.mrt".as_ref())
            .to_os_string();
        name.push(suffix);
        Temporary(dest.with_file_name(name))
    };
    // Whoever reads the file never sees half of it.
    let (routes, whole) = (sibling(".routes.tmp"), sibling(".tmp"));
    let (prefixes, bytes) = write_dump(&cfg, table, router_id, &routes.0, &whole.0).await?;
    tokio::fs::rename(&whole.0, &dest).await?;
    info!(
        protocol = %cfg.name,
        file = %dest.display(),
        prefixes,
        bytes,
        "wrote MRT TABLE_DUMP_V2 snapshot"
    );
    Ok(())
}

/// Returns the number of prefixes and bytes.
async fn write_dump(
    cfg: &MrtConfig,
    table: RoutingTableHandle,
    router_id: Ipv4Addr,
    routes_path: &Path,
    whole_path: &Path,
) -> anyhow::Result<(usize, u64)> {
    let mut dump = TableDump::new(router_id, cfg.local_as.unwrap_or(0));
    let mut prefixes = 0;
    let mut routes_file = File::create(routes_path).await?;
    let mut walk = table.walk(None);
    while let Some(mut routes) = walk.next().await? {
        // The format has no place for a source prefix.
        routes.retain(|r| r.prefix.source().is_none());
        prefixes += routes.len();
        routes_file.write_all(&dump.add_routes(&routes)).await?;
    }
    routes_file.flush().await?;
    let mut routes_file = File::open(routes_path).await?;
    let mut whole = File::create(whole_path).await?;
    let peers = dump.peer_table(&cfg.table);
    whole.write_all(&peers).await?;
    let bytes = tokio::io::copy(&mut routes_file, &mut whole).await?;
    whole.flush().await?;
    Ok((prefixes, peers.len() as u64 + bytes))
}

#[async_trait]
impl Protocol for MrtProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Mrt
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: self.cfg.name.clone(),
            export_enabled: false,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let mut dump_count = 0u64;
        let mut ticker = tokio::time::interval(Duration::from_secs(self.cfg.period_secs.max(5)));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        ticker.tick().await;
        let start = || async {
            let Some(table) = ctx.tables.get(&self.cfg.table).await else {
                anyhow::bail!("table '{}' not found", self.cfg.table);
            };
            dump(self.cfg.clone(), table, ctx.router_id).await
        };
        // The dump that is being written, and those who want to know when it is done
        let mut running: Option<Pin<Box<_>>> = None;
        let mut waiting: Vec<oneshot::Sender<Result<(), String>>> = Vec::new();

        loop {
            let is_idle = running.is_none();
            let done = async {
                match &mut running {
                    Some(dump) => dump.await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.cfg.name, "MRT dumper cancelled");
                    break;
                }
                result = done => {
                    let result: anyhow::Result<()> = result;
                    running = None;
                    match &result {
                        Ok(()) => dump_count += 1,
                        Err(err) => warn!(protocol = %self.cfg.name, error = %err, "MRT dump failed"),
                    }
                    let result = result.map_err(|e| e.to_string());
                    for reply in waiting.drain(..) {
                        let _ = reply.send(result.clone());
                    }
                }
                _ = ticker.tick(), if is_idle => running = Some(Box::pin(start())),
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let _ = reply.send(ProtoStatus {
                                name: self.cfg.name.clone(),
                                class: ProtoClass::Mrt,
                                table: self.cfg.table.clone(),
                                state: ProtoState::Up,
                                info: format!("{} ({dump_count} dumps)", self.cfg.filename.display()),
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => {
                            waiting.push(reply);
                            if running.is_none() {
                                running = Some(Box::pin(start()));
                            }
                        }
                        Some(ProtoCmd::Shutdown) | None => break,
                    }
                }
            }
        }
        drop(running);

        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{Nexthop, RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId};
    use std::str::FromStr;
    use std::sync::Arc;

    fn encode(local_as: u32, routes: &[PrefixRoutes]) -> Vec<u8> {
        let mut dump = TableDump::new(Ipv4Addr::new(10, 0, 0, 1), local_as);
        // The parts of a dump make up the same file as all at once.
        let parts = routes.chunks(1).map(|part| dump.add_routes(part));
        let records = parts.collect::<Vec<_>>().concat();
        [dump.peer_table("main4"), records].concat()
    }

    #[test]
    fn encodes_valid_mrt_table_dump_v2_headers() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let mut attrs = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into()),
        );
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![iris_types::AsPathSegment::AsSequence(vec![65002])]),
        );
        let routes = vec![PrefixRoutes {
            prefix: pfx,
            routes: vec![RouteEntry::new(
                pfx,
                RouteSourceId::new("bgp1", 0),
                Arc::new(attrs),
            )],
        }];

        let bytes = encode(0, &routes);
        // First record is Type 13 (TABLE_DUMP_V2), Subtype 1 (PEER_INDEX_TABLE)
        assert!(bytes.len() > 24);
        assert_eq!(
            u16::from_be_bytes([bytes[4], bytes[5]]),
            MRT_TYPE_TABLE_DUMP_V2
        );
        assert_eq!(
            u16::from_be_bytes([bytes[6], bytes[7]]),
            MRT_SUBTYPE_PEER_INDEX_TABLE
        );
        let pit_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        let second_off = 12 + pit_len;
        assert_eq!(
            u16::from_be_bytes([bytes[second_off + 4], bytes[second_off + 5]]),
            MRT_TYPE_TABLE_DUMP_V2
        );
        assert_eq!(
            u16::from_be_bytes([bytes[second_off + 6], bytes[second_off + 7]]),
            MRT_SUBTYPE_RIB_IPV4_UNICAST
        );
    }

    #[test]
    fn rfc8050_paths_of_one_peer_keep_their_identifiers() {
        let prefix = NetAddr::from_str("192.0.2.0/24").unwrap();
        let route = |path_id| {
            let attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
            RouteEntry::new(prefix, RouteSourceId::new("bgp1", path_id), Arc::new(attrs))
        };
        let routes = [PrefixRoutes {
            prefix,
            routes: vec![route(0), route(7), route(9)],
        }];
        let dump = encode(0, &routes);
        let mut records = Vec::new();
        let mut rest = &dump[..];
        while !rest.is_empty() {
            let len = u32::from_be_bytes(rest[8..12].try_into().unwrap()) as usize;
            records.push((u16::from_be_bytes([rest[6], rest[7]]), &rest[12..12 + len]));
            rest = &rest[12 + len..];
        }
        let subtypes: Vec<u16> = records.iter().map(|r| r.0).collect();
        assert_eq!(subtypes, [1, 2, 8]);
        // Sequence (4), prefix (4), then the number of entries.
        let paths = records[2].1;
        assert_eq!(paths[8..10], [0, 2]);
        // Peer (2), time (4), path identifier (4), attribute length (2).
        assert_eq!(paths[16..20], [0, 0, 0, 7]);
        let next = 22 + usize::from(u16::from_be_bytes([paths[20], paths[21]]));
        assert_eq!(paths[next + 6..next + 10], [0, 0, 0, 9]);
    }

    #[test]
    fn encodes_rfc6396_abbreviated_ipv6_mp_reach_nlri() {
        let pfx = NetAddr::from_str("2001:db8:1::/48").unwrap();
        let nh: IpAddr = "2001:db8::1".parse().unwrap();
        let mut attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpNextHop, ExtAttrValue::Ip(nh));
        let rt = RouteEntry::new(pfx, RouteSourceId::new("bgp6", 0), Arc::new(attrs));

        let raw = serialize_route_bgp_attrs(&rt).expect("valid attrs");
        // Locate optional MP_REACH_NLRI (0x80, 14, len=17, nh_len=16, <16-byte IPv6>)
        let mut expected_mp = vec![ATTR_FLAG_OPTIONAL, ATTR_MP_REACH_NLRI, 17, 16];
        let IpAddr::V6(v6) = nh else { unreachable!() };
        expected_mp.extend_from_slice(&v6.octets());
        assert!(
            raw.windows(expected_mp.len())
                .any(|w| w == expected_mp.as_slice()),
            "expected RFC 6396 §4.3.4 abbreviated MP_REACH_NLRI in MRT attrs"
        );
    }

    #[test]
    fn mrt2_expands_strftime_and_table_placeholders() {
        // 2026-03-15 12:34:56 UTC = 1773578096
        let ts = UNIX_EPOCH + Duration::from_secs(1_773_578_096);
        let formatted = format_mrt_filename(
            std::path::Path::new("/var/log/mrt/%N-%Y%m%d-%H%M%S.mrt"),
            "main4",
            ts,
        );
        assert_eq!(
            formatted,
            PathBuf::from("/var/log/mrt/main4-20260315-123456.mrt")
        );
    }

    #[test]
    fn rev19_ibgp_peer_in_mrt_uses_local_as_not_zero() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let mut attrs = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into()),
        );
        attrs.from = Some("192.0.2.1".parse().unwrap());
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpIsEbgp, ExtAttrValue::Bool(false));
        let routes = vec![PrefixRoutes {
            prefix: pfx,
            routes: vec![RouteEntry::new(
                pfx,
                RouteSourceId::new("ibgp1", 0),
                Arc::new(attrs),
            )],
        }];
        let bytes = encode(65001, &routes);
        let pit_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        let pit = &bytes[12..12 + pit_len];
        // Last 4 bytes of single-peer PEER_INDEX_TABLE are the 4-byte Peer AS
        let peer_as = u32::from_be_bytes(pit[pit.len() - 4..].try_into().unwrap());
        assert_eq!(
            peer_as, 65001,
            "REV-19: iBGP peer AS in MRT must be local_as, not 0"
        );
    }
}
