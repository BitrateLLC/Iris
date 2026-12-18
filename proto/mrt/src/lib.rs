//! RFC 6396 MRT (`TABLE_DUMP_V2`) binary routing table snapshot exporter.
//!
//! Analogous to BIRD's `proto/mrt`. Produces standard binary MRT dump files
//! compatible with `bgpdump` and `mrtparse`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_proto_bgp::packet::{
    ATTR_FLAG_OPTIONAL, ATTR_MP_REACH_NLRI, BgpOrigin, PathAttribute, UpdateMessage,
    encode_message,
};
use iris_rib::{ChannelConfig, PrefixRoutes};
use iris_types::{
    ExtAttrKey, ExtAttrValue, NetAddr, ProtoClass, RouteDest, RouteSource, as_path_first_as,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

pub const MRT_TYPE_TABLE_DUMP_V2: u16 = 13;
pub const MRT_SUBTYPE_PEER_INDEX_TABLE: u16 = 1;
pub const MRT_SUBTYPE_RIB_IPV4_UNICAST: u16 = 2;
pub const MRT_SUBTYPE_RIB_IPV6_UNICAST: u16 = 4;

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

/// Encodes a routing table snapshot as a complete RFC 6396 `TABLE_DUMP_V2` binary stream.
pub fn encode_table_dump_v2(
    collector_id: Ipv4Addr,
    view_name: &str,
    routes: &[PrefixRoutes],
) -> Vec<u8> {
    encode_table_dump_v2_with_as(collector_id, view_name, 0, routes)
}

/// Encodes an RFC 6396 `TABLE_DUMP_V2` stream, using `local_as` for iBGP peers when `BgpPeerAs`
/// is not present on the route attributes (REV-19 / MRT-1).
pub fn encode_table_dump_v2_with_as(
    collector_id: Ipv4Addr,
    view_name: &str,
    local_as: u32,
    routes: &[PrefixRoutes],
) -> Vec<u8> {
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;

    // 1. Collect unique peers: BIRD-style single empty peer (0.0.0.0 / AS0) for all non-BGP routes
    // (MRT-4), and per-BGP-peer entries keyed by proto_name (MRT-1).
    let mut peer_index: HashMap<String, u16> = HashMap::new();
    let mut peers: Vec<(IpAddr, Ipv4Addr, u32)> = Vec::new();
    const NON_BGP_PEER_KEY: &str = "__iris_non_bgp__";
    for pr in routes {
        for r in &pr.routes {
            if r.attrs.source != RouteSource::Bgp {
                if !peer_index.contains_key(NON_BGP_PEER_KEY) {
                    let idx = peers.len() as u16;
                    peer_index.insert(NON_BGP_PEER_KEY.to_string(), idx);
                    peers.push((IpAddr::V4(Ipv4Addr::UNSPECIFIED), Ipv4Addr::UNSPECIFIED, 0));
                }
                continue;
            }
            if !peer_index.contains_key(&r.source.proto_name) {
                let idx = peers.len() as u16;
                peer_index.insert(r.source.proto_name.clone(), idx);
                let peer_ip = r.attrs.from.unwrap_or(IpAddr::V4(collector_id));
                let peer_bgp_id = match r.attrs.ext_attrs.get(&ExtAttrKey::BgpPeerRouterId) {
                    Some(ExtAttrValue::Ipv4(rid)) => *rid,
                    _ => match peer_ip {
                        IpAddr::V4(v4) => v4,
                        IpAddr::V6(_) => collector_id,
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
                    _ => local_as,
                };
                peers.push((peer_ip, peer_bgp_id, peer_as));
            }
        }
    }

    // 2. Encode PEER_INDEX_TABLE (Type 13, Subtype 1)
    let mut pit = Vec::new();
    pit.extend_from_slice(&collector_id.octets());
    let view_bytes = view_name.as_bytes();
    pit.extend_from_slice(&(view_bytes.len() as u16).to_be_bytes());
    pit.extend_from_slice(view_bytes);
    pit.extend_from_slice(&(peers.len() as u16).to_be_bytes());
    for (peer_ip, peer_bgp_id, peer_as) in &peers {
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

    let mut dump = encode_mrt_record(
        now_ts,
        MRT_TYPE_TABLE_DUMP_V2,
        MRT_SUBTYPE_PEER_INDEX_TABLE,
        &pit,
    );

    // 3. Encode each prefix as RIB_IPV4_UNICAST or RIB_IPV6_UNICAST
    for (seq, pr) in routes.iter().enumerate() {
        let subtype = match pr.prefix {
            NetAddr::V4(_) => MRT_SUBTYPE_RIB_IPV4_UNICAST,
            NetAddr::V6(_) => MRT_SUBTYPE_RIB_IPV6_UNICAST,
        };
        let mut body = Vec::new();
        body.extend_from_slice(&(seq as u32).to_be_bytes());
        match pr.prefix {
            NetAddr::V4(v4) => {
                let plen = v4.prefix_len();
                let nbytes = usize::from(plen).div_ceil(8);
                body.push(plen);
                body.extend_from_slice(&v4.network().octets()[..nbytes]);
            }
            NetAddr::V6(v6) => {
                let plen = v6.prefix_len();
                let nbytes = usize::from(plen).div_ceil(8);
                body.push(plen);
                body.extend_from_slice(&v6.network().octets()[..nbytes]);
            }
        }
        // MRT-3: Pre-encode entries so any route with oversized attributes (> 4096B) is skipped
        // cleanly instead of emitting a corrupt empty-attribute RIB entry.
        let mut encoded_entries: Vec<(u16, u32, Vec<u8>)> = Vec::with_capacity(pr.routes.len());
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
            let pidx = *peer_index.get(peer_key).unwrap_or(&0);
            let orig_ts = r
                .last_modified
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32;
            encoded_entries.push((pidx, orig_ts, raw_attrs));
        }
        if encoded_entries.is_empty() {
            continue;
        }
        body.extend_from_slice(&(encoded_entries.len() as u16).to_be_bytes());
        for (pidx, orig_ts, raw_attrs) in encoded_entries {
            body.extend_from_slice(&pidx.to_be_bytes());
            body.extend_from_slice(&orig_ts.to_be_bytes());
            body.extend_from_slice(&(raw_attrs.len() as u16).to_be_bytes());
            body.extend_from_slice(&raw_attrs);
        }

        dump.extend_from_slice(&encode_mrt_record(
            now_ts,
            MRT_TYPE_TABLE_DUMP_V2,
            subtype,
            &body,
        ));
    }

    dump
}

/// Extracts raw RFC 4271 + RFC 6396 §4.3.4 Path Attributes bytes for MRT RIB entry embedding.
/// Returns `None` if attribute encoding exceeds BGP 4096-byte limit (MRT-3).
fn serialize_route_bgp_attrs(route: &iris_types::RouteEntry) -> Option<Vec<u8>> {
    let origin = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpOrigin) {
        Some(ExtAttrValue::U32(1)) => BgpOrigin::Egp,
        Some(ExtAttrValue::U32(2)) => BgpOrigin::Incomplete,
        _ => BgpOrigin::Igp,
    };
    let mut attrs = vec![PathAttribute::Origin(origin)];
    let as_path = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
        Some(ExtAttrValue::AsPath(segs)) => segs.clone(),
        _ => Vec::new(),
    };
    attrs.push(PathAttribute::AsPath(as_path));

    // Prefer original BGP NEXT_HOP ext attr over recursively resolved IGP gateway
    let bgp_nh: Option<IpAddr> = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHop) {
        Some(ExtAttrValue::Ip(ip)) => Some(*ip),
        Some(ExtAttrValue::Ipv4(v4)) => Some(IpAddr::V4(*v4)),
        _ => match &route.attrs.dest {
            RouteDest::Unicast(nhs) => nhs.first().and_then(|n| n.gateway),
            _ => None,
        },
    };
    match (route.prefix, bgp_nh) {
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
    if let Some(ExtAttrValue::U32(lp)) = route.attrs.ext_attrs.get(&ExtAttrKey::BgpLocalPref) {
        attrs.push(PathAttribute::LocalPref(*lp));
    }
    if let Some(ExtAttrValue::U32(med)) = route.attrs.ext_attrs.get(&ExtAttrKey::BgpMed) {
        attrs.push(PathAttribute::Med(*med));
    }
    if let Some(ExtAttrValue::Bool(true)) =
        route.attrs.ext_attrs.get(&ExtAttrKey::BgpAtomicAggregate)
    {
        attrs.push(PathAttribute::AtomicAggregate);
    }
    if let Some(ExtAttrValue::Aggregator(asn, id)) =
        route.attrs.ext_attrs.get(&ExtAttrKey::BgpAggregator)
    {
        attrs.push(PathAttribute::Aggregator { asn: *asn, ip: *id });
    }
    if let Some(ExtAttrValue::Communities(comms)) =
        route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity)
        && !comms.is_empty() {
            attrs.push(PathAttribute::Communities(comms.clone()));
        }
    if let Some(ExtAttrValue::ExtCommunities(ecomms)) =
        route.attrs.ext_attrs.get(&ExtAttrKey::BgpExtCommunity)
        && !ecomms.is_empty() {
            attrs.push(PathAttribute::ExtCommunities(ecomms.clone()));
        }
    if let Some(ExtAttrValue::LargeCommunities(lcomms)) =
        route.attrs.ext_attrs.get(&ExtAttrKey::BgpLargeCommunity)
        && !lcomms.is_empty() {
            attrs.push(PathAttribute::LargeCommunities(lcomms.clone()));
        }
    if let Some(ExtAttrValue::Ipv4(oid)) = route.attrs.ext_attrs.get(&ExtAttrKey::BgpOriginatorId) {
        attrs.push(PathAttribute::OriginatorId(*oid));
    }
    if let Some(ExtAttrValue::Ipv4List(cl)) = route.attrs.ext_attrs.get(&ExtAttrKey::BgpClusterList)
        && !cl.is_empty() {
            attrs.push(PathAttribute::ClusterList(cl.clone()));
        }
    if let Some(ExtAttrValue::RawAttrs(raw)) =
        route.attrs.ext_attrs.get(&ExtAttrKey::BgpUnknownTransitive)
    {
        for (flags, type_code, data) in raw {
            attrs.push(PathAttribute::Unknown {
                flags: *flags,
                type_code: *type_code,
                data: data.clone(),
            });
        }
    }
    // Reuse BGP UPDATE encoder to get exact RFC 4271 attribute wire bytes
    let dummy_upd = iris_proto_bgp::BgpMessage::Update(UpdateMessage {
        withdrawn_routes: Vec::new(),
        withdrawn_path_ids: Vec::new(),
        attributes: attrs,
        nlri: Vec::new(),
        nlri_path_ids: Vec::new(),
    });
    if let Ok(frame) = encode_message(&dummy_upd, true) {
        // BGP header (19) + withdrawn_len (2) + attr_len (2) = 23
        if frame.len() >= 23 {
            return Some(frame[23..].to_vec());
        }
    }
    None
}

/// MRT-2: Expands BIRD-style MRT filename templates (`%Y`, `%m`, `%d`, `%H`, `%M`, `%S`, `%N`, `%%`)
/// using pure-Rust UTC civil calendar conversion (Howard Hinnant's algorithm, zero external crates).
pub fn format_mrt_filename(template: &std::path::Path, table_name: &str, now: SystemTime) -> PathBuf {
    let raw = template.to_string_lossy();
    if !raw.contains('%') {
        return template.to_path_buf();
    }
    let secs = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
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

    async fn perform_dump(&self, ctx: &ProtocolContext) -> anyhow::Result<usize> {
        let Some(table) = ctx.tables.get(&self.cfg.table).await else {
            anyhow::bail!("table '{}' not found", self.cfg.table);
        };
        let routes = table.query_routes(None).await?;
        let bytes = encode_table_dump_v2_with_as(
            ctx.router_id,
            &self.cfg.table,
            self.cfg.local_as.unwrap_or(0),
            &routes,
        );
        let dest_path = format_mrt_filename(&self.cfg.filename, &self.cfg.table, SystemTime::now());
        if let Some(parent) = dest_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        // Atomic write: write to temporary sibling file, then rename into place
        let tmp_name = format!(
            "{}.tmp",
            dest_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("iris.mrt")
        );
        let tmp_path = dest_path.with_file_name(tmp_name);
        tokio::fs::write(&tmp_path, &bytes).await?;
        tokio::fs::rename(&tmp_path, &dest_path).await?;
        info!(
            protocol = %self.cfg.name,
            file = %dest_path.display(),
            prefixes = routes.len(),
            bytes = bytes.len(),
            "wrote MRT TABLE_DUMP_V2 snapshot"
        );
        Ok(routes.len())
    }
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
        ticker.tick().await;

        loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    debug!(protocol = %self.cfg.name, "MRT dumper cancelled");
                    break;
                }
                _ = ticker.tick() => {
                    match self.perform_dump(&ctx).await {
                        Ok(_) => dump_count += 1,
                        Err(err) => warn!(protocol = %self.cfg.name, error = %err, "MRT dump failed"),
                    }
                }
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
                            let res = self.perform_dump(&ctx).await.map(|_| {
                                dump_count += 1;
                            }).map_err(|e| e.to_string());
                            let _ = reply.send(res);
                        }
                        Some(ProtoCmd::Shutdown) | None => break,
                    }
                }
            }
        }

        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{Nexthop, RouteAttrs, RouteEntry, RouteSource, RouteSourceId};
    use std::str::FromStr;
    use std::sync::Arc;

    #[test]
    fn encodes_valid_mrt_table_dump_v2_headers() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let mut attrs = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())]),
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

        let bytes = encode_table_dump_v2(Ipv4Addr::new(10, 0, 0, 1), "master4", &routes);
        // First record is Type 13 (TABLE_DUMP_V2), Subtype 1 (PEER_INDEX_TABLE)
        assert!(bytes.len() > 24);
        assert_eq!(u16::from_be_bytes([bytes[4], bytes[5]]), MRT_TYPE_TABLE_DUMP_V2);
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
            raw.windows(expected_mp.len()).any(|w| w == expected_mp.as_slice()),
            "expected RFC 6396 §4.3.4 abbreviated MP_REACH_NLRI in MRT attrs"
        );
    }

    #[test]
    fn mrt2_expands_strftime_and_table_placeholders() {
        // 2026-03-15 12:34:56 UTC = 1773578096
        let ts = UNIX_EPOCH + Duration::from_secs(1_773_578_096);
        let formatted = format_mrt_filename(
            std::path::Path::new("/var/log/mrt/%N-%Y%m%d-%H%M%S.mrt"),
            "master4",
            ts,
        );
        assert_eq!(
            formatted,
            PathBuf::from("/var/log/mrt/master4-20260315-123456.mrt")
        );
    }

    #[test]
    fn rev19_ibgp_peer_in_mrt_uses_local_as_not_zero() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let mut attrs = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())]),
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
        let bytes = encode_table_dump_v2_with_as(
            Ipv4Addr::new(10, 0, 0, 1),
            "master4",
            65001,
            &routes,
        );
        let pit_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        let pit = &bytes[12..12 + pit_len];
        // Last 4 bytes of single-peer PEER_INDEX_TABLE are the 4-byte Peer AS
        let peer_as = u32::from_be_bytes(pit[pit.len() - 4..].try_into().unwrap());
        assert_eq!(peer_as, 65001, "REV-19: iBGP peer AS in MRT must be local_as, not 0");
    }
}
