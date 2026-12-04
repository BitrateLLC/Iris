//! BGP-4 Finite State Machine, iBGP Split-Horizon, RR, Graceful Restart, BFD, RPKI & Reactive IGP NHU.
//!
//! Analogous to BIRD's `proto/bgp/bgp.c` and `proto/bgp/attrs.c`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, ChannelLimit, RouteEvent, TableChangeEvent};
use iris_types::{
    AddrFamily, AsPathSegment, ExtAttrKey, ExtAttrValue, NetAddr, Nexthop, ProtoClass, RouteAttrs,
    RouteDest, RouteEntry, RouteSource, RouteSourceId, as_path_contains, as_path_len,
    as_path_prepend,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::packet::{
    AFI_IPV4, AFI_IPV6, AS_TRANS, ATTR_FLAG_OPTIONAL, ATTR_FLAG_PARTIAL, ATTR_FLAG_TRANSITIVE,
    BGP_VERSION, BgpCapability, BgpMessage, BgpOrigin, COMM_NO_ADVERTISE, COMM_NO_EXPORT,
    COMM_NO_EXPORT_SUBCONFED, NotificationMessage, OpenMessage, PathAttribute, SAFI_UNICAST,
    UpdateMessage, read_message, write_message,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BgpFsmState {
    Idle,
    Connect,
    Active,
    OpenSent,
    OpenConfirm,
    Established,
}

impl std::fmt::Display for BgpFsmState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Idle => "Idle",
            Self::Connect => "Connect",
            Self::Active => "Active",
            Self::OpenSent => "OpenSent",
            Self::OpenConfirm => "OpenConfirm",
            Self::Established => "Established",
        };
        write!(f, "{s}")
    }
}

/// Configuration for a single BGP peer session.
#[derive(Clone)]
pub struct BgpPeerConfig {
    pub name: String,
    pub table: String,
    pub family: AddrFamily,
    pub local_as: u32,
    pub peer_as: u32,
    pub peer_addr: IpAddr,
    pub peer_port: u16,
    pub listen_addr: Option<SocketAddr>,
    pub passive: bool,
    pub local_addr: Option<IpAddr>,
    pub hold_time: u16,
    pub preference: u16,
    pub next_hop_self: bool,
    pub igp_table: Option<String>,
    pub rr_client: bool,
    pub rr_cluster_id: Option<Ipv4Addr>,
    pub graceful_restart: bool,
    pub gr_time: u16,
    pub bfd: bool,
    pub rpki_reload: bool,
    pub import_limit: Option<ChannelLimit>,
    pub in_filter: Arc<dyn RouteFilter>,
    pub out_filter: Arc<dyn RouteFilter>,
}

/// Process-wide shared passive BGP TCP listener dispatcher (analogous to BIRD's single BGP
/// listening socket on `:179`), allowing many passive BGP peers to share the same `listen_addr`.
struct SharedListenerEntry {
    peers: Arc<Mutex<HashMap<IpAddr, mpsc::Sender<TcpStream>>>>,
    task: JoinHandle<()>,
}

fn shared_bgp_listeners() -> &'static Mutex<HashMap<SocketAddr, SharedListenerEntry>> {
    static REGISTRY: OnceLock<Mutex<HashMap<SocketAddr, SharedListenerEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

struct PassivePeerSubscription {
    bind_addr: SocketAddr,
    peer_ip: IpAddr,
    rx: mpsc::Receiver<TcpStream>,
}

impl PassivePeerSubscription {
    async fn register(bind_addr: SocketAddr, peer_ip: IpAddr) -> std::io::Result<Self> {
        let mut reg = shared_bgp_listeners().lock().await;
        if !reg.contains_key(&bind_addr) {
            let listener = TcpListener::bind(bind_addr).await?;
            let peers: Arc<Mutex<HashMap<IpAddr, mpsc::Sender<TcpStream>>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let peers_bg = Arc::clone(&peers);
            let task = tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, remote)) => {
                            let tx = {
                                let guard = peers_bg.lock().await;
                                guard.get(&remote.ip()).cloned()
                            };
                            if let Some(tx) = tx {
                                let _ = tx.try_send(stream);
                            } else {
                                debug!(remote = %remote, "ignoring inbound BGP TCP connection from unconfigured peer IP");
                            }
                        }
                        Err(err) => {
                            warn!(%bind_addr, error = %err, "shared BGP listener accept error");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            });
            reg.insert(bind_addr, SharedListenerEntry { peers, task });
        }

        let (tx, rx) = mpsc::channel(8);
        if let Some(entry) = reg.get(&bind_addr) {
            entry.peers.lock().await.insert(peer_ip, tx);
        }
        Ok(Self {
            bind_addr,
            peer_ip,
            rx,
        })
    }

    async fn accept(&mut self) -> Option<TcpStream> {
        self.rx.recv().await
    }

    async fn unregister(self) {
        let mut reg = shared_bgp_listeners().lock().await;
        let remove_listener = if let Some(entry) = reg.get(&self.bind_addr) {
            let mut peers = entry.peers.lock().await;
            peers.remove(&self.peer_ip);
            peers.is_empty()
        } else {
            false
        };
        if remove_listener {
            if let Some(entry) = reg.remove(&self.bind_addr) {
                entry.task.abort();
            }
        }
    }
}

/// RFC 6793 §4.2.3: Merges 2-byte `AS_PATH` (containing `AS_TRANS=23456` placeholders)
/// with right-aligned 4-byte `AS4_PATH`.
fn merge_as_path_and_as4(
    as_path: Vec<AsPathSegment>,
    as4_path: Option<Vec<AsPathSegment>>,
) -> Vec<AsPathSegment> {
    let Some(as4) = as4_path else {
        return as_path;
    };
    let n4 = as_path_len(&as4);
    if n4 == 0 {
        return as_path;
    }
    let n2 = as_path_len(&as_path);
    if n2 < n4 {
        // RFC 6793 §4.2.3: if AS_PATH has fewer hops than AS4_PATH, discard AS4_PATH
        return as_path;
    }
    let mut keep = n2 - n4;
    let mut merged = Vec::new();
    for seg in as_path {
        if keep == 0 {
            break;
        }
        match seg {
            AsPathSegment::AsSet(set) => {
                merged.push(AsPathSegment::AsSet(set));
                keep -= 1;
            }
            AsPathSegment::AsSequence(seq) => {
                if seq.len() <= keep {
                    keep -= seq.len();
                    merged.push(AsPathSegment::AsSequence(seq));
                } else {
                    merged.push(AsPathSegment::AsSequence(seq[..keep].to_vec()));
                    keep = 0;
                }
            }
        }
    }
    merged.extend(as4);
    merged
}

fn has_4byte_asn(segments: &[AsPathSegment]) -> bool {
    segments
        .iter()
        .any(|seg| seg.asns().iter().any(|&asn| asn > u32::from(u16::MAX)))
}

/// Stored Adj-RIB-In entry retaining the raw BGP NEXT_HOP IP for reactive IGP NHU re-resolution.
#[derive(Debug, Clone)]
struct ImportedBgpRoute {
    raw_nexthop: IpAddr,
    base_entry: RouteEntry,
}

pub struct BgpProtocol {
    cfg: BgpPeerConfig,
}

impl BgpProtocol {
    pub fn new(cfg: BgpPeerConfig) -> Self {
        Self { cfg }
    }

    fn is_ebgp(&self) -> bool {
        self.cfg.local_as != self.cfg.peer_as
    }

    fn afi(&self) -> u16 {
        match self.cfg.family {
            AddrFamily::Ipv4 => AFI_IPV4,
            AddrFamily::Ipv6 => AFI_IPV6,
        }
    }

    fn build_open(&self, router_id: Ipv4Addr) -> BgpMessage {
        let my_as_16 = u16::try_from(self.cfg.local_as).unwrap_or(AS_TRANS);
        let mut caps = vec![
            BgpCapability::Multiprotocol {
                afi: self.afi(),
                safi: SAFI_UNICAST,
            },
            BgpCapability::RouteRefresh,
            BgpCapability::FourOctetAsn(self.cfg.local_as),
        ];
        if self.cfg.graceful_restart {
            caps.push(BgpCapability::GracefulRestart {
                restart_time: self.cfg.gr_time,
                // RFC 4724: Forwarding State bit MUST be 0 on cold start (process restart without kernel persistence)
                afis: vec![(self.afi(), SAFI_UNICAST, false)],
            });
        }
        BgpMessage::Open(OpenMessage {
            version: BGP_VERSION,
            my_as: my_as_16,
            hold_time: self.cfg.hold_time,
            bgp_id: router_id,
            capabilities: caps,
        })
    }

    fn build_end_of_rib(&self) -> UpdateMessage {
        match self.cfg.family {
            AddrFamily::Ipv4 => UpdateMessage::default(),
            AddrFamily::Ipv6 => UpdateMessage {
                withdrawn_routes: Vec::new(),
                attributes: vec![PathAttribute::MpUnreachNlri {
                    afi: AFI_IPV6,
                    safi: SAFI_UNICAST,
                    withdrawn: Vec::new(),
                }],
                nlri: Vec::new(),
            },
        }
    }

    fn build_announce_update(
        &self,
        route: &RouteEntry,
        local_sock_ip: IpAddr,
        router_id: Ipv4Addr,
        use_4byte_asn: bool,
    ) -> Option<UpdateMessage> {
        // 1. Never bounce a route back to the peer that sent it
        if route.source.proto_name == self.cfg.name {
            return None;
        }

        // 2. Do not advertise unreachable routes
        if !route.attrs.is_reachable() && route.attrs.source == RouteSource::Bgp {
            return None;
        }

        // 3. RFC 1997 Well-known Communities enforcement
        if let Some(ExtAttrValue::Communities(comms)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity)
        {
            if comms.contains(&COMM_NO_ADVERTISE) {
                return None;
            }
            if self.is_ebgp()
                && (comms.contains(&COMM_NO_EXPORT) || comms.contains(&COMM_NO_EXPORT_SUBCONFED))
            {
                return None;
            }
        }

        // 4. RFC 4271 iBGP Split-Horizon & RFC 4456 Route Reflection eligibility
        let route_is_bgp = route.attrs.source == RouteSource::Bgp;
        let route_from_ebgp = matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpIsEbgp),
            Some(ExtAttrValue::Bool(true))
        );
        let route_from_ibgp = route_is_bgp && !route_from_ebgp;
        let route_from_rr_client = matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpFromRrClient),
            Some(ExtAttrValue::Bool(true))
        );

        if !self.is_ebgp() && route_from_ibgp {
            // Only reflect iBGP -> iBGP if either source or destination is an RR client
            if !self.cfg.rr_client && !route_from_rr_client {
                return None;
            }
        }

        // 5. Preserve AS_PATH segment structure (AS_SET vs AS_SEQUENCE)
        let orig_as_path = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
            Some(ExtAttrValue::AsPath(segs)) => segs.clone(),
            _ => Vec::new(),
        };
        let orig_as_path_empty = orig_as_path.is_empty();
        let mut as_path = orig_as_path;
        if self.is_ebgp() {
            as_path_prepend(&mut as_path, self.cfg.local_as);
        }

        // 6. Preserve ORIGIN accurately (0=IGP, 1=EGP, 2=Incomplete; default Incomplete for non-BGP/unknown)
        let origin = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpOrigin) {
            Some(ExtAttrValue::U32(0)) => BgpOrigin::Igp,
            Some(ExtAttrValue::U32(1)) => BgpOrigin::Egp,
            Some(ExtAttrValue::U32(2)) => BgpOrigin::Incomplete,
            _ if route_is_bgp => BgpOrigin::Incomplete,
            _ => BgpOrigin::Igp,
        };

        let mut attrs = vec![
            PathAttribute::Origin(origin),
            PathAttribute::AsPath(as_path.clone()),
        ];
        // RFC 6793 §4.2.2: when speaking to a 2-byte-ASN-only peer, attach AS4_PATH whenever
        // any 4-byte ASN (> 65535) is present (AS_PATH itself encodes them as AS_TRANS=23456).
        if !use_4byte_asn && has_4byte_asn(&as_path) {
            attrs.push(PathAttribute::As4Path(as_path));
        }

        // Preserve original BGP NEXT_HOP on iBGP/RR reflection when next_hop_self is disabled
        // (do NOT substitute the recursively resolved IGP gateway from `route.attrs.dest`).
        let nh_ip = if self.is_ebgp() || self.cfg.next_hop_self {
            self.cfg.local_addr.unwrap_or(local_sock_ip)
        } else if let Some(ExtAttrValue::Ip(orig_bgp_nh)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHop)
        {
            *orig_bgp_nh
        } else {
            match &route.attrs.dest {
                RouteDest::Unicast(nhs) => nhs
                    .first()
                    .and_then(|n| n.gateway)
                    .unwrap_or_else(|| self.cfg.local_addr.unwrap_or(local_sock_ip)),
                _ => self.cfg.local_addr.unwrap_or(local_sock_ip),
            }
        };

        if !self.is_ebgp() {
            let lp = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpLocalPref) {
                Some(ExtAttrValue::U32(v)) => *v,
                _ => 100,
            };
            attrs.push(PathAttribute::LocalPref(lp));

            // RFC 4456: ONLY attach ORIGINATOR_ID & CLUSTER_LIST when reflecting an iBGP-learned route
            if route_from_ibgp && (self.cfg.rr_client || route_from_rr_client) {
                let orig_id = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpOriginatorId) {
                    Some(ExtAttrValue::Ipv4(id)) => *id,
                    _ => match route.attrs.ext_attrs.get(&ExtAttrKey::BgpPeerRouterId) {
                        Some(ExtAttrValue::Ipv4(id)) => *id,
                        _ => router_id,
                    },
                };
                attrs.push(PathAttribute::OriginatorId(orig_id));

                let cluster_id = self.cfg.rr_cluster_id.unwrap_or(router_id);
                let mut cluster_list = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpClusterList)
                {
                    Some(ExtAttrValue::Ipv4List(list)) => list.clone(),
                    _ => Vec::new(),
                };
                cluster_list.insert(0, cluster_id);
                attrs.push(PathAttribute::ClusterList(cluster_list));
            }
        }

        // RFC 4271 §5.1.4: NEVER propagate MED learned from another AS (even via iBGP transit:
        // eBGP -> R1 -> iBGP -> R2 -> eBGP) to any eBGP peer! Only locally originated routes
        // (empty original AS_PATH and not marked BgpMedExternal) may advertise MED to eBGP.
        if let Some(ExtAttrValue::U32(med)) = route.attrs.ext_attrs.get(&ExtAttrKey::BgpMed) {
            let med_external = matches!(
                route.attrs.ext_attrs.get(&ExtAttrKey::BgpMedExternal),
                Some(ExtAttrValue::Bool(true))
            );
            if !self.is_ebgp() || (!med_external && !route_from_ebgp && orig_as_path_empty) {
                attrs.push(PathAttribute::Med(*med));
            }
        }

        if matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpAtomicAggregate),
            Some(ExtAttrValue::Bool(true))
        ) {
            attrs.push(PathAttribute::AtomicAggregate);
        }

        if let Some(ExtAttrValue::Aggregator(asn, ip)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpAggregator)
        {
            attrs.push(PathAttribute::Aggregator { asn: *asn, ip: *ip });
        }

        if let Some(ExtAttrValue::Communities(comms)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity)
        {
            if !comms.is_empty() {
                attrs.push(PathAttribute::Communities(comms.clone()));
            }
        }

        if let Some(ExtAttrValue::LargeCommunities(lcomms)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpLargeCommunity)
        {
            if !lcomms.is_empty() {
                attrs.push(PathAttribute::LargeCommunities(lcomms.clone()));
            }
        }

        // RFC 4271 §5: Forward unknown Optional Transitive attributes with Partial bit set
        if let Some(ExtAttrValue::RawAttrs(raw_list)) =
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpUnknownTransitive)
        {
            for (flags, type_code, data) in raw_list {
                attrs.push(PathAttribute::Unknown {
                    flags: *flags | ATTR_FLAG_PARTIAL,
                    type_code: *type_code,
                    data: data.clone(),
                });
            }
        }

        match (route.prefix, nh_ip) {
            (NetAddr::V4(v4_net), IpAddr::V4(v4_nh)) => {
                attrs.push(PathAttribute::NextHop(v4_nh));
                Some(UpdateMessage {
                    withdrawn_routes: Vec::new(),
                    attributes: attrs,
                    nlri: vec![v4_net],
                })
            }
            (net @ NetAddr::V6(_), v6_nh @ IpAddr::V6(_)) => {
                attrs.push(PathAttribute::MpReachNlri {
                    afi: AFI_IPV6,
                    safi: SAFI_UNICAST,
                    nexthop: v6_nh,
                    nlri: vec![net],
                });
                Some(UpdateMessage {
                    withdrawn_routes: Vec::new(),
                    attributes: attrs,
                    nlri: Vec::new(),
                })
            }
            _ => None,
        }
    }

    fn build_withdraw_update(&self, prefix: NetAddr) -> UpdateMessage {
        match prefix {
            NetAddr::V4(v4) => UpdateMessage {
                withdrawn_routes: vec![v4],
                attributes: Vec::new(),
                nlri: Vec::new(),
            },
            NetAddr::V6(_) => UpdateMessage {
                withdrawn_routes: Vec::new(),
                attributes: vec![PathAttribute::MpUnreachNlri {
                    afi: AFI_IPV6,
                    safi: SAFI_UNICAST,
                    withdrawn: vec![prefix],
                }],
                nlri: Vec::new(),
            },
        }
    }

    /// Resolves `raw_nh` via `igp_table` HostCache if configured.
    /// When `igp_table` is configured and resolution fails, returns `RouteDest::Unreachable`
    /// (matching BIRD `rte_resolvable` instead of faking reachability!).
    async fn resolve_bgp_nexthop(
        &self,
        ctx: &ProtocolContext,
        raw_nh: IpAddr,
    ) -> (RouteDest, Option<u32>) {
        if let Some(ref igp_name) = self.cfg.igp_table {
            if let Some(igp_tbl) = ctx.tables.get(igp_name).await {
                match igp_tbl.resolve_nexthop(raw_nh).await {
                    Ok(host) => return (host.dest, host.igp_metric),
                    Err(_) => return (RouteDest::Unreachable, None),
                }
            }
        }
        (RouteDest::Unicast(vec![Nexthop::via(raw_nh)]), None)
    }

    async fn process_incoming_update(
        &self,
        upd: UpdateMessage,
        peer_bgp_id: Ipv4Addr,
        ctx: &ProtocolContext,
        adj_rib_in: &mut HashMap<NetAddr, ImportedBgpRoute>,
        gr_refreshed: Option<&mut HashSet<NetAddr>>,
    ) {
        let source_id = RouteSourceId::new(self.cfg.name.clone(), 0);
        let mut gr_refreshed = gr_refreshed;

        for v4 in upd.withdrawn_routes {
            let pfx = NetAddr::V4(v4);
            if adj_rib_in.remove(&pfx).is_some() {
                let _ = ctx.channel.withdraw(pfx, source_id.clone()).await;
            }
        }

        let mut announced_prefixes: Vec<NetAddr> = upd.nlri.into_iter().map(NetAddr::V4).collect();
        let mut nexthop_ip: Option<IpAddr> = None;
        let mut as_path = Vec::new();
        let mut as4_path = None;
        let mut origin: u32 = BgpOrigin::Incomplete as u32;
        let mut med: Option<u32> = None;
        let mut local_pref: Option<u32> = None;
        let mut atomic_aggregate = false;
        let mut aggregator: Option<(u32, Ipv4Addr)> = None;
        let mut communities: Vec<(u16, u16)> = Vec::new();
        let mut large_communities: Vec<(u32, u32, u32)> = Vec::new();
        let mut originator_id: Option<Ipv4Addr> = None;
        let mut cluster_list: Vec<Ipv4Addr> = Vec::new();
        let mut unknown_transitive: Vec<(u8, u8, Vec<u8>)> = Vec::new();

        for attr in upd.attributes {
            match attr {
                PathAttribute::Origin(o) => origin = o as u32,
                PathAttribute::AsPath(segs) => as_path = segs,
                PathAttribute::As4Path(segs) => as4_path = Some(segs),
                PathAttribute::NextHop(v4) => nexthop_ip = Some(IpAddr::V4(v4)),
                PathAttribute::Med(m) => med = Some(m),
                PathAttribute::LocalPref(lp) => local_pref = Some(lp),
                PathAttribute::AtomicAggregate => atomic_aggregate = true,
                PathAttribute::Aggregator { asn, ip } => aggregator = Some((asn, ip)),
                PathAttribute::Communities(c) => communities = c,
                PathAttribute::LargeCommunities(lc) => large_communities = lc,
                PathAttribute::OriginatorId(id) => originator_id = Some(id),
                PathAttribute::ClusterList(cl) => cluster_list = cl,
                PathAttribute::MpReachNlri {
                    afi,
                    safi,
                    nexthop,
                    nlri,
                } if afi == self.afi() && safi == SAFI_UNICAST => {
                    nexthop_ip = Some(nexthop);
                    announced_prefixes.extend(nlri);
                }
                PathAttribute::MpUnreachNlri {
                    afi,
                    safi,
                    withdrawn,
                } if afi == self.afi() && safi == SAFI_UNICAST => {
                    for pfx in withdrawn {
                        if adj_rib_in.remove(&pfx).is_some() {
                            let _ = ctx.channel.withdraw(pfx, source_id.clone()).await;
                        }
                    }
                }
                PathAttribute::Unknown {
                    flags,
                    type_code,
                    data,
                } => {
                    if (flags & (ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE))
                        == (ATTR_FLAG_OPTIONAL | ATTR_FLAG_TRANSITIVE)
                    {
                        unknown_transitive.push((flags, type_code, data));
                    }
                }
                _ => {}
            }
        }

        // RFC 6793 §4.2.3: right-aligned merge of 2-byte AS_PATH with 4-byte AS4_PATH
        as_path = merge_as_path_and_as4(as_path, as4_path);

        if announced_prefixes.is_empty() {
            return;
        }

        // eBGP AS_PATH loop detection (RFC 4271 §9.1.2)
        if self.is_ebgp() && as_path_contains(&as_path, self.cfg.local_as) {
            debug!(
                protocol = %self.cfg.name,
                local_as = self.cfg.local_as,
                "dropping BGP update due to AS_PATH loop"
            );
            return;
        }

        // RFC 4456 Route Reflection loop detection
        if originator_id == Some(ctx.router_id) {
            debug!(protocol = %self.cfg.name, "dropping BGP update: ORIGINATOR_ID equals local router_id");
            return;
        }
        let my_cluster = self.cfg.rr_cluster_id.unwrap_or(ctx.router_id);
        if cluster_list.contains(&my_cluster) {
            debug!(protocol = %self.cfg.name, %my_cluster, "dropping BGP update: CLUSTER_LIST loop");
            return;
        }

        let Some(nh) = nexthop_ip else {
            warn!(protocol = %self.cfg.name, "ignoring BGP update without NEXT_HOP");
            return;
        };

        let (dest, igp_metric) = self.resolve_bgp_nexthop(ctx, nh).await;

        let has_external_as = self.is_ebgp() || !as_path.is_empty();
        let mut attrs = RouteAttrs::new(self.cfg.preference, RouteSource::Bgp, dest);
        attrs.igp_metric = igp_metric;
        attrs.from = Some(self.cfg.peer_addr);
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpNextHop, ExtAttrValue::Ip(nh));
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpOrigin, ExtAttrValue::U32(origin));
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpAsPath, ExtAttrValue::AsPath(as_path));
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpLocalPref,
            ExtAttrValue::U32(local_pref.unwrap_or(100)),
        );
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpIsEbgp,
            ExtAttrValue::Bool(self.is_ebgp()),
        );
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpPeerRouterId,
            ExtAttrValue::Ipv4(peer_bgp_id),
        );
        if self.cfg.rr_client {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpFromRrClient, ExtAttrValue::Bool(true));
        }
        if let Some(m) = med {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(m));
            if has_external_as {
                attrs
                    .ext_attrs
                    .insert(ExtAttrKey::BgpMedExternal, ExtAttrValue::Bool(true));
            }
        }
        if atomic_aggregate {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpAtomicAggregate, ExtAttrValue::Bool(true));
        }
        if let Some((asn, ip)) = aggregator {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpAggregator, ExtAttrValue::Aggregator(asn, ip));
        }
        if !communities.is_empty() {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpCommunity, ExtAttrValue::Communities(communities));
        }
        if !large_communities.is_empty() {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpLargeCommunity,
                ExtAttrValue::LargeCommunities(large_communities),
            );
        }
        if let Some(oid) = originator_id {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpOriginatorId, ExtAttrValue::Ipv4(oid));
        }
        if !cluster_list.is_empty() {
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpClusterList, ExtAttrValue::Ipv4List(cluster_list));
        }
        if !unknown_transitive.is_empty() {
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpUnknownTransitive,
                ExtAttrValue::RawAttrs(unknown_transitive),
            );
        }

        let shared_attrs = ctx.interner.intern(attrs);
        for pfx in announced_prefixes {
            if pfx.family() != self.cfg.family {
                continue;
            }
            let entry = RouteEntry::new(pfx, source_id.clone(), Arc::clone(&shared_attrs));
            if ctx.channel.update(entry.clone()).await.is_ok() {
                adj_rib_in.insert(
                    pfx,
                    ImportedBgpRoute {
                        raw_nexthop: nh,
                        base_entry: entry,
                    },
                );
                if let Some(ref mut set) = gr_refreshed {
                    set.insert(pfx);
                }
            }
        }
    }

    /// Re-resolves all Adj-RIB-In routes against `igp_table` when IGP routes change (BIRD `rt_schedule_nhu`).
    async fn refresh_recursive_nexthops(
        &self,
        ctx: &ProtocolContext,
        adj_rib_in: &mut HashMap<NetAddr, ImportedBgpRoute>,
    ) {
        if self.cfg.igp_table.is_none() || adj_rib_in.is_empty() {
            return;
        }
        for (_, imp) in adj_rib_in.iter_mut() {
            let (new_dest, new_metric) = self.resolve_bgp_nexthop(ctx, imp.raw_nexthop).await;
            if imp.base_entry.attrs.dest != new_dest || imp.base_entry.attrs.igp_metric != new_metric
            {
                let mut updated = imp.base_entry.clone();
                let attrs = updated.attrs_mut();
                attrs.dest = new_dest;
                attrs.igp_metric = new_metric;
                updated.attrs = ctx.interner.intern_arc(updated.attrs);
                imp.base_entry = updated.clone();
                let _ = ctx.channel.update(updated).await;
            }
        }
    }

    async fn flush_adj_rib_in(
        &self,
        ctx: &ProtocolContext,
        adj_rib_in: &mut HashMap<NetAddr, ImportedBgpRoute>,
    ) {
        let source_id = RouteSourceId::new(self.cfg.name.clone(), 0);
        for (pfx, _) in adj_rib_in.drain() {
            let _ = ctx.channel.withdraw(pfx, source_id.clone()).await;
        }
    }
}

#[async_trait]
impl Protocol for BgpProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Bgp
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn referenced_tables(&self) -> Vec<String> {
        let mut tables = vec![self.cfg.table.clone()];
        if let Some(ref igp) = self.cfg.igp_table {
            if !tables.contains(igp) {
                tables.push(igp.clone());
            }
        }
        tables
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: self.cfg.name.clone(),
            in_filter: Arc::clone(&self.cfg.in_filter),
            out_filter: Arc::clone(&self.cfg.out_filter),
            export_enabled: true,
            import_limit: self.cfg.import_limit,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let mut adj_rib_out: HashMap<NetAddr, RouteEntry> = HashMap::new();
        let mut adj_rib_in: HashMap<NetAddr, ImportedBgpRoute> = HashMap::new();
        let mut gr_deadline: Option<tokio::time::Instant> = None;
        let mut bfd_rx = ctx.bfd.subscribe();
        let mut last_roa_gen = ctx.roa_table.generation();

        // Subscribe to IGP table changes for reactive Next-Hop Updates (BIRD `rt_schedule_nhu`)
        let mut igp_changes = match &self.cfg.igp_table {
            Some(name) => ctx.tables.get(name).await.map(|t| t.subscribe_changes()),
            None => None,
        };

        debug!(protocol = %self.cfg.name, state = %BgpFsmState::Idle, "BGP FSM initialized");

        let mut passive_sub = if let Some(addr) = self.cfg.listen_addr {
            match PassivePeerSubscription::register(addr, self.cfg.peer_addr).await {
                Ok(sub) => {
                    info!(protocol = %self.cfg.name, %addr, peer = %self.cfg.peer_addr, "BGP registered on shared passive listener");
                    Some(sub)
                }
                Err(err) => {
                    warn!(protocol = %self.cfg.name, %addr, error = %err, "failed binding shared BGP listener");
                    None
                }
            }
        } else {
            None
        };

        let peer_sock = SocketAddr::new(self.cfg.peer_addr, self.cfg.peer_port);

        'outer: loop {
            let mut fsm_state = if self.cfg.passive {
                BgpFsmState::Active
            } else {
                BgpFsmState::Connect
            };
            let mut since = SystemTime::now();
            debug!(protocol = %self.cfg.name, state = %fsm_state, "BGP state transition");

            // --- Phase 1: Establish TCP Transport ---
            let stream: TcpStream = loop {
                let gr_timer_fut = async {
                    match gr_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let dial_fut = async {
                    if self.cfg.passive {
                        std::future::pending::<std::io::Result<TcpStream>>().await
                    } else {
                        TcpStream::connect(peer_sock).await
                    }
                };
                let accept_fut = async {
                    if let Some(ref mut sub) = passive_sub {
                        sub.accept().await
                    } else {
                        std::future::pending::<Option<TcpStream>>().await
                    }
                };

                tokio::select! {
                    _ = ctx.cancel.cancelled() => break 'outer,
                    _ = gr_timer_fut => {
                        warn!(protocol = %self.cfg.name, "Graceful Restart timer expired; sweeping stale routes");
                        let _ = ctx.channel.end_refresh().await;
                        adj_rib_in.clear();
                        gr_deadline = None;
                    }
                    ev = ctx.channel.recv_event() => {
                        match ev {
                            Some(RouteEvent::RouteChanged { prefix, new, .. }) => {
                                match new {
                                    Some(r) => { adj_rib_out.insert(prefix, r); }
                                    None => { adj_rib_out.remove(&prefix); }
                                }
                            }
                            None => break 'outer,
                            _ => {}
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ProtoCmd::GetStatus(reply)) => {
                                let gr_tag = if gr_deadline.is_some() { " [GR-stale]" } else { "" };
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Bgp,
                                    table: self.cfg.table.clone(),
                                    state: ProtoState::Start,
                                    info: format!("{fsm_state}{gr_tag} peer={} AS{}", self.cfg.peer_addr, self.cfg.peer_as),
                                    since,
                                });
                            }
                            Some(ProtoCmd::Reload(reply)) => { let _ = reply.send(Ok(())); }
                            Some(ProtoCmd::Shutdown) | None => break 'outer,
                        }
                    }
                    res = dial_fut => {
                        match res {
                            Ok(s) => break s,
                            Err(err) => {
                                debug!(protocol = %self.cfg.name, %peer_sock, error = %err, "BGP connect failed, retrying");
                                tokio::select! {
                                    _ = ctx.cancel.cancelled() => break 'outer,
                                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                                }
                            }
                        }
                    }
                    res = accept_fut => {
                        match res {
                            Some(s) => break s,
                            None => {
                                warn!(protocol = %self.cfg.name, "shared BGP passive listener closed");
                                passive_sub = None;
                            }
                        }
                    }
                }
            };

            let local_sock_ip = stream
                .local_addr()
                .map(|a| a.ip())
                .unwrap_or(IpAddr::V4(ctx.router_id));
            let (mut reader, mut writer) = stream.into_split();

            // --- Phase 2: OPEN / KEEPALIVE Handshake ---
            fsm_state = BgpFsmState::OpenSent;
            debug!(protocol = %self.cfg.name, state = %fsm_state, "BGP state transition");
            let open_msg = self.build_open(ctx.router_id);
            if let Err(err) = write_message(&mut writer, &open_msg, true).await {
                warn!(protocol = %self.cfg.name, error = %err, "failed sending BGP OPEN");
                continue;
            }

            let peer_open = match tokio::time::timeout(
                Duration::from_secs(15),
                read_message(&mut reader, true),
            )
            .await
            {
                Ok(Ok(BgpMessage::Open(o))) => o,
                other => {
                    warn!(protocol = %self.cfg.name, ?other, "did not receive valid BGP OPEN");
                    continue;
                }
            };

            // RFC 4271 §6.2 OPEN validation
            if peer_open.version != BGP_VERSION {
                let _ = write_message(
                    &mut writer,
                    &BgpMessage::Notification(NotificationMessage {
                        code: 2,
                        subcode: 1, // Unsupported Version Number
                        data: vec![0, BGP_VERSION],
                    }),
                    true,
                )
                .await;
                continue;
            }
            if peer_open.hold_time == 1 || peer_open.hold_time == 2 {
                let _ = write_message(
                    &mut writer,
                    &BgpMessage::Notification(NotificationMessage {
                        code: 2,
                        subcode: 6, // Unacceptable Hold Time
                        data: Vec::new(),
                    }),
                    true,
                )
                .await;
                continue;
            }
            if peer_open.effective_as() != self.cfg.peer_as {
                warn!(
                    protocol = %self.cfg.name,
                    expected = self.cfg.peer_as,
                    got = peer_open.effective_as(),
                    "BGP peer AS mismatch"
                );
                let _ = write_message(
                    &mut writer,
                    &BgpMessage::Notification(NotificationMessage {
                        code: 2,
                        subcode: 2, // Bad Peer AS
                        data: Vec::new(),
                    }),
                    true,
                )
                .await;
                continue;
            }

            let peer_bgp_id = peer_open.bgp_id;
            let use_4byte_asn = peer_open.supports_4byte_asn();
            let peer_route_refresh = peer_open.supports_route_refresh();
            let peer_gr_time = peer_open.graceful_restart_time();
            let peer_gr_fwd_preserved =
                peer_open.graceful_restart_fwd_preserved(self.afi(), SAFI_UNICAST);
            let negotiated_hold = self.cfg.hold_time.min(peer_open.hold_time);
            let keepalive_enabled = negotiated_hold > 0;
            let keepalive_secs = if keepalive_enabled {
                (negotiated_hold / 3).max(1)
            } else {
                3600
            };

            fsm_state = BgpFsmState::OpenConfirm;
            debug!(protocol = %self.cfg.name, state = %fsm_state, "BGP state transition");
            if write_message(&mut writer, &BgpMessage::Keepalive, use_4byte_asn)
                .await
                .is_err()
            {
                continue;
            }

            match tokio::time::timeout(
                Duration::from_secs(15),
                read_message(&mut reader, use_4byte_asn),
            )
            .await
            {
                Ok(Ok(BgpMessage::Keepalive)) => {}
                other => {
                    warn!(protocol = %self.cfg.name, ?other, "expected KEEPALIVE in OpenConfirm");
                    continue;
                }
            }

            // --- Phase 3: Established ---
            fsm_state = BgpFsmState::Established;
            since = SystemTime::now();
            info!(
                protocol = %self.cfg.name,
                peer = %self.cfg.peer_addr,
                peer_as = self.cfg.peer_as,
                peer_id = %peer_bgp_id,
                hold_time = negotiated_hold,
                four_byte_asn = use_4byte_asn,
                graceful_restart = peer_gr_time.is_some(),
                "BGP session Established"
            );

            // Track prefixes actually advertised over this TCP session so Withdraws are always exact
            let mut advertised_to_peer: HashSet<NetAddr> = HashSet::new();
            // RFC 4724 §4.2: on reconnect during Graceful Restart, verify the restarting peer
            // advertised GR with Forwarding State preserved (`F=1`) for our AFI/SAFI; otherwise
            // flush stale routes immediately!
            let mut gr_refreshed: Option<HashSet<NetAddr>> = if gr_deadline.is_some() {
                if peer_gr_fwd_preserved {
                    Some(HashSet::new())
                } else {
                    warn!(
                        protocol = %self.cfg.name,
                        "reconnecting BGP peer did not preserve forwarding state (F=0 or no GR cap) -> flushing stale routes immediately"
                    );
                    let _ = ctx.channel.end_refresh().await;
                    adj_rib_in.clear();
                    gr_deadline = None;
                    None
                }
            } else {
                None
            };

            let mut tx_ok = true;
            for (&pfx, route) in &adj_rib_out {
                if let Some(upd) =
                    self.build_announce_update(route, local_sock_ip, ctx.router_id, use_4byte_asn)
                {
                    if write_message(&mut writer, &BgpMessage::Update(upd), use_4byte_asn)
                        .await
                        .is_err()
                    {
                        tx_ok = false;
                        break;
                    }
                    advertised_to_peer.insert(pfx);
                }
            }
            if tx_ok {
                let eor = self.build_end_of_rib();
                let _ = write_message(&mut writer, &BgpMessage::Update(eor), use_4byte_asn).await;
            }

            let mut ka_interval =
                tokio::time::interval(Duration::from_secs(u64::from(keepalive_secs)));
            ka_interval.tick().await;
            let mut rpki_poll = tokio::time::interval(Duration::from_secs(2));
            rpki_poll.tick().await;

            let hold_duration = if negotiated_hold == 0 {
                Duration::from_secs(86400 * 365)
            } else {
                Duration::from_secs(u64::from(negotiated_hold))
            };
            let hold_sleep = tokio::time::sleep(hold_duration);
            tokio::pin!(hold_sleep);

            let mut nhu_debounce: Option<tokio::time::Instant> = None;
            let mut clean_shutdown = false;

            loop {
                let igp_fut = async {
                    match igp_changes.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => {
                            std::future::pending::<
                                Result<TableChangeEvent, broadcast::error::RecvError>,
                            >()
                            .await
                        }
                    }
                };
                let nhu_timer_fut = async {
                    match nhu_debounce {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let gr_timer_fut = async {
                    match gr_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                };

                tokio::select! {
                    _ = ctx.cancel.cancelled() => {
                        let _ = write_message(
                            &mut writer,
                            &BgpMessage::Notification(NotificationMessage {
                                code: 6,
                                subcode: 2,
                                data: Vec::new(),
                            }),
                            use_4byte_asn,
                        ).await;
                        self.flush_adj_rib_in(&ctx, &mut adj_rib_in).await;
                        break 'outer;
                    }
                    _ = gr_timer_fut => {
                        warn!(protocol = %self.cfg.name, "Graceful Restart timer expired during Established; sweeping unrefreshed stale routes");
                        let _ = ctx.channel.end_refresh().await;
                        if let Some(refreshed) = gr_refreshed.take() {
                            adj_rib_in.retain(|pfx, _| refreshed.contains(pfx));
                        }
                        gr_deadline = None;
                    }
                    _ = &mut hold_sleep, if keepalive_enabled => {
                        warn!(protocol = %self.cfg.name, "BGP hold timer expired");
                        let _ = write_message(
                            &mut writer,
                            &BgpMessage::Notification(NotificationMessage {
                                code: 4,
                                subcode: 0,
                                data: Vec::new(),
                            }),
                            use_4byte_asn,
                        ).await;
                        break;
                    }
                    _ = ka_interval.tick(), if keepalive_enabled => {
                        if write_message(&mut writer, &BgpMessage::Keepalive, use_4byte_asn).await.is_err() {
                            break;
                        }
                    }
                    igp_res = igp_fut => {
                        // Filter out self-originated / BGP-only churn to prevent O(N^2) storms,
                        // handle RecvError::Lagged without dropping updates, and disable on Closed.
                        let is_relevant = |ev: &TableChangeEvent| {
                            ev.source_proto.as_deref() != Some(self.cfg.name.as_str())
                                && ev.source_type != Some(RouteSource::Bgp)
                        };
                        let mut trigger = false;
                        match igp_res {
                            Ok(ev) => {
                                if is_relevant(&ev) {
                                    trigger = true;
                                }
                                if let Some(ref mut rx) = igp_changes {
                                    loop {
                                        match rx.try_recv() {
                                            Ok(more) => {
                                                if is_relevant(&more) {
                                                    trigger = true;
                                                }
                                            }
                                            Err(broadcast::error::TryRecvError::Lagged(_)) => {
                                                trigger = true;
                                            }
                                            Err(broadcast::error::TryRecvError::Closed) => {
                                                igp_changes = None;
                                                break;
                                            }
                                            Err(broadcast::error::TryRecvError::Empty) => break,
                                        }
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                trigger = true;
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                igp_changes = None;
                            }
                        }
                        if trigger && nhu_debounce.is_none() {
                            nhu_debounce = Some(tokio::time::Instant::now() + Duration::from_millis(50));
                        }
                    }
                    _ = nhu_timer_fut => {
                        nhu_debounce = None;
                        self.refresh_recursive_nexthops(&ctx, &mut adj_rib_in).await;
                    }
                    _ = rpki_poll.tick(), if self.cfg.rpki_reload => {
                        let cur_gen = ctx.roa_table.generation();
                        if cur_gen != last_roa_gen {
                            last_roa_gen = cur_gen;
                            if peer_route_refresh {
                                info!(protocol = %self.cfg.name, roa_gen = cur_gen, "RPKI ROA table changed -> triggering BGP Route-Refresh");
                                let _ = write_message(
                                    &mut writer,
                                    &BgpMessage::RouteRefresh {
                                        afi: self.afi(),
                                        safi: SAFI_UNICAST,
                                    },
                                    use_4byte_asn,
                                ).await;
                            } else {
                                debug!(protocol = %self.cfg.name, "RPKI ROA table changed, skipping Route-Refresh (peer did not negotiate RFC 2918)");
                            }
                        }
                    }
                    bfd_ev = bfd_rx.recv(), if self.cfg.bfd => {
                        if let Ok(ev) = bfd_ev {
                            if ev.peer == self.cfg.peer_addr && !ev.up {
                                warn!(protocol = %self.cfg.name, peer = %ev.peer, "BFD signaled peer Down -> tearing down BGP immediately");
                                clean_shutdown = true;
                                break;
                            }
                        }
                    }
                    msg = read_message(&mut reader, use_4byte_asn) => {
                        match msg {
                            Ok(BgpMessage::Keepalive) => {
                                if keepalive_enabled {
                                    hold_sleep.as_mut().reset(tokio::time::Instant::now() + hold_duration);
                                }
                            }
                            Ok(BgpMessage::Update(upd)) => {
                                if keepalive_enabled {
                                    hold_sleep.as_mut().reset(tokio::time::Instant::now() + hold_duration);
                                }
                                if upd.is_end_of_rib() {
                                    if gr_deadline.take().is_some() {
                                        info!(protocol = %self.cfg.name, "received End-of-RIB -> sweeping remaining GR stale routes");
                                        let _ = ctx.channel.end_refresh().await;
                                        if let Some(refreshed) = gr_refreshed.take() {
                                            adj_rib_in.retain(|pfx, _| refreshed.contains(pfx));
                                        }
                                    }
                                } else {
                                    self.process_incoming_update(
                                        upd,
                                        peer_bgp_id,
                                        &ctx,
                                        &mut adj_rib_in,
                                        gr_refreshed.as_mut(),
                                    )
                                    .await;
                                }
                            }
                            Ok(BgpMessage::RouteRefresh { afi, safi }) => {
                                if keepalive_enabled {
                                    hold_sleep.as_mut().reset(tokio::time::Instant::now() + hold_duration);
                                }
                                if afi == self.afi() && safi == SAFI_UNICAST {
                                    for (&pfx, route) in &adj_rib_out {
                                        if let Some(upd) = self.build_announce_update(
                                            route,
                                            local_sock_ip,
                                            ctx.router_id,
                                            use_4byte_asn,
                                        ) {
                                            let _ = write_message(&mut writer, &BgpMessage::Update(upd), use_4byte_asn).await;
                                            advertised_to_peer.insert(pfx);
                                        }
                                    }
                                    let eor = self.build_end_of_rib();
                                    let _ = write_message(&mut writer, &BgpMessage::Update(eor), use_4byte_asn).await;
                                }
                            }
                            Ok(BgpMessage::Notification(n)) => {
                                warn!(protocol = %self.cfg.name, code = n.code, subcode = n.subcode, "received BGP NOTIFICATION");
                                clean_shutdown = true;
                                break;
                            }
                            Ok(BgpMessage::Open(_)) => {
                                warn!(protocol = %self.cfg.name, "unexpected OPEN in Established state");
                                break;
                            }
                            Err(err) => {
                                warn!(protocol = %self.cfg.name, error = %err, "BGP TCP session closed");
                                break;
                            }
                        }
                    }
                    ev = ctx.channel.recv_event() => {
                        match ev {
                            Some(RouteEvent::RouteChanged { prefix, new, .. }) => {
                                match new {
                                    Some(route) => {
                                        let upd = self.build_announce_update(
                                            &route,
                                            local_sock_ip,
                                            ctx.router_id,
                                            use_4byte_asn,
                                        );
                                        adj_rib_out.insert(prefix, route);
                                        match upd {
                                            Some(upd) => {
                                                if write_message(&mut writer, &BgpMessage::Update(upd), use_4byte_asn).await.is_err() {
                                                    break;
                                                }
                                                advertised_to_peer.insert(prefix);
                                            }
                                            None => {
                                                // Optimal route switched to a non-exportable route (e.g. peer's own
                                                // route or NO_EXPORT/iBGP split-horizon) -> MUST withdraw if previously sent!
                                                if advertised_to_peer.remove(&prefix) {
                                                    let wd = self.build_withdraw_update(prefix);
                                                    if write_message(&mut writer, &BgpMessage::Update(wd), use_4byte_asn).await.is_err() {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    None => {
                                        adj_rib_out.remove(&prefix);
                                        if advertised_to_peer.remove(&prefix) {
                                            let upd = self.build_withdraw_update(prefix);
                                            if write_message(&mut writer, &BgpMessage::Update(upd), use_4byte_asn).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            None => break 'outer,
                            _ => {}
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ProtoCmd::GetStatus(reply)) => {
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Bgp,
                                    table: self.cfg.table.clone(),
                                    state: ProtoState::Up,
                                    info: format!(
                                        "{fsm_state} AS{} (rx:{}, tx:{})",
                                        self.cfg.peer_as,
                                        adj_rib_in.len(),
                                        advertised_to_peer.len()
                                    ),
                                    since,
                                });
                            }
                            Some(ProtoCmd::Reload(reply)) => {
                                if peer_route_refresh {
                                    let _ = write_message(
                                        &mut writer,
                                        &BgpMessage::RouteRefresh {
                                            afi: self.afi(),
                                            safi: SAFI_UNICAST,
                                        },
                                        use_4byte_asn,
                                    ).await;
                                } else {
                                    debug!(protocol = %self.cfg.name, "skipping Route-Refresh on reload (peer did not negotiate RFC 2918)");
                                }
                                let _ = reply.send(Ok(()));
                            }
                            Some(ProtoCmd::Shutdown) | None => {
                                self.flush_adj_rib_in(&ctx, &mut adj_rib_in).await;
                                break 'outer;
                            }
                        }
                    }
                }
            }

            if !clean_shutdown
                && self.cfg.graceful_restart
                && peer_gr_time.is_some()
                && !adj_rib_in.is_empty()
            {
                let gr_secs = u64::from(peer_gr_time.unwrap_or(self.cfg.gr_time).max(1));
                info!(protocol = %self.cfg.name, gr_secs, "preserving BGP routes as STALE during Graceful Restart");
                let _ = ctx.channel.begin_refresh().await;
                gr_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(gr_secs));
            } else {
                self.flush_adj_rib_in(&ctx, &mut adj_rib_in).await;
                gr_deadline = None;
            }

            tokio::select! {
                _ = ctx.cancel.cancelled() => break 'outer,
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }

        if let Some(sub) = passive_sub {
            sub.unregister().await;
        }
        let _ = ctx.channel.detach().await;
        Ok(())
    }
}
