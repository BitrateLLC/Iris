//! RFC 8966 Babel loop-free distance-vector routing protocol.
//!
//! Analogous to BIRD's `proto/babel/babel.c`. Implements Hello/IHU neighbor liveness,
//! Babel feasibility distance tracking (seqno + metric loop avoidance), Updates with
//! split-horizon, Route/Seqno requests, and RIB synchronization.

pub mod packet;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, RouteEvent};
use iris_types::{
    AddrFamily, NetAddr, Nexthop, ProtoClass, RouteAttrs, RouteDest, RouteEntry, RouteSource,
    RouteSourceId,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info};

use crate::packet::{
    AE_IPV4, AE_IPV6, BABEL_INFINITY, BABEL_SAFE_MTU, BabelTlv, decode_packet, encode_packet,
    encode_packets_chunked,
};

#[derive(Debug, Clone)]
pub struct BabelPeerConfig {
    pub endpoint: SocketAddr,
    pub gateway: IpAddr,
    pub interface: Option<String>,
    pub rxcost: u16,
}

#[derive(Clone)]
pub struct BabelConfig {
    pub name: String,
    pub table: String,
    pub family: AddrFamily,
    pub bind_addr: SocketAddr,
    pub hello_interval_secs: u16,
    pub update_interval_secs: u16,
    pub preference: u16,
    pub peers: Vec<BabelPeerConfig>,
    pub in_filter: Arc<dyn RouteFilter>,
    pub out_filter: Arc<dyn RouteFilter>,
}

#[derive(Debug, Clone)]
struct LearnedBabelRoute {
    prefix: NetAddr,
    router_id: u64,
    seqno: u16,
    /// Metric advertised by the peer (before adding local link cost).
    adv_metric: u16,
    /// Total path metric (`adv_metric + link_cost`).
    metric: u16,
    nexthop: IpAddr,
    interface: Option<String>,
    peer_endpoint: SocketAddr,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct NeighborLinkState {
    base_rxcost: u16,
    /// Sliding 16-bit bitmask of recently received Hello packets (bit 0 = latest).
    hello_history: u16,
    last_hello_seqno: Option<u16>,
    last_hello_at: Option<Instant>,
    /// Peer-reported `rxcost` for our packets (our `txcost`), from incoming IHU TLVs.
    txcost: u16,
}

impl NeighborLinkState {
    fn new(base_rxcost: u16) -> Self {
        Self {
            base_rxcost: base_rxcost.max(1),
            hello_history: 0xFFFF,
            last_hello_seqno: None,
            last_hello_at: None,
            txcost: base_rxcost.max(1),
        }
    }

    fn on_hello(&mut self, seqno: u16) {
        self.last_hello_at = Some(Instant::now());
        if let Some(prev) = self.last_hello_seqno {
            let delta = seqno.wrapping_sub(prev);
            if delta == 0 {
                return;
            }
            if delta >= 16 {
                self.hello_history = 1;
            } else {
                self.hello_history = (self.hello_history << delta) | 1;
            }
        } else {
            self.hello_history = 0xFFFF;
        }
        self.last_hello_seqno = Some(seqno);
    }

    /// RFC 8966 §3.4.1: shifts 0 bits into `hello_history` when a neighbor goes silent so
    /// `rxcost()` decays smoothly toward `BABEL_INFINITY` instead of remaining stuck at 0xFFFF.
    fn decay_on_silence(&mut self, now: Instant, hello_dur: Duration) -> bool {
        let Some(last) = self.last_hello_at else {
            return false;
        };
        let grace = hello_dur + hello_dur / 2;
        if now.duration_since(last) >= grace && self.hello_history != 0 {
            self.hello_history <<= 1;
            return true;
        }
        false
    }

    fn on_ihu(&mut self, peer_rxcost: u16) {
        self.txcost = peer_rxcost;
    }

    /// Dynamic receive cost derived from Hello reception history.
    fn rxcost(&self) -> u16 {
        let received = self.hello_history.count_ones();
        if received == 0 {
            return BABEL_INFINITY;
        }
        if received >= 16 {
            return self.base_rxcost;
        }
        let scaled = (u32::from(self.base_rxcost) * 16) / received;
        scaled.min(u32::from(BABEL_INFINITY)) as u16
    }

    /// Dynamic bidirectional link cost combining `rxcost` and IHU `txcost` (RFC 8966 §3.4.3).
    fn link_cost(&self) -> u16 {
        let rx = self.rxcost();
        if rx == BABEL_INFINITY || self.txcost == BABEL_INFINITY {
            return BABEL_INFINITY;
        }
        let combined = (u32::from(self.txcost) * u32::from(rx)) / 256;
        combined
            .max(u32::from(rx))
            .min(u32::from(BABEL_INFINITY)) as u16
    }
}

#[derive(Debug, Clone, Copy)]
struct FeasibilityDist {
    seqno: u16,
    metric: u16,
}

/// RFC 8966 §3.5.1 Feasibility condition check (guarantees loop-freedom).
///
/// Updates from the currently selected neighbor that do not regress `(seqno, metric)` are
/// always accepted to refresh the hold timer (RFC 8966 §3.5.3).
fn is_feasible(
    fd: Option<FeasibilityDist>,
    adv_seqno: u16,
    adv_metric: u16,
    same_selected_peer: bool,
) -> bool {
    let Some(fd) = fd else {
        return true;
    };
    let seq_diff = adv_seqno.wrapping_sub(fd.seqno) as i16;
    if seq_diff > 0 {
        return true;
    }
    if seq_diff == 0 {
        return if same_selected_peer {
            adv_metric <= fd.metric
        } else {
            adv_metric < fd.metric
        };
    }
    false
}

pub struct BabelProtocol {
    cfg: BabelConfig,
}

impl BabelProtocol {
    pub fn new(cfg: BabelConfig) -> Self {
        Self { cfg }
    }

    fn local_router_id(&self, ctx: &ProtocolContext) -> u64 {
        let oct = ctx.router_id.octets();
        u64::from_be_bytes([0, 0, 0, 0, oct[0], oct[1], oct[2], oct[3]])
    }

    /// Builds MTU-safe per-peer Babel UPDATE packet chunks honoring split-horizon
    /// (omitting routes learned from `peer_ep`).
    #[allow(clippy::too_many_arguments)]
    fn build_updates_for_peer(
        &self,
        ae: u8,
        my_rid: u64,
        my_seqno: u16,
        interval_cs: u16,
        peer_ep: SocketAddr,
        filter_prefix: Option<NetAddr>,
        local_exports: &HashMap<NetAddr, RouteEntry>,
        learned: &HashMap<NetAddr, LearnedBabelRoute>,
    ) -> Vec<Vec<u8>> {
        let mut tlvs = Vec::new();
        let mut emitted_my_rid = false;

        for (prefix, route) in local_exports {
            if route.source.proto_name == self.cfg.name || prefix.family() != self.cfg.family {
                continue;
            }
            if let Some(target) = filter_prefix
                && *prefix != target {
                    continue;
                }
            if !emitted_my_rid {
                tlvs.push(BabelTlv::RouterId(my_rid));
                emitted_my_rid = true;
            }
            tlvs.push(BabelTlv::Update {
                ae,
                flags: 0,
                plen: prefix.prefix_len(),
                omitted: 0,
                interval_cs,
                seqno: my_seqno,
                metric: 0,
                prefix: *prefix,
            });
        }

        for r in learned.values() {
            // Split-horizon: do not echo a route back to the peer we learned it from
            if r.peer_endpoint == peer_ep {
                continue;
            }
            if let Some(target) = filter_prefix
                && r.prefix != target {
                    continue;
                }
            tlvs.push(BabelTlv::RouterId(r.router_id));
            tlvs.push(BabelTlv::Update {
                ae,
                flags: 0,
                plen: r.prefix.prefix_len(),
                omitted: 0,
                interval_cs,
                seqno: r.seqno,
                metric: r.metric,
                prefix: r.prefix,
            });
        }

        if tlvs.is_empty() {
            Vec::new()
        } else {
            encode_packets_chunked(&tlvs, BABEL_SAFE_MTU)
        }
    }

    /// Re-evaluates all candidate routes for `prefix` across neighbors, installing the
    /// lowest-metric feasible path or withdrawing and sending a `SeqnoRequest` if none remain.
    async fn reselect_prefix(
        &self,
        ctx: &ProtocolContext,
        socket: &UdpSocket,
        prefix: NetAddr,
        candidates: &HashMap<(NetAddr, SocketAddr), LearnedBabelRoute>,
        selected: &mut HashMap<NetAddr, LearnedBabelRoute>,
        feasibility: &mut HashMap<(NetAddr, u64), FeasibilityDist>,
    ) {
        let now = Instant::now();
        let cur_selected_peer = selected.get(&prefix).map(|r| r.peer_endpoint);

        let best = candidates
            .values()
            .filter(|c| c.prefix == prefix && now < c.expires_at && c.metric < BABEL_INFINITY)
            .filter(|c| {
                let fd = feasibility.get(&(prefix, c.router_id)).copied();
                let same_peer = cur_selected_peer == Some(c.peer_endpoint);
                is_feasible(fd, c.seqno, c.adv_metric, same_peer)
            })
            .min_by_key(|c| c.metric)
            .cloned();

        if let Some(winner) = best {
            // RFC 8966 §3.7.3: Feasibility Distance records the minimum metric WE advertise
            // (`winner.metric` = adv_metric + link_cost), not the received `adv_metric`.
            let new_fd = match feasibility.get(&(prefix, winner.router_id)).copied() {
                Some(prev) => {
                    let seq_diff = winner.seqno.wrapping_sub(prev.seqno) as i16;
                    if seq_diff > 0 {
                        FeasibilityDist {
                            seqno: winner.seqno,
                            metric: winner.metric,
                        }
                    } else if seq_diff == 0 {
                        FeasibilityDist {
                            seqno: prev.seqno,
                            metric: prev.metric.min(winner.metric),
                        }
                    } else {
                        prev
                    }
                }
                None => FeasibilityDist {
                    seqno: winner.seqno,
                    metric: winner.metric,
                },
            };
            feasibility.insert((prefix, winner.router_id), new_fd);
            let nh = Nexthop {
                gateway: Some(winner.nexthop),
                interface: winner.interface.clone(),
                weight: 1,
                onlink: false,
            };
            let mut attrs = RouteAttrs::new(
                self.cfg.preference,
                RouteSource::Babel,
                RouteDest::Unicast(vec![nh]),
            );
            attrs.igp_metric = Some(u32::from(winner.metric));
            let entry = RouteEntry::new(
                prefix,
                RouteSourceId::new(self.cfg.name.clone(), 0),
                ctx.interner.intern(attrs),
            );
            if ctx.channel.update(entry).await.is_ok() {
                selected.insert(prefix, winner);
            }
        } else if let Some(lost) = selected.remove(&prefix) {
            let _ = ctx
                .channel
                .withdraw(prefix, RouteSourceId::new(self.cfg.name.clone(), 0))
                .await;
            // RFC 8966 §3.8.2.1: solicit a newer seqno when no feasible route remains
            let req = encode_packet(&[BabelTlv::SeqnoRequest {
                seqno: lost.seqno.wrapping_add(1),
                hop_count: 64,
                router_id: lost.router_id,
                prefix,
            }]);
            for peer in &self.cfg.peers {
                let _ = socket.send_to(&req, peer.endpoint).await;
            }
        }
    }
}

#[async_trait]
impl Protocol for BabelProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Babel
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: self.cfg.name.clone(),
            in_filter: Arc::clone(&self.cfg.in_filter),
            out_filter: Arc::clone(&self.cfg.out_filter),
            export_enabled: true,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let socket = UdpSocket::bind(self.cfg.bind_addr).await?;
        let my_rid = self.local_router_id(&ctx);
        let mut my_seqno: u16 = 1;
        let mut hello_seqno: u16 = 1;

        info!(
            protocol = %self.cfg.name,
            bind = %socket.local_addr()?,
            peers = self.cfg.peers.len(),
            "Babel protocol started"
        );

        let peer_by_ep: HashMap<SocketAddr, &BabelPeerConfig> =
            self.cfg.peers.iter().map(|p| (p.endpoint, p)).collect();
        let mut nbr_links: HashMap<SocketAddr, NeighborLinkState> = self
            .cfg
            .peers
            .iter()
            .map(|p| (p.endpoint, NeighborLinkState::new(p.rxcost)))
            .collect();

        let mut local_exports: HashMap<NetAddr, RouteEntry> = HashMap::new();
        let mut feasibility: HashMap<(NetAddr, u64), FeasibilityDist> = HashMap::new();
        let mut feasibility_touched: HashMap<(NetAddr, u64), Instant> = HashMap::new();
        let mut candidates: HashMap<(NetAddr, SocketAddr), LearnedBabelRoute> = HashMap::new();
        let mut learned: HashMap<NetAddr, LearnedBabelRoute> = HashMap::new();

        let hello_dur = Duration::from_secs(u64::from(self.cfg.hello_interval_secs.max(1)));
        let update_dur = Duration::from_secs(u64::from(self.cfg.update_interval_secs.max(2)));
        let hold_dur = update_dur * 3 + Duration::from_secs(2);
        let source_gc_dur = Duration::from_secs(180);

        let mut hello_tick = tokio::time::interval(hello_dur);
        let mut update_tick = tokio::time::interval(update_dur);
        let mut rx_buf = [0u8; 4096];

        let ae = match self.cfg.family {
            AddrFamily::Ipv4 => AE_IPV4,
            AddrFamily::Ipv6 => AE_IPV6,
        };

        // RFC 8966 §3.8.1.1: solicit a full route table dump from peers immediately on startup
        if !self.cfg.peers.is_empty() {
            let req = encode_packet(&[BabelTlv::RouteRequest { prefix: None }]);
            for peer in &self.cfg.peers {
                let _ = socket.send_to(&req, peer.endpoint).await;
            }
        }

        loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    let mut tlvs = vec![BabelTlv::RouterId(my_rid)];
                    for prefix in local_exports.keys() {
                        tlvs.push(BabelTlv::Update {
                            ae,
                            flags: 0,
                            plen: prefix.prefix_len(),
                            omitted: 0,
                            interval_cs: 100,
                            seqno: my_seqno,
                            metric: BABEL_INFINITY,
                            prefix: *prefix,
                        });
                    }
                    let pkts = encode_packets_chunked(&tlvs, BABEL_SAFE_MTU);
                    for peer in &self.cfg.peers {
                        for pkt in &pkts {
                            let _ = socket.send_to(pkt, peer.endpoint).await;
                        }
                    }
                    break;
                }
                _ = hello_tick.tick() => {
                    let now = Instant::now();
                    let mut decayed_peers = Vec::new();
                    for (&ep, st) in &mut nbr_links {
                        if st.decay_on_silence(now, hello_dur) {
                            decayed_peers.push((ep, st.link_cost()));
                        }
                    }
                    if !decayed_peers.is_empty() {
                        let mut affected = std::collections::HashSet::new();
                        for (ep, new_cost) in decayed_peers {
                            for ((pfx, cand_ep), cand) in candidates.iter_mut() {
                                if *cand_ep == ep {
                                    cand.metric = if new_cost == BABEL_INFINITY {
                                        BABEL_INFINITY
                                    } else {
                                        cand.adv_metric.saturating_add(new_cost)
                                    };
                                    affected.insert(*pfx);
                                }
                            }
                        }
                        for pfx in affected {
                            self.reselect_prefix(
                                &ctx,
                                &socket,
                                pfx,
                                &candidates,
                                &mut learned,
                                &mut feasibility,
                            )
                            .await;
                        }
                    }

                    hello_seqno = hello_seqno.wrapping_add(1);
                    let interval_cs = self.cfg.hello_interval_secs.saturating_mul(100);
                    for peer in &self.cfg.peers {
                        let dyn_rxcost = nbr_links
                            .get(&peer.endpoint)
                            .map(|l| l.rxcost())
                            .unwrap_or(peer.rxcost);
                        let tlvs = vec![
                            BabelTlv::Hello {
                                flags: 0,
                                seqno: hello_seqno,
                                interval_cs,
                            },
                            BabelTlv::Ihu {
                                ae,
                                rxcost: dyn_rxcost,
                                interval_cs,
                                address: Some(peer.gateway),
                            },
                        ];
                        let _ = socket.send_to(&encode_packet(&tlvs), peer.endpoint).await;
                    }
                }
                _ = update_tick.tick() => {
                    let now = Instant::now();
                    let expired_keys: Vec<(NetAddr, SocketAddr)> = candidates
                        .iter()
                        .filter_map(|(k, r)| if now >= r.expires_at { Some(*k) } else { None })
                        .collect();
                    let mut affected_prefixes = std::collections::HashSet::new();
                    for key in expired_keys {
                        candidates.remove(&key);
                        affected_prefixes.insert(key.0);
                    }
                    for pfx in affected_prefixes {
                        self.reselect_prefix(
                            &ctx,
                            &socket,
                            pfx,
                            &candidates,
                            &mut learned,
                            &mut feasibility,
                        )
                        .await;
                    }

                    // RFC 8966 §3.7.3: garbage-collect stale feasibility entries once no candidate remains
                    feasibility_touched.retain(|key, touched| {
                        let keep = now.duration_since(*touched) < source_gc_dur
                            || candidates
                                .values()
                                .any(|c| c.prefix == key.0 && c.router_id == key.1);
                        if !keep {
                            feasibility.remove(key);
                        }
                        keep
                    });

                    // RFC 8966 §3.7.2: do NOT increment my_seqno on periodic updates (only on SeqnoRequest)
                    let interval_cs = self.cfg.update_interval_secs.saturating_mul(100);
                    for peer in &self.cfg.peers {
                        for pkt in self.build_updates_for_peer(
                            ae,
                            my_rid,
                            my_seqno,
                            interval_cs,
                            peer.endpoint,
                            None,
                            &local_exports,
                            &learned,
                        ) {
                            let _ = socket.send_to(&pkt, peer.endpoint).await;
                        }
                    }
                }
                ev = ctx.channel.recv_event() => {
                    let Some(ev) = ev else { break; };
                    if let RouteEvent::RouteChanged { prefix, new, .. } = ev {
                        match new {
                            Some(route) => {
                                let is_babel_self = route.source.proto_name == self.cfg.name;
                                local_exports.insert(prefix, route);
                                if !is_babel_self && prefix.family() == self.cfg.family {
                                    // RFC 8966 §3.7.2: send triggered update on new/changed route
                                    let interval_cs =
                                        self.cfg.update_interval_secs.saturating_mul(100);
                                    for peer in &self.cfg.peers {
                                        for pkt in self.build_updates_for_peer(
                                            ae,
                                            my_rid,
                                            my_seqno,
                                            interval_cs,
                                            peer.endpoint,
                                            Some(prefix),
                                            &local_exports,
                                            &learned,
                                        ) {
                                            let _ = socket.send_to(&pkt, peer.endpoint).await;
                                        }
                                    }
                                }
                            }
                            None => {
                                local_exports.remove(&prefix);
                                let retract = encode_packet(&[
                                    BabelTlv::RouterId(my_rid),
                                    BabelTlv::Update {
                                        ae,
                                        flags: 0,
                                        plen: prefix.prefix_len(),
                                        omitted: 0,
                                        interval_cs: 100,
                                        seqno: my_seqno,
                                        metric: BABEL_INFINITY,
                                        prefix,
                                    },
                                ]);
                                for peer in &self.cfg.peers {
                                    let _ = socket.send_to(&retract, peer.endpoint).await;
                                }
                            }
                        }
                    }
                }
                recv = socket.recv_from(&mut rx_buf) => {
                    if let Ok((n, src)) = recv {
                        let Ok(tlvs) = decode_packet(&rx_buf[..n]) else {
                            continue;
                        };
                        let peer_cfg = peer_by_ep.get(&src).copied();
                        let base_rx = peer_cfg.map(|p| p.rxcost).unwrap_or(96);
                        let mut cur_rid = None;
                        let mut cur_nh = peer_cfg.map(|p| p.gateway).unwrap_or_else(|| src.ip());
                        let iface = peer_cfg.and_then(|p| p.interface.clone());

                        for tlv in tlvs {
                            match tlv {
                                BabelTlv::Hello { seqno, .. } => {
                                    nbr_links
                                        .entry(src)
                                        .or_insert_with(|| NeighborLinkState::new(base_rx))
                                        .on_hello(seqno);
                                }
                                BabelTlv::Ihu { rxcost, address, .. } => {
                                    // RFC 8966 §4.6.6: ignore IHU addressed to another node on a shared link
                                    if let Some(dst) = address {
                                        let local_ip = self.cfg.bind_addr.ip();
                                        if !local_ip.is_unspecified()
                                            && !local_ip.is_loopback()
                                            && dst != local_ip
                                        {
                                            continue;
                                        }
                                    }
                                    nbr_links
                                        .entry(src)
                                        .or_insert_with(|| NeighborLinkState::new(base_rx))
                                        .on_ihu(rxcost);
                                }
                                BabelTlv::RouterId(rid) => cur_rid = Some(rid),
                                BabelTlv::NextHop(nh) => cur_nh = nh,
                                BabelTlv::WildcardRetraction { .. } => {
                                    let retracted: Vec<NetAddr> = candidates
                                        .keys()
                                        .filter_map(|(pfx, ep)| if *ep == src { Some(*pfx) } else { None })
                                        .collect();
                                    candidates.retain(|_, c| c.peer_endpoint != src);
                                    for pfx in retracted {
                                        self.reselect_prefix(
                                            &ctx,
                                            &socket,
                                            pfx,
                                            &candidates,
                                            &mut learned,
                                            &mut feasibility,
                                        )
                                        .await;
                                    }
                                }
                                BabelTlv::Update {
                                    flags,
                                    interval_cs,
                                    seqno,
                                    metric,
                                    prefix,
                                    ..
                                } => {
                                    if prefix.family() != self.cfg.family {
                                        continue;
                                    }
                                    // RFC 8966 §4.6.9 flag 0x40: derive router_id from IPv6 prefix IID
                                    let rid = if (flags & 0x40) != 0 {
                                        if let NetAddr::V6(v6) = prefix {
                                            let oct = v6.network().octets();
                                            u64::from_be_bytes([
                                                oct[8], oct[9], oct[10], oct[11], oct[12], oct[13],
                                                oct[14], oct[15],
                                            ])
                                        } else {
                                            cur_rid.unwrap_or(0)
                                        }
                                    } else {
                                        cur_rid.unwrap_or(0)
                                    };
                                    if rid == my_rid {
                                        continue;
                                    }
                                    if metric == BABEL_INFINITY {
                                        candidates.remove(&(prefix, src));
                                        self.reselect_prefix(
                                            &ctx,
                                            &socket,
                                            prefix,
                                            &candidates,
                                            &mut learned,
                                            &mut feasibility,
                                        )
                                        .await;
                                        continue;
                                    }

                                    let link_cost = nbr_links
                                        .get(&src)
                                        .map(|l| l.link_cost())
                                        .unwrap_or(base_rx);
                                    if link_cost == BABEL_INFINITY {
                                        continue;
                                    }
                                    let total_metric = metric.saturating_add(link_cost);

                                    let same_peer = learned
                                        .get(&prefix)
                                        .is_some_and(|cur| cur.peer_endpoint == src);
                                    let fd = feasibility.get(&(prefix, rid)).copied();
                                    let feasible = is_feasible(fd, seqno, metric, same_peer);

                                    // RFC 8966 §3.5.3: route expiry is ~3.5x advertised update interval
                                    let rx_hold = if interval_cs > 0 {
                                        Duration::from_millis(
                                            u64::from(interval_cs).saturating_mul(35).max(1_500),
                                        )
                                    } else {
                                        hold_dur
                                    };
                                    feasibility_touched.insert((prefix, rid), Instant::now());
                                    candidates.insert(
                                        (prefix, src),
                                        LearnedBabelRoute {
                                            prefix,
                                            router_id: rid,
                                            seqno,
                                            adv_metric: metric,
                                            metric: total_metric,
                                            nexthop: cur_nh,
                                            interface: iface.clone(),
                                            peer_endpoint: src,
                                            expires_at: Instant::now() + rx_hold,
                                        },
                                    );

                                    if !feasible {
                                        debug!(protocol = %self.cfg.name, %prefix, seqno, metric, "infeasible Babel update stored; checking fallback");
                                    }
                                    self.reselect_prefix(
                                        &ctx,
                                        &socket,
                                        prefix,
                                        &candidates,
                                        &mut learned,
                                        &mut feasibility,
                                    )
                                    .await;
                                }
                                BabelTlv::RouteRequest { prefix } => {
                                    let interval_cs = self.cfg.update_interval_secs.saturating_mul(100);
                                    for pkt in self.build_updates_for_peer(
                                        ae,
                                        my_rid,
                                        my_seqno,
                                        interval_cs,
                                        src,
                                        prefix,
                                        &local_exports,
                                        &learned,
                                    ) {
                                        let _ = socket.send_to(&pkt, src).await;
                                    }
                                }
                                BabelTlv::SeqnoRequest {
                                    seqno,
                                    hop_count,
                                    router_id,
                                    prefix,
                                } => {
                                    // RFC 8966 §3.8.1.2: if request targets our own router_id, advance
                                    // seqno to satisfy the requested seqno and re-advertise.
                                    if router_id == my_rid && local_exports.contains_key(&prefix) {
                                        let diff = seqno.wrapping_sub(my_seqno) as i16;
                                        if diff > 0 {
                                            my_seqno = seqno;
                                        }
                                        let interval_cs = self.cfg.update_interval_secs.saturating_mul(100);
                                        for pkt in self.build_updates_for_peer(
                                            ae,
                                            my_rid,
                                            my_seqno,
                                            interval_cs,
                                            src,
                                            Some(prefix),
                                            &local_exports,
                                            &learned,
                                        ) {
                                            let _ = socket.send_to(&pkt, src).await;
                                        }
                                    } else if hop_count > 1 {
                                        // RFC 8966 §3.8.1.2: forward SeqnoRequest toward selected/candidate peer
                                        if let Some(cand) = learned.get(&prefix)
                                            && cand.peer_endpoint != src {
                                                let fwd = encode_packet(&[BabelTlv::SeqnoRequest {
                                                    seqno,
                                                    hop_count: hop_count - 1,
                                                    router_id,
                                                    prefix,
                                                }]);
                                                let _ = socket.send_to(&fwd, cand.peer_endpoint).await;
                                            }
                                    }
                                }
                            }
                        }
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let _ = reply.send(ProtoStatus {
                                name: self.cfg.name.clone(),
                                class: ProtoClass::Babel,
                                table: self.cfg.table.clone(),
                                state: ProtoState::Up,
                                info: format!(
                                    "{} peers ({} learned, {} exported)",
                                    self.cfg.peers.len(),
                                    learned.len(),
                                    local_exports.len()
                                ),
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => { let _ = reply.send(Ok(())); }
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
    use iris_core::IrisDaemon;
    use iris_filter::AcceptAllFilter;
    use iris_sys::memory::MemoryKernelBackend;
    use std::net::{Ipv4Addr, UdpSocket as StdUdp};
    use std::str::FromStr;

    #[test]
    fn feasibility_allows_refresh_from_selected_peer_but_blocks_loop_from_other() {
        let fd = Some(FeasibilityDist {
            seqno: 5,
            metric: 96,
        });
        // Same selected peer refresh with identical (seqno, metric) -> allowed
        assert!(is_feasible(fd, 5, 96, true));
        // Different peer with equal metric -> rejected (prevents loop)
        assert!(!is_feasible(fd, 5, 96, false));
        // Higher seqno from any peer -> allowed
        assert!(is_feasible(fd, 6, 500, false));
        // Lower metric at same seqno from any peer -> allowed
        assert!(is_feasible(fd, 5, 64, false));
    }

    #[tokio::test]
    async fn two_babel_routers_exchange_routes_with_feasibility() {
        let ep1 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let ep2 = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();

        let d1 = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 1), Arc::new(MemoryKernelBackend::new()));
        let d2 = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 2), Arc::new(MemoryKernelBackend::new()));
        let t1 = d1.create_table("master4", AddrFamily::Ipv4).await.unwrap();
        let t2 = d2.create_table("master4", AddrFamily::Ipv4).await.unwrap();

        let ch1 = t1
            .attach_channel(ChannelConfig {
                export_enabled: false,
                ..ChannelConfig::new("static1")
            })
            .await
            .unwrap();
        let pfx = NetAddr::from_str("172.20.1.0/24").unwrap();
        ch1.update(RouteEntry::new(
            pfx,
            RouteSourceId::new("static1", 0),
            Arc::new(RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole)),
        ))
        .await
        .unwrap();

        let b1 = BabelProtocol::new(BabelConfig {
            name: "babel1".into(),
            table: "master4".into(),
            family: AddrFamily::Ipv4,
            bind_addr: ep1,
            hello_interval_secs: 1,
            update_interval_secs: 1,
            preference: 130,
            peers: vec![BabelPeerConfig {
                endpoint: ep2,
                gateway: "10.0.12.2".parse().unwrap(),
                interface: Some("wg0".into()),
                rxcost: 96,
            }],
            in_filter: Arc::new(AcceptAllFilter),
            out_filter: Arc::new(AcceptAllFilter),
        });
        let b2 = BabelProtocol::new(BabelConfig {
            name: "babel2".into(),
            table: "master4".into(),
            family: AddrFamily::Ipv4,
            bind_addr: ep2,
            hello_interval_secs: 1,
            update_interval_secs: 1,
            preference: 130,
            peers: vec![BabelPeerConfig {
                endpoint: ep1,
                gateway: "10.0.12.1".parse().unwrap(),
                interface: Some("wg0".into()),
                rxcost: 96,
            }],
            in_filter: Arc::new(AcceptAllFilter),
            out_filter: Arc::new(AcceptAllFilter),
        });

        d1.spawn_protocol(Box::new(b1)).await.unwrap();
        d2.spawn_protocol(Box::new(b2)).await.unwrap();

        tokio::time::sleep(Duration::from_millis(1300)).await;
        let r2 = t2.query_routes(Some(pfx)).await.unwrap();
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].routes[0].attrs.source, RouteSource::Babel);
        assert_eq!(r2[0].routes[0].attrs.igp_metric, Some(96));

        d1.shutdown().await;
        d2.shutdown().await;
    }

    #[tokio::test]
    async fn wildcard_retraction_withdraws_all_routes_from_peer() {
        let fake_peer = StdUdp::bind("127.0.0.1:0").unwrap();
        let peer_ep = fake_peer.local_addr().unwrap();
        let babel_ep = StdUdp::bind("127.0.0.1:0").unwrap().local_addr().unwrap();

        let d = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 2), Arc::new(MemoryKernelBackend::new()));
        let t = d.create_table("master4", AddrFamily::Ipv4).await.unwrap();

        let b = BabelProtocol::new(BabelConfig {
            name: "babel_wc".into(),
            table: "master4".into(),
            family: AddrFamily::Ipv4,
            bind_addr: babel_ep,
            hello_interval_secs: 5,
            update_interval_secs: 5,
            preference: 130,
            peers: vec![BabelPeerConfig {
                endpoint: peer_ep,
                gateway: "10.0.12.1".parse().unwrap(),
                interface: Some("eth0".into()),
                rxcost: 96,
            }],
            in_filter: Arc::new(AcceptAllFilter),
            out_filter: Arc::new(AcceptAllFilter),
        });
        d.spawn_protocol(Box::new(b)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let pfx1 = NetAddr::from_str("10.99.1.0/24").unwrap();
        let pfx2 = NetAddr::from_str("10.99.2.0/24").unwrap();
        let adv = encode_packet(&[
            BabelTlv::RouterId(0x1111_2222_3333_4444),
            BabelTlv::Update {
                ae: AE_IPV4,
                flags: 0,
                plen: 24,
                omitted: 0,
                interval_cs: 500,
                seqno: 1,
                metric: 0,
                prefix: pfx1,
            },
            BabelTlv::Update {
                ae: AE_IPV4,
                flags: 0,
                plen: 24,
                omitted: 0,
                interval_cs: 500,
                seqno: 1,
                metric: 0,
                prefix: pfx2,
            },
        ]);
        fake_peer.send_to(&adv, babel_ep).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(t.query_routes(None).await.unwrap().len(), 2);

        // Single RFC 8966 wildcard retraction clears both routes
        let retract = encode_packet(&[BabelTlv::WildcardRetraction {
            interval_cs: 500,
            seqno: 2,
        }]);
        fake_peer.send_to(&retract, babel_ep).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(t.query_routes(None).await.unwrap().is_empty());

        d.shutdown().await;
    }
}
