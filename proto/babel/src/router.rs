//! The state of one Babel instance, and what it does with packets and routes.

use std::collections::{HashMap, hash_map::Entry};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use iris_core::ProtocolContext;
use iris_rib::{ChannelHandle, RouteEvent};
use iris_types::{
    AddrFamily, DelayCost, InterfaceInfo, NetAddr, Nexthop, RouteAttrs, RouteDest, RouteEntry,
    RouteSource, RouteSourceId, interface_matches,
};
use tracing::{debug, info, warn};

use crate::delay::{Clock, Stamps};
use crate::packet::{
    AE_IPV4, AE_IPV4_VIA_IPV6, AE_IPV6, BABEL_INFINITY, BabelTlv, decode_packet, encode_packet,
    encode_packets_chunked,
};
use crate::transport::Transport;
use crate::{BabelConfig, FeasibilityDist, LearnedBabelRoute, NeighborLinkState, is_feasible};

/// More neighbors than this are not accepted without being configured.
const MAX_DISCOVERED: usize = 1000;
/// How long to remember the best route ever announced after the last one is gone (RFC 8966, 3.7.3)
const SOURCE_LIFETIME: Duration = Duration::from_secs(180);
/// The length of a Hello with a timestamp
const HELLO_LEN: usize = 14;
/// The length of an IHU with a whole IPv6 address and timestamps
const MAX_IHU_LEN: usize = 34;
/// How far a request for a new route travels
const HOP_COUNT: u8 = 64;

pub(crate) struct Neighbor {
    gateway: IpAddr,
    pub interface: Option<String>,
    /// How to announce IPv4 prefixes: over IPv6 they need a next hop, which is the IPv4 address
    /// of the interface or, if it has none, its IPv6 address (RFC 9229).
    ipv4: (u8, Option<IpAddr>),
    is_configured: bool,
    pub link: NeighborLinkState,
}

/// One on which to look for neighbors
pub(crate) struct Interface {
    pub name: String,
    rxcost: u16,
    delay_cost: Option<DelayCost>,
    ipv4: (u8, Option<IpAddr>),
    pub hello_seqno: u16,
}

pub(crate) struct Router {
    pub cfg: BabelConfig,
    pub ctx: ProtocolContext,
    pub second: Option<(AddrFamily, ChannelHandle)>,
    pub socket: Transport,
    pub own_id: u64,
    pub seqno: u16,
    pub hello_seqno: u16,
    pub clock: Clock,
    pub neighbors: HashMap<SocketAddr, Neighbor>,
    /// By their index
    pub interfaces: HashMap<u32, Interface>,
    /// The best routes of the tables, which are what others may learn
    pub exports: HashMap<NetAddr, RouteEntry>,
    candidates: HashMap<NetAddr, HashMap<SocketAddr, LearnedBabelRoute>>,
    /// Those of the candidates that are in the tables
    pub learned: HashMap<NetAddr, LearnedBabelRoute>,
    feasibility: HashMap<(NetAddr, u64), (FeasibilityDist, Instant)>,
}

fn centiseconds(secs: u16) -> u16 {
    secs.saturating_mul(100)
}

/// See [`Neighbor::ipv4`].
fn announce_ipv4(interface: Option<&InterfaceInfo>) -> (u8, Option<IpAddr>) {
    let mut addrs = interface.into_iter().flat_map(|i| &i.addrs);
    let own = addrs.find_map(|a| match a {
        // A neighbor cannot reach a /32 without a route of its own.
        NetAddr::V4(net) if net.prefix_len() < 32 => Some(IpAddr::V4(net.addr())),
        _ => None,
    });
    own.map_or((AE_IPV4_VIA_IPV6, None), |ip| (AE_IPV4, Some(ip)))
}

fn plain_ae(family: AddrFamily) -> u8 {
    match family {
        AddrFamily::Ipv4 => AE_IPV4,
        AddrFamily::Ipv6 => AE_IPV6,
    }
}

fn retraction(prefix: NetAddr, seqno: u16) -> BabelTlv {
    BabelTlv::Update {
        ae: plain_ae(prefix.family()),
        flags: 0,
        plen: prefix.prefix_len(),
        omitted: 0,
        interval_cs: 100,
        seqno,
        metric: BABEL_INFINITY,
        prefix,
    }
}

impl Router {
    pub fn new(
        cfg: BabelConfig,
        ctx: ProtocolContext,
        second: Option<(AddrFamily, ChannelHandle)>,
        socket: Transport,
    ) -> Self {
        Self {
            own_id: u32::from(ctx.router_id).into(),
            cfg,
            ctx,
            second,
            socket,
            seqno: 1,
            hello_seqno: 1,
            clock: Clock::start(),
            neighbors: HashMap::new(),
            interfaces: HashMap::new(),
            exports: HashMap::new(),
            candidates: HashMap::new(),
            learned: HashMap::new(),
            feasibility: HashMap::new(),
        }
    }

    fn channel(&self, family: AddrFamily) -> &ChannelHandle {
        match &self.second {
            Some((second, channel)) if *second == family => channel,
            _ => &self.ctx.channel,
        }
    }

    /// Finds the interfaces and configured neighbors that can be used now.
    pub async fn look_at_interfaces(&mut self) {
        let is_link_local =
            |a: &NetAddr| matches!(a, NetAddr::V6(net) if net.addr().is_unicast_link_local());
        let needs_interfaces =
            !self.cfg.interfaces.is_empty() || self.cfg.peers.iter().any(|p| p.endpoint.is_ipv6());
        let infos = if needs_interfaces {
            match self.ctx.list_interfaces().await {
                Ok(infos) => infos,
                Err(error) => {
                    warn!(protocol = %self.cfg.name, %error, "cannot list interfaces");
                    return;
                }
            }
        } else {
            Vec::new()
        };

        let mut interfaces = HashMap::new();
        for info in infos.iter().filter(|i| i.up && !i.loopback) {
            let mut configs = self.cfg.interfaces.iter();
            let config = configs.find(|c| interface_matches(&c.pattern, &info.name));
            let has_address = info.addrs.iter().any(is_link_local);
            let Some(config) = config.filter(|_| has_address) else {
                continue;
            };
            if !self.interfaces.contains_key(&info.index) {
                if let Err(error) = self.socket.join(info.index) {
                    warn!(protocol = %self.cfg.name, interface = %info.name, %error, "cannot use interface");
                    continue;
                }
                info!(protocol = %self.cfg.name, interface = %info.name, "looking for Babel neighbors");
            }
            let interface = Interface {
                name: info.name.clone(),
                rxcost: config.rxcost,
                delay_cost: config.delay_cost,
                ipv4: announce_ipv4(Some(info)),
                hello_seqno: self
                    .interfaces
                    .get(&info.index)
                    .map_or(1, |i| i.hello_seqno),
            };
            interfaces.insert(info.index, interface);
        }
        self.interfaces = interfaces;

        let mut configured = HashMap::new();
        for peer in &self.cfg.peers {
            let mut endpoint = peer.endpoint;
            let mut interface = peer.interface.clone();
            let mut ipv4 = (AE_IPV4, None);
            if let SocketAddr::V6(addr) = &mut endpoint {
                let info = infos.iter().find(|i| match addr.scope_id() {
                    0 => Some(&i.name) == interface.as_ref(),
                    index => i.index == index,
                });
                if addr.ip().is_unicast_link_local() {
                    let Some(info) = info else {
                        debug!(protocol = %self.cfg.name, neighbor = %addr.ip(), "the interface of a Babel neighbor is missing");
                        continue;
                    };
                    addr.set_scope_id(info.index);
                    interface = Some(info.name.clone());
                    // Others only send their Hellos to the group.
                    if self.cfg.bind_addr.ip().is_unspecified() {
                        let _ = self.socket.join(info.index);
                    }
                }
                ipv4 = announce_ipv4(info);
            }
            configured.insert(endpoint, (peer, interface, ipv4));
        }

        let mut gone = Vec::new();
        for (endpoint, neighbor) in &mut self.neighbors {
            if let Some((_, _, ipv4)) = configured.get(endpoint) {
                neighbor.ipv4 = *ipv4;
            } else if let (false, SocketAddr::V6(addr)) = (neighbor.is_configured, endpoint)
                && let Some(interface) = self.interfaces.get(&addr.scope_id())
            {
                neighbor.ipv4 = interface.ipv4;
            } else {
                gone.push(*endpoint);
            }
        }
        let mut new = Vec::new();
        for (endpoint, (peer, interface, ipv4)) in configured {
            if let Entry::Vacant(entry) = self.neighbors.entry(endpoint) {
                entry.insert(Neighbor {
                    gateway: peer.gateway,
                    interface,
                    ipv4,
                    is_configured: true,
                    link: NeighborLinkState::new(peer.rxcost, peer.delay_cost),
                });
                new.push(endpoint);
            }
        }
        for endpoint in gone {
            self.remove_neighbor(endpoint).await;
        }
        // Do not wait for the next regular update.
        let request = encode_packet(&[BabelTlv::RouteRequest { prefix: None }]);
        for endpoint in new {
            self.socket.send_to(&request, endpoint).await;
        }
    }

    async fn remove_neighbor(&mut self, endpoint: SocketAddr) {
        self.neighbors.remove(&endpoint);
        self.socket.forget(&endpoint);
        info!(protocol = %self.cfg.name, neighbor = %endpoint, "Babel neighbor is gone");
        self.drop_routes_of(endpoint).await;
    }

    async fn drop_routes_of(&mut self, endpoint: SocketAddr) {
        let mut lost = Vec::new();
        self.candidates.retain(|prefix, routes| {
            if routes.remove(&endpoint).is_some() {
                lost.push(*prefix);
            }
            !routes.is_empty()
        });
        for prefix in lost {
            self.reselect(prefix).await;
        }
    }

    /// Whether to listen to somebody who is not configured
    fn may_discover(&self, src: SocketAddr) -> bool {
        let SocketAddr::V6(addr) = src else {
            return false;
        };
        addr.ip().is_unicast_link_local()
            && addr.port() == self.cfg.bind_addr.port()
            && self.interfaces.contains_key(&addr.scope_id())
            && self.neighbors.len() < self.cfg.peers.len() + MAX_DISCOVERED
    }

    /// Notices who has not been heard for a while.
    pub async fn check_neighbors(&mut self) {
        let now = Instant::now();
        let hello = self.cfg.hello_interval();
        let (mut changed, mut gone) = (Vec::new(), Vec::new());
        for (endpoint, neighbor) in &mut self.neighbors {
            if !neighbor.link.decay_on_silence(now, hello) {
                continue;
            }
            if !neighbor.is_configured && neighbor.link.hello_history == 0 {
                gone.push(*endpoint);
            } else {
                changed.push(*endpoint);
            }
        }
        for endpoint in gone {
            self.remove_neighbor(endpoint).await;
        }
        for endpoint in changed {
            self.update_costs(endpoint).await;
        }
    }

    /// Applies the current cost of a link to all routes over it.
    async fn update_costs(&mut self, endpoint: SocketAddr) {
        let Some(neighbor) = self.neighbors.get(&endpoint) else {
            return;
        };
        let cost = neighbor.link.link_cost();
        let mut affected = Vec::new();
        for (prefix, routes) in &mut self.candidates {
            if let Some(route) = routes.get_mut(&endpoint) {
                let metric = route.adv_metric.saturating_add(cost);
                if metric != route.metric {
                    route.set_metric(metric);
                    affected.push(*prefix);
                }
            }
        }
        for prefix in affected {
            self.reselect(prefix).await;
        }
    }

    pub async fn say_hello(&mut self) {
        let interval_cs = centiseconds(self.cfg.hello_interval_secs);
        let clock = self.clock;
        // The time has to be that of sending.
        let hello = |seqno, interval_cs| BabelTlv::Hello {
            flags: 0,
            seqno,
            interval_cs,
            timestamp: Some(clock.now()),
        };
        let ihu = |endpoint: &SocketAddr, neighbor: &Neighbor| BabelTlv::Ihu {
            rxcost: neighbor.link.rxcost(),
            interval_cs,
            address: Some(endpoint.ip()),
            timestamps: neighbor.link.delay.echo(),
        };
        let max_packet = self.socket.max_packet();
        for (index, interface) in &mut self.interfaces {
            let Some(group) = self.socket.group(*index) else {
                continue;
            };
            let on_interface = |(endpoint, neighbor): &(&SocketAddr, &Neighbor)| {
                !neighbor.is_configured
                    && matches!(endpoint, SocketAddr::V6(a) if a.scope_id() == *index)
            };
            let neighbors = self.neighbors.iter().filter(on_interface);
            let ihus: Vec<_> = neighbors.map(|(e, n)| ihu(e, n)).collect();
            // Every IHU needs a Hello in the same packet. After the first, they are extra ones,
            // which promise no next one.
            let fitting = (max_packet.saturating_sub(4 + HELLO_LEN) / MAX_IHU_LEN).max(1);
            let mut chunks = ihus.chunks(fitting);
            let mut chunk = Some(chunks.next().unwrap_or_default());
            let mut interval_cs = interval_cs;
            while let Some(ihus) = chunk {
                interface.hello_seqno = interface.hello_seqno.wrapping_add(1);
                let mut tlvs = vec![hello(interface.hello_seqno, interval_cs)];
                tlvs.extend_from_slice(ihus);
                self.socket.send_to(&encode_packet(&tlvs), group).await;
                interval_cs = 0;
                chunk = chunks.next();
            }
        }
        self.hello_seqno = self.hello_seqno.wrapping_add(1);
        for (endpoint, neighbor) in self.neighbors.iter().filter(|(_, n)| n.is_configured) {
            let hello = hello(self.hello_seqno, interval_cs);
            let packet = encode_packet(&[hello, ihu(endpoint, neighbor)]);
            self.socket.send_to(&packet, *endpoint).await;
        }
    }

    /// Forgets the routes that were not announced again.
    pub async fn expire(&mut self) {
        let now = Instant::now();
        let mut lost = Vec::new();
        self.candidates.retain(|prefix, routes| {
            let before = routes.len();
            routes.retain(|_, r| now < r.expires_at);
            if routes.len() != before {
                lost.push(*prefix);
            }
            !routes.is_empty()
        });
        for prefix in lost {
            self.reselect(prefix).await;
        }
        let candidates = &self.candidates;
        self.feasibility.retain(|(prefix, router), (_, touched)| {
            let mut routes = candidates.get(prefix).into_iter().flat_map(HashMap::values);
            now.duration_since(*touched) < SOURCE_LIFETIME || routes.any(|r| r.router_id == *router)
        });
    }

    /// The updates about one prefix, or all, for a neighbor. Only what the tables export counts:
    /// that already is the best route and has passed the filter.
    fn updates_for(&self, endpoint: SocketAddr, only: Option<NetAddr>) -> Vec<Vec<u8>> {
        let Some(neighbor) = self.neighbors.get(&endpoint) else {
            return Vec::new();
        };
        let (ae4, next_hop) = neighbor.ipv4;
        let has_ipv4 = match only {
            Some(prefix) => prefix.family() == AddrFamily::Ipv4,
            None => self.cfg.channel(AddrFamily::Ipv4).is_some(),
        };
        let mut tlvs = Vec::new();
        tlvs.extend(next_hop.filter(|_| has_ipv4).map(BabelTlv::NextHop));
        let mut router_id: Option<u64> = None;
        let one = only.and_then(|p| self.exports.get_key_value(&p));
        let all = only.is_none().then_some(&self.exports);
        for (prefix, route) in one.into_iter().chain(all.into_iter().flatten()) {
            let (id, seqno, metric) = if route.source.proto_name == self.cfg.name {
                match self.learned.get(prefix) {
                    // Split horizon: the neighbor told us.
                    Some(r) if r.peer_endpoint != endpoint => (r.router_id, r.seqno, r.metric),
                    _ => continue,
                }
            } else {
                let metric = route.attrs.igp_metric.unwrap_or(0);
                let metric = metric.min((BABEL_INFINITY - 1).into()) as u16;
                (self.own_id, self.seqno, metric)
            };
            if router_id != Some(id) {
                tlvs.push(BabelTlv::RouterId(id));
                router_id = Some(id);
            }
            tlvs.push(BabelTlv::Update {
                ae: match prefix.family() {
                    AddrFamily::Ipv4 => ae4,
                    AddrFamily::Ipv6 => AE_IPV6,
                },
                flags: 0,
                plen: prefix.prefix_len(),
                omitted: 0,
                interval_cs: centiseconds(self.cfg.update_interval_secs),
                seqno,
                metric,
                prefix: *prefix,
            });
        }
        if router_id.is_none() {
            return Vec::new();
        }
        encode_packets_chunked(&tlvs, self.socket.max_packet())
    }

    async fn send_updates(&self, endpoint: SocketAddr, only: Option<NetAddr>) {
        for packet in self.updates_for(endpoint, only) {
            self.socket.send_to(&packet, endpoint).await;
        }
    }

    pub async fn send_all(&self) {
        for endpoint in self.neighbors.keys() {
            self.send_updates(*endpoint, None).await;
        }
    }

    async fn send_to_all(&self, tlvs: &[BabelTlv]) {
        for packet in encode_packets_chunked(tlvs, self.socket.max_packet()) {
            for endpoint in self.neighbors.keys() {
                self.socket.send_to(&packet, *endpoint).await;
            }
        }
    }

    /// The best route of a table has changed.
    pub async fn on_route(&mut self, event: RouteEvent) {
        let RouteEvent::RouteChanged { prefix, new, .. } = event else {
            return;
        };
        if let Some(route) = new {
            self.exports.insert(prefix, route);
            for endpoint in self.neighbors.keys() {
                self.send_updates(*endpoint, Some(prefix)).await;
            }
        } else if self.exports.remove(&prefix).is_some() {
            let tlvs = [
                BabelTlv::RouterId(self.own_id),
                retraction(prefix, self.seqno),
            ];
            self.send_to_all(&tlvs).await;
        }
    }

    pub async fn retract_all(&self) {
        if self.exports.is_empty() {
            return;
        }
        let mut tlvs = vec![BabelTlv::RouterId(self.own_id)];
        tlvs.extend(self.exports.keys().map(|p| retraction(*p, self.seqno)));
        self.send_to_all(&tlvs).await;
    }

    async fn publish(&self, route: &LearnedBabelRoute) -> bool {
        let family = route.prefix.family();
        let Some(config) = self.cfg.channel(family) else {
            return false;
        };
        let hop = Nexthop {
            gateway: Some(route.nexthop),
            interface: route.interface.clone(),
            weight: 1,
            ..Nexthop::default()
        };
        let mut attrs = RouteAttrs::new(
            config.preference,
            RouteSource::Babel,
            RouteDest::Unicast(vec![hop].into()),
        );
        attrs.igp_metric = Some(route.metric.into());
        let entry = RouteEntry::new(
            route.prefix,
            RouteSourceId::new(self.cfg.name.clone(), 0),
            self.ctx.interner.intern(attrs),
        );
        self.channel(family).update(entry).await.is_ok()
    }

    /// Hands all routes to the filters once more.
    pub async fn publish_again(&self) {
        let second = self.second.iter().map(|(_, channel)| channel);
        let channels: Vec<_> = std::iter::once(&self.ctx.channel).chain(second).collect();
        for channel in &channels {
            let _ = channel.begin_refresh().await;
        }
        for route in self.learned.values() {
            self.publish(route).await;
        }
        for channel in &channels {
            let _ = channel.end_refresh().await;
        }
    }

    /// Installs the best route to a prefix that cannot be a loop. If there is none, withdraws the
    /// last one and asks for a newer.
    async fn reselect(&mut self, prefix: NetAddr) {
        let now = Instant::now();
        let current = self.learned.get(&prefix).map(|r| r.peer_endpoint);
        let routes = self.candidates.get(&prefix);
        let usable = routes
            .into_iter()
            .flat_map(HashMap::values)
            .filter(|r| now < r.expires_at && r.metric < BABEL_INFINITY)
            .filter(|r| {
                let known = self.feasibility.get(&(prefix, r.router_id));
                let is_current = current == Some(r.peer_endpoint);
                is_feasible(known.map(|(fd, _)| *fd), r.seqno, r.adv_metric, is_current)
            })
            .collect::<Vec<_>>();
        let current = usable.iter().find(|r| current == Some(r.peer_endpoint));
        // A route that is better only now and then would make traffic go back and forth
        // (RFC 8966, A.3).
        let best = usable
            .iter()
            .filter(|r| current.is_none_or(|c| r.metric < c.metric && r.smoothed() < c.smoothed()))
            .min_by_key(|r| r.metric)
            .or(current);

        if let Some(best) = best.map(|r| (*r).clone()) {
            // The least that this router announces, not what it received (RFC 8966, 3.7.3)
            let new = FeasibilityDist {
                seqno: best.seqno,
                metric: best.metric,
            };
            let key = (prefix, best.router_id);
            let entry = self.feasibility.entry(key).or_insert((new, now));
            let ahead = new.seqno.wrapping_sub(entry.0.seqno) as i16;
            if ahead > 0 || ahead == 0 && new.metric < entry.0.metric {
                entry.0 = new;
            }
            if self.publish(&best).await {
                self.learned.insert(prefix, best);
            }
        } else if let Some(lost) = self.learned.remove(&prefix) {
            let source = RouteSourceId::new(self.cfg.name.clone(), 0);
            let channel = self.channel(prefix.family());
            let _ = channel.withdraw(prefix, source).await;
            let request = BabelTlv::SeqnoRequest {
                seqno: lost.seqno.wrapping_add(1),
                hop_count: HOP_COUNT,
                router_id: lost.router_id,
                prefix,
            };
            self.send_to_all(&[request]).await;
        }
    }

    pub async fn receive(&mut self, packet: &[u8], src: SocketAddr) {
        let now = self.clock.now();
        let Ok(tlvs) = decode_packet(packet) else {
            return;
        };
        let mut stamps = Stamps::default();
        let is_new = !self.neighbors.contains_key(&src);
        if is_new && !self.may_discover(src) {
            debug!(protocol = %self.cfg.name, %src, "dropping Babel packet from unknown source");
            return;
        }
        if !self.socket.accept(packet, src).await {
            return;
        }
        // Without a Hello, it may still have been the answer to a challenge.
        if is_new && !tlvs.iter().any(|t| matches!(t, BabelTlv::Hello { .. })) {
            return;
        }
        if is_new {
            let SocketAddr::V6(addr) = src else { return };
            let Some(interface) = self.interfaces.get(&addr.scope_id()) else {
                return;
            };
            info!(protocol = %self.cfg.name, neighbor = %src, interface = %interface.name, "found Babel neighbor");
            let neighbor = Neighbor {
                gateway: src.ip(),
                interface: Some(interface.name.clone()),
                ipv4: interface.ipv4,
                is_configured: false,
                link: NeighborLinkState::new(interface.rxcost, interface.delay_cost),
            };
            self.neighbors.insert(src, neighbor);
        }

        let mut router_id = None;
        let (mut next_hop_v4, mut next_hop_v6) = (None, None);
        for tlv in tlvs {
            match tlv {
                BabelTlv::Hello {
                    seqno,
                    interval_cs,
                    timestamp,
                    ..
                } => {
                    stamps.sent = timestamp;
                    self.on_hello(src, seqno, interval_cs).await;
                }
                BabelTlv::Ihu {
                    rxcost,
                    interval_cs,
                    address,
                    timestamps,
                } => {
                    if self.on_ihu(src, rxcost, interval_cs, address).await {
                        stamps.echo = timestamps;
                    }
                }
                BabelTlv::RouterId(id) => router_id = Some(id),
                BabelTlv::NextHop(hop) if hop.is_ipv4() => next_hop_v4 = Some(hop),
                BabelTlv::NextHop(hop) => next_hop_v6 = Some(hop),
                BabelTlv::WildcardRetraction { .. } => self.drop_routes_of(src).await,
                BabelTlv::Update {
                    ae,
                    flags,
                    interval_cs,
                    seqno,
                    metric,
                    prefix,
                    ..
                } => {
                    // The last bits of an IPv6 address may be the router ID, also for the updates
                    // after this one (RFC 8966, 4.6.9).
                    if flags & 0x40 != 0
                        && let NetAddr::V6(net) | NetAddr::V6From(net, _) = prefix
                    {
                        router_id = Some(u128::from(net.network()) as u64);
                    }
                    let id = router_id.unwrap_or(0);
                    if self.cfg.channel(prefix.family()).is_none() || id == self.own_id {
                        continue;
                    }
                    if metric == BABEL_INFINITY {
                        if let Some(routes) = self.candidates.get_mut(&prefix) {
                            routes.remove(&src);
                            if routes.is_empty() {
                                self.candidates.remove(&prefix);
                            }
                        }
                        self.reselect(prefix).await;
                        continue;
                    }
                    let gateway = self.neighbors.get(&src).map(|n| n.gateway);
                    let next_hop = if ae == AE_IPV4 {
                        // Over IPv6, such an update needs a next hop of its own.
                        next_hop_v4.or(gateway.filter(IpAddr::is_ipv4))
                    } else {
                        next_hop_v6.or(gateway)
                    };
                    let Some(nexthop) = next_hop else {
                        debug!(protocol = %self.cfg.name, %prefix, "ignoring Babel update without a next hop");
                        continue;
                    };
                    // About 3.5 times the interval (RFC 8966, 3.5.3)
                    let lifetime = match interval_cs {
                        0 => self.cfg.update_interval() * 3 + Duration::from_secs(2),
                        cs => Duration::from_millis((u64::from(cs) * 35).max(1500)),
                    };
                    let route = LearnedBabelRoute {
                        prefix,
                        router_id: id,
                        seqno,
                        adv_metric: metric,
                        metric: BABEL_INFINITY,
                        before: None,
                        nexthop,
                        interface: None,
                        peer_endpoint: src,
                        expires_at: Instant::now() + lifetime,
                    };
                    self.on_update(route).await;
                }
                BabelTlv::RouteRequest { prefix } => self.send_updates(src, prefix).await,
                BabelTlv::SeqnoRequest {
                    seqno,
                    hop_count,
                    router_id,
                    prefix,
                } => {
                    self.on_seqno_request(src, seqno, hop_count, router_id, prefix)
                        .await;
                }
            }
        }
        if let Some(neighbor) = self.neighbors.get_mut(&src)
            && neighbor.link.delay.receive(stamps, now)
        {
            debug!(protocol = %self.cfg.name, neighbor = %src, rtt = ?neighbor.link.delay.round_trip(), "delay of Babel neighbor");
            self.update_costs(src).await;
        }
    }

    async fn on_hello(&mut self, src: SocketAddr, seqno: u16, interval_cs: u16) {
        let Some(neighbor) = self.neighbors.get_mut(&src) else {
            return;
        };
        let link = &mut neighbor.link;
        let (is_first, before) = (link.last_hello_seqno.is_none(), link.link_cost());
        link.on_hello(seqno, interval_cs);
        let cost_changed = link.link_cost() != before;
        if is_first {
            // Do not make the neighbor wait for the next regular one.
            let interval_cs = centiseconds(self.cfg.hello_interval_secs);
            let ihu = BabelTlv::Ihu {
                rxcost: link.rxcost(),
                interval_cs,
                address: Some(src.ip()),
                timestamps: None,
            };
            let mut tlvs = vec![ihu];
            if !neighbor.is_configured {
                // It may have to find this router, too.
                let interface = match src {
                    SocketAddr::V6(addr) => self.interfaces.get(&addr.scope_id()),
                    SocketAddr::V4(_) => None,
                };
                let seqno = interface.map_or(self.hello_seqno, |i| i.hello_seqno);
                tlvs.insert(
                    0,
                    BabelTlv::Hello {
                        flags: 0,
                        seqno,
                        interval_cs,
                        timestamp: Some(self.clock.now()),
                    },
                );
            }
            self.socket.send_to(&encode_packet(&tlvs), src).await;
        }
        if cost_changed {
            self.link_changed(src, before).await;
        }
    }

    /// Returns whether it was for this router.
    async fn on_ihu(
        &mut self,
        src: SocketAddr,
        rxcost: u16,
        interval_cs: u16,
        address: Option<IpAddr>,
    ) -> bool {
        // On a shared link, it may be for somebody else.
        if let Some(to) = address
            && let Some(local) = self.socket.local_addr(src)
            && !local.ip().is_loopback()
            && to != local.ip()
        {
            return false;
        }
        let Some(neighbor) = self.neighbors.get_mut(&src) else {
            return false;
        };
        let before = neighbor.link.link_cost();
        neighbor.link.on_ihu(rxcost, interval_cs);
        if neighbor.link.link_cost() != before {
            self.link_changed(src, before).await;
        }
        true
    }

    async fn link_changed(&mut self, src: SocketAddr, before: u16) {
        self.update_costs(src).await;
        if before == BABEL_INFINITY {
            // Both hear each other from now on.
            let request = encode_packet(&[BabelTlv::RouteRequest { prefix: None }]);
            self.socket.send_to(&request, src).await;
        }
    }

    async fn on_update(&mut self, mut route: LearnedBabelRoute) {
        let (prefix, src) = (route.prefix, route.peer_endpoint);
        let Some(neighbor) = self.neighbors.get(&src) else {
            return;
        };
        let cost = neighbor.link.link_cost();
        if cost == BABEL_INFINITY {
            return;
        }
        route.metric = route.adv_metric.saturating_add(cost);
        route.interface = neighbor.interface.clone();

        let now = Instant::now();
        let current = self.learned.get(&prefix).filter(|r| r.peer_endpoint == src);
        let known = self.feasibility.get_mut(&(prefix, route.router_id));
        let known = known.map(|(fd, touched)| {
            *touched = now;
            *fd
        });
        let feasible = is_feasible(known, route.seqno, route.adv_metric, current.is_some());
        if !feasible && current.is_some_and(|r| r.router_id == route.router_id) {
            // Keep the route for now, but ask for a newer one.
            let seqno = known.map_or(route.seqno, |fd| fd.seqno).wrapping_add(1);
            let request = encode_packet(&[BabelTlv::SeqnoRequest {
                seqno,
                hop_count: HOP_COUNT,
                router_id: route.router_id,
                prefix,
            }]);
            self.socket.send_to(&request, src).await;
            return;
        }
        let routes = self.candidates.entry(prefix).or_default();
        if let Some(old) = routes.get(&src) {
            let metric = std::mem::replace(&mut route.metric, old.metric);
            route.before = old.before;
            route.set_metric(metric);
        }
        routes.insert(src, route);
        self.reselect(prefix).await;
    }

    async fn on_seqno_request(
        &mut self,
        src: SocketAddr,
        seqno: u16,
        hop_count: u8,
        router_id: u64,
        prefix: NetAddr,
    ) {
        if router_id == self.own_id && self.exports.contains_key(&prefix) {
            if seqno.wrapping_sub(self.seqno) as i16 > 0 {
                self.seqno = seqno;
            }
            self.send_updates(src, Some(prefix)).await;
        } else if hop_count > 1
            && let Some(route) = self.learned.get(&prefix)
            && route.peer_endpoint != src
        {
            let request = encode_packet(&[BabelTlv::SeqnoRequest {
                seqno,
                hop_count: hop_count - 1,
                router_id,
                prefix,
            }]);
            self.socket.send_to(&request, route.peer_endpoint).await;
        }
    }
}
