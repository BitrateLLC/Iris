//! OSPFv2 (RFC 2328) and OSPFv3 (RFC 5340).
//!
//! `engine.rs` has the protocol itself and does no I/O, so that whole networks can be tested
//! without any. This file gives it packets, interfaces and routes.
//!
//! Also implemented: RFC 1793 (only receiving LSAs that do not age), RFC 3101 (NSSA), RFC 3509,
//! RFC 3623 and RFC 5187 (helping neighbors that restart), RFC 5250 (opaque LSAs), RFC 5709,
//! RFC 6987, RFC 5613, RFC 5838, RFC 8379, RFC 8405, RFC 9355, RFC 7166, RFC 7474, RFC 8665 and
//! RFC 8666 (segment routing) and RFC 9513 (SRv6).

mod db;
mod engine;
mod extended;
mod flex;
mod link_state;
mod lsa;
mod originate;
mod packet;
mod repair;
mod restart;
mod socket;
mod spf;
mod sr;
mod srv6;
mod te;
#[cfg(test)]
mod tests;
mod virtual_link;
mod yang;

use std::collections::{BTreeMap, HashMap};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use iris_auth::OspfAuth;
use iris_core::{BfdSessionRequest, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_filter::RouteFilter;
use iris_rib::{ChannelConfig, RouteEvent};
use iris_types::te::LinkTe;
use iris_types::{
    AddrFamily, BfdTimers, ExtAttrKey, ExtAttrValue, NetAddr, ProtoClass, RouteAttrs, RouteDest,
    RouteEntry, RouteSource, RouteSourceId, SpfDelay, Vrf,
};
use tokio::sync::mpsc;
use tokio::time::{MissedTickBehavior, interval, sleep_until};
use tracing::{debug, info, warn};

use crate::engine::{Engine, Export, Output};
pub use crate::flex::AlgorithmConfig;
pub use crate::packet::Version;
use crate::socket::{Device, Socket};
use crate::spf::{Route, RouteKind};
pub use crate::sr::{LastHop, PrefixSid, SegmentRouting};
pub use crate::virtual_link::VirtualLinkConfig;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AreaKind {
    #[default]
    Normal,
    /// No external routes (RFC 2328 3.6)
    Stub,
    /// As a stub area, but its own external routes travel in type-7 LSAs (RFC 3101).
    Nssa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkType {
    Broadcast,
    PointToPoint,
    /// As `Broadcast`, but every packet goes to a single neighbor (RFC 2328 9.5.1).
    NonBroadcast,
    /// Any number of neighbors, that may not reach each other
    PointToMultipoint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// Its name, or the start of it and `*`
    pub name: String,
    /// `None`: point-to-point for tunnels and the like, else broadcast
    pub network_type: Option<NetworkType>,
    /// The addresses of the neighbors where they cannot be found by multicast
    pub neighbors: Vec<IpAddr>,
    /// Another area of a link that already has one, for a second adjacency with the same
    /// neighbor (RFC 5185)
    pub multi_area: bool,
    pub cost: u16,
    /// Seconds
    pub hello_interval: u16,
    pub dead_interval: u32,
    /// In the election of designated routers; 0 never becomes one.
    pub priority: u8,
    /// Announce its networks, but have no neighbors there.
    pub passive: bool,
    pub bfd: Option<BfdTimers>,
    /// Only become adjacent once BFD works, if the neighbor wants that too (RFC 9355).
    pub bfd_strict: bool,
    /// Lead traffic elsewhere, as the link is about to go away (RFC 8379).
    pub graceful_shutdown: bool,
    /// Avoid the link until LDP has the labels of the neighbors there (RFC 5443).
    pub ldp_sync: bool,
    pub te: LinkTe,
    pub auth: OspfAuth,
    /// Version 3: tells apart several routers on a link.
    pub instance: u8,
}

impl InterfaceConfig {
    fn matches(&self, name: &str) -> bool {
        match self.name.strip_suffix('*') {
            Some(start) => name.starts_with(start),
            None => name == self.name,
        }
    }
}

/// Networks that a border router announces to other areas as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub prefix: IpNet,
    /// `None`: that of the most expensive network in it
    pub cost: Option<u32>,
    /// Otherwise the networks are hidden.
    pub advertise: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AreaConfig {
    pub id: Ipv4Addr,
    pub kind: AreaKind,
    /// A border router announces the networks of other areas, and not just a default route.
    pub summary: bool,
    /// Metric of the default route into a stub area (1 if not set) or an NSSA (none if not set)
    pub default_cost: Option<u32>,
    /// Pass the external routes of an NSSA on, whichever other border router could.
    pub always_translate: bool,
    pub ranges: Vec<Range>,
    /// Further networks to announce, with their costs
    pub networks: Vec<(IpNet, u16)>,
    /// Version 3: prefixes for the addresses of our SRv6 segments
    /// and the algorithms that lead to them
    pub locators: Vec<(Ipv6Net, u8)>,
    pub interfaces: Vec<InterfaceConfig>,
    /// To other border routers through this area
    pub virtual_links: Vec<VirtualLinkConfig>,
}

impl AreaConfig {
    /// An area with nothing in it
    pub fn new(id: Ipv4Addr) -> Self {
        Self {
            id,
            kind: AreaKind::Normal,
            summary: true,
            default_cost: None,
            always_translate: false,
            ranges: Vec::new(),
            networks: Vec::new(),
            locators: Vec::new(),
            interfaces: Vec::new(),
            virtual_links: Vec::new(),
        }
    }

    /// The prefix of a default route.
    fn network_zero(&self, version: Version) -> IpNet {
        match version {
            Version::V2 | Version::V3Ipv4 => Ipv4Net::default().into(),
            Version::V3 => Ipv6Net::default().into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub version: Version,
    pub areas: Vec<AreaConfig>,
    /// Other routers should not send traffic through this one (RFC 6987).
    pub stub_router: bool,
    /// This router announces routes from outside.
    pub exports: bool,
    pub segment_routing: Option<SegmentRouting>,
    /// The flexible algorithms (RFC 9350) that this router takes part in
    pub algorithms: Vec<AlgorithmConfig>,
    /// Tell others what the links with attributes are like. This is an address of the router
    /// that does not depend on one of them.
    pub traffic_engineering: Option<IpAddr>,
    /// How long to wait before calculating routes (RFC 8405)
    pub spf_delay: SpfDelay,
    /// Have other paths ready for when a neighbor fails (RFC 5286).
    pub fast_reroute: bool,
}

#[derive(Clone)]
pub struct OspfConfig {
    pub name: String,
    pub table: String,
    pub preference: u16,
    pub settings: Settings,
    /// Tell BGP-LS about the network, under this instance ID.
    pub link_state: Option<u64>,
    pub in_filter: Arc<dyn RouteFilter>,
    /// Which routes to announce as external ones
    pub export_filter: Option<Arc<dyn RouteFilter>>,
}

pub struct OspfProtocol {
    cfg: OspfConfig,
}

type Received = (u32, IpAddr, Vec<u8>);

struct Links {
    sockets: HashMap<u32, Socket>,
    received: mpsc::Sender<Received>,
    vrf: Vrf,
}

impl Links {
    fn is_complete(&self, engine: &Engine) -> bool {
        engine.real_interfaces().count() == self.sockets.len()
            && engine.real_interfaces().all(|i| {
                let socket = self.sockets.get(&i.index);
                socket.is_some_and(|s| i.address == Some(s.address))
            })
    }

    /// Opens sockets for new interfaces and closes those of others.
    fn update(&mut self, engine: &Engine, version: Version, name: &str) {
        self.sockets.retain(|index, socket| {
            let mut active = engine.real_interfaces();
            active.any(|i| i.index == *index && i.address == Some(socket.address))
        });
        for i in engine.real_interfaces() {
            let Some(address) = i.address.filter(|_| !self.sockets.contains_key(&i.index)) else {
                continue;
            };
            let checksum = i.cfg.auth == OspfAuth::None;
            let received = self.received.clone();
            let device = match i.virtual_end {
                None => Device::Link(&i.name),
                Some(_) => Device::Routed(self.vrf.device()),
            };
            match Socket::open(version, i.index, device, address, checksum, received) {
                Ok(socket) => {
                    self.sockets.insert(i.index, socket);
                }
                // It is still being checked for duplicates.
                Err(error) if error.kind() == ErrorKind::AddrNotAvailable => {}
                Err(error) => {
                    warn!(protocol = %name, interface = %i.name, %error, "cannot open OSPF socket, trying again");
                }
            }
        }
    }

    async fn send(&self, outputs: Vec<Output>, ctx: &ProtocolContext, name: &str) {
        for output in outputs {
            match output {
                Output::Send { index, to, packet } => {
                    if let Some(socket) = self.sockets.get(&index)
                        && let Err(error) = socket.send(&packet, to).await
                    {
                        if socket.is_new(&error) {
                            warn!(protocol = %name, index, ?to, len = packet.len(), %error, "cannot send an OSPF packet");
                        } else {
                            debug!(protocol = %name, index, ?to, %error, "cannot send an OSPF packet");
                        }
                    }
                }
                Output::DrGroup { index, join } => {
                    if let Some(socket) = self.sockets.get(&index) {
                        socket.set_dr_group(join);
                    }
                }
                Output::Watch(peer, timers) => ctx.bfd.request_session(
                    name,
                    BfdSessionRequest {
                        peer,
                        port: 3784,
                        timers,
                    },
                ),
            }
        }
    }
}

impl OspfProtocol {
    pub fn new(cfg: OspfConfig) -> Self {
        Self { cfg }
    }

    fn export_of(&self, route: &RouteEntry) -> Export {
        /// Of routes that do not say
        const DEFAULT_METRIC: u32 = 10_000;
        let number = |key| match route.attrs.ext_attrs.get(&key) {
            Some(ExtAttrValue::U32(n)) => Some(*n),
            _ => None,
        };
        let (type2, metric) = match (
            number(ExtAttrKey::OspfMetric2),
            number(ExtAttrKey::OspfMetric1),
        ) {
            (Some(metric), _) => (true, metric),
            (None, Some(metric)) => (false, metric),
            (None, None) => (true, route.attrs.igp_metric.unwrap_or(DEFAULT_METRIC)),
        };
        Export {
            metric,
            type2,
            tag: number(ExtAttrKey::OspfTag).unwrap_or(0),
        }
    }

    fn attrs_of(&self, prefix: IpNet, route: &Route, engine: &Engine) -> RouteAttrs {
        let hops = route.hops.iter().map(|hop| engine.nexthop(prefix, hop));
        let dest = RouteDest::Unicast(hops.collect());
        let mut attrs = RouteAttrs::new(self.cfg.preference, RouteSource::Ospf, dest);
        attrs.igp_metric = Some(route.cost);
        attrs.from = Some(route.router.into());
        let kind = match route.kind {
            RouteKind::Intra => 1,
            RouteKind::Inter => 2,
            RouteKind::External1 => 3,
            RouteKind::External2 => 4,
        };
        let mut set = |key, value| attrs.ext_attrs.insert(key, ExtAttrValue::U32(value));
        set(ExtAttrKey::OspfRouteType, kind);
        set(ExtAttrKey::OspfMetric1, route.cost);
        if route.kind == RouteKind::External2 {
            set(ExtAttrKey::OspfMetric2, route.cost2);
        }
        if route.kind >= RouteKind::External1 && route.tag != 0 {
            set(ExtAttrKey::OspfTag, route.tag);
        }
        attrs
    }

    /// Brings the table in line with the engine.
    async fn publish(
        &self,
        ctx: &ProtocolContext,
        engine: &Engine,
        published: &mut BTreeMap<NetAddr, RouteAttrs>,
    ) -> anyhow::Result<()> {
        let source = || RouteSourceId::new(self.cfg.name.clone(), 0);
        let mut wanted = BTreeMap::new();
        for (prefix, route) in &engine.tables().routes {
            if !route.is_attached() {
                wanted.insert(
                    NetAddr::from(*prefix),
                    self.attrs_of(*prefix, route, engine),
                );
            }
        }
        // Without this, traffic to unused parts of a range could go in circles.
        for prefix in engine.discard() {
            wanted.entry(NetAddr::from(*prefix)).or_insert_with(|| {
                RouteAttrs::new(
                    self.cfg.preference,
                    RouteSource::Ospf,
                    RouteDest::Unreachable,
                )
            });
        }
        let gone = published
            .keys()
            .filter(|prefix| !wanted.contains_key(prefix));
        for prefix in gone {
            ctx.channel.withdraw(*prefix, source()).await?;
        }
        for (prefix, attrs) in &wanted {
            if published.get(prefix) != Some(attrs) {
                let attrs = ctx.interner.intern(attrs.clone());
                let entry = RouteEntry::new(*prefix, source(), attrs);
                ctx.channel.update(entry).await?;
            }
        }
        *published = wanted;
        Ok(())
    }
}

#[async_trait]
impl Protocol for OspfProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Ospf
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn learns_routes_again(&self) -> bool {
        true
    }

    fn channel_config(&self) -> ChannelConfig {
        let reject = || Arc::new(iris_filter::RejectAllFilter) as Arc<dyn RouteFilter>;
        ChannelConfig {
            in_filter: Arc::clone(&self.cfg.in_filter),
            out_filter: self.cfg.export_filter.clone().unwrap_or_else(reject),
            export_enabled: self.cfg.export_filter.is_some(),
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let name = self.cfg.name.clone();
        let version = self.cfg.settings.version;
        let family = match version {
            Version::V2 | Version::V3Ipv4 => AddrFamily::Ipv4,
            Version::V3 => AddrFamily::Ipv6,
        };
        let (received, mut packets) = mpsc::channel(256);
        let mut links = Links {
            vrf: ctx.vrf.clone(),
            sockets: HashMap::new(),
            received,
        };
        let mut engine = Engine::new(self.cfg.settings.clone(), ctx.router_id, Instant::now());
        engine.set_labels(&name, ctx.labels.clone());
        let mut sids = ctx.sids.subscribe();
        engine.set_sids(ctx.sids.list());
        engine.set_free(ctx.te.free());
        let mut free = ctx.te.subscribe_free();
        let mut restart_hold = ctx.restart_hold.take();
        let mut restarting = restart_hold.is_some();
        if restarting {
            engine.begin_restart(Instant::now());
            engine.plain_seq_floor = ctx.restart.sequence();
        }
        if self.cfg.settings.segment_routing.is_some() {
            let interfaces = self.cfg.settings.areas.iter().flat_map(|a| &a.interfaces);
            let names = interfaces.map(|i| i.name.clone()).collect();
            ctx.labels.accept_on(&name, names);
        }
        let mut published = BTreeMap::new();
        let mut generation = engine.generation();
        let mut events = ctx.kernel.subscribe_interface_events();
        let mut bfd = ctx.bfd.subscribe();
        let mut options = ctx.live.subscribe(&name);
        let mut relays = ctx.labels.paths.relays();
        let mut labeled = ctx.labels.paths.ready();
        let has_relays =
            self.cfg.settings.fast_reroute && self.cfg.settings.segment_routing.is_none();
        relays.mark_changed();
        let interfaces = self.cfg.settings.areas.iter().flat_map(|a| &a.interfaces);
        let synced = interfaces.filter(|i| i.ldp_sync).map(|i| i.name.clone());
        ctx.labels
            .paths
            .set_synced(&self.cfg.name, synced.collect());
        labeled.mark_changed();
        let mut tick = interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut look = true;
        info!(protocol = %name, router_id = %ctx.router_id, ?version, "OSPF started");

        let mut queries = ctx.state_queries.answer(&name);

        loop {
            if look {
                look = false;
                match ctx.list_interfaces().await {
                    Ok(infos) => engine.set_interfaces(&infos, Instant::now()),
                    Err(error) => {
                        warn!(protocol = %name, %error, "cannot list interfaces, trying again");
                    }
                }
                links.update(&engine, version, &name);
            }
            let outputs = engine.poll(Instant::now());
            let watched = outputs.iter().filter_map(|output| match output {
                Output::Watch(peer, _) => Some(*peer),
                _ => None,
            });
            let watched: Vec<IpAddr> = watched.collect();
            links.send(outputs, &ctx, &name).await;
            if !watched.is_empty() {
                // The session may be there already, such as for BGP.
                let sessions = ctx.bfd.list_sessions();
                let up = sessions.iter().filter(|s| s.state == "Up");
                for peer in up.map(|s| s.peer.ip()).filter(|p| watched.contains(p)) {
                    engine.set_bfd(peer, true, Instant::now());
                }
            }
            if engine.generation() != generation {
                generation = engine.generation();
                self.publish(&ctx, &engine, &mut published).await?;
                if self.cfg.settings.traffic_engineering.is_some() {
                    ctx.te.publish(&name, engine.te_network());
                }
                if let Some(instance) = self.cfg.link_state {
                    ctx.link_state.publish(&name, engine.link_state(instance));
                }
            }
            if restart_hold.is_some() && engine.has_rejoined() {
                restart_hold = None;
            }

            let deadline = engine.deadline();
            let recalculation = async {
                match deadline {
                    Some(at) => sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            };
            let interface_event = async {
                match events.as_mut() {
                    Some(events) => events.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = ctx.cancel.cancelled() => break,
                () = ctx.restart.recovered(), if restarting => {
                    restarting = false;
                    // The routes of others may still be on their way to `set_export`.
                    engine.finish_restart_at(Instant::now() + Duration::from_secs(1));
                }
                () = recalculation => {}
                Some((index, source, data)) = packets.recv() => {
                    engine.receive(index, source, &data, Instant::now());
                }
                now = tick.tick() => {
                    engine.tick(now.into());
                    // Some socket could not be opened yet.
                    look = !links.is_complete(&engine);
                }
                event = interface_event => match event {
                    Some(()) => look = true,
                    None => events = None,
                },
                Ok(()) = sids.changed() => engine.set_sids(ctx.sids.list()),
                Ok(()) = free.changed() => engine.set_free(ctx.te.free()),
                Ok(event) = bfd.recv() => {
                    engine.set_bfd(event.peer, event.up, Instant::now());
                }
                Ok(()) = relays.changed(), if has_relays => {
                    let new = relays.borrow_and_update().clone();
                    engine.set_relays(new, Instant::now());
                }
                Ok(()) = labeled.changed() => {
                    let all = labeled.borrow_and_update().values().flatten().cloned().collect();
                    engine.set_labeled(all, Instant::now());
                }
                Ok(()) = options.changed() => {
                    let new = options.borrow_and_update().clone();
                    if let Some(new) = new.and_then(|n| n.downcast::<Settings>().ok()) {
                        engine.reconfigure((*new).clone(), Instant::now());
                    }
                }
                event = ctx.channel.recv_event() => {
                    let Some(event) = event else { break };
                    if let RouteEvent::RouteChanged { prefix, new, .. } = event
                        && prefix.family() == family
                    {
                        let route = new.filter(|r| r.source.proto_name != name);
                        engine.set_export(prefix.into(), route.map(|r| self.export_of(&r)));
                    }
                }
                Some(reply) = queries.recv() => {
                    let _ = reply.send(yang::state(&engine));
                }
                cmd = cmd_rx.recv() => match cmd {
                    Some(ProtoCmd::GetStatus(reply)) => {
                        let (all, full) = engine.neighbor_counts();
                        let mut info =
                            format!("{full}/{all} neighbors full, {} routes", published.len());
                        if engine.cfg.fast_reroute {
                            info += &format!(", {} with a backup", engine.protected_routes());
                        }
                        let _ = reply.send(ProtoStatus {
                            name: name.clone(),
                            class: ProtoClass::Ospf,
                            table: self.cfg.table.clone(),
                            state: ProtoState::Up,
                            info,
                            since,
                        });
                    }
                    Some(ProtoCmd::Reload(reply)) => {
                        // Send all routes again, for a filter that changed.
                        published.clear();
                        let result = self.publish(&ctx, &engine, &mut published).await;
                        let _ = reply.send(result.map_err(|e| e.to_string()));
                    }
                    Some(ProtoCmd::Shutdown) | None => break,
                },
            }
        }

        if ctx.restart.is_leaving() {
            let mut outputs = engine.announce_restart(Instant::now());
            for _ in 0..5 {
                if outputs.is_empty() {
                    break;
                }
                links.send(outputs, &ctx, &name).await;
                let answers = async {
                    while let Some((index, source, data)) = packets.recv().await {
                        engine.receive(index, source, &data, Instant::now());
                    }
                };
                let _ = tokio::time::timeout(Duration::from_millis(300), answers).await;
                outputs = engine.repeat_restart();
            }
            ctx.restart.sent_sequence(engine.plain_seq());
        } else {
            links.send(engine.goodbye(), &ctx, &name).await;
        }
        ctx.bfd.release_sessions(&name);
        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

/// The groups of all OSPF routers and of the designated ones.
const GROUPS_V4: [Ipv4Addr; 2] = [Ipv4Addr::new(224, 0, 0, 5), Ipv4Addr::new(224, 0, 0, 6)];
const GROUPS_V6: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 5),
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 6),
];
