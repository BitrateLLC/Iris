//! Multicast: PIM sparse mode (RFC 7761) between routers, IGMP version 3 (RFC 9776) and MLD
//! version 2 (RFC 9777) for hosts, and MSDP (RFC 3618) between rendezvous points
//!
//! The kernel forwards the packets. It asks for a route when a source starts to send, and tells
//! when packets come from an unexpected interface.

mod engine;
mod groups;
mod msdp;
mod packet;
#[cfg(test)]
mod tests;
mod tree;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use iris_core::{Identity, NextHops, ProtoCmd, Protocol, ProtocolContext, Section, Worker, work};
use iris_rib::{ChannelConfig, RoutingTableHandle};
use iris_sys::mroute::{Arrival, MAX_INTERFACES, MulticastRouter};
use iris_sys::raw::{Packet, RawSocket};
use iris_sys::tcp;
use iris_types::{NetAddr, ProtoClass};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Interval, MissedTickBehavior, interval};
use tracing::{debug, info, warn};

use crate::engine::{Engine, Output};
use crate::groups::Querier;
pub use crate::groups::QuerierSettings;
use crate::msdp::{Event as PeerEvent, Msdp, Pair};
pub use crate::msdp::{MsdpSettings, PeerSettings};
pub use crate::tree::{InterfaceSettings, Settings};
use crate::tree::{Interfaces, TUNNEL, Way};

const TICK: Duration = Duration::from_millis(200);

/// How often to ask the kernel which sources still send
const COUNT_INTERVAL: Duration = Duration::from_secs(20);

/// The usual TTL of unicast packets
const TTL: u8 = 64;

#[derive(Clone)]
pub struct PimConfig {
    pub name: String,
    /// With the ways to sources and rendezvous points
    pub table: String,
    pub settings: Settings,
    pub msdp: Option<MsdpSettings>,
}

pub struct PimProtocol {
    cfg: PimConfig,
}

impl PimProtocol {
    pub fn new(cfg: PimConfig) -> Self {
        Self { cfg }
    }
}

struct Sockets {
    kernel: MulticastRouter,
    pim: RawSocket,
}

struct Speaker<'a> {
    cfg: PimConfig,
    ctx: &'a ProtocolContext,
    engine: Engine,
    sockets: Option<Sockets>,
    problem: String,
    /// The numbers of interfaces in the kernel
    numbers: BTreeMap<u32, u16>,
    hops: NextHops,
    table: Option<RoutingTableHandle>,
    events: Option<mpsc::Receiver<()>>,
    tick: Interval,
    next_count: Instant,
    msdp: Option<Msdp>,
    listener: Option<TcpListener>,
    peer_events: mpsc::Receiver<(Ipv4Addr, PeerEvent)>,
    peer_sender: mpsc::Sender<(Ipv4Addr, PeerEvent)>,
    /// When to connect to a peer again
    retries: BTreeMap<Ipv4Addr, Instant>,
    tasks: JoinSet<()>,
}

enum Event {
    Kernel(io::Result<Arrival>),
    Pim(io::Result<Packet>),
    Tick,
    Interfaces,
    Ways,
    Peer(Ipv4Addr, PeerEvent),
    Accepted(TcpStream, SocketAddr),
}

impl Speaker<'_> {
    fn is_v6(&self) -> bool {
        self.cfg.settings.is_v6
    }

    fn open(&mut self) {
        if self.sockets.is_some() {
            return;
        }
        let is_v6 = self.is_v6();
        let open = || {
            Ok::<_, io::Error>(Sockets {
                kernel: MulticastRouter::open(is_v6)?,
                pim: RawSocket::open(packet::PROTOCOL, is_v6, None)?,
            })
        };
        self.numbers.clear();
        match open() {
            Ok(sockets) => {
                self.sockets = Some(sockets);
                self.problem.clear();
                self.follow_interfaces();
                for (source, group, (from, to)) in self.engine.routes() {
                    self.set_route(source, group, *from, to);
                }
            }
            Err(error) => {
                let problem = match error.kind() {
                    io::ErrorKind::AddrInUse => {
                        "another program already does multicast routing".to_string()
                    }
                    _ => error.to_string(),
                };
                if problem != self.problem {
                    warn!(protocol = %self.cfg.name, error = %problem, "cannot route multicast, trying again");
                }
                self.problem = problem;
            }
        }
    }

    /// Tells the kernel which interfaces there are.
    fn follow_interfaces(&mut self) {
        let Some(sockets) = &self.sockets else {
            return;
        };
        let name = &self.cfg.name;
        let wanted: BTreeSet<u32> = self.engine.net.circuits.keys().copied().collect();
        self.numbers.retain(|index, number| {
            let is_wanted = *index == TUNNEL || wanted.contains(index);
            if !is_wanted {
                // It may be gone.
                let _ = sockets.kernel.remove_interface(*number);
            }
            is_wanted
        });
        for index in std::iter::once(TUNNEL).chain(wanted) {
            if self.numbers.contains_key(&index) {
                continue;
            }
            let is_free = |n: &u16| !self.numbers.values().any(|used| used == n);
            let Some(number) = (0..MAX_INTERFACES).find(is_free) else {
                warn!(protocol = %name, "the kernel cannot route multicast on more interfaces");
                return;
            };
            let interface = Some(index).filter(|i| *i != TUNNEL);
            if let Err(error) = sockets.kernel.add_interface(number, interface) {
                warn!(protocol = %name, index, %error, "cannot route multicast on an interface");
                continue;
            }
            self.numbers.insert(index, number);
            if index == TUNNEL {
                continue;
            }
            let is_v6 = self.cfg.settings.is_v6;
            let (routers, pim): (&str, &str) = if is_v6 {
                ("ff02::2", "ff02::d")
            } else {
                ("224.0.0.2", "224.0.0.13")
            };
            let ip = |text: &str| text.parse::<IpAddr>().expect("valid");
            let joined = [ip(routers), Querier::reports_group(is_v6)]
                .map(|group| sockets.kernel.join(group, index));
            let joined = joined.into_iter().chain([sockets.pim.join(ip(pim), index)]);
            for error in joined.filter_map(Result::err) {
                debug!(protocol = %name, index, %error, "cannot listen");
            }
        }
    }

    fn set_route(&self, source: IpAddr, group: IpAddr, from: u32, to: &Interfaces) {
        let Some(sockets) = &self.sockets else {
            return;
        };
        let Some(number) = self.numbers.get(&from) else {
            return;
        };
        let to = to.iter().filter_map(|i| self.numbers.get(i));
        let to = to.fold(0, |all, n| all | 1 << n);
        if let Err(error) = sockets.kernel.set_route(source, group, *number, to) {
            debug!(protocol = %self.cfg.name, %source, %group, %error, "cannot set a multicast route");
        }
    }

    async fn find_interfaces(&mut self) {
        match self.ctx.list_interfaces().await {
            Ok(all) => {
                self.engine.set_interfaces(&all, Instant::now());
                self.follow_interfaces();
            }
            Err(error) => {
                warn!(protocol = %self.cfg.name, %error, "cannot list the interfaces");
            }
        }
    }

    async fn look_up(&mut self, address: IpAddr) -> Option<Way> {
        let way = self.hops.way(address).await?;
        // The one with the highest address, as everybody else does it.
        let hop = way.hops.iter().max_by_key(|hop| hop.gateway)?;
        let name = hop.interface.as_deref()?;
        let mut circuits = self.engine.net.circuits.iter();
        let (interface, _) = circuits.find(|(_, c)| c.name == name)?;
        let interface = *interface;
        let entry = match &self.table {
            Some(table) => table.lookup_lpm(address).await.ok().flatten(),
            None => None,
        };
        let preference = entry.map_or(0, |e| e.attrs.preference);
        Some(Way {
            interface,
            // An address on the link that is not one of our networks
            neighbor: hop.gateway.or(Some(address)),
            // Here, higher values are better.
            preference: u32::from(u16::MAX - preference),
            metric: way.metric,
        })
    }

    /// Does what the engine wants.
    async fn follow(&mut self) {
        loop {
            let missing = self.engine.take_missing();
            if missing.is_empty() {
                break;
            }
            for address in missing {
                let way = self.look_up(address).await;
                self.engine.set_way(address, way);
            }
            self.engine.settle(Instant::now());
        }
        for output in self.engine.take_outputs() {
            match output {
                Output::Send {
                    interface,
                    source,
                    destination,
                    data,
                } => {
                    let packet = Packet {
                        interface,
                        source,
                        destination,
                        ttl: if interface == 0 { TTL } else { 1 },
                        alert: false,
                        data,
                    };
                    if let Some(sockets) = &self.sockets
                        && let Err(error) = sockets.pim.send(&packet).await
                    {
                        debug!(protocol = %self.cfg.name, %destination, %error, "cannot send");
                    }
                }
                Output::Ask {
                    interface,
                    source,
                    destination,
                    data,
                } => {
                    let packet = Packet {
                        interface,
                        source,
                        destination,
                        ttl: 1,
                        alert: true,
                        data,
                    };
                    if let Some(sockets) = &self.sockets
                        && let Err(error) = sockets.kernel.send(&packet).await
                    {
                        debug!(protocol = %self.cfg.name, %destination, %error, "cannot ask hosts");
                    }
                }
                Output::Route {
                    source,
                    group,
                    from,
                    to,
                } => self.set_route(source, group, from, &to),
                Output::Forget { source, group } => {
                    if let Some(sockets) = &self.sockets {
                        let _ = sockets.kernel.remove_route(source, group);
                    }
                }
            }
        }
    }

    fn hear_kernel(&mut self, arrival: Arrival) {
        let now = Instant::now();
        let index_of = |number: u16| {
            let mut all = self.numbers.iter();
            all.find(|(_, n)| **n == number).map(|(index, _)| *index)
        };
        match arrival {
            Arrival::Packet(p) => {
                let is_valid = match p.source {
                    IpAddr::V4(_) => true,
                    IpAddr::V6(source) => source.is_unicast_link_local() && p.ttl == 1,
                };
                if is_valid {
                    self.engine
                        .receive_groups(p.interface, p.source, &p.data, now);
                }
            }
            Arrival::Unknown {
                number,
                source,
                group,
            }
            | Arrival::Astray {
                number,
                source,
                group,
            } => {
                if let Some(index) = index_of(number) {
                    self.engine.data(source, group, index, now);
                }
            }
            Arrival::Whole {
                source,
                group,
                packet,
            } => self.engine.encapsulate(source, group, packet),
        }
    }

    /// Asks the kernel which sources still send.
    fn count(&mut self, now: Instant) {
        let Some(sockets) = &self.sockets else {
            return;
        };
        let routes = self.engine.routes();
        let pairs: Vec<_> = routes.map(|(source, group, _)| (source, group)).collect();
        for (source, group) in pairs {
            // Those from other interfaces have been told already.
            if let Ok((all, astray)) = sockets.kernel.packets(source, group) {
                let packets = all.saturating_sub(astray);
                self.engine.set_packets(source, group, packets, now);
            }
        }
    }

    // MSDP

    fn listen(&mut self) {
        let Some(msdp) = &self.msdp else {
            return;
        };
        let address = msdp.cfg.address;
        if self.listener.is_some() || !msdp.cfg.peers.iter().any(|p| p.address < address) {
            return;
        }
        let open = || {
            let listener = tcp::listen(SocketAddr::new(address.into(), msdp::PORT), None)?;
            for peer in &msdp.cfg.peers {
                let net = NetAddr::V4(peer.address.into());
                tcp::protect(&listener, net, &peer.auth)?;
            }
            Ok::<_, io::Error>(listener)
        };
        match open() {
            Ok(listener) => self.listener = Some(listener),
            Err(error) => debug!(protocol = %self.cfg.name, %error, "cannot listen for MSDP"),
        }
    }

    fn connect(&mut self, now: Instant) {
        let Some(msdp) = &self.msdp else {
            return;
        };
        let own = msdp.cfg.address;
        for peer in &msdp.cfg.peers {
            // The one with the higher address waits.
            let is_due = self.retries.get(&peer.address).is_none_or(|at| *at <= now);
            if peer.address < own || msdp.sessions.contains_key(&peer.address) || !is_due {
                continue;
            }
            self.retries.insert(peer.address, now + msdp::RETRY);
            let (address, auth) = (peer.address, peer.auth.clone());
            let events = self.peer_sender.clone();
            self.tasks.spawn(async move {
                let to = SocketAddr::new(address.into(), msdp::PORT);
                match tcp::connect(own.into(), to, &auth).await {
                    Ok(stream) => msdp::talk(stream, address, events).await,
                    Err(error) => {
                        let event = PeerEvent::Failed(error.to_string());
                        let _ = events.send((address, event)).await;
                    }
                }
            });
        }
    }

    async fn hear_peer(&mut self, peer: Ipv4Addr, event: PeerEvent) {
        let now = Instant::now();
        let active = match event {
            PeerEvent::Up(sender) => {
                info!(protocol = %self.cfg.name, %peer, "MSDP peer is up");
                if let Some(msdp) = &mut self.msdp {
                    msdp.up(peer, sender, now);
                }
                return;
            }
            PeerEvent::Down(reason) => {
                info!(protocol = %self.cfg.name, %peer, %reason, "MSDP peer is down");
                if let Some(msdp) = &mut self.msdp
                    // There may be a new connection already.
                    && msdp.sessions.get(&peer).is_some_and(|(_, s)| s.is_closed())
                {
                    msdp.sessions.remove(&peer);
                }
                self.retries.insert(peer, now + msdp::SOON);
                return;
            }
            PeerEvent::Failed(error) => {
                debug!(protocol = %self.cfg.name, %peer, %error, "cannot connect to MSDP peer");
                self.retries.insert(peer, now + msdp::SOON);
                return;
            }
            PeerEvent::Active(active) => active,
        };
        let entry = match &self.table {
            Some(table) => table.lookup_lpm(active.point.into()).await.ok().flatten(),
            None => None,
        };
        let mut ways: Vec<IpAddr> = entry.iter().filter_map(|e| e.attrs.from).collect();
        if let Some(way) = self.hops.way(active.point.into()).await {
            ways.extend(way.hops.iter().filter_map(|hop| hop.gateway));
        }
        if let Some(msdp) = &mut self.msdp
            && msdp.is_accepted(peer, active.point, &ways)
        {
            let until = msdp.accept(peer, &active, now);
            for (source, group) in active.pairs {
                self.engine
                    .announce(source.into(), group.into(), Some(until));
            }
            self.engine.settle(now);
        }
    }

    /// Our own sources for the peers
    fn advertise(&mut self, now: Instant) {
        let Some(msdp) = &mut self.msdp else {
            return;
        };
        let sources = self.engine.local_sources();
        let sources: BTreeSet<Pair> = sources
            .filter_map(|pair| match pair {
                (IpAddr::V4(source), IpAddr::V4(group)) => Some((source, group)),
                _ => None,
            })
            .collect();
        msdp.tick(&sources, now);
    }
}

#[async_trait]
impl Worker for Speaker<'_> {
    type Event = Event;

    async fn wait(&mut self) -> Event {
        let sockets = &self.sockets;
        let kernel = async {
            match sockets {
                Some(sockets) => sockets.kernel.recv().await,
                None => std::future::pending().await,
            }
        };
        let pim = async {
            match sockets {
                Some(sockets) => sockets.pim.recv().await,
                None => std::future::pending().await,
            }
        };
        let interfaces = async {
            if let Some(events) = &mut self.events
                && events.recv().await.is_some()
            {
                return;
            }
            std::future::pending().await
        };
        let accepted = async {
            if let Some(listener) = &self.listener
                && let Ok(accepted) = listener.accept().await
            {
                return accepted;
            }
            std::future::pending().await
        };
        tokio::select! {
            arrival = kernel => Event::Kernel(arrival),
            packet = pim => Event::Pim(packet),
            _ = self.tick.tick() => Event::Tick,
            () = interfaces => Event::Interfaces,
            () = self.hops.changed() => Event::Ways,
            Some((peer, event)) = self.peer_events.recv() => Event::Peer(peer, event),
            (stream, from) = accepted => Event::Accepted(stream, from),
        }
    }

    async fn handle(&mut self, event: Event) -> anyhow::Result<()> {
        let now = Instant::now();
        match event {
            Event::Kernel(Ok(arrival)) => self.hear_kernel(arrival),
            Event::Pim(Ok(p)) => {
                self.engine
                    .receive(p.interface, p.source, p.destination, &p.data, now);
            }
            Event::Kernel(Err(error)) | Event::Pim(Err(error)) => {
                debug!(protocol = %self.cfg.name, %error, "cannot receive");
                if error.kind() != io::ErrorKind::InvalidData {
                    self.sockets = None;
                }
            }
            Event::Tick => {
                self.open();
                self.listen();
                self.connect(now);
                if self.next_count <= now {
                    self.next_count = now + COUNT_INTERVAL;
                    self.count(now);
                }
                self.engine.tick(now);
                self.advertise(now);
                while self.tasks.try_join_next().is_some() {}
            }
            Event::Interfaces => self.find_interfaces().await,
            Event::Ways => {
                let engine = &self.engine;
                self.hops.retain(|address| engine.uses_way(address));
                self.hops.refresh().await;
                for address in self.engine.addresses() {
                    let way = self.look_up(address).await;
                    self.engine.set_way(address, way);
                }
                self.engine.settle(now);
            }
            Event::Peer(peer, event) => self.hear_peer(peer, event).await,
            Event::Accepted(stream, from) => {
                if let Some(msdp) = &self.msdp
                    && let IpAddr::V4(peer) = from.ip()
                    && msdp.peer(peer).is_some()
                    && !msdp.sessions.contains_key(&peer)
                {
                    let events = self.peer_sender.clone();
                    self.tasks.spawn(msdp::talk(stream, peer, events));
                }
            }
        }
        self.follow().await;
        Ok(())
    }

    fn info(&self) -> String {
        let (neighbors, groups) = (self.engine.neighbor_count(), self.engine.group_count());
        let routes = self.engine.routes().count();
        let mut info = format!("neighbors: {neighbors}, groups: {groups}, routes: {routes}");
        if let Some(msdp) = &self.msdp {
            let (up, all) = (msdp.sessions.len(), msdp.cfg.peers.len());
            info += &format!(
                ", MSDP peers: {up}/{all}, sources of others: {}",
                msdp.cache_size()
            );
        }
        if !self.problem.is_empty() {
            info += &format!(", not running: {}", self.problem);
        }
        info
    }

    fn details(&self) -> Vec<Section> {
        let now = Instant::now();
        let mut out = self.engine.details(now);
        if let Some(msdp) = &self.msdp {
            let [peers, cache] = msdp.rows(now);
            let header = ["Peer", "State", "Since", "Mesh group", "Sources"];
            out.push(Section::new("MSDP peers", &header, peers));
            let header = ["Group", "Source", "RP", "Peer", "Expires"];
            out.push(Section::new("Sources of others", &header, cache));
        }
        out
    }

    async fn stop(&mut self) {
        self.engine.stop();
        self.follow().await;
    }
}

#[async_trait]
impl Protocol for PimProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Pim
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            export_enabled: false,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        commands: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let cfg = self.cfg;
        let mut tick = interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let identity = Identity {
            name: cfg.name.clone(),
            class: ProtoClass::Pim,
            table: cfg.table.clone(),
        };
        let (peer_sender, peer_events) = mpsc::channel(256);
        let mut speaker = Speaker {
            engine: Engine::new(cfg.settings.clone()),
            sockets: None,
            problem: String::new(),
            numbers: BTreeMap::new(),
            hops: NextHops::of_table(&ctx, &cfg.table, cfg.settings.is_v6).await,
            table: ctx.tables.get(&cfg.table).await,
            events: ctx.kernel.subscribe_interface_events(),
            tick,
            next_count: Instant::now() + COUNT_INTERVAL,
            msdp: cfg.msdp.clone().map(Msdp::new),
            listener: None,
            peer_events,
            peer_sender,
            retries: BTreeMap::new(),
            tasks: JoinSet::new(),
            ctx: &ctx,
            cfg,
        };
        speaker.open();
        speaker.find_interfaces().await;
        work(&mut speaker, identity, &ctx, commands).await
    }
}
