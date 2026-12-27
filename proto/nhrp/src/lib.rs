//! NHRP (RFC 2332): routers in a tunnel with many ends find out where the others are on the
//! outside, so that they can send packets to each other without a detour.

mod engine;
mod packet;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use ipnet::IpNet;
use iris_core::{
    ChannelSettings, Identity, ProtoCmd, Protocol, ProtocolContext, Publisher, Section, Worker,
    work,
};
use iris_rib::{ChannelConfig, RouteEvent, RoutingTableHandle, TableChangeEvent};
use iris_sys::tunnel::{Hairpins, TunnelInfo, TunnelPort, look_at, source_toward};
use iris_types::{NetAddr, Nexthop, ProtoClass, RouteAttrs, RouteDest, RouteEntry, RouteSource};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::mpsc;
use tokio::time::{Interval, MissedTickBehavior, interval};
use tracing::{debug, warn};

pub use crate::engine::Settings;
use crate::engine::{Engine, Output, Way};
use crate::packet::{Message, PROTOCOL, ends};

const TICK: Duration = Duration::from_millis(500);
/// Networks that are larger than that are not a reason for a shortcut.
const LEAST_PREFIX: u8 = 8;

#[derive(Clone)]
pub struct NhrpConfig {
    pub name: String,
    pub interface: String,
    /// Our address on the outside, if not what the tunnel or the system says
    pub source: Option<Ipv4Addr>,
    pub settings: Settings,
    pub channel: ChannelSettings,
}

pub struct NhrpProtocol {
    cfg: NhrpConfig,
}

impl NhrpProtocol {
    pub fn new(cfg: NhrpConfig) -> Self {
        Self { cfg }
    }
}

struct Speaker<'a> {
    cfg: NhrpConfig,
    ctx: &'a ProtocolContext,
    engine: Engine,
    port: Option<(TunnelInfo, TunnelPort)>,
    /// Addresses that the kernel wants to know about
    questions: Option<mpsc::Receiver<IpAddr>>,
    hairpins: Option<Hairpins>,
    problem: String,
    table: Option<RoutingTableHandle>,
    changes: Option<broadcast::Receiver<TableChangeEvent>>,
    /// Look again where the networks are that we have told others about.
    is_moved: bool,
    events: Option<mpsc::Receiver<()>>,
    tick: Interval,
    publisher: Publisher,
    /// Networks on other interfaces
    connected: Vec<IpNet>,
}

enum Event {
    Packet(io::Result<(Option<Ipv4Addr>, Vec<u8>)>),
    Question(IpAddr),
    Hairpin(io::Result<Vec<u8>>),
    Tick,
    Interfaces,
    Moved,
    Table(Option<RouteEvent>),
}

/// The shortest network around an address without any of the others in it
fn widest(ip: IpAddr, net: IpNet, others: impl Iterator<Item = IpNet>) -> IpNet {
    let bits = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => u128::from(u32::from(ip)) << 96,
        IpAddr::V6(ip) => ip.into(),
    };
    let common = |other: IpNet| (bits(ip) ^ bits(other.addr())).leading_zeros() as u8;
    let others = others.filter(|other| *other != net && net.contains(other));
    let len = others.map(|other| common(other) + 1).max();
    let len = len.unwrap_or(0).max(net.prefix_len());
    let len = if len < LEAST_PREFIX {
        net.max_prefix_len()
    } else {
        len.min(net.max_prefix_len())
    };
    IpNet::new(ip, len).expect("not too long").trunc()
}

impl Speaker<'_> {
    fn report(&mut self, problem: String) {
        if problem != self.problem {
            warn!(protocol = %self.cfg.name, error = %problem, "NHRP cannot use the tunnel, trying again");
        }
        self.problem = problem;
    }

    async fn find_tunnel(&mut self) {
        let now = Instant::now();
        let info = match look_at(&self.cfg.interface).await {
            Ok(info) if info.up => info,
            Ok(_) => return self.lose(format!("{} is down", self.cfg.interface)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return self.lose(format!("there is no {}", self.cfg.interface));
            }
            Err(error) => return self.lose(error.to_string()),
        };
        if self.port.as_ref().is_none_or(|(old, _)| *old != info) {
            self.hairpins = None;
            match TunnelPort::open(&self.cfg.interface, info.index, PROTOCOL).await {
                Ok((port, questions)) => {
                    self.port = Some((info.clone(), port));
                    self.questions = Some(questions);
                }
                Err(error) => return self.lose(error.to_string()),
            }
            if self.cfg.settings.gives_shortcuts {
                match Hairpins::watch(info.index, self.cfg.settings.is_v6) {
                    Ok(hairpins) => self.hairpins = Some(hairpins),
                    Err(error) => {
                        warn!(protocol = %self.cfg.name, %error, "cannot see which packets take a detour");
                    }
                }
            }
        }
        self.problem.clear();
        let is_v6 = self.cfg.settings.is_v6;
        let interfaces = self.ctx.list_interfaces().await.unwrap_or_default();
        let others = interfaces.iter().filter(|i| i.up && i.index != info.index);
        let connected = others.flat_map(|i| i.addrs.iter().chain(&i.peer_addrs));
        self.connected = connected.map(|net| IpNet::from(*net).trunc()).collect();
        let interface = interfaces.iter().find(|i| i.index == info.index);
        let addresses = interface.into_iter().flat_map(|i| {
            let nets = i.addrs.iter().map(|net| match net {
                NetAddr::V4(net) => net.addr().into(),
                NetAddr::V6(net) | NetAddr::V6From(net, _) => net.addr().into(),
            });
            i.own_addrs.iter().copied().chain(nets)
        });
        let is_usable = |ip: &IpAddr| match ip {
            IpAddr::V4(_) => !is_v6,
            IpAddr::V6(ip) => is_v6 && !ip.is_unicast_link_local(),
        };
        let inside = addresses.into_iter().find(is_usable);
        let known = self
            .cfg
            .settings
            .servers
            .iter()
            .chain(&self.cfg.settings.peers);
        let toward = known.map(|(_, outside)| *outside).chain(info.remote).next();
        let found = || source_toward(toward.unwrap_or(Ipv4Addr::new(192, 0, 2, 1))).ok();
        let outside = self.cfg.source.or(info.local).or_else(found);
        if inside.is_none() {
            self.report(format!("{} has no address", self.cfg.interface));
        } else if outside.is_none() {
            self.report("the address on the outside is unknown".into());
        }
        let mtu = info.mtu.min(65535) as u16;
        self.engine.set_addresses(inside, outside, mtu, now);
    }

    fn lose(&mut self, problem: String) {
        self.port = None;
        self.questions = None;
        self.hairpins = None;
        self.engine.set_addresses(None, None, 0, Instant::now());
        self.report(problem);
    }

    /// What can be said about everything around an address if there is a route for a network
    async fn widest(&self, ip: IpAddr, net: IpNet) -> IpNet {
        if net.prefix_len() < LEAST_PREFIX {
            return ip.into();
        }
        let inner = match &self.table {
            Some(table) => table.query_subnets(net.into()).await,
            None => return ip.into(),
        };
        let inner = inner.unwrap_or_default();
        let others = inner.iter().map(|p| IpNet::from(p.prefix));
        widest(ip, net, others.chain(self.connected.iter().copied()))
    }

    async fn way(&self, ip: IpAddr) -> Way {
        if self.engine.address() == Some(ip) {
            return Way::Here(ip.into());
        }
        let Some(table) = &self.table else {
            return Way::Nowhere;
        };
        let is_foreign = |r: &RouteEntry| r.source.proto_name != self.cfg.name;
        let mut route = table.lookup_lpm(ip).await.ok().flatten();
        let own = route.take_if(|r| !is_foreign(r)).map(|r| r.prefix);
        if let Some(own) = own {
            // Our own shortcuts are not where a network really is.
            for len in (0..=own.prefix_len()).rev() {
                let net = IpNet::new(ip, len).expect("not too long").trunc();
                let found = table.query_routes(Some(net.into())).await;
                let mut routes = found.into_iter().flatten().flat_map(|p| p.routes);
                route = routes.find(is_foreign);
                if route.is_some() {
                    break;
                }
            }
        }
        let connected = self.connected.iter().filter(|net| net.contains(&ip));
        let connected = connected.max_by_key(|net| net.prefix_len());
        let len = route
            .as_ref()
            .map_or(0, |r| IpNet::from(r.prefix).prefix_len());
        if let Some(net) = connected.filter(|net| net.prefix_len() >= len) {
            return Way::Here(self.widest(ip, *net).await);
        }
        let Some(route) = route else {
            return Way::Nowhere;
        };
        let net = IpNet::from(route.prefix);
        match &route.attrs.dest {
            RouteDest::Unicast(hops) => {
                let tunnel = Some(&self.cfg.interface);
                match hops.iter().find(|h| h.interface.as_ref() == tunnel) {
                    Some(hop) => Way::Beyond(hop.gateway.unwrap_or(ip)),
                    None => Way::Here(self.widest(ip, net).await),
                }
            }
            _ => Way::Nowhere,
        }
    }

    async fn follow(&mut self) -> anyhow::Result<()> {
        for output in self.engine.take_outputs() {
            let Some((_, port)) = &self.port else {
                break;
            };
            let result = match output {
                Output::Send(to, data) => port.send(to, &data),
                Output::Bind(ip, to) => port.answer(ip, to).await,
            };
            if let Err(error) = result {
                debug!(protocol = %self.cfg.name, %error, "cannot tell the tunnel");
            }
        }
        if self.engine.take_changed() {
            self.publish().await?;
        }
        Ok(())
    }

    async fn publish(&mut self) -> anyhow::Result<()> {
        let mut wanted = BTreeMap::new();
        if self.engine.address().is_some() {
            for (net, via) in self.engine.routes() {
                let hop = Nexthop {
                    gateway: via,
                    onlink: via.is_some(),
                    ..Nexthop::dev(&self.cfg.interface)
                };
                let dest = RouteDest::Unicast(vec![hop].into());
                let preference = self.cfg.channel.preference;
                let attrs = RouteAttrs::new(preference, RouteSource::Nhrp, dest);
                wanted.insert(NetAddr::from(net), attrs);
            }
        }
        let (channel, name) = (&self.ctx.channel, &self.cfg.name);
        self.publisher
            .publish(self.ctx, channel, name, wanted)
            .await
    }
}

#[async_trait]
impl Worker for Speaker<'_> {
    type Event = Event;

    async fn wait(&mut self) -> Event {
        let hairpin = async {
            match &self.hairpins {
                Some(hairpins) => hairpins.next().await,
                None => std::future::pending().await,
            }
        };
        let port = async {
            match &self.port {
                Some((_, port)) => port.recv().await,
                None => std::future::pending().await,
            }
        };
        let question = async {
            if let Some(questions) = &mut self.questions
                && let Some(ip) = questions.recv().await
            {
                return ip;
            }
            std::future::pending().await
        };
        let interfaces = async {
            if let Some(events) = &mut self.events
                && events.recv().await.is_some()
            {
                return;
            }
            std::future::pending().await
        };
        let moved = async {
            if let Some(changes) = &mut self.changes {
                match changes.recv().await {
                    Ok(_) | Err(RecvError::Lagged(_)) => return,
                    Err(RecvError::Closed) => {}
                }
            }
            std::future::pending().await
        };
        tokio::select! {
            packet = port => Event::Packet(packet),
            ip = question => Event::Question(ip),
            packet = hairpin => Event::Hairpin(packet),
            _ = self.tick.tick() => Event::Tick,
            () = interfaces => Event::Interfaces,
            () = moved => Event::Moved,
            event = self.ctx.channel.next_event() => Event::Table(event),
        }
    }

    async fn handle(&mut self, event: Event) -> anyhow::Result<()> {
        let now = Instant::now();
        match event {
            Event::Packet(Ok((from, data))) => {
                let remote = self.port.as_ref().and_then(|(info, _)| info.remote);
                if let (Some(from), Some(message)) = (from.or(remote), Message::read(&data)) {
                    let way = self.way(message.target()).await;
                    self.engine.receive(from, message, way, now);
                } else {
                    debug!(protocol = %self.cfg.name, "broken NHRP message");
                }
            }
            Event::Packet(Err(error)) => {
                debug!(protocol = %self.cfg.name, %error, "cannot receive");
                self.lose(error.to_string());
            }
            Event::Question(ip) => self.engine.wanted(ip, now),
            Event::Hairpin(Ok(packet)) => {
                if let Some((source, _)) = ends(&packet) {
                    let back = self.way(source).await;
                    self.engine.hairpin(&packet, back, now);
                }
            }
            Event::Hairpin(Err(error)) => {
                // There were too many.
                debug!(protocol = %self.cfg.name, %error, "missed some packets");
            }
            Event::Tick => {
                if self.port.is_none() {
                    self.find_tunnel().await;
                }
                if std::mem::take(&mut self.is_moved) {
                    for target in self.engine.answered() {
                        let way = self.way(target).await;
                        self.engine.set_way(target, way);
                    }
                }
                self.engine.tick(now);
            }
            Event::Interfaces => self.find_tunnel().await,
            Event::Moved => {
                self.is_moved = true;
                return Ok(());
            }
            Event::Table(Some(_)) => return Ok(()),
            Event::Table(None) => anyhow::bail!("the table is gone"),
        }
        self.follow().await
    }

    fn info(&self) -> String {
        let mut info = self.engine.info();
        if !self.problem.is_empty() {
            info += &format!(", not running: {}", self.problem);
        }
        info
    }

    fn details(&self) -> Vec<Section> {
        self.engine.details(Instant::now())
    }

    async fn reload(&mut self) -> anyhow::Result<()> {
        self.publisher.forget();
        self.publish().await
    }

    async fn stop(&mut self) {
        self.engine.stop();
        let _ = self.follow().await;
    }
}

#[async_trait]
impl Protocol for NhrpProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Nhrp
    }

    fn table_name(&self) -> &str {
        &self.cfg.channel.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            export_enabled: false,
            ..self.cfg.channel.config(&self.cfg.name, false)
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
            class: ProtoClass::Nhrp,
            table: cfg.channel.table.clone(),
        };
        let table = ctx.tables.get(&cfg.channel.table).await;
        // Request IDs must not repeat after a restart.
        let time = SystemTime::now().duration_since(UNIX_EPOCH);
        let id = time.map_or(0, |t| t.as_secs() as u32);
        let mut speaker = Speaker {
            engine: Engine::new(cfg.settings.clone(), id, Instant::now()),
            port: None,
            questions: None,
            hairpins: None,
            problem: String::new(),
            changes: table.as_ref().map(RoutingTableHandle::subscribe_changes),
            table,
            is_moved: false,
            events: ctx.kernel.subscribe_interface_events(),
            tick,
            publisher: Publisher::default(),
            connected: Vec::new(),
            ctx: &ctx,
            cfg,
        };
        speaker.find_tunnel().await;
        work(&mut speaker, identity, &ctx, commands).await
    }
}
