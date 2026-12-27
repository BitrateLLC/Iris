//! RSVP-TE (RFC 2205, RFC 3209): paths through a network for which routers set aside bandwidth
//!
//! The router where a tunnel begins finds a path with the help of what OSPF or IS-IS know about
//! the links. It asks the routers there for labels, one after the other.
//!
//! Messages have numbers, so that they arrive and need not be repeated in full (RFC 2961,
//! RFC 8370). Routers on the way have bypasses for tunnels that want them (RFC 4090, RFC 9705).

mod engine;
mod packet;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use iris_core::{
    ChannelSettings, Identity, NextHops, PathAnswer, ProtoCmd, Protocol, ProtocolContext,
    Publisher, Section, Worker, work,
};
use iris_rib::ChannelConfig;
use iris_sys::SockFilter;
use iris_sys::link::{PacketSocket, send_labeled};
use iris_sys::raw::{Packet, RawSocket};
use iris_types::{ProtoClass, RouteAttrs, RouteDest, RouteSource};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Interval, MissedTickBehavior, interval};
use tracing::{debug, warn};

use crate::engine::{Engine, prefix};
pub use crate::engine::{ProtectionConfig, Settings, TunnelConfig};
pub use crate::packet::Step;

/// Timers are not more exact than that.
const TICK: Duration = Duration::from_millis(500);

#[derive(Clone)]
pub struct RsvpConfig {
    pub name: String,
    pub settings: Settings,
    pub channel: ChannelSettings,
}

pub struct RsvpProtocol {
    cfg: RsvpConfig,
}

impl RsvpProtocol {
    pub fn new(cfg: RsvpConfig) -> Self {
        Self { cfg }
    }
}

struct Speaker<'a> {
    cfg: RsvpConfig,
    ctx: &'a ProtocolContext,
    engine: Engine,
    /// To send with, and to receive with
    sockets: Option<(RawSocket, PacketSocket)>,
    /// Why there is no socket
    problem: String,
    next_hops: NextHops,
    /// Questions that others are working on
    questions: JoinSet<(u16, PathAnswer)>,
    links: watch::Receiver<()>,
    /// What servers want from our tunnels
    orders: watch::Receiver<()>,
    events: Option<mpsc::Receiver<()>>,
    tick: Interval,
    publisher: Publisher,
    /// By name
    indexes: BTreeMap<String, u32>,
}

enum Event {
    Packet(io::Result<(u32, Vec<u8>)>),
    Tick,
    Interfaces,
    Ways,
    Network,
    Orders,
    /// For one of our tunnels
    Path(u16, PathAnswer),
}

const ETHERTYPE_IPV4: u16 = 0x0800;

/// Only lets IPv4 packets of our protocol through.
fn filter() -> [SockFilter; 4] {
    const LOAD_BYTE: u16 = 0x30;
    const JUMP_IF_EQUAL: u16 = 0x15;
    const RETURN: u16 = 0x06;
    [
        SockFilter::new(LOAD_BYTE, 0, 0, 9),
        SockFilter::new(JUMP_IF_EQUAL, 0, 1, packet::IP_PROTOCOL.into()),
        SockFilter::new(RETURN, 0, 0, u32::MAX),
        SockFilter::new(RETURN, 0, 0, 0),
    ]
}

fn open() -> io::Result<(RawSocket, PacketSocket)> {
    let socket = RawSocket::open(packet::IP_PROTOCOL, false, None)?;
    socket.intercept()?;
    let receiver = PacketSocket::open(0, PacketSocket::PACKETS, ETHERTYPE_IPV4, &filter())?;
    Ok((socket, receiver))
}

impl Speaker<'_> {
    fn open_sockets(&mut self) {
        if self.sockets.is_some() {
            return;
        }
        match open() {
            Ok(sockets) => self.sockets = Some(sockets),
            Err(e) => {
                let problem = e.to_string();
                if problem != self.problem {
                    warn!(protocol = %self.cfg.name, error = %problem, "cannot open RSVP socket, trying again");
                }
                self.problem = problem;
            }
        }
    }

    async fn find_interfaces(&mut self) {
        match self.ctx.list_interfaces().await {
            Ok(all) => {
                self.indexes = all.iter().map(|i| (i.name.clone(), i.index)).collect();
                self.engine.set_interfaces(&all, Instant::now());
            }
            Err(error) => {
                warn!(protocol = %self.cfg.name, %error, "cannot list the interfaces");
            }
        }
    }

    async fn find_ways(&mut self) {
        let mut ways = BTreeMap::new();
        for router in self.engine.wanted_ways().clone() {
            let way = self.next_hops.way(router.into()).await;
            let hop = way.and_then(|way| way.hops.into_iter().next());
            let hop = hop.and_then(|hop| {
                let index = *self.indexes.get(hop.interface.as_ref()?)?;
                match hop.gateway {
                    Some(IpAddr::V4(gateway)) => Some((index, gateway)),
                    Some(IpAddr::V6(_)) => None,
                    None => Some((index, router)),
                }
            });
            ways.insert(router, hop);
        }
        self.engine.set_ways(ways, Instant::now());
    }

    /// Does what follows from any change.
    async fn follow(&mut self) -> anyhow::Result<()> {
        for _ in 0..4 {
            self.engine.poll(Instant::now());
            self.send();
            for (tunnel, question) in self.engine.take_questions() {
                let paths = self.ctx.paths.clone();
                self.questions
                    .spawn(async move { (tunnel, paths.ask(question).await) });
            }
            if !self.engine.lacks_ways() {
                break;
            }
            self.find_ways().await;
        }
        let bandwidths = self.engine.bandwidths();
        if !bandwidths.is_empty() {
            self.ctx.te.set_free(bandwidths);
        }
        let states = self.engine.states();
        self.ctx.tunnels.publish(&self.cfg.name, states);
        let preference = self.cfg.channel.preference;
        let mut wanted = BTreeMap::new();
        for route in self.engine.routes() {
            let dest = RouteDest::Unicast(vec![route.hop].into());
            let mut attrs = RouteAttrs::new(preference, RouteSource::Rsvp, dest);
            attrs.igp_metric = route.metric;
            wanted.insert(prefix(route.prefix), attrs);
        }
        let (publisher, channel) = (&mut self.publisher, &self.ctx.channel);
        publisher
            .publish(self.ctx, channel, &self.cfg.name, wanted)
            .await
    }

    fn send(&mut self) {
        for output in self.engine.take_outputs() {
            let Some((socket, _)) = &self.sockets else {
                return;
            };
            let (packet, neighbor) = (&output.packet, output.neighbor);
            let sent = if output.labels.is_empty() {
                socket.pass(packet, &output.device, neighbor)
            } else {
                let data = packet.with_header(packet::IP_PROTOCOL);
                send_labeled(
                    (packet.interface, &output.device),
                    &data,
                    &output.labels,
                    neighbor,
                )
            };
            if let Err(error) = sent {
                debug!(protocol = %self.cfg.name, neighbor = %output.neighbor, %error, "cannot send");
            }
        }
    }
}

#[async_trait]
impl Worker for Speaker<'_> {
    type Event = Event;

    async fn wait(&mut self) -> Event {
        let packet = async {
            match &self.sockets {
                Some((_, socket)) => socket.recv_from().await,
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
        tokio::select! {
            packet = packet => Event::Packet(packet),
            _ = self.tick.tick() => Event::Tick,
            () = interfaces => Event::Interfaces,
            () = self.next_hops.changed() => Event::Ways,
            Ok(()) = self.links.changed() => Event::Network,
            Ok(()) = self.orders.changed() => Event::Orders,
            Some(Ok((tunnel, answer))) = self.questions.join_next() => Event::Path(tunnel, answer),
        }
    }

    async fn handle(&mut self, event: Event) -> anyhow::Result<()> {
        match event {
            Event::Packet(Ok((interface, packet))) => {
                if let Some(packet) = Packet::from_ipv4(interface, &packet) {
                    self.engine.receive(&packet, Instant::now());
                }
            }
            Event::Packet(Err(error)) => {
                debug!(protocol = %self.cfg.name, %error, "cannot receive");
                self.sockets = None;
            }
            Event::Tick => {
                self.open_sockets();
                self.engine.tick(Instant::now());
            }
            Event::Interfaces => self.find_interfaces().await,
            Event::Ways => {
                if !self.next_hops.refresh().await.is_empty() {
                    self.find_ways().await;
                }
            }
            Event::Path(tunnel, answer) => {
                self.engine.set_path(tunnel, answer, Instant::now());
            }
            Event::Orders => {
                let orders = self.ctx.tunnels.orders(&self.cfg.name);
                self.engine.set_orders(&orders, Instant::now());
            }
            Event::Network => {
                let networks = self.ctx.te.networks();
                self.engine.set_networks(networks, Instant::now());
            }
        }
        self.follow().await
    }

    fn info(&self) -> String {
        let (up, all, through) = self.engine.counts();
        let mut info = format!("tunnels: {up} of {all} up");
        if through > 0 {
            info += &format!(", LSPs of others: {through}");
        }
        if self.sockets.is_none() && !self.problem.is_empty() {
            info += &format!(", no socket: {}", self.problem);
        }
        info
    }

    fn details(&self) -> Vec<Section> {
        self.engine.details()
    }

    async fn reload(&mut self) -> anyhow::Result<()> {
        self.publisher.forget();
        self.follow().await
    }

    async fn stop(&mut self) {
        self.engine.stop();
        self.send();
        self.ctx.te.set_free(BTreeMap::new());
    }
}

#[async_trait]
impl Protocol for RsvpProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Rsvp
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
        let name = cfg.name.clone();
        let patterns = cfg.settings.interfaces.iter().map(|(p, _)| p.clone());
        ctx.labels.accept_on(&name, patterns.collect());
        let mut tick = interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let labels = ctx.labels.clone();
        let mut links = ctx.te.subscribe();
        links.mark_changed();
        let mut orders = ctx.tunnels.subscribe_orders();
        orders.mark_changed();
        let mut speaker = Speaker {
            engine: Engine::new(cfg.settings.clone(), &name, labels, Instant::now()),
            sockets: None,
            problem: String::new(),
            next_hops: NextHops::open(&ctx).await,
            questions: JoinSet::new(),
            links,
            orders,
            events: ctx.kernel.subscribe_interface_events(),
            tick,
            publisher: Publisher::default(),
            indexes: BTreeMap::new(),
            ctx: &ctx,
            cfg,
        };
        speaker.find_interfaces().await;
        let identity = Identity {
            name,
            class: ProtoClass::Rsvp,
            table: speaker.cfg.channel.table.clone(),
        };
        work(&mut speaker, identity, &ctx, commands).await
    }
}
