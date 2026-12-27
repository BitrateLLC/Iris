//! RIP version 2 (RFC 2453) and RIPng (RFC 2080)
//!
//! Every router tells its neighbors how far it is from there to each network. That is simple,
//! but no way can have more than 15 steps, and bad news travels slowly.

mod engine;
mod packet;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use iris_core::{
    ChannelSettings, Identity, ProtoCmd, Protocol, ProtocolContext, Publisher, Section, Worker,
    work,
};
use iris_rib::{ChannelConfig, RouteEvent};
use iris_sys::udp::{Datagram, UdpPort};
use iris_types::{
    AddrFamily, ExtAttrKey, ExtAttrValue, ProtoClass, RouteAttrs, RouteDest, RouteEntry,
    RouteSource, Vrf,
};
use tokio::sync::mpsc;
use tokio::time::{Interval, MissedTickBehavior, interval};
use tracing::{debug, warn};

use crate::engine::{Engine, Export, Settings};
pub use crate::engine::{InterfaceSettings, SplitHorizon};

/// Timers are not more exact than that.
const TICK: Duration = Duration::from_millis(500);

#[derive(Clone)]
pub struct RipConfig {
    pub name: String,
    pub interfaces: Vec<InterfaceSettings>,
    /// How often to tell everything
    pub update: Duration,
    /// After what time a route is gone if nobody has mentioned it
    pub timeout: Duration,
    /// For how long to tell others that it is
    pub garbage: Duration,
    /// Its address family decides which version it is.
    pub channel: ChannelSettings,
}

pub struct RipProtocol {
    cfg: RipConfig,
}

impl RipProtocol {
    pub fn new(cfg: RipConfig) -> Self {
        Self { cfg }
    }
}

struct Speaker<'a> {
    cfg: RipConfig,
    ctx: &'a ProtocolContext,
    engine: Engine,
    socket: Option<UdpPort>,
    /// Why there is none
    problem: String,
    /// The interfaces that the socket listens on
    joined: BTreeSet<u32>,
    events: Option<mpsc::Receiver<()>>,
    tick: Interval,
    publisher: Publisher,
}

enum Event {
    Datagram(io::Result<Datagram>),
    Tick,
    Interfaces,
    Table(Option<RouteEvent>),
}

/// Something that gets higher all the time
fn sequence() -> u32 {
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    time.map_or(0, |t| t.as_secs() as u32)
}

fn export(route: &RouteEntry) -> Export {
    let number = |key| match route.attrs.ext_attrs.get(&key) {
        Some(ExtAttrValue::U32(n)) => Some(*n),
        _ => None,
    };
    let next_hop = match &route.attrs.dest {
        RouteDest::Unicast(hops) if hops.len() == 1 => hops[0].gateway,
        _ => None,
    };
    Export {
        metric: number(ExtAttrKey::RipMetric).unwrap_or(1).clamp(1, 16) as u8,
        tag: number(ExtAttrKey::RipTag).unwrap_or(0) as u16,
        next_hop,
    }
}

impl Speaker<'_> {
    fn open_socket(&mut self) {
        if self.socket.is_none() {
            let is_v6 = self.cfg.channel.family == AddrFamily::Ipv6;
            let vrf = match &self.ctx.vrf {
                Vrf::Named(name) => Some(name.as_str()),
                _ => None,
            };
            self.joined.clear();
            match UdpPort::open(self.engine.port(), is_v6, vrf) {
                Ok(socket) => self.socket = Some(socket),
                Err(e) => {
                    let problem = e.to_string();
                    if problem != self.problem {
                        warn!(protocol = %self.cfg.name, error = %problem, "cannot open RIP socket, trying again");
                    }
                    self.problem = problem;
                    return;
                }
            }
        }
        self.join();
    }

    fn join(&mut self) {
        let Some(socket) = &self.socket else {
            return;
        };
        let (wanted, group) = (self.engine.listens(), self.engine.group());
        for index in self.joined.difference(&wanted) {
            // It may be gone.
            let _ = socket.leave(group, *index);
        }
        self.joined.retain(|index| wanted.contains(index));
        for index in wanted {
            if !self.joined.contains(&index) {
                match socket.join(group, index) {
                    Ok(()) => _ = self.joined.insert(index),
                    Err(error) => {
                        debug!(protocol = %self.cfg.name, index, %error, "cannot listen");
                    }
                }
            }
        }
    }

    async fn find_interfaces(&mut self) {
        match self.ctx.list_interfaces().await {
            Ok(all) => {
                self.engine.set_interfaces(&all, Instant::now());
                self.join();
            }
            Err(error) => {
                warn!(protocol = %self.cfg.name, %error, "cannot list the interfaces");
            }
        }
    }

    async fn send(&mut self) {
        let outputs = self.engine.take_outputs();
        let Some(socket) = &self.socket else {
            return;
        };
        for output in outputs {
            let datagram = Datagram {
                interface: output.interface,
                source: SocketAddr::new(output.source, socket.port()),
                destination: output.destination,
                ttl: if output.source.is_ipv6() { 255 } else { 1 },
                data: output.data,
            };
            if let Err(error) = socket.send(&datagram).await {
                debug!(protocol = %self.cfg.name, to = %datagram.destination, %error, "cannot send");
            }
        }
    }

    async fn follow(&mut self) -> anyhow::Result<()> {
        self.engine.poll(Instant::now());
        self.send().await;
        let preference = self.cfg.channel.preference;
        let routes = self.engine.routes().map(|(prefix, route)| {
            let dest = RouteDest::Unicast(route.hops.into());
            let mut attrs = RouteAttrs::new(preference, RouteSource::Rip, dest);
            attrs.igp_metric = Some(route.metric.into());
            attrs.from = Some(route.from);
            let mut set = |key, value| attrs.ext_attrs.insert(key, ExtAttrValue::U32(value));
            set(ExtAttrKey::RipMetric, route.metric.into());
            if route.tag != 0 {
                set(ExtAttrKey::RipTag, route.tag.into());
            }
            (prefix, attrs)
        });
        let wanted: BTreeMap<_, _> = routes.collect();
        let (publisher, channel) = (&mut self.publisher, &self.ctx.channel);
        publisher
            .publish(self.ctx, channel, &self.cfg.name, wanted)
            .await
    }
}

#[async_trait]
impl Worker for Speaker<'_> {
    type Event = Event;

    async fn wait(&mut self) -> Event {
        let datagram = async {
            match &self.socket {
                Some(socket) => socket.recv().await,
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
            datagram = datagram => Event::Datagram(datagram),
            event = self.ctx.channel.next_event() => Event::Table(event),
            _ = self.tick.tick() => Event::Tick,
            () = interfaces => Event::Interfaces,
        }
    }

    async fn handle(&mut self, event: Event) -> anyhow::Result<()> {
        match event {
            Event::Datagram(Ok(d)) => {
                let is_multicast = d.destination.ip().is_multicast();
                let now = Instant::now();
                self.engine
                    .receive(d.interface, d.source, d.ttl, is_multicast, &d.data, now);
            }
            Event::Datagram(Err(error)) => {
                debug!(protocol = %self.cfg.name, %error, "cannot receive");
                if error.kind() != io::ErrorKind::InvalidData {
                    self.socket = None;
                }
            }
            Event::Table(Some(RouteEvent::RouteChanged { prefix, new, .. })) => {
                // Our own routes are known already.
                let new = new.filter(|r| r.source.proto_name != self.cfg.name);
                self.engine.set_export(prefix, new.as_ref().map(export));
                // There are often many at once.
                return Ok(());
            }
            Event::Table(Some(_)) => {}
            Event::Table(None) => anyhow::bail!("the table is gone"),
            Event::Tick => {
                self.open_socket();
                self.engine.set_sequence(sequence());
                self.engine.tick(Instant::now());
            }
            Event::Interfaces => self.find_interfaces().await,
        }
        self.follow().await
    }

    fn info(&self) -> String {
        let (neighbors, routes) = (self.engine.neighbor_count(), self.publisher.len());
        let mut info = format!("neighbors: {neighbors}, routes: {routes}");
        if self.socket.is_none() && !self.problem.is_empty() {
            info += &format!(", no socket: {}", self.problem);
        }
        info
    }

    fn details(&self) -> Vec<Section> {
        self.engine.details(Instant::now())
    }

    async fn reload(&mut self) -> anyhow::Result<()> {
        self.publisher.forget();
        self.follow().await
    }

    async fn stop(&mut self) {
        self.engine.stop();
        self.send().await;
    }
}

#[async_trait]
impl Protocol for RipProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Rip
    }

    fn table_name(&self) -> &str {
        &self.cfg.channel.table
    }

    fn channel_config(&self) -> ChannelConfig {
        self.cfg.channel.config(&self.cfg.name, false)
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        commands: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let cfg = self.cfg;
        let settings = Settings {
            is_v6: cfg.channel.family == AddrFamily::Ipv6,
            interfaces: cfg.interfaces.clone(),
            update: cfg.update,
            timeout: cfg.timeout,
            garbage: cfg.garbage,
        };
        let mut tick = interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let identity = Identity {
            name: cfg.name.clone(),
            class: ProtoClass::Rip,
            table: cfg.channel.table.clone(),
        };
        let mut speaker = Speaker {
            engine: Engine::new(settings, sequence(), Instant::now()),
            socket: None,
            problem: String::new(),
            joined: BTreeSet::new(),
            events: ctx.kernel.subscribe_interface_events(),
            tick,
            publisher: Publisher::default(),
            ctx: &ctx,
            cfg,
        };
        speaker.open_socket();
        speaker.find_interfaces().await;
        work(&mut speaker, identity, &ctx, commands).await
    }
}
