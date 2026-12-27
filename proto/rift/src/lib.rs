//! RIFT, Routing in Fat Trees (RFC 9692)
//!
//! It is made for data centers, where each level of nodes is connected to the ones above and
//! below. Everything below is known exactly, while there is little more than a default route to
//! what is above. Apart from the nodes at the top, none has to be told where it is.
//!
//! `engine.rs` has neighbors and flooding, `ztp.rs` levels, `originate.rs` what we say about us,
//! and `spf.rs` looks for routes. None of these does any I/O, so that whole fabrics can be tested
//! without any.

mod engine;
mod flood;
mod originate;
mod packet;
mod spf;
#[cfg(test)]
mod tests;
mod thrift;
mod ztp;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use iris_core::{
    BfdEvent, BfdSessionRequest, ChannelSettings, Identity, ProtoCmd, Protocol, ProtocolContext,
    Publisher, Section, Worker, next_event, second_channel, work,
};
use iris_rib::{ChannelConfig, ChannelHandle, RouteEvent};
use iris_sys::udp::{Datagram, UdpPort};
use iris_types::{
    ExtAttrKey, ExtAttrValue, NetAddr, ProtoClass, RouteAttrs, RouteDest, RouteEntry, RouteSource,
    Vrf,
};
use tokio::sync::{broadcast, mpsc};
use tokio::time::{Interval, MissedTickBehavior, interval};
use tracing::{debug, warn};

use crate::engine::{Engine, Export, GROUP_V4, GROUP_V6, LIE_PORT, Output, TIE_PORT};
pub use crate::engine::{InterfaceConfig, Role, Settings};
pub use crate::packet::Key;

const TICK: Duration = Duration::from_millis(100);

#[derive(Clone)]
pub struct RiftConfig {
    pub name: String,
    pub settings: Settings,
    pub channels: Vec<ChannelSettings>,
}

pub struct RiftProtocol {
    cfg: RiftConfig,
}

impl RiftProtocol {
    pub fn new(cfg: RiftConfig) -> Self {
        Self { cfg }
    }
}

/// The sockets for one IP version
struct Ports {
    lie: UdpPort,
    tie: UdpPort,
    /// The interfaces that greetings are heard from
    joined: BTreeSet<u32>,
}

impl Ports {
    fn open(is_v6: bool, vrf: Option<&str>) -> io::Result<Self> {
        Ok(Self {
            lie: UdpPort::open(LIE_PORT, is_v6, vrf)?,
            tie: UdpPort::open(TIE_PORT, is_v6, vrf)?,
            joined: BTreeSet::new(),
        })
    }

    /// Whether it was a greeting, and what has come in
    async fn recv(ports: &Option<Self>) -> (bool, io::Result<Datagram>) {
        let Some(ports) = ports else {
            return std::future::pending().await;
        };
        tokio::select! {
            datagram = ports.lie.recv() => (true, datagram),
            datagram = ports.tie.recv() => (false, datagram),
        }
    }
}

fn group(is_v6: bool) -> IpAddr {
    if is_v6 {
        GROUP_V6.into()
    } else {
        GROUP_V4.into()
    }
}

struct Speaker<'a> {
    cfg: RiftConfig,
    ctx: &'a ProtocolContext,
    /// The channel of the second address family
    second: Option<ChannelHandle>,
    engine: Engine,
    /// For IPv4 and IPv6
    ports: [Option<Ports>; 2],
    /// Why there are none
    problem: String,
    events: Option<mpsc::Receiver<()>>,
    bfd: broadcast::Receiver<BfdEvent>,
    tick: Interval,
    publishers: [Publisher; 2],
    generation: u64,
}

enum Event {
    /// Whether it is IPv6 and a greeting
    Datagram(bool, bool, io::Result<Datagram>),
    Tick,
    Interfaces,
    Bfd(BfdEvent),
    Table(Option<RouteEvent>),
}

fn export(route: &RouteEntry) -> Export {
    let number = |key| match route.attrs.ext_attrs.get(&key) {
        Some(ExtAttrValue::U32(n)) => Some(*n),
        _ => None,
    };
    Export {
        metric: number(ExtAttrKey::RiftMetric).unwrap_or(1),
        tag: number(ExtAttrKey::RiftTag)
            .filter(|tag| *tag != 0)
            .map(u64::from),
    }
}

impl Speaker<'_> {
    fn open_ports(&mut self) {
        let vrf = match &self.ctx.vrf {
            Vrf::Named(name) => Some(name.as_str()),
            _ => None,
        };
        for (n, is_v6) in [false, true].into_iter().enumerate() {
            let wanted = self.engine.listens(is_v6);
            if self.ports[n].is_none() && !wanted.is_empty() {
                match Ports::open(is_v6, vrf) {
                    Ok(ports) => {
                        self.ports[n] = Some(ports);
                        self.problem.clear();
                    }
                    Err(error) => {
                        let problem = error.to_string();
                        if problem != self.problem {
                            warn!(protocol = %self.cfg.name, %error, "cannot open RIFT sockets, trying again");
                        }
                        self.problem = problem;
                    }
                }
            }
            let Some(ports) = &mut self.ports[n] else {
                continue;
            };
            for index in ports.joined.difference(&wanted) {
                // The interface may be gone.
                let _ = ports.lie.leave(group(is_v6), *index);
            }
            ports.joined.retain(|index| wanted.contains(index));
            for index in wanted {
                if ports.joined.contains(&index) {
                    continue;
                }
                match ports.lie.join(group(is_v6), index) {
                    Ok(()) => _ = ports.joined.insert(index),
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
                self.open_ports();
            }
            Err(error) => {
                warn!(protocol = %self.cfg.name, %error, "cannot list the interfaces");
            }
        }
    }

    async fn send(&mut self) {
        for output in self.engine.take_outputs() {
            match output {
                Output::Send {
                    index,
                    is_lie,
                    source,
                    destination,
                    data,
                } => {
                    let Some(ports) = &self.ports[usize::from(source.is_ipv6())] else {
                        continue;
                    };
                    let port = if is_lie { &ports.lie } else { &ports.tie };
                    let datagram = Datagram {
                        interface: index,
                        source: SocketAddr::new(source, port.port()),
                        destination,
                        ttl: 1,
                        data,
                    };
                    if let Err(error) = port.send(&datagram).await {
                        debug!(protocol = %self.cfg.name, to = %destination, %error, "cannot send");
                    }
                }
                Output::Watch(peer, timers) => {
                    let request = BfdSessionRequest {
                        peer,
                        port: 3784,
                        timers,
                    };
                    self.ctx.bfd.request_session(&self.cfg.name, request);
                }
            }
        }
    }

    async fn publish(&mut self) -> anyhow::Result<()> {
        for (n, channel) in self.cfg.channels.iter().enumerate() {
            let routes = self.engine.routes.iter();
            let routes = routes.map(|(prefix, route)| (NetAddr::from(*prefix), route));
            let routes = routes.filter(|(prefix, _)| prefix.family() == channel.family);
            let wanted = routes.map(|(prefix, route)| {
                let dest = match route.hops.is_empty() {
                    true => RouteDest::Unreachable,
                    false => RouteDest::Unicast(route.hops.clone().into()),
                };
                let mut attrs = RouteAttrs::new(channel.preference, RouteSource::Rift, dest);
                attrs.igp_metric = Some(route.metric);
                let mut set = |key, value| attrs.ext_attrs.insert(key, ExtAttrValue::U32(value));
                set(ExtAttrKey::RiftMetric, route.metric);
                if let Some(tag) = route.tag {
                    set(ExtAttrKey::RiftTag, tag as u32);
                }
                (prefix, attrs)
            });
            let wanted: BTreeMap<_, _> = wanted.collect();
            let handle = match (n, &self.second) {
                (0, _) => &self.ctx.channel,
                (_, Some(second)) => second,
                (_, None) => continue,
            };
            let publisher = &mut self.publishers[n.min(1)];
            publisher
                .publish(self.ctx, handle, &self.cfg.name, wanted)
                .await?;
        }
        Ok(())
    }

    async fn follow(&mut self) -> anyhow::Result<()> {
        self.send().await;
        if self.generation != self.engine.generation() {
            self.generation = self.engine.generation();
            self.publish().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Worker for Speaker<'_> {
    type Event = Event;

    async fn wait(&mut self) -> Event {
        let interfaces = async {
            if let Some(events) = &mut self.events
                && events.recv().await.is_some()
            {
                return;
            }
            std::future::pending().await
        };
        let [v4, v6] = &self.ports;
        tokio::select! {
            (is_lie, datagram) = Ports::recv(v4) => Event::Datagram(false, is_lie, datagram),
            (is_lie, datagram) = Ports::recv(v6) => Event::Datagram(true, is_lie, datagram),
            (_, event) = next_event(&self.ctx.channel, &self.second) => Event::Table(event),
            _ = self.tick.tick() => Event::Tick,
            () = interfaces => Event::Interfaces,
            Ok(event) = self.bfd.recv() => Event::Bfd(event),
        }
    }

    async fn handle(&mut self, event: Event) -> anyhow::Result<()> {
        let now = Instant::now();
        match event {
            Event::Datagram(is_v6, is_lie, Ok(d)) => {
                // Greetings to one address could come from anywhere.
                if !is_lie || d.destination.ip() == group(is_v6) {
                    let source = d.source.ip();
                    self.engine
                        .receive(d.interface, source, d.ttl, is_lie, &d.data, now);
                    self.engine.poll();
                }
            }
            Event::Datagram(is_v6, _, Err(error)) => {
                debug!(protocol = %self.cfg.name, %error, "cannot receive");
                // Nobody may have listened to what we have sent.
                if error.kind() != io::ErrorKind::ConnectionRefused {
                    self.ports[usize::from(is_v6)] = None;
                }
            }
            Event::Table(Some(RouteEvent::RouteChanged { prefix, new, .. })) => {
                let new = new.filter(|r| r.source.proto_name != self.cfg.name);
                self.engine.set_export(prefix, new.as_ref().map(export));
                return Ok(());
            }
            Event::Table(Some(_)) => {}
            Event::Table(None) => anyhow::bail!("the table is gone"),
            Event::Tick => {
                let is_ready = |is_v6: bool| {
                    let ports = self.ports[usize::from(is_v6)].as_ref();
                    let joined = ports.map(|p| p.joined.clone()).unwrap_or_default();
                    joined == self.engine.listens(is_v6)
                };
                if !is_ready(false) || !is_ready(true) {
                    self.open_ports();
                }
                self.engine.tick(now);
            }
            Event::Interfaces => self.find_interfaces().await,
            Event::Bfd(event) => self.engine.set_bfd(event.peer, event.up, now),
        }
        self.follow().await
    }

    fn info(&self) -> String {
        let level = self.engine.ztp.level();
        let level = level.map_or("unknown".into(), |level| level.to_string());
        let neighbors = self.engine.neighbor_count();
        let routes: usize = self.publishers.iter().map(Publisher::len).sum();
        let mut info = format!("level: {level}, neighbors: {neighbors}, routes: {routes}");
        if !self.problem.is_empty() {
            info += &format!(", no socket: {}", self.problem);
        }
        info
    }

    fn details(&self) -> Vec<Section> {
        self.engine.details()
    }

    async fn reload(&mut self) -> anyhow::Result<()> {
        self.publishers.iter_mut().for_each(Publisher::forget);
        self.publish().await
    }

    async fn stop(&mut self) {
        self.engine.goodbye();
        self.send().await;
        self.ctx.bfd.release_sessions(&self.cfg.name);
        if let Some(second) = self.second.take() {
            let _ = second.detach().await;
        }
    }
}

#[async_trait]
impl Protocol for RiftProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Rift
    }

    fn table_name(&self) -> &str {
        &self.cfg.channels[0].table
    }

    fn referenced_tables(&self) -> Vec<String> {
        self.cfg.channels.iter().map(|c| c.table.clone()).collect()
    }

    fn channel_config(&self) -> ChannelConfig {
        self.cfg.channels[0].config(&self.cfg.name, false)
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        commands: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let cfg = self.cfg;
        let second = second_channel(&ctx, &cfg.name, &cfg.channels).await?;
        let mut tick = interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let identity = Identity {
            name: cfg.name.clone(),
            class: ProtoClass::Rift,
            table: cfg.channels[0].table.clone(),
        };
        let mut speaker = Speaker {
            engine: Engine::new(cfg.settings.clone(), Instant::now()),
            second,
            ports: [None, None],
            problem: String::new(),
            events: ctx.kernel.subscribe_interface_events(),
            bfd: ctx.bfd.subscribe(),
            tick,
            publishers: Default::default(),
            generation: 0,
            ctx: &ctx,
            cfg,
        };
        speaker.find_interfaces().await;
        work(&mut speaker, identity, &ctx, commands).await
    }
}
