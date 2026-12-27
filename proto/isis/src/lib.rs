//! IS-IS (ISO 10589, RFC 1195) for IPv4 and IPv6 (RFC 5308)
//!
//! `engine.rs` has the protocol itself and does no I/O, so that whole networks can be tested
//! without any. This file gives it packets, interfaces and routes.
//!
//! Also implemented: RFC 5120 (another topology for IPv6), RFC 5301 (names), RFC 5302 (routes from
//! level 2 to level 1), RFC 5303 (handshakes), RFC 5304 and RFC 5310 (authentication), RFC 5305
//! (wide metrics), RFC 8706 (restarts of neighbors and of this router), RFC 5309 (links over a network),
//! RFC 6232 (who has purged something), RFC 7775 and RFC 7987.

mod database;
mod engine;
mod flex;
mod originate;
mod packet;
mod repair;
mod restart;
mod route;
mod spf;
mod sr;
mod te;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use iris_core::{
    BfdEvent, BfdSessionRequest, ChannelSettings, Identity, ProtoCmd, Protocol, ProtocolContext,
    Publisher, Relays, RestartHold, Section, Worker, next_event, second_channel, work,
};
use iris_rib::{ChannelConfig, ChannelHandle, RouteEvent};
use iris_sys::link::PacketSocket;
use iris_types::{
    AddrFamily, ExtAttrKey, ExtAttrValue, NetAddr, ProtoClass, RouteAttrs, RouteDest, RouteEntry,
    RouteSource,
};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::{Interval, MissedTickBehavior, interval, timeout};
use tracing::{debug, warn};

use crate::engine::{Engine, Export, Group, Output};
pub use crate::engine::{InterfaceConfig, MetricStyle, Settings};
pub use crate::packet::Levels;

const TICK: Duration = Duration::from_millis(100);
/// Of a route that does not say
const DEFAULT_METRIC: u32 = 10;
/// The kernel's number for frames with a length instead of a type (`ETH_P_802_2`)
const LLC_FRAMES: u16 = 4;
/// The LLC header of ISO protocols
const LLC: [u8; engine::LLC] = [0xfe, 0xfe, 0x03];

#[derive(Clone)]
pub struct IsisConfig {
    pub name: String,
    pub settings: Settings,
    pub channels: Vec<ChannelSettings>,
}

pub struct IsisProtocol {
    cfg: IsisConfig,
}

impl IsisProtocol {
    pub fn new(cfg: IsisConfig) -> Self {
        Self { cfg }
    }
}

struct Speaker<'a> {
    cfg: IsisConfig,
    ctx: &'a ProtocolContext,
    /// The channel of the second address family
    second: Option<ChannelHandle>,
    engine: Engine,
    socket: Option<PacketSocket>,
    /// Why there is none
    problem: String,
    /// The interfaces that the socket gets packets for all routers from
    joined: BTreeSet<u32>,
    events: Option<mpsc::Receiver<()>>,
    bfd: broadcast::Receiver<BfdEvent>,
    free: watch::Receiver<()>,
    sids: watch::Receiver<()>,
    relays: watch::Receiver<Arc<Relays>>,
    /// This process has taken the place of another one, and other protocols are not ready.
    is_restarting: bool,
    /// Others wait for our routes.
    hold: Option<RestartHold>,
    tick: Interval,
    publishers: [Publisher; 2],
    generation: u64,
}

enum Event {
    Frame(io::Result<(u32, [u8; 6], Vec<u8>)>),
    Tick,
    Interfaces,
    Bfd(BfdEvent),
    Free,
    Sids,
    Relays,
    Recovered,
    Table(Option<RouteEvent>),
}

fn export(route: &RouteEntry) -> Export {
    let number = |key| match route.attrs.ext_attrs.get(&key) {
        Some(ExtAttrValue::U32(n)) => Some(*n),
        _ => None,
    };
    Export {
        metric: number(ExtAttrKey::IsisMetric).unwrap_or(DEFAULT_METRIC),
        level: match number(ExtAttrKey::IsisLevel) {
            Some(1) => Some(0),
            Some(2) => Some(1),
            _ => None,
        },
        tag: number(ExtAttrKey::IsisTag).filter(|tag| *tag != 0),
    }
}

impl Speaker<'_> {
    fn open_socket(&mut self) {
        if self.socket.is_none() {
            self.joined.clear();
            match PacketSocket::open(0, PacketSocket::PACKETS, LLC_FRAMES, &[]) {
                Ok(socket) => self.socket = Some(socket),
                Err(error) => {
                    let problem = error.to_string();
                    if problem != self.problem {
                        warn!(protocol = %self.cfg.name, %error, "cannot open IS-IS socket, trying again");
                    }
                    self.problem = problem;
                    return;
                }
            }
        }
        let Some(socket) = &self.socket else {
            return;
        };
        let wanted = self.engine.active();
        for index in self.joined.difference(&wanted) {
            for group in Group::ALL {
                // The interface may be gone.
                let _ = socket.leave(*index, group.mac());
            }
        }
        self.joined.retain(|index| wanted.contains(index));
        for index in wanted {
            if self.joined.contains(&index) {
                continue;
            }
            let mut all = Group::ALL.iter();
            match all.try_for_each(|group| socket.join(index, group.mac())) {
                Ok(()) => _ = self.joined.insert(index),
                Err(error) => {
                    debug!(protocol = %self.cfg.name, index, %error, "cannot listen");
                }
            }
        }
    }

    async fn find_interfaces(&mut self) {
        match self.ctx.list_interfaces().await {
            Ok(all) => {
                self.engine.set_interfaces(&all, Instant::now());
                self.open_socket();
            }
            Err(error) => {
                warn!(protocol = %self.cfg.name, %error, "cannot list the interfaces");
            }
        }
    }

    fn send(&mut self) {
        for output in self.engine.take_outputs() {
            match output {
                Output::Send { index, to, pdu } => {
                    let Some(socket) = &self.socket else {
                        continue;
                    };
                    let frame = [&LLC[..], &pdu].concat();
                    if let Err(error) = socket.send_on(index, &frame, Some(to.mac())) {
                        debug!(protocol = %self.cfg.name, index, len = pdu.len(), %error, "cannot send");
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

    /// Whether all neighbors know that this router is about to restart
    async fn wait_for_answers(&mut self) {
        while !self.engine.is_restart_known() {
            let Some(socket) = &self.socket else { return };
            if let Ok((index, mac, frame)) = socket.recv_with_sender().await
                && let Some(pdu) = frame.strip_prefix(&LLC)
            {
                self.engine.receive(index, mac, pdu, Instant::now());
                self.engine.take_outputs();
            }
        }
    }

    async fn publish(&mut self) -> anyhow::Result<()> {
        let family_of = |prefix: &NetAddr| prefix.family();
        for (n, channel) in self.cfg.channels.iter().enumerate() {
            let routes = self.engine.routes().iter();
            let routes = routes.map(|(prefix, route)| (NetAddr::from(*prefix), route));
            let routes = routes.filter(|(_, route)| !route.hops.is_empty());
            let routes = routes.filter(|(prefix, _)| family_of(prefix) == channel.family);
            let wanted = routes.map(|(prefix, route)| {
                let dest = RouteDest::Unicast(route.hops.clone().into());
                let mut attrs = RouteAttrs::new(channel.preference, RouteSource::Isis, dest);
                attrs.igp_metric = Some(route.metric);
                attrs.from = Some(IpAddr::V4(self.engine.address_of(route.from)));
                let mut set = |key, value| attrs.ext_attrs.insert(key, ExtAttrValue::U32(value));
                set(ExtAttrKey::IsisMetric, route.metric);
                set(ExtAttrKey::IsisLevel, route.level as u32 + 1);
                if let Some(tag) = route.tag {
                    set(ExtAttrKey::IsisTag, tag);
                }
                (prefix, attrs)
            });
            let mut wanted: BTreeMap<_, _> = wanted.collect();
            // Without this, traffic to addresses without a segment could go in circles.
            for (locator, _) in &self.cfg.settings.locators {
                if channel.family == AddrFamily::Ipv6 {
                    let locator = NetAddr::V6(*locator);
                    let dest = RouteDest::Unreachable;
                    let attrs = RouteAttrs::new(channel.preference, RouteSource::Isis, dest);
                    wanted.insert(locator, attrs);
                }
            }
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
        self.send();
        if self.generation != self.engine.generation() {
            self.generation = self.engine.generation();
            self.publish().await?;
            if self.cfg.settings.traffic_engineering.is_some() {
                let network = self.engine.te_network();
                self.ctx.te.publish(&self.cfg.name, network);
            }
        }
        if self.hold.is_some() && self.engine.has_rejoined() {
            self.hold = None;
        }
        Ok(())
    }
}

#[async_trait]
impl Worker for Speaker<'_> {
    type Event = Event;

    async fn wait(&mut self) -> Event {
        let frame = async {
            match &self.socket {
                Some(socket) => socket.recv_with_sender().await,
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
            frame = frame => Event::Frame(frame),
            (_, event) = next_event(&self.ctx.channel, &self.second) => {
                Event::Table(event)
            }
            _ = self.tick.tick() => Event::Tick,
            () = interfaces => Event::Interfaces,
            Ok(event) = self.bfd.recv() => Event::Bfd(event),
            Ok(()) = self.free.changed() => Event::Free,
            () = self.ctx.restart.recovered(), if self.is_restarting => Event::Recovered,
            Ok(()) = self.sids.changed() => Event::Sids,
            Ok(()) = self.relays.changed() => Event::Relays,
        }
    }

    async fn handle(&mut self, event: Event) -> anyhow::Result<()> {
        let now = Instant::now();
        match event {
            Event::Frame(Ok((index, mac, frame))) => {
                if let Some(pdu) = frame.strip_prefix(&LLC) {
                    self.engine.receive(index, mac, pdu, now);
                }
            }
            Event::Frame(Err(error)) => {
                debug!(protocol = %self.cfg.name, %error, "cannot receive");
                // One of the interfaces may only have gone down.
                if error.raw_os_error() != Some(100) {
                    self.socket = None;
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
                if self.socket.is_none() || self.joined != self.engine.active() {
                    self.open_socket();
                }
                self.engine.tick(now);
            }
            Event::Interfaces => self.find_interfaces().await,
            Event::Bfd(event) => self.engine.set_bfd(event.peer, event.up, now),
            Event::Free => self.engine.set_free(self.ctx.te.free()),
            Event::Sids => self.engine.set_sids(self.ctx.sids.list()),
            Event::Recovered => {
                self.is_restarting = false;
                // The routes of others may still be on their way to `set_export`.
                self.engine.finish_restart_at(now + Duration::from_secs(1));
            }
            Event::Relays => {
                let relays = self.relays.borrow_and_update().clone();
                self.engine.set_relays(relays);
            }
        }
        self.follow().await
    }

    fn info(&self) -> String {
        let (all, up) = self.engine.neighbor_counts();
        let routes: usize = self.publishers.iter().map(Publisher::len).sum();
        let mut info = format!("neighbors: {up}/{all}, routes: {routes}");
        if self.cfg.settings.fast_reroute {
            let protected = self.engine.protected_routes();
            info += &format!(", {protected} with a backup");
        }
        if self.socket.is_none() && !self.problem.is_empty() {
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
        if self.ctx.restart.is_leaving() {
            for _ in 0..5 {
                self.engine.announce_restart();
                self.send();
                let _ = timeout(Duration::from_millis(300), self.wait_for_answers()).await;
                if self.engine.is_restart_known() {
                    break;
                }
            }
        } else {
            self.engine.goodbye();
            self.send();
        }
        self.ctx.bfd.release_sessions(&self.cfg.name);
        self.ctx.te.release(&self.cfg.name);
        if let Some(second) = self.second.take() {
            let _ = second.detach().await;
        }
    }
}

#[async_trait]
impl Protocol for IsisProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Isis
    }

    fn table_name(&self) -> &str {
        &self.cfg.channels[0].table
    }

    fn referenced_tables(&self) -> Vec<String> {
        self.cfg.channels.iter().map(|c| c.table.clone()).collect()
    }

    fn learns_routes_again(&self) -> bool {
        true
    }

    fn channel_config(&self) -> ChannelConfig {
        self.cfg.channels[0].config(&self.cfg.name, false)
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        commands: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let cfg = self.cfg;
        let second = second_channel(&ctx, &cfg.name, &cfg.channels).await?;
        let mut tick = interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let identity = Identity {
            name: cfg.name.clone(),
            class: ProtoClass::Isis,
            table: cfg.channels[0].table.clone(),
        };
        let mut engine = Engine::new(cfg.settings.clone(), Instant::now());
        let hold = ctx.restart_hold.take();
        if hold.is_some() {
            engine.begin_restart(Instant::now());
        }
        engine.set_free(ctx.te.free());
        engine.set_labels(&cfg.name, ctx.labels.clone());
        engine.set_sids(ctx.sids.list());
        let mut relays = ctx.labels.paths.relays();
        relays.mark_changed();
        if cfg.settings.segment_routing.is_some() {
            let interfaces = cfg.settings.interfaces.iter();
            let names = interfaces.map(|i| i.pattern.clone()).collect();
            ctx.labels.accept_on(&cfg.name, names);
        }
        let mut speaker = Speaker {
            engine,
            second,
            socket: None,
            problem: String::new(),
            joined: BTreeSet::new(),
            events: ctx.kernel.subscribe_interface_events(),
            bfd: ctx.bfd.subscribe(),
            free: ctx.te.subscribe_free(),
            sids: ctx.sids.subscribe(),
            relays,
            tick,
            is_restarting: hold.is_some(),
            hold,
            publishers: Default::default(),
            generation: 0,
            ctx: &ctx,
            cfg,
        };
        speaker.find_interfaces().await;
        work(&mut speaker, identity, &ctx, commands).await
    }
}
