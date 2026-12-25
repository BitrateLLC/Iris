//! PCEP (RFC 5440): asks another router or server for paths through the network, or computes
//! them for others
//!
//! As a client, it answers the questions of RSVP for tunnels. As a server, it uses what OSPF
//! or IS-IS know about the links.

mod packet;
mod request;
mod session;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use iris_auth::TcpAuth;
use iris_core::{
    Identity, PathAnswer, PathRequest, ProtoCmd, Protocol, ProtocolContext, Section, Worker,
    jitter, work,
};
use iris_rib::ChannelConfig;
use iris_sys::tcp;
use iris_types::{NetAddr, ProtoClass};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Interval, MissedTickBehavior, interval};
use tracing::{debug, info, warn};

use crate::packet::{Kind, Message, Open};
use crate::session::{Event as SessionEvent, Parameters, Report};

const PORT: u16 = 4189;
const TICK: Duration = Duration::from_secs(1);
const FIRST_RETRY: Duration = Duration::from_secs(2);
const LAST_RETRY: Duration = Duration::from_secs(60);
/// How long a server may take
const PATIENCE: Duration = Duration::from_secs(20);
/// How many replies may come that nobody has asked for, within a minute
const MAX_UNKNOWN: u32 = 5;
const MAX_SESSIONS: usize = 1000;

#[derive(Debug, Clone)]
pub struct PcepConfig {
    pub name: String,
    pub table: String,
    /// The address to talk from, if it matters
    pub address: Option<IpAddr>,
    /// Who computes paths for us: the first one that is there
    pub servers: Vec<(IpAddr, TcpAuth)>,
    /// Whom we compute paths for
    pub clients: Vec<(NetAddr, TcpAuth)>,
    /// How often to say that we are there, in seconds
    pub keepalive: u8,
}

pub struct PcepProtocol {
    cfg: PcepConfig,
}

impl PcepProtocol {
    pub fn new(cfg: PcepConfig) -> Self {
        Self { cfg }
    }
}

struct Session {
    id: u64,
    is_server: bool,
    is_up: bool,
    outgoing: mpsc::Sender<Message>,
    paths: u64,
}

/// A server that is not there
struct Waiting {
    until: Instant,
    pause: Duration,
}

struct Pending {
    server: IpAddr,
    reply: oneshot::Sender<PathAnswer>,
    until: Instant,
}

struct Speaker<'a> {
    cfg: PcepConfig,
    ctx: &'a ProtocolContext,
    requests: mpsc::Receiver<PathRequest>,
    listeners: Vec<TcpListener>,
    is_listening: bool,
    sessions: BTreeMap<IpAddr, Session>,
    waiting: BTreeMap<IpAddr, Waiting>,
    pending: BTreeMap<u32, Pending>,
    tasks: JoinSet<()>,
    events: mpsc::Receiver<Report>,
    reports: mpsc::Sender<Report>,
    tick: Interval,
    next_id: u64,
    next_request: u32,
    unknown: (u32, Instant),
}

enum Event {
    Session(Report),
    Question(PathRequest),
    Connection(TcpStream, SocketAddr),
    Tick,
}

async fn accept(listeners: &[TcpListener]) -> (TcpStream, SocketAddr) {
    let one = async |listener: Option<&TcpListener>| match listener {
        Some(listener) => match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                debug!(%error, "cannot accept a PCEP connection");
                std::future::pending().await
            }
        },
        None => std::future::pending().await,
    };
    tokio::select! {
        accepted = one(listeners.first()) => accepted,
        accepted = one(listeners.get(1)) => accepted,
    }
}

impl Speaker<'_> {
    fn auth_of_client(&self, address: IpAddr) -> Option<&TcpAuth> {
        let clients = self.cfg.clients.iter();
        let mut fitting = clients.filter(|(net, _)| match (net, address) {
            (NetAddr::V4(net), IpAddr::V4(ip)) => net.contains(&ip),
            (NetAddr::V6(net), IpAddr::V6(ip)) => net.contains(&ip),
            _ => false,
        });
        fitting.next().map(|(_, auth)| auth)
    }

    fn listen(&mut self) {
        if self.is_listening {
            return;
        }
        let open = |is_v6: bool| -> io::Result<Option<TcpListener>> {
            let ip: IpAddr = match (self.cfg.address, is_v6) {
                (Some(ip), _) if ip.is_ipv6() == is_v6 => ip,
                (_, true) => Ipv6Addr::UNSPECIFIED.into(),
                (_, false) => Ipv4Addr::UNSPECIFIED.into(),
            };
            let is_wanted = |net: &NetAddr| matches!(net, NetAddr::V4(_)) != is_v6;
            let clients = self.cfg.clients.iter().filter(|(net, _)| is_wanted(net));
            let clients: Vec<_> = clients.collect();
            if clients.is_empty() {
                return Ok(None);
            }
            let listener = tcp::listen(SocketAddr::new(ip, PORT), None)?;
            for (net, auth) in clients {
                tcp::protect(&listener, *net, auth)?;
            }
            Ok(Some(listener))
        };
        match (open(false), open(true)) {
            (Ok(v4), Ok(v6)) => {
                self.listeners = v4.into_iter().chain(v6).collect();
                self.is_listening = true;
            }
            (Err(error), _) | (_, Err(error)) => {
                warn!(protocol = %self.cfg.name, %error, "cannot listen for PCEP, trying again");
            }
        }
    }

    fn start(&mut self, peer: IpAddr, is_server: bool, stream: Option<TcpStream>) {
        self.next_id += 1;
        let (outgoing, messages) = mpsc::channel(64);
        let keepalive = self.cfg.keepalive;
        let parameters = Parameters {
            peer,
            id: self.next_id,
            open: Open {
                keepalive,
                dead: keepalive.saturating_mul(4),
                number: self.next_id as u8,
            },
        };
        let session = Session {
            id: self.next_id,
            is_server,
            is_up: false,
            outgoing,
            paths: 0,
        };
        self.sessions.insert(peer, session);
        let reports = self.reports.clone();
        if let Some(stream) = stream {
            self.tasks
                .spawn(session::run(stream, parameters, messages, reports));
            return;
        }
        let any: IpAddr = match peer {
            IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let from = self.cfg.address.filter(|ip| ip.is_ipv4() == peer.is_ipv4());
        let from = from.unwrap_or(any);
        let auth = self.cfg.servers.iter().find(|(ip, _)| *ip == peer);
        let auth = auth.map_or(TcpAuth::None, |(_, auth)| auth.clone());
        self.tasks.spawn(async move {
            match tcp::connect(from, SocketAddr::new(peer, PORT), &auth).await {
                Ok(stream) => session::run(stream, parameters, messages, reports).await,
                Err(error) => {
                    let event = SessionEvent::Down(format!("cannot connect: {error}"));
                    let _ = reports.send((peer, parameters.id, event)).await;
                }
            }
        });
    }

    fn accept(&mut self, stream: TcpStream, peer: IpAddr) {
        if self.auth_of_client(peer).is_none() || self.sessions.len() >= MAX_SESSIONS {
            debug!(protocol = %self.cfg.name, %peer, "refused a PCEP connection");
            return;
        }
        if self.sessions.contains_key(&peer) {
            // The old session stays (RFC 5440 7.15).
            const SECOND_SESSION: (u8, u8) = (9, 1);
            let error = Message::error(SECOND_SESSION.0, SECOND_SESSION.1).write();
            let _ = stream.try_write(&error);
            return;
        }
        self.start(peer, false, Some(stream));
    }

    fn down(&mut self, peer: IpAddr, reason: &str) {
        let Some(session) = self.sessions.remove(&peer) else {
            return;
        };
        let waiting = self.waiting.entry(peer).or_insert(Waiting {
            until: Instant::now(),
            pause: FIRST_RETRY,
        });
        if session.is_up {
            info!(protocol = %self.cfg.name, neighbor = %peer, reason, "PCEP session closed");
            waiting.pause = FIRST_RETRY;
        } else {
            debug!(protocol = %self.cfg.name, neighbor = %peer, reason, "no PCEP session");
        }
        waiting.until = Instant::now() + jitter(waiting.pause, 0.8, 1.2);
        waiting.pause = (waiting.pause * 2).min(LAST_RETRY);
        if !session.is_server {
            self.waiting.remove(&peer);
        }
        for (_, pending) in self.pending.extract_if(.., |_, p| p.server == peer) {
            let _ = pending
                .reply
                .send(Err(format!("no session with PCE {peer}")));
        }
    }

    fn message(&mut self, peer: IpAddr, message: &Message) {
        let Some(session) = self.sessions.get_mut(&peer) else {
            return;
        };
        match message.kind {
            Ok(Kind::Request) if !session.is_server => {
                let networks = self.ctx.te.networks();
                for answer in request::serve(&networks, message) {
                    session.paths += u64::from(answer.kind == Ok(Kind::Reply));
                    if session.outgoing.try_send(answer).is_err() {
                        warn!(protocol = %self.cfg.name, neighbor = %peer, "a client does not take its answers");
                    }
                }
            }
            Ok(Kind::Reply | Kind::Error) => {
                for (number, answer) in request::answers(message) {
                    let is_ours = |p: &Pending| p.server == peer;
                    if !self.pending.get(&number).is_some_and(is_ours) {
                        if message.kind == Ok(Kind::Reply) {
                            self.unknown(peer, number);
                        }
                        continue;
                    }
                    if let Some(pending) = self.pending.remove(&number) {
                        if let Some(session) = self.sessions.get_mut(&peer) {
                            session.paths += 1;
                        }
                        let _ = pending.reply.send(answer);
                    }
                }
            }
            _ => {
                debug!(protocol = %self.cfg.name, neighbor = %peer, ?message, "unused PCEP message")
            }
        }
    }

    /// Somebody answers what we have not asked.
    fn unknown(&mut self, peer: IpAddr, number: u32) {
        let (count, since) = &mut self.unknown;
        if since.elapsed() > Duration::from_secs(60) {
            (*count, *since) = (0, Instant::now());
        }
        *count += 1;
        let message = if *count >= MAX_UNKNOWN {
            session::close(session::UNKNOWN_REPLIES)
        } else {
            request::unknown_request(number)
        };
        if let Some(session) = self.sessions.get(&peer) {
            let _ = session.outgoing.try_send(message);
        }
    }

    fn ask(&mut self, (question, reply): PathRequest) {
        let servers = self.cfg.servers.iter().map(|(ip, _)| *ip);
        let up = servers.filter(|ip| self.sessions.get(ip).is_some_and(|s| s.is_up));
        let Some(server) = up.into_iter().next() else {
            let _ = reply.send(Err("no session with a PCE".into()));
            return;
        };
        self.next_request = self.next_request.checked_add(1).unwrap_or(1);
        let number = self.next_request;
        let message = request::ask(number, &question);
        let outgoing = &self.sessions[&server].outgoing;
        let is_sent = message.is_some_and(|message| outgoing.try_send(message).is_ok());
        if !is_sent {
            let _ = reply.send(Err("cannot ask the PCE".into()));
            return;
        }
        let pending = Pending {
            server,
            reply,
            until: Instant::now() + PATIENCE,
        };
        self.pending.insert(number, pending);
    }

    fn tick(&mut self) {
        let now = Instant::now();
        self.listen();
        for index in 0..self.cfg.servers.len() {
            let server = self.cfg.servers[index].0;
            let is_due = self.waiting.get(&server).is_none_or(|w| w.until <= now);
            if is_due && !self.sessions.contains_key(&server) {
                self.start(server, true, None);
            }
        }
        for (_, pending) in self.pending.extract_if(.., |_, p| p.until <= now) {
            let _ = pending.reply.send(Err("the PCE does not answer".into()));
        }
        while self.tasks.try_join_next().is_some() {}
    }
}

#[async_trait]
impl Worker for Speaker<'_> {
    type Event = Event;

    async fn wait(&mut self) -> Event {
        tokio::select! {
            Some(report) = self.events.recv() => Event::Session(report),
            Some(request) = self.requests.recv() => Event::Question(request),
            (stream, from) = accept(&self.listeners) => Event::Connection(stream, from),
            _ = self.tick.tick() => Event::Tick,
        }
    }

    async fn handle(&mut self, event: Event) -> anyhow::Result<()> {
        match event {
            Event::Tick => self.tick(),
            Event::Question(request) => self.ask(request),
            Event::Connection(stream, from) => self.accept(stream, from.ip()),
            Event::Session((peer, id, event)) => {
                let session = self.sessions.get_mut(&peer).filter(|s| s.id == id);
                let Some(session) = session else {
                    return Ok(());
                };
                match event {
                    SessionEvent::Up => {
                        session.is_up = true;
                        info!(protocol = %self.cfg.name, neighbor = %peer, "PCEP session is up");
                    }
                    SessionEvent::Message(message) => self.message(peer, &message),
                    SessionEvent::Down(reason) => self.down(peer, &reason),
                }
            }
        }
        Ok(())
    }

    fn info(&self) -> String {
        let up = |is_server| {
            let all = self.sessions.values();
            all.filter(|s| s.is_up && s.is_server == is_server).count()
        };
        format!(
            "servers: {} of {} up, clients: {}",
            up(true),
            self.cfg.servers.len(),
            up(false)
        )
    }

    fn details(&self) -> Vec<Section> {
        let sessions = self.sessions.iter().map(|(peer, session)| {
            let role = if session.is_server {
                "server"
            } else {
                "client"
            };
            let state = if session.is_up { "up" } else { "starting" };
            vec![
                peer.to_string(),
                role.into(),
                state.into(),
                session.paths.to_string(),
            ]
        });
        let header = ["Neighbor", "Role", "State", "Answers"];
        vec![Section::new("Sessions", &header, sessions)]
    }

    async fn stop(&mut self) {
        for session in self.sessions.values() {
            let _ = session.outgoing.try_send(session::cease());
        }
        self.sessions.clear();
        let all = async { while self.tasks.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(Duration::from_secs(1), all).await;
    }
}

#[async_trait]
impl Protocol for PcepProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Pcep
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
        let requests = match cfg.servers.is_empty() {
            false => ctx.paths.serve(&cfg.name),
            true => mpsc::channel(1).1,
        };
        let (reports, events) = mpsc::channel(256);
        let identity = Identity {
            name: cfg.name.clone(),
            class: ProtoClass::Pcep,
            table: cfg.table.clone(),
        };
        let mut speaker = Speaker {
            is_listening: cfg.clients.is_empty(),
            requests,
            listeners: Vec::new(),
            sessions: BTreeMap::new(),
            waiting: BTreeMap::new(),
            pending: BTreeMap::new(),
            tasks: JoinSet::new(),
            events,
            reports,
            tick,
            next_id: iris_core::random() >> 8,
            next_request: iris_core::random() as u32,
            unknown: (0, Instant::now()),
            ctx: &ctx,
            cfg,
        };
        work(&mut speaker, identity, &ctx, commands).await
    }
}
