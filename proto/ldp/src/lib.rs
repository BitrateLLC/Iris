//! LDP (RFC 5036), which spreads MPLS labels for the routes that others have found, for IPv4 and
//! IPv6 (RFC 7552).
//!
//! `engine.rs` decides about the labels and does no I/O; `session.rs` runs the connections. This
//! file finds the neighbors, and gives the engine routes and interfaces.
//!
//! It can restart without a gap (RFC 3478), tells when all labels are there (RFC 5919, RFC 5561),
//! and talks to routers further away for the sake of backup paths (RFC 7490).
//!
//! Not implemented: loop detection and labels on demand.

mod engine;
mod packet;
mod session;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use iris_auth::TcpAuth;
use iris_core::{LabelPaths, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext, Relays};
use iris_filter::{FilterAction, RouteFilter};
use iris_rib::{ChannelConfig, ChannelHandle, RouteEvent, RoutingTableHandle};
use iris_sys::tcp_auth;
use iris_types::{
    AddrFamily, InterfaceInfo, NetAddr, Nexthop, ProtoClass, RouteAttrs, RouteDest, RouteEntry,
    RouteSource, RouteSourceId, interface_matches,
};
use socket2::{Domain, InterfaceIndexOrAddress, Protocol as IpProtocol, Type};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{MissedTickBehavior, interval, timeout};
use tracing::{debug, info, warn};

use crate::engine::{Engine, Families, MAX_KEEP, Output, family_index};
use crate::packet::{Body, Hello, Restart};
use crate::session::{Event, PORT, Parameters};

const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
/// What a hold time of 0 in a Hello means
const DEFAULT_HOLD: u16 = 15;
const FOREVER: u16 = 0xffff;
/// For Hellos to routers that are no neighbors (RFC 5036, 3.5.2)
const TARGETED_HOLD: u16 = 45;
const TARGETED_INTERVAL: Duration = Duration::from_secs(10);
/// How long the last routes of other protocols may be on their way
const ROUTES_DELAY: Duration = Duration::from_secs(1);
/// After a restart, neighbors that have not said anything until then are gone.
const RECOVERY_START: Duration = Duration::from_secs(20);
/// Between attempts to reach a neighbor, doubling up to the last one
const RETRY: Duration = Duration::from_secs(2);
const MAX_RETRY: Duration = Duration::from_secs(5);
/// The same after the neighbor turned the parameters down (RFC 5036, 2.5.3)
const RETRY_REJECTED: Duration = Duration::from_secs(15);
const MAX_RETRY_REJECTED: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// Its name, or the start of it and `*`
    pub name: String,
    /// Seconds
    pub hello_interval: u16,
    pub hold_time: u16,
}

#[derive(Clone)]
pub struct FamilyConfig {
    pub family: AddrFamily,
    pub table: String,
    /// Which routes get labels
    pub filter: Arc<dyn RouteFilter>,
    /// The router's own address that neighbors connect to, instead of one that is chosen
    pub transport: Option<IpAddr>,
}

#[derive(Clone)]
pub struct LdpConfig {
    pub name: String,
    /// One or both; the first one's table is the protocol's.
    pub families: Vec<FamilyConfig>,
    pub interfaces: Vec<InterfaceConfig>,
    /// Seconds
    pub keep_alive: u16,
    /// Talk to neighbors with both families over IPv4 and not IPv6. All routers have to agree.
    pub prefer_ipv4: bool,
    /// Answers routers that are no neighbors and want to exchange labels.
    pub targeted: bool,
    /// For the connections to these router IDs
    pub passwords: BTreeMap<Ipv4Addr, String>,
}

pub struct LdpProtocol {
    cfg: LdpConfig,
}

impl LdpProtocol {
    pub fn new(cfg: LdpConfig) -> Self {
        Self { cfg }
    }

    fn channel_of(&self, family: &FamilyConfig) -> ChannelConfig {
        ChannelConfig {
            out_filter: Arc::clone(&family.filter),
            // BGP has labels of its own, and too many routes.
            export_pre_filter: Some(Arc::new(|_, attrs| attrs.source != RouteSource::Bgp)),
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }
}

fn is_v6(family: AddrFamily) -> bool {
    family == AddrFamily::Ipv6
}

/// An interface with LDP on it, for one address family
struct Link {
    name: String,
    socket: Arc<UdpSocket>,
    reader: JoinHandle<()>,
    cfg: InterfaceConfig,
    next_hello: Instant,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Where Hellos to and from routers that are no neighbors go: the own address and the socket
struct Remote {
    address: IpAddr,
    socket: Arc<UdpSocket>,
    reader: JoinHandle<()>,
    next_hello: Instant,
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// The interface index, or 0 for a router that is no neighbor, and whether it is for IPv6
type LinkKey = (u32, bool);

struct Adjacency {
    transport: IpAddr,
    source: IpAddr,
    interface: String,
    gtsm: bool,
    /// The other router wants Hellos.
    request: bool,
    dual_stack_prefers_v6: Option<bool>,
    expires: Option<Instant>,
}

enum Connection {
    /// Until then, nothing is tried.
    Waiting { until: Instant, pause: Duration },
    /// The connection is made or the parameters are agreed on.
    Opening {
        session: u64,
        transport: IpAddr,
        pause: Duration,
    },
    Up {
        session: u64,
        transport: IpAddr,
        out: mpsc::UnboundedSender<Vec<Body>>,
    },
}

type Received = (LinkKey, SocketAddr, Vec<u8>);

struct State {
    cfg: LdpConfig,
    paths: LabelPaths,
    /// During a restart: since when all other protocols have their routes back
    routes_since: Option<Instant>,
    router_id: Ipv4Addr,
    engine: Engine,
    links: HashMap<LinkKey, Link>,
    remotes: [Option<Remote>; 2],
    /// Routers to talk to although they are no neighbors
    targets: BTreeSet<IpAddr>,
    adjacencies: BTreeMap<(Ipv4Addr, LinkKey), Adjacency>,
    connections: BTreeMap<Ipv4Addr, Connection>,
    listeners: [Option<TcpListener>; 2],
    /// Of this router, by family
    transport: [Option<IpAddr>; 2],
    /// Neighbors that no session is possible with, since when, and whether that was logged
    blocked: BTreeMap<Ipv4Addr, (Instant, bool)>,
    received: mpsc::Sender<Received>,
    events: mpsc::Sender<Event>,
    tasks: JoinSet<()>,
    next_session: u64,
}

impl State {
    fn families(&self) -> Families {
        let has = |v6| self.cfg.families.iter().any(|f| is_v6(f.family) == v6);
        [has(false), has(true)]
    }

    /// Applies what the system says about its interfaces.
    fn update_links(&mut self, interfaces: &[InterfaceInfo]) {
        let enabled = self.families();
        let mut wanted = HashMap::new();
        for i in interfaces
            .iter()
            .filter(|i| i.up && i.carrier && !i.loopback)
        {
            let matching = |c: &&InterfaceConfig| interface_matches(&c.name, &i.name);
            let Some(cfg) = self.cfg.interfaces.iter().find(matching) else {
                continue;
            };
            let link_local =
                |a: &NetAddr| matches!(a, NetAddr::V6(n) if n.addr().is_unicast_link_local());
            if enabled[0] && i.addrs.iter().any(|a| matches!(a, NetAddr::V4(_))) {
                wanted.insert((i.index, false), (i.name.clone(), cfg.clone()));
            }
            if enabled[1] && i.addrs.iter().any(link_local) {
                wanted.insert((i.index, true), (i.name.clone(), cfg.clone()));
            }
        }
        self.links
            .retain(|key, link| wanted.get(key).is_some_and(|(name, _)| *name == link.name));
        for (key, (name, cfg)) in wanted {
            if self.links.contains_key(&key) {
                continue;
            }
            match open_link(&name, key) {
                Ok(socket) => {
                    let socket = Arc::new(socket);
                    let received = self.received.clone();
                    let reader = tokio::spawn(read_link(Arc::clone(&socket), key, received));
                    let link = Link {
                        name,
                        socket,
                        reader,
                        cfg,
                        next_hello: Instant::now(),
                    };
                    self.links.insert(key, link);
                }
                Err(error) => {
                    warn!(protocol = %self.cfg.name, interface = %name, %error, "cannot open LDP socket, trying again");
                }
            }
        }
        let links = &self.links;
        self.adjacencies
            .retain(|(_, key), _| key.0 == 0 || links.contains_key(key));

        let (addresses, connected) = own_networks(interfaces, &self.cfg, enabled);
        self.transport =
            [false, true].map(|v6| choose_transport(&self.cfg, self.router_id, interfaces, v6));
        self.engine.set_local(addresses, connected);
    }

    /// Whether to send Hellos to a router that is no neighbor.
    fn is_target(&self, a: &Adjacency) -> bool {
        self.targets.contains(&a.source)
            || self.targets.contains(&a.transport)
            || (self.cfg.targeted && a.request)
    }

    async fn send_targeted(&mut self, now: Instant) {
        let prefers_v6 = (self.families() == [true, true]).then_some(!self.cfg.prefer_ipv4);
        for v6 in [false, true] {
            let i = family_index(v6);
            let remote = |((_, key), a): (&(Ipv4Addr, LinkKey), &Adjacency)| {
                (*key == (0, v6) && self.is_target(a)).then_some(a.source)
            };
            let mut to: BTreeSet<IpAddr> = self.adjacencies.iter().filter_map(remote).collect();
            to.extend(self.targets.iter().filter(|t| t.is_ipv6() == v6));
            let transport = self.transport[i];
            if self.remotes[i]
                .as_ref()
                .is_some_and(|r| Some(r.address) != transport)
            {
                self.remotes[i] = None;
            }
            // Others may be the first to say something.
            let needed = self.cfg.targeted || !to.is_empty();
            let Some(address) = transport.filter(|_| needed) else {
                self.remotes[i] = None;
                continue;
            };
            let remote = match &mut self.remotes[i] {
                Some(remote) => remote,
                none => match open_remote(address) {
                    Ok(socket) => {
                        let socket = Arc::new(socket);
                        let received = self.received.clone();
                        let reader = read_link(Arc::clone(&socket), (0, v6), received);
                        none.insert(Remote {
                            address,
                            socket,
                            reader: tokio::spawn(reader),
                            next_hello: now,
                        })
                    }
                    Err(error) => {
                        debug!(protocol = %self.cfg.name, %error, "cannot open a socket for targeted LDP Hellos");
                        continue;
                    }
                },
            };
            if remote.next_hello > now {
                continue;
            }
            remote.next_hello = now + TARGETED_INTERVAL;
            for to in to {
                let hello = Body::Hello(Hello {
                    hold_time: TARGETED_HOLD,
                    targeted: true,
                    request: self.targets.contains(&to),
                    gtsm: false,
                    transport: Some(address),
                    dual_stack_prefers_v6: prefers_v6,
                });
                let packet = packet::encode(self.router_id, &mut 1, &[hello], packet::MAX_PDU);
                if let Err(error) = remote.socket.send_to(&packet, (to, PORT)).await {
                    debug!(protocol = %self.cfg.name, %to, %error, "cannot send LDP Hello");
                }
            }
        }
    }

    fn set_targets(&mut self, targets: BTreeSet<IpAddr>, now: Instant) {
        if targets == self.targets {
            return;
        }
        info!(protocol = %self.cfg.name, ?targets, "routers for backup paths");
        self.targets = targets;
        for remote in self.remotes.iter_mut().flatten() {
            remote.next_hello = now;
        }
    }

    /// The interfaces whose neighbors have all sent their labels (RFC 5443)
    fn ready(&self) -> BTreeSet<String> {
        let mut ready: BTreeMap<&str, bool> = BTreeMap::new();
        if self.engine.is_recovering() {
            // What was true before the restart is expected to become true again.
            ready.extend(self.links.values().map(|l| (&*l.name, true)));
        } else {
            for ((id, key), a) in &self.adjacencies {
                if key.0 != 0 {
                    *ready.entry(&a.interface).or_insert(true) &= self.engine.is_complete(*id);
                }
            }
        }
        let ready = ready.into_iter().filter(|(_, ready)| *ready);
        ready.map(|(name, _)| name.to_string()).collect()
    }

    /// Whether everything from before the restart is there again.
    fn has_recovered(&mut self, others: &[String], since: Duration, now: Instant) -> bool {
        if since >= MAX_KEEP {
            return true;
        }
        if others.iter().any(|name| *name != self.cfg.name) {
            self.routes_since = None;
            return false;
        }
        let routes_since = *self.routes_since.get_or_insert(now);
        let mut ids = self.adjacencies.keys().map(|(id, _)| *id);
        now.duration_since(routes_since) >= ROUTES_DELAY
            && ids.all(|id| self.engine.is_complete(id))
            && (since >= RECOVERY_START
                || (self.engine.is_confirmed() && !self.adjacencies.is_empty()))
    }

    async fn send_hellos(&mut self, now: Instant) {
        let prefers_v6 = (self.families() == [true, true]).then_some(!self.cfg.prefer_ipv4);
        for ((index, v6), link) in &mut self.links {
            let Some(transport) = self.transport[family_index(*v6)] else {
                continue;
            };
            if link.next_hello > now {
                continue;
            }
            link.next_hello = now + Duration::from_secs(link.cfg.hello_interval.into());
            let hello = Body::Hello(Hello {
                hold_time: link.cfg.hold_time,
                targeted: false,
                request: false,
                gtsm: !self.paths.is_synced(&link.name),
                transport: Some(transport),
                dual_stack_prefers_v6: prefers_v6,
            });
            let packet = packet::encode(self.router_id, &mut 1, &[hello], packet::MAX_PDU);
            let to: SocketAddr = if *v6 {
                SocketAddrV6::new(GROUP_V6, PORT, 0, *index).into()
            } else {
                (GROUP_V4, PORT).into()
            };
            if let Err(error) = link.socket.send_to(&packet, to).await {
                debug!(protocol = %self.cfg.name, interface = %link.name, %error, "cannot send LDP Hello");
            }
        }
    }

    fn receive_hello(&mut self, key: LinkKey, from: SocketAddr, data: &[u8], now: Instant) {
        let v6 = key.1;
        let Some((header, pdu)) = data.split_first_chunk() else {
            return;
        };
        let Some(pdu) = packet::pdu_length(*header, packet::MAX_PDU)
            .ok()
            .and_then(|len| pdu.get(..len))
        else {
            return;
        };
        let Ok((id, messages)) = packet::decode(pdu) else {
            return;
        };
        let source = from.ip();
        // Hellos over IPv6 cannot come from further away with such an address (RFC 7552, 5.1).
        let is_near = !matches!(source, IpAddr::V6(ip) if !ip.is_unicast_link_local());
        if id == self.router_id || id.is_unspecified() {
            return;
        }
        for message in messages {
            let Body::Hello(hello) = message.body else {
                continue;
            };
            let transport = hello.transport.unwrap_or(source);
            if transport.is_ipv6() != v6
                || matches!(transport, IpAddr::V6(ip) if ip.is_unicast_link_local())
            {
                continue;
            }
            let theirs = if hello.hold_time == 0 {
                DEFAULT_HOLD
            } else {
                hello.hold_time
            };
            let link = self.links.get(&key).filter(|_| !hello.targeted);
            let (key, own_hold) = match &link {
                Some(link) if is_near => (key, link.cfg.hold_time),
                None if hello.targeted => ((0, v6), TARGETED_HOLD),
                _ => continue,
            };
            let hold = theirs.min(own_hold);
            let interface = link.map_or_else(String::new, |l| l.name.clone());
            let adjacency = Adjacency {
                transport,
                source,
                interface: interface.clone(),
                // Others avoid the link until there is a session, so packets for it may first have
                // to take a longer way.
                gtsm: !hello.targeted && (hello.gtsm || v6) && !self.paths.is_synced(&interface),
                request: hello.request,
                dual_stack_prefers_v6: hello.dual_stack_prefers_v6,
                expires: (hold != FOREVER).then(|| now + Duration::from_secs(hold.into())),
            };
            if key.0 == 0 && !self.is_target(&adjacency) {
                continue;
            }
            if self.adjacencies.insert((id, key), adjacency).is_none() {
                info!(protocol = %self.cfg.name, %interface, neighbor = %id, %transport, "found LDP neighbor");
                // It accepts no connection before it has heard of this router.
                if let Some(link) = self.links.get_mut(&key) {
                    link.next_hello = now;
                } else if let Some(remote) = &mut self.remotes[family_index(v6)] {
                    remote.next_hello = now;
                }
            }
        }
    }

    fn adjacencies_of(&self, id: Ipv4Addr) -> impl Iterator<Item = (bool, &Adjacency)> {
        let of = self
            .adjacencies
            .iter()
            .filter(move |((peer, _), _)| *peer == id);
        of.map(|((_, (_, v6)), adjacency)| (*v6, adjacency))
    }

    /// Which families to exchange labels for (RFC 7552, 6 and 7)
    fn families_of(&self, id: Ipv4Addr) -> Families {
        let mut families = [false; 2];
        for (v6, adjacency) in self.adjacencies_of(id) {
            if adjacency.dual_stack_prefers_v6.is_some() {
                return self.families();
            }
            families[family_index(v6)] = true;
        }
        families
    }

    /// The adjacency whose address to have the session with
    fn way_to(&self, id: Ipv4Addr) -> Option<&Adjacency> {
        let both = self.families() == [true, true];
        let mut capability = self
            .adjacencies_of(id)
            .filter_map(|(_, a)| a.dual_stack_prefers_v6);
        let prefers_v6 = !self.cfg.prefer_ipv4;
        match capability.next() {
            Some(theirs) if both => {
                if theirs != prefers_v6 {
                    return None;
                }
                self.adjacencies_of(id)
                    .filter(|(v6, _)| *v6 == prefers_v6)
                    .min_by_key(|(_, a)| a.interface.is_empty())
            }
            _ => self
                .adjacencies_of(id)
                .min_by_key(|(v6, a)| (*v6, a.interface.is_empty())),
        }
        .map(|(_, adjacency)| adjacency)
    }

    /// Tells why there is no session with a neighbor that sends Hellos. The Hellos of the other
    /// address family may just come a bit later, so this waits for a while.
    fn explain(&mut self, id: Ipv4Addr, now: Instant) {
        let theirs = self
            .adjacencies_of(id)
            .find_map(|(_, a)| a.dual_stack_prefers_v6);
        let Some(theirs) = theirs else {
            return;
        };
        let (since, logged) = self.blocked.entry(id).or_insert((now, false));
        if *logged || now.duration_since(*since) < Duration::from_secs(DEFAULT_HOLD.into()) {
            return;
        }
        *logged = true;
        let name = |v6| if v6 { "IPv6" } else { "IPv4" };
        let own = !self.cfg.prefer_ipv4;
        if theirs == own {
            warn!(protocol = %self.cfg.name, neighbor = %id, "no LDP session: both sides prefer {0}, but no Hellos arrive over {0}; without {0} on the link, set `prefer-ipv4` on both sides or remove the `ipv6` block", name(own));
        } else {
            warn!(protocol = %self.cfg.name, neighbor = %id, "no LDP session: the neighbor prefers {}, this router {}; set `prefer-ipv4` on both sides or on none", name(theirs), name(own));
        }
    }

    fn auth_of(&self, id: Ipv4Addr) -> TcpAuth {
        let password = self.cfg.passwords.get(&id);
        password.map_or(TcpAuth::None, |p| TcpAuth::Md5(p.clone()))
    }

    /// Follows up on all changes of adjacencies.
    fn update_connections(&mut self, now: Instant) {
        let unwanted = self.adjacencies.iter();
        let unwanted = unwanted.filter(|((_, key), a)| key.0 == 0 && !self.is_target(a));
        let unwanted: BTreeSet<_> = unwanted.map(|(key, _)| *key).collect();
        self.adjacencies.retain(|(id, link), a| {
            let alive =
                a.expires.is_none_or(|at| at > now) && !unwanted.contains(&(*id, *link));
            if !alive {
                info!(protocol = %self.cfg.name, interface = %a.interface, neighbor = %id, "lost LDP neighbor");
            }
            alive
        });
        let mut ids: BTreeSet<Ipv4Addr> = self.adjacencies.keys().map(|(id, _)| *id).collect();
        ids.extend(self.connections.keys());
        self.blocked.retain(|id, _| ids.contains(id));
        for id in ids {
            let Some((transport, gtsm)) = self.way_to(id).map(|a| (a.transport, a.gtsm)) else {
                self.explain(id, now);
                self.close(id);
                self.connections.remove(&id);
                continue;
            };
            self.blocked.remove(&id);
            let own = self.transport[family_index(transport.is_ipv6())];
            let auth = self.auth_of(id);
            let waiting = Connection::Waiting {
                until: now,
                pause: RETRY,
            };
            let pause = match self.connections.entry(id).or_insert(waiting) {
                Connection::Up {
                    transport: used, ..
                }
                | Connection::Opening {
                    transport: used, ..
                } => {
                    if *used != transport {
                        self.close(id);
                    }
                    continue;
                }
                Connection::Waiting { until, .. } if *until > now => continue,
                Connection::Waiting { pause, .. } => *pause,
            };
            // The one with the higher address connects.
            let Some(own) = own.filter(|own| *own > transport) else {
                if let Some(listener) = &self.listeners[family_index(transport.is_ipv6())]
                    && let Err(error) =
                        tcp_auth::protect(listener, session::host(transport), &auth, false)
                {
                    warn!(protocol = %self.cfg.name, neighbor = %id, %error, "cannot protect LDP sessions");
                }
                continue;
            };
            let parameters = self.parameters(id, true);
            let session = parameters.session;
            let events = self.events.clone();
            self.tasks.spawn(async move {
                match session::connect(own, transport, &auth, gtsm).await {
                    Ok(stream) => session::run(stream, parameters, events).await,
                    Err(error) => {
                        let down = Event::Down {
                            peer: id,
                            session,
                            rejected: false,
                            shutdown: false,
                            reason: format!("cannot connect to {transport}: {error}"),
                        };
                        let _ = events.send(down).await;
                    }
                }
            });
            let opening = Connection::Opening {
                session,
                transport,
                pause,
            };
            self.connections.insert(id, opening);
        }
    }

    fn parameters(&mut self, peer: Ipv4Addr, active: bool) -> Parameters {
        self.next_session += 1;
        let millis = |d: Duration| d.as_millis() as u32;
        // Its labels are of no use after a start from nothing.
        let has_kept = self.engine.is_recovering() || self.engine.knows(peer);
        Parameters {
            restart: Restart {
                reconnect: millis(MAX_KEEP),
                recovery: if has_kept { millis(MAX_KEEP) } else { 0 },
            },
            session: self.next_session,
            own: self.router_id,
            peer,
            active,
            keep_alive: self.cfg.keep_alive,
        }
    }

    /// Ends the session, if there is one. The task notices when it cannot be sent to anymore.
    fn close(&mut self, id: Ipv4Addr) {
        let waiting = Connection::Waiting {
            until: Instant::now(),
            pause: RETRY,
        };
        if let Some(Connection::Up { .. }) = self.connections.insert(id, waiting) {
            info!(protocol = %self.cfg.name, neighbor = %id, "LDP session closed");
            self.engine.peer_down(id, true);
        }
    }

    fn accept(&mut self, stream: TcpStream, from: SocketAddr) {
        let ids: BTreeSet<Ipv4Addr> = self.adjacencies.keys().map(|(id, _)| *id).collect();
        let known = ids.into_iter().find_map(|id| {
            let adjacency = self.way_to(id).filter(|a| a.transport == from.ip())?;
            Some((id, adjacency.transport, adjacency.gtsm))
        });
        let Some((id, transport, gtsm)) = known else {
            debug!(protocol = %self.cfg.name, %from, "LDP connection from an unknown neighbor");
            return;
        };
        let own = self.transport[family_index(transport.is_ipv6())];
        if own.is_none_or(|own| own > transport) {
            debug!(protocol = %self.cfg.name, neighbor = %id, "it is not the neighbor's turn to connect");
            return;
        }
        if let Err(error) = session::secure(&stream, transport.is_ipv6(), gtsm) {
            debug!(protocol = %self.cfg.name, neighbor = %id, %error, "cannot set the TTL");
        }
        // It would not connect again if it still had the old session.
        self.close(id);
        let parameters = self.parameters(id, false);
        let opening = Connection::Opening {
            session: parameters.session,
            transport,
            pause: RETRY,
        };
        self.connections.insert(id, opening);
        self.tasks
            .spawn(session::run(stream, parameters, self.events.clone()));
    }

    fn links_of(&self, id: Ipv4Addr) -> HashSet<(String, IpAddr)> {
        self.adjacencies_of(id)
            .filter(|(_, a)| !a.interface.is_empty())
            .map(|(_, a)| (a.interface.clone(), a.source))
            .collect()
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Up {
                peer,
                session,
                theirs,
                out,
            } => match self.connections.get(&peer) {
                Some(Connection::Opening {
                    session: s,
                    transport,
                    ..
                }) if *s == session => {
                    let transport = *transport;
                    info!(protocol = %self.cfg.name, neighbor = %peer, %transport, "LDP session established");
                    let up = Connection::Up {
                        session,
                        transport,
                        out,
                    };
                    self.connections.insert(peer, up);
                    self.engine.peer_up(peer, theirs);
                    self.tell_engine(peer);
                }
                _ => {
                    debug!(protocol = %self.cfg.name, neighbor = %peer, "dropping an old LDP session")
                }
            },
            Event::Message { session, message } => {
                let current = |c: &Connection| matches!(c, Connection::Up { session: s, .. } if *s == session);
                if let Some((id, _)) = self.connections.iter().find(|(_, c)| current(c)) {
                    self.engine.receive(*id, message);
                }
            }
            Event::Down {
                peer,
                session,
                rejected,
                shutdown,
                reason,
            } => {
                let (first, max) = if rejected {
                    (RETRY_REJECTED, MAX_RETRY_REJECTED)
                } else {
                    (RETRY, MAX_RETRY)
                };
                let pause = match self.connections.get(&peer) {
                    Some(Connection::Up { session: s, .. }) if *s == session => {
                        warn!(protocol = %self.cfg.name, neighbor = %peer, %reason, "LDP session lost");
                        self.engine.peer_down(peer, !shutdown);
                        first
                    }
                    Some(Connection::Opening {
                        session: s, pause, ..
                    }) if *s == session => {
                        debug!(protocol = %self.cfg.name, neighbor = %peer, %reason, "no LDP session");
                        (*pause).clamp(first, max)
                    }
                    _ => return,
                };
                let waiting = Connection::Waiting {
                    until: Instant::now() + pause,
                    pause: pause * 2,
                };
                self.connections.insert(peer, waiting);
            }
        }
    }

    fn tell_engine(&mut self, id: Ipv4Addr) {
        let (families, links) = (self.families_of(id), self.links_of(id));
        self.engine.set_peer(id, families, links);
    }

    async fn flush(&mut self, tables: &[Table]) {
        if let Some(relays) = self.engine.take_relays() {
            self.paths.set_relays(relays);
        }
        self.paths.set_ready(&self.cfg.name, self.ready());
        for output in self.engine.take_outputs() {
            match output {
                Output::Send { peer, bodies } => {
                    if let Some(Connection::Up { out, .. }) = self.connections.get(&peer) {
                        let _ = out.send(bodies);
                    }
                }
                Output::Tunnel { prefix, tunnel } => {
                    let table = tables.iter().find(|t| t.handle.family() == prefix.family());
                    if let Some(table) = table {
                        let _ = table.handle.set_tunnel(prefix, tunnel).await;
                    }
                }
            }
        }
    }
}

struct Table {
    handle: RoutingTableHandle,
}

/// The addresses of an interface that others can reach
fn own_addresses(i: &InterfaceInfo) -> impl Iterator<Item = IpAddr> {
    i.own_addresses().filter(|a| match a {
        IpAddr::V4(ip) => !ip.is_loopback() && !ip.is_link_local(),
        IpAddr::V6(ip) => !ip.is_loopback() && !ip.is_unicast_link_local(),
    })
}

/// The router's ID if it is an address, else one that does not depend on a link.
fn choose_transport(
    cfg: &LdpConfig,
    router_id: Ipv4Addr,
    interfaces: &[InterfaceInfo],
    v6: bool,
) -> Option<IpAddr> {
    let family = cfg.families.iter().find(|f| is_v6(f.family) == v6)?;
    if family.transport.is_some() {
        return family.transport;
    }
    let of = |i: &InterfaceInfo| own_addresses(i).filter(move |a| a.is_ipv6() == v6).min();
    let used = |i: &InterfaceInfo| {
        cfg.interfaces
            .iter()
            .any(|c| interface_matches(&c.name, &i.name))
    };
    let up = || interfaces.iter().filter(|i| i.up);
    up().flat_map(own_addresses)
        .find(|a| !v6 && *a == IpAddr::V4(router_id))
        .or_else(|| up().filter(|i| i.loopback).find_map(of))
        .or_else(|| up().filter(|i| used(i)).filter_map(of).min())
}

/// The router's addresses, and the networks they are in, for which it is the last hop
fn own_networks(
    interfaces: &[InterfaceInfo],
    cfg: &LdpConfig,
    enabled: Families,
) -> (BTreeSet<IpAddr>, BTreeSet<NetAddr>) {
    let mut addresses = BTreeSet::new();
    let mut networks = BTreeSet::new();
    for i in interfaces.iter().filter(|i| i.up) {
        for address in own_addresses(i).filter(|a| enabled[family_index(a.is_ipv6())]) {
            addresses.insert(address);
            let net = i.addrs.iter().find(|net| match (net, address) {
                (NetAddr::V4(net), IpAddr::V4(ip)) => net.addr() == ip,
                (NetAddr::V6(net), IpAddr::V6(ip)) => net.addr() == ip,
                _ => false,
            });
            let prefix = net.map_or_else(|| session::host(address), |net| net.trunc());
            let dest = RouteDest::Unicast(vec![Nexthop::dev(i.name.clone())].into());
            let attrs = RouteAttrs::new(0, RouteSource::Direct, dest);
            let source = RouteSourceId::new(cfg.name.clone(), 0);
            let mut route = RouteEntry::new(prefix, source, Arc::new(attrs));
            let family = cfg.families.iter().find(|f| f.family == prefix.family());
            if family.is_some_and(|f| f.filter.evaluate(&mut route) == FilterAction::Accept) {
                networks.insert(prefix);
            }
        }
    }
    (addresses, networks)
}

/// Opens a socket for routers that are no neighbors.
fn open_remote(address: IpAddr) -> io::Result<UdpSocket> {
    let domain = if address.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, Type::DGRAM, Some(IpProtocol::UDP))?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddr::new(address, PORT).into())?;
    UdpSocket::from_std(socket.into())
}

/// Opens a socket that only receives what comes in on this interface.
fn open_link(name: &str, (index, v6): LinkKey) -> io::Result<UdpSocket> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = socket2::Socket::new(domain, Type::DGRAM, Some(IpProtocol::UDP))?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    socket.bind_device(Some(name.as_bytes()))?;
    if v6 {
        socket.set_only_v6(true)?;
        socket.set_multicast_if_v6(index)?;
        socket.set_multicast_hops_v6(255)?;
        socket.set_multicast_loop_v6(false)?;
        socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, PORT)).into())?;
        socket.join_multicast_v6(&GROUP_V6, index)?;
    } else {
        socket.set_multicast_ttl_v4(1)?;
        socket.set_multicast_loop_v4(false)?;
        socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT)).into())?;
        socket.join_multicast_v4_n(&GROUP_V4, &InterfaceIndexOrAddress::Index(index))?;
    }
    UdpSocket::from_std(socket.into())
}

async fn read_link(socket: Arc<UdpSocket>, key: LinkKey, received: mpsc::Sender<Received>) {
    let mut buf = vec![0; packet::MAX_PDU + 4];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((len, from)) => {
                if received
                    .send((key, from, buf[..len].to_vec()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Err(error) => {
                debug!(index = key.0, %error, "cannot receive LDP Hellos");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

fn listen(v6: bool) -> io::Result<TcpListener> {
    let ip: IpAddr = match v6 {
        true => Ipv6Addr::UNSPECIFIED.into(),
        false => Ipv4Addr::UNSPECIFIED.into(),
    };
    iris_sys::tcp::listen(SocketAddr::new(ip, PORT), Some(255))
}

async fn accept(listener: Option<&TcpListener>) -> (TcpStream, SocketAddr) {
    loop {
        match listener {
            Some(listener) => match listener.accept().await {
                Ok(accepted) => return accepted,
                Err(error) => {
                    debug!(%error, "cannot accept an LDP connection");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            },
            None => std::future::pending().await,
        }
    }
}

async fn next_route(channel: Option<&mut ChannelHandle>) -> Option<RouteEvent> {
    match channel {
        Some(channel) => channel.recv_event().await,
        None => std::future::pending().await,
    }
}

#[async_trait]
impl Protocol for LdpProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Ldp
    }

    fn table_name(&self) -> &str {
        &self.cfg.families[0].table
    }

    fn referenced_tables(&self) -> Vec<String> {
        self.cfg.families.iter().map(|f| f.table.clone()).collect()
    }

    fn learns_routes_again(&self) -> bool {
        true
    }

    fn channel_config(&self) -> ChannelConfig {
        self.channel_of(&self.cfg.families[0])
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let name = self.cfg.name.clone();
        let mut tables = Vec::new();
        let mut second = None;
        for (i, family) in self.cfg.families.iter().enumerate() {
            let handle = ctx.tables.get(&family.table).await;
            let handle = handle.ok_or_else(|| anyhow::anyhow!("no table {}", family.table))?;
            if i > 0 {
                second = Some(handle.attach_channel(self.channel_of(family)).await?);
            }
            tables.push(Table { handle });
        }
        let patterns = self.cfg.interfaces.iter().map(|i| i.name.clone()).collect();
        ctx.labels.accept_on(&name, patterns);

        let (received, mut hellos) = mpsc::channel(64);
        let (events, mut session_events) = mpsc::channel(256);
        let started = Instant::now();
        let mut state = State {
            engine: Engine::new(
                &name,
                ctx.labels.clone(),
                ctx.restart.is_recovering(),
                started,
            ),
            cfg: self.cfg.clone(),
            paths: ctx.labels.paths.clone(),
            routes_since: None,
            router_id: ctx.router_id,
            links: HashMap::new(),
            remotes: [None, None],
            targets: BTreeSet::new(),
            adjacencies: BTreeMap::new(),
            connections: BTreeMap::new(),
            listeners: [None, None],
            transport: [None, None],
            blocked: BTreeMap::new(),
            received,
            events,
            tasks: JoinSet::new(),
            next_session: 0,
        };
        let families = state.families();
        let mut restart_hold = ctx.restart_hold.take();
        let mut targets = ctx.labels.paths.targets();
        targets.mark_changed();
        let mut interface_events = ctx.kernel.subscribe_interface_events();
        let mut tick = interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut look = true;
        let mut ticks = 0_u32;
        info!(protocol = %name, router_id = %ctx.router_id, "LDP started");

        loop {
            for v6 in [false, true] {
                let i = family_index(v6);
                if families[i] && state.listeners[i].is_none() && ticks.is_multiple_of(10) {
                    match listen(v6) {
                        Ok(listener) => state.listeners[i] = Some(listener),
                        Err(error) => {
                            warn!(protocol = %name, %error, "cannot listen for LDP sessions, trying again");
                        }
                    }
                }
            }
            if look {
                look = false;
                match ctx.kernel.list_interfaces().await {
                    Ok(interfaces) => state.update_links(&interfaces),
                    Err(error) => {
                        warn!(protocol = %name, %error, "cannot list interfaces, trying again");
                    }
                }
            }
            let now = Instant::now();
            state.engine.tick(now);
            state.send_hellos(now).await;
            state.send_targeted(now).await;
            state.update_connections(now);
            if restart_hold.is_some()
                && state.has_recovered(&ctx.restart.waiting_for(), now.duration_since(started), now)
            {
                restart_hold = None;
            }
            state.flush(&tables).await;

            let interface_event = async {
                match interface_events.as_mut() {
                    Some(events) => events.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = ctx.cancel.cancelled() => break,
                _ = tick.tick() => {
                    ticks = ticks.wrapping_add(1);
                    // Addresses may still have been checked for duplicates, or events were missed.
                    look = ticks.is_multiple_of(5);
                    while state.tasks.try_join_next().is_some() {}
                }
                event = interface_event => match event {
                    Some(()) => look = true,
                    None => interface_events = None,
                },
                Some((key, from, data)) = hellos.recv() => {
                    state.receive_hello(key, from, &data, Instant::now());
                    let up: Vec<Ipv4Addr> = state
                        .connections
                        .iter()
                        .filter(|(_, c)| matches!(c, Connection::Up { .. }))
                        .map(|(id, _)| *id)
                        .collect();
                    for id in up {
                        state.tell_engine(id);
                    }
                }
                Some(event) = session_events.recv() => state.handle(event),
                () = ctx.restart.recovered(), if state.engine.is_recovering() => {
                    state.engine.end_recovery();
                }
                Ok(()) = targets.changed() => {
                    let all = targets.borrow_and_update().values().flatten().copied().collect();
                    state.set_targets(all, Instant::now());
                }
                (stream, from) = accept(state.listeners[0].as_ref()) => state.accept(stream, from),
                (stream, from) = accept(state.listeners[1].as_ref()) => state.accept(stream, from),
                event = ctx.channel.recv_event() => {
                    let Some(event) = event else { break };
                    state.engine_route(event);
                }
                event = next_route(second.as_mut()) => {
                    let Some(event) = event else { break };
                    state.engine_route(event);
                }
                cmd = cmd_rx.recv() => match cmd {
                    Some(ProtoCmd::GetStatus(reply)) => {
                        let up = |c: &&Connection| matches!(c, Connection::Up { .. });
                        let sessions = state.connections.values().filter(up).count();
                        let ids: BTreeSet<_> = state.adjacencies.keys().map(|(id, _)| id).collect();
                        let _ = reply.send(ProtoStatus {
                            name: name.clone(),
                            class: ProtoClass::Ldp,
                            table: self.cfg.families[0].table.clone(),
                            state: ProtoState::Up,
                            info: format!(
                                "{sessions}/{} neighbors up, {} routes with labels",
                                ids.len(),
                                state.engine.len()
                            ),
                            since,
                        });
                    }
                    Some(ProtoCmd::Reload(reply)) => {
                        let _ = reply.send(Ok(()));
                    }
                    Some(ProtoCmd::Shutdown) | None => break,
                },
            }
        }

        if ctx.restart.is_leaving() {
            // The neighbors keep the labels if nobody says goodbye.
            state.tasks.shutdown().await;
            let _ = ctx.channel.detach().await;
            return Ok(());
        }
        state.engine.clear();
        state.flush(&tables).await;
        ctx.labels.paths.set_relays(Relays::new());
        // Without anyone to send to them, the sessions say goodbye.
        state.connections.clear();
        drop(session_events);
        let ended = async { while state.tasks.join_next().await.is_some() {} };
        let _ = timeout(Duration::from_secs(1), ended).await;
        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

impl State {
    fn engine_route(&mut self, event: RouteEvent) {
        if let RouteEvent::RouteChanged { prefix, new, .. } = event {
            let dest = new.map(|route| route.attrs.dest.clone());
            self.engine.set_route(prefix, dest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::IpNet;
    use iris_filter::AcceptAllFilter;

    #[test]
    fn addresses_for_neighbors() {
        let family = |family| FamilyConfig {
            family,
            table: String::new(),
            filter: Arc::new(AcceptAllFilter),
            transport: None,
        };
        let cfg = LdpConfig {
            name: "l".into(),
            families: vec![family(AddrFamily::Ipv4), family(AddrFamily::Ipv6)],
            interfaces: vec![InterfaceConfig {
                name: "eth*".into(),
                hello_interval: 5,
                hold_time: 15,
            }],
            keep_alive: 180,
            prefer_ipv4: false,
            targeted: false,
            passwords: BTreeMap::new(),
        };
        let with_host = |text: &str| match text.parse().unwrap() {
            IpNet::V4(net) => NetAddr::V4(net),
            IpNet::V6(net) => NetAddr::V6(net),
        };
        let link = |name: &str, addrs: &[&str]| InterfaceInfo {
            name: name.into(),
            up: true,
            loopback: name == "lo",
            addrs: addrs.iter().map(|a| with_host(a)).collect(),
            ..Default::default()
        };
        let mut all = vec![
            link("eth1", &["10.0.1.9/24", "fe80::1/64", "2001:db8:1::9/64"]),
            link("lo", &["127.0.0.1/8", "::1/128"]),
            link("wg0", &["10.0.0.1/24"]),
        ];
        let id = Ipv4Addr::new(10, 0, 0, 7);
        let transport = |all: &[InterfaceInfo]| {
            [false, true].map(|v6| choose_transport(&cfg, id, all, v6).unwrap().to_string())
        };
        assert_eq!(transport(&all), ["10.0.1.9", "2001:db8:1::9"]);
        all[1].addrs.push("2001:db8::7/128".parse().unwrap());
        all[2].own_addrs.push(id.into());
        assert_eq!(transport(&all), ["10.0.0.7", "2001:db8::7"]);

        let (addresses, networks) = own_networks(&all, &cfg, [true, false]);
        let text = |all: Vec<String>| all.join(" ");
        let addresses = addresses.iter().map(IpAddr::to_string).collect();
        assert_eq!(text(addresses), "10.0.0.1 10.0.0.7 10.0.1.9");
        let networks = networks.iter().map(NetAddr::to_string).collect();
        assert_eq!(text(networks), "10.0.0.0/24 10.0.0.7/32 10.0.1.0/24");
    }
}
