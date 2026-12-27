//! Which labels this router gives to its routes, and which ones its neighbors want to see.
//!
//! Labels are announced to all neighbors without being asked for (downstream unsolicited), for
//! every route whether or not the next hop has sent one (independent control), and those of other
//! neighbors than the next hop are kept in case it changes (liberal retention).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use iris_core::{IMPLICIT_NULL, LabelTable, Relays};
use iris_rib::Tunnel;
use iris_types::{AddrFamily, NetAddr, Nexthop, RouteDest};
use tracing::debug;

use crate::packet::{Body, Fec, LabelKind, Message, Session, Status, status};

const LABEL_REQUEST: u16 = 0x0401;

/// The longest time to keep what a neighbor said before its session ended (RFC 3478)
pub const MAX_KEEP: Duration = Duration::from_secs(120);
/// How long to wait for more labels before they count as complete (RFC 5919, 4.1), and the same
/// for a neighbor that does not say when they are
const MAX_QUIET: Duration = Duration::from_secs(60);
const QUIET: Duration = Duration::from_secs(5);

#[derive(Debug, PartialEq)]
pub enum Output {
    Send {
        peer: Ipv4Addr,
        bodies: Vec<Body>,
    },
    /// The labels that lead to a prefix, or none anymore
    Tunnel {
        prefix: NetAddr,
        tunnel: Tunnel,
    },
}

/// Which address families to talk to a neighbor about: IPv4 and IPv6
pub type Families = [bool; 2];

pub fn family_index(v6: bool) -> usize {
    usize::from(v6)
}

/// The address, if the prefix is only one
fn host(prefix: &NetAddr) -> Option<IpAddr> {
    match prefix {
        NetAddr::V4(net) if net.prefix_len() == 32 => Some(net.addr().into()),
        NetAddr::V6(net) if net.prefix_len() == 128 => Some(net.addr().into()),
        _ => None,
    }
}

fn is_v6(prefix: &NetAddr) -> bool {
    prefix.family() == AddrFamily::Ipv6
}

/// What is known about a neighbor, from Hellos as well as its session
#[derive(Default)]
struct Peer {
    families: Families,
    /// Where its Hellos come from, which for IPv6 are addresses that it does not announce
    links: HashSet<(String, IpAddr)>,
    addresses: HashSet<IpAddr>,
    labels: HashMap<NetAddr, u32>,
    session: Option<Session>,
    /// It has sent all of its labels.
    complete: Families,
    last_label: Option<Instant>,
    /// From the session before, and not confirmed yet
    old_labels: HashSet<NetAddr>,
    old_addresses: HashSet<IpAddr>,
    /// When to forget them
    forget: Option<Instant>,
}

#[derive(Default)]
struct Binding {
    label: u32,
    tunnel: Tunnel,
}

pub struct Engine {
    name: String,
    table: LabelTable,
    /// Of this router, for neighbors that recognize next hops by them
    addresses: BTreeSet<IpAddr>,
    connected: BTreeSet<NetAddr>,
    routes: BTreeMap<NetAddr, RouteDest>,
    bindings: BTreeMap<NetAddr, Binding>,
    peers: BTreeMap<Ipv4Addr, Peer>,
    /// Labels that were withdrawn, and the neighbors that have not confirmed it
    withdrawn: BTreeMap<u32, (NetAddr, BTreeSet<Ipv4Addr>)>,
    outputs: Vec<Output>,
    /// Another process had labels before this one, and they still have to lead the same way.
    recovering: bool,
    /// Prefixes whose old label leads to a neighbor that has not sent its label again
    unconfirmed: BTreeSet<NetAddr>,
    relays_changed: bool,
    now: Instant,
}

impl Engine {
    pub fn new(name: &str, table: LabelTable, recovering: bool, now: Instant) -> Self {
        Self {
            name: name.into(),
            table,
            addresses: BTreeSet::new(),
            connected: BTreeSet::new(),
            routes: BTreeMap::new(),
            bindings: BTreeMap::new(),
            peers: BTreeMap::new(),
            withdrawn: BTreeMap::new(),
            outputs: Vec::new(),
            recovering,
            unconfirmed: BTreeSet::new(),
            relays_changed: false,
            now,
        }
    }

    pub fn take_outputs(&mut self) -> Vec<Output> {
        std::mem::take(&mut self.outputs)
    }

    /// Lets time pass.
    pub fn tick(&mut self, now: Instant) {
        self.now = now;
        let late = |p: &Peer| p.forget.is_some_and(|at| at <= now);
        let late = self.peers.iter().filter(|(_, p)| late(p));
        for id in late.map(|(id, _)| *id).collect::<Vec<_>>() {
            self.forget_old(id);
        }
    }

    /// From now on, labels lead nowhere without the neighbors' labels.
    pub fn end_recovery(&mut self) {
        if std::mem::take(&mut self.recovering) {
            self.refresh_all();
            self.unconfirmed.clear();
            let wants = |p: &Peer| p.session.is_some_and(|s| s.end_of_labels);
            let peers = self.peers.iter().filter(|(_, p)| wants(p));
            let peers: Vec<_> = peers.map(|(id, p)| (*id, p.families)).collect();
            for (id, families) in peers {
                let done = [false, true].map(|v6| Body::EndOfLabels { v6 }).into_iter();
                let done = done.zip(families).filter(|(_, wanted)| *wanted);
                self.send(id, done.map(|(body, _)| body).collect());
            }
        }
    }

    pub fn is_recovering(&self) -> bool {
        self.recovering
    }

    /// Whether all labels from before the restart are confirmed.
    pub fn is_confirmed(&self) -> bool {
        self.unconfirmed.is_empty()
    }

    /// Whether a neighbor with a session has sent all of its labels.
    pub fn is_complete(&self, id: Ipv4Addr) -> bool {
        let Some(peer) = self.peers.get(&id) else {
            return false;
        };
        // While a neighbor restarts, its old labels are still good.
        let is_kept = peer.forget.is_some_and(|at| at > self.now);
        let Some(session) = peer.session.filter(|_| !is_kept) else {
            return is_kept;
        };
        let limit = if session.end_of_labels {
            MAX_QUIET
        } else {
            QUIET
        };
        let is_quiet = |at: Instant| self.now.duration_since(at) >= limit;
        peer.last_label.is_some_and(is_quiet) || {
            let mut both = peer.families.iter().zip(peer.complete);
            both.all(|(wanted, complete)| complete || !wanted)
        }
    }

    /// The labels that take packets over a neighbor to another router (RFC 7490), if they have
    /// changed
    pub fn take_relays(&mut self) -> Option<Relays> {
        if !std::mem::take(&mut self.relays_changed) {
            return None;
        }
        let mut relays = Relays::new();
        for peer in self.peers.values() {
            let hosts = peer.labels.iter();
            let hosts = hosts.filter_map(|(p, l)| Some((host(p)?, *l)));
            for (host, label) in hosts {
                for (_, gateway) in &peer.links {
                    if gateway.is_ipv6() == host.is_ipv6() {
                        relays.insert((*gateway, host), label);
                    }
                }
            }
        }
        Some(relays)
    }

    /// A new session with a neighbor. Before it, nothing is sent to it.
    pub fn peer_up(&mut self, id: Ipv4Addr, session: Session) {
        let peer = self.peers.entry(id).or_default();
        peer.families = [false; 2];
        peer.complete = [false; 2];
        peer.last_label = Some(self.now);
        peer.session = Some(session);
        let keep = session.restart.map_or(0, |r| r.recovery);
        let keep = Duration::from_millis(keep.into()).min(MAX_KEEP);
        if peer.forget.is_some() {
            peer.forget = Some(self.now + keep);
        }
        if keep.is_zero() {
            self.forget_old(id);
        }
    }

    /// Whether this neighbor had a session with this process before.
    pub fn knows(&self, id: Ipv4Addr) -> bool {
        self.peers.contains_key(&id)
    }

    /// Forgets what a neighbor has not said again.
    fn forget_old(&mut self, id: Ipv4Addr) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        peer.forget = None;
        for prefix in std::mem::take(&mut peer.old_labels) {
            peer.labels.remove(&prefix);
        }
        for address in std::mem::take(&mut peer.old_addresses) {
            peer.addresses.remove(&address);
        }
        if peer.session.is_none() {
            self.peers.remove(&id);
        }
        self.refresh_all();
    }

    /// The number of routes with labels
    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    fn send(&mut self, peer: Ipv4Addr, bodies: Vec<Body>) {
        if !bodies.is_empty() {
            self.outputs.push(Output::Send { peer, bodies });
        }
    }

    /// Sends messages about `prefix` to all neighbors that may hear of it.
    fn send_all(&mut self, prefix: NetAddr, bodies: &[Body]) {
        let family = family_index(is_v6(&prefix));
        let peers = self.peers.iter().filter(|(_, p)| p.families[family]);
        for id in peers.map(|(id, _)| *id).collect::<Vec<_>>() {
            self.send(id, bodies.to_vec());
        }
    }

    fn mapping(prefix: NetAddr, label: u32, request: Option<u32>) -> Body {
        Body::Label {
            kind: LabelKind::Mapping,
            fecs: vec![Fec::Prefix(prefix)],
            label: Some(label),
            request,
        }
    }

    /// Sets the addresses and networks of this router's own interfaces.
    pub fn set_local(&mut self, addresses: BTreeSet<IpAddr>, connected: BTreeSet<NetAddr>) {
        let changes = [
            (true, &self.addresses - &addresses),
            (false, &addresses - &self.addresses),
        ];
        for (withdraw, addresses) in changes {
            for v6 in [false, true] {
                let own = addresses.iter().copied().filter(|a| a.is_ipv6() == v6);
                let addresses: Vec<IpAddr> = own.collect();
                if addresses.is_empty() {
                    continue;
                }
                let families = |p: &Peer| p.families[family_index(v6)];
                let peers = self.peers.iter().filter(|(_, p)| families(p));
                for id in peers.map(|(id, _)| *id).collect::<Vec<_>>() {
                    let addresses = addresses.clone();
                    self.send(
                        id,
                        vec![Body::Address {
                            withdraw,
                            addresses,
                        }],
                    );
                }
            }
        }
        self.addresses = addresses;
        let old = std::mem::replace(&mut self.connected, connected);
        let changed: Vec<NetAddr> = old.symmetric_difference(&self.connected).copied().collect();
        for prefix in changed {
            self.refresh(prefix);
        }
    }

    pub fn set_route(&mut self, prefix: NetAddr, dest: Option<RouteDest>) {
        match dest {
            Some(dest) => self.routes.insert(prefix, dest),
            None => self.routes.remove(&prefix),
        };
        self.refresh(prefix);
    }

    /// A session with a neighbor has begun, or what its Hellos say has changed.
    pub fn set_peer(&mut self, id: Ipv4Addr, families: Families, links: HashSet<(String, IpAddr)>) {
        let peer = self.peers.entry(id).or_default();
        let old = std::mem::replace(&mut peer.families, families);
        let moved = peer.links != links;
        peer.links = links;
        // More labels follow when the routes are back after a restart.
        let peer_is_told = peer.session.is_some_and(|s| s.end_of_labels) && !self.recovering;
        let mut bodies = Vec::new();
        for v6 in [false, true] {
            let i = family_index(v6);
            if old[i] || !families[i] {
                continue;
            }
            let own = self.addresses.iter().copied().filter(|a| a.is_ipv6() == v6);
            let addresses: Vec<IpAddr> = own.collect();
            // One that is too long for a message is not a router.
            for addresses in addresses.chunks(200) {
                bodies.push(Body::Address {
                    withdraw: false,
                    addresses: addresses.to_vec(),
                });
            }
            let own = self.bindings.iter().filter(|(p, _)| is_v6(p) == v6);
            bodies.extend(own.map(|(p, b)| Self::mapping(*p, b.label, None)));
            if peer_is_told {
                bodies.push(Body::EndOfLabels { v6 });
            }
        }
        self.send(id, bodies);
        if moved {
            self.refresh_all();
        }
    }

    /// The session is over. If the neighbor said that it can restart, its labels stay for a while.
    pub fn peer_down(&mut self, id: Ipv4Addr, may_return: bool) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let keep = peer.session.take().and_then(|s| s.restart);
        let keep = keep.filter(|_| may_return).map_or(0, |r| r.reconnect);
        let keep = Duration::from_millis(keep.into()).min(MAX_KEEP);
        peer.families = [false; 2];
        peer.old_labels = peer.labels.keys().copied().collect();
        peer.old_addresses.clone_from(&peer.addresses);
        peer.forget = Some(self.now + keep);
        let labels: Vec<u32> = self.withdrawn.keys().copied().collect();
        for label in labels {
            self.confirmed(id, label);
        }
        if keep.is_zero() {
            self.forget_old(id);
        }
    }

    pub fn receive(&mut self, id: Ipv4Addr, message: Message) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        match message.body {
            Body::Address {
                withdraw,
                addresses,
            } => {
                for address in addresses {
                    peer.old_addresses.remove(&address);
                    if withdraw {
                        peer.addresses.remove(&address);
                    } else {
                        peer.addresses.insert(address);
                    }
                }
                self.refresh_all();
            }
            Body::Label {
                kind,
                fecs,
                label,
                request: _,
            } => self.receive_label(id, message.id, kind, fecs, label),
            Body::EndOfLabels { v6 } => {
                peer.complete[family_index(v6)] = true;
                if peer.complete == [true; 2] || peer.old_labels.iter().all(|p| is_v6(p) == v6) {
                    self.forget_old(id);
                }
            }
            Body::Capabilities { end_of_labels } => {
                if let (Some(on), Some(session)) = (end_of_labels, &mut peer.session) {
                    session.end_of_labels = on;
                }
            }
            Body::Notification(status) => {
                debug!(protocol = %self.name, peer = %id, %status, "LDP notification");
            }
            Body::Invalid(status) => {
                debug!(protocol = %self.name, peer = %id, %status, "cannot use LDP message");
                self.send(id, vec![Body::Notification(status)]);
            }
            _ => {}
        }
    }

    fn receive_label(
        &mut self,
        id: Ipv4Addr,
        message: u32,
        kind: LabelKind,
        fecs: Vec<Fec>,
        label: Option<u32>,
    ) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let mut bodies = Vec::new();
        let mut changed = Vec::new();
        match (kind, label) {
            (LabelKind::Mapping, Some(label)) => {
                peer.last_label = Some(self.now);
                for fec in fecs {
                    let Fec::Prefix(prefix) = fec else { continue };
                    peer.old_labels.remove(&prefix);
                    if let Some(old) = peer.labels.insert(prefix, label)
                        && old != label
                    {
                        bodies.push(Body::Label {
                            kind: LabelKind::Release,
                            fecs: vec![fec],
                            label: Some(old),
                            request: None,
                        });
                    }
                    changed.push(prefix);
                }
            }
            (LabelKind::Withdraw, label) => {
                let concerned = |p: &NetAddr, l: &u32| {
                    fecs.iter().any(|f| f.includes(p)) && label.is_none_or(|label| label == *l)
                };
                peer.labels.retain(|prefix, label| {
                    let gone = concerned(prefix, label);
                    if gone {
                        changed.push(*prefix);
                    }
                    !gone
                });
                bodies.push(Body::Label {
                    kind: LabelKind::Release,
                    fecs,
                    label,
                    request: None,
                });
            }
            (LabelKind::Release, label) => {
                let known = |l: &u32, p: &NetAddr| match label {
                    Some(label) => *l == label,
                    None => fecs.iter().any(|f| f.includes(p)),
                };
                let withdrawn = self.withdrawn.iter().filter(|(l, (p, _))| known(l, p));
                let labels: Vec<u32> = withdrawn.map(|(l, _)| *l).collect();
                for label in labels {
                    self.confirmed(id, label);
                }
            }
            (LabelKind::Request, _) => {
                let told = peer.session.is_some_and(|s| s.end_of_labels);
                for fec in fecs {
                    if let Fec::Family { v6 } = fec
                        && peer.families[family_index(v6)]
                    {
                        let own = self.bindings.iter().filter(|(p, _)| is_v6(p) == v6);
                        bodies.extend(own.map(|(p, b)| Self::mapping(*p, b.label, Some(message))));
                        if told {
                            bodies.push(Body::EndOfLabels { v6 });
                        }
                        continue;
                    }
                    let binding = match fec {
                        Fec::Prefix(p) if peer.families[family_index(is_v6(&p))] => {
                            self.bindings.get(&p).map(|b| (p, b.label))
                        }
                        _ => None,
                    };
                    bodies.push(match binding {
                        Some((prefix, label)) => Self::mapping(prefix, label, Some(message)),
                        None => Body::Notification(Status {
                            code: status::NO_ROUTE,
                            fatal: false,
                            message,
                            kind: LABEL_REQUEST,
                        }),
                    });
                }
            }
            // It is answered before it can be aborted.
            (LabelKind::Abort | LabelKind::Mapping, _) => {}
        }
        self.send(id, bodies);
        for prefix in changed {
            if host(&prefix).is_some() {
                self.relays_changed = true;
            }
            self.refresh(prefix);
        }
    }

    /// `id` does not use `label` anymore, so when nobody does, it is free for something else.
    fn confirmed(&mut self, id: Ipv4Addr, label: u32) {
        if let Some((_, peers)) = self.withdrawn.get_mut(&label) {
            peers.remove(&id);
            if peers.is_empty() {
                self.withdrawn.remove(&label);
                self.table.release(&self.name, label);
            }
        }
    }

    fn refresh_all(&mut self) {
        self.relays_changed = true;
        for prefix in self.routes.keys().copied().collect::<Vec<_>>() {
            self.refresh(prefix);
        }
    }

    /// The neighbor that a gateway belongs to
    fn peer_at(&self, hop: &Nexthop) -> Option<&Peer> {
        let gateway = hop.gateway?;
        let link = (hop.interface.clone().unwrap_or_default(), gateway);
        let owner = |p: &&Peer| p.links.contains(&link) || p.addresses.contains(&gateway);
        self.peers.values().find(owner)
    }

    /// The labels for packets to `prefix` on their way to `hop`.
    fn labels_of(&self, prefix: NetAddr, hop: &Nexthop) -> Option<Vec<u32>> {
        let neighbor = self.peer_at(hop)?;
        let [relay] = hop.labels[..] else {
            let label = neighbor
                .labels
                .get(&prefix)
                .filter(|_| hop.labels.is_empty());
            return Some(vec![*label?]);
        };
        // The label may lead to another router, on a backup path (RFC 7490). That one takes the
        // label off and looks at the next.
        let mut labels = neighbor.labels.iter();
        let host = labels.find_map(|(p, l)| host(p).filter(|_| *l == relay))?;
        let mut peers = self.peers.values();
        let peer = peers.find(|p| p.addresses.contains(&host))?;
        Some(vec![relay, *peer.labels.get(&prefix)?])
    }

    /// Brings the label for `prefix` and where it leads in line with all that is known.
    fn refresh(&mut self, prefix: NetAddr) {
        let route = self
            .routes
            .get(&prefix)
            .filter(|_| !self.connected.contains(&prefix));
        let hops: Vec<Nexthop> = match route {
            Some(RouteDest::Unicast(hops)) => hops
                .iter()
                .filter(|h| h.gateway.is_some())
                .cloned()
                .collect(),
            _ => Vec::new(),
        };
        let mut binding = None;
        if self.connected.contains(&prefix) || route.is_some() {
            binding = Some(Binding {
                label: IMPLICIT_NULL,
                tunnel: Vec::new(),
            });
        }
        // Without a free label, neighbors send packets without one, which also works.
        if !hops.is_empty()
            && let Some(label) = self.table.assign(&self.name, &prefix.to_string())
        {
            self.withdrawn.remove(&label);
            let mut tunnel = Vec::new();
            let mut is_known = true;
            let labeled = hops.into_iter().map(|hop| {
                let mut out = hop.clone();
                let labels = self.labels_of(prefix, &hop);
                is_known &= labels.is_some() || !hop.labels.is_empty();
                if let Some(mut labels) = labels {
                    labels.retain(|l| *l != IMPLICIT_NULL);
                    if labels != hop.labels || labels.is_empty() {
                        out.labels.clone_from(&labels);
                        tunnel.push((hop, labels));
                    }
                }
                out
            });
            let labeled: Vec<Nexthop> = labeled.collect();
            let purpose = prefix.to_string();
            // Until the neighbors have sent their labels again, those from before the restart are
            // the best.
            if self.recovering && !is_known && self.table.is_adopted(label) {
                self.unconfirmed.insert(prefix);
            } else {
                self.unconfirmed.remove(&prefix);
                self.table.set(&self.name, label, &purpose, Some(labeled));
            }
            binding = Some(Binding { label, tunnel });
        }

        let old = self.bindings.remove(&prefix);
        let (old_label, old_tunnel) = old.map_or((None, Vec::new()), |b| (Some(b.label), b.tunnel));
        let label = binding.as_ref().map(|b| b.label);
        let tunnel = binding.as_ref().map_or_else(Vec::new, |b| b.tunnel.clone());
        if let Some(binding) = binding {
            self.bindings.insert(prefix, binding);
        }
        if tunnel != old_tunnel {
            self.outputs.push(Output::Tunnel { prefix, tunnel });
        }
        if label == old_label {
            return;
        }
        let mut bodies = Vec::new();
        if let Some(old) = old_label {
            bodies.push(Body::Label {
                kind: LabelKind::Withdraw,
                fecs: vec![Fec::Prefix(prefix)],
                label: Some(old),
                request: None,
            });
            if old != IMPLICIT_NULL {
                let family = family_index(is_v6(&prefix));
                let told = self.peers.iter().filter(|(_, p)| p.families[family]);
                let told: BTreeSet<Ipv4Addr> = told.map(|(id, _)| *id).collect();
                if told.is_empty() {
                    self.table.release(&self.name, old);
                } else {
                    self.table.set(&self.name, old, "withdrawn", None);
                    self.withdrawn.insert(old, (prefix, told));
                }
            }
        }
        bodies.extend(label.map(|label| Self::mapping(prefix, label, None)));
        self.send_all(prefix, &bodies);
    }

    /// Takes the labels off all routes.
    pub fn clear(&mut self) {
        for (prefix, binding) in std::mem::take(&mut self.bindings) {
            if !binding.tunnel.is_empty() {
                let tunnel = Vec::new();
                self.outputs.push(Output::Tunnel { prefix, tunnel });
            }
        }
        if !self.withdrawn.is_empty() {
            debug!(protocol = %self.name, labels = self.withdrawn.len(), "neighbors have not released all labels");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Restart;

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const C: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);

    /// Routers in a row: A 10.1.0.1 - 10.1.0.2 B 10.2.0.2 - 10.2.0.3 C
    struct Net {
        routers: BTreeMap<Ipv4Addr, Engine>,
        tunnels: BTreeMap<(Ipv4Addr, NetAddr), Tunnel>,
        links: Vec<(Ipv4Addr, Ipv4Addr)>,
    }

    fn session(recovery: u32) -> Session {
        Session {
            keep_alive: 30,
            max_pdu: 4096,
            receiver: A,
            restart: Some(Restart {
                reconnect: 60_000,
                recovery,
            }),
            end_of_labels: true,
        }
    }

    fn hop(gateway: &str) -> Nexthop {
        Nexthop::via(gateway.parse().unwrap())
    }

    impl Net {
        fn new() -> Self {
            let router = |own: [&str; 2]| {
                let mut e = Engine::new("ldp", LabelTable::default(), false, Instant::now());
                let nets = own.map(|n| n.parse::<ipnet::IpNet>().unwrap());
                e.set_local(
                    nets.iter().map(|n| n.addr()).collect(),
                    nets.iter().map(|n| NetAddr::from(*n)).collect(),
                );
                e
            };
            let mut net = Self {
                routers: BTreeMap::from([
                    (A, router(["192.0.2.1/32", "10.1.0.1/24"])),
                    (B, router(["10.1.0.2/24", "10.2.0.2/24"])),
                    (C, router(["192.0.2.3/32", "10.2.0.3/24"])),
                ]),
                tunnels: BTreeMap::new(),
                links: Vec::new(),
            };
            net.route(A, "192.0.2.3/32", Some("10.1.0.2"));
            net.route(B, "192.0.2.3/32", Some("10.2.0.3"));
            net.route(B, "192.0.2.1/32", Some("10.1.0.1"));
            net.route(C, "192.0.2.1/32", Some("10.2.0.2"));
            net
        }

        fn route(&mut self, router: Ipv4Addr, prefix: &str, via: Option<&str>) {
            let dest = via.map(|gateway| RouteDest::Unicast(vec![hop(gateway)].into()));
            let engine = self.routers.get_mut(&router).unwrap();
            engine.set_route(prefix.parse().unwrap(), dest);
            self.run();
        }

        fn connect(&mut self, a: Ipv4Addr, b: Ipv4Addr) {
            for (own, peer) in [(a, b), (b, a)] {
                let engine = self.routers.get_mut(&own).unwrap();
                engine.peer_up(peer, session(120_000));
                engine.set_peer(peer, [true, false], HashSet::new());
                self.links.push((own, peer));
            }
            self.run();
        }

        fn disconnect(&mut self, a: Ipv4Addr, b: Ipv4Addr) {
            for (own, peer) in [(a, b), (b, a)] {
                self.links.retain(|l| *l != (own, peer));
                self.routers.get_mut(&own).unwrap().peer_down(peer, false);
            }
            self.run();
        }

        /// Delivers messages until there are no more.
        fn run(&mut self) {
            loop {
                let outputs: Vec<_> = self
                    .routers
                    .iter_mut()
                    .flat_map(|(id, e)| e.take_outputs().into_iter().map(|o| (*id, o)))
                    .collect();
                if outputs.is_empty() {
                    return;
                }
                for (from, output) in outputs {
                    match output {
                        Output::Send { peer, bodies } => {
                            assert!(self.links.contains(&(from, peer)));
                            let to = self.routers.get_mut(&peer).unwrap();
                            for body in bodies {
                                to.receive(from, Message { id: 1, body });
                            }
                        }
                        Output::Tunnel { prefix, tunnel } => {
                            self.tunnels.insert((from, prefix), tunnel);
                        }
                    }
                }
            }
        }

        fn entry(&self, router: Ipv4Addr, prefix: &str) -> Option<(u32, Vec<Nexthop>)> {
            let entries = self.routers[&router].table.list();
            let entry = entries.into_iter().find(|e| e.purpose == prefix)?;
            Some((entry.label, entry.hops?))
        }

        fn tunnel(&self, router: Ipv4Addr, prefix: &str) -> Vec<Vec<u32>> {
            let tunnel = self.tunnels.get(&(router, prefix.parse().unwrap()));
            tunnel
                .into_iter()
                .flatten()
                .map(|(_, labels)| labels.clone())
                .collect()
        }
    }

    #[test]
    fn labels_lead_along_the_routes() {
        const FAR: &str = "192.0.2.3/32";
        let mut net = Net::new();
        net.connect(A, B);
        net.connect(B, C);
        // C is the end, so B removes the label (penultimate hop popping).
        let (label, hops) = net.entry(B, FAR).unwrap();
        assert_eq!(hops, [hop("10.2.0.3")]);
        assert_eq!(net.tunnel(A, FAR), [vec![label]]);
        assert_eq!(net.tunnel(B, FAR), [Vec::<u32>::new()]);
        let (label, _) = net.entry(B, "192.0.2.1/32").unwrap();
        assert_eq!(net.tunnel(C, "192.0.2.1/32"), [vec![label]]);

        // Without the route, B withdraws the label, and reuses it once A does not need it.
        net.route(B, FAR, None);
        assert!(net.tunnel(A, FAR).is_empty());
        assert_eq!(net.routers[&B].table.list().len(), 1);
        assert!(net.routers[&B].withdrawn.is_empty());
        net.route(B, FAR, Some("10.2.0.3"));
        assert_eq!(net.tunnel(A, FAR).len(), 1);

        // C learns another way: B now has to pass the packets on with C's label.
        net.disconnect(B, C);
        let engine = net.routers.get_mut(&C).unwrap();
        engine.set_local(
            BTreeSet::from(["10.2.0.3".parse().unwrap()]),
            BTreeSet::new(),
        );
        net.route(C, FAR, Some("10.9.0.9"));
        net.connect(B, C);
        let (at_c, _) = net.entry(C, FAR).unwrap();
        assert_eq!(net.entry(B, FAR).unwrap().1[0].labels, [at_c]);
        assert_eq!(net.tunnel(B, FAR), [vec![at_c]]);

        net.disconnect(A, B);
        assert!(net.tunnel(A, FAR).is_empty());
    }

    #[test]
    fn rfc3478_labels_stay_while_a_neighbor_restarts() {
        const FAR: &str = "192.0.2.3/32";
        let mut net = Net::new();
        net.connect(A, B);
        net.connect(B, C);
        let label = net.entry(B, FAR).unwrap().0;
        assert!(net.routers[&A].is_complete(B));

        // B's process ends. A goes on to use its labels, for as long as B wants.
        net.links.clear();
        for id in [A, C] {
            net.routers.get_mut(&id).unwrap().peer_down(B, true);
        }
        assert!(net.routers[&A].is_complete(B));
        assert_eq!(net.tunnel(A, FAR), [vec![label]]);
        let start = net.routers[&A].now;
        let a = net.routers.get_mut(&A).unwrap();
        a.tick(start + Duration::from_secs(59));
        net.run();
        assert_eq!(net.tunnel(A, FAR), [vec![label]]);

        // The next process learns its routes first and then the labels.
        let table = LabelTable::default();
        let before = net.routers[&B].table.list();
        table.adopt(before.clone());
        let mut b = Engine::new("ldp", table, true, start);
        let nets = ["10.1.0.2/24", "10.2.0.2/24"].map(|n| n.parse::<ipnet::IpNet>().unwrap());
        b.set_local(
            nets.iter().map(|n| n.addr()).collect(),
            nets.iter().map(|n| NetAddr::from(*n)).collect(),
        );
        net.routers.insert(B, b);
        net.route(B, FAR, Some("10.2.0.3"));
        assert!(!net.routers[&B].is_confirmed());
        assert_eq!(net.entry(B, FAR).unwrap().0, label);
        net.connect(B, C);
        assert!(net.routers[&B].is_confirmed());
        net.connect(A, B);
        assert_eq!(net.tunnel(A, FAR), [vec![label]]);
        assert!(!net.routers[&A].peers[&B].old_labels.is_empty());
        net.routers.get_mut(&B).unwrap().end_recovery();
        net.run();
        assert_eq!(net.tunnel(A, FAR), [vec![label]]);
        // B has not mentioned its other route again, and says that this was all.
        let a = &net.routers[&A].peers[&B];
        assert!(a.old_labels.is_empty() && a.labels.len() == 3);

        // A neighbor that does not return
        net.links.clear();
        net.routers.get_mut(&A).unwrap().peer_down(B, true);
        let a = net.routers.get_mut(&A).unwrap();
        a.tick(start + Duration::from_secs(120));
        net.run();
        assert!(net.tunnel(A, FAR).is_empty());
    }

    #[test]
    fn rfc7490_two_labels_over_a_relay() {
        const FAR: &str = "192.0.2.9/32";
        let prefix: NetAddr = FAR.parse().unwrap();
        let mut e = Engine::new("ldp", LabelTable::default(), false, Instant::now());
        for id in [B, C] {
            e.peer_up(id, session(0));
        }
        let links = HashSet::from([(String::new(), "10.1.0.2".parse().unwrap())]);
        e.set_peer(B, [true, false], links);
        e.set_peer(C, [true, false], HashSet::new());
        let message = |body| Message { id: 1, body };
        let relay = "192.0.2.3/32".parse().unwrap();
        let relay_ip: IpAddr = "192.0.2.3".parse().unwrap();
        e.receive(B, message(Engine::mapping(relay, 70, None)));
        e.receive(C, message(Engine::mapping(prefix, 80, None)));
        let withdraw = false;
        let addresses = vec![relay_ip];
        e.receive(
            C,
            message(Body::Address {
                withdraw,
                addresses,
            }),
        );
        let gateway = "10.1.0.2".parse().unwrap();
        let relays = e.take_relays().unwrap();
        assert_eq!(relays, Relays::from([((gateway, relay_ip), 70)]));
        assert_eq!(e.take_relays(), None);

        let mut via = hop("10.1.0.2");
        via.labels = vec![70];
        e.set_route(prefix, Some(RouteDest::Unicast(vec![via.clone()].into())));
        let tunnel = vec![(via, vec![70, 80])];
        assert_eq!(e.take_outputs().pop().unwrap(), {
            let body = Engine::mapping(prefix, e.table.list()[0].label, None);
            Output::Send {
                peer: C,
                bodies: vec![body],
            }
        });
        assert_eq!(e.bindings[&prefix].tunnel, tunnel);
    }

    #[test]
    fn requests_and_link_local_gateways() {
        let mut e = Engine::new("ldp", LabelTable::default(), false, Instant::now());
        let prefix: NetAddr = "2001:db8::/32".parse().unwrap();
        let gateway: IpAddr = "fe80::2".parse().unwrap();
        let via = Nexthop::via_dev(gateway, "eth0");
        e.set_route(prefix, Some(RouteDest::Unicast(vec![via.clone()].into())));
        e.set_peer(B, [false, true], HashSet::from([("eth0".into(), gateway)]));
        e.take_outputs();
        let request = |fec| Message {
            id: 5,
            body: Body::Label {
                kind: LabelKind::Request,
                fecs: vec![fec],
                label: None,
                request: None,
            },
        };
        e.receive(B, request(Fec::Prefix(prefix)));
        e.receive(B, request(Fec::Prefix("192.0.2.0/24".parse().unwrap())));
        let label = e.table.list()[0].label;
        let answers = [
            vec![Engine::mapping(prefix, label, Some(5))],
            vec![Body::Notification(Status {
                code: status::NO_ROUTE,
                fatal: false,
                message: 5,
                kind: LABEL_REQUEST,
            })],
        ];
        assert_eq!(
            e.take_outputs(),
            answers.map(|bodies| Output::Send { peer: B, bodies })
        );
        // Its Hellos tell whose address the next hop is.
        let body = Engine::mapping(prefix, 77, None);
        e.receive(B, Message { id: 6, body });
        let tunnel = vec![(via, vec![77])];
        assert_eq!(e.take_outputs(), [Output::Tunnel { prefix, tunnel }]);
        e.clear();
        let tunnel = Vec::new();
        assert_eq!(e.take_outputs(), [Output::Tunnel { prefix, tunnel }]);
    }
}
