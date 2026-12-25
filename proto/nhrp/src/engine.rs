//! Who is where on the outside of a tunnel (RFC 2332), without any input or output

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use iris_core::Section;
use tracing::{debug, info, warn};

use crate::packet::{
    AUTHENTICATION, Client, Extension, FORWARD_RECORD, Kind, Message, NAT_ADDRESS, RESPONDER,
    REVERSE_RECORD, code, ends, flag,
};

/// The first time to wait for an answer, which doubles each time
const FIRST_TRY: Duration = Duration::from_secs(1);
const LAST_TRY: Duration = Duration::from_secs(64);
/// How often to ask who has an address
const TRIES: u32 = 4;
/// After nobody has known it
const LATER: Duration = Duration::from_secs(30);
/// Something unused is not refreshed. The kernel asks about once in half a minute if it is used.
const IN_USE: Duration = Duration::from_secs(120);
/// How often to tell somebody about a better way for the same packets
const INDICATE: Duration = Duration::from_secs(10);
/// Nobody can make us remember more than that.
const MAX: usize = 65536;

#[derive(Debug, Clone)]
pub struct Settings {
    pub name: String,
    pub is_v6: bool,
    /// Who serves us, with their addresses inside and outside
    pub servers: Vec<(IpAddr, Ipv4Addr)>,
    /// Those that are always there
    pub peers: Vec<(IpAddr, Ipv4Addr)>,
    pub holding_time: u16,
    pub password: Option<String>,
    /// Nobody else can have our address.
    pub is_unique: bool,
    /// Look for better ways if a server says that there is one.
    pub takes_shortcuts: bool,
    /// Tell others about them.
    pub gives_shortcuts: bool,
}

/// Where packets to an address go
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// They leave the tunnel here, like everything else in this network.
    Here(IpNet),
    /// To this neighbor in the tunnel
    Beyond(IpAddr),
    Nowhere,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    Configured,
    /// Has told us itself
    Registered {
        is_unique: bool,
    },
    /// The answer to a question, or seen in one
    Learned,
}

#[derive(Debug, Clone)]
struct Binding {
    outside: Ipv4Addr,
    /// What it believes to have, which is different behind a NAT
    claimed: Ipv4Addr,
    origin: Origin,
    until: Option<Instant>,
    used: Instant,
}

struct Server {
    inside: IpAddr,
    outside: Ipv4Addr,
    is_up: bool,
    id: u32,
    tries: u32,
    next: Instant,
}

struct Question {
    id: u32,
    tries: u32,
    next: Instant,
}

/// A network that has a better way than through a server
struct Shortcut {
    via: IpAddr,
    until: Instant,
    /// The address that was asked about
    asked: IpAddr,
}

/// What we have told somebody, who has to know if it is no longer right
struct Answer {
    net: IpNet,
    outside: Ipv4Addr,
    until: Instant,
}

struct Purge {
    message: Message,
    to: Ipv4Addr,
    tries: u32,
    next: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Output {
    Send(Ipv4Addr, Vec<u8>),
    /// Where an address is, for the kernel
    Bind(IpAddr, Option<Ipv4Addr>),
}

pub struct Engine {
    cfg: Settings,
    /// Our own address on the inside; nothing works without it.
    address: Option<IpAddr>,
    /// The one on the outside
    outside: Option<Ipv4Addr>,
    mtu: u16,
    bindings: BTreeMap<IpAddr, Binding>,
    servers: Vec<Server>,
    questions: BTreeMap<IpAddr, Question>,
    shortcuts: BTreeMap<IpNet, Shortcut>,
    answers: BTreeMap<(IpAddr, IpAddr), Answer>,
    purges: BTreeMap<u32, Purge>,
    indicated: BTreeMap<(IpAddr, IpAddr), Instant>,
    next_id: u32,
    outputs: Vec<Output>,
    is_changed: bool,
}

fn host(ip: IpAddr) -> IpNet {
    IpNet::from(ip)
}

fn wait(tries: u32) -> Duration {
    (FIRST_TRY * (1 << tries.min(6))).min(LAST_TRY)
}

impl Engine {
    /// The first request gets `id`, which must not have been used before.
    pub fn new(cfg: Settings, id: u32, now: Instant) -> Self {
        let servers = cfg.servers.iter().map(|(inside, outside)| Server {
            inside: *inside,
            outside: *outside,
            is_up: false,
            id: 0,
            tries: 0,
            next: now,
        });
        let known = cfg.servers.iter().chain(&cfg.peers);
        let bindings = known.map(|(inside, outside)| {
            let binding = Binding {
                outside: *outside,
                claimed: *outside,
                origin: Origin::Configured,
                until: None,
                used: now,
            };
            (*inside, binding)
        });
        Self {
            address: None,
            outside: None,
            mtu: 0,
            bindings: bindings.collect(),
            servers: servers.collect(),
            questions: BTreeMap::new(),
            shortcuts: BTreeMap::new(),
            answers: BTreeMap::new(),
            purges: BTreeMap::new(),
            indicated: BTreeMap::new(),
            next_id: id,
            outputs: Vec::new(),
            is_changed: true,
            cfg,
        }
    }

    pub fn set_addresses(
        &mut self,
        inside: Option<IpAddr>,
        outside: Option<Ipv4Addr>,
        mtu: u16,
        now: Instant,
    ) {
        self.mtu = mtu;
        if (self.address, self.outside) == (inside, outside) {
            return;
        }
        (self.address, self.outside) = (inside, outside);
        self.is_changed = true;
        // Servers have to know that at once.
        for server in &mut self.servers {
            (server.is_up, server.tries, server.next) = (false, 0, now);
        }
        for (ip, binding) in &self.bindings {
            self.outputs.push(Output::Bind(*ip, Some(binding.outside)));
        }
    }

    pub fn address(&self) -> Option<IpAddr> {
        self.address
    }

    pub fn take_outputs(&mut self) -> Vec<Output> {
        std::mem::take(&mut self.outputs)
    }

    /// Whether `routes` has changed since the last call
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.is_changed)
    }

    /// Networks with the neighbors that they are behind; neighbors themselves have none.
    pub fn routes(&self) -> BTreeMap<IpNet, Option<IpAddr>> {
        let neighbors = self.bindings.keys().map(|ip| (host(*ip), None));
        let is_up = |s: &&Shortcut| self.bindings.contains_key(&s.via);
        let shortcuts = self.shortcuts.iter().filter(|(_, s)| is_up(s));
        let shortcuts = shortcuts.map(|(net, s)| (*net, Some(s.via)));
        shortcuts.chain(neighbors).collect()
    }

    /// Where we have said that something is here
    pub fn answered(&self) -> BTreeSet<IpAddr> {
        self.answers.keys().map(|(target, _)| *target).collect()
    }

    fn id(&mut self) -> u32 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }

    fn password(&self) -> Option<Extension> {
        let password = self.cfg.password.as_ref()?;
        // The type for a password in the clear, as everybody does it
        let data = [&[0, 0, 0, 1], password.as_bytes()].concat();
        Some(Extension::new(AUTHENTICATION, true, data))
    }

    fn send(&mut self, to: Ipv4Addr, mut message: Message) {
        // It is always for the next one only.
        message.extensions.retain(|e| e.kind != AUTHENTICATION);
        if message.kind != Kind::Error {
            message.extensions.extend(self.password());
        }
        self.outputs.push(Output::Send(to, message.write()));
    }

    /// What we say about ourselves
    fn own_client(&self) -> Option<Client> {
        Some(Client {
            mtu: self.mtu,
            holding_time: self.cfg.holding_time,
            ..Client::new(self.outside?, self.address?)
        })
    }

    fn request(&self, kind: Kind, id: u32, destination: IpAddr) -> Option<Message> {
        let mut message = Message::new(kind, id, self.outside?, self.address?, destination);
        message.extensions = vec![
            Extension::new(RESPONDER, true, Vec::new()),
            Extension::new(FORWARD_RECORD, true, Vec::new()),
            Extension::new(REVERSE_RECORD, true, Vec::new()),
            Extension::new(NAT_ADDRESS, false, Vec::new()),
        ];
        Some(message)
    }

    fn set_binding(&mut self, ip: IpAddr, binding: Binding) {
        if self.bindings.len() >= MAX && !self.bindings.contains_key(&ip) {
            return;
        }
        let outside = binding.outside;
        let old = self.bindings.insert(ip, binding);
        self.is_changed |= old.is_none();
        if old.is_none_or(|old| old.outside != outside) {
            self.outputs.push(Output::Bind(ip, Some(outside)));
            self.purge(|target, _| target == ip);
        }
    }

    fn remove_binding(&mut self, ip: IpAddr) {
        if self.bindings.remove(&ip).is_some() {
            self.is_changed = true;
            self.outputs.push(Output::Bind(ip, None));
            self.purge(|target, _| target == ip);
        }
    }

    /// Tells everybody who has got such an answer from us that it is wrong.
    fn purge(&mut self, is_wrong: impl Fn(IpAddr, &Answer) -> bool) {
        let wrong = self.answers.extract_if(.., |(t, _), a| is_wrong(*t, a));
        let wrong: Vec<_> = wrong.collect();
        for ((_, requester), answer) in wrong {
            let id = self.id();
            let Some(mut message) = self.request(Kind::PurgeRequest, id, requester) else {
                continue;
            };
            message.clients.push(Client {
                prefix_len: answer.net.prefix_len(),
                inside: Some(answer.net.addr()),
                ..Client::default()
            });
            let purge = Purge {
                message,
                to: answer.outside,
                tries: 0,
                next: Instant::now(),
            };
            self.purges.insert(id, purge);
        }
    }

    /// Where an address that we have told about is now
    pub fn set_way(&mut self, target: IpAddr, way: Way) {
        let is_bound = self.bindings.contains_key(&target);
        self.purge(|t, answer| t == target && !is_bound && way != Way::Here(answer.net));
    }

    /// The kernel wants to send something there.
    pub fn wanted(&mut self, ip: IpAddr, now: Instant) {
        if let Some(binding) = self.bindings.get_mut(&ip) {
            binding.used = now;
            self.outputs.push(Output::Bind(ip, Some(binding.outside)));
        } else if Some(ip) != self.address && !ip.is_multicast() {
            self.ask(ip, now);
        }
    }

    fn ask(&mut self, target: IpAddr, now: Instant) {
        if self.questions.contains_key(&target)
            || self.servers.is_empty()
            || self.questions.len() >= MAX
            || target.is_ipv6() != self.cfg.is_v6
        {
            return;
        }
        let id = self.id();
        let question = Question {
            id,
            tries: 0,
            next: now,
        };
        self.questions.insert(target, question);
        self.tick(now);
    }

    fn ask_again(&mut self, target: IpAddr, tries: u32, id: u32) {
        let is_up = self.servers.iter().filter(|s| s.is_up).count();
        // Another one each time
        let server = self.servers.iter().filter(|s| s.is_up || is_up == 0);
        let server = server.cycle().nth(tries as usize).map(|s| s.outside);
        let (Some(server), Some(mut message)) =
            (server, self.request(Kind::ResolutionRequest, id, target))
        else {
            return;
        };
        message.flags = flag::ROUTER | flag::AUTHORITATIVE | flag::SOURCE_STABLE;
        message.clients = vec![Client {
            holding_time: self.cfg.holding_time,
            mtu: self.mtu,
            ..Client::default()
        }];
        self.send(server, message);
    }

    pub fn tick(&mut self, now: Instant) {
        let Some(own) = self.own_client() else {
            return;
        };
        let refresh = Duration::from_secs(u64::from(self.cfg.holding_time).div_ceil(3));
        for i in 0..self.servers.len() {
            if self.servers[i].next > now {
                continue;
            }
            let id = self.id();
            let server = &mut self.servers[i];
            if server.tries > 2 && server.is_up {
                warn!(protocol = %self.cfg.name, server = %server.inside, "NHRP server does not answer");
                server.is_up = false;
            }
            server.next = now + wait(server.tries).min(refresh);
            server.tries += 1;
            // Answers to earlier ones are welcome as well.
            if server.tries == 1 {
                server.id = id;
            }
            let (id, inside, outside) = (server.id, server.inside, server.outside);
            if let Some(mut message) = self.request(Kind::RegistrationRequest, id, inside) {
                let mut client = own.clone();
                client.prefix_len = 255;
                if self.cfg.is_unique {
                    message.flags = flag::IS_UNIQUE;
                }
                message.clients.push(client);
                self.send(outside, message);
            }
        }

        let mut due = Vec::new();
        self.questions.retain(|target, q| {
            if q.next > now {
                return true;
            }
            if q.tries < TRIES {
                due.push((*target, q.tries, q.id));
                q.next = now + wait(q.tries);
                q.tries += 1;
                return true;
            }
            // Some time without questions follows the last one.
            q.tries += 1;
            q.next = now + LATER;
            q.tries == TRIES + 1
        });
        for (target, tries, id) in due {
            self.ask_again(target, tries, id);
        }

        let gone = |b: &Binding| b.until.is_some_and(|until| until <= now);
        let gone = self.bindings.iter().filter(|(_, b)| gone(b));
        let gone: Vec<_> = gone.map(|(ip, _)| *ip).collect();
        for ip in gone {
            self.remove_binding(ip);
        }
        let before = self.shortcuts.len();
        self.shortcuts.retain(|_, s| s.until > now);
        self.is_changed |= self.shortcuts.len() != before;
        self.answers.retain(|_, a| a.until > now);
        self.indicated.retain(|_, until| *until > now);

        // Those in use are asked about again before they are gone.
        let soon = now + refresh.min(Duration::from_secs(60));
        let is_used = |ip: &IpAddr| {
            let binding = self.bindings.get(ip);
            binding.is_some_and(|b| now.saturating_duration_since(b.used) < IN_USE)
        };
        let shortcuts = self.shortcuts.values();
        let shortcuts = shortcuts.filter(|s| s.until <= soon && is_used(&s.via));
        let is_learned = |b: &Binding| b.origin == Origin::Learned;
        let bindings = self.bindings.iter().filter(|(ip, b)| {
            is_learned(b) && b.until.is_some_and(|until| until <= soon) && is_used(ip)
        });
        let again = shortcuts
            .map(|s| s.asked)
            .chain(bindings.map(|(ip, _)| *ip));
        let again: BTreeSet<_> = again.collect();
        for target in again {
            self.ask(target, now);
        }

        let mut due = Vec::new();
        self.purges.retain(|_, p| {
            if p.next <= now {
                due.push((p.to, p.message.clone()));
                p.next = now + wait(p.tries);
                p.tries += 1;
            }
            p.tries <= TRIES
        });
        for (to, message) in due {
            self.send(to, message);
        }
    }

    /// Says that a message cannot be dealt with.
    fn refuse(&mut self, to: Ipv4Addr, message: &Message, error: u16) {
        // Never about errors
        let (Some(outside), Some(own)) = (self.outside, self.address) else {
            return;
        };
        if message.kind == Kind::Error {
            return;
        }
        let sender = if message.kind.is_reply() {
            message.destination
        } else {
            message.source
        };
        debug!(protocol = %self.cfg.name, %to, error, "NHRP message refused");
        let id = u32::from(error) << 16;
        let mut answer = Message::new(Kind::Error, id, outside, own, sender);
        answer.packet = message.write();
        answer.packet.truncate(512);
        self.send(to, answer);
    }

    /// Deals with a message from another router. `way` is where its target is.
    pub fn receive(&mut self, from: Ipv4Addr, message: Message, way: Way, now: Instant) {
        let (Some(own), Some(outside)) = (self.address, self.outside) else {
            return;
        };
        if message.source.is_ipv6() != self.cfg.is_v6 {
            return;
        }
        if message.kind != Kind::Error
            && let Some(wanted) = self.password()
            && message.extension(AUTHENTICATION).map(|e| &e.data) != Some(&wanted.data)
        {
            return self.refuse(from, &message, code::AUTHENTICATION);
        }
        let is_for_us = message.target() == own
            // Somebody who does not know our address registers this way.
            || message.kind == Kind::RegistrationRequest && message.source == message.destination
            // About a packet from somebody behind us
            || message.kind == Kind::Indication && matches!(way, Way::Here(_));
        match message.kind {
            // An error that has come back to who has sent it
            Kind::Error if message.source == own && message.outside == outside => {}
            Kind::ResolutionRequest => self.resolve(from, message, way, now),
            _ if !is_for_us => self.forward(from, message, way),
            Kind::ResolutionReply => self.learn(from, message, now),
            Kind::RegistrationRequest => self.register(from, message, now),
            Kind::RegistrationReply => self.registered(message, now),
            Kind::PurgeRequest => self.forget(from, message, now),
            Kind::PurgeReply => drop(self.purges.remove(&message.id)),
            Kind::Error => self.hear_error(from, &message),
            Kind::Indication => {
                if self.cfg.takes_shortcuts
                    && let Some((_, target)) = ends(&message.packet)
                    && !self.is_shortcut(target)
                    && target != own
                {
                    self.ask(target, now);
                }
            }
        }
    }

    fn is_shortcut(&self, target: IpAddr) -> bool {
        self.shortcuts.keys().any(|net| net.contains(&target))
    }

    fn hear_error(&mut self, from: Ipv4Addr, message: &Message) {
        let error = message.id >> 16;
        warn!(protocol = %self.cfg.name, %from, error, "NHRP error reported");
        // What it was about, as far as it can be read
        if let Some(id) = message.packet.get(24..28).and_then(|b| b.as_array::<4>()) {
            let id = u32::from_be_bytes(*id);
            for question in self.questions.values_mut().filter(|q| q.id == id) {
                question.tries = TRIES;
            }
        }
    }

    fn forward(&mut self, from: Ipv4Addr, mut message: Message, way: Way) {
        let (Some(own), Some(client)) = (self.address, self.own_client()) else {
            return;
        };
        // Neighbors are known without any routes.
        let known = self.bindings.get(&message.target());
        let next = known.or_else(|| match way {
            Way::Beyond(neighbor) => self.bindings.get(&neighbor),
            _ => None,
        });
        let Some(next) = next.map(|b| b.outside) else {
            return self.refuse(from, &message, code::UNREACHABLE);
        };
        if message.hops <= 1 {
            return self.refuse(from, &message, code::TOO_MANY_HOPS);
        }
        let is_reply = message.kind.is_reply();
        let record = if is_reply {
            REVERSE_RECORD
        } else {
            FORWARD_RECORD
        };
        let subject = if is_reply {
            message.clients.first().and_then(|c| c.inside)
        } else {
            Some(message.source)
        };
        let mut is_loop = next == from;
        for e in &mut message.extensions {
            if e.kind == record {
                let mut clients = Client::read_all(&e.data).unwrap_or_default();
                is_loop |= clients.iter().any(|c| c.inside == Some(own));
                clients.push(client.clone());
                e.data = Client::write_all(&clients);
            } else if e.kind == NAT_ADDRESS && e.data.is_empty() {
                // Only we know where it really is.
                let nat = subject.and_then(|ip| Some((ip, self.bindings.get(&ip)?)));
                if let Some((ip, b)) = nat.filter(|(_, b)| b.outside != b.claimed) {
                    e.data = Client::write_all(&[Client::new(b.outside, ip)]);
                }
            }
        }
        if is_loop {
            return self.refuse(from, &message, code::LOOP);
        }
        message.hops -= 1;
        self.send(next, message);
    }

    /// The extensions of the answer to a request
    fn answer_extensions(&self, request: &Message) -> Vec<Extension> {
        let mut all = request.extensions.clone();
        for e in &mut all {
            if e.kind == RESPONDER {
                e.data = Client::write_all(self.own_client().as_slice());
            }
        }
        all
    }

    /// Whether we understand everything that we have to
    fn is_understood(&mut self, from: Ipv4Addr, message: &Message) -> bool {
        let known = [
            RESPONDER,
            FORWARD_RECORD,
            REVERSE_RECORD,
            AUTHENTICATION,
            NAT_ADDRESS,
        ];
        let unknown = |e: &Extension| e.is_compulsory && !known.contains(&e.kind);
        let is_understood = !message.extensions.iter().any(unknown);
        if !is_understood {
            self.refuse(from, message, code::UNKNOWN_EXTENSION);
        }
        is_understood
    }

    fn resolve(&mut self, from: Ipv4Addr, message: Message, way: Way, now: Instant) {
        let (Some(own), target) = (self.address, message.destination) else {
            return;
        };
        let left = |b: &Binding| {
            let left = b.until.map(|until| until.saturating_duration_since(now));
            left.map_or(self.cfg.holding_time, |l| l.as_secs() as u16)
        };
        let is_only_unique = message.flags & flag::UNIQUE != 0;
        let (net, client) = if target == own {
            (host(own), self.own_client())
        } else if let Some(b) = self.bindings.get(&target)
            && b.origin != Origin::Learned
            && target != message.source
        {
            let is_unique = !matches!(b.origin, Origin::Registered { is_unique: false });
            let mut client = Client::new(b.outside, target);
            client.holding_time = left(b);
            if is_only_unique && !is_unique {
                client = Client {
                    code: code::NOT_UNIQUE,
                    ..Client::default()
                };
            }
            (host(target), Some(client))
        } else {
            match way {
                Way::Here(net) => (net, self.own_client()),
                Way::Beyond(neighbor)
                    if self.bindings.contains_key(&neighbor) && neighbor != target =>
                {
                    return self.forward(from, message, way);
                }
                _ => {
                    let client = Client {
                        code: code::NO_BINDING,
                        ..Client::default()
                    };
                    (host(target), Some(client))
                }
            }
        };
        let Some(mut client) = client else {
            return;
        };
        if !self.is_understood(from, &message) {
            return;
        }
        let mut answer = message.clone();
        answer.kind = Kind::ResolutionReply;
        answer.hops = 64;
        answer.flags &= flag::ROUTER | flag::SOURCE_STABLE;
        answer.extensions = self.answer_extensions(&message);
        if client.code == 0 {
            client.prefix_len = net.prefix_len();
            answer.flags |= flag::AUTHORITATIVE | flag::DESTINATION_STABLE;
            // They have to know if this changes.
            let time = Duration::from_secs(client.holding_time.into());
            let until = now + time;
            if self.answers.len() < MAX {
                let answer = Answer {
                    net,
                    outside: from,
                    until,
                };
                self.answers.insert((target, message.source), answer);
            }
        }
        // It says where it is itself, for the way back.
        let is_stable = message.flags & flag::SOURCE_STABLE != 0;
        let time = message.clients.first().map_or(0, |c| c.holding_time);
        if is_stable && time > 0 && client.outside == self.outside && client.code == 0 {
            let time = time.min(self.cfg.holding_time);
            let claimed = message.outside;
            let real = nat_address(&message, message.source).unwrap_or(claimed);
            self.learned(message.source, real, claimed, time, now);
        }
        answer.clients = vec![client];
        self.send(from, answer);
    }

    fn learned(&mut self, ip: IpAddr, to: Ipv4Addr, claimed: Ipv4Addr, time: u16, now: Instant) {
        let known = self.bindings.get(&ip);
        if known.is_some_and(|b| b.origin != Origin::Learned) || Some(ip) == self.address {
            return;
        }
        let binding = Binding {
            outside: to,
            claimed,
            origin: Origin::Learned,
            until: Some(now + Duration::from_secs(time.into())),
            used: known.map_or(now, |b| b.used),
        };
        self.set_binding(ip, binding);
    }

    fn learn(&mut self, from: Ipv4Addr, message: Message, now: Instant) {
        let target = message.destination;
        let question = self.questions.get_mut(&target);
        let Some(question) = question.filter(|q| q.id == message.id) else {
            return self.refuse(from, &message, code::UNEXPECTED_REPLY);
        };
        let best = message.clients.iter().filter(|c| c.code == 0);
        let best = best.max_by_key(|c| c.preference);
        let Some((client, claimed)) = best.and_then(|c| Some((c, c.outside?))) else {
            let error = message.clients.first().map_or(0, |c| c.code);
            debug!(protocol = %self.cfg.name, %target, error, "nobody knows where it is");
            // Not again for some time
            question.tries = TRIES + 1;
            question.next = now + LATER;
            return;
        };
        self.questions.remove(&target);
        let neighbor = client.inside.unwrap_or(target);
        let is_ours = |ip: &IpAddr| Some(*ip) == self.address;
        if is_ours(&neighbor) || client.holding_time == 0 {
            return;
        }
        let real = nat_address(&message, neighbor).unwrap_or(claimed);
        self.learned(neighbor, real, claimed, client.holding_time, now);
        if neighbor == target {
            return;
        }
        let whole = host(target).max_prefix_len();
        let len = match client.prefix_len {
            0 => whole,
            len => len.min(whole),
        };
        // That cannot be meant.
        let len = if len < 8 { whole } else { len };
        let net = IpNet::new(target, len).expect("not too long").trunc();
        let until = now + Duration::from_secs(client.holding_time.into());
        let shortcut = Shortcut {
            via: neighbor,
            until,
            asked: target,
        };
        if self.shortcuts.len() < MAX {
            let old = self.shortcuts.insert(net, shortcut);
            self.is_changed |= old.is_none_or(|old| old.via != neighbor);
        }
    }

    fn register(&mut self, from: Ipv4Addr, message: Message, now: Instant) {
        if !self.is_understood(from, &message) {
            return;
        }
        let is_unique = message.flags & flag::IS_UNIQUE != 0;
        let mut answer = message.clone();
        answer.kind = Kind::RegistrationReply;
        answer.hops = 64;
        answer.extensions = self.answer_extensions(&message);
        for client in &mut answer.clients {
            let ip = client.inside.unwrap_or(message.source);
            let claimed = client.outside.unwrap_or(message.outside);
            let whole = host(ip).max_prefix_len();
            let known = self.bindings.get(&ip);
            let is_taken = known.is_some_and(|b| {
                let is_unique = b.origin == Origin::Registered { is_unique: true };
                is_unique && b.outside != from
            });
            let is_configured = known.is_some_and(|b| b.origin == Origin::Configured);
            client.code = if (1..whole).contains(&client.prefix_len)
                || is_configured
                || Some(ip) == self.address
            {
                // Networks behind somebody are a matter of routing.
                code::PROHIBITED
            } else if is_taken {
                code::ALREADY_THERE
            } else if known.is_none() && self.bindings.len() >= MAX {
                code::NO_RESOURCES
            } else {
                0
            };
            if client.code != 0 {
                debug!(protocol = %self.cfg.name, %from, client = %ip, error = client.code, "registration refused");
                client.holding_time = 0;
                continue;
            }
            let time = match client.holding_time {
                0 => self.cfg.holding_time,
                time => time,
            };
            if known.is_none() {
                info!(protocol = %self.cfg.name, client = %ip, outside = %from, "NHRP client registered");
            }
            let binding = Binding {
                outside: from,
                claimed,
                origin: Origin::Registered { is_unique },
                until: Some(now + Duration::from_secs(time.into())),
                used: now,
            };
            self.set_binding(ip, binding);
        }
        for e in &mut answer.extensions {
            // It is behind a NAT, and should know.
            if e.kind == NAT_ADDRESS && message.outside != from {
                e.data = Client::write_all(&[Client::new(from, message.source)]);
            }
        }
        self.send(from, answer);
    }

    fn registered(&mut self, message: Message, now: Instant) {
        let refresh = Duration::from_secs(u64::from(self.cfg.holding_time).div_ceil(3));
        let Some(server) = self.servers.iter_mut().find(|s| s.id == message.id) else {
            return;
        };
        let error = message.clients.iter().map(|c| c.code).find(|c| *c != 0);
        if let Some(error) = error {
            if server.tries <= 1 {
                warn!(protocol = %self.cfg.name, server = %server.inside, error, "NHRP server refuses to register us");
            }
            server.is_up = false;
            return;
        }
        if !server.is_up {
            info!(protocol = %self.cfg.name, server = %server.inside, "registered with NHRP server");
        }
        server.is_up = true;
        server.tries = 0;
        server.next = now + refresh;
    }

    fn forget(&mut self, from: Ipv4Addr, message: Message, now: Instant) {
        for client in &message.clients {
            let Some(ip) = client.inside else {
                continue;
            };
            let whole = host(ip).max_prefix_len();
            let len = match client.prefix_len {
                0 => whole,
                len => len.min(whole),
            };
            let net = IpNet::new(ip, len).expect("not too long").trunc();
            let is_wrong = |ip: &IpAddr, b: &Binding| {
                net.contains(ip)
                    && match b.origin {
                        Origin::Configured => false,
                        // Only the client itself can take that back.
                        Origin::Registered { .. } => b.outside == from,
                        Origin::Learned => true,
                    }
            };
            let wrong = self.bindings.iter().filter(|(ip, b)| is_wrong(ip, b));
            let wrong: Vec<_> = wrong.map(|(ip, _)| *ip).collect();
            for ip in wrong {
                self.remove_binding(ip);
            }
            let wrong = self.shortcuts.extract_if(.., |n, _| net.contains(n));
            let wrong: Vec<_> = wrong.collect();
            self.is_changed |= !wrong.is_empty();
            for (_, shortcut) in wrong {
                // Whoever has it now
                let via = self.bindings.get(&shortcut.via);
                if via.is_some_and(|b| now.saturating_duration_since(b.used) < IN_USE) {
                    self.ask(shortcut.asked, now);
                }
            }
        }
        if message.flags & flag::NO_REPLY == 0 {
            let mut answer = message.clone();
            answer.kind = Kind::PurgeReply;
            answer.hops = 64;
            answer.extensions = self.answer_extensions(&message);
            self.send(from, answer);
        }
    }

    /// A packet has come out of the tunnel and goes back into it. `back` is the way to its
    /// source.
    pub fn hairpin(&mut self, packet: &[u8], back: Way, now: Instant) {
        let (Some(own), Some(outside)) = (self.address, self.outside) else {
            return;
        };
        let (Some(pair), Way::Beyond(neighbor)) = (ends(packet), back) else {
            return;
        };
        let Some(to) = self.bindings.get(&neighbor).map(|b| b.outside) else {
            return;
        };
        let is_ours = pair.0.is_ipv6() == self.cfg.is_v6 && !pair.1.is_multicast();
        if !is_ours || self.indicated.contains_key(&pair) || self.indicated.len() >= MAX {
            return;
        }
        self.indicated.insert(pair, now + INDICATE);
        let mut message = Message::new(Kind::Indication, 0, outside, own, pair.0);
        message.packet = packet.into();
        self.send(to, message);
    }

    /// We are gone soon, and others should not send us anything.
    pub fn stop(&mut self) {
        let Some(own) = self.address else {
            return;
        };
        let servers = self.servers.iter().filter(|s| s.is_up);
        let mut all: Vec<_> = servers.map(|s| (s.inside, s.outside, host(own))).collect();
        let answers = self.answers.iter();
        all.extend(answers.map(|((_, who), a)| (*who, a.outside, a.net)));
        for (inside, outside, net) in all {
            let id = self.id();
            if let Some(mut message) = self.request(Kind::PurgeRequest, id, inside) {
                message.flags = flag::NO_REPLY;
                // The network, and we as the way to it
                for net in BTreeSet::from([net, host(own)]) {
                    message.clients.push(Client {
                        prefix_len: net.prefix_len(),
                        inside: Some(net.addr()),
                        ..Client::default()
                    });
                }
                self.send(outside, message);
            }
        }
        for ip in self.bindings.keys() {
            self.outputs.push(Output::Bind(*ip, None));
        }
    }

    pub fn info(&self) -> String {
        let is_registered = |b: &&Binding| matches!(b.origin, Origin::Registered { .. });
        let clients = self.bindings.values().filter(is_registered).count();
        let up = self.servers.iter().filter(|s| s.is_up).count();
        let (all, shortcuts) = (self.servers.len(), self.shortcuts.len());
        match all {
            0 => format!("clients: {clients}"),
            _ => format!("servers: {up}/{all}, clients: {clients}, shortcuts: {shortcuts}"),
        }
    }

    pub fn details(&self, now: Instant) -> Vec<Section> {
        let left = |until: Instant| format!("{}s", until.saturating_duration_since(now).as_secs());
        let servers = self.servers.iter().map(|s| {
            let state = if s.is_up { "registered" } else { "no answer" };
            vec![s.inside.to_string(), s.outside.to_string(), state.into()]
        });
        let bindings = self.bindings.iter().map(|(ip, b)| {
            let origin = match b.origin {
                Origin::Configured => "configured",
                Origin::Registered { is_unique: true } => "registered, unique",
                Origin::Registered { is_unique: false } => "registered",
                Origin::Learned => "learned",
            };
            let behind = (b.outside != b.claimed).then(|| b.claimed.to_string());
            vec![
                ip.to_string(),
                b.outside.to_string(),
                behind.unwrap_or("-".into()),
                origin.into(),
                b.until.map_or("-".into(), left),
            ]
        });
        let shortcuts = self.shortcuts.iter().map(|(net, s)| {
            let via = s.via.to_string();
            vec![net.to_string(), via, left(s.until)]
        });
        let header = ["Address", "Outside", "Behind NAT", "Origin", "Expires"];
        vec![
            Section::new("Servers", &["Address", "Outside", "State"], servers),
            Section::new("Neighbors", &header, bindings),
            Section::new("Shortcuts", &["Network", "Via", "Expires"], shortcuts),
        ]
    }
}

/// Where somebody behind a NAT really is
fn nat_address(message: &Message, ip: IpAddr) -> Option<Ipv4Addr> {
    let clients = Client::read_all(&message.extension(NAT_ADDRESS)?.data)?;
    let mut clients = clients.into_iter();
    clients.find(|c| c.inside == Some(ip))?.outside
}
