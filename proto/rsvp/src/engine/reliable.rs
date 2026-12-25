//! Messages that arrive, and fewer of them (RFC 2961, RFC 8370)

use super::*;

/// RFC 2961 6.2
const FIRST_RESEND: Duration = Duration::from_millis(500);
/// How often to send a message at most, and the same for neighbors that say they always answer
const TRIES: u8 = 3;
const MORE_TRIES: u8 = 7;
/// How often to repeat what a neighbor has if both know RFC 8370
const RARELY: Duration = Duration::from_secs(20 * 60);
/// So many messages can be on their way to a neighbor, and so many if it is slow to answer.
const WINDOW: usize = 64;
const SMALL_WINDOW: usize = 4;
/// So many bytes and numbers fit into a packet.
const MAX_BUNDLE: usize = 1400;
const MAX_IDS: usize = 300;

/// What a message is about, so that a newer one can take its place
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum About {
    Path(Key),
    Reservation(Group),
    Other,
}

/// The reservations that are in one message: those of a session for a router, by their style
pub(super) type Group = (Session, Ipv4Addr, bool);

/// How a message gets to somebody
#[derive(Debug, Clone, PartialEq)]
pub(super) enum How {
    /// To its address
    Direct,
    /// As if it went to the end of the LSP. The neighbor looks at it.
    Along(Key, u32),
    /// The same through a bypass
    Around(Key, Nexthop),
}

/// The last message about something
#[derive(Debug, Clone)]
pub(super) struct Sent {
    id: Id,
    to: Ipv4Addr,
    message: Message,
    pub(super) has_arrived: bool,
}

impl Sent {
    pub(super) fn is_same(&self, to: Ipv4Addr, message: &Message) -> bool {
        self.to == to && self.message == *message
    }
}

/// A message that may not have arrived
pub(super) struct Waiting {
    about: About,
    to: Ipv4Addr,
    how: How,
    message: Message,
    tries: u8,
    at: Instant,
    interval: Duration,
}

#[derive(Default)]
pub(super) struct Reliability {
    epoch: u32,
    last: u32,
    /// Who knows RFC 2961
    reducing: BTreeSet<Ipv4Addr>,
    waiting: BTreeMap<u32, Waiting>,
    /// What to tell others
    acks: BTreeMap<Ipv4Addr, Vec<(Id, bool)>>,
    repeated: BTreeMap<Ipv4Addr, Vec<Id>>,
    pub(super) groups: BTreeMap<Group, Sent>,
    /// Messages for routers whose way is being looked up
    held: Vec<(Ipv4Addr, How, Message)>,
}

impl Reliability {
    pub(super) fn new() -> Self {
        Self {
            epoch: random() as u32 & 0xff_ffff,
            ..Self::default()
        }
    }

    pub(super) fn id(&mut self) -> Id {
        self.last = self.last.wrapping_add(1);
        Id {
            epoch: self.epoch,
            number: self.last,
        }
    }

    /// The last message about something has become wrong.
    pub(super) fn forget(&mut self, about: About) {
        self.waiting.retain(|_, w| w.about != about);
    }
}

impl Engine {
    pub(super) fn reduces(&self, neighbor: Ipv4Addr) -> bool {
        self.cfg.reduce && self.reliability.reducing.contains(&neighbor)
    }

    /// What a neighbor says it can do. It has to answer hellos to its own address.
    fn abilities(&self, node: Ipv4Addr) -> u32 {
        let node = self.neighbors.get(&node);
        let node = node.filter(|n| self.cfg.reduce && n.is_node && !n.is_lost && n.other != 0);
        node.map_or(0, |n| n.abilities)
    }

    /// Whether we notice when this router fails, so that messages need not be repeated for that
    pub(super) fn is_followed(&self, node: Option<Ipv4Addr>) -> bool {
        node.is_some_and(|node| self.abilities(node) & RARE_REFRESH != 0)
    }

    pub(super) fn refresh(&self, is_rare: bool) -> Duration {
        if is_rare { RARELY } else { self.cfg.refresh }
    }

    // Sending

    /// The interface and the next router on the way to somebody
    fn way(&mut self, to: Ipv4Addr) -> Option<Option<(u32, Ipv4Addr)>> {
        if let Some(interface) = self.on_link(to) {
            return Some(Some((interface, to)));
        }
        let way = self.ways.get(&to).copied();
        if way.is_none() {
            self.wanted_ways.insert(to);
        }
        way
    }

    /// Our address for messages to somebody
    pub(super) fn address_for(&self, to: Ipv4Addr) -> Ipv4Addr {
        let near = self.on_link(to).and_then(|i| self.own_address(i, to));
        near.unwrap_or(self.cfg.address)
    }

    pub(super) fn emit(&mut self, to: Ipv4Addr, how: &How, message: &Message) {
        let mut message = message.clone();
        message.reduces = self.cfg.reduce;
        let (key, interface, neighbor, labels) = match how {
            How::Direct => match self.way(to) {
                Some(Some((interface, neighbor))) => (None, interface, neighbor, Vec::new()),
                Some(None) => return,
                None => {
                    self.reliability.held.push((to, how.clone(), message));
                    return;
                }
            },
            How::Along(key, interface) => (Some(key), *interface, to, Vec::new()),
            How::Around(key, hop) => {
                let Some(IpAddr::V4(gateway)) = hop.gateway else {
                    return;
                };
                let Some(interface) = self.on_link(gateway) else {
                    return;
                };
                (Some(key), interface, gateway, hop.labels.clone())
            }
        };
        let Some(device) = self.interfaces.get(&interface).map(|i| Arc::clone(&i.name)) else {
            return;
        };
        let source = match key {
            Some((_, sender)) => sender.address,
            None => self.address_for(to),
        };
        self.outputs.push(Output {
            device,
            neighbor,
            labels,
            packet: Packet {
                interface,
                source: source.into(),
                destination: key.map_or(to, |(session, _)| session.to).into(),
                ttl: message.ttl,
                alert: key.is_some(),
                data: message.write(),
            },
        });
    }

    /// Sends what has waited for a way.
    pub(super) fn send_held(&mut self) {
        for (to, how, message) in std::mem::take(&mut self.reliability.held) {
            if self.ways.contains_key(&to) || self.on_link(to).is_some() {
                self.emit(to, &how, &message);
            }
        }
    }

    /// Sends a message until it arrives, if the other side can tell.
    pub(super) fn deliver(&mut self, about: About, to: Ipv4Addr, how: How, mut message: Message) {
        if self.reduces(to) {
            let id = self.reliability.id();
            message.id = Some((id, true));
            self.reliability.forget(about);
            self.wait(id, about, to, how.clone(), message.clone());
        }
        self.emit(to, &how, &message);
    }

    fn wait(&mut self, id: Id, about: About, to: Ipv4Addr, how: How, message: Message) {
        let waiting = Waiting {
            about,
            to,
            how,
            message,
            tries: 1,
            at: self.now + FIRST_RESEND,
            interval: FIRST_RESEND,
        };
        self.reliability.waiting.insert(id.number, waiting);
    }

    /// The same for something that is repeated later. If the neighbor has it already, a number is
    /// enough. Returns what to remember.
    pub(super) fn repeat(
        &mut self,
        about: About,
        to: Ipv4Addr,
        how: How,
        message: Message,
        before: Option<Sent>,
    ) -> Option<Sent> {
        if !self.reduces(to) {
            self.emit(to, &how, &message);
            return None;
        }
        let before = before.filter(|sent| sent.is_same(to, &message));
        if let Some(sent) = before.as_ref().filter(|sent| sent.has_arrived) {
            let all = self.reliability.repeated.entry(to).or_default();
            if !all.contains(&sent.id) {
                all.push(sent.id);
            }
            return before;
        }
        let id = before.map_or_else(|| self.reliability.id(), |sent| sent.id);
        self.reliability.forget(about);
        let sent = Message {
            id: Some((id, true)),
            ..message.clone()
        };
        self.emit(to, &how, &sent);
        self.wait(id, about, to, how, sent);
        Some(Sent {
            id,
            to,
            message,
            has_arrived: false,
        })
    }

    /// When to repeat something. `refresh` is what the message says.
    pub(super) fn schedule(&self, timer: &mut Timer, sent: Option<&Sent>, refresh: Duration) {
        match sent {
            None => timer.sent(self.now, refresh),
            Some(sent) => {
                let is_safe = sent.has_arrived;
                let refresh = if is_safe { refresh } else { self.cfg.refresh };
                timer.at = self.now + jitter(refresh, 0.5, 1.5);
            }
        }
    }

    /// Whether a neighbor has to answer before it gets anything new (RFC 8370 4)
    pub(super) fn is_busy(&self, to: Ipv4Addr, node: Option<Ipv4Addr>) -> bool {
        if node.is_none_or(|node| self.abilities(node) & FLOW_CONTROL == 0) {
            return false;
        }
        let there = self.reliability.waiting.values().filter(|w| w.to == to);
        let (count, tries) = there.fold((0, 0), |(n, tries), w| (n + 1, w.tries.max(tries)));
        count >= if tries > 2 { SMALL_WINDOW } else { WINDOW }
    }

    /// Whether there may be something to send again before the next tick
    fn resend(&mut self) {
        let now = self.now;
        let due = |w: &Waiting| w.at <= now;
        let numbers = self.reliability.waiting.iter();
        let numbers: Vec<u32> = numbers.filter(|(_, w)| due(w)).map(|(n, _)| *n).collect();
        for number in numbers {
            let to = self.reliability.waiting[&number].to;
            let node = self.node_of(to);
            let is_sure = node.is_some_and(|node| self.abilities(node) & FLOW_CONTROL != 0);
            let limit = if is_sure { MORE_TRIES } else { TRIES };
            let waiting = self.reliability.waiting.get_mut(&number).expect("exists");
            waiting.tries += 1;
            waiting.interval *= 2;
            waiting.at = now + waiting.interval;
            if waiting.tries > limit {
                self.reliability.waiting.remove(&number);
                continue;
            }
            let (how, message) = (waiting.how.clone(), waiting.message.clone());
            self.emit(to, &how, &message);
        }
    }

    /// Nothing about this should be sent again.
    pub(super) fn forget_message(&mut self, about: About) {
        self.reliability.forget(about);
        if let About::Reservation(group) = about {
            self.reliability.groups.remove(&group);
        }
    }

    pub(super) fn forget_messages_to(&mut self, to: Ipv4Addr) {
        self.reliability.waiting.retain(|_, w| w.to != to);
        self.reliability.groups.retain(|(_, hop, _), _| *hop != to);
        for lsp in self.lsps.values_mut() {
            if lsp.path_sent.as_ref().is_some_and(|sent| sent.to == to) {
                lsp.path_sent = None;
            }
        }
    }

    /// Numbers take little space, so that one packet can as well have those that are due later.
    fn repeat_soon(&mut self) {
        let now = self.now;
        let repeated = &mut self.reliability.repeated;
        if repeated.is_empty() {
            return;
        }
        let mut add = |sent: Option<&Sent>, timer: &mut Timer| {
            let Some(sent) = sent.filter(|sent| sent.has_arrived && timer.at > now) else {
                return;
            };
            let refresh = Duration::from_millis(sent.message.refresh.unwrap_or(0).into());
            let Some(ids) = repeated.get_mut(&sent.to) else {
                return;
            };
            if ids.contains(&sent.id) || timer.at <= now + refresh / 2 {
                timer.at = now + jitter(refresh, 0.5, 1.5);
                if !ids.contains(&sent.id) {
                    ids.push(sent.id);
                }
            }
        };
        for ((session, _), lsp) in &mut self.lsps {
            add(lsp.path_sent.as_ref(), &mut lsp.path_timer);
            let Some(p) = lsp.previous.as_ref().filter(|_| lsp.merged.is_empty()) else {
                continue;
            };
            let group = (*session, p.hop.address, lsp.has(SHARED));
            let sent = self.reliability.groups.get(&group);
            add(sent, &mut lsp.reservation_timer);
        }
    }

    pub(super) fn finish_round(&mut self) {
        self.resend();
        self.repeat_soon();
        let repeated = std::mem::take(&mut self.reliability.repeated);
        for (to, mut ids) in repeated {
            ids.sort_unstable();
            for ids in ids.chunks(MAX_IDS) {
                let message = Message {
                    repeated: ids.to_vec(),
                    ..Message::new(Kind::Summary)
                };
                self.emit(to, &How::Direct, &message);
            }
        }
        for (to, acks) in std::mem::take(&mut self.reliability.acks) {
            for acks in acks.chunks(MAX_IDS / 3) {
                let message = Message {
                    acks: acks.to_vec(),
                    ..Message::new(Kind::Ack)
                };
                self.emit(to, &How::Direct, &message);
            }
        }
    }

    /// Packs messages to the same neighbor together.
    pub(super) fn pack(&self, outputs: Vec<Output>) -> Vec<Output> {
        let mut out = Vec::new();
        let mut bundles: BTreeMap<(u32, Ipv4Addr), Vec<Output>> = BTreeMap::new();
        for output in outputs {
            let (interface, neighbor) = (output.packet.interface, output.neighbor);
            let own = self.own_address(interface, neighbor).map(IpAddr::V4);
            let is_near = output.packet.alert || output.packet.destination == neighbor;
            let is_ours = output.packet.alert || Some(output.packet.source) == own;
            let can_be = is_near && is_ours && output.labels.is_empty();
            if can_be && self.reduces(neighbor) {
                let key = (interface, neighbor);
                bundles.entry(key).or_default().push(output);
            } else {
                out.push(output);
            }
        }
        for ((interface, neighbor), all) in bundles {
            let mut rest = all.into_iter().peekable();
            while let Some(first) = rest.next() {
                let mut len = first.packet.data.len();
                let mut together = vec![first];
                while let Some(next) = rest.next_if(|next| {
                    len += next.packet.data.len();
                    len <= MAX_BUNDLE
                }) {
                    together.push(next);
                }
                let mut first = together[0].clone();
                let own = self.own_address(interface, neighbor);
                if let (true, Some(own)) = (together.len() > 1, own) {
                    let messages = together.into_iter().map(|output| output.packet.data);
                    first.packet = Packet {
                        source: own.into(),
                        destination: neighbor.into(),
                        ttl: 1,
                        alert: false,
                        data: packet::bundle(&messages.collect::<Vec<_>>()),
                        ..first.packet
                    };
                }
                out.push(first);
            }
        }
        out
    }

    // Receiving

    /// Notes who can do what, and what has arrived. Returns who has sent a message.
    pub(super) fn note(&mut self, source: Ipv4Addr, message: &Message) -> Ipv4Addr {
        let from = message.hop.map_or(source, |hop| hop.address);
        // The source of a path message is where the LSP begins.
        let is_along = matches!(message.kind, Kind::Path | Kind::PathTear);
        let known = [Some(from), (!is_along).then_some(source)];
        for address in known.into_iter().flatten() {
            let reducing = &mut self.reliability.reducing;
            if message.reduces {
                reducing.insert(address);
            } else if reducing.remove(&address) {
                self.forget_messages_to(address);
            }
        }
        for (id, has_arrived) in &message.acks {
            if id.epoch == self.reliability.epoch {
                self.acknowledged(*id, *has_arrived);
            }
        }
        from
    }

    fn acknowledged(&mut self, id: Id, has_arrived: bool) {
        self.reliability.waiting.remove(&id.number);
        let now = self.now;
        let timer = |sent: &mut Sent| {
            sent.has_arrived = has_arrived;
            let refresh = sent.message.refresh.unwrap_or(0);
            let refresh = Duration::from_millis(refresh.into());
            // Whoever does not know it needs all of it again.
            let pause = if has_arrived {
                jitter(refresh, 0.5, 1.5)
            } else {
                Duration::ZERO
            };
            now + pause
        };
        let is_it = |sent: &&mut Sent| sent.id == id;
        for lsp in self.lsps.values_mut() {
            let Some(at) = lsp.path_sent.as_mut().filter(is_it).map(timer) else {
                continue;
            };
            // Something may have changed since then.
            if lsp.path_timer.at > now {
                lsp.path_timer.at = at;
            }
            if !has_arrived {
                lsp.path_sent = None;
            }
            return;
        }
        let mut groups = self.reliability.groups.iter_mut();
        let Some((group, at)) = groups.find_map(|(group, sent)| {
            let sent = Some(sent).filter(is_it)?;
            Some((*group, timer(sent)))
        }) else {
            return;
        };
        if !has_arrived {
            self.reliability.groups.remove(&group);
        }
        for lsp in self.members(group) {
            let lsp = self.lsps.get_mut(&lsp).expect("exists");
            if lsp.reservation_timer.at > now {
                lsp.reservation_timer.at = at;
            }
        }
    }

    pub(super) fn acknowledge(&mut self, to: Ipv4Addr, message: &Message) {
        if let Some((id, true)) = message.id {
            self.answer(to, id, true);
        }
    }

    fn answer(&mut self, to: Ipv4Addr, id: Id, is_known: bool) {
        let acks = self.reliability.acks.entry(to).or_default();
        if !acks.contains(&(id, is_known)) {
            acks.push((id, is_known));
        }
    }

    /// A neighbor repeats messages without sending them again.
    pub(super) fn summary(&mut self, from: Ipv4Addr, message: &Message) {
        let now = self.now;
        let mut unknown: BTreeSet<Id> = message.repeated.iter().copied().collect();
        let repeated = unknown.clone();
        for lsp in self.lsps.values_mut() {
            let merged = lsp.merged.values_mut();
            for p in lsp.previous.iter_mut().chain(merged) {
                if let Some(id) =
                    p.id.filter(|id| p.hop.address == from && repeated.contains(id))
                {
                    p.expires = now + p.life;
                    unknown.remove(&id);
                }
            }
            if let Some(r) = &mut lsp.reservation
                && let Some(id) = r.id.filter(|id| r.from == from && repeated.contains(id))
            {
                r.expires = now + r.life;
                unknown.remove(&id);
            }
        }
        for id in unknown {
            self.answer(from, id, false);
        }
    }
}
