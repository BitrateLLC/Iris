//! Bypass tunnels around routers and links that fail (RFC 4090), without state that stays behind
//! for long (RFC 9705)

use super::*;

/// How long to keep a bypass that nobody needs
const UNUSED: Duration = Duration::from_secs(60);
/// RFC 9705 4.2.2
pub(super) const FAR: u8 = 255;

/// What a bypass tunnel is for
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Bypass {
    /// The addresses of the router or the link that it does not lead through
    avoid: Vec<Ipv4Addr>,
    /// Exclude, include any of these, include all of these
    affinities: [u32; 3],
    /// It has all the bandwidth that the LSPs need.
    is_guaranteed: bool,
    used: Instant,
}

/// The bypass of an LSP
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Protection {
    /// The number of the tunnel
    pub(super) bypass: u16,
    /// Where it ends, and the label that the LSP has there
    pub(super) target: Ipv4Addr,
    pub(super) label: u32,
    /// It leads around the next router, and not only around the link.
    pub(super) is_node: bool,
    is_guaranteed: bool,
    /// Who sends the messages through the bypass (RFC 4090 6.1.1)
    pub(super) sender: Ipv4Addr,
    pub(super) in_use: bool,
    id: Id,
}

impl Protection {
    /// What to say about it in recorded routes
    fn flags(&self) -> u8 {
        let flags = [
            (true, HAS_BYPASS),
            (self.in_use, USES_BYPASS),
            (self.is_guaranteed, BYPASS_BANDWIDTH),
            (self.is_node, BYPASS_NODE),
        ];
        let flags = flags.into_iter().filter(|(is_set, _)| *is_set);
        flags.fold(0, |all, (_, flag)| all | flag)
    }
}

/// A bypass that an LSP could have
struct Candidate {
    to: Ipv4Addr,
    label: u32,
    is_node: bool,
    avoid: Vec<Ipv4Addr>,
}

impl Lsp {
    pub(super) fn is_protected(&self) -> bool {
        self.has(PROTECTED) || FastReroute::find(&self.others).is_some()
    }

    fn wants_node(&self) -> bool {
        self.is_protected() && self.has(PROTECTED_NODE)
    }

    pub(super) fn in_use(&self) -> Option<&Protection> {
        self.protection.as_ref().filter(|p| p.in_use)
    }

    /// The routers before this one, the nearest first
    pub(super) fn before(&self) -> Vec<Recorded> {
        self.record
            .as_deref()
            .map(recorded_routers)
            .unwrap_or_default()
    }

    pub(super) fn after(&self) -> Vec<Recorded> {
        let record = self.reservation.as_ref().and_then(|r| r.record.as_deref());
        record.map(recorded_routers).unwrap_or_default()
    }

    pub(super) fn bypass_flags(&self) -> u8 {
        self.protection.as_ref().map_or(0, Protection::flags)
    }

    /// Whether some router on the way uses a bypass
    pub(super) fn is_repaired(&self) -> bool {
        let is_used = |r: &Recorded| r.flags & USES_BYPASS != 0;
        self.in_use().is_some() || self.after().iter().any(is_used)
    }

    /// Whoever sends path messages for it: the address in there, and where they come from
    pub(super) fn upstreams(&self, key: &Key) -> Vec<(Sender, Hop, u32)> {
        let lsp = key.1.lsp;
        let first = self.previous.as_ref().filter(|p| !p.is_gone);
        let first = first.map(|p| (key.1, p.hop, p.interface));
        let merged = self.merged.iter();
        let merged = merged.map(|(address, p)| {
            let address = *address;
            (Sender { address, lsp }, p.hop, p.interface)
        });
        first.into_iter().chain(merged).collect()
    }
}

impl Engine {
    /// The own address of a router that is known by one on a link
    pub(super) fn node_of(&self, address: Ipv4Addr) -> Option<Ipv4Addr> {
        let known = self.nodes.get(&address).copied();
        let is_node = self.neighbors.get(&address).is_some_and(|n| n.is_node);
        known.or(is_node.then_some(address)).or_else(|| {
            self.networks.iter().find_map(|network| {
                let router = network.owner(address.into())?;
                match network.routers.get(&router)? {
                    IpAddr::V4(ip) => Some(*ip),
                    IpAddr::V6(_) => None,
                }
            })
        })
    }

    /// Learns from a recorded route who the neighbor is.
    pub(super) fn learn_node(&mut self, link: Ipv4Addr, record: Option<&[u8]>) {
        let routers = record.map(recorded_routers).unwrap_or_default();
        if let Some(node) = routers.first().and_then(|router| router.node) {
            self.nodes.insert(link, node);
        }
    }

    // How often messages have to be repeated (RFC 9705 4.6.2)

    pub(super) fn is_path_rare(&self, lsp: &Lsp) -> bool {
        let Next::Hop { address, .. } = lsp.next else {
            return false;
        };
        if let Some(p) = lsp.in_use() {
            return self.is_followed(Some(p.target));
        }
        let (before, after) = (lsp.before(), lsp.after());
        let is_followed = |router: Option<&Recorded>| {
            router.is_none_or(|router| self.is_followed(router.address()))
        };
        self.is_followed(self.node_of(address))
            && (!lsp.wants_node() || is_followed(after.get(1)) && is_followed(before.first()))
    }

    pub(super) fn is_reservation_rare(&self, lsp: &Lsp, hop: Ipv4Addr) -> bool {
        let is_merged = lsp.merged.values().any(|p| p.hop.address == hop);
        let second = lsp.before().get(1).map(|router| router.address());
        self.is_followed(self.node_of(hop))
            && (is_merged || !lsp.wants_node() || second.is_none_or(|r| self.is_followed(r)))
    }

    /// Those other than the neighbors whom an LSP needs to know about
    pub(super) fn far_nodes(&self, lsp: &Lsp) -> Vec<Ipv4Addr> {
        let mut out = Vec::new();
        if lsp.wants_node() {
            out.extend(lsp.after().get(1).and_then(Recorded::address));
        }
        out.extend(lsp.protection.as_ref().map(|p| p.target));
        out.extend(lsp.merged.values().map(|p| p.hop.address));
        out.extend(self.protectors(lsp));
        out
    }

    // At the router before something that fails

    /// Finds bypasses for the LSPs that want them.
    pub(super) fn protect(&mut self) {
        let now = self.now;
        for key in self.keys(|lsp| lsp.is_protected() && lsp.in_use().is_none()) {
            let old = self.lsps[&key].protection.clone();
            let is_up = |p: &Protection| self.bypass_hop(p.bypass).is_some();
            let mut new = old.clone().filter(is_up);
            if let Some(best) = self.choose(&key) {
                new = best;
            }
            let content = |p: &Protection| (p.bypass, p.target, p.label, p.sender, p.flags());
            if new.as_ref().map(content) == old.as_ref().map(content) {
                continue;
            }
            if let Some(p) = &mut new {
                p.id = self.reliability.id();
            }
            let lsp = self.lsps.get_mut(&key).expect("exists");
            lsp.protection = new;
            // Others want to know.
            lsp.path_timer = Timer::now(now);
            lsp.reservation_timer = Timer::now(now);
        }
        // Without its bypass, an LSP that uses it is as broken as it would have been without one.
        let broken = |lsp: &Lsp| {
            let p = lsp.in_use();
            p.is_some_and(|p| self.bypass_hop(p.bypass).is_none())
        };
        for key in self.keys(broken) {
            self.lose_next(key);
        }
        let used = self.lsps.values().filter_map(|lsp| lsp.protection.as_ref());
        let used: BTreeSet<u16> = used.map(|p| p.bypass).collect();
        for (number, t) in &mut self.tunnels {
            if let Some(bypass) = t.bypass.as_mut().filter(|_| used.contains(number)) {
                bypass.used = now;
            }
        }
        let is_old = |t: &mut Tunnel| t.bypass.as_ref().is_some_and(|b| b.used + UNUSED <= now);
        let old = self.tunnels.extract_if(.., |_, t| is_old(t));
        for (_, t) in old.collect::<Vec<_>>() {
            self.end(&t);
        }
    }

    /// The best bypass for an LSP. `None`: it is not yet known.
    fn choose(&mut self, key: &Key) -> Option<Option<Protection>> {
        let lsp = &self.lsps[key];
        let (
            Next::Hop {
                interface, address, ..
            },
            Some(r),
        ) = (&lsp.next, &lsp.reservation)
        else {
            return Some(None);
        };
        let routers = lsp.after();
        let neighbor = routers.first().and_then(|router| router.node);
        let neighbor = neighbor.or_else(|| self.node_of(*address));
        let mut candidates = Vec::new();
        if let (true, Some(second)) = (lsp.has(PROTECTED_NODE), routers.get(1))
            && let (Some(to), Some(label)) = (second.address(), second.label)
        {
            candidates.push(Candidate {
                to,
                label,
                is_node: true,
                avoid: [*address].into_iter().chain(neighbor).collect(),
            });
        }
        candidates.push(Candidate {
            to: neighbor.unwrap_or(*address),
            label: r.label,
            is_node: false,
            avoid: [*address]
                .into_iter()
                .chain(self.own_address(*interface, *address))
                .collect(),
        });
        let fast = FastReroute::find(&lsp.others);
        let of_lsp = lsp.attributes.as_ref().and_then(|a| a.affinities);
        let wanted = fast.unwrap_or(FastReroute {
            setup: lsp.setup() as u8,
            hold: lsp.hold() as u8,
            hops: u8::MAX,
            bandwidth: lsp.traffic.rate,
            affinities: of_lsp.unwrap_or_default(),
        });
        let guarantees: &[bool] = match lsp.has(PROTECTED_BANDWIDTH) && wanted.bandwidth > 0.0 {
            true => &[true, false],
            false => &[false],
        };
        for candidate in candidates {
            for is_guaranteed in guarantees {
                match self.bypass_for(key, &candidate, &wanted, *is_guaranteed) {
                    Some(Ok(bypass)) => {
                        let mut own = vec![self.cfg.address];
                        own.extend(self.addresses.iter());
                        // RFC 4090 6.1.1: not the address that the LSP has already.
                        let sender = own.into_iter().find(|ip| *ip != key.1.address)?;
                        return Some(Some(Protection {
                            bypass,
                            target: candidate.to,
                            label: candidate.label,
                            is_node: candidate.is_node,
                            is_guaranteed: *is_guaranteed,
                            sender,
                            in_use: false,
                            id: Id {
                                epoch: 0,
                                number: 0,
                            },
                        }));
                    }
                    Some(Err(())) => {}
                    None => return None,
                }
            }
        }
        Some(None)
    }

    /// The number of a bypass, which is set up if there is none. `None`: it is not up yet.
    fn bypass_for(
        &mut self,
        key: &Key,
        candidate: &Candidate,
        wanted: &FastReroute,
        is_guaranteed: bool,
    ) -> Option<Result<u16, ()>> {
        let now = self.now;
        let new = Bypass {
            avoid: candidate.avoid.clone(),
            affinities: wanted.affinities,
            is_guaranteed,
            used: now,
        };
        let (setup, hold) = match is_guaranteed {
            true => (wanted.setup, wanted.hold.min(wanted.setup)),
            false => (7, 7),
        };
        let is_it = |(_, t): &(&u16, &Tunnel)| {
            let used = t.bypass.as_ref().map(|b| b.used);
            used.is_some_and(|used| {
                t.bypass.as_ref()
                    == Some(&Bypass {
                        used,
                        ..new.clone()
                    })
            }) && (t.config.to, t.config.setup, t.config.hold) == (candidate.to, setup, hold)
        };
        let found = self.tunnels.iter().find(is_it).map(|(number, _)| *number);
        let number = found.or_else(|| {
            let mut free = (1..=u16::MAX).rev();
            free.find(|number| !self.tunnels.contains_key(number))
        });
        let Some(number) = number else {
            return Some(Err(()));
        };
        if found.is_none() {
            // Whoever does not know the network cannot find a way around anything.
            if self.networks.iter().all(|network| network.own.is_none()) {
                return Some(Err(()));
            }
            let [exclude, include_any, include_all] = wanted.affinities.map(groups);
            let config = TunnelConfig {
                name: format!("bypass to {}", candidate.to),
                to: candidate.to,
                bandwidth: 0.0,
                setup,
                hold,
                path: Vec::new(),
                ask: false,
                exclude,
                include_any,
                include_all,
                protection: None,
                routes: Vec::new(),
            };
            let tunnel = Tunnel::new(number, self.cfg.address, config, now);
            let bypass = Some(new);
            self.tunnels.insert(number, Tunnel { bypass, ..tunnel });
        }
        // All its LSPs could need it at the same time.
        let others = self.lsps.iter().filter(|(other, lsp)| {
            *other != key && lsp.protection.as_ref().is_some_and(|p| p.bypass == number)
        });
        let needs = |lsp: &Lsp| {
            FastReroute::find(&lsp.others).map_or(lsp.traffic.rate, |fast| fast.bandwidth)
        };
        let sum: f32 = others.map(|(_, lsp)| needs(lsp)).sum::<f32>() + wanted.bandwidth;
        let sum = if is_guaranteed { sum } else { 0.0 };
        let t = self.tunnels.get_mut(&number).expect("exists");
        t.bypass.as_mut().expect("it is one").used = now;
        let sender = |lsp| Sender {
            address: self.cfg.address,
            lsp,
        };
        let current = t
            .current
            .and_then(|lsp| self.lsps.get(&(t.session, sender(lsp))));
        if let Some(current) = current.filter(|lsp| lsp.traffic.rate >= sum) {
            let between = current.route.as_ref().map_or(0, |route| route.len() - 1);
            return Some(match between <= wanted.hops.into() {
                true => Ok(number),
                false => Err(()),
            });
        }
        if t.problem.is_some() && t.retry_at > now {
            return Some(Err(()));
        }
        if t.new.is_none() {
            t.config.bandwidth = sum;
            self.start(number);
        }
        None
    }

    /// What a bypass has to avoid
    pub(super) fn avoided_by(&self, t: &Tunnel) -> impl Iterator<Item = Ipv4Addr> {
        let bypass = t.bypass.iter();
        bypass.flat_map(|bypass| bypass.avoid.clone())
    }

    /// Where packets for a bypass go, if it works
    pub(super) fn bypass_hop(&self, number: u16) -> Option<Nexthop> {
        let t = self.tunnels.get(&number)?;
        let address = self.cfg.address;
        let lsp = t.current?;
        let key = (t.session, Sender { address, lsp });
        let next = &self.lsps.get(&key)?.next;
        let Next::Hop {
            interface, address, ..
        } = next
        else {
            return None;
        };
        let is_there = self.on_link(*address) == Some(*interface) && !self.is_lost(*address);
        self.hop(&key).filter(|_| is_there)
    }

    pub(super) fn hop_around(&self, p: &Protection) -> Option<Nexthop> {
        let mut hop = self.bypass_hop(p.bypass)?;
        if p.label != IMPLICIT_NULL {
            hop.labels.push(p.label);
        }
        Some(hop)
    }

    /// The next router of an LSP cannot be reached. `is_node`: it has forgotten the LSP.
    pub(super) fn fail_next(&mut self, key: Key, is_node: bool) {
        if !self.repair(key, is_node) {
            self.lose_next(key);
        }
    }

    fn repair(&mut self, key: Key, is_node: bool) -> bool {
        let now = self.now;
        let Some(p) = self.lsps.get(&key).and_then(|lsp| lsp.protection.clone()) else {
            return false;
        };
        let can_help = !p.in_use && (p.is_node || !is_node);
        if !can_help || self.hop_around(&p).is_none() {
            return false;
        }
        info!(protocol = %self.name, lsp = %name_of(&key), to = %p.target, "using the bypass");
        self.forget_message(About::Path(key));
        let lsp = self.lsps.get_mut(&key).expect("exists");
        lsp.protection = Some(Protection { in_use: true, ..p });
        lsp.path_sent = None;
        lsp.path_timer = Timer::now(now);
        lsp.reservation_timer = Timer::now(now);
        if let Some(r) = &mut lsp.reservation {
            r.expires = now + r.life;
        }
        self.set_label(key);
        // RFC 4090 6.5.1
        if self.lsps[&key].previous.is_some() {
            self.report(key, Problem::repaired(self.cfg.address));
        } else {
            self.was_repaired(key.0);
        }
        true
    }

    /// Looks for a new path for a tunnel of ours, which can wait until there is one.
    pub(super) fn was_repaired(&mut self, session: Session) {
        let now = self.now;
        if let Some(t) = self.tunnels.values_mut().find(|t| t.session == session) {
            t.look_at = now;
            // What others say about the network may take a moment.
            t.retry_at = now + FIRST_RETRY;
            t.retry = FIRST_RETRY;
        }
    }

    /// RFC 4090 6.4.3: the path message for the end of the bypass
    pub(super) fn path_around(&self, key: &Key) -> Option<(Ipv4Addr, How, Message)> {
        let lsp = &self.lsps[key];
        let p = lsp.in_use()?;
        let hop = self.bypass_hop(p.bypass)?;
        let sender = Sender {
            address: p.sender,
            ..key.1
        };
        let mut message = self.about(key, Kind::Path);
        let own = self.cfg.address;
        message.flows[0].sender = sender;
        let record = lsp.record.as_ref();
        let record = record.map(|r| record_of(own, own, p.flags(), None, Some(r)));
        message.flows[0].record = record.filter(|r| r.len() <= MAX_RECORD);
        message.hop = Some(Hop {
            address: own,
            link: 0,
        });
        message.ttl = lsp.ttl;
        message.refresh = Some(self.refresh(self.is_path_rare(lsp)).as_millis() as u32);
        message.protocol = Some(lsp.protocol);
        message.attributes.clone_from(&lsp.attributes);
        if let Some(attributes) = &mut message.attributes {
            attributes.flags &= !(PROTECTED | PROTECTED_BANDWIDTH | PROTECTED_NODE);
        }
        let is_kept = |object: &&Vec<u8>| {
            BypassNote::read(object).is_none()
                && FastReroute::find(std::slice::from_ref(object)).is_none()
        };
        message.others = lsp.others.iter().filter(is_kept).cloned().collect();
        message.route = Some(self.route_from(lsp, p));
        let key = (key.0, sender);
        Some((p.target, How::Around(key, hop), message))
    }

    /// RFC 4090 6.4.4: what is left of the explicit route at the end of the bypass
    fn route_from(&self, lsp: &Lsp, p: &Protection) -> Vec<Step> {
        let after = lsp.after();
        let is_target = |r: &&Recorded| r.address() == Some(p.target);
        let target = after.iter().find(is_target).cloned().unwrap_or_default();
        let is_there = |step: &Step| {
            let mut addresses = [target.link, target.node, Some(p.target)].into_iter();
            addresses.any(|ip| ip == Some(step.address))
        };
        let route = match &lsp.next {
            Next::Hop { route, .. } => route.as_deref().unwrap_or_default(),
            _ => &[],
        };
        let at = route.iter().position(is_there);
        // Those that follow each other strictly are in the same order as the routers.
        let at = at.unwrap_or(if p.is_node { 1 } else { 0 });
        let rest = route.get(at + 1..).unwrap_or_default();
        [&strict(&[p.target.into()]), rest].concat()
    }

    /// RFC 9705 4.5: removes what another router keeps because of our bypass.
    pub(super) fn tear_far(&mut self, key: Key, target: Ipv4Addr) {
        if !self.is_followed(Some(target)) {
            return;
        }
        let mut message = self.about(&key, Kind::PathTear);
        message.ttl = FAR;
        message.hop = Some(Hop {
            address: self.address_for(target),
            link: 0,
        });
        self.deliver(About::Other, target, How::Direct, message);
    }

    /// The router at the end of a bypass is not on the path any more.
    pub(super) fn check_target(&mut self, key: Key) {
        let lsp = &self.lsps[&key];
        let Some(p) = lsp.protection.as_ref().filter(|p| p.is_node && !p.in_use) else {
            return;
        };
        let target = p.target;
        if lsp.after().iter().all(|r| r.address() != Some(target)) {
            self.lsps.get_mut(&key).expect("exists").protection = None;
            self.tear_far(key, target);
        }
    }

    // At the router behind it

    /// The routers that have a bypass to this one for an LSP and that we would miss
    pub(super) fn protectors(&self, lsp: &Lsp) -> Vec<Ipv4Addr> {
        let notes = lsp.others.iter().filter_map(|o| BypassNote::read(o));
        let ours = notes.filter(|note| self.addresses.contains(&note.to));
        ours.map(|note| note.from).collect()
    }

    fn followed_protectors(&self, lsp: &Lsp) -> Vec<Ipv4Addr> {
        let mut all = self.protectors(lsp);
        all.retain(|router| self.is_followed(Some(*router)));
        all
    }

    /// The LSP that a message through a bypass is about
    pub(super) fn protected_by(&self, key: &Key) -> Option<Key> {
        let (session, sender) = key;
        let all = self.lsps.iter().filter(|((s, _), _)| s == session);
        let is_it = |((_, other), lsp): &(&Key, &Lsp)| {
            let has_it = lsp.merged.contains_key(&sender.address);
            let could_be = lsp.previous.is_some() && lsp.is_protected();
            other.lsp == sender.lsp && other.address != sender.address && (has_it || could_be)
        };
        all.into_iter().find(is_it).map(|(key, _)| *key)
    }

    /// The LSP that a reservation from the end of our bypass is about
    pub(super) fn repaired_by(&self, key: &Key) -> Option<Key> {
        let (session, sender) = key;
        let is_it = |((s, other), lsp): &(&Key, &Lsp)| {
            let is_ours = lsp.in_use().is_some_and(|p| p.sender == sender.address);
            s == session && other.lsp == sender.lsp && is_ours
        };
        self.lsps.iter().find(is_it).map(|(key, _)| *key)
    }

    /// RFC 4090 7.1.1: somebody uses a bypass to here.
    pub(super) fn merge(&mut self, key: Key, sender: Ipv4Addr, new: Previous) {
        let now = self.now;
        let lsp = self.lsps.get_mut(&key).expect("exists");
        let old = lsp.merged.get(&sender);
        if old.is_none_or(|old| old.id != new.id || new.id.is_none() || old.hop != new.hop) {
            lsp.reservation_timer = Timer::now(now);
        }
        lsp.merged.insert(sender, new);
        self.follow_merged(key);
    }

    /// Only the way through a bypass is left, so that it is the path of the LSP.
    fn follow_merged(&mut self, key: Key) {
        let now = self.now;
        let lsp = self.lsps.get_mut(&key).expect("exists");
        let is_gone = lsp.previous.as_ref().is_some_and(|p| p.is_gone);
        if let Some(p) = lsp.merged.values().next().filter(|_| is_gone)
            && lsp.record != p.record
        {
            lsp.record.clone_from(&p.record);
            lsp.path_timer = Timer::now(now);
        }
    }

    /// The router before does not send anything any more, but somebody else may.
    fn miss_previous(&mut self, key: Key) {
        let now = self.now;
        let lsp = self.lsps.get_mut(&key).expect("exists");
        if let Some(p) = &mut lsp.previous {
            p.is_gone = true;
            // RFC 4090 7.2: as if it had just been refreshed, but not as if that were rare
            p.expires = now + p.life.min(self.cfg.refresh.mul_f64(KEEP));
        }
        self.follow_merged(key);
    }

    /// The router before cannot be reached any more. `is_node`: it has failed.
    pub(super) fn lose_previous(&mut self, key: Key, is_node: bool) {
        let Some(lsp) = self.lsps.get(&key) else {
            return;
        };
        let Some(p) = lsp.previous.as_ref().filter(|p| !p.is_gone) else {
            return;
        };
        if !lsp.is_protected() {
            self.remove(key);
            return;
        }
        let node = self.node_of(p.hop.address);
        // Those who know RFC 9705 say when they have a bypass to here.
        if lsp.merged.is_empty() && self.is_reservation_rare(lsp, p.hop.address) {
            let mut others = self.followed_protectors(lsp);
            let is_last = others.iter().any(|router| Some(*router) == node);
            others.retain(|router| !is_node || Some(*router) != node);
            if others.is_empty() {
                let is_conditional = lsp.wants_node() && !(is_node && is_last);
                self.remove_with(key, is_conditional);
                return;
            }
        }
        self.miss_previous(key);
    }

    /// A router with its own address has failed or restarted.
    pub(super) fn lose_node(&mut self, node: Ipv4Addr) {
        let is_first = |routers: Vec<Recorded>| routers.first().and_then(|r| r.node) == Some(node);
        for key in self.keys(|lsp| lsp.previous.is_some() && is_first(lsp.before())) {
            self.lose_previous(key, true);
        }
        for key in self.keys(|lsp| lsp.in_use().is_none() && is_first(lsp.after())) {
            self.fail_next(key, true);
        }
        for key in self.keys(|lsp| lsp.in_use().is_some_and(|p| p.target == node)) {
            self.lose_next(key);
        }
        for key in self.keys(|lsp| lsp.merged.values().any(|p| p.hop.address == node)) {
            let lsp = self.lsps.get_mut(&key).expect("exists");
            lsp.merged.retain(|_, p| p.hop.address != node);
            self.check_previous(key);
        }
        let waits = |lsp: &Lsp| {
            let is_gone = lsp.previous.as_ref().is_some_and(|p| p.is_gone);
            is_gone && lsp.merged.is_empty() && self.protectors(lsp).contains(&node)
        };
        for key in self.keys(waits) {
            let lsp = &self.lsps[&key];
            if self.followed_protectors(lsp).is_empty() {
                let is_conditional = lsp.wants_node();
                self.remove_with(key, is_conditional);
            }
        }
    }

    /// Removes an LSP if nobody sends anything for it any more.
    pub(super) fn check_previous(&mut self, key: Key) {
        let now = self.now;
        let Some(lsp) = self.lsps.get_mut(&key) else {
            return;
        };
        lsp.merged.retain(|_, p| p.expires > now);
        let Some(p) = &lsp.previous else {
            return;
        };
        match (p.expires <= now, lsp.merged.is_empty()) {
            (true, true) => self.remove(key),
            (true, false) if !p.is_gone => self.miss_previous(key),
            _ => {}
        }
    }

    pub(super) fn torn(&mut self, key: Key, message: &Message) {
        let from = message.hop.map(|hop| hop.address);
        let Some(lsp) = self.lsps.get(&key) else {
            let Some(own) = self.protected_by(&key) else {
                return;
            };
            let lsp = self.lsps.get_mut(&own).expect("exists");
            let sender = key.1.address;
            let is_it = lsp.merged.get(&sender).map(|p| p.hop.address) == from;
            if is_it && lsp.merged.remove(&sender).is_some() {
                let is_gone = lsp.previous.as_ref().is_some_and(|p| p.is_gone);
                if is_gone && lsp.merged.is_empty() {
                    self.remove(own);
                }
            }
            return;
        };
        let Some(p) = &lsp.previous else {
            return;
        };
        let is_old =
            matches!((message.id, p.id), (Some((new, _)), Some(old)) if new.is_older_than(old));
        if from != Some(p.hop.address) {
            // RFC 9705 4.5
            if from.is_some_and(|router| self.followed_protectors(lsp).contains(&router)) {
                self.remove(key);
            }
            return;
        }
        if is_old {
            return;
        }
        let node = self.node_of(p.hop.address);
        let mut others = self.followed_protectors(lsp);
        others.retain(|router| Some(*router) != node);
        let is_kept = message.is_conditional && lsp.is_protected() && !others.is_empty();
        if !is_kept && lsp.merged.is_empty() {
            self.remove(key);
            return;
        }
        self.miss_previous(key);
        // The router before has no bypass for it any more.
        let lsp = self.lsps.get_mut(&key).expect("exists");
        let count = lsp.others.len();
        let is_of_it = |o: &Vec<u8>| BypassNote::read(o).is_some_and(|n| Some(n.from) == node);
        lsp.others.retain(|object| !is_of_it(object));
        if lsp.others.len() != count {
            lsp.path_timer = Timer::now(self.now);
        }
    }

    /// The objects to pass on, with what the next routers should know about our bypass
    pub(super) fn others_for_next(&self, lsp: &Lsp) -> Vec<Vec<u8>> {
        let is_ours = |object: &Vec<u8>| {
            let note = BypassNote::read(object);
            note.is_some_and(|n| self.addresses.contains(&n.to) || self.addresses.contains(&n.from))
        };
        let mut out: Vec<_> = lsp.others.iter().filter(|o| !is_ours(o)).cloned().collect();
        if let Some(p) = lsp.protection.as_ref().filter(|_| self.cfg.reduce) {
            let note = BypassNote {
                tunnel: p.bypass,
                from: self.cfg.address,
                to: p.target,
                group: p.bypass.into(),
                id: p.id,
            };
            out.push(note.object());
        }
        out
    }

    pub(super) fn bypasses(&self) -> Vec<Vec<String>> {
        let all = self.tunnels.iter().filter_map(|(number, t)| {
            let bypass = t.bypass.as_ref()?;
            let users = self.lsps.values().filter_map(|lsp| lsp.protection.as_ref());
            let users = users.filter(|p| p.bypass == *number);
            let (all, active) = users.fold((0, 0), |(all, active), p| {
                (all + 1, active + usize::from(p.in_use))
            });
            let avoid: Vec<_> = bypass.avoid.iter().map(|ip| ip.to_string()).collect();
            Some(vec![
                t.config.to.to_string(),
                avoid.join(" "),
                rate(t.config.bandwidth),
                t.state(),
                format!("{all}, {active} of them use it"),
            ])
        });
        all.collect()
    }
}
