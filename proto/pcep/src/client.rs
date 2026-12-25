//! The LSPs of this router, which servers get to know and can control (RFC 8231, RFC 8281)

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iris_core::{
    Binding, Candidate, CandidateId, PolicyEntry, PolicyKey, PolicyOrigin, SegmentKind,
    SegmentList, Segments, TeNetwork, TunnelName, TunnelOrder, TunnelState, label_of,
};

use crate::lsp::{
    self, Abilities, Ends, Lsp, NOT_SIGNALED, Operation, PolicyPart, Route, Setup, Sr, Target,
    UNACCEPTABLE, error, pack,
};
use crate::packet::{Kind, Message};
use crate::request::Problem;

/// How long to wait for a server to come back before another one gets its LSPs
const REDELEGATE: Duration = Duration::from_secs(30);
/// How long the LSPs stay as the server wanted them
const KEEP: Duration = Duration::from_secs(60);
/// How long a change may take before we say what it has come to
const SETTLE: Duration = Duration::from_secs(20);
/// How many LSPs servers may create
const MAX_CREATED: usize = 1000;

const UNKNOWN_LSP: Problem = (19, 3);
const NOT_DELEGATED: Problem = (19, 1);
const CANNOT_UPDATE: Problem = (19, 2);
const TOO_MANY: Problem = (19, 6);
const HAS_NUMBER: Problem = (19, 8);
const NOT_CREATED: Problem = (19, 9);
const NOT_CAPABLE: Problem = (2, 0);
const NO_NAME: Problem = (10, 8);
const NAME_IN_USE: Problem = (23, 1);
const IS_UNACCEPTABLE: Problem = (24, 1);
const NOT_RESOLVED: Problem = (10, 15);
const UNKNOWN_SID: Problem = (10, 14);
const NO_BLOCK: Problem = (10, 16);

type PolicyPath = (PolicyKey, CandidateId);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Owner {
    Tunnel(TunnelName),
    /// A tunnel that a server wants, by its name
    Created(String),
    Policy(PolicyPath),
}

#[derive(Debug, Clone, PartialEq)]
enum Order {
    Tunnel(TunnelOrder),
    /// With a label or segment that has to lead there
    Segments(SegmentList, Option<Binding>),
}

/// An LSP of ours
struct Local {
    owner: Owner,
    /// Without what depends on the server that gets to know it
    lsp: Lsp,
    wants_server: bool,
    /// The server that controls it
    controller: Option<IpAddr>,
    /// The last one that did, and since when it does not
    lost: Option<(IpAddr, Instant)>,
    refused: BTreeSet<IpAddr>,
    /// What its server has asked for and nobody has answered yet, and since when
    open: Option<(IpAddr, u32, Instant)>,
    order: Option<Order>,
}

impl Local {
    /// Whether it still has to become what the server wants
    fn is_changing(&self, new: &Lsp, now: Instant) -> bool {
        let is_open = |(_, _, since): &(_, _, Instant)| now < *since + SETTLE;
        self.open.as_ref().is_some_and(is_open)
            && new.problem.is_none()
            && new.route != self.lsp.route
    }
}

/// What the protocols with the LSPs have to do for the servers
#[derive(Debug, Default, PartialEq)]
pub struct Orders {
    pub changed: BTreeMap<TunnelName, TunnelOrder>,
    pub created: BTreeMap<String, TunnelOrder>,
    pub segments: BTreeMap<PolicyPath, Vec<SegmentList>>,
    pub candidates: BTreeMap<PolicyPath, Candidate>,
}

pub struct Client {
    /// The servers in the order of the configuration
    servers: Vec<IpAddr>,
    /// The address of this router, for policies
    own: IpAddr,
    can_create: bool,
    peers: BTreeMap<IpAddr, Abilities>,
    lsps: BTreeMap<u32, Local>,
    next: u32,
    out: Vec<(IpAddr, Message)>,
    pub networks: Vec<Arc<TeNetwork>>,
}

/// What a tunnel looks like for servers
fn of_tunnel(name: &str, state: &TunnelState) -> Lsp {
    let mut wanted = state.wanted.clone();
    wanted.avoid.clear();
    Lsp {
        setup: Setup::Rsvp,
        is_wanted: true,
        operation: match state.is_up {
            true => Operation::Active,
            false => Operation::Down,
        },
        name: Some(name.into()),
        ends: Some(Ends {
            from: state.from,
            to: state.to,
            tunnel: state.number.0,
            lsp: state.number.1,
        }),
        problem: state.problem.as_ref().map(|_| NOT_SIGNALED),
        route: Some(Route::Steps(state.path.clone())),
        wanted,
        hold: state.hold,
        ..Lsp::default()
    }
}

fn of_policy(own: IpAddr, entry: &PolicyEntry) -> Lsp {
    let candidate = &entry.candidate;
    let list = candidate.lists.iter().max_by_key(|list| list.weight);
    let computed = candidate.computed.as_ref();
    let is_srv6 = match list {
        Some(list) => matches!(list.segments, Segments::Sids(_)),
        None => computed.is_some_and(|c| c.kind == SegmentKind::Sids),
    };
    let empty = match is_srv6 {
        true => Route::Sids(Vec::new()),
        false => Route::Labels(Vec::new()),
    };
    let default = || {
        let id = entry.id.discriminator;
        format!("{} {:?} {id}", entry.key, entry.id.origin)
    };
    let mut lsp = Lsp {
        setup: if is_srv6 { Setup::Srv6 } else { Setup::Labels },
        is_wanted: true,
        operation: match (entry.is_active, entry.is_valid) {
            (true, true) => Operation::Active,
            (false, true) => Operation::Up,
            _ => Operation::Down,
        },
        name: Some(candidate.name.clone().unwrap_or_else(default)),
        ends: Some(Ends {
            from: own,
            to: entry.key.endpoint,
            lsp: 0,
            tunnel: 0,
        }),
        problem: (list.is_some() && !entry.is_valid).then_some(UNACCEPTABLE),
        binding: entry.binding,
        policy: Some(PolicyPart {
            key: entry.key,
            headend: own,
            id: entry.id.clone(),
            policy_name: None,
            name: candidate.name.clone(),
            preference: Some(candidate.preference),
        }),
        route: Some(list.map_or(empty, |list| Route::from(&list.segments))),
        hold: 7,
        ..Lsp::default()
    };
    lsp.wanted.priority = 7;
    if let Some(c) = computed {
        lsp.wanted.exclude = c.exclude.clone();
        lsp.wanted.include_any = c.include_any.clone();
        lsp.wanted.include_all = c.include_all.clone();
    }
    lsp
}

impl Client {
    pub fn new(servers: Vec<IpAddr>, own: IpAddr, can_create: bool) -> Self {
        Self {
            servers,
            own,
            can_create,
            peers: BTreeMap::new(),
            lsps: BTreeMap::new(),
            next: 0,
            out: Vec::new(),
            networks: Vec::new(),
        }
    }

    pub fn take_messages(&mut self) -> Vec<(IpAddr, Message)> {
        std::mem::take(&mut self.out)
    }

    /// Tells a server about an LSP.
    fn told(&self, server: IpAddr, id: u32) -> Lsp {
        let local = &self.lsps[&id];
        let mut lsp = local.lsp.clone();
        lsp.id = id;
        lsp.is_delegated = local.controller == Some(server);
        let open = local.open.filter(|(asker, ..)| *asker == server);
        lsp.operation_id = open.map(|(_, number, _)| number);
        lsp
    }

    fn report(&mut self, id: u32) {
        for (server, abilities) in &self.peers {
            if abilities.reports {
                let messages = pack(Kind::Report, [self.told(*server, id)]);
                self.out.extend(messages.into_iter().map(|m| (*server, m)));
            }
        }
    }

    /// Ends an LSP, and says so.
    fn remove(&mut self, id: u32) {
        for (server, abilities) in &self.peers {
            if abilities.reports {
                let mut lsp = self.told(*server, id);
                lsp.is_removed = true;
                lsp.operation = Operation::Down;
                lsp.route = Some(Route::Steps(Vec::new()));
                let messages = pack(Kind::Report, [lsp]);
                self.out.extend(messages.into_iter().map(|m| (*server, m)));
            }
        }
        self.lsps.remove(&id);
    }

    /// Gives LSPs without a server to the first one that takes them. Returns those.
    fn delegate(&mut self, now: Instant) -> Vec<u32> {
        let mut out = Vec::new();
        for (id, local) in &mut self.lsps {
            if !local.wants_server || local.controller.is_some() {
                continue;
            }
            let is_late = local.lost.is_none_or(|(_, at)| now >= at + REDELEGATE);
            let last = local.lost.map(|(server, _)| server);
            let is_created = local.lsp.is_created;
            let mut servers = self.servers.iter().filter(|server| {
                let can = self
                    .peers
                    .get(server)
                    .is_some_and(|p| p.reports && p.updates && p.setups.contains(&local.lsp.setup));
                let is_last = last == Some(**server);
                // Nobody else has asked for an LSP that a server has created.
                can && !local.refused.contains(server) && (is_last || is_late && !is_created)
            });
            if let Some(server) = servers.next() {
                local.controller = Some(*server);
                local.lost = None;
                out.push(*id);
            }
        }
        out
    }

    pub fn up(&mut self, server: IpAddr, abilities: Abilities, now: Instant) {
        let is_told = abilities.reports;
        self.peers.insert(server, abilities);
        if !is_told {
            return;
        }
        let changed = self.delegate(now);
        let mut all: Vec<Lsp> = Vec::new();
        for id in self.lsps.keys() {
            let mut lsp = self.told(server, *id);
            lsp.is_sync = true;
            all.push(lsp);
        }
        // This says that there are no more.
        all.push(Lsp {
            route: Some(Route::Steps(Vec::new())),
            hold: 7,
            ..Lsp::default()
        });
        let messages = pack(Kind::Report, all);
        self.out.extend(messages.into_iter().map(|m| (server, m)));
        for id in changed {
            if self.lsps[&id].controller != Some(server) {
                self.report(id);
            }
        }
    }

    pub fn down(&mut self, server: IpAddr, now: Instant) {
        self.peers.remove(&server);
        for local in self.lsps.values_mut() {
            local.refused.remove(&server);
            if local.controller == Some(server) {
                local.controller = None;
                local.lost = Some((server, now));
            }
            local.open = local.open.filter(|(asker, ..)| *asker != server);
        }
    }

    pub fn tick(&mut self, now: Instant) {
        for id in self.delegate(now) {
            self.report(id);
        }
        let is_over = |local: &Local| {
            let over = local.lost.is_some_and(|(_, at)| now >= at + KEEP);
            over && local.controller.is_none()
        };
        let all = self.lsps.iter().filter(|(_, local)| is_over(local));
        let over: Vec<(u32, bool)> = all.map(|(id, l)| (*id, l.lsp.is_created)).collect();
        for (id, is_created) in over {
            if is_created {
                self.remove(id);
            } else if let Some(local) = self.lsps.get_mut(&id) {
                (local.order, local.lost) = (None, None);
            }
        }
        let is_late = |local: &Local| {
            let open = local.open.as_ref();
            open.is_some_and(|(_, _, since)| now >= *since + SETTLE)
        };
        let all = self.lsps.iter().filter(|(_, local)| is_late(local));
        for id in all.map(|(id, _)| *id).collect::<Vec<_>>() {
            let local = self.lsps.get_mut(&id).expect("exists");
            if local.lsp.operation == Operation::GoingUp {
                local.lsp.operation = Operation::Down;
                local.lsp.problem = Some(UNACCEPTABLE);
            }
            self.report(id);
            self.lsps.get_mut(&id).expect("exists").open = None;
        }
    }

    /// Makes these the only LSPs of a kind, besides those that are still to come.
    fn set(&mut self, all: Vec<(Owner, Lsp, bool)>, is_kind: fn(&Owner) -> bool, now: Instant) {
        let mut seen = BTreeSet::new();
        for (owner, mut lsp, wants_server) in all {
            let mut known = self.lsps.iter_mut();
            let Some((id, local)) = known.find(|(_, local)| local.owner == owner) else {
                let is_taken = |local: &Local| local.lsp.name == lsp.name;
                let id = self.new_id();
                if self.lsps.values().any(is_taken) {
                    // Names have to be unique.
                    lsp.name = lsp.name.map(|name| format!("{name} #{id}"));
                }
                let local = Local {
                    owner,
                    lsp,
                    wants_server,
                    controller: None,
                    lost: None,
                    refused: BTreeSet::new(),
                    open: None,
                    order: None,
                };
                self.lsps.insert(id, local);
                seen.insert(id);
                self.delegate(now);
                self.report(id);
                continue;
            };
            let id = *id;
            seen.insert(id);
            lsp.is_created = local.lsp.is_created;
            lsp.name.clone_from(&local.lsp.name);
            if local.is_changing(&lsp, now) {
                continue;
            }
            let had_server = local.controller.is_some();
            local.wants_server = wants_server || lsp.is_created;
            if !local.wants_server {
                (local.controller, local.lost, local.order) = (None, None, None);
            }
            let has_changed = local.lsp != lsp || local.open.is_some();
            local.lsp = lsp;
            let is_new = self.delegate(now).contains(&id);
            let has_server = self.lsps[&id].controller.is_some();
            if has_changed || is_new || had_server != has_server {
                self.report(id);
                self.lsps.get_mut(&id).expect("exists").open = None;
            }
        }
        let gone = self.lsps.iter().filter(|(id, local)| {
            is_kind(&local.owner) && !seen.contains(id) && !local.lsp.is_created
        });
        for id in gone.map(|(id, _)| *id).collect::<Vec<_>>() {
            self.remove(id);
        }
    }

    pub fn set_tunnels(&mut self, states: &BTreeMap<TunnelName, TunnelState>, now: Instant) {
        let is_ours = |name: &String| {
            let owner = Owner::Created(name.clone());
            self.lsps.values().any(|local| local.owner == owner)
        };
        let all = states.iter().map(|((protocol, name), state)| {
            let owner = match is_ours(name) && !state.is_delegated {
                true => Owner::Created(name.clone()),
                false => Owner::Tunnel((protocol.clone(), name.clone())),
            };
            (owner, of_tunnel(name, state), state.is_delegated)
        });
        let all = all.collect();
        self.set(all, |owner| !matches!(owner, Owner::Policy(_)), now);
    }

    pub fn set_policies(&mut self, entries: &[PolicyEntry], now: Instant) {
        let all = entries.iter().map(|entry| {
            let owner = Owner::Policy((entry.key, entry.id.clone()));
            let is_computed = entry.candidate.computed.is_some();
            (owner, of_policy(self.own, entry), is_computed)
        });
        let all = all.collect();
        self.set(all, |owner| matches!(owner, Owner::Policy(_)), now);
    }

    fn new_id(&mut self) -> u32 {
        loop {
            self.next = self.next % 0xf_ffff + 1;
            if !self.lsps.contains_key(&self.next) {
                return self.next;
            }
        }
    }

    /// The labels for what a server has written
    fn labels(&self, all: &[Sr]) -> Result<Vec<u32>, Problem> {
        let known = |n: &&Arc<TeNetwork>| !n.segments.blocks.is_empty();
        let network = self.networks.iter().find(known);
        let own = network.and_then(|n| n.own);
        let mut at = own;
        let mut out = Vec::new();
        for segment in all {
            let label = match segment {
                Sr::Label(label) => *label,
                _ => {
                    let network = network.ok_or(NO_BLOCK)?;
                    let segments = &network.segments;
                    let blocks = at.or(own).and_then(|r| segments.blocks.get(&r));
                    let index = match segment {
                        Sr::Index(index) => *index,
                        Sr::Target(Target::Router(address)) => {
                            let router = network.owner(*address).ok_or(NOT_RESOLVED)?;
                            *segments.routers.get(&router).ok_or(NOT_RESOLVED)?
                        }
                        Sr::Target(Target::Link(local, remote)) => {
                            let ends = [local, remote].map(|ip| network.owner(*ip));
                            let [Some(from), Some(to)] = ends else {
                                return Err(NOT_RESOLVED);
                            };
                            let label = segments.labels.get(&(from, to));
                            out.push(*label.ok_or(NOT_RESOLVED)?);
                            at = Some(to);
                            continue;
                        }
                        _ => return Err(UNKNOWN_SID),
                    };
                    label_of(blocks.ok_or(NO_BLOCK)?, index).ok_or((10, 17))?
                }
            };
            out.push(label);
            // What the next one is relative to
            at = network.and_then(|network| {
                let segments = &network.segments;
                let router = at.or(own)?;
                let blocks = segments.blocks.get(&router)?;
                let mut routers = segments.routers.iter();
                let node = routers.find(|(_, index)| label_of(blocks, **index) == Some(label));
                let mut links = segments.labels.iter();
                let link = links.find(|((from, _), l)| *from == router && **l == label);
                node.map(|(to, _)| *to)
                    .or_else(|| link.map(|((_, to), _)| *to))
            });
        }
        Ok(out)
    }

    fn segments(&self, route: &Route) -> Result<SegmentList, Problem> {
        let segments = match route {
            Route::Labels(all) => Segments::Labels(self.labels(all)?),
            Route::Sids(all) => Segments::Sids(all.clone()),
            Route::Steps(_) => return Err((21, 2)),
        };
        Ok(SegmentList {
            weight: 1,
            segments,
        })
    }

    /// What an LSP should be like
    fn order(&self, lsp: &Lsp, to: IpAddr) -> Result<(Order, Route), Problem> {
        let route = lsp.route.clone().unwrap_or(Route::Steps(Vec::new()));
        if let Route::Steps(steps) = &route {
            let path = match lsp.is_wanted {
                true => steps.clone(),
                false => Vec::new(),
            };
            let order = Order::Tunnel(TunnelOrder {
                to,
                path,
                wanted: lsp.wanted.clone(),
                hold: lsp.hold,
            });
            return Ok((order, route));
        }
        let list = self.segments(&route)?;
        let route = Route::from(&list.segments);
        let binding = lsp.binding.filter(|binding| *binding != Binding::Any);
        Ok((Order::Segments(list, binding), route))
    }

    /// A message with changes, new LSPs, or those that have to go
    pub fn receive(&mut self, server: IpAddr, message: &Message, now: Instant) {
        for item in lsp::read(message) {
            let result = item.and_then(|lsp| {
                let number = lsp.operation_id;
                let result = match message.kind {
                    Ok(Kind::Update) => self.update(server, lsp, now),
                    _ => self.initiate(server, lsp, now),
                };
                result.map_err(|problem| (number, problem))
            });
            if let Err((number, problem)) = result {
                self.out.push((server, error(number, problem)));
            }
        }
    }

    /// Changes an LSP as its server wants, and says so.
    fn apply(&mut self, id: u32, server: IpAddr, number: u32, change: Change, now: Instant) {
        let local = self.lsps.get_mut(&id).expect("exists");
        let (order, route, wanted, hold) = change;
        if local.lsp.route.as_ref() != Some(&route) || local.lsp.operation == Operation::Down {
            local.lsp.operation = Operation::GoingUp;
        }
        (local.lsp.route, local.lsp.problem) = (Some(route), None);
        (local.lsp.wanted, local.lsp.hold) = (wanted, hold);
        local.order = Some(order);
        local.open = Some((server, number, now));
        self.report(id);
    }

    fn update(&mut self, server: IpAddr, new: Lsp, now: Instant) -> Result<(), Problem> {
        if !self.peers.get(&server).is_some_and(|p| p.updates) {
            return Err(CANNOT_UPDATE);
        }
        let number = new.operation_id.unwrap_or(0);
        let local = self.lsps.get(&new.id).ok_or(UNKNOWN_LSP)?;
        if local.controller != Some(server) {
            return Err(NOT_DELEGATED);
        }
        if !new.is_delegated {
            // The server does not want it any more.
            let local = self.lsps.get_mut(&new.id).expect("exists");
            local.controller = None;
            local.refused.insert(server);
            local.open = Some((server, number, now));
            let since = match local.lsp.is_created {
                true => now,
                // Others can have it right away.
                false => now.checked_sub(REDELEGATE).unwrap_or(now),
            };
            local.lost = Some((server, since));
            self.delegate(now);
            self.report(new.id);
            self.lsps.get_mut(&new.id).expect("exists").open = None;
            return Ok(());
        }
        let to = local.lsp.ends.map_or(self.own, |ends| ends.to);
        let mut wanted = local.lsp.wanted.clone();
        let (mut order, route) = self.order(&new, to)?;
        if let Order::Segments(_, binding @ None) = &mut order
            && let Some(Order::Segments(_, old)) = &local.order
        {
            *binding = *old;
        }
        let is_same_kind = matches!(
            (&order, &local.owner),
            (Order::Tunnel(_), Owner::Tunnel(_) | Owner::Created(_))
                | (Order::Segments(..), Owner::Policy(_))
        );
        if !is_same_kind {
            return Err((21, 2));
        }
        if let Order::Tunnel(order) = &order {
            wanted = order.wanted.clone();
        }
        let hold = new.hold;
        self.apply(new.id, server, number, (order, route, wanted, hold), now);
        Ok(())
    }

    fn initiate(&mut self, server: IpAddr, mut new: Lsp, now: Instant) -> Result<(), Problem> {
        let is_able = self.peers.get(&server).is_some_and(|p| p.creates);
        if !self.can_create || !is_able {
            return Err(NOT_CAPABLE);
        }
        let number = new.operation_id.unwrap_or(0);
        let is_theirs = |local: &Local| local.lsp.is_created && local.controller == Some(server);
        if new.is_removed && new.id == 0 {
            let all = self.lsps.iter().filter(|(_, local)| is_theirs(local));
            for id in all.map(|(id, _)| *id).collect::<Vec<_>>() {
                self.lsps.get_mut(&id).expect("exists").open = Some((server, number, now));
                self.remove(id);
            }
            return Ok(());
        }
        if new.id != 0 {
            let local = self.lsps.get_mut(&new.id).ok_or(UNKNOWN_LSP)?;
            if !local.lsp.is_created {
                return Err(NOT_CREATED);
            }
            if new.is_removed {
                if local.controller != Some(server) {
                    return Err(NOT_DELEGATED);
                }
                local.open = Some((server, number, now));
                self.remove(new.id);
                return Ok(());
            }
            if new.route.is_some() {
                return Err(HAS_NUMBER);
            }
            // The server wants one that nobody controls any more.
            if local.controller.is_some_and(|other| other != server) {
                return Err(NOT_DELEGATED);
            }
            (local.controller, local.lost) = (Some(server), None);
            local.refused.clear();
            local.open = Some((server, number, now));
            self.report(new.id);
            self.lsps.get_mut(&new.id).expect("exists").open = None;
            return Ok(());
        }
        let name = new.name.clone().ok_or(NO_NAME)?;
        if self
            .lsps
            .values()
            .any(|l| l.lsp.name.as_ref() == Some(&name))
        {
            return Err(NAME_IN_USE);
        }
        if self.lsps.values().filter(|l| l.lsp.is_created).count() >= MAX_CREATED {
            return Err(TOO_MANY);
        }
        let end = new.policy.as_ref().map(|policy| policy.key.endpoint);
        let end = end.or(new.ends.map(|ends| ends.to)).ok_or((6, 3))?;
        new.is_wanted = true;
        let id = self.new_id();
        let (order, route) = self.order(&new, end)?;
        if route.is_empty() {
            return Err(IS_UNACCEPTABLE);
        }
        let owner = match &order {
            Order::Tunnel(order) => {
                let is_v4 = |ip: IpAddr| ip.is_ipv4();
                if !is_v4(end) || !order.path.iter().all(|step| is_v4(step.address)) {
                    return Err(IS_UNACCEPTABLE);
                }
                Owner::Created(name)
            }
            Order::Segments(..) => {
                let part = new.policy.get_or_insert(PolicyPart {
                    // No route has this color: packets come with the binding label.
                    key: PolicyKey {
                        color: 0,
                        endpoint: end,
                    },
                    headend: self.own,
                    id: CandidateId {
                        origin: PolicyOrigin::Pcep,
                        originator: (0, server),
                        discriminator: id,
                    },
                    policy_name: None,
                    name: Some(name),
                    preference: None,
                });
                part.id.origin = PolicyOrigin::Pcep;
                Owner::Policy((part.key, part.id.clone()))
            }
        };
        if self.lsps.values().any(|local| local.owner == owner) {
            return Err(IS_UNACCEPTABLE);
        }
        let from = new.ends.map_or(self.own, |ends| ends.from);
        new.ends = Some(Ends {
            from,
            to: end,
            lsp: 0,
            tunnel: 0,
        });
        (new.is_created, new.operation) = (true, Operation::GoingUp);
        new.operation_id = None;
        let wanted = new.wanted.clone();
        let hold = new.hold;
        let local = Local {
            owner,
            lsp: new,
            wants_server: true,
            controller: Some(server),
            lost: None,
            refused: BTreeSet::new(),
            open: None,
            order: None,
        };
        self.lsps.insert(id, local);
        self.apply(id, server, number, (order, route, wanted, hold), now);
        Ok(())
    }

    pub fn orders(&self) -> Orders {
        let mut out = Orders::default();
        for local in self.lsps.values() {
            let Some(order) = &local.order else {
                continue;
            };
            match (&local.owner, order) {
                (Owner::Tunnel(name), Order::Tunnel(order)) => {
                    out.changed.insert(name.clone(), order.clone());
                }
                (Owner::Created(name), Order::Tunnel(order)) => {
                    out.created.insert(name.clone(), order.clone());
                }
                (Owner::Policy(id), Order::Segments(list, binding)) if local.lsp.is_created => {
                    let part = local.lsp.policy.as_ref();
                    let preference = part.and_then(|part| part.preference);
                    let candidate = Candidate {
                        name: local.lsp.name.clone(),
                        preference: preference.unwrap_or(Candidate::DEFAULT_PREFERENCE),
                        binding: binding.unwrap_or_default(),
                        binding_only: binding.is_some(),
                        drop_if_invalid: false,
                        lists: vec![list.clone()],
                        computed: None,
                    };
                    out.candidates.insert(id.clone(), candidate);
                }
                (Owner::Policy(id), Order::Segments(list, _)) => {
                    out.segments.insert(id.clone(), vec![list.clone()]);
                }
                _ => {}
            }
        }
        out
    }

    pub fn rows(&self) -> Vec<Vec<String>> {
        let rows = self.lsps.iter().map(|(id, local)| {
            let server = local.controller.map_or("-".into(), |ip| ip.to_string());
            row(id, "this router", &local.lsp, server)
        });
        rows.collect()
    }
}

type Change = (Order, Route, iris_core::Constraints, u8);

/// An LSP for people to read
pub fn row(id: &u32, at: &str, lsp: &Lsp, server: String) -> Vec<String> {
    let path: Vec<String> = match lsp.route.as_ref() {
        Some(Route::Steps(all)) => all.iter().map(|s| s.address.to_string()).collect(),
        Some(Route::Labels(all)) => {
            let label = |s: &Sr| match s {
                Sr::Label(label) => label.to_string(),
                Sr::Index(index) => format!("index {index}"),
                Sr::Target(target) => format!("{target:?}"),
            };
            all.iter().map(label).collect()
        }
        Some(Route::Sids(all)) => all.iter().map(|s| s.address.to_string()).collect(),
        None => Vec::new(),
    };
    let state = match lsp.operation {
        Operation::Down => "down",
        Operation::Up => "up",
        Operation::Active => "in use",
        Operation::GoingDown => "going down",
        Operation::GoingUp => "starting",
    };
    let to = match (&lsp.policy, lsp.ends) {
        (Some(policy), _) => policy.key.to_string(),
        (None, Some(ends)) => ends.to.to_string(),
        (None, None) => String::new(),
    };
    vec![
        at.into(),
        id.to_string(),
        lsp.name.clone().unwrap_or_default(),
        to,
        path.join(" "),
        state.into(),
        server,
    ]
}
