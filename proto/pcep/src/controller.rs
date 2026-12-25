//! The LSPs of others that we know as a server: gives those that we may control the best paths,
//! and creates more (RFC 8231, RFC 8281)

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iris_core::{CandidateId, Constraints, PolicyKey, PolicyOrigin, TeNetwork};

use crate::client::row;
use crate::lsp::{self, Abilities, Ends, Lsp, PolicyPart, Route, Setup, error, pack};
use crate::packet::{Kind, Message};
use crate::request::Request;

/// How long a client has for a change before we try again
const RETRY: Duration = Duration::from_secs(60);
/// How long a new path has to stay before there can be an even better one
const PAUSE: Duration = Duration::from_secs(5);
const MAX_LSPS: usize = 100_000;

/// An LSP that a client should have
#[derive(Debug, Clone, PartialEq)]
pub struct Wanted {
    pub name: String,
    pub client: IpAddr,
    /// The address of the client if there is none
    pub from: Option<IpAddr>,
    pub to: IpAddr,
    pub setup: Setup,
    pub wanted: Constraints,
    pub hold: u8,
    /// Where it has to lead through
    pub via: Vec<IpAddr>,
    /// The routes that take it, and its preference among the paths for them
    pub color: Option<u32>,
    pub preference: Option<u32>,
}

/// An LSP of a client
struct Remote {
    lsp: Lsp,
    /// The path that we have sent, and when
    sent: Option<(u32, Route, Instant)>,
    /// The client does not want what we have sent.
    is_refused: bool,
    /// We have told the client that we do not want to control it.
    is_returned: bool,
}

#[derive(Default)]
struct Peer {
    abilities: Abilities,
    /// Whether we know all its LSPs
    is_synced: bool,
    lsps: BTreeMap<u32, Remote>,
    /// New LSPs that it does not have yet, with the operations and why there are none
    asked: BTreeMap<String, (u32, Instant)>,
    next: u32,
}

pub struct Controller {
    wanted: Vec<Wanted>,
    peers: BTreeMap<IpAddr, Peer>,
    /// Why LSPs of ours are not there
    problems: BTreeMap<String, String>,
    out: Vec<(IpAddr, Message)>,
}

impl Peer {
    fn number(&mut self) -> u32 {
        // The lowest and the highest one have a meaning.
        self.next = self.next % (u32::MAX - 1) + 1;
        self.next
    }

    fn can(&self, setup: Setup) -> bool {
        self.abilities.setups.contains(&setup)
    }
}

fn same(a: Option<&Route>, b: &Route) -> bool {
    match (a, b) {
        // Clients do not always say what they know about a segment.
        (Some(Route::Sids(a)), Route::Sids(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.address == b.address)
        }
        (a, b) => a == Some(b),
    }
}

/// What the path of an LSP has to be like
fn request(lsp: &Lsp, client: IpAddr, depth: Option<u8>) -> Option<Request> {
    let policy = lsp.policy.as_ref();
    let from = lsp.ends.map(|ends| ends.from);
    let from = from.or(policy.map(|policy| policy.headend));
    let to = policy.map(|policy| policy.key.endpoint);
    let to = to.or(lsp.ends.map(|ends| ends.to))?;
    let mut out = Request::new(from.unwrap_or(client), to, lsp.setup);
    out.wanted = lsp.wanted.clone();
    out.depth = depth;
    if let Some(Route::Steps(steps)) = &lsp.route
        && matches!(lsp.operation, lsp::Operation::Up | lsp::Operation::Active)
    {
        let path = steps.iter().map(|step| step.address).collect();
        out.replaces = Some((path, lsp.wanted.bandwidth));
    }
    Some(out)
}

impl Wanted {
    fn request(&self, depth: Option<u8>) -> Request {
        let from = self.from.unwrap_or(self.client);
        let mut out = Request::new(from, self.to, self.setup);
        out.wanted = self.wanted.clone();
        out.include.clone_from(&self.via);
        out.depth = depth;
        out
    }

    fn lsp(&self, number: u32, route: Route, index: usize) -> Lsp {
        let from = self.from.unwrap_or(self.client);
        let policy = self.color.map(|color| PolicyPart {
            key: PolicyKey {
                color,
                endpoint: self.to,
            },
            headend: from,
            id: CandidateId {
                origin: PolicyOrigin::Pcep,
                originator: (0, IpAddr::from([0; 4])),
                discriminator: index as u32 + 1,
            },
            policy_name: None,
            name: Some(self.name.clone()),
            preference: self.preference,
        });
        Lsp {
            operation_id: Some(number),
            setup: self.setup,
            is_delegated: true,
            is_wanted: true,
            is_created: true,
            name: Some(self.name.clone()),
            ends: Some(Ends {
                from,
                to: self.to,
                lsp: 0,
                tunnel: 0,
            }),
            policy,
            route: Some(route),
            wanted: self.wanted.clone(),
            hold: self.hold,
            ..Lsp::default()
        }
    }
}

/// Whether the path that an LSP has is as good as another one
fn is_good(request: &Request, metric: u32, networks: &[Arc<TeNetwork>]) -> bool {
    let Some((path, bandwidth)) = &request.replaces else {
        return false;
    };
    let mut seen = networks.iter().filter_map(|n| n.seen_from(request.from));
    seen.any(|network| {
        let network = network.without(path, *bandwidth);
        let cost = network.cost_within(path, &request.wanted);
        let reaches = path.last().and_then(|ip| network.owner(*ip)) == network.owner(request.to);
        reaches && request.include.is_empty() && cost.is_some_and(|cost| cost <= metric)
    })
}

impl Controller {
    pub fn new(wanted: Vec<Wanted>) -> Self {
        Self {
            wanted,
            peers: BTreeMap::new(),
            problems: BTreeMap::new(),
            out: Vec::new(),
        }
    }

    pub fn take_messages(&mut self) -> Vec<(IpAddr, Message)> {
        std::mem::take(&mut self.out)
    }

    pub fn up(&mut self, client: IpAddr, abilities: Abilities) {
        let peer = Peer {
            abilities,
            ..Peer::default()
        };
        self.peers.insert(client, peer);
    }

    pub fn down(&mut self, client: IpAddr) {
        self.peers.remove(&client);
    }

    /// How many labels a client can use
    pub fn depth(&self, client: IpAddr) -> Option<u8> {
        self.peers.get(&client)?.abilities.depth
    }

    /// Takes a report. `Err` if the session has to end.
    pub fn report(&mut self, client: IpAddr, message: &Message) -> Result<(), Message> {
        const NO_REPORTS: (u8, u8) = (19, 5);
        const NO_ENDS: (u8, u8) = (6, 11);
        let Some(peer) = self.peers.get_mut(&client) else {
            return Ok(());
        };
        if !peer.abilities.reports {
            self.out.push((client, error(None, NO_REPORTS)));
            return Ok(());
        }
        for item in lsp::read(message) {
            let mut lsp = match item {
                Ok(lsp) => lsp,
                Err((number, problem)) => {
                    self.out.push((client, error(number, problem)));
                    continue;
                }
            };
            if lsp.id == 0 {
                peer.is_synced |= !lsp.is_sync;
                continue;
            }
            if lsp.is_removed {
                peer.lsps.remove(&lsp.id);
                continue;
            }
            if lsp.setup == Setup::Rsvp && lsp.ends.is_none() {
                return Err(error(lsp.operation_id, NO_ENDS));
            }
            if let Some(name) = &lsp.name {
                peer.asked.remove(name);
                self.problems.remove(name);
            }
            // Somebody who does not mark the first ones has no others.
            peer.is_synced |= !lsp.is_sync;
            let old = peer.lsps.remove(&lsp.id);
            if let Some(old) = &old {
                // Later reports need not have all of it.
                lsp.name = lsp.name.or(old.lsp.name.clone());
                lsp.policy = lsp.policy.or(old.lsp.policy.clone());
                lsp.ends = lsp.ends.or(old.lsp.ends);
                lsp.binding = lsp.binding.or(old.lsp.binding);
            }
            if peer.lsps.len() >= MAX_LSPS {
                continue;
            }
            let sent = old.as_ref().and_then(|old| old.sent.clone());
            let remote = Remote {
                sent: sent.filter(|_| lsp.is_delegated),
                is_refused: old.as_ref().is_some_and(|old| old.is_refused),
                is_returned: old.is_some_and(|old| old.is_returned),
                lsp,
            };
            peer.lsps.insert(remote.lsp.id, remote);
        }
        Ok(())
    }

    /// Takes the errors about what we have sent. Returns the names of the LSPs.
    pub fn failed(&mut self, client: IpAddr, message: &Message, now: Instant) -> Vec<String> {
        let (numbers, (kind, value)) = lsp::read_error(message);
        let Some(peer) = self.peers.get_mut(&client) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (name, (number, since)) in &mut peer.asked {
            if numbers.contains(number) {
                *since = now;
                let problem = format!("the client refuses it: error {kind}/{value}");
                self.problems.insert(name.clone(), problem);
                out.push(name.clone());
            }
        }
        for remote in peer.lsps.values_mut() {
            let number = remote.sent.as_ref().map(|(number, ..)| number);
            if number.is_some_and(|number| numbers.contains(number)) {
                remote.is_refused = true;
                out.extend(remote.lsp.name.clone());
            }
        }
        out
    }

    /// Looks for better paths and for LSPs that should be there.
    pub fn compute(&mut self, networks: &[Arc<TeNetwork>], now: Instant) {
        for (client, peer) in &mut self.peers {
            if !peer.is_synced {
                continue;
            }
            for (index, wanted) in self.wanted.iter().enumerate() {
                let is_named = |r: &Remote| r.lsp.name.as_ref() == Some(&wanted.name);
                if wanted.client != *client || peer.lsps.values().any(is_named) {
                    continue;
                }
                let is_open = peer.asked.get(&wanted.name);
                if is_open.is_some_and(|(_, since)| now < *since + RETRY) {
                    continue;
                }
                let found = if !peer.abilities.creates || !peer.can(wanted.setup) {
                    Err("the client cannot do that")
                } else {
                    let request = wanted.request(peer.abilities.depth);
                    let found = request.solve(networks, &[]);
                    found.map_err(|_| "there is no path that fits")
                };
                match found {
                    Ok(found) if !found.route.is_empty() => {
                        let number = peer.number();
                        let lsp = wanted.lsp(number, found.route, index);
                        let messages = pack(Kind::Initiate, [lsp]);
                        self.out.extend(messages.into_iter().map(|m| (*client, m)));
                        peer.asked.insert(wanted.name.clone(), (number, now));
                    }
                    Ok(_) => {}
                    Err(problem) => {
                        self.problems.insert(wanted.name.clone(), problem.into());
                    }
                }
            }
            if !peer.abilities.updates {
                continue;
            }
            for id in peer.lsps.keys().copied().collect::<Vec<_>>() {
                peer.look_at(id, *client, &self.wanted, networks, now, &mut self.out);
            }
        }
    }

    /// Clients that should have LSPs but are not there have no entries.
    pub fn rows(&self) -> Vec<Vec<String>> {
        let mut out = Vec::new();
        for (client, peer) in &self.peers {
            for (id, remote) in &peer.lsps {
                let server = match remote.lsp.is_delegated {
                    true => "this server",
                    false => "-",
                };
                out.push(row(id, &client.to_string(), &remote.lsp, server.into()));
            }
        }
        for wanted in &self.wanted {
            if let Some(problem) = self.problems.get(&wanted.name) {
                let end = wanted.to.to_string();
                out.push(vec![
                    wanted.client.to_string(),
                    "-".into(),
                    wanted.name.clone(),
                    end,
                    String::new(),
                    problem.clone(),
                    "this server".into(),
                ]);
            }
        }
        out
    }
}

impl Peer {
    fn look_at(
        &mut self,
        id: u32,
        client: IpAddr,
        wanted: &[Wanted],
        networks: &[Arc<TeNetwork>],
        now: Instant,
        out: &mut Vec<(IpAddr, Message)>,
    ) {
        let depth = self.abilities.depth;
        let lsp = &self.lsps[&id].lsp;
        let ours = wanted
            .iter()
            .find(|w| w.client == client && lsp.name.as_ref() == Some(&w.name));
        if !lsp.is_delegated {
            // One that nobody controls may be from the time before we were gone.
            let sent = self.lsps[&id].sent.as_ref();
            let is_due = sent.is_none_or(|(.., since)| now >= *since + RETRY);
            if lsp.is_created && ours.is_some() && is_due && self.abilities.creates {
                let number = self.number();
                let remote = self.lsps.get_mut(&id).expect("exists");
                let lsp = Lsp {
                    operation_id: Some(number),
                    setup: remote.lsp.setup,
                    id,
                    is_delegated: true,
                    ..Lsp::default()
                };
                let messages = pack(Kind::Initiate, [lsp]);
                out.extend(messages.into_iter().map(|m| (client, m)));
                remote.sent = Some((number, Route::Steps(Vec::new()), now));
            }
            return;
        }
        let mut new = Lsp {
            setup: lsp.setup,
            id,
            is_wanted: true,
            route: lsp.route.clone(),
            wanted: lsp.wanted.clone(),
            hold: lsp.hold,
            ..Lsp::default()
        };
        // Some clients say that servers have created all their LSPs, and keep to it.
        let is_returned = lsp.is_created && ours.is_none() && !self.lsps[&id].is_returned;
        if is_returned {
            // Not in the configuration any more: it ends if nobody else wants it.
            new.route = new.route.or(Some(Route::Steps(Vec::new())));
        } else {
            let request = match ours {
                Some(ours) => {
                    new.wanted = ours.wanted.clone();
                    new.hold = ours.hold;
                    let old = request(lsp, client, depth);
                    let mut new = ours.request(depth);
                    new.replaces = old.and_then(|old| old.replaces);
                    new
                }
                None => match request(lsp, client, depth) {
                    Some(request) => request,
                    None => return,
                },
            };
            let Ok(found) = request.solve(networks, &[]) else {
                return;
            };
            let is_same = same(lsp.route.as_ref(), &found.route);
            if found.route.is_empty() || is_same || is_good(&request, found.metric, networks) {
                return;
            }
            let remote = &self.lsps[&id];
            if let Some((_, route, since)) = &remote.sent {
                let is_same = *route == found.route;
                let is_refused = is_same && remote.is_refused;
                let pause = if is_same || is_refused { RETRY } else { PAUSE };
                if now < *since + pause {
                    return;
                }
            }
            new.is_delegated = true;
            new.route = Some(found.route);
        }
        let number = self.number();
        new.operation_id = Some(number);
        let remote = self.lsps.get_mut(&id).expect("exists");
        remote.is_refused = false;
        remote.is_returned |= is_returned;
        if let Some(route) = &new.route {
            remote.sent = Some((number, route.clone(), now));
        }
        // Until the client says something else
        remote.lsp.is_delegated = new.is_delegated;
        let messages = pack(Kind::Update, [new]);
        out.extend(messages.into_iter().map(|m| (client, m)));
    }
}
