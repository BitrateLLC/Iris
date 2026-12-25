//! The shortest paths of a level (ISO 10589 annex C.2, RFC 1195 annex C)

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::Ipv4Addr;

use crate::database::Database;
use crate::packet::{
    BASE, FLAG_ATTACHED, FLAG_OVERLOAD, IPV4, Link, Mac, Node, Reachable, SubTlv,
    TOPOLOGY_ATTACHED, TOPOLOGY_MASK, TOPOLOGY_OVERLOAD, Tlv, UNUSABLE,
};

/// What a node says in all of its LSPs
#[derive(Debug, Clone, Default)]
pub struct Said {
    pub links: Vec<(u16, Link)>,
    pub reachable: Vec<(u16, Reachable)>,
    pub areas: Vec<Vec<u8>>,
    pub protocols: Vec<u8>,
    /// With the flags of each. Empty: only the base topology
    pub topologies: Vec<u16>,
    pub hostname: Option<String>,
    pub router_id: Option<Ipv4Addr>,
    pub capabilities: Vec<(Ipv4Addr, Vec<SubTlv>)>,
    flags: u8,
}

impl Said {
    /// Whether nothing should go through it
    fn is_overloaded(&self, topology: u16) -> bool {
        self.has(topology, FLAG_OVERLOAD, TOPOLOGY_OVERLOAD)
    }

    /// Whether it leads to other areas
    pub fn is_attached(&self, topology: u16) -> bool {
        self.has(topology, FLAG_ATTACHED, TOPOLOGY_ATTACHED)
    }

    fn has(&self, topology: u16, flag: u8, bit: u16) -> bool {
        let mut own = self.topologies.iter();
        match own.find(|t| **t & TOPOLOGY_MASK == topology) {
            Some(own) if topology != BASE => own & bit != 0,
            _ => self.flags & flag != 0,
        }
    }

    pub fn is_in(&self, topology: u16) -> bool {
        let mut own = self.topologies.iter();
        own.any(|t| *t & TOPOLOGY_MASK == topology) || topology == BASE
    }
}

pub type Network = BTreeMap<Node, Said>;

/// What all nodes say. Those whose first LSP is missing say nothing (ISO 10589 7.2.5).
pub fn read(db: &Database) -> Network {
    let mut out = Network::new();
    for (id, stored) in db.lsps.iter().filter(|(_, stored)| !stored.is_purged()) {
        if id.part == 0 {
            let said = Said {
                flags: stored.lsp.flags,
                ..Said::default()
            };
            out.insert(id.node, said);
        }
        let Some(said) = out.get_mut(&id.node) else {
            continue;
        };
        for tlv in &stored.lsp.tlvs {
            match tlv {
                Tlv::Links(topology, all) => {
                    said.links
                        .extend(all.iter().map(|l| (*topology, l.clone())));
                }
                Tlv::Reachable(topology, all) => {
                    let all = all.iter().map(|r| (*topology, r.clone()));
                    said.reachable.extend(all);
                }
                Tlv::Areas(all) => said.areas.extend(all.iter().cloned()),
                Tlv::Protocols(all) => said.protocols.extend(all),
                Tlv::Topologies(all) => said.topologies.extend(all),
                Tlv::Hostname(name) => said.hostname = Some(name.clone()),
                Tlv::RouterId(id) => said.router_id = Some(*id),
                Tlv::Capability(id, subs) => said.capabilities.push((*id, subs.clone())),
                _ => {}
            }
        }
    }
    for (node, said) in &mut out {
        // RFC 1195 5.2: no TLV means that there is only CLNP, but nobody does that any more.
        if said.protocols.is_empty() && node.circuit == 0 {
            said.protocols.push(IPV4);
        }
    }
    out
}

/// A neighbor, by its interface
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hop {
    pub index: u32,
    pub mac: Mac,
}

/// Where paths begin
#[derive(Debug, Clone)]
pub struct Start {
    pub to: Node,
    pub metric: u32,
    pub index: u32,
    /// The neighbors there, one if it is a link
    pub neighbors: Vec<(Node, Hop)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Path {
    pub cost: u32,
    pub hops: BTreeSet<Hop>,
    /// For our own networks: the interface to them
    through: BTreeSet<u32>,
}

type Queue = BinaryHeap<Reverse<(u32, Node)>>;

/// Remembers a path if it is better than what is known, or as good.
fn add(out: &mut BTreeMap<Node, Path>, queue: &mut Queue, to: Node, new: Path) {
    let old = out.entry(to).or_insert(Path {
        cost: u32::MAX,
        ..Path::default()
    });
    let before = (old.cost, old.hops.len(), old.through.len());
    if new.cost < old.cost {
        *old = new;
    } else if new.cost == old.cost {
        old.hops.extend(new.hops);
        old.through.extend(new.through);
    }
    if before != (old.cost, old.hops.len(), old.through.len()) {
        queue.push(Reverse((old.cost, to)));
    }
}

/// The paths from `own` to all nodes. `cost` says what a link costs, or that it is not to be used.
pub fn paths(
    network: &Network,
    own: Node,
    starts: &[Start],
    topology: u16,
    cost: impl Fn(Node, &Link) -> Option<u32>,
) -> BTreeMap<Node, Path> {
    let topology_of = |node: Node| if node.circuit == 0 { topology } else { BASE };
    let has_link = |from: Node, to: Node| {
        let said = network.get(&from);
        said.is_some_and(|said| {
            let mut links = said.links.iter();
            links.any(|(t, l)| *t == topology_of(from) && l.to == to)
        })
    };
    let mut out: BTreeMap<Node, Path> = BTreeMap::new();
    out.insert(own, Path::default());
    let mut queue = Queue::new();
    for start in starts.iter().filter(|s| has_link(s.to, own)) {
        let is_network = start.to.circuit != 0;
        let hops = start.neighbors.iter().filter(|_| !is_network);
        let path = Path {
            cost: start.metric,
            hops: hops.map(|(_, hop)| *hop).collect(),
            through: is_network.then_some(start.index).into_iter().collect(),
        };
        add(&mut out, &mut queue, start.to, path);
    }
    while let Some(Reverse((at_cost, at))) = queue.pop() {
        let path = out[&at].clone();
        let Some(said) = network
            .get(&at)
            .filter(|_| path.cost == at_cost && at != own)
        else {
            continue;
        };
        if at.circuit == 0 && (said.is_overloaded(topology) || !said.is_in(topology)) {
            continue;
        }
        for (_, link) in said.links.iter().filter(|(t, _)| *t == topology_of(at)) {
            let Some(cost) = cost(at, link).filter(|_| link.metric != UNUSABLE) else {
                continue;
            };
            if link.to == own || !has_link(link.to, at) {
                continue;
            }
            // Behind one of our own networks, the neighbor itself is the next hop.
            let direct = starts.iter().filter(|s| path.through.contains(&s.index));
            let direct = direct.flat_map(|s| &s.neighbors);
            let direct = direct.filter(|(node, _)| *node == link.to);
            let mut hops = path.hops.clone();
            hops.extend(direct.map(|(_, hop)| *hop));
            let new = Path {
                cost: path.cost.saturating_add(cost),
                hops,
                through: BTreeSet::new(),
            };
            if !new.hops.is_empty() {
                add(&mut out, &mut queue, link.to, new);
            }
        }
    }
    out
}
