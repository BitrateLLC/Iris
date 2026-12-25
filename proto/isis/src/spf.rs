//! The shortest paths of a level (ISO 10589 annex C.2, RFC 1195 annex C)

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{Ipv4Addr, Ipv6Addr};

use iris_types::te::SidRange;

use crate::database::Database;
use crate::packet::{
    BASE, FLAG_ATTACHED, FLAG_OVERLOAD, IPV4, Link, Locator, Mac, Node, Reachable, SubTlv,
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
    pub addresses_v6: Vec<Ipv6Addr>,
    pub capabilities: Vec<(Ipv4Addr, Vec<SubTlv>)>,
    pub locators: Vec<(u16, Locator)>,
    pub ranges: Vec<SidRange>,
    pub risks: Vec<Risks>,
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

    /// A router has one link to a network, but what there is to say about it may not fit into one
    /// TLV.
    fn add_link(&mut self, topology: u16, link: &Link) {
        let is_same = |(t, l): &&mut (u16, Link)| {
            (*t, l.to, l.metric) == (topology, link.to, link.metric) && l.to.circuit != 0
        };
        match self.links.iter_mut().find(is_same) {
            Some((_, known)) => known.subs.extend(link.subs.iter().cloned()),
            None => self.links.push((topology, link.clone())),
        }
    }

    pub fn is_in(&self, topology: u16) -> bool {
        let mut own = self.topologies.iter();
        own.any(|t| *t & TOPOLOGY_MASK == topology) || topology == BASE
    }
}

/// Of a link to a node: the applications that they are for, its addresses, and the groups
pub type Risks = (Node, Vec<u8>, Vec<SubTlv>, Vec<u32>);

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
                    for link in all {
                        said.add_link(*topology, link);
                    }
                }
                Tlv::Reachable(topology, all) => {
                    let all = all.iter().map(|r| (*topology, r.clone()));
                    said.reachable.extend(all);
                }
                Tlv::Areas(all) => said.areas.extend(all.iter().cloned()),
                Tlv::Protocols(all) => said.protocols.extend(all),
                Tlv::Topologies(all) => said.topologies.extend(all),
                Tlv::AddressesV6(all) => said.addresses_v6.extend(all),
                Tlv::Hostname(name) => said.hostname = Some(name.clone()),
                Tlv::RouterId(id) => said.router_id = Some(*id),
                Tlv::Capability(id, subs) => said.capabilities.push((*id, subs.clone())),
                Tlv::Locators(topology, all) => {
                    let all = all.iter().map(|l| (*topology, l.clone()));
                    said.locators.extend(all);
                }
                Tlv::Binding(range) => said.ranges.push(range.clone()),
                Tlv::Risks(to, applications, subs, risks) => {
                    let new = (*to, applications.clone(), subs.clone(), risks.clone());
                    said.risks.push(new);
                }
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

/// Whether a node has a link to another one in a topology, which networks know nothing about
fn has_link(network: &Network, topology: u16, from: Node, to: Node) -> bool {
    let topology = if from.circuit == 0 { topology } else { BASE };
    let said = network.get(&from);
    said.is_some_and(|said| {
        let mut links = said.links.iter();
        links.any(|(t, l)| *t == topology && l.to == to)
    })
}

/// The links that paths can use, as in [`paths`]
pub fn edges(
    network: &Network,
    topology: u16,
    cost: impl Fn(Node, &Link) -> Option<u32>,
) -> BTreeMap<Node, Vec<(Node, u32)>> {
    let mut out = BTreeMap::new();
    for (from, said) in network {
        let is_router = from.circuit == 0;
        if is_router && (said.is_overloaded(topology) || !said.is_in(topology)) {
            continue;
        }
        let topology_here = if is_router { topology } else { BASE };
        let links = said.links.iter().filter(|(t, link)| {
            let is_usable = *t == topology_here && link.metric != UNUSABLE;
            is_usable && has_link(network, topology, link.to, *from)
        });
        let links = links.filter_map(|(_, link)| Some((link.to, cost(*from, link)?)));
        out.insert(*from, links.collect());
    }
    out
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
    let has_link = |from: Node, to: Node| has_link(network, topology, from, to);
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
