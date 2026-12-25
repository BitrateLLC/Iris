//! From paths to routes (RFC 1195, RFC 5302, RFC 7775)

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use iris_types::Nexthop;

use crate::engine::{Engine, nearest};
use crate::originate::SUB_TAG;
use crate::packet::{BASE, MAX_PATH, Node, System, TOPOLOGY_V6};
use crate::spf::{Hop, paths, read};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// 0 for level 1
    pub level: usize,
    pub metric: u32,
    pub hops: Vec<Nexthop>,
    pub from: System,
    pub is_down: bool,
    pub is_external: bool,
    /// Towards a router that leads to other areas
    pub is_default: bool,
    pub tag: Option<u32>,
}

impl Route {
    /// The lower, the better.
    fn rank(&self) -> (bool, bool, bool, usize, u32) {
        let is_leaked = self.level == 0 && self.is_down;
        let level = if self.is_down { 0 } else { self.level };
        (self.is_default, is_leaked, self.is_down, level, self.metric)
    }
}

impl Engine {
    fn topologies(&self) -> BTreeSet<u16> {
        let v6 = self.cfg.multi_topology.then_some(TOPOLOGY_V6);
        [BASE].into_iter().chain(v6).collect()
    }

    pub(crate) fn run_spf(&mut self, number: usize) {
        let own = Node::router(self.system);
        let Some(level) = &self.levels[number] else {
            return;
        };
        let network = read(&level.db);
        let all = self.topologies().into_iter().map(|topology| {
            let starts = self.starts(number, topology);
            let cost = |_, link: &crate::packet::Link| Some(link.metric);
            (topology, paths(&network, own, &starts, topology, cost))
        });
        let all = all.collect();
        if let Some(level) = &mut self.levels[number] {
            level.network = network;
            level.paths = all;
        }
    }

    pub(crate) fn next_hop(&self, hop: Hop, is_v6: bool) -> Option<Nexthop> {
        let circuit = self.circuits.get(&hop.index)?;
        let adjacency = circuit.adjacency(hop.mac).next()?;
        let gateway = match is_v6 {
            true => IpAddr::V6(adjacency.address_v6?),
            false => IpAddr::V4(nearest(circuit, adjacency)?),
        };
        let mut networks = circuit.networks.iter();
        let is_near = is_v6 || networks.any(|net| net.contains(&gateway));
        Some(Nexthop {
            onlink: !is_near,
            ..Nexthop::via_dev(gateway, circuit.name.clone())
        })
    }

    pub(crate) fn collect_routes(&self) -> BTreeMap<IpNet, Route> {
        let mut out: BTreeMap<IpNet, Route> = BTreeMap::new();
        let mut add = |prefix: IpNet, new: Route| {
            if new.hops.is_empty() || new.metric > MAX_PATH {
                return;
            }
            let Some(old) = out.get_mut(&prefix) else {
                out.insert(prefix, new);
                return;
            };
            match new.rank().cmp(&old.rank()) {
                std::cmp::Ordering::Less => *old = new,
                std::cmp::Ordering::Equal => {
                    let more = new.hops.into_iter().filter(|h| !old.hops.contains(h));
                    let more: Vec<_> = more.collect();
                    old.hops.extend(more);
                }
                std::cmp::Ordering::Greater => {}
            }
        };
        for (number, level) in self.levels.iter().enumerate() {
            let Some(level) = level else {
                continue;
            };
            let v6 = if self.cfg.multi_topology {
                TOPOLOGY_V6
            } else {
                BASE
            };
            for (is_v6, topology) in [(false, BASE), (true, v6)] {
                if !(if is_v6 { self.cfg.ipv6 } else { self.cfg.ipv4 }) {
                    continue;
                }
                for (node, path) in level.paths.get(&topology).into_iter().flatten() {
                    let Some(said) = level.network.get(node) else {
                        continue;
                    };
                    if node.circuit != 0 || node.system == self.system {
                        continue;
                    }
                    let hops = path.hops.iter().filter_map(|h| self.next_hop(*h, is_v6));
                    let hops: Vec<_> = hops.collect();
                    let new = Route {
                        level: number,
                        metric: path.cost,
                        hops,
                        from: node.system,
                        is_down: false,
                        is_external: false,
                        is_default: false,
                        tag: None,
                    };
                    for (t, reachable) in &said.reachable {
                        let is_wanted =
                            *t == topology && matches!(reachable.prefix, IpNet::V6(_)) == is_v6;
                        if !is_wanted || reachable.metric > MAX_PATH {
                            continue;
                        }
                        let tag = reachable.subs.iter().find(|(kind, _)| *kind == SUB_TAG);
                        let tag = tag.and_then(|(_, value)| value.first_chunk());
                        add(
                            reachable.prefix,
                            Route {
                                metric: path.cost.saturating_add(reachable.metric),
                                is_down: reachable.is_down,
                                is_external: reachable.is_external,
                                tag: tag.map(|bytes| u32::from_be_bytes(*bytes)),
                                ..new.clone()
                            },
                        );
                    }
                    if number == 0 && said.is_attached(topology) && !self.is_attached() {
                        let everything = match is_v6 {
                            true => IpNet::V6(Ipv6Net::default()),
                            false => IpNet::V4(Ipv4Net::default()),
                        };
                        add(
                            everything,
                            Route {
                                is_default: true,
                                ..new
                            },
                        );
                    }
                }
            }
        }
        // Our own networks need no routes.
        let own = self.circuits.values().flat_map(|c| &c.networks);
        for prefix in own {
            out.remove(prefix);
        }
        out
    }

    pub fn routes(&self) -> &BTreeMap<IpNet, Route> {
        &self.routes
    }

    /// The router ID to show for a system: what it has told, or something made from its ID
    pub fn address_of(&self, system: System) -> Ipv4Addr {
        let mut networks = self.levels.iter().flatten().map(|l| &l.network);
        let said = networks.find_map(|n| n.get(&Node::router(system))?.router_id);
        said.unwrap_or_else(|| {
            // Mostly it was made from an address, with 3 digits for each part.
            let digits: String = system.iter().map(|b| format!("{b:02x}")).collect();
            let parts = (0..4).map(|n| digits[n * 3..][..3].parse::<u8>().ok());
            let parts: Option<Vec<u8>> = parts.collect();
            let [_, _, a, b, c, d] = system;
            parts.map_or(Ipv4Addr::new(a, b, c, d), |p| {
                Ipv4Addr::new(p[0], p[1], p[2], p[3])
            })
        })
    }
}
