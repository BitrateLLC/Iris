//! What this router says in its own LSPs

use std::collections::BTreeMap;

use ipnet::IpNet;

use crate::engine::{Circuit, Engine, MetricStyle};
use crate::packet::{
    BASE, FLAG_ATTACHED, FLAG_OVERLOAD, IPV4, IPV6, Link, LspId, MAX_PATH, Node, Reachable, SubTlv,
    TLV_ADDRESSES, TLV_ADDRESSES_V6, TLV_AREAS, TLV_CAPABILITY, TLV_HOSTNAME, TLV_IP,
    TLV_IP_NARROW, TLV_IP_NARROW_EXTERNAL, TLV_IPV6, TLV_IPV6_MT, TLV_LOCATOR, TLV_PROTOCOLS,
    TLV_REACH, TLV_REACH_MT, TLV_REACH_NARROW, TLV_RISKS, TLV_ROUTER_ID, TLV_TOPOLOGIES,
    TOPOLOGY_ATTACHED, TOPOLOGY_OVERLOAD, TOPOLOGY_V6, write_area, write_sub,
};

/// A 32-bit tag of a network (RFC 5130)
pub const SUB_TAG: u8 = 1;

/// Something in a TLV that can have several of its kind
struct Item {
    kind: u8,
    /// What comes first in each such TLV
    head: Vec<u8>,
    value: Vec<u8>,
}

/// The flags and the TLVs of LSPs
pub type Bodies = BTreeMap<LspId, (u8, Vec<u8>)>;

/// Spreads items over TLVs, and those over as many LSPs as it takes.
fn pack(items: &[Item], space: usize) -> Vec<Vec<u8>> {
    let mut parts = vec![Vec::new()];
    for same in items.chunk_by(|a, b| (a.kind, &a.head) == (b.kind, &b.head)) {
        let (kind, head) = (same[0].kind, &same[0].head);
        let mut value = head.clone();
        for item in same {
            let part = parts.last_mut().expect("begins with one");
            let len = value.len() + item.value.len();
            let is_full = part.len() + 2 + len > space;
            if value.len() > head.len() && (len > 255 || is_full) {
                write_sub(part, kind, &value);
                value.clone_from(head);
            }
            let part = parts.last_mut().expect("begins with one");
            if part.len() + 2 + value.len() + item.value.len() > space {
                parts.push(Vec::new());
            }
            value.extend(&item.value);
        }
        write_sub(parts.last_mut().expect("begins with one"), kind, &value);
    }
    parts
}

impl Engine {
    /// The LSPs of this router for a level
    pub(crate) fn bodies(&self, level: usize) -> Bodies {
        let mut out = Bodies::new();
        let is_attached = level == 0 && self.is_attached();
        let is_overloaded = self.is_overloaded();
        let flags =
            (u8::from(is_attached) * FLAG_ATTACHED) | (u8::from(is_overloaded) * FLAG_OVERLOAD);
        let own = Node::router(self.system);
        let space = self.space(level);
        let mut add = |node: Node, flags: u8, items: &[Item]| {
            // There can be no more than 256.
            for (part, body) in (0..=255).zip(pack(items, space)) {
                out.insert(LspId { node, part }, (flags, body));
            }
        };
        let mut items = Vec::new();
        let mut push = |kind: u8, value: Vec<u8>| {
            let head = Vec::new();
            items.push(Item { kind, head, value });
        };
        for area in &self.cfg.areas {
            push(TLV_AREAS, write_area(area));
        }
        push(TLV_PROTOCOLS, self.protocols());
        if self.cfg.multi_topology {
            let bits = (u16::from(is_overloaded) * TOPOLOGY_OVERLOAD)
                | (u16::from(is_attached) * TOPOLOGY_ATTACHED);
            push(TLV_TOPOLOGIES, BASE.to_be_bytes().to_vec());
            push(TLV_TOPOLOGIES, (TOPOLOGY_V6 | bits).to_be_bytes().to_vec());
        }
        if let Some(name) = &self.cfg.hostname {
            push(TLV_HOSTNAME, name.as_bytes().to_vec());
        }
        let capabilities = self.capabilities(level);
        let has_capabilities = !capabilities.is_empty();
        let address = self.cfg.traffic_engineering;
        let router = has_capabilities.then_some(self.cfg.router_id);
        if let Some(address) = address.or(router) {
            push(TLV_ROUTER_ID, address.octets().to_vec());
        }
        let at = |c: &&Circuit| c.cfg.levels.has(level);
        let v4 = self.circuits.values().filter(at).flat_map(|c| &c.addresses);
        for address in v4.take(63) {
            push(TLV_ADDRESSES, address.octets().to_vec());
        }
        let v6 = self
            .circuits
            .values()
            .filter(at)
            .flat_map(|c| &c.addresses_v6);
        for address in v6.take(15) {
            push(TLV_ADDRESSES_V6, address.octets().to_vec());
        }
        // Each of these has a TLV of its own.
        let whole = capabilities.into_iter().map(|head| (TLV_CAPABILITY, head));
        let risks = self.risk_groups(level).into_iter();
        let whole = whole.chain(risks.map(|head| (TLV_RISKS, head)));
        items.extend(whole.map(|(kind, head)| Item {
            kind,
            head,
            value: Vec::new(),
        }));
        let head = self.topology_v6().to_be_bytes().to_vec();
        items.extend(self.locators(level).iter().map(|locator| Item {
            kind: TLV_LOCATOR,
            head: head.clone(),
            value: locator.write(),
        }));
        for (topology, link) in self.links(level) {
            items.extend(self.link_items(topology, &link));
        }
        for (_, reachable) in self.reachable(level) {
            items.extend(self.reachable_items(&reachable));
        }
        // Those of a kind have to be next to each other.
        items.sort_by(|a, b| (a.kind, &a.head).cmp(&(b.kind, &b.head)));
        // This has to be in the first part.
        items.sort_by_key(|i| !matches!(i.kind, TLV_AREAS | TLV_PROTOCOLS | TLV_TOPOLOGIES));
        add(own, flags, &items);

        for circuit in self.circuits.values() {
            let Some(network) = circuit.network(level).filter(|n| n.system == self.system) else {
                continue;
            };
            let mut neighbors = vec![own];
            let up = circuit.up(level).filter(|(_, a)| !a.is_suppressed);
            neighbors.extend(up.map(|(_, a)| Node::router(a.system)));
            neighbors.sort();
            neighbors.dedup();
            if neighbors.len() < 2 {
                continue;
            }
            let links = neighbors.into_iter().map(|to| Link {
                to,
                metric: 0,
                subs: Vec::new(),
            });
            let mut items: Vec<Item> = links.flat_map(|l| self.link_items(BASE, &l)).collect();
            items.sort_by_key(|i| i.kind);
            add(network, 0, &items);
        }
        out
    }

    fn link_items(&self, topology: u16, link: &Link) -> Vec<Item> {
        if topology != BASE {
            return vec![Item {
                kind: TLV_REACH_MT,
                head: topology.to_be_bytes().to_vec(),
                value: link.write(),
            }];
        }
        let mut out = Vec::new();
        if self.cfg.metric_style != MetricStyle::Narrow {
            out.push(Item {
                kind: TLV_REACH,
                head: Vec::new(),
                value: link.write(),
            });
        }
        if self.cfg.metric_style != MetricStyle::Wide {
            out.push(Item {
                kind: TLV_REACH_NARROW,
                head: vec![0],
                value: link.write_narrow(),
            });
        }
        out
    }

    fn reachable_items(&self, reachable: &Reachable) -> Vec<Item> {
        let item = |kind, head: &[u8], value| Item {
            kind,
            head: head.to_vec(),
            value,
        };
        if matches!(reachable.prefix, IpNet::V6(_)) {
            return vec![match self.cfg.multi_topology {
                true => item(TLV_IPV6_MT, &TOPOLOGY_V6.to_be_bytes(), reachable.write()),
                false => item(TLV_IPV6, &[], reachable.write()),
            }];
        }
        let mut out = Vec::new();
        if self.cfg.metric_style != MetricStyle::Narrow {
            out.push(item(TLV_IP, &[], reachable.write()));
        }
        if self.cfg.metric_style != MetricStyle::Wide {
            let kind = match reachable.is_external {
                true => TLV_IP_NARROW_EXTERNAL,
                false => TLV_IP_NARROW,
            };
            out.extend(reachable.write_narrow().map(|value| item(kind, &[], value)));
        }
        out
    }

    pub(crate) fn protocols(&self) -> Vec<u8> {
        let v4 = self.cfg.ipv4.then_some(IPV4);
        v4.into_iter()
            .chain(self.cfg.ipv6.then_some(IPV6))
            .collect()
    }

    /// The links to our neighbors, in all topologies
    fn links(&self, level: usize) -> Vec<(u16, Link)> {
        let mut out = Vec::new();
        for circuit in self.circuits.values() {
            let mut up = circuit.up(level).filter(|(_, a)| !a.is_suppressed);
            let Some((_, first)) = up.next() else {
                continue;
            };
            let to = match circuit.is_lan {
                true => circuit.network(level),
                false => Some(Node::router(first.system)),
            };
            let Some(to) = to else {
                continue;
            };
            let mut subs = self.link_attributes(circuit, level);
            subs.extend(self.application_attributes(circuit));
            subs.extend(self.link_segments(circuit, level));
            // What does not fit into the first TLV about the link goes into others.
            let mut parts = vec![Vec::new()];
            let mut used = 0;
            for sub in subs {
                let len = 2 + sub.1.len();
                if used + len > Link::SPACE {
                    parts.push(Vec::new());
                    used = 0;
                }
                used += len;
                parts.last_mut().expect("begins with one").push(sub);
            }
            let mut topologies = vec![BASE];
            let all = std::iter::once(first).chain(up.map(|(_, a)| a));
            let has_v6 = all.into_iter().any(|a| a.topologies.contains(&TOPOLOGY_V6));
            if self.cfg.multi_topology && has_v6 {
                topologies.push(TOPOLOGY_V6);
            }
            for topology in topologies {
                let links = parts.iter().map(|subs| Link {
                    to,
                    metric: circuit.metric,
                    subs: subs.clone(),
                });
                out.extend(links.map(|link| (topology, link)));
            }
        }
        out
    }

    /// The contents of the TLVs with the risk groups of our links
    fn risk_groups(&self, level: usize) -> Vec<Vec<u8>> {
        let all = self.circuits.values().filter_map(|circuit| {
            let (_, first) = circuit.up(level).find(|(_, a)| !a.is_suppressed)?;
            let to = match circuit.is_lan {
                true => circuit.network(level)?,
                false => Node::router(first.system),
            };
            self.risks(circuit, to)
        });
        all.collect()
    }

    /// The networks that we lead to
    fn reachable(&self, level: usize) -> BTreeMap<IpNet, Reachable> {
        let tag = |tag: u32| -> SubTlv { (SUB_TAG, tag.to_be_bytes().to_vec()) };
        let mut out: BTreeMap<IpNet, Reachable> = BTreeMap::new();
        for circuit in self.circuits.values() {
            if !circuit.cfg.levels.has(level) {
                continue;
            }
            for prefix in &circuit.networks {
                let new = Reachable {
                    prefix: *prefix,
                    metric: circuit.metric,
                    is_down: false,
                    is_external: false,
                    subs: Vec::new(),
                };
                let old = out.entry(*prefix).or_insert_with(|| new.clone());
                if new.metric < old.metric {
                    *old = new;
                }
            }
        }
        let highest = usize::from(self.cfg.levels.two);
        for (prefix, export) in &self.exports {
            if export.level.unwrap_or(highest) == level {
                out.entry(*prefix).or_insert_with(|| Reachable {
                    prefix: *prefix,
                    metric: export.metric.min(MAX_PATH),
                    is_down: false,
                    is_external: true,
                    subs: export.tag.into_iter().map(tag).collect(),
                });
            }
        }
        // Routers without SRv6 have to find the way to our segments, too (RFC 9352 5).
        let locators = self.cfg.locators.iter().filter(|(_, number)| *number == 0);
        for (prefix, _) in locators {
            let prefix = IpNet::V6(*prefix);
            out.entry(prefix).or_insert_with(|| Reachable {
                prefix,
                metric: 0,
                is_down: false,
                is_external: false,
                subs: Vec::new(),
            });
        }
        // What the other level has
        let mut others = BTreeMap::new();
        for (prefix, route) in &self.routes {
            if self.leaks(prefix, route, level) && route.algorithm == 0 {
                if !out.contains_key(prefix) {
                    others.insert(*prefix, route);
                }
                out.entry(*prefix).or_insert_with(|| Reachable {
                    prefix: *prefix,
                    metric: route.metric.min(MAX_PATH),
                    is_down: level == 0,
                    is_external: route.is_external,
                    subs: route.tag.into_iter().map(tag).collect(),
                });
            }
        }
        for (prefix, reachable) in &mut out {
            let route = others.get(prefix).copied();
            let is_external = reachable.is_external;
            self.describe_prefix(*prefix, is_external, route, level, &mut reachable.subs);
        }
        out
    }
}
