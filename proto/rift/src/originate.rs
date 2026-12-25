//! What we tell others about ourselves (RFC 9692 6.3.2, 6.3.7 and 6.3.8)

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use ipnet::IpNet;
use iris_core::random;

use crate::engine::{Engine, Link};
use crate::flood::{Content, Side, Stored};
use crate::packet::{
    self, Attributes, Body, Direction, Element, LEAF, Neighbor, Node, Packet, Tie, TieId, kind,
    seal_origin,
};
use crate::spf::Found;

/// How long something that is empty now is still there
const PURGE_LIFETIME: u32 = 300;
/// How many bytes of content fit into a packet on any link
const ROOM: usize = 950;

/// Which part of a description something is in. It stays there, so that a change of one thing
/// does not change all parts.
#[derive(Default)]
pub struct Layout {
    prefixes: BTreeMap<(Direction, u32), BTreeMap<IpNet, u32>>,
    neighbors: BTreeMap<u64, u32>,
}

/// Finds a place for everything. `size` is how much room something needs.
fn arrange<K: Ord + Copy>(places: &mut BTreeMap<K, u32>, all: &BTreeMap<K, usize>) {
    places.retain(|key, _| all.contains_key(key));
    let mut used: BTreeMap<u32, usize> = BTreeMap::new();
    for (key, size) in all {
        if let Some(number) = places.get(key) {
            *used.entry(*number).or_default() += size;
        }
    }
    // Something may have grown.
    places.retain(|key, number| {
        let used = used.entry(*number).or_default();
        let fits = *used <= ROOM;
        if !fits {
            *used -= all[key];
        }
        fits
    });
    let mut number = 1;
    for (key, size) in all {
        if places.contains_key(key) {
            continue;
        }
        while used.get(&number).is_some_and(|used| used + size > ROOM) {
            number += 1;
        }
        *used.entry(number).or_default() += size;
        places.insert(*key, number);
    }
}

pub fn default_route(is_v6: bool) -> IpNet {
    let text = if is_v6 { "::/0" } else { "0.0.0.0/0" };
    text.parse().expect("valid")
}

pub fn is_default(prefix: &IpNet) -> bool {
    prefix.prefix_len() == 0
}

/// A way there only leads through the node.
fn passed_on(metric: u32) -> Attributes {
    Attributes {
        is_attached: false,
        ..Attributes::new(metric)
    }
}

type Prefixes = BTreeMap<IpNet, Attributes>;

impl Engine {
    /// The address families that we deal with
    pub fn families(&self) -> impl Iterator<Item = bool> + use<> {
        let families = [(self.settings.ipv4, false), (self.settings.ipv6, true)];
        families
            .into_iter()
            .filter_map(|(on, is_v6)| on.then_some(is_v6))
    }

    pub fn has_family(&self, prefix: &IpNet) -> bool {
        match prefix {
            IpNet::V4(_) => self.settings.ipv4,
            IpNet::V6(_) => self.settings.ipv6,
        }
    }

    /// Networks of our own interfaces
    pub fn local(&self) -> Prefixes {
        let mut all = BTreeMap::new();
        for (index, link) in &self.links {
            for net in link.networks.iter().filter(|net| self.has_family(net)) {
                let attributes = Attributes {
                    is_loopback: link.is_loopback,
                    link: Some(*index),
                    ..Attributes::new(1)
                };
                all.entry(*net).or_insert(attributes);
            }
        }
        all
    }

    /// Makes a new version, or an empty one without an element.
    pub fn originate(&mut self, id: TieId, element: Option<Element>, least: Option<u64>) {
        let Some(level) = self.ztp.level() else {
            return;
        };
        let lifetime = match element {
            Some(_) => self.settings.lifetime,
            None => PURGE_LIFETIME,
        };
        let element = element.unwrap_or_else(|| self.empty(&id));
        let next = self.db.get(&id).map(|s| s.seq.wrapping_add(1));
        let seq = match (next, least) {
            (Some(a), Some(b)) if (a.wrapping_sub(b) as i64) < 0 => b,
            (Some(a), _) => a,
            (None, Some(b)) => b,
            // So that nobody takes it for something from before a restart
            (None, None) => random() >> 34,
        };
        let object = Packet {
            sender: self.settings.system,
            level: Some(level),
            body: Body::Tie(Tie {
                id,
                seq,
                lifetime: Some(lifetime),
                element: element.clone(),
            }),
        };
        let raw = seal_origin(&self.settings.origin_auth, &object.write());
        let stored = Stored {
            seq,
            until: self.now + Duration::from_secs(lifetime.into()),
            level,
            content: Some(Content { raw, element }),
            left_to_others: None,
        };
        self.store(id, stored, None);
    }

    fn empty(&self, id: &TieId) -> Element {
        match id.kind {
            kind::NODE => Element::Node(self.node(BTreeMap::new())),
            _ => Element::Prefixes(BTreeMap::new()),
        }
    }

    /// Whether others should not send us what is for somebody else
    fn is_overloaded(&self) -> bool {
        self.settings.overload || self.ztp.level() == Some(LEAF)
    }

    fn node(&self, neighbors: BTreeMap<u64, Neighbor>) -> Node {
        let miscabled = self.links.iter().filter(|(_, l)| l.is_miscabled);
        Node {
            level: self.ztp.level().unwrap_or(LEAF),
            neighbors,
            capabilities: self.capabilities(),
            overload: self.is_overloaded(),
            name: self.settings.hostname.clone(),
            pod: self.settings.pod,
            miscabled: miscabled.map(|(index, _)| *index).collect(),
            same_plane: BTreeSet::new(),
        }
    }

    fn neighbors(&self) -> BTreeMap<u64, Neighbor> {
        let mut all: BTreeMap<u64, Neighbor> = BTreeMap::new();
        for (index, link) in &self.links {
            let Some(peer) = link.up() else {
                continue;
            };
            let neighbor = all.entry(peer.system).or_insert(Neighbor {
                level: peer.level,
                cost: 0,
                bandwidth: 0,
                links: Vec::new(),
            });
            neighbor.cost = neighbor.cost.max(link.cfg.metric);
            neighbor.bandwidth = neighbor.bandwidth.saturating_add(link.cfg.bandwidth);
            neighbor.links.push(packet::Link {
                local: *index,
                remote: peer.lie.link,
                name: Some(link.name.clone()),
            });
        }
        all
    }

    /// The prefixes that nodes below get
    fn southbound(&self, found: &Found) -> [(u32, Prefixes); 5] {
        let mut prefixes = self.local();
        if self.gives_default(found) {
            for is_v6 in self.families() {
                prefixes.insert(default_route(is_v6), passed_on(1));
            }
        }
        let mut external = self.external();
        external.retain(|prefix, _| !prefixes.contains_key(prefix));
        let positive = |is_external: bool| {
            let all = found.positive.iter();
            let all = all.filter(move |(_, (_, external))| *external == is_external);
            all.map(|(prefix, (metric, _))| (*prefix, passed_on(*metric)))
                .collect()
        };
        let negative = found.negative.iter();
        let negative = negative.map(|prefix| (*prefix, Attributes::new(packet::INFINITY)));
        [
            (kind::PREFIX, prefixes),
            (kind::EXTERNAL, external),
            (kind::POSITIVE, positive(false)),
            (kind::POSITIVE_EXTERNAL, positive(true)),
            (kind::NEGATIVE, negative.collect()),
        ]
    }

    fn external(&self) -> Prefixes {
        let all = self.exports.iter().filter(|(p, _)| self.has_family(p));
        let all = all.map(|(prefix, export)| {
            let attributes = Attributes {
                tags: export.tag.into_iter().collect(),
                ..Attributes::new(export.metric)
            };
            (*prefix, attributes)
        });
        all.collect()
    }

    /// Whether nodes below should send us what they know no way for (RFC 9692 6.3.8)
    fn gives_default(&self, found: &Found) -> bool {
        let is_needed = |link: &Link| link.up().is_some_and(|p| p.side != Side::North);
        let has_own = self.exports.keys().any(is_default);
        !self.is_overloaded()
            && self.links.values().any(is_needed)
            && (found.is_highest || found.has_default || has_own)
    }

    /// Whether to drop what there is no way for
    pub fn drops_the_rest(&self, found: &Found) -> bool {
        self.settings.discard && self.gives_default(found)
    }

    /// Brings our descriptions up to date.
    pub fn originate_all(&mut self, found: &Found) {
        let Some(level) = self.ztp.level() else {
            return;
        };
        let mut wanted: BTreeMap<TieId, Element> = BTreeMap::new();
        let mut layout = std::mem::take(&mut self.layout);
        let id = |direction, kind, number| TieId {
            direction,
            origin: self.settings.system,
            kind,
            number,
        };
        let neighbors = self.neighbors();
        let sizes = neighbors.iter();
        let sizes = sizes.map(|(system, n)| (*system, 40 + 45 * n.links.len()));
        arrange(&mut layout.neighbors, &sizes.collect());
        let mut parts = BTreeMap::from([(1, BTreeMap::new())]);
        for (system, neighbor) in neighbors {
            let part = parts.entry(layout.neighbors[&system]).or_default();
            part.insert(system, neighbor);
        }
        for (number, part) in parts {
            let mut node = self.node(part);
            if number == 1 && self.is_top() {
                node.same_plane = found.same_plane.clone();
            }
            for direction in [Direction::North, Direction::South] {
                let element = Element::Node(node.clone());
                wanted.insert(id(direction, kind::NODE, number), element);
            }
        }
        let north = [
            (kind::PREFIX, self.local()),
            (kind::EXTERNAL, self.external()),
        ];
        let north = north.map(|(kind, all)| (Direction::North, kind, all));
        let south = self.southbound(found);
        let south = south.map(|(kind, all)| (Direction::South, kind, all));
        for (direction, kind, all) in north.into_iter().chain(south) {
            let size = |(prefix, attributes): (&IpNet, &Attributes)| {
                let len = if prefix.addr().is_ipv4() { 48 } else { 64 };
                (*prefix, len + 16 * attributes.tags.len())
            };
            let places = layout.prefixes.entry((direction, kind)).or_default();
            arrange(places, &all.iter().map(size).collect());
            for (prefix, attributes) in all {
                let id = id(direction, kind, places[&prefix]);
                let empty = || Element::Prefixes(BTreeMap::new());
                if let Element::Prefixes(all) = wanted.entry(id).or_insert_with(empty) {
                    all.insert(prefix, attributes);
                }
            }
        }
        self.layout = layout;
        let own = self.settings.system;
        let old = self.db.iter().filter(|(id, _)| id.origin == own);
        let old = old.filter(|(id, stored)| {
            let is_empty = match stored.content.as_ref().map(|c| &c.element) {
                Some(Element::Prefixes(all)) => all.is_empty(),
                Some(Element::Node(node)) => node.neighbors.is_empty(),
                _ => false,
            };
            !wanted.contains_key(id) && !is_empty
        });
        let old: Vec<TieId> = old.map(|(id, _)| *id).collect();
        for id in old {
            self.originate(id, None, None);
        }
        let half = self.now + Duration::from_secs((self.settings.lifetime / 2).into());
        for (id, element) in wanted {
            let is_good = self.db.get(&id).is_some_and(|stored| {
                let content = stored.content.as_ref();
                let is_same = content.is_some_and(|c| c.element == element);
                is_same && stored.level == level && stored.until > half
            });
            if !is_good {
                self.originate(id, Some(element), None);
            }
        }
    }
}
