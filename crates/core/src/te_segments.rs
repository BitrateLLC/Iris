//! How packets keep to a path without any state in the routers on it: the segments for it
//! (RFC 8402)

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use iris_types::csid::Segment;

use crate::repair::Sids;
use crate::{Segments, TeEnd, TeNetwork};

/// What routers say about their segments, and which way packets take by themselves
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TeSegments {
    /// The links of routers and networks with their usual costs, which can differ from those for
    /// traffic engineering
    pub links: BTreeSet<(TeEnd, TeEnd, u32)>,
    /// Pairs that have several links between them
    pub parallel: BTreeSet<(TeEnd, TeEnd)>,
    /// The first labels and sizes of what routers set aside
    pub blocks: BTreeMap<Ipv4Addr, Vec<(u32, u32)>>,
    /// The routers with other addresses of their own
    pub hosts: BTreeMap<IpAddr, Ipv4Addr>,
    /// The indexes of routers
    pub routers: BTreeMap<Ipv4Addr, u32>,
    /// The labels of routers for links to others
    pub labels: BTreeMap<(Ipv4Addr, Ipv4Addr), u32>,
    pub router_sids: BTreeMap<Ipv4Addr, Ipv6Addr>,
    pub link_sids: BTreeMap<(Ipv4Addr, Ipv4Addr), Ipv6Addr>,
}

/// The label for an index in the blocks of a router (RFC 8667 3.1)
pub fn label_of(blocks: &[(u32, u32)], index: u32) -> Option<u32> {
    let mut rest = index;
    for (first, size) in blocks {
        if rest < *size {
            return Some(first + rest);
        }
        rest -= size;
    }
    None
}

impl TeSegments {
    pub fn add_link(&mut self, from: TeEnd, to: TeEnd, cost: u32) {
        let ends = (from, to);
        let mut known = self.links.range((from, to, 0)..=(from, to, u32::MAX));
        if known.next().is_some() {
            self.parallel.insert(ends);
        }
        self.links.insert((from, to, cost));
    }

    pub fn add_sids(&mut self, sids: &Sids<Ipv4Addr>) {
        let first = |all: &Vec<(Ipv6Addr, u16)>| all.first().map(|(sid, _)| *sid);
        for (router, all) in &sids.nodes {
            self.router_sids
                .extend(first(all).map(|sid| (*router, sid)));
        }
        for (link, all) in &sids.links {
            self.link_sids.extend(first(all).map(|sid| (*link, sid)));
        }
    }

    /// For every router and network, the one before it on the only shortest path from a router.
    /// Those that several paths lead to are missing.
    fn tree(&self, from: Ipv4Addr) -> BTreeMap<TeEnd, TeEnd> {
        let first = TeEnd::Router(from);
        let mut best = BTreeMap::from([(first, 0)]);
        let mut before: BTreeMap<TeEnd, Option<TeEnd>> = BTreeMap::new();
        let mut open = BinaryHeap::from([Reverse((0_u32, first))]);
        let mut done = BTreeSet::new();
        while let Some(Reverse((cost, at))) = open.pop() {
            if !done.insert(at) {
                continue;
            }
            let lowest = TeEnd::Router(Ipv4Addr::UNSPECIFIED);
            let links = self.links.range((at, lowest, 0)..);
            // If there are several ways here, there are several to all that is behind.
            let is_single = at == first || before.get(&at).is_some_and(Option::is_some);
            for (_, to, metric) in links.take_while(|(f, ..)| *f == at) {
                let new = cost.saturating_add(*metric);
                let is_single = is_single && !self.parallel.contains(&(at, *to));
                match best.get(to) {
                    Some(old) if new > *old => {}
                    Some(old) if new == *old => {
                        before.insert(*to, None);
                    }
                    _ => {
                        best.insert(*to, new);
                        before.insert(*to, is_single.then_some(at));
                        open.push(Reverse((new, *to)));
                    }
                }
            }
        }
        let known = before.into_iter();
        known.filter_map(|(to, at)| Some((to, at?))).collect()
    }
}

impl TeNetwork {
    /// The segments that keep packets on a path, as few as possible. `None` if there are none for
    /// a part of it.
    pub fn segments(&self, path: &[IpAddr], is_srv6: bool) -> Option<Segments> {
        let own = self.own?;
        let mut places = vec![TeEnd::Router(own)];
        // The places of routers in that list
        let mut routers = vec![(0, own)];
        for (index, address) in self.links_on(path)?.into_iter().zip(path) {
            let to = self.links[index].to;
            places.push(to);
            let router = match to {
                TeEnd::Router(router) => router,
                TeEnd::Network(_) => {
                    let router = self.on_network(to, *address)?;
                    places.push(TeEnd::Router(router));
                    router
                }
            };
            routers.push((places.len() - 1, router));
        }
        let all = &self.segments;
        let mut labels = Vec::new();
        let mut sids: Vec<Segment> = Vec::new();
        let mut at = 0;
        while let Some((from, router)) = routers.get(at).copied().filter(|_| at + 1 < routers.len())
        {
            let tree = all.tree(router);
            let is_usual = |to: usize| {
                let mut steps = places[from..=to].windows(2);
                steps.all(|pair| tree.get(&pair[1]) == Some(&pair[0]))
            };
            // The label that this router has for another one
            let label = |to: Ipv4Addr| {
                let index = *all.routers.get(&to)?;
                label_of(all.blocks.get(&router)?, index)
            };
            let has_segment = |to: Ipv4Addr| match is_srv6 {
                true => all.router_sids.contains_key(&to),
                false => label(to).is_some(),
            };
            let mut far = (at + 1..routers.len()).rev();
            let far = far.find(|n| has_segment(routers[*n].1) && is_usual(routers[*n].0));
            if let Some(far) = far {
                let to = routers[far].1;
                if is_srv6 {
                    sids.push(all.router_sids[&to].into());
                } else {
                    labels.push(label(to)?);
                }
                at = far;
                continue;
            }
            let next = (router, routers[at + 1].1);
            let ends = |pair: &[TeEnd]| all.parallel.contains(&(pair[0], pair[1]));
            if places[from..=routers[at + 1].0].windows(2).any(ends) {
                return None;
            }
            if is_srv6 {
                sids.push((*all.link_sids.get(&next)?).into());
            } else {
                labels.push(*all.labels.get(&next)?);
            }
            at += 1;
        }
        if is_srv6 {
            // Only the end itself can take the packet out of the other one.
            let end = all.router_sids.get(&routers.last()?.1);
            if let Some(end) = end.filter(|end| sids.last().map(|s| s.address) != Some(**end)) {
                sids.push((*end).into());
            }
            return (!sids.is_empty()).then_some(Segments::Sids(sids));
        }
        (!labels.is_empty()).then_some(Segments::Labels(labels))
    }
}

#[cfg(test)]
mod tests {
    use iris_types::te::Groups;

    use super::*;
    use crate::TeLink;

    #[test]
    fn rfc8402_segments_keep_packets_on_a_path() {
        // 1 - 2 - 4 costs 2, 1 - 3 - 4 costs 4, and 4 - 5 has two links.
        let id = |n: u8| Ipv4Addr::new(9, 9, 9, n);
        let all = [
            (1, 2, 1),
            (2, 4, 1),
            (1, 3, 2),
            (3, 4, 2),
            (4, 5, 1),
            (4, 5, 1),
        ];
        let mut network = TeNetwork {
            own: Some(id(1)),
            routers: (1..=5).map(|n| (id(n), id(n).into())).collect(),
            ..TeNetwork::default()
        };
        let segments = &mut network.segments;
        for (a, b, cost) in all {
            for (from, to) in [(a, b), (b, a)] {
                network.links.push(TeLink {
                    from: id(from),
                    to: TeEnd::Router(id(to)),
                    local: None,
                    remote: None,
                    metric: 1,
                    free: [0.0; 8],
                    groups: Groups::new(),
                });
                segments.add_link(TeEnd::Router(id(from)), TeEnd::Router(id(to)), cost);
                let label = 100 * u32::from(from) + u32::from(to);
                segments.labels.insert((id(from), id(to)), label);
                let sid = format!("fc00:{from}::{to}").parse().unwrap();
                segments.link_sids.insert((id(from), id(to)), sid);
            }
        }
        for n in 1..=5 {
            segments
                .blocks
                .insert(id(n), vec![(16_000, 3), (17_000, 100)]);
            segments.routers.insert(id(n), n.into());
            let sid = format!("fc00:{n}::").parse().unwrap();
            segments.router_sids.insert(id(n), sid);
        }
        let labels = |path: &[u8]| {
            let path: Vec<IpAddr> = path.iter().map(|n| id(*n).into()).collect();
            match network.segments(&path, false)? {
                Segments::Labels(labels) => Some(labels),
                Segments::Sids(_) => None,
            }
        };
        assert_eq!(labels(&[2]), Some(vec![16_002]));
        assert_eq!(labels(&[2, 4]), Some(vec![17_001]));
        assert_eq!(labels(&[3, 4]), Some(vec![17_000, 17_001]));
        assert_eq!(labels(&[3, 4, 2]), Some(vec![17_000, 17_001, 16_002]));
        // Nobody can say which of the two links it is.
        assert_eq!(labels(&[2, 4, 5]), None);
        let path = [id(3).into(), id(4).into()];
        network.segments.router_sids.remove(&id(3));
        let sids = ["fc00:1::3", "fc00:4::"].map(|s| Segment::from(s.parse::<Ipv6Addr>().unwrap()));
        assert_eq!(
            network.segments(&path, true),
            Some(Segments::Sids(sids.into()))
        );
        // The link is the only way if there are two shortest paths.
        network
            .segments
            .links
            .remove(&(TeEnd::Router(id(1)), TeEnd::Router(id(3)), 2));
        network
            .segments
            .add_link(TeEnd::Router(id(1)), TeEnd::Router(id(3)), 3);
        let to_3 = [id(2), id(4), id(3)].map(IpAddr::from);
        let found = network.segments(&to_3, false);
        assert_eq!(found, Some(Segments::Labels(vec![17_001, 17_000])));
        network.segments.routers.clear();
        let found = network.segments(&to_3, false);
        assert_eq!(found, Some(Segments::Labels(vec![102, 204, 403])));
    }
}
