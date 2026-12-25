//! Backup paths for the time until all routers know about a failure: loop-free alternates
//! (RFC 5286), through a tunnel if there is none (RFC 7490), and with segment routing along the
//! path that the traffic will take in the end (RFC 9855). OSPF and IS-IS have it in common.
//!
//! They are calculated in advance. Once a neighbor is gone, the routes through it use them until
//! the next calculation.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fmt::Debug;
use std::net::Ipv6Addr;
use std::rc::Rc;
use std::sync::Arc;

use iris_types::Nexthop;
use iris_types::csid::Extras;

/// A router, or a network that connects several
pub trait Vertex: Copy + Ord + Debug {
    type Router: Copy + Ord + Debug;

    fn of(router: Self::Router) -> Self;
    fn router(self) -> Option<Self::Router>;
}

/// A part of the way that others do not choose by themselves
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Segment<R> {
    /// The shortest path to a router
    Node(R),
    /// The link from one router to the next
    Link(R, R),
}

/// How packets can be sent another way than the shortest one.
pub enum Tunnels<'a, R, H> {
    None,
    /// To a single router, for unlabeled packets: whether that works for this next hop
    Router(&'a dyn Fn(&H, R) -> bool),
    /// Any path, if there are labels or SIDs for these segments behind the first router
    Segments(&'a dyn Fn(R, &[Segment<R>]) -> bool),
}

/// A next hop, and where packets have to go from there before they can go their usual way
pub type Backup<R, H> = (H, Vec<Segment<R>>);

/// The first router of a backup path, and where packets have to go from there
type Detour<'a, V, H> = (&'a Adjacent<V, H>, Vec<Segment<<V as Vertex>::Router>>);
type Distances<V> = BTreeMap<V, u32>;
type Edges<V> = BTreeMap<V, Vec<(V, u32)>>;

/// Another router that is one hop away
#[derive(Debug, Clone)]
pub struct Adjacent<V: Vertex, H> {
    pub router: V::Router,
    pub hop: H,
    pub interface: Arc<str>,
    pub cost: u32,
    /// Where the link leads to, and its cost
    pub link: (V, u32),
    /// Somebody wants to keep traffic away from the link.
    pub is_last_resort: bool,
}

/// The part of the network whose routers all calculate the same paths
pub struct Graph<V: Vertex, H> {
    own: V,
    edges: Edges<V>,
    adjacent: Vec<Adjacent<V, H>>,
    distances: RefCell<BTreeMap<V, Rc<Distances<V>>>>,
}

impl<V: Vertex, H: Clone + Ord> Graph<V, H> {
    pub fn new(own: V, edges: Edges<V>, adjacent: Vec<Adjacent<V, H>>) -> Self {
        Self {
            own,
            edges,
            adjacent,
            distances: RefCell::default(),
        }
    }

    fn edges(&self, vertex: V) -> impl Iterator<Item = (V, u32)> {
        self.edges.get(&vertex).into_iter().flatten().copied()
    }

    /// The costs of the shortest paths from a vertex, before the failure
    fn from(&self, vertex: V) -> Rc<Distances<V>> {
        let mut all = self.distances.borrow_mut();
        let distances = all.entry(vertex).or_insert_with(|| {
            let tree = tree(vertex, |vertex| self.edges(vertex).collect());
            Rc::new(tree.into_iter().map(|(v, (cost, _))| (v, cost)).collect())
        });
        Rc::clone(distances)
    }

    /// The backups for the vertices that are only reachable through this next hop
    pub fn backups(
        &self,
        hop: &H,
        vertices: &BTreeSet<V>,
        tunnels: &Tunnels<'_, V::Router, H>,
    ) -> BTreeMap<V, Backup<V::Router, H>> {
        let mut out = BTreeMap::new();
        let Some(neighbor) = self.adjacent.iter().find(|a| a.hop == *hop) else {
            return out;
        };
        // It is best to stay clear of the neighbor itself, and not only of the link to it.
        let failures = [true, false].map(|node| {
            let failure = Failure {
                graph: self,
                neighbor,
                node,
            };
            let paths = matches!(tunnels, Tunnels::Segments(_)).then(|| failure.paths());
            (failure, paths)
        });
        let relay = match tunnels {
            Tunnels::Router(can_reach) => failures[1].0.relay(can_reach),
            _ => None,
        };
        for vertex in vertices {
            let itself = *vertex == V::of(neighbor.router);
            let found = failures.iter().filter(|(f, _)| !(f.node && itself));
            let mut found = found.filter_map(|(failure, paths)| {
                let through = paths.as_ref().and_then(|paths| {
                    let (first, segments) = failure.segments(paths, *vertex)?;
                    let is_possible = match tunnels {
                        Tunnels::Segments(f) => f(first.router, &segments),
                        _ => false,
                    };
                    is_possible.then(|| (first.hop.clone(), segments))
                });
                through.or_else(|| Some((failure.alternate(*vertex)?, Vec::new())))
            });
            if let Some(backup) = found.next().or_else(|| relay.clone()) {
                out.insert(*vertex, backup);
            }
        }
        out
    }
}

/// The costs and the previous vertex on the way from `root`
fn tree<V: Vertex>(root: V, edges: impl Fn(V) -> Vec<(V, u32)>) -> BTreeMap<V, (u32, V)> {
    let mut done = BTreeMap::new();
    let mut open = BinaryHeap::from([Reverse((0u32, root, root))]);
    while let Some(Reverse((cost, vertex, before))) = open.pop() {
        if done.contains_key(&vertex) {
            continue;
        }
        done.insert(vertex, (cost, before));
        for (to, metric) in edges(vertex) {
            if !done.contains_key(&to) {
                open.push(Reverse((cost.saturating_add(metric), to, vertex)));
            }
        }
    }
    done
}

/// What the backup path must not touch
struct Failure<'a, V: Vertex, H> {
    graph: &'a Graph<V, H>,
    neighbor: &'a Adjacent<V, H>,
    /// The neighbor itself, and not only the link to it
    node: bool,
}

impl<V: Vertex, H: Clone + Ord> Failure<'_, V, H> {
    /// Whether no shortest path from `a` to `b` goes through what failed.
    fn is_safe(&self, a: V, b: V) -> bool {
        let g = self.graph;
        let from_a = g.from(a);
        let Some(&whole) = from_a.get(&b) else {
            return false;
        };
        if a == b {
            return true;
        }
        let (end, cost) = self.neighbor.link;
        let through = |from: V, metric: u32, to: V| {
            let rest = g.from(to).get(&b).copied();
            from_a.get(&from).zip(rest).is_some_and(|(x, y)| {
                x.checked_add(metric).and_then(|cost| cost.checked_add(y)) == Some(whole)
            })
        };
        let node = V::of(self.neighbor.router);
        let back = g.edges(end).filter(|(to, _)| *to == g.own);
        let back = back.map(|(_, cost)| cost).min();
        !through(g.own, cost, end)
            && !back.is_some_and(|cost| through(end, cost, g.own))
            && !(self.node && node != b && through(node, 0, node))
    }

    fn is_usable(&self, a: &Adjacent<V, H>) -> bool {
        a.interface != self.neighbor.interface && !(self.node && a.router == self.neighbor.router)
    }

    fn usable(&self) -> impl Iterator<Item = &Adjacent<V, H>> {
        self.graph.adjacent.iter().filter(|a| self.is_usable(a))
    }

    /// Whoever can take the traffic over just like that (RFC 5286)
    fn alternate(&self, to: V) -> Option<H> {
        let g = self.graph;
        let cost = |a: &Adjacent<V, H>| {
            let rest = *g.from(V::of(a.router)).get(&to)?;
            Some(a.cost.saturating_add(rest))
        };
        let safe = self
            .usable()
            .filter(|a| !a.is_last_resort && self.is_safe(V::of(a.router), to));
        let best = safe.min_by_key(|a| (cost(a), a.hop.clone()))?;
        Some(best.hop.clone())
    }

    /// The shortest paths after the failure
    fn paths(&self) -> BTreeMap<V, (u32, V)> {
        let g = self.graph;
        let failed = V::of(self.neighbor.router);
        tree(g.own, |vertex| {
            if vertex == g.own {
                let all = self.usable().map(|a| (V::of(a.router), a.cost));
                return all.collect();
            }
            let edges = g.edges(vertex);
            edges
                .filter(|(to, _)| *to != g.own && !(self.node && *to == failed))
                .collect()
        })
    }

    /// Follows the new shortest path with as few segments as possible (RFC 9855).
    fn segments(
        &self,
        paths: &BTreeMap<V, (u32, V)>,
        to: V,
    ) -> Option<Detour<'_, V, H>> {
        let g = self.graph;
        let mut path = vec![to];
        while let Some((_, before)) = paths.get(path.last()?) {
            if *before == g.own {
                break;
            }
            path.push(*before);
        }
        path.reverse();
        let first = path[0].router()?;
        let cost = paths.get(&path[0])?.0;
        let mut links = self
            .usable()
            .filter(|a| (a.router, a.cost) == (first, cost));
        let first = links.next()?;
        let routers: Vec<V::Router> = path.iter().filter_map(|vertex| vertex.router()).collect();
        let mut out = Vec::new();
        let mut at = 0;
        while !self.is_safe(V::of(routers[at]), to) {
            let here = V::of(routers[at]);
            let mut far = (at + 1..routers.len()).rev();
            if let Some(next) = far.find(|n| self.is_safe(here, V::of(routers[*n]))) {
                out.push(Segment::Node(routers[next]));
                at = next;
            } else {
                let next = *routers.get(at + 1)?;
                out.push(Segment::Link(routers[at], next));
                at += 1;
            }
        }
        Some((first, out))
    }

    /// The nearest router that packets reach without help, and that can pass them on to the
    /// neighbor (RFC 7490). It is good for all destinations behind the neighbor.
    fn relay(&self, can_reach: &dyn Fn(&H, V::Router) -> bool) -> Option<Backup<V::Router, H>> {
        let g = self.graph;
        let end = V::of(self.neighbor.router);
        let mut best: Option<(u32, Backup<V::Router, H>)> = None;
        for a in self.usable() {
            for (vertex, cost) in &*g.from(V::of(a.router)) {
                let Some(relay) = vertex.router() else {
                    continue;
                };
                let cost = a.cost.saturating_add(*cost);
                if relay != a.router
                    && *vertex != g.own
                    && best.as_ref().is_none_or(|(old, _)| cost < *old)
                    && self.is_safe(V::of(a.router), *vertex)
                    && self.is_safe(*vertex, end)
                    && can_reach(&a.hop, relay)
                {
                    best = Some((cost, (a.hop.clone(), vec![Segment::Node(relay)])));
                }
            }
        }
        Some(best?.1)
    }
}

/// The labels for packets that go to `first` next, and the router that they lead to. `node` says
/// which label a router (the first one) has for another one, and `link` that for a link.
pub fn label_stack<R: Copy>(
    first: R,
    segments: &[Segment<R>],
    node: impl Fn(R, R) -> Option<u32>,
    link: impl Fn(R, R) -> Option<u32>,
) -> Option<(Vec<u32>, R)> {
    let mut at = first;
    let mut out = Vec::new();
    for segment in segments {
        let (label, to) = match *segment {
            Segment::Node(router) => (node(at, router)?, router),
            Segment::Link(from, to) => (link(from, to)?, to),
        };
        out.push(label);
        at = to;
    }
    Some((out, at))
}

/// The SRv6 segments of the routers that backup paths can use, with the numbers of their behaviors
#[derive(Debug, Clone)]
pub struct Sids<R: Ord> {
    pub nodes: BTreeMap<R, Vec<(Ipv6Addr, u16)>>,
    pub links: BTreeMap<(R, R), Vec<(Ipv6Addr, u16)>>,
}

impl<R: Ord> Default for Sids<R> {
    fn default() -> Self {
        Self {
            nodes: BTreeMap::new(),
            links: BTreeMap::new(),
        }
    }
}

impl<R: Ord + Copy> Sids<R> {
    /// Adds a segment that leads to a router, over a link if it is of that kind.
    pub fn add(&mut self, router: R, over: Option<R>, sid: Ipv6Addr, behavior: u16) {
        let all = match (Extras::of(behavior), over) {
            (Some(Extras { is_link: false, .. }), None) => self.nodes.entry(router).or_default(),
            (Some(Extras { is_link: true, .. }), Some(to)) => {
                self.links.entry((router, to)).or_default()
            }
            _ => return,
        };
        all.push((sid, behavior));
    }

    /// Puts segments into a next hop. The last one has to bring the packet back into its old
    /// form. `None` if that is not possible.
    pub fn apply(&self, segments: &[Segment<R>], is_v6: bool, hop: &mut Nexthop) -> Option<()> {
        // The packet may keep its header (what was added comes out again), or it gets another one.
        let ends = |behavior: u16| {
            let extras = Extras::of(behavior)?;
            if extras.removes && is_v6 {
                Some(true)
            } else {
                extras.unwraps.then_some(false)
            }
        };
        let best = |all: &[(Ipv6Addr, u16)]| {
            let mut last = all.iter().filter_map(|(sid, b)| Some((*sid, ends(*b)?)));
            last.next()
        };
        let (last, rest) = segments.split_last()?;
        let mut out = Vec::new();
        for segment in rest {
            let all = match segment {
                Segment::Node(router) => self.nodes.get(router)?,
                Segment::Link(from, to) => self.links.get(&(*from, *to))?,
            };
            out.push(all.first()?.0);
        }
        let end = |router: &R| best(self.nodes.get(router)?);
        let (sid, inserted) = match last {
            Segment::Node(router) => end(router)?,
            Segment::Link(from, to) => {
                let link = self.links.get(&(*from, *to))?;
                match best(link) {
                    Some(sid) => sid,
                    // The router behind the link can do that as well.
                    None => {
                        out.push(link.first()?.0);
                        end(to)?
                    }
                }
            }
        };
        out.push(sid);
        hop.segments = out;
        hop.inserted = inserted;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_segment_restores_the_packet() {
        let sid = |n: u16| Ipv6Addr::new(0xfc00, n, 0, 0, 0, 0, 0, 1);
        let mut sids = Sids::default();
        sids.add(1, None, sid(1), 1);
        sids.add(2, None, sid(2), 2);
        sids.add(3, None, sid(3), 28);
        sids.add(1, Some(2), sid(12), 5);
        // Not for traffic of others
        sids.add(1, None, sid(9), 20);
        let path = |segments: &[Segment<u8>], is_v6| {
            let mut hop = Nexthop::default();
            sids.apply(segments, is_v6, &mut hop)?;
            Some((hop.segments, hop.inserted))
        };
        let (one, two, three) = (Segment::Node(1), Segment::Node(2), Segment::Node(3));
        assert_eq!(path(&[one, two], true), Some((vec![sid(1), sid(2)], true)));
        assert_eq!(path(&[two], false), None);
        assert_eq!(path(&[three], false), Some((vec![sid(3)], false)));
        assert_eq!(path(&[one], true), None);
        let link = Segment::Link(1, 2);
        assert_eq!(path(&[link], true), Some((vec![sid(12), sid(2)], true)));
    }
}
