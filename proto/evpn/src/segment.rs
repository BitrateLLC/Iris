//! Links that several routers share (RFC 7432 8): others may send to any of these, but only one
//! router at a time puts packets for everybody on the link (RFC 8584).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use iris_core::{OverlayRoute, VXLAN};
use iris_types::{Esi, OverlayInfo, OverlayKey, Rd};

use crate::Routes;

/// How long to wait for what the other routers on the link say (RFC 8584 2.1)
const ELECTION: Duration = Duration::from_secs(3);

/// The Ethernet tag of a route about a whole link
const ALL_NETWORKS: u32 = u32::MAX;

/// So many route targets fit into one route.
const TARGETS: usize = 200;

const SEGMENT_LABEL: u64 = 0x0601;
const ELECTION_COMMUNITY: u64 = 0x0606;
/// Only routers that have the network on the link take part (RFC 8584 4).
const NEEDS_NETWORK: u16 = 0x4000;

/// How the router is found that sends packets for everybody
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Election {
    /// By the number of the network, in turn
    #[default]
    Modulo,
    /// By a number for each network and router, so that others stay where they are if one is lost
    HighestWeight,
    /// The highest preference
    Preference(u16),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SegmentConfig {
    pub esi: Esi,
    /// Only one router has traffic with those behind the link.
    pub single_active: bool,
    pub election: Election,
}

/// What a router says about how to elect
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Candidate {
    algorithm: u8,
    capabilities: u16,
    preference: u16,
}

impl Candidate {
    fn of(election: Election) -> Self {
        let (algorithm, capabilities, preference) = match election {
            Election::Modulo => (0, NEEDS_NETWORK, 0),
            Election::HighestWeight => (1, NEEDS_NETWORK, 0),
            Election::Preference(preference) => (2, 0, preference),
        };
        Self {
            algorithm,
            capabilities,
            preference,
        }
    }

    fn community(self) -> u64 {
        ELECTION_COMMUNITY << 48
            | u64::from(self.algorithm) << 40
            | u64::from(self.capabilities) << 24
            | u64::from(self.preference)
    }

    /// Routers that say nothing do as in RFC 7432.
    fn read(route: &OverlayRoute) -> Self {
        let mut all = route.communities();
        let Some(c) = all.find(|c| c >> 48 == ELECTION_COMMUNITY) else {
            return Self::default();
        };
        Self {
            algorithm: (c >> 40) as u8 & 0x1f,
            capabilities: (c >> 24) as u16,
            preference: c as u16,
        }
    }
}

/// A link of this router that others share
#[derive(Debug, Default)]
pub struct Segment {
    pub cfg: SegmentConfig,
    /// The link itself and VLANs on it, with the bridges they are in
    pub ports: BTreeMap<u32, u32>,
    up_since: Option<Instant>,
}

impl Segment {
    pub fn new(cfg: SegmentConfig) -> Self {
        Self {
            cfg,
            ..Self::default()
        }
    }

    pub fn set_ports(&mut self, ports: BTreeMap<u32, u32>) {
        if ports.is_empty() {
            self.up_since = None;
        } else {
            self.up_since.get_or_insert_with(Instant::now);
        }
        self.ports = ports;
    }

    pub fn is_up(&self) -> bool {
        self.up_since.is_some()
    }

    /// How long until this router may take part
    pub fn waits(&self) -> Option<Duration> {
        let left = ELECTION.checked_sub(self.up_since?.elapsed())?;
        Some(left).filter(|left| !left.is_zero())
    }

    /// Tells the others on the link that this router is there, and everybody that they can get
    /// to it here.
    pub fn routes(
        &self,
        protocol: &str,
        router_id: std::net::Ipv4Addr,
        (local, targets): (IpAddr, &BTreeSet<u64>),
        label: Option<u32>,
    ) -> Vec<(OverlayKey, OverlayRoute)> {
        let esi = self.cfg.esi;
        let election = Candidate::of(self.cfg.election).community();
        let key = OverlayKey::EthernetSegment {
            rd: Rd::of_router(router_id, 0),
            esi,
            router: local,
        };
        let communities = [esi.target(), election];
        let route = OverlayRoute::own(protocol, local, &communities, OverlayInfo::default());
        let mut out = vec![(key, route)];

        let single = u64::from(self.cfg.single_active) << 40;
        let of_link = SEGMENT_LABEL << 48 | single | u64::from(label.unwrap_or(0)) << 4;
        let targets: Vec<u64> = targets.iter().copied().collect();
        for (i, targets) in targets.chunks(TARGETS).enumerate() {
            let mut communities = targets.to_vec();
            communities.push(of_link);
            if label.is_none() {
                communities.push(VXLAN);
            }
            let number = (0..=u16::MAX).rev().nth(i).unwrap_or(0);
            let key = OverlayKey::EthernetAd {
                rd: Rd::of_router(router_id, if i == 0 { 0 } else { number }),
                esi,
                tag: ALL_NETWORKS,
            };
            let info = OverlayInfo {
                labels: vec![0],
                ..OverlayInfo::default()
            };
            out.push((key, OverlayRoute::own(protocol, local, &communities, info)));
        }
        out
    }
}

/// How others get to a shared link through a router
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    pub is_single: bool,
    /// Frames from the link carry it, so that the router does not send them back.
    pub label: u32,
}

/// What other routers say about shared links
#[derive(Debug, Default)]
pub struct Shared {
    members: BTreeMap<Esi, BTreeMap<IpAddr, Candidate>>,
    accesses: BTreeMap<(Esi, IpAddr), Access>,
}

impl Shared {
    pub fn new(routes: &Routes) -> Self {
        let mut out = Self::default();
        for (key, route) in routes {
            match key {
                OverlayKey::EthernetSegment { esi, router, .. } => {
                    let members = out.members.entry(*esi).or_default();
                    members.insert(*router, Candidate::read(route));
                }
                OverlayKey::EthernetAd {
                    esi,
                    tag: ALL_NETWORKS,
                    ..
                } => {
                    let mut all = route.communities();
                    let about = all.find(|c| c >> 48 == SEGMENT_LABEL).unwrap_or(0);
                    let access = Access {
                        is_single: about >> 40 & 1 == 1,
                        label: about as u32 >> 4 & 0xf_ffff,
                    };
                    let router = route.next_hop();
                    out.accesses.extend(router.map(|r| ((*esi, r), access)));
                }
                _ => {}
            }
        }
        out
    }

    pub fn access(&self, esi: Esi, router: IpAddr) -> Option<Access> {
        self.accesses.get(&(esi, router)).copied()
    }

    /// The other routers on a link
    pub fn neighbors(&self, esi: Esi) -> BTreeSet<IpAddr> {
        let members = self.members.get(&esi).into_iter();
        let accesses = (self.accesses.keys()).filter(|(other, _)| *other == esi);
        let members = members.flat_map(|m| m.keys().copied());
        members.chain(accesses.map(|(_, router)| *router)).collect()
    }

    /// Whether this router is the one that sends packets for everybody in a network to the link.
    /// `has_network` says it about another router.
    pub fn is_leader(
        &self,
        segment: &Segment,
        (local, number): (IpAddr, u32),
        has_network: impl Fn(IpAddr) -> bool,
    ) -> bool {
        if !segment.is_up() || segment.waits().is_some() {
            return false;
        }
        let own = Candidate::of(segment.cfg.election);
        let mut all = self.members.get(&segment.cfg.esi).cloned();
        let all = all.get_or_insert_default();
        all.insert(local, own);
        // All have to do the same. If they do not agree they do as in RFC 7432.
        let agree =
            |c: &Candidate| (c.algorithm, c.capabilities) == (own.algorithm, own.capabilities);
        let agrees = all.values().all(agree);
        if agrees && own.capabilities & NEEDS_NETWORK != 0 {
            all.retain(|router, _| *router == local || has_network(*router));
        }
        let lowest = |router: &IpAddr| std::cmp::Reverse(*router);
        let leader = match segment.cfg.election {
            Election::HighestWeight if agrees => all
                .keys()
                .max_by_key(|r| (weight(number, segment.cfg.esi, **r), lowest(r))),
            Election::Preference(_) if agrees => all
                .iter()
                .max_by_key(|(r, c)| (c.preference, lowest(r)))
                .map(|(r, _)| r),
            _ => all.keys().nth(number as usize % all.len()),
        };
        leader == Some(&local)
    }
}

/// RFC 8584 3.2
fn weight(number: u32, esi: Esi, router: IpAddr) -> u32 {
    const A: u32 = 1_103_515_245;
    const B: u32 = 12_345;
    let low = match router {
        IpAddr::V4(ip) => u32::from(ip),
        IpAddr::V6(ip) => u128::from(ip) as u32,
    };
    let digest = crc32(&[&number.to_be_bytes()[..], &esi.0].concat()) & 0x7fff_ffff;
    let mixed = A.wrapping_mul(low).wrapping_add(B) ^ digest;
    A.wrapping_mul(mixed).wrapping_add(B) & 0x7fff_ffff
}

/// The usual one, of IEEE 802.3
fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = crc >> 1 ^ (0xedb8_8320 * (crc & 1));
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    const ESI: Esi = Esi([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);

    fn router(last: u8) -> IpAddr {
        [10, 0, 0, last].into()
    }

    fn segment(election: Election) -> Segment {
        Segment {
            cfg: SegmentConfig {
                esi: ESI,
                single_active: true,
                election,
            },
            ports: BTreeMap::new(),
            up_since: Instant::now().checked_sub(ELECTION),
        }
    }

    /// What a router hears from others that elect like this
    fn heard(others: &[(u8, Election)]) -> Shared {
        let mut routes = Vec::new();
        for (last, election) in others {
            let targets = [1].into();
            let id = [10, 0, 0, *last].into();
            let all = segment(*election).routes("p", id, (router(*last), &targets), Some(77));
            routes.extend(all.into_iter().map(|(k, r)| (k, std::sync::Arc::new(r))));
        }
        Shared::new(&routes)
    }

    #[test]
    fn rfc7432_routes_about_links_are_understood() {
        let shared = heard(&[(2, Election::Modulo)]);
        let access = Access {
            is_single: true,
            label: 77,
        };
        assert_eq!(shared.access(ESI, router(2)), Some(access));
        assert_eq!(shared.access(ESI, router(3)), None);
        assert_eq!(shared.neighbors(ESI), [router(2)].into());
    }

    #[test]
    fn rfc8584_one_router_is_elected() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        // For each network: the last number of the address of the router that is elected
        let elected = |routers: &[(u8, Election)], lacks: &[u8]| -> Vec<u8> {
            let find = |number| {
                let there = routers.iter().filter(|(me, _)| !lacks.contains(me));
                let mut all = there.filter(|(me, election)| {
                    let others = routers.iter().copied().filter(|(other, _)| other != me);
                    let shared = heard(&others.collect::<Vec<_>>());
                    let has = |r| !lacks.iter().any(|l| router(*l) == r);
                    shared.is_leader(&segment(*election), (router(*me), number), has)
                });
                let leader = all.next().unwrap().0;
                assert!(all.next().is_none());
                leader
            };
            (100..112).map(find).collect()
        };
        let all = |election| [2, 3, 4].map(|r| (r, election));
        let turns = elected(&all(Election::Modulo), &[]);
        assert_eq!(turns[..4], [3, 4, 2, 3]);
        // 4 does not have the network.
        let turns = elected(&all(Election::Modulo)[..], &[4]);
        assert!(!turns[..1].contains(&4));

        let before = elected(&all(Election::HighestWeight), &[]);
        assert!([2, 3, 4].iter().all(|r| before.contains(r)));
        let after = elected(&all(Election::HighestWeight)[..2], &[]);
        let mut both = before.iter().zip(&after);
        assert!(both.all(|(old, new)| old == new || *old == 4));

        let mixed = [(2, Election::Preference(5)), (3, Election::Preference(9))];
        assert_eq!(elected(&mixed, &[]), [3; 12]);
        let same = [(2, Election::Preference(5)), (3, Election::Preference(5))];
        assert_eq!(elected(&same, &[]), [2; 12]);
        // They do not agree.
        let different = [(2, Election::Preference(5)), (3, Election::HighestWeight)];
        assert_eq!(elected(&different, &[])[..3], [2, 3, 2]);

        let mut new = segment(Election::Modulo);
        new.up_since = Some(Instant::now());
        assert!(!heard(&[]).is_leader(&new, (router(2), 1), |_| true));
    }
}
