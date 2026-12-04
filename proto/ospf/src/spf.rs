//! OSPFv2 Link-State Database (LSDB), DR/BDR Election, and Dijkstra SPF Engine.
//!
//! Analogous to BIRD's `proto/ospf/lsalib.c`, `proto/ospf/iface.c`, and `proto/ospf/rt.c`.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::Ipv4Net;
use iris_types::{NetAddr, Nexthop};

use crate::packet::{
    LINK_TYPE_P2P, LINK_TYPE_STUB, LINK_TYPE_TRANSIT, LSA_MAX_AGE, LSA_REFRESH_TIME, Lsa, LsaBody,
    LsaHeader, LsrKey, lsa_seq_cmp,
};

/// In-memory Link-State Database storing Router (Type 1), Network (Type 2), and AS-External (Type 5) LSAs.
#[derive(Debug, Default, Clone)]
pub struct Lsdb {
    pub router_lsas: HashMap<Ipv4Addr, Lsa>,
    pub network_lsas: HashMap<Ipv4Addr, Lsa>,
    /// Keyed by `(link_state_id, advertising_router)` so multiple ASBRs can advertise the same prefix.
    pub external_lsas: HashMap<(Ipv4Addr, Ipv4Addr), Lsa>,
}

impl Lsdb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &LsrKey) -> Option<&Lsa> {
        match key.lsa_type {
            1 => self.router_lsas.get(&key.advertising_router),
            2 => self.network_lsas.get(&key.link_state_id),
            5 => self
                .external_lsas
                .get(&(key.link_state_id, key.advertising_router)),
            _ => None,
        }
    }

    /// Returns `true` if `incoming` is strictly more recent than `existing` (RFC 2328 §13.1).
    pub fn is_newer(incoming: &LsaHeader, existing: &LsaHeader) -> bool {
        match lsa_seq_cmp(incoming.seq_num, existing.seq_num) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => {
                if incoming.checksum != existing.checksum {
                    incoming.checksum > existing.checksum
                } else if incoming.age >= LSA_MAX_AGE && existing.age < LSA_MAX_AGE {
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Installs an LSA if it is strictly newer (per RFC 2328 §13.1 signed sequence space)
    /// or not yet present; handles `MaxAge` (3600s) flushes for all LSA types.
    /// Returns `true` if the LSDB changed.
    pub fn install(&mut self, lsa: Lsa) -> bool {
        let is_max_age = lsa.header.age >= LSA_MAX_AGE;
        match &lsa.body {
            LsaBody::Router { .. } => {
                let key = lsa.header.advertising_router;
                if is_max_age {
                    if let Some(existing) = self.router_lsas.get(&key) {
                        if lsa_seq_cmp(lsa.header.seq_num, existing.header.seq_num)
                            != Ordering::Less
                        {
                            self.router_lsas.remove(&key);
                            return true;
                        }
                    }
                    return false;
                }
                if let Some(existing) = self.router_lsas.get(&key) {
                    if !Self::is_newer(&lsa.header, &existing.header) {
                        return false;
                    }
                }
                self.router_lsas.insert(key, lsa);
                true
            }
            LsaBody::Network { .. } => {
                let key = lsa.header.link_state_id;
                if is_max_age {
                    if let Some(existing) = self.network_lsas.get(&key) {
                        if lsa_seq_cmp(lsa.header.seq_num, existing.header.seq_num)
                            != Ordering::Less
                        {
                            self.network_lsas.remove(&key);
                            return true;
                        }
                    }
                    return false;
                }
                if let Some(existing) = self.network_lsas.get(&key) {
                    if !Self::is_newer(&lsa.header, &existing.header) {
                        return false;
                    }
                }
                self.network_lsas.insert(key, lsa);
                true
            }
            LsaBody::AsExternal { .. } => {
                let key = (lsa.header.link_state_id, lsa.header.advertising_router);
                if is_max_age {
                    if let Some(existing) = self.external_lsas.get(&key) {
                        if lsa_seq_cmp(lsa.header.seq_num, existing.header.seq_num)
                            != Ordering::Less
                        {
                            self.external_lsas.remove(&key);
                            return true;
                        }
                    }
                    return false;
                }
                if let Some(existing) = self.external_lsas.get(&key) {
                    if !Self::is_newer(&lsa.header, &existing.header) {
                        return false;
                    }
                }
                self.external_lsas.insert(key, lsa);
                true
            }
        }
    }

    /// Ages all LSAs in the LSDB by `elapsed_secs`.
    ///
    /// Remote LSAs reaching `MaxAge` (3600s) are purged (`changed = true`).
    /// Self-originated LSAs reaching `LSRefreshTime` (1800s) are returned for caller refresh.
    pub fn age_lsas(&mut self, elapsed_secs: u16, local_router_id: Ipv4Addr) -> (bool, Vec<Lsa>) {
        let mut changed = false;
        let mut to_refresh = Vec::new();

        let mut age_map = |lsa: &mut Lsa| -> bool {
            lsa.header.age = lsa.header.age.saturating_add(elapsed_secs).min(LSA_MAX_AGE);
            if lsa.header.advertising_router == local_router_id {
                if lsa.header.age >= LSA_REFRESH_TIME {
                    to_refresh.push(lsa.clone());
                }
                true
            } else if lsa.header.age >= LSA_MAX_AGE {
                changed = true;
                false
            } else {
                true
            }
        };

        self.router_lsas.retain(|_, lsa| age_map(lsa));
        self.network_lsas.retain(|_, lsa| age_map(lsa));
        self.external_lsas.retain(|_, lsa| age_map(lsa));
        (changed, to_refresh)
    }

    pub fn remove_external(&mut self, network_ip: Ipv4Addr, adv_router: Ipv4Addr) -> bool {
        self.external_lsas.remove(&(network_ip, adv_router)).is_some()
    }

    pub fn all_headers(&self) -> Vec<LsaHeader> {
        self.all_lsas().into_iter().map(|l| l.header).collect()
    }

    pub fn all_lsas(&self) -> Vec<Lsa> {
        let mut out = Vec::with_capacity(
            self.router_lsas.len() + self.network_lsas.len() + self.external_lsas.len(),
        );
        out.extend(self.router_lsas.values().cloned());
        out.extend(self.network_lsas.values().cloned());
        out.extend(self.external_lsas.values().cloned());
        out
    }

    pub fn len(&self) -> usize {
        self.router_lsas.len() + self.network_lsas.len() + self.external_lsas.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Candidate descriptor for RFC 2328 §9.4 Broadcast DR/BDR election.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrCandidate {
    pub router_id: Ipv4Addr,
    pub interface_ip: Ipv4Addr,
    pub priority: u8,
    /// DR interface IP currently declared by this router (`0.0.0.0` if none).
    pub declared_dr: Ipv4Addr,
    /// BDR interface IP currently declared by this router (`0.0.0.0` if none).
    pub declared_bdr: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrElectionResult {
    pub dr: Option<DrCandidate>,
    pub bdr: Option<DrCandidate>,
}

fn best_candidate(iter: impl Iterator<Item = DrCandidate>) -> Option<DrCandidate> {
    iter.max_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.router_id.cmp(&b.router_id))
    })
}

/// Executes non-preemptive RFC 2328 §9.4 DR / BDR election among eligible (`priority > 0`) routers.
///
/// Only routers in state `>= TwoWay` (plus self) should be passed in `candidates`.
pub fn elect_dr_bdr(candidates: &[DrCandidate]) -> DrElectionResult {
    let eligible: Vec<DrCandidate> = candidates
        .iter()
        .copied()
        .filter(|c| c.priority > 0)
        .collect();
    if eligible.is_empty() {
        return DrElectionResult {
            dr: None,
            bdr: None,
        };
    }

    // Step 1: Elect BDR from eligible routers NOT declaring themselves DR.
    let pick_bdr = |exclude_router: Option<Ipv4Addr>| -> Option<DrCandidate> {
        let non_dr = eligible.iter().copied().filter(|c| {
            c.declared_dr != c.interface_ip && Some(c.router_id) != exclude_router
        });
        let declared_bdrs = non_dr
            .clone()
            .filter(|c| c.declared_bdr == c.interface_ip);
        best_candidate(declared_bdrs).or_else(|| best_candidate(non_dr))
    };

    let mut bdr = pick_bdr(None);

    // Step 2: Elect DR from eligible routers declaring themselves DR (non-preemptive!).
    // If none declared themselves DR, promote the newly elected BDR and re-elect BDR.
    let declared_drs = eligible
        .iter()
        .copied()
        .filter(|c| c.declared_dr == c.interface_ip);
    let dr = match best_candidate(declared_drs) {
        Some(incumbent_dr) => Some(incumbent_dr),
        None => {
            let promoted = bdr;
            bdr = pick_bdr(promoted.map(|c| c.router_id));
            promoted
        }
    };

    DrElectionResult { dr, bdr }
}

/// First-hop metadata known locally for a direct OSPF neighbor router ID.
#[derive(Debug, Clone)]
pub struct DirectNeighborHop {
    pub gateway: Ipv4Addr,
    pub interface: Option<String>,
}

/// RFC 2328 §16.4.1 strict path-type preference ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OspfRouteType {
    IntraArea = 0,
    ExternalType1 = 1,
    ExternalType2 = 2,
}

/// Route computed by Dijkstra SPF ready to be installed into Iris RIB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedOspfRoute {
    pub prefix: NetAddr,
    pub route_type: OspfRouteType,
    pub metric1: u32,
    pub metric2: Option<u32>,
    pub external_tag: Option<u32>,
    pub nexthop: Nexthop,
    pub advertising_router: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Vertex {
    Router(Ipv4Addr),
    Network(Ipv4Addr),
}

fn direct_hop_for(rid: Ipv4Addr, direct_hops: &HashMap<Ipv4Addr, DirectNeighborHop>) -> Nexthop {
    if let Some(dh) = direct_hops.get(&rid) {
        Nexthop {
            gateway: Some(IpAddr::V4(dh.gateway)),
            interface: dh.interface.clone(),
            weight: 1,
            onlink: false,
        }
    } else {
        Nexthop::via(IpAddr::V4(rid))
    }
}

fn has_back_link(lsdb: &Lsdb, from: Vertex, to: Vertex) -> bool {
    match (from, to) {
        (Vertex::Router(src_rid), Vertex::Router(dst_rid)) => {
            let Some(lsa) = lsdb.router_lsas.get(&dst_rid) else {
                return false;
            };
            let LsaBody::Router { ref links, .. } = lsa.body else {
                return false;
            };
            links
                .iter()
                .any(|l| l.link_type == LINK_TYPE_P2P && l.link_id == src_rid)
        }
        (Vertex::Router(src_rid), Vertex::Network(dr_ip)) => {
            let Some(lsa) = lsdb.network_lsas.get(&dr_ip) else {
                return false;
            };
            let LsaBody::Network {
                ref attached_routers,
                ..
            } = lsa.body
            else {
                return false;
            };
            attached_routers.contains(&src_rid)
        }
        (Vertex::Network(dr_ip), Vertex::Router(dst_rid)) => {
            let Some(lsa) = lsdb.router_lsas.get(&dst_rid) else {
                return false;
            };
            let LsaBody::Router { ref links, .. } = lsa.body else {
                return false;
            };
            links
                .iter()
                .any(|l| l.link_type == LINK_TYPE_TRANSIT && l.link_id == dr_ip)
        }
        (Vertex::Network(_), Vertex::Network(_)) => false,
    }
}

/// Executes RFC 2328 Dijkstra SPF rooted at `root_router_id` over `lsdb` (intra-area + AS-External Type 5).
pub fn compute_spf(
    root_router_id: Ipv4Addr,
    lsdb: &Lsdb,
    direct_hops: &HashMap<Ipv4Addr, DirectNeighborHop>,
) -> Vec<ComputedOspfRoute> {
    let mut dist: HashMap<Vertex, u32> = HashMap::new();
    // `None` means the vertex is a directly attached transit broadcast network of `root_router_id`,
    // so each attached neighbor router resolves to its own direct gateway IP on that segment.
    let mut first_hop: HashMap<Vertex, Option<Nexthop>> = HashMap::new();
    let mut heap: BinaryHeap<Reverse<(u32, Vertex)>> = BinaryHeap::new();

    let root = Vertex::Router(root_router_id);
    dist.insert(root, 0);
    first_hop.insert(root, None);
    heap.push(Reverse((0, root)));

    while let Some(Reverse((cost, v))) = heap.pop() {
        if dist.get(&v).copied().unwrap_or(u32::MAX) < cost {
            continue;
        }

        match v {
            Vertex::Router(rid) => {
                let Some(lsa) = lsdb.router_lsas.get(&rid) else {
                    continue;
                };
                let LsaBody::Router { ref links, .. } = lsa.body else {
                    continue;
                };
                for link in links {
                    let (next_v, edge_cost) = match link.link_type {
                        LINK_TYPE_P2P => (Vertex::Router(link.link_id), u32::from(link.metric)),
                        LINK_TYPE_TRANSIT => (Vertex::Network(link.link_id), u32::from(link.metric)),
                        _ => continue,
                    };
                    // RFC 2328 §16.1: verify bidirectional link before traversing edge
                    if !has_back_link(lsdb, v, next_v) {
                        continue;
                    }
                    let next_cost = cost.saturating_add(edge_cost);
                    if next_cost < dist.get(&next_v).copied().unwrap_or(u32::MAX) {
                        let hop: Option<Nexthop> = if rid == root_router_id {
                            match next_v {
                                Vertex::Router(nbr_rid) => Some(direct_hop_for(nbr_rid, direct_hops)),
                                // Directly attached transit broadcast network: defer first-hop to neighbor router
                                Vertex::Network(_) => None,
                            }
                        } else {
                            match first_hop.get(&v).cloned() {
                                Some(Some(inherited)) => Some(inherited),
                                _ => continue,
                            }
                        };
                        dist.insert(next_v, next_cost);
                        first_hop.insert(next_v, hop);
                        heap.push(Reverse((next_cost, next_v)));
                    }
                }
            }
            Vertex::Network(dr_id) => {
                let Some(lsa) = lsdb.network_lsas.get(&dr_id) else {
                    continue;
                };
                let LsaBody::Network {
                    ref attached_routers,
                    ..
                } = lsa.body
                else {
                    continue;
                };
                let parent_hop = first_hop.get(&v).cloned().flatten();
                for &nbr_rid in attached_routers {
                    if nbr_rid == root_router_id {
                        continue;
                    }
                    let next_v = Vertex::Router(nbr_rid);
                    // RFC 2328 §16.1: verify neighbor's Router-LSA points back to this transit network
                    if !has_back_link(lsdb, v, next_v) {
                        continue;
                    }
                    if cost < dist.get(&next_v).copied().unwrap_or(u32::MAX) {
                        let hop = match &parent_hop {
                            Some(inherited) => inherited.clone(),
                            // Directly attached broadcast segment -> neighbor's own direct gateway IP
                            None => direct_hop_for(nbr_rid, direct_hops),
                        };
                        dist.insert(next_v, cost);
                        first_hop.insert(next_v, Some(hop));
                        heap.push(Reverse((cost, next_v)));
                    }
                }
            }
        }
    }

    let mut best_routes: HashMap<NetAddr, ComputedOspfRoute> = HashMap::new();

    // 1. Intra-area Stub networks (Type 1 Router-LSA stubs)
    for (&vertex, &v_cost) in &dist {
        let Vertex::Router(rid) = vertex else {
            continue;
        };
        if rid == root_router_id {
            continue;
        }
        let Some(Some(hop)) = first_hop.get(&vertex) else {
            continue;
        };
        let Some(lsa) = lsdb.router_lsas.get(&rid) else {
            continue;
        };
        let LsaBody::Router { ref links, .. } = lsa.body else {
            continue;
        };
        for link in links {
            if link.link_type != LINK_TYPE_STUB {
                continue;
            }
            let plen = u32::from(link.link_data).leading_ones() as u8;
            let Ok(v4net) = Ipv4Net::new(link.link_id, plen) else {
                continue;
            };
            let prefix = NetAddr::V4(v4net.trunc());
            let total_cost = v_cost.saturating_add(u32::from(link.metric));

            let cand = ComputedOspfRoute {
                prefix,
                route_type: OspfRouteType::IntraArea,
                metric1: total_cost,
                metric2: None,
                external_tag: None,
                nexthop: hop.clone(),
                advertising_router: rid,
            };
            insert_if_better(&mut best_routes, cand);
        }
    }

    // 2. Remote Intra-area Transit network prefixes (Type 2 Network-LSA)
    for (&dr_ip, net_lsa) in &lsdb.network_lsas {
        let Some(&net_cost) = dist.get(&Vertex::Network(dr_ip)) else {
            continue;
        };
        let Some(Some(hop)) = first_hop.get(&Vertex::Network(dr_ip)) else {
            // Directly attached broadcast segment is already covered by local direct/interface routes
            continue;
        };
        let LsaBody::Network { network_mask, .. } = net_lsa.body else {
            continue;
        };
        let plen = u32::from(network_mask).leading_ones() as u8;
        if let Ok(v4net) = Ipv4Net::new(dr_ip, plen) {
            let cand = ComputedOspfRoute {
                prefix: NetAddr::V4(v4net.trunc()),
                route_type: OspfRouteType::IntraArea,
                metric1: net_cost,
                metric2: None,
                external_tag: None,
                nexthop: hop.clone(),
                advertising_router: net_lsa.header.advertising_router,
            };
            insert_if_better(&mut best_routes, cand);
        }
    }

    // 3. AS-External routes (Type 5 LSA) via reachable ASBRs or RFC 2328 §16.4 forwarding address
    let intra_snapshot: Vec<ComputedOspfRoute> = best_routes
        .values()
        .filter(|r| r.route_type == OspfRouteType::IntraArea)
        .cloned()
        .collect();

    for ((net_ip, asbr_rid), ext_lsa) in &lsdb.external_lsas {
        if *asbr_rid == root_router_id {
            continue;
        }
        let LsaBody::AsExternal {
            network_mask,
            e_bit,
            metric,
            forwarding_address,
            external_tag,
        } = ext_lsa.body
        else {
            continue;
        };

        let (base_cost, hop) = if forwarding_address != Ipv4Addr::UNSPECIFIED {
            // RFC 2328 §16.4: resolve forwarding address via longest-prefix intra-area route
            // or directly attached neighbor gateway.
            let direct_fwd = direct_hops.values().find(|dh| dh.gateway == forwarding_address);
            if let Some(dh) = direct_fwd {
                (
                    0u32,
                    Nexthop {
                        gateway: Some(IpAddr::V4(forwarding_address)),
                        interface: dh.interface.clone(),
                        weight: 1,
                        onlink: false,
                    },
                )
            } else {
                let best_fwd = intra_snapshot
                    .iter()
                    .filter_map(|rt| {
                        let NetAddr::V4(v4) = rt.prefix else {
                            return None;
                        };
                        if v4.contains(&forwarding_address) {
                            Some((v4.prefix_len(), rt))
                        } else {
                            None
                        }
                    })
                    .max_by_key(|(plen, _)| *plen);
                match best_fwd {
                    Some((_, rt)) => (rt.metric1, rt.nexthop.clone()),
                    None => continue, // Unreachable forwarding address -> ignore external LSA
                }
            }
        } else {
            let Some(&asbr_cost) = dist.get(&Vertex::Router(*asbr_rid)) else {
                continue;
            };
            let Some(Some(asbr_hop)) = first_hop.get(&Vertex::Router(*asbr_rid)) else {
                continue;
            };
            (asbr_cost, asbr_hop.clone())
        };

        let plen = u32::from(network_mask).leading_ones() as u8;
        let Ok(v4net) = Ipv4Net::new(*net_ip, plen) else {
            continue;
        };
        let prefix = NetAddr::V4(v4net.trunc());

        let (route_type, m1, m2) = if e_bit {
            (OspfRouteType::ExternalType2, base_cost, Some(metric))
        } else {
            (
                OspfRouteType::ExternalType1,
                base_cost.saturating_add(metric),
                None,
            )
        };
        let cand = ComputedOspfRoute {
            prefix,
            route_type,
            metric1: m1,
            metric2: m2,
            external_tag: Some(external_tag),
            nexthop: hop,
            advertising_router: *asbr_rid,
        };
        insert_if_better(&mut best_routes, cand);
    }

    best_routes.into_values().collect()
}

/// RFC 2328 §16.4.1 route preference: IntraArea < ExternalType1 < ExternalType2.
fn insert_if_better(map: &mut HashMap<NetAddr, ComputedOspfRoute>, cand: ComputedOspfRoute) {
    let replace = match map.get(&cand.prefix) {
        None => true,
        Some(cur) => {
            if cand.route_type != cur.route_type {
                cand.route_type < cur.route_type
            } else if cand.route_type == OspfRouteType::ExternalType2 {
                let m2_c = cand.metric2.unwrap_or(u32::MAX);
                let m2_cur = cur.metric2.unwrap_or(u32::MAX);
                (m2_c, cand.metric1) < (m2_cur, cur.metric1)
            } else {
                cand.metric1 < cur.metric1
            }
        }
    };
    if replace {
        map.insert(cand.prefix, cand);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{
        LSA_TYPE_AS_EXTERNAL, LSA_TYPE_NETWORK, LSA_TYPE_ROUTER, LsaHeader, RouterLink,
    };
    use std::str::FromStr;

    fn mk_router_lsa(rid: Ipv4Addr, seq: u32, links: Vec<RouterLink>) -> Lsa {
        Lsa {
            header: LsaHeader {
                age: 1,
                options: 0x02,
                lsa_type: LSA_TYPE_ROUTER,
                link_state_id: rid,
                advertising_router: rid,
                seq_num: seq,
                checksum: 0,
            },
            body: LsaBody::Router { flags: 0, links },
        }
        .with_checksum()
    }

    #[test]
    fn dijkstra_resolves_diamond_intra_and_type5_external_routes() {
        let r1 = Ipv4Addr::new(1, 1, 1, 1);
        let r2 = Ipv4Addr::new(2, 2, 2, 2);
        let r3 = Ipv4Addr::new(3, 3, 3, 3);

        let mut lsdb = Lsdb::new();
        lsdb.install(mk_router_lsa(
            r1,
            1,
            vec![
                RouterLink {
                    link_id: r2,
                    link_data: Ipv4Addr::new(10, 0, 12, 1),
                    link_type: LINK_TYPE_P2P,
                    metric: 10,
                },
                RouterLink {
                    link_id: r3,
                    link_data: Ipv4Addr::new(10, 0, 13, 1),
                    link_type: LINK_TYPE_P2P,
                    metric: 50,
                },
            ],
        ));
        lsdb.install(mk_router_lsa(
            r2,
            1,
            vec![
                RouterLink {
                    link_id: r1,
                    link_data: Ipv4Addr::new(10, 0, 12, 2),
                    link_type: LINK_TYPE_P2P,
                    metric: 10,
                },
                RouterLink {
                    link_id: r3,
                    link_data: Ipv4Addr::new(10, 0, 23, 2),
                    link_type: LINK_TYPE_P2P,
                    metric: 10,
                },
            ],
        ));
        lsdb.install(mk_router_lsa(
            r3,
            1,
            vec![
                RouterLink {
                    link_id: r2,
                    link_data: Ipv4Addr::new(10, 0, 23, 3),
                    link_type: LINK_TYPE_P2P,
                    metric: 10,
                },
                RouterLink {
                    link_id: Ipv4Addr::new(192, 168, 30, 0),
                    link_data: Ipv4Addr::new(255, 255, 255, 0),
                    link_type: LINK_TYPE_STUB,
                    metric: 5,
                },
            ],
        ));
        lsdb.install(
            Lsa {
                header: LsaHeader {
                    age: 1,
                    options: 0x02,
                    lsa_type: LSA_TYPE_AS_EXTERNAL,
                    link_state_id: Ipv4Addr::new(203, 0, 113, 0),
                    advertising_router: r3,
                    seq_num: 1,
                    checksum: 0,
                },
                body: LsaBody::AsExternal {
                    network_mask: Ipv4Addr::new(255, 255, 255, 0),
                    e_bit: true,
                    metric: 20,
                    forwarding_address: Ipv4Addr::UNSPECIFIED,
                    external_tag: 65001,
                },
            }
            .with_checksum(),
        );

        let mut direct_hops = HashMap::new();
        direct_hops.insert(
            r2,
            DirectNeighborHop {
                gateway: Ipv4Addr::new(10, 0, 12, 2),
                interface: Some("eth0".into()),
            },
        );
        direct_hops.insert(
            r3,
            DirectNeighborHop {
                gateway: Ipv4Addr::new(10, 0, 13, 3),
                interface: Some("eth1".into()),
            },
        );

        let routes = compute_spf(r1, &lsdb, &direct_hops);
        let stub = routes
            .iter()
            .find(|r| r.prefix == NetAddr::from_str("192.168.30.0/24").unwrap())
            .unwrap();
        assert_eq!(stub.route_type, OspfRouteType::IntraArea);
        assert_eq!(stub.metric1, 25);
        assert_eq!(
            stub.nexthop,
            Nexthop::via_dev("10.0.12.2".parse().unwrap(), "eth0")
        );

        let ext = routes
            .iter()
            .find(|r| r.prefix == NetAddr::from_str("203.0.113.0/24").unwrap())
            .unwrap();
        assert_eq!(ext.route_type, OspfRouteType::ExternalType2);
        assert_eq!(ext.metric1, 20);
        assert_eq!(ext.metric2, Some(20));
        assert_eq!(ext.external_tag, Some(65001));
    }

    #[test]
    fn broadcast_dr_resolves_attached_neighbor_direct_gateway() {
        let r1 = Ipv4Addr::new(1, 1, 1, 1); // DR
        let r2 = Ipv4Addr::new(2, 2, 2, 2);
        let dr_ip = Ipv4Addr::new(10, 0, 0, 1);

        let mut lsdb = Lsdb::new();
        lsdb.install(mk_router_lsa(
            r1,
            1,
            vec![RouterLink {
                link_id: dr_ip,
                link_data: dr_ip,
                link_type: LINK_TYPE_TRANSIT,
                metric: 10,
            }],
        ));
        lsdb.install(mk_router_lsa(
            r2,
            1,
            vec![
                RouterLink {
                    link_id: dr_ip,
                    link_data: Ipv4Addr::new(10, 0, 0, 2),
                    link_type: LINK_TYPE_TRANSIT,
                    metric: 10,
                },
                RouterLink {
                    link_id: Ipv4Addr::new(172, 16, 2, 0),
                    link_data: Ipv4Addr::new(255, 255, 255, 0),
                    link_type: LINK_TYPE_STUB,
                    metric: 1,
                },
            ],
        ));
        lsdb.install(
            Lsa {
                header: LsaHeader {
                    age: 1,
                    options: 0x02,
                    lsa_type: LSA_TYPE_NETWORK,
                    link_state_id: dr_ip,
                    advertising_router: r1,
                    seq_num: 1,
                    checksum: 0,
                },
                body: LsaBody::Network {
                    network_mask: Ipv4Addr::new(255, 255, 255, 0),
                    attached_routers: vec![r1, r2],
                },
            }
            .with_checksum(),
        );

        let mut direct_hops = HashMap::new();
        direct_hops.insert(
            r2,
            DirectNeighborHop {
                gateway: Ipv4Addr::new(10, 0, 0, 2),
                interface: Some("eth0".into()),
            },
        );

        let routes = compute_spf(r1, &lsdb, &direct_hops);
        let r2_stub = routes
            .iter()
            .find(|r| r.prefix == NetAddr::from_str("172.16.2.0/24").unwrap())
            .unwrap();
        assert_eq!(
            r2_stub.nexthop,
            Nexthop::via_dev("10.0.0.2".parse().unwrap(), "eth0")
        );
    }

    #[test]
    fn dr_bdr_election_is_non_preemptive_and_uses_interface_ip() {
        let res = elect_dr_bdr(&[
            DrCandidate {
                router_id: Ipv4Addr::new(1, 1, 1, 1),
                interface_ip: Ipv4Addr::new(10, 0, 0, 1),
                priority: 1,
                declared_dr: Ipv4Addr::new(10, 0, 0, 1), // incumbent DR
                declared_bdr: Ipv4Addr::UNSPECIFIED,
            },
            DrCandidate {
                router_id: Ipv4Addr::new(2, 2, 2, 2),
                interface_ip: Ipv4Addr::new(10, 0, 0, 2),
                priority: 100, // higher priority newcomer must NOT preempt incumbent DR
                declared_dr: Ipv4Addr::UNSPECIFIED,
                declared_bdr: Ipv4Addr::UNSPECIFIED,
            },
            DrCandidate {
                router_id: Ipv4Addr::new(3, 3, 3, 3),
                interface_ip: Ipv4Addr::new(10, 0, 0, 3),
                priority: 1,
                declared_dr: Ipv4Addr::UNSPECIFIED,
                declared_bdr: Ipv4Addr::UNSPECIFIED,
            },
        ]);
        assert_eq!(res.dr.map(|c| c.interface_ip), Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(res.bdr.map(|c| c.interface_ip), Some(Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn lsdb_never_overwrites_newer_lsa_with_older_seq() {
        let mut lsdb = Lsdb::new();
        let r1 = Ipv4Addr::new(1, 1, 1, 1);
        assert!(lsdb.install(mk_router_lsa(r1, 0x8000_0005, vec![])));
        // Older seq with different body must be rejected
        let older_diff = mk_router_lsa(
            r1,
            0x8000_0002,
            vec![RouterLink {
                link_id: Ipv4Addr::new(10, 0, 0, 0),
                link_data: Ipv4Addr::new(255, 255, 255, 0),
                link_type: LINK_TYPE_STUB,
                metric: 1,
            }],
        );
        assert!(!lsdb.install(older_diff));
        assert_eq!(lsdb.router_lsas[&r1].header.seq_num, 0x8000_0005);
    }
}
