//! OSPFv2 Link-State Database (LSDB), DR/BDR Election, and Dijkstra SPF Engine.
//!
//! Analogous to BIRD's `proto/ospf/lsalib.c`, `proto/ospf/iface.c`, and `proto/ospf/rt.c`.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::Ipv4Net;
use iris_types::{NetAddr, Nexthop};

use crate::packet::{
    LINK_TYPE_P2P, LINK_TYPE_STUB, LINK_TYPE_TRANSIT, LSA_LS_INFINITY, LSA_MAX_AGE,
    LSA_REFRESH_TIME, LSA_TYPE_SUMMARY_ASBR, LSA_TYPE_SUMMARY_NET, Lsa, LsaBody, LsaHeader,
    LsrKey, lsa_seq_cmp,
};

/// Returns `true` if `mask` is a valid contiguous IPv4 prefix mask (e.g. `255.255.255.0`).
fn is_contiguous_mask(mask: Ipv4Addr) -> bool {
    let bits = u32::from(mask);
    let inv = !bits;
    (inv & inv.wrapping_add(1)) == 0
}

/// In-memory Link-State Database storing Router (Type 1), Network (Type 2),
/// Summary-Network (Type 3), Summary-ASBR (Type 4), and AS-External (Type 5) LSAs.
#[derive(Debug, Default, Clone)]
pub struct Lsdb {
    pub router_lsas: HashMap<Ipv4Addr, Lsa>,
    pub network_lsas: HashMap<Ipv4Addr, Lsa>,
    /// Keyed by `(link_state_id, advertising_router)` for Type-3 Network-Summary LSAs.
    pub summary_net_lsas: HashMap<(Ipv4Addr, Ipv4Addr), Lsa>,
    /// Keyed by `(asbr_router_id, abr_router_id)` for Type-4 ASBR-Summary LSAs.
    pub summary_asbr_lsas: HashMap<(Ipv4Addr, Ipv4Addr), Lsa>,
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
            LSA_TYPE_SUMMARY_NET => self
                .summary_net_lsas
                .get(&(key.link_state_id, key.advertising_router)),
            LSA_TYPE_SUMMARY_ASBR => self
                .summary_asbr_lsas
                .get(&(key.link_state_id, key.advertising_router)),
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
                } else { incoming.age >= LSA_MAX_AGE && existing.age < LSA_MAX_AGE }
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
                    if let Some(existing) = self.router_lsas.get(&key)
                        && lsa_seq_cmp(lsa.header.seq_num, existing.header.seq_num)
                            != Ordering::Less
                        {
                            self.router_lsas.remove(&key);
                            return true;
                        }
                    return false;
                }
                if let Some(existing) = self.router_lsas.get(&key)
                    && !Self::is_newer(&lsa.header, &existing.header) {
                        return false;
                    }
                self.router_lsas.insert(key, lsa);
                true
            }
            LsaBody::Network { .. } => {
                let key = lsa.header.link_state_id;
                if is_max_age {
                    if let Some(existing) = self.network_lsas.get(&key)
                        && lsa_seq_cmp(lsa.header.seq_num, existing.header.seq_num)
                            != Ordering::Less
                        {
                            self.network_lsas.remove(&key);
                            return true;
                        }
                    return false;
                }
                if let Some(existing) = self.network_lsas.get(&key)
                    && !Self::is_newer(&lsa.header, &existing.header) {
                        return false;
                    }
                self.network_lsas.insert(key, lsa);
                true
            }
            LsaBody::Summary { .. } => {
                let key = (lsa.header.link_state_id, lsa.header.advertising_router);
                let map = if lsa.header.lsa_type == LSA_TYPE_SUMMARY_ASBR {
                    &mut self.summary_asbr_lsas
                } else {
                    &mut self.summary_net_lsas
                };
                if is_max_age {
                    if let Some(existing) = map.get(&key)
                        && lsa_seq_cmp(lsa.header.seq_num, existing.header.seq_num)
                            != Ordering::Less
                        {
                            map.remove(&key);
                            return true;
                        }
                    return false;
                }
                if let Some(existing) = map.get(&key)
                    && !Self::is_newer(&lsa.header, &existing.header) {
                        return false;
                    }
                map.insert(key, lsa);
                true
            }
            LsaBody::AsExternal { .. } => {
                let key = (lsa.header.link_state_id, lsa.header.advertising_router);
                if is_max_age {
                    if let Some(existing) = self.external_lsas.get(&key)
                        && lsa_seq_cmp(lsa.header.seq_num, existing.header.seq_num)
                            != Ordering::Less
                        {
                            self.external_lsas.remove(&key);
                            return true;
                        }
                    return false;
                }
                if let Some(existing) = self.external_lsas.get(&key)
                    && !Self::is_newer(&lsa.header, &existing.header) {
                        return false;
                    }
                self.external_lsas.insert(key, lsa);
                true
            }
            LsaBody::OpaqueRaw(_) => false,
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
        self.summary_net_lsas.retain(|_, lsa| age_map(lsa));
        self.summary_asbr_lsas.retain(|_, lsa| age_map(lsa));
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
        let mut out = Vec::with_capacity(self.len());
        out.extend(self.router_lsas.values().cloned());
        out.extend(self.network_lsas.values().cloned());
        out.extend(self.summary_net_lsas.values().cloned());
        out.extend(self.summary_asbr_lsas.values().cloned());
        out.extend(self.external_lsas.values().cloned());
        out
    }

    pub fn len(&self) -> usize {
        self.router_lsas.len()
            + self.network_lsas.len()
            + self.summary_net_lsas.len()
            + self.summary_asbr_lsas.len()
            + self.external_lsas.len()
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
    InterArea = 1,
    ExternalType1 = 2,
    ExternalType2 = 3,
}

/// Route computed by Dijkstra SPF ready to be installed into Iris RIB (supports ECMP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedOspfRoute {
    pub prefix: NetAddr,
    pub route_type: OspfRouteType,
    pub metric1: u32,
    pub metric2: Option<u32>,
    pub external_tag: Option<u32>,
    pub nexthop: Nexthop,
    pub nexthops: Vec<Nexthop>,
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

fn merge_hops(dst: &mut Vec<Nexthop>, src: &[Nexthop]) {
    for nh in src {
        if !dst.contains(nh) {
            dst.push(nh.clone());
        }
    }
}

/// Executes RFC 2328 Dijkstra SPF rooted at `root_router_id` over `lsdb`
/// (Intra-Area Type 1/2 + Inter-Area Type 3/4 + AS-External Type 5, with ECMP).
pub fn compute_spf(
    root_router_id: Ipv4Addr,
    lsdb: &Lsdb,
    direct_hops: &HashMap<Ipv4Addr, DirectNeighborHop>,
) -> Vec<ComputedOspfRoute> {
    let mut dist: HashMap<Vertex, u32> = HashMap::new();
    let mut first_hops: HashMap<Vertex, Vec<Nexthop>> = HashMap::new();
    // Tracks directly attached transit broadcast networks of `root_router_id`.
    let mut direct_transit: HashSet<Vertex> = HashSet::new();
    let mut heap: BinaryHeap<Reverse<(u32, Vertex)>> = BinaryHeap::new();

    let root = Vertex::Router(root_router_id);
    dist.insert(root, 0);
    first_hops.insert(root, Vec::new());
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
                let parent_hops = first_hops.get(&v).cloned().unwrap_or_default();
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
                    let cur_cost = dist.get(&next_v).copied().unwrap_or(u32::MAX);
                    if next_cost > cur_cost {
                        continue;
                    }

                    let new_hops: Vec<Nexthop> = if rid == root_router_id {
                        match next_v {
                            Vertex::Router(nbr_rid) => vec![direct_hop_for(nbr_rid, direct_hops)],
                            Vertex::Network(_) => Vec::new(),
                        }
                    } else if !parent_hops.is_empty() {
                        parent_hops.clone()
                    } else {
                        continue;
                    };

                    if next_cost < cur_cost {
                        dist.insert(next_v, next_cost);
                        if rid == root_router_id && matches!(next_v, Vertex::Network(_)) {
                            direct_transit.insert(next_v);
                            first_hops.insert(next_v, Vec::new());
                        } else {
                            direct_transit.remove(&next_v);
                            first_hops.insert(next_v, new_hops);
                        }
                        heap.push(Reverse((next_cost, next_v)));
                    } else {
                        // Equal-cost ECMP path: merge first hops
                        if rid == root_router_id && matches!(next_v, Vertex::Network(_)) {
                            direct_transit.insert(next_v);
                        } else {
                            let entry = first_hops.entry(next_v).or_default();
                            merge_hops(entry, &new_hops);
                        }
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
                let is_direct = direct_transit.contains(&v);
                let parent_hops = first_hops.get(&v).cloned().unwrap_or_default();
                for &nbr_rid in attached_routers {
                    if nbr_rid == root_router_id {
                        continue;
                    }
                    let next_v = Vertex::Router(nbr_rid);
                    if !has_back_link(lsdb, v, next_v) {
                        continue;
                    }
                    let cur_cost = dist.get(&next_v).copied().unwrap_or(u32::MAX);
                    if cost > cur_cost {
                        continue;
                    }
                    let new_hops = if is_direct {
                        vec![direct_hop_for(nbr_rid, direct_hops)]
                    } else if !parent_hops.is_empty() {
                        parent_hops.clone()
                    } else {
                        continue;
                    };
                    if cost < cur_cost {
                        dist.insert(next_v, cost);
                        first_hops.insert(next_v, new_hops);
                        heap.push(Reverse((cost, next_v)));
                    } else {
                        let entry = first_hops.entry(next_v).or_default();
                        merge_hops(entry, &new_hops);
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
        let Some(hops) = first_hops.get(&vertex).filter(|h| !h.is_empty()) else {
            continue;
        };
        let Some(lsa) = lsdb.router_lsas.get(&rid) else {
            continue;
        };
        let LsaBody::Router { ref links, .. } = lsa.body else {
            continue;
        };
        for link in links {
            if link.link_type != LINK_TYPE_STUB || !is_contiguous_mask(link.link_data) {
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
                nexthop: hops[0].clone(),
                nexthops: hops.clone(),
                advertising_router: rid,
            };
            insert_if_better(&mut best_routes, cand);
        }
    }

    // 2. Remote Intra-area Transit network prefixes (Type 2 Network-LSA)
    for (&dr_ip, net_lsa) in &lsdb.network_lsas {
        let net_v = Vertex::Network(dr_ip);
        let Some(&net_cost) = dist.get(&net_v) else {
            continue;
        };
        if direct_transit.contains(&net_v) {
            continue;
        }
        let Some(hops) = first_hops.get(&net_v).filter(|h| !h.is_empty()) else {
            continue;
        };
        let LsaBody::Network { network_mask, .. } = net_lsa.body else {
            continue;
        };
        if !is_contiguous_mask(network_mask) {
            continue;
        }
        let plen = u32::from(network_mask).leading_ones() as u8;
        if let Ok(v4net) = Ipv4Net::new(dr_ip, plen) {
            let cand = ComputedOspfRoute {
                prefix: NetAddr::V4(v4net.trunc()),
                route_type: OspfRouteType::IntraArea,
                metric1: net_cost,
                metric2: None,
                external_tag: None,
                nexthop: hops[0].clone(),
                nexthops: hops.clone(),
                advertising_router: net_lsa.header.advertising_router,
            };
            insert_if_better(&mut best_routes, cand);
        }
    }

    let router_has_flag = |rid: Ipv4Addr, bit: u8| -> bool {
        matches!(
            lsdb.router_lsas.get(&rid).map(|l| &l.body),
            Some(LsaBody::Router { flags, .. }) if (*flags & bit) != 0
        )
    };

    // 3. Inter-area Summary routes (Type 3 Network-Summary LSA, RFC 2328 §16.2)
    for ((net_ip, abr_rid), sum_lsa) in &lsdb.summary_net_lsas {
        if *abr_rid == root_router_id {
            continue;
        }
        // P2-16 / RFC 2328 §16.2: Advertising router must have the ABR B-bit (0x01) set
        if !router_has_flag(*abr_rid, 0x01) {
            continue;
        }
        let LsaBody::Summary {
            network_mask,
            metric,
        } = sum_lsa.body
        else {
            continue;
        };
        if metric >= LSA_LS_INFINITY || !is_contiguous_mask(network_mask) {
            continue;
        }
        let abr_v = Vertex::Router(*abr_rid);
        let Some(&abr_cost) = dist.get(&abr_v) else {
            continue;
        };
        let Some(hops) = first_hops.get(&abr_v).filter(|h| !h.is_empty()) else {
            continue;
        };
        let plen = u32::from(network_mask).leading_ones() as u8;
        let Ok(v4net) = Ipv4Net::new(*net_ip, plen) else {
            continue;
        };
        let cand = ComputedOspfRoute {
            prefix: NetAddr::V4(v4net.trunc()),
            route_type: OspfRouteType::InterArea,
            metric1: abr_cost.saturating_add(metric),
            metric2: None,
            external_tag: None,
            nexthop: hops[0].clone(),
            nexthops: hops.clone(),
            advertising_router: *abr_rid,
        };
        insert_if_better(&mut best_routes, cand);
    }

    // Compute inter-area ASBR reachability table from Type-4 ASBR-Summary LSAs (RFC 2328 §16.2)
    let mut inter_asbr: HashMap<Ipv4Addr, (u32, Vec<Nexthop>)> = HashMap::new();
    for ((asbr_rid, abr_rid), sum_lsa) in &lsdb.summary_asbr_lsas {
        if *abr_rid == root_router_id || *asbr_rid == root_router_id {
            continue;
        }
        // P2-16 / RFC 2328 §16.2: Type-4 advertiser must set the ABR B-bit (0x01)
        if !router_has_flag(*abr_rid, 0x01) {
            continue;
        }
        let LsaBody::Summary { metric, .. } = sum_lsa.body else {
            continue;
        };
        if metric >= LSA_LS_INFINITY {
            continue;
        }
        let abr_v = Vertex::Router(*abr_rid);
        let Some(&abr_cost) = dist.get(&abr_v) else {
            continue;
        };
        let Some(hops) = first_hops.get(&abr_v).filter(|h| !h.is_empty()) else {
            continue;
        };
        let total = abr_cost.saturating_add(metric);
        match inter_asbr.get_mut(asbr_rid) {
            None => {
                inter_asbr.insert(*asbr_rid, (total, hops.clone()));
            }
            Some((cur_cost, cur_hops)) => {
                if total < *cur_cost {
                    *cur_cost = total;
                    *cur_hops = hops.clone();
                } else if total == *cur_cost {
                    merge_hops(cur_hops, hops);
                }
            }
        }
    }

    // 4. AS-External routes (Type 5 LSA) via intra-area ASBR, Type-4 Summary-ASBR, or forwarding address
    let intra_inter_snapshot: Vec<ComputedOspfRoute> = best_routes
        .values()
        .filter(|r| matches!(r.route_type, OspfRouteType::IntraArea | OspfRouteType::InterArea))
        .cloned()
        .collect();

    // Collect directly connected stub/transit subnets of root for OSPF-18 forwarding-address resolution
    let mut root_connected_nets: Vec<Ipv4Net> = Vec::new();
    if let Some(root_lsa) = lsdb.router_lsas.get(&root_router_id)
        && let LsaBody::Router { links, .. } = &root_lsa.body
    {
        for l in links {
            if l.link_type == LINK_TYPE_STUB && is_contiguous_mask(l.link_data) {
                let plen = u32::from(l.link_data).leading_ones() as u8;
                if let Ok(net) = Ipv4Net::new(l.link_id, plen) {
                    root_connected_nets.push(net.trunc());
                }
            } else if l.link_type == LINK_TYPE_TRANSIT
                && let Some(net_lsa) = lsdb.network_lsas.get(&l.link_id)
                && let LsaBody::Network { network_mask, .. } = net_lsa.body
                && is_contiguous_mask(network_mask)
            {
                let plen = u32::from(network_mask).leading_ones() as u8;
                if let Ok(net) = Ipv4Net::new(l.link_id, plen) {
                    root_connected_nets.push(net.trunc());
                }
            }
        }
    }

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
        if metric >= LSA_LS_INFINITY || !is_contiguous_mask(network_mask) {
            continue;
        }

        // P2-16 / RFC 2328 §16.4: An intra-area ASBR must have the E-bit (0x02) set on its Router-LSA
        let intra_asbr_valid = router_has_flag(*asbr_rid, 0x02);
        let (base_cost, hops) = if forwarding_address != Ipv4Addr::UNSPECIFIED {
            let direct_fwd = direct_hops.values().find(|dh| dh.gateway == forwarding_address);
            if let Some(dh) = direct_fwd {
                (
                    0u32,
                    vec![Nexthop {
                        gateway: Some(IpAddr::V4(forwarding_address)),
                        interface: dh.interface.clone(),
                        weight: 1,
                        onlink: false,
                    }],
                )
            } else if root_connected_nets.iter().any(|net| net.contains(&forwarding_address)) {
                // OSPF-18 / RFC 2328 §16.4: Forwarding address lies on a directly connected
                // non-OSPF subnet -> use forwarding_address directly as next-hop!
                (
                    0u32,
                    vec![Nexthop {
                        gateway: Some(IpAddr::V4(forwarding_address)),
                        interface: None,
                        weight: 1,
                        onlink: false,
                    }],
                )
            } else {
                let best_fwd = intra_inter_snapshot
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
                    Some((_, rt)) => (rt.metric1, rt.nexthops.clone()),
                    None => continue,
                }
            }
        } else if intra_asbr_valid
            && let (Some(&asbr_cost), Some(asbr_hops)) = (
                dist.get(&Vertex::Router(*asbr_rid)),
                first_hops
                    .get(&Vertex::Router(*asbr_rid))
                    .filter(|h| !h.is_empty()),
            )
        {
            (asbr_cost, asbr_hops.clone())
        } else if let Some((asbr_cost, asbr_hops)) = inter_asbr.get(asbr_rid) {
            (*asbr_cost, asbr_hops.clone())
        } else {
            continue;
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
            nexthop: hops[0].clone(),
            nexthops: hops,
            advertising_router: *asbr_rid,
        };
        insert_if_better(&mut best_routes, cand);
    }

    best_routes.into_values().collect()
}

/// RFC 2328 §16.4.1 route preference: IntraArea < InterArea < ExternalType1 < ExternalType2,
/// merging equal-cost ECMP nexthops when route type and metrics match.
fn insert_if_better(map: &mut HashMap<NetAddr, ComputedOspfRoute>, cand: ComputedOspfRoute) {
    match map.get_mut(&cand.prefix) {
        None => {
            map.insert(cand.prefix, cand);
        }
        Some(cur) => {
            let ord = if cand.route_type != cur.route_type {
                cand.route_type.cmp(&cur.route_type)
            } else if cand.route_type == OspfRouteType::ExternalType2 {
                let m2_c = cand.metric2.unwrap_or(u32::MAX);
                let m2_cur = cur.metric2.unwrap_or(u32::MAX);
                (m2_c, cand.metric1).cmp(&(m2_cur, cur.metric1))
            } else {
                cand.metric1.cmp(&cur.metric1)
            };
            match ord {
                Ordering::Less => {
                    *cur = cand;
                }
                Ordering::Equal => {
                    merge_hops(&mut cur.nexthops, &cand.nexthops);
                }
                Ordering::Greater => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{
        LSA_TYPE_AS_EXTERNAL, LSA_TYPE_NETWORK, LSA_TYPE_ROUTER, LsaHeader, RouterLink,
    };
    use std::str::FromStr;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn link(link_type: u8, link_id: Ipv4Addr, link_data: Ipv4Addr, metric: u16) -> RouterLink {
        RouterLink {
            link_id,
            link_data,
            link_type,
            metric,
        }
    }

    fn lsa(lsa_type: u8, id: Ipv4Addr, adv: Ipv4Addr, seq: u32, body: LsaBody) -> Lsa {
        Lsa {
            header: LsaHeader {
                age: 1,
                options: 0x02,
                lsa_type,
                link_state_id: id,
                advertising_router: adv,
                seq_num: seq,
                checksum: 0,
                length: 0,
            },
            body,
        }
        .with_checksum()
    }

    fn mk_router_lsa(rid: Ipv4Addr, seq: u32, links: Vec<RouterLink>) -> Lsa {
        lsa(
            LSA_TYPE_ROUTER,
            rid,
            rid,
            seq,
            LsaBody::Router { flags: 0, links },
        )
    }

    fn hops(list: &[(Ipv4Addr, &str, &str)]) -> HashMap<Ipv4Addr, DirectNeighborHop> {
        list.iter()
            .map(|&(rid, gateway, dev)| {
                let hop = DirectNeighborHop {
                    gateway: ip(gateway),
                    interface: Some(dev.into()),
                };
                (rid, hop)
            })
            .collect()
    }

    fn route<'a>(routes: &'a [ComputedOspfRoute], prefix: &str) -> &'a ComputedOspfRoute {
        let prefix = NetAddr::from_str(prefix).unwrap();
        routes.iter().find(|r| r.prefix == prefix).unwrap()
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
                link(LINK_TYPE_P2P, r2, ip("10.0.12.1"), 10),
                link(LINK_TYPE_P2P, r3, ip("10.0.13.1"), 50),
            ],
        ));
        lsdb.install(mk_router_lsa(
            r2,
            1,
            vec![
                link(LINK_TYPE_P2P, r1, ip("10.0.12.2"), 10),
                link(LINK_TYPE_P2P, r3, ip("10.0.23.2"), 10),
            ],
        ));
        // r3 is an ASBR (E-bit = 0x02)
        lsdb.install(lsa(
            LSA_TYPE_ROUTER,
            r3,
            r3,
            1,
            LsaBody::Router {
                flags: 0x02,
                links: vec![
                    link(LINK_TYPE_P2P, r2, ip("10.0.23.3"), 10),
                    link(LINK_TYPE_STUB, ip("192.168.30.0"), ip("255.255.255.0"), 5),
                ],
            },
        ));
        lsdb.install(lsa(
            LSA_TYPE_AS_EXTERNAL,
            ip("203.0.113.0"),
            r3,
            1,
            LsaBody::AsExternal {
                network_mask: Ipv4Addr::new(255, 255, 255, 0),
                e_bit: true,
                metric: 20,
                forwarding_address: Ipv4Addr::UNSPECIFIED,
                external_tag: 65001,
            },
        ));

        let direct_hops = hops(&[(r2, "10.0.12.2", "eth0"), (r3, "10.0.13.3", "eth1")]);

        let routes = compute_spf(r1, &lsdb, &direct_hops);
        let stub = route(&routes, "192.168.30.0/24");
        assert_eq!(stub.route_type, OspfRouteType::IntraArea);
        assert_eq!(stub.metric1, 25);
        assert_eq!(
            stub.nexthop,
            Nexthop::via_dev("10.0.12.2".parse().unwrap(), "eth0")
        );

        let ext = route(&routes, "203.0.113.0/24");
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
            vec![link(LINK_TYPE_TRANSIT, dr_ip, dr_ip, 10)],
        ));
        lsdb.install(mk_router_lsa(
            r2,
            1,
            vec![
                link(LINK_TYPE_TRANSIT, dr_ip, ip("10.0.0.2"), 10),
                link(LINK_TYPE_STUB, ip("172.16.2.0"), ip("255.255.255.0"), 1),
            ],
        ));
        lsdb.install(lsa(
            LSA_TYPE_NETWORK,
            dr_ip,
            r1,
            1,
            LsaBody::Network {
                network_mask: Ipv4Addr::new(255, 255, 255, 0),
                attached_routers: vec![r1, r2],
            },
        ));

        let direct_hops = hops(&[(r2, "10.0.0.2", "eth0")]);

        let routes = compute_spf(r1, &lsdb, &direct_hops);
        let r2_stub = route(&routes, "172.16.2.0/24");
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
        assert_eq!(
            res.dr.map(|c| c.interface_ip),
            Some(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(
            res.bdr.map(|c| c.interface_ip),
            Some(Ipv4Addr::new(10, 0, 0, 2))
        );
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
            vec![link(LINK_TYPE_STUB, ip("10.0.0.0"), ip("255.255.255.0"), 1)],
        );
        assert!(!lsdb.install(older_diff));
        assert_eq!(lsdb.router_lsas[&r1].header.seq_num, 0x8000_0005);
    }

    #[test]
    fn ecmp_diamond_and_type3_type4_summary_lsas() {
        let r1 = Ipv4Addr::new(1, 1, 1, 1);
        let r2 = Ipv4Addr::new(2, 2, 2, 2);
        let r3 = Ipv4Addr::new(3, 3, 3, 3);
        let r4 = Ipv4Addr::new(4, 4, 4, 4); // ABR reachable via equal-cost R2 & R3
        let remote_asbr = Ipv4Addr::new(9, 9, 9, 9); // ASBR in another area

        let mut lsdb = Lsdb::new();
        lsdb.install(mk_router_lsa(
            r1,
            1,
            vec![
                link(LINK_TYPE_P2P, r2, ip("10.0.12.1"), 10),
                link(LINK_TYPE_P2P, r3, ip("10.0.13.1"), 10),
            ],
        ));
        lsdb.install(mk_router_lsa(
            r2,
            1,
            vec![
                link(LINK_TYPE_P2P, r1, ip("10.0.12.2"), 10),
                link(LINK_TYPE_P2P, r4, ip("10.0.24.2"), 10),
            ],
        ));
        lsdb.install(mk_router_lsa(
            r3,
            1,
            vec![
                link(LINK_TYPE_P2P, r1, ip("10.0.13.3"), 10),
                link(LINK_TYPE_P2P, r4, ip("10.0.34.3"), 10),
            ],
        ));
        // r4 is an ABR (B-bit = 0x01)
        lsdb.install(lsa(
            LSA_TYPE_ROUTER,
            r4,
            r4,
            1,
            LsaBody::Router {
                flags: 0x01,
                links: vec![
                    link(LINK_TYPE_P2P, r2, ip("10.0.24.4"), 10),
                    link(LINK_TYPE_P2P, r3, ip("10.0.34.4"), 10),
                    link(LINK_TYPE_STUB, ip("10.44.0.0"), ip("255.255.255.0"), 5),
                ],
            },
        ));

        // Type-3 Summary-Network LSA originated by ABR r4 for 172.16.10.0/24 (cost 15 -> total 35)
        lsdb.install(lsa(
            LSA_TYPE_SUMMARY_NET,
            ip("172.16.10.0"),
            r4,
            1,
            LsaBody::Summary {
                network_mask: Ipv4Addr::new(255, 255, 255, 0),
                metric: 15,
            },
        ));

        // Type-4 ASBR-Summary LSA originated by ABR r4 for remote_asbr (cost 7 -> ASBR dist 27)
        lsdb.install(lsa(
            LSA_TYPE_SUMMARY_ASBR,
            remote_asbr,
            r4,
            1,
            LsaBody::Summary {
                network_mask: Ipv4Addr::UNSPECIFIED,
                metric: 7,
            },
        ));

        // Type-5 External LSA originated by remote_asbr (E1 metric 10 -> total 27 + 10 = 37)
        lsdb.install(lsa(
            LSA_TYPE_AS_EXTERNAL,
            ip("198.51.100.0"),
            remote_asbr,
            1,
            LsaBody::AsExternal {
                network_mask: Ipv4Addr::new(255, 255, 255, 0),
                e_bit: false,
                metric: 10,
                forwarding_address: Ipv4Addr::UNSPECIFIED,
                external_tag: 42,
            },
        ));

        let direct_hops = hops(&[(r2, "10.0.12.2", "eth0"), (r3, "10.0.13.3", "eth1")]);

        let routes = compute_spf(r1, &lsdb, &direct_hops);

        // Intra-area stub on R4 MUST have 2 ECMP nexthops (via R2 and via R3)
        let r4_stub = route(&routes, "10.44.0.0/24");
        assert_eq!(r4_stub.route_type, OspfRouteType::IntraArea);
        assert_eq!(r4_stub.metric1, 25);
        assert_eq!(r4_stub.nexthops.len(), 2);

        // Inter-area Type-3 summary route via R4 inherits both ECMP paths
        let inter = route(&routes, "172.16.10.0/24");
        assert_eq!(inter.route_type, OspfRouteType::InterArea);
        assert_eq!(inter.metric1, 35);
        assert_eq!(inter.nexthops.len(), 2);

        // Remote-area Type-5 External resolved through Type-4 ASBR-Summary
        let ext = route(&routes, "198.51.100.0/24");
        assert_eq!(ext.route_type, OspfRouteType::ExternalType1);
        assert_eq!(ext.metric1, 37);
        assert_eq!(ext.nexthops.len(), 2);
    }
}
