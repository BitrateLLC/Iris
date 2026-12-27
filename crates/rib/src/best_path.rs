//! Best-path comparison & ECMP merging rules.

use std::cmp::Ordering;
use std::net::{IpAddr, Ipv4Addr};

use iris_types::{
    AsPathSegment, ExtAttrKey, ExtAttrValue, Moment, RouteAttrs, RouteEntry, RouteFlags,
    RouteSource, RouteSourceId, as_path_len,
};

use crate::stored::StoredRoute;

/// What matters about a route in comparisons
#[derive(Clone, Copy)]
pub struct Candidate {
    id: RouteSourceId,
    flags: RouteFlags,
    last_modified: Moment,
    preference: u16,
    source: RouteSource,
    igp_metric: Option<u32>,
    from: Option<IpAddr>,
    is_reachable: bool,
    is_unicast_reachable: bool,
    is_ebgp: bool,
    /// Whether it has the LLGR_STALE community (RFC 9494).
    is_stale_for_long: bool,
    prefer_older: bool,
    local_pref: u32,
    origin: u32,
    med: u32,
    aigp: Option<u64>,
    path_len: usize,
    first_as: FirstAsKey,
    originator_id: Option<Ipv4Addr>,
    peer_router_id: Option<Ipv4Addr>,
    cluster_len: usize,
    ospf_type: u32,
    ospf_metric1: Option<u32>,
    ospf_metric2: u32,
}

impl Candidate {
    /// Looks at each attribute only once, as there may be many comparisons.
    fn new(
        id: RouteSourceId,
        attrs: &RouteAttrs,
        flags: RouteFlags,
        last_modified: Moment,
    ) -> Self {
        let mut new = Self {
            id,
            flags,
            last_modified,
            preference: attrs.preference,
            source: attrs.source,
            igp_metric: attrs.igp_metric,
            from: attrs.from,
            is_reachable: attrs.is_reachable(),
            is_unicast_reachable: attrs.is_unicast_reachable(),
            is_ebgp: false,
            is_stale_for_long: false,
            prefer_older: false,
            local_pref: 100,
            origin: 2,
            med: 0,
            aigp: None,
            path_len: 0,
            first_as: FirstAsKey::Empty,
            originator_id: None,
            peer_router_id: None,
            cluster_len: 0,
            ospf_type: 1,
            ospf_metric1: attrs.igp_metric,
            ospf_metric2: u32::MAX,
        };
        for (key, value) in attrs.ext_attrs.iter() {
            match (key, value) {
                (ExtAttrKey::BgpIsEbgp, ExtAttrValue::Bool(is)) => new.is_ebgp = *is,
                (ExtAttrKey::BgpPreferOlder, ExtAttrValue::Bool(is)) => new.prefer_older = *is,
                (ExtAttrKey::BgpCommunity, ExtAttrValue::Communities(list)) => {
                    new.is_stale_for_long = list.contains(&LLGR_STALE);
                }
                (ExtAttrKey::BgpLocalPref, ExtAttrValue::U32(v)) => new.local_pref = *v,
                (ExtAttrKey::BgpOrigin, ExtAttrValue::U32(v)) => new.origin = *v,
                (ExtAttrKey::BgpMed, ExtAttrValue::U32(v)) => new.med = *v,
                (ExtAttrKey::BgpAigp, ExtAttrValue::U64(_)) => new.aigp = aigp_of(attrs),
                (ExtAttrKey::BgpAsPath, ExtAttrValue::AsPath(path)) => {
                    new.path_len = as_path_len(path);
                    new.first_as = first_as_of(path);
                }
                (ExtAttrKey::BgpOriginatorId, ExtAttrValue::Ipv4(id)) => {
                    new.originator_id = Some(*id);
                }
                (ExtAttrKey::BgpPeerRouterId, ExtAttrValue::Ipv4(id)) => {
                    new.peer_router_id = Some(*id);
                }
                (ExtAttrKey::BgpClusterList, ExtAttrValue::Ipv4List(list)) => {
                    new.cluster_len = list.len();
                }
                (ExtAttrKey::OspfRouteType, ExtAttrValue::U32(v)) => new.ospf_type = *v,
                (ExtAttrKey::OspfMetric1, ExtAttrValue::U32(v)) => new.ospf_metric1 = Some(*v),
                (ExtAttrKey::OspfMetric2, ExtAttrValue::U32(v)) => new.ospf_metric2 = *v,
                _ => {}
            }
        }
        new
    }

    fn is_valid(&self) -> bool {
        !self.flags.filtered
    }

    fn tiebreak_id(&self) -> Ipv4Addr {
        self.originator_id
            .or(self.peer_router_id)
            .unwrap_or(Ipv4Addr::BROADCAST)
    }
}

impl From<&RouteEntry> for Candidate {
    fn from(route: &RouteEntry) -> Self {
        let last_modified = route.last_modified.into();
        Self::new(route.source, &route.attrs, route.flags, last_modified)
    }
}

impl From<&StoredRoute> for Candidate {
    fn from(route: &StoredRoute) -> Self {
        Self::new(
            route.source(),
            &route.attrs,
            route.flags(),
            route.last_modified(),
        )
    }
}

/// The community for routes that are only a last resort (RFC 9494)
const LLGR_STALE: (u16, u16) = (0xFFFF, 0x0006);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstAsKey {
    Empty,
    LeadingAsSet,
    Asn(u32),
}

/// Strictly transitive pairwise route comparison (never violates strict weak ordering).
///
/// When `compare_med` is `true`, MED is compared unconditionally (used inside a single neighbor-AS
/// group); when `false`, MED is skipped (used across distinct neighbor-AS group winners).
///
/// `prefer_older` must be the same for all routes that are compared with each other.
fn compare_best_path_ordered(
    a: &Candidate,
    b: &Candidate,
    compare_med: bool,
    prefer_older: bool,
) -> Ordering {
    // 1. Valid (non-filtered) routes always beat filtered routes
    match (a.is_valid(), b.is_valid()) {
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        _ => {}
    }

    // Note (RIB-1): The `stale` flag is strictly a refresh/GR sweep marker and MUST NOT
    // override `preference` or alter best-path selection during periodic scans or Graceful Restart.

    // 2. Higher preference wins (Direct=240 > Static=200 > OSPF=150 > BGP=100)
    match b.preference.cmp(&a.preference) {
        Ordering::Equal => {}
        ord => return ord,
    }

    // 4. Resolvable next-hop beats unreachable at the same preference
    match (a.is_reachable, b.is_reachable) {
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        _ => {}
    }

    // 5. Partition distinct route sources before protocol-specific tie-breakers so mixed-protocol
    // routes with equal preference NEVER form a non-transitive cycle (e.g. BGP_A < BGP_B < Static_C < BGP_A).
    match a.source.cmp(&b.source) {
        Ordering::Equal => {}
        ord => return ord,
    }

    // 6. Protocol-specific comparison: RFC 4271 + RFC 4456 BGP best-path decision process
    if a.source == RouteSource::Bgp {
        // RFC 9494 §4.3: long-lived stale routes are the last resort.
        match a.is_stale_for_long.cmp(&b.is_stale_for_long) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // 6a. Higher LOCAL_PREF wins (default 100)
        match b.local_pref.cmp(&a.local_pref) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // RFC 7311 §4.1: a route with an accumulated metric wins, then the one with the lower.
        match (a.aigp, b.aigp) {
            (Some(ma), Some(mb)) if ma != mb => return ma.cmp(&mb),
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            _ => {}
        }

        // 6b. Shorter AS_PATH wins (AS_SET counts as 1 per RFC 4271 §9.1.2.2(a))
        match a.path_len.cmp(&b.path_len) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // 6c. Lower ORIGIN wins (IGP=0 < EGP=1 < Incomplete=2)
        match a.origin.cmp(&b.origin) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // 6d. Lower MED wins when comparing within the same neighbor AS (RFC 4271 §9.1.2.2(c))
        if compare_med {
            match a.med.cmp(&b.med) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }

        // 6e. eBGP preferred over iBGP (RFC 4271 §9.1.2.2(d))
        match (a.is_ebgp, b.is_ebgp) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }

        // 6f. Lower IGP metric to next-hop wins (RFC 4271 §9.1.2.2(e))
        match compare_igp_metric(a.igp_metric, b.igp_metric) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // RFC 5004: do not replace an external route only because of a router ID.
        if prefer_older && a.is_ebgp && a.last_modified != b.last_modified {
            return a.last_modified.cmp(&b.last_modified);
        }

        // 6g. Lower ORIGINATOR_ID / Peer BGP Router ID wins (RFC 4456 §9: BEFORE CLUSTER_LIST)
        match a.tiebreak_id().cmp(&b.tiebreak_id()) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // 6h. Shorter CLUSTER_LIST wins (RFC 4456 §9: AFTER ORIGINATOR_ID)
        match a.cluster_len.cmp(&b.cluster_len) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // 6i. Lower neighbor peer IP address wins (RFC 4271 §9.1.2.2(g))
        match (a.from, b.from) {
            (Some(fa), Some(fb)) => match fa.cmp(&fb) {
                Ordering::Equal => {}
                ord => return ord,
            },
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            (None, None) => {}
        }
    } else if a.source == RouteSource::Ospf {
        // RFC 2328 OSPF route precedence: IntraArea(1) < InterArea(2) < Ext1(3) < Ext2(4)
        match a.ospf_type.cmp(&b.ospf_type) {
            Ordering::Equal => {}
            ord => return ord,
        }
        // For Ext2 (4), compare metric2 first, then metric1
        if a.ospf_type == 4 {
            match a.ospf_metric2.cmp(&b.ospf_metric2) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        match compare_igp_metric(a.ospf_metric1, b.ospf_metric1) {
            Ordering::Equal => {}
            ord => return ord,
        }
    } else {
        // Non-BGP/OSPF (same preference & source): lower IGP metric wins
        match compare_igp_metric(a.igp_metric, b.igp_metric) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }

    // 7. Deterministic tie-breaker on RouteSourceId
    a.id.cmp(&b.id)
}

/// Strictly transitive pairwise comparison (cross-AS safe: ignores MED unless both routes are
/// compared through `sort_prefix_routes`, which performs full RFC 4271 deterministic MED grouping).
pub fn compare_best_path(a: &RouteEntry, b: &RouteEntry) -> Ordering {
    let (a, b): (Candidate, Candidate) = (a.into(), b.into());
    let prefer_older = a.prefer_older || b.prefer_older;
    compare_best_path_ordered(&a, &b, false, prefer_older)
}

/// Sorts all routes for a single prefix using deterministic MED semantics
/// while guaranteeing a mathematically strict total order (zero `slice::sort_by` non-transitivity
/// panics regardless of input permutation).
///
/// Algorithm:
/// 1. Group BGP routes by `(is_valid, stale, preference, first_as)`.
/// 2. Within each group, find the best route(s) using intra-AS comparison (including MED).
///    Group winners (and any ECMP-equal ties on MED/attributes) receive `med_rank = 0`;
///    routes that strictly lost to a better route from the same neighboring AS receive `med_rank = 1`.
/// 3. Sort the entire slice by a strict total order: `(is_valid, !stale, preference)` ->
///    `med_rank` (group winners beat intra-AS MED losers) -> cross-AS total order (`compare_med = false`
///    for rank 0, `compare_med = true` for rank 1).
pub fn sort_prefix_routes<T>(list: &mut [T], entry_of: impl Fn(&T) -> Candidate) {
    if list.len() <= 1 {
        return;
    }
    let candidates: Vec<Candidate> = list.iter().map(entry_of).collect();
    let prefer_older = candidates.iter().any(|route| route.prefer_older);

    // Step 1: For each (is_valid, stale, preference, is_reachable, first_as) BGP bucket, find the intra-AS winner
    type GroupKey = (bool, bool, u16, bool, FirstAsKey);
    // Nearly always there are only a few, so that a list is faster than a map.
    let mut best_in_group: Vec<(GroupKey, usize)> = Vec::new();
    for (idx, entry) in candidates.iter().enumerate() {
        if entry.source != RouteSource::Bgp {
            continue;
        }
        let key: GroupKey = (
            entry.is_valid(),
            entry.flags.stale,
            entry.preference,
            entry.is_reachable,
            entry.first_as,
        );
        match best_in_group.iter_mut().find(|(k, _)| *k == key) {
            None => best_in_group.push((key, idx)),
            Some((_, best)) => {
                let order =
                    compare_best_path_ordered(entry, &candidates[*best], true, prefer_older);
                if order == Ordering::Less {
                    *best = idx;
                }
            }
        }
    }

    // Step 2: Assign a fixed per-element `med_rank` (0 = group winner or ECMP tie with winner, 1 = intra-AS loser)
    let mut indexed: Vec<(u8, usize)> = candidates
        .iter()
        .enumerate()
        .map(|(idx, entry)| {
            if entry.source != RouteSource::Bgp {
                return (0u8, idx);
            }
            let key: GroupKey = (
                entry.is_valid(),
                entry.flags.stale,
                entry.preference,
                entry.is_reachable,
                entry.first_as,
            );
            let winner = best_in_group.iter().find(|(k, _)| *k == key);
            let winner_idx = winner.map_or(idx, |(_, winner)| *winner);
            if idx == winner_idx || are_ecmp_equal(entry, &candidates[winner_idx]) {
                (0u8, idx)
            } else {
                (1u8, idx)
            }
        })
        .collect();

    // Step 3: Sort indices using a 100% transitive total order
    indexed.sort_by(|&(rank_a, idx_a), &(rank_b, idx_b)| {
        let a = &candidates[idx_a];
        let b = &candidates[idx_b];

        match (a.is_valid(), b.is_valid()) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        match (a.flags.stale, b.flags.stale) {
            (false, true) => return Ordering::Less,
            (true, false) => return Ordering::Greater,
            _ => {}
        }
        match b.preference.cmp(&a.preference) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match (a.is_reachable, b.is_reachable) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        match a.source.cmp(&b.source) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match rank_a.cmp(&rank_b) {
            Ordering::Equal => {}
            ord => return ord,
        }
        let compare_med = rank_a != 0;
        compare_best_path_ordered(a, b, compare_med, prefer_older)
    });

    // Apply the computed permutation in-place
    let mut pos_of: Vec<usize> = vec![0; list.len()];
    for (target_pos, &(_, orig_idx)) in indexed.iter().enumerate() {
        pos_of[orig_idx] = target_pos;
    }
    for i in 0..list.len() {
        while pos_of[i] != i {
            let dst = pos_of[i];
            list.swap(i, dst);
            pos_of.swap(i, dst);
        }
    }
}

/// Returns true if `a` and `b` are equal-cost valid unicast paths from the SAME protocol class
/// eligible for ECMP merging (`RA_MERGED`).
pub fn is_ecmp_equal(a: impl Into<Candidate>, b: impl Into<Candidate>) -> bool {
    are_ecmp_equal(&a.into(), &b.into())
}

fn are_ecmp_equal(a: &Candidate, b: &Candidate) -> bool {
    if !a.is_valid() || !b.is_valid() {
        return false;
    }
    if a.flags.stale != b.flags.stale {
        return false;
    }
    // Never merge routes from different routing protocols (e.g. Static + BGP)
    if a.source != b.source {
        return false;
    }
    if a.preference != b.preference || a.igp_metric != b.igp_metric {
        return false;
    }
    if !a.is_unicast_reachable || !b.is_unicast_reachable {
        return false;
    }
    if a.source == RouteSource::Bgp {
        if a.local_pref != b.local_pref {
            return false;
        }
        if a.is_stale_for_long != b.is_stale_for_long || a.aigp != b.aigp {
            return false;
        }
        if a.path_len != b.path_len {
            return false;
        }
        if a.origin != b.origin {
            return false;
        }
        if a.is_ebgp != b.is_ebgp {
            return false;
        }
        if a.first_as == b.first_as && a.med != b.med {
            return false;
        }
    }
    true
}

/// The accumulated IGP metric (RFC 7311) with the distance to the next hop added.
pub fn total_aigp(route: &RouteEntry) -> Option<u64> {
    aigp_of(&route.attrs)
}

fn aigp_of(attrs: &RouteAttrs) -> Option<u64> {
    match attrs.ext_attrs.get(&ExtAttrKey::BgpAigp) {
        Some(ExtAttrValue::U64(metric)) => {
            let step = attrs.igp_metric.unwrap_or(0).max(1);
            Some(metric.saturating_add(step.into()))
        }
        _ => None,
    }
}

/// Whether the route has the LLGR_STALE community (RFC 9494).
pub fn is_llgr_stale(route: &RouteEntry) -> bool {
    matches!(
        route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity),
        Some(ExtAttrValue::Communities(list)) if list.contains(&LLGR_STALE)
    )
}

fn compare_igp_metric(a: Option<u32>, b: Option<u32>) -> Ordering {
    match (a, b) {
        (Some(ma), Some(mb)) => ma.cmp(&mb),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn first_as_of(path: &[AsPathSegment]) -> FirstAsKey {
    match path.iter().find(|segment| !segment.is_confed()) {
        Some(AsPathSegment::AsSequence(list)) => list
            .first()
            .map_or(FirstAsKey::Empty, |asn| FirstAsKey::Asn(*asn)),
        Some(_) => FirstAsKey::LeadingAsSet,
        None => FirstAsKey::Empty,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{AsPathSegment, NetAddr, Nexthop, RouteAttrs, RouteDest, RouteSourceId};
    use std::str::FromStr;
    use std::sync::Arc;

    #[test]
    fn bgp_rfc4271_med_only_compares_same_neighbor_as_and_ebgp_beats_ibgp() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into());

        // Different neighboring ASes (65001 vs 65002): MED must NOT decide; eBGP beats iBGP
        let mut ebgp_high_med = RouteAttrs::new(100, RouteSource::Bgp, nh.clone());
        ebgp_high_med.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![65001])]),
        );
        ebgp_high_med
            .ext_attrs
            .insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(500));
        ebgp_high_med
            .ext_attrs
            .insert(ExtAttrKey::BgpIsEbgp, ExtAttrValue::Bool(true));

        let mut ibgp_low_med = RouteAttrs::new(100, RouteSource::Bgp, nh.clone());
        ibgp_low_med.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![65002])]),
        );
        ibgp_low_med
            .ext_attrs
            .insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(10));
        ibgp_low_med
            .ext_attrs
            .insert(ExtAttrKey::BgpIsEbgp, ExtAttrValue::Bool(false));

        let ra = RouteEntry::new(pfx, RouteSourceId::new("bgp1", 0), Arc::new(ebgp_high_med));
        let rb = RouteEntry::new(pfx, RouteSourceId::new("bgp2", 0), Arc::new(ibgp_low_med));
        assert_eq!(compare_best_path(&ra, &rb), Ordering::Less);

        // Cross-protocol ECMP must be rejected even with same preference
        let static_rt = RouteEntry::new(
            pfx,
            RouteSourceId::new("static4", 0),
            Arc::new(RouteAttrs::new(100, RouteSource::Static, nh)),
        );
        assert!(!is_ecmp_equal(&ra, &static_rt));
    }

    #[test]
    fn as_set_counts_as_one_hop_and_reachable_beats_unreachable() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into());

        let mut set_attrs = RouteAttrs::new(100, RouteSource::Bgp, nh.clone());
        set_attrs.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![
                AsPathSegment::AsSequence(vec![65001]),
                AsPathSegment::AsSet(vec![65010, 65011, 65012]), // counts as 1 -> total 2
            ]),
        );
        let mut seq3_attrs = RouteAttrs::new(100, RouteSource::Bgp, nh);
        seq3_attrs.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![65001, 65002, 65003])]), // total 3
        );
        let r_set = RouteEntry::new(pfx, RouteSourceId::new("bgp1", 0), Arc::new(set_attrs));
        let r_seq = RouteEntry::new(pfx, RouteSourceId::new("bgp2", 0), Arc::new(seq3_attrs));
        assert_eq!(compare_best_path(&r_set, &r_seq), Ordering::Less);

        // Within BGP, reachable beats unreachable
        let unreach_bgp = RouteEntry::new(
            pfx,
            RouteSourceId::new("bgp_dead", 0),
            Arc::new(RouteAttrs::new(
                100,
                RouteSource::Bgp,
                RouteDest::Unreachable,
            )),
        );
        assert_eq!(compare_best_path(&r_set, &unreach_bgp), Ordering::Less);

        // Static Blackhole (pref 200) is resolvable and MUST beat BGP Unicast (pref 100)
        let blackhole = RouteEntry::new(
            pfx,
            RouteSourceId::new("static_bh", 0),
            Arc::new(RouteAttrs::new(
                200,
                RouteSource::Static,
                RouteDest::Blackhole,
            )),
        );
        assert!(blackhole.attrs.is_reachable());
        assert_eq!(compare_best_path(&blackhole, &r_set), Ordering::Less);
    }

    #[test]
    fn deterministic_med_never_panics_and_is_order_independent() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into());

        let mk = |name: &str, asn: u32, med: u32, igp: u32| {
            let mut attrs = RouteAttrs::new(100, RouteSource::Bgp, nh.clone());
            attrs.igp_metric = Some(igp);
            attrs.ext_attrs.insert(
                ExtAttrKey::BgpAsPath,
                ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![asn])]),
            );
            attrs
                .ext_attrs
                .insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(med));
            RouteEntry::new(pfx, RouteSourceId::new(name, 0), Arc::new(attrs))
        };

        // Classic non-transitive MED cycle: A(AS100, MED=10, IGP=20), B(AS100, MED=20, IGP=5), C(AS200, MED=0, IGP=10)
        let a = mk("A", 100, 10, 20);
        let b = mk("B", 100, 20, 5);
        let c = mk("C", 200, 0, 10);

        let perms = [
            vec![a.clone(), b.clone(), c.clone()],
            vec![a.clone(), c.clone(), b.clone()],
            vec![b.clone(), a.clone(), c.clone()],
            vec![b.clone(), c.clone(), a.clone()],
            vec![c.clone(), a.clone(), b.clone()],
            vec![c.clone(), b.clone(), a.clone()],
        ];
        for mut list in perms {
            sort_prefix_routes(&mut list, |r| r.into());
            // Within AS100: A beats B (MED 10 < 20). Cross-AS winners (A vs C): C beats A (IGP 10 < 20).
            assert_eq!(list[0].source.proto_name, "C");
            assert_eq!(list[1].source.proto_name, "A");
            assert_eq!(list[2].source.proto_name, "B");
        }
    }

    #[test]
    fn rfc4456_originator_id_precedes_cluster_list_len() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into());

        let mut low_orig_long_cl = RouteAttrs::new(100, RouteSource::Bgp, nh.clone());
        low_orig_long_cl.ext_attrs.insert(
            ExtAttrKey::BgpOriginatorId,
            ExtAttrValue::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
        );
        low_orig_long_cl.ext_attrs.insert(
            ExtAttrKey::BgpClusterList,
            ExtAttrValue::Ipv4List(vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]),
        );

        let mut high_orig_short_cl = RouteAttrs::new(100, RouteSource::Bgp, nh);
        high_orig_short_cl.ext_attrs.insert(
            ExtAttrKey::BgpOriginatorId,
            ExtAttrValue::Ipv4(Ipv4Addr::new(2, 2, 2, 2)),
        );
        high_orig_short_cl.ext_attrs.insert(
            ExtAttrKey::BgpClusterList,
            ExtAttrValue::Ipv4List(vec![Ipv4Addr::new(10, 0, 0, 1)]),
        );

        let ra = RouteEntry::new(
            pfx,
            RouteSourceId::new("rr1", 0),
            Arc::new(low_orig_long_cl),
        );
        let rb = RouteEntry::new(
            pfx,
            RouteSourceId::new("rr2", 0),
            Arc::new(high_orig_short_cl),
        );
        assert_eq!(compare_best_path(&ra, &rb), Ordering::Less);
    }

    #[test]
    fn mixed_protocols_with_equal_preference_maintain_strict_total_order() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into());

        let mut bgp_a = RouteAttrs::new(100, RouteSource::Bgp, nh.clone());
        bgp_a.igp_metric = Some(50);
        bgp_a
            .ext_attrs
            .insert(ExtAttrKey::BgpLocalPref, ExtAttrValue::U32(200));

        let mut bgp_b = RouteAttrs::new(100, RouteSource::Bgp, nh.clone());
        bgp_b.igp_metric = Some(10);
        bgp_b
            .ext_attrs
            .insert(ExtAttrKey::BgpLocalPref, ExtAttrValue::U32(100));

        let mut static_c = RouteAttrs::new(100, RouteSource::Static, nh);
        static_c.igp_metric = Some(30);

        let a = RouteEntry::new(pfx, RouteSourceId::new("bgpA", 0), Arc::new(bgp_a));
        let b = RouteEntry::new(pfx, RouteSourceId::new("bgpB", 0), Arc::new(bgp_b));
        let c = RouteEntry::new(pfx, RouteSourceId::new("staticC", 0), Arc::new(static_c));

        let perms = [
            vec![a.clone(), b.clone(), c.clone()],
            vec![a.clone(), c.clone(), b.clone()],
            vec![b.clone(), a.clone(), c.clone()],
            vec![b.clone(), c.clone(), a.clone()],
            vec![c.clone(), a.clone(), b.clone()],
            vec![c.clone(), b.clone(), a.clone()],
        ];
        for mut list in perms {
            sort_prefix_routes(&mut list, |r| r.into());
            assert_eq!(list[0].source.proto_name, "staticC");
            assert_eq!(list[1].source.proto_name, "bgpA");
            assert_eq!(list[2].source.proto_name, "bgpB");
        }
    }

    #[test]
    fn stale_aigp_and_age_come_before_router_ids() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let route = |id: u8, attrs: &[(ExtAttrKey, ExtAttrValue)]| {
            let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into());
            let mut a = RouteAttrs::new(100, RouteSource::Bgp, nh);
            a.ext_attrs.insert(
                ExtAttrKey::BgpPeerRouterId,
                ExtAttrValue::Ipv4(Ipv4Addr::new(10, 0, 0, id)),
            );
            a.ext_attrs
                .insert(ExtAttrKey::BgpIsEbgp, ExtAttrValue::Bool(true));
            a.ext_attrs.extend(attrs.iter().cloned());
            RouteEntry::new(pfx, RouteSourceId::new(format!("p{id}"), 0), Arc::new(a))
        };
        let best = |routes: &[&RouteEntry]| {
            let mut list: Vec<_> = routes.iter().map(|r| (*r).clone()).collect();
            sort_prefix_routes(&mut list, |r| r.into());
            list[0].source.proto_name
        };
        let local_pref = |v| (ExtAttrKey::BgpLocalPref, ExtAttrValue::U32(v));
        let aigp = |v| (ExtAttrKey::BgpAigp, ExtAttrValue::U64(v));
        let stale = ExtAttrValue::Communities(vec![(0xFFFF, 6)]);

        let plain = route(9, &[]);
        let stale = route(1, &[(ExtAttrKey::BgpCommunity, stale), local_pref(500)]);
        assert_eq!(best(&[&stale, &plain]), "p9");

        // An accumulated metric counts with the distance to the next hop.
        let mut near = route(5, &[aigp(20)]);
        near.attrs_mut().igp_metric = Some(1);
        let mut far = route(4, &[aigp(10)]);
        far.attrs_mut().igp_metric = Some(15);
        assert_eq!(best(&[&plain, &far, &near]), "p5");
        assert_eq!(total_aigp(&route(1, &[aigp(u64::MAX)])), Some(u64::MAX));

        let prefer_older = (ExtAttrKey::BgpPreferOlder, ExtAttrValue::Bool(true));
        let mut newer = route(1, &[]);
        newer.last_modified = plain.last_modified + std::time::Duration::from_secs(1);
        assert_eq!(best(&[&newer, &plain]), "p1");
        newer
            .attrs_mut()
            .ext_attrs
            .insert(prefer_older.0, prefer_older.1);
        assert_eq!(best(&[&newer, &plain]), "p9");
    }
}
