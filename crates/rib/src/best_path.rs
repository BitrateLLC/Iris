//! Best-path comparison & ECMP merging rules (analogous to BIRD's `rte_better` / `bgp_rte_better` / `rte_mergable`).

use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::Ipv4Addr;

use iris_types::{
    AsPathSegment, ExtAttrKey, ExtAttrValue, RouteEntry, RouteSource, as_path_len,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    a: &RouteEntry,
    b: &RouteEntry,
    compare_med: bool,
    prefer_older: bool,
) -> Ordering {
    // 1. Valid (non-filtered) routes always beat filtered routes
    match (a.is_valid(), b.is_valid()) {
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        _ => {}
    }

    // Note (RIB-1 / BIRD2): The `stale` flag is strictly a refresh/GR sweep marker and MUST NOT
    // override `preference` or alter best-path selection during periodic scans or Graceful Restart.

    // 2. Higher preference wins (BIRD convention: Direct=240 > Static=200 > OSPF=150 > BGP=100)
    match b.attrs.preference.cmp(&a.attrs.preference) {
        Ordering::Equal => {}
        ord => return ord,
    }

    // 4. Resolvable next-hop beats unreachable at the same preference (BIRD `rte_resolvable`)
    match (a.attrs.is_reachable(), b.attrs.is_reachable()) {
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        _ => {}
    }

    // 5. Partition distinct route sources before protocol-specific tie-breakers so mixed-protocol
    // routes with equal preference NEVER form a non-transitive cycle (e.g. BGP_A < BGP_B < Static_C < BGP_A).
    match a.attrs.source.cmp(&b.attrs.source) {
        Ordering::Equal => {}
        ord => return ord,
    }

    // 6. Protocol-specific comparison: RFC 4271 + RFC 4456 BGP best-path decision process
    if a.attrs.source == RouteSource::Bgp {
        // RFC 9494 §4.3: long-lived stale routes are the last resort.
        match is_llgr_stale(a).cmp(&is_llgr_stale(b)) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // 6a. Higher LOCAL_PREF wins (default 100)
        let lp_a = ext_u32(a, &ExtAttrKey::BgpLocalPref).unwrap_or(100);
        let lp_b = ext_u32(b, &ExtAttrKey::BgpLocalPref).unwrap_or(100);
        match lp_b.cmp(&lp_a) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // RFC 7311 §4.1: a route with an accumulated metric wins, then the one with the lower.
        match (total_aigp(a), total_aigp(b)) {
            (Some(ma), Some(mb)) if ma != mb => return ma.cmp(&mb),
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            _ => {}
        }

        // 6b. Shorter AS_PATH wins (AS_SET counts as 1 per RFC 4271 §9.1.2.2(a))
        match ext_as_path_len(a).cmp(&ext_as_path_len(b)) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // 6c. Lower ORIGIN wins (IGP=0 < EGP=1 < Incomplete=2)
        let orig_a = ext_u32(a, &ExtAttrKey::BgpOrigin).unwrap_or(2);
        let orig_b = ext_u32(b, &ExtAttrKey::BgpOrigin).unwrap_or(2);
        match orig_a.cmp(&orig_b) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // 6d. Lower MED wins when comparing within the same neighbor AS (RFC 4271 §9.1.2.2(c))
        if compare_med {
            let med_a = ext_u32(a, &ExtAttrKey::BgpMed).unwrap_or(0);
            let med_b = ext_u32(b, &ExtAttrKey::BgpMed).unwrap_or(0);
            match med_a.cmp(&med_b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }

        // 6e. eBGP preferred over iBGP (RFC 4271 §9.1.2.2(d))
        match (
            ext_bool(a, &ExtAttrKey::BgpIsEbgp),
            ext_bool(b, &ExtAttrKey::BgpIsEbgp),
        ) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }

        // 6f. Lower IGP metric to next-hop wins (RFC 4271 §9.1.2.2(e))
        match compare_igp_metric(a.attrs.igp_metric, b.attrs.igp_metric) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // RFC 5004: do not replace an external route only because of a router ID.
        if prefer_older
            && ext_bool(a, &ExtAttrKey::BgpIsEbgp)
            && a.last_modified != b.last_modified
        {
            return a.last_modified.cmp(&b.last_modified);
        }

        // 6g. Lower ORIGINATOR_ID / Peer BGP Router ID wins (RFC 4456 §9: BEFORE CLUSTER_LIST)
        match ext_bgp_tiebreak_id(a).cmp(&ext_bgp_tiebreak_id(b)) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // 6h. Shorter CLUSTER_LIST wins (RFC 4456 §9: AFTER ORIGINATOR_ID)
        match ext_cluster_len(a).cmp(&ext_cluster_len(b)) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // 6i. Lower neighbor peer IP address wins (RFC 4271 §9.1.2.2(g))
        match (a.attrs.from, b.attrs.from) {
            (Some(fa), Some(fb)) => match fa.cmp(&fb) {
                Ordering::Equal => {}
                ord => return ord,
            },
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            (None, None) => {}
        }
    } else if a.attrs.source == RouteSource::Ospf {
        // RFC 2328 OSPF route precedence: IntraArea(1) < InterArea(2) < Ext1(3) < Ext2(4)
        let rt_a = ext_u32(a, &ExtAttrKey::OspfRouteType).unwrap_or(1);
        let rt_b = ext_u32(b, &ExtAttrKey::OspfRouteType).unwrap_or(1);
        match rt_a.cmp(&rt_b) {
            Ordering::Equal => {}
            ord => return ord,
        }
        // For Ext2 (4), compare metric2 first, then metric1
        if rt_a == 4 {
            let m2_a = ext_u32(a, &ExtAttrKey::OspfMetric2).unwrap_or(u32::MAX);
            let m2_b = ext_u32(b, &ExtAttrKey::OspfMetric2).unwrap_or(u32::MAX);
            match m2_a.cmp(&m2_b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        let m1_a = ext_u32(a, &ExtAttrKey::OspfMetric1).or(a.attrs.igp_metric);
        let m1_b = ext_u32(b, &ExtAttrKey::OspfMetric1).or(b.attrs.igp_metric);
        match compare_igp_metric(m1_a, m1_b) {
            Ordering::Equal => {}
            ord => return ord,
        }
    } else {
        // Non-BGP/OSPF (same preference & source): lower IGP metric wins
        match compare_igp_metric(a.attrs.igp_metric, b.attrs.igp_metric) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }

    // 7. Deterministic tie-breaker on RouteSourceId
    a.source.cmp(&b.source)
}

/// Strictly transitive pairwise comparison (cross-AS safe: ignores MED unless both routes are
/// compared through `sort_prefix_routes`, which performs full RFC 4271 deterministic MED grouping).
pub fn compare_best_path(a: &RouteEntry, b: &RouteEntry) -> Ordering {
    let prefer_older = is_prefer_older(a) || is_prefer_older(b);
    compare_best_path_ordered(a, b, false, prefer_older)
}

/// Sorts all routes for a single prefix using BIRD `bgp_rte_recalculate` deterministic MED semantics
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
pub fn sort_prefix_routes<T>(list: &mut [T], entry_of: impl Fn(&T) -> &RouteEntry) {
    if list.len() <= 1 {
        return;
    }
    let prefer_older = list.iter().any(|item| is_prefer_older(entry_of(item)));

    // Step 1: For each (is_valid, stale, preference, is_reachable, first_as) BGP bucket, find the intra-AS winner
    type GroupKey = (bool, bool, u16, bool, FirstAsKey);
    let mut best_in_group: HashMap<GroupKey, usize> = HashMap::new();
    for (idx, item) in list.iter().enumerate() {
        let entry = entry_of(item);
        if entry.attrs.source != RouteSource::Bgp {
            continue;
        }
        let key: GroupKey = (
            entry.is_valid(),
            entry.flags.stale,
            entry.attrs.preference,
            entry.attrs.is_reachable(),
            ext_first_as(entry),
        );
        match best_in_group.get(&key).copied() {
            None => {
                best_in_group.insert(key, idx);
            }
            Some(cur_best_idx) => {
                if compare_best_path_ordered(entry, entry_of(&list[cur_best_idx]), true, prefer_older)
                    == Ordering::Less
                {
                    best_in_group.insert(key, idx);
                }
            }
        }
    }

    // Step 2: Assign a fixed per-element `med_rank` (0 = group winner or ECMP tie with winner, 1 = intra-AS loser)
    let mut indexed: Vec<(u8, usize)> = list
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let entry = entry_of(item);
            if entry.attrs.source != RouteSource::Bgp {
                return (0u8, idx);
            }
            let key: GroupKey = (
                entry.is_valid(),
                entry.flags.stale,
                entry.attrs.preference,
                entry.attrs.is_reachable(),
                ext_first_as(entry),
            );
            let winner_idx = best_in_group[&key];
            if idx == winner_idx || is_ecmp_equal(entry, entry_of(&list[winner_idx])) {
                (0u8, idx)
            } else {
                (1u8, idx)
            }
        })
        .collect();

    // Step 3: Sort indices using a 100% transitive total order
    indexed.sort_by(|&(rank_a, idx_a), &(rank_b, idx_b)| {
        let a = entry_of(&list[idx_a]);
        let b = entry_of(&list[idx_b]);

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
        match b.attrs.preference.cmp(&a.attrs.preference) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match (a.attrs.is_reachable(), b.attrs.is_reachable()) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        match a.attrs.source.cmp(&b.attrs.source) {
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
/// eligible for ECMP merging (`RA_MERGED`, matching BIRD's `rte_mergable`).
pub fn is_ecmp_equal(a: &RouteEntry, b: &RouteEntry) -> bool {
    if !a.is_valid() || !b.is_valid() {
        return false;
    }
    if a.flags.stale != b.flags.stale {
        return false;
    }
    // BIRD `rte_mergable`: never merge routes from different routing protocols (e.g. Static + BGP)
    if a.attrs.source != b.attrs.source {
        return false;
    }
    if a.attrs.preference != b.attrs.preference || a.attrs.igp_metric != b.attrs.igp_metric {
        return false;
    }
    if !a.attrs.is_unicast_reachable() || !b.attrs.is_unicast_reachable() {
        return false;
    }
    if a.attrs.source == RouteSource::Bgp {
        let lp_a = ext_u32(a, &ExtAttrKey::BgpLocalPref).unwrap_or(100);
        let lp_b = ext_u32(b, &ExtAttrKey::BgpLocalPref).unwrap_or(100);
        if lp_a != lp_b {
            return false;
        }
        if is_llgr_stale(a) != is_llgr_stale(b) || total_aigp(a) != total_aigp(b) {
            return false;
        }
        if ext_as_path_len(a) != ext_as_path_len(b) {
            return false;
        }
        let orig_a = ext_u32(a, &ExtAttrKey::BgpOrigin).unwrap_or(2);
        let orig_b = ext_u32(b, &ExtAttrKey::BgpOrigin).unwrap_or(2);
        if orig_a != orig_b {
            return false;
        }
        if ext_bool(a, &ExtAttrKey::BgpIsEbgp) != ext_bool(b, &ExtAttrKey::BgpIsEbgp) {
            return false;
        }
        if ext_first_as(a) == ext_first_as(b) {
            let med_a = ext_u32(a, &ExtAttrKey::BgpMed).unwrap_or(0);
            let med_b = ext_u32(b, &ExtAttrKey::BgpMed).unwrap_or(0);
            if med_a != med_b {
                return false;
            }
        }
    }
    true
}

/// The accumulated IGP metric (RFC 7311) with the distance to the next hop added.
pub fn total_aigp(route: &RouteEntry) -> Option<u64> {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAigp) {
        Some(ExtAttrValue::U64(metric)) => {
            let step = route.attrs.igp_metric.unwrap_or(0).max(1);
            Some(metric.saturating_add(step.into()))
        }
        _ => None,
    }
}

/// Whether the route has the LLGR_STALE community (RFC 9494).
pub fn is_llgr_stale(route: &RouteEntry) -> bool {
    matches!(
        route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity),
        Some(ExtAttrValue::Communities(list)) if list.contains(&(0xFFFF, 0x0006))
    )
}

fn is_prefer_older(route: &RouteEntry) -> bool {
    ext_bool(route, &ExtAttrKey::BgpPreferOlder)
}

fn compare_igp_metric(a: Option<u32>, b: Option<u32>) -> Ordering {
    match (a, b) {
        (Some(ma), Some(mb)) => ma.cmp(&mb),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn ext_u32(route: &RouteEntry, key: &ExtAttrKey) -> Option<u32> {
    match route.attrs.ext_attrs.get(key) {
        Some(ExtAttrValue::U32(v)) => Some(*v),
        _ => None,
    }
}

fn ext_bool(route: &RouteEntry, key: &ExtAttrKey) -> bool {
    matches!(route.attrs.ext_attrs.get(key), Some(ExtAttrValue::Bool(true)))
}

fn ext_as_path_len(route: &RouteEntry) -> usize {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
        Some(ExtAttrValue::AsPath(segs)) => as_path_len(segs),
        _ => 0,
    }
}

fn ext_first_as(route: &RouteEntry) -> FirstAsKey {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
        Some(ExtAttrValue::AsPath(segs)) => match segs.iter().find(|s| !s.is_confed()) {
            Some(AsPathSegment::AsSequence(v)) => match v.first().copied() {
                Some(asn) => FirstAsKey::Asn(asn),
                None => FirstAsKey::Empty,
            },
            Some(_) => FirstAsKey::LeadingAsSet,
            None => FirstAsKey::Empty,
        },
        _ => FirstAsKey::Empty,
    }
}

fn ext_cluster_len(route: &RouteEntry) -> usize {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpClusterList) {
        Some(ExtAttrValue::Ipv4List(list)) => list.len(),
        _ => 0,
    }
}

fn ext_bgp_tiebreak_id(route: &RouteEntry) -> Ipv4Addr {
    if let Some(ExtAttrValue::Ipv4(id)) = route.attrs.ext_attrs.get(&ExtAttrKey::BgpOriginatorId) {
        return *id;
    }
    if let Some(ExtAttrValue::Ipv4(id)) = route.attrs.ext_attrs.get(&ExtAttrKey::BgpPeerRouterId) {
        return *id;
    }
    Ipv4Addr::BROADCAST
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
        let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())]);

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
        let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())]);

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
            Arc::new(RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Unreachable)),
        );
        assert_eq!(compare_best_path(&r_set, &unreach_bgp), Ordering::Less);

        // Static Blackhole (pref 200) is resolvable and MUST beat BGP Unicast (pref 100)
        let blackhole = RouteEntry::new(
            pfx,
            RouteSourceId::new("static_bh", 0),
            Arc::new(RouteAttrs::new(200, RouteSource::Static, RouteDest::Blackhole)),
        );
        assert!(blackhole.attrs.is_reachable());
        assert_eq!(compare_best_path(&blackhole, &r_set), Ordering::Less);
    }

    #[test]
    fn deterministic_med_never_panics_and_is_order_independent() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())]);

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
            sort_prefix_routes(&mut list, |r| r);
            // Within AS100: A beats B (MED 10 < 20). Cross-AS winners (A vs C): C beats A (IGP 10 < 20).
            assert_eq!(list[0].source.proto_name, "C");
            assert_eq!(list[1].source.proto_name, "A");
            assert_eq!(list[2].source.proto_name, "B");
        }
    }

    #[test]
    fn rfc4456_originator_id_precedes_cluster_list_len() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())]);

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

        let ra = RouteEntry::new(pfx, RouteSourceId::new("rr1", 0), Arc::new(low_orig_long_cl));
        let rb = RouteEntry::new(pfx, RouteSourceId::new("rr2", 0), Arc::new(high_orig_short_cl));
        assert_eq!(compare_best_path(&ra, &rb), Ordering::Less);
    }

    #[test]
    fn mixed_protocols_with_equal_preference_maintain_strict_total_order() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())]);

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
            sort_prefix_routes(&mut list, |r| r);
            assert_eq!(list[0].source.proto_name, "staticC");
            assert_eq!(list[1].source.proto_name, "bgpA");
            assert_eq!(list[2].source.proto_name, "bgpB");
        }
    }

    #[test]
    fn stale_aigp_and_age_come_before_router_ids() {
        let pfx = NetAddr::from_str("203.0.113.0/24").unwrap();
        let route = |id: u8, attrs: &[(ExtAttrKey, ExtAttrValue)]| {
            let nh = RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())]);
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
            sort_prefix_routes(&mut list, |r| r);
            list[0].source.proto_name.clone()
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
