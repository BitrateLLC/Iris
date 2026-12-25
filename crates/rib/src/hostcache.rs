//! Recursive Next-Hop Resolution Cache (`HostCache`).
//!
//! Analogous to BIRD's `struct hostcache` / `struct hostentry` in `nest/rt-table.c`.
//! Supports multi-hop invalidation across the full dependency chain, IGP ECMP preservation,
//! and strict `onlink` handling.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use iris_types::{ExtAttrKey, ExtAttrValue, NetAddr, Nexthop, RouteDest, RouteEntry, RouteSource};
use serde::{Deserialize, Serialize};

use crate::table::Tunnels;
use crate::trie::PrefixTrie;

/// Implicit null (RFC 3032 2.1)
const NO_LABEL: u32 = 3;

const MAX_RECURSION_DEPTH: usize = 8;

/// Resolved next-hop information for a single target host IP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEntry {
    pub target: IpAddr,
    pub resolving_prefix: Option<NetAddr>,
    /// All prefixes matched along the recursive resolution chain (used for multi-hop invalidation).
    pub resolving_prefixes: Vec<NetAddr>,
    /// All IPs queried along the recursive chain (used to invalidate on new more-specific prefixes).
    pub visited_ips: Vec<IpAddr>,
    pub dest: RouteDest,
    pub igp_metric: Option<u32>,
}

/// Caches recursive next-hop lookups against a routing table's `PrefixTrie`.
#[derive(Debug, Default)]
pub struct HostCache {
    entries: HashMap<IpAddr, HostEntry>,
    /// RIB-5: Secondary index from visited host IPs (`/32` or `/128`) -> affected cache keys.
    ip_index: PrefixTrie<Vec<IpAddr>>,
    /// RIB-5: Secondary index from resolved prefixes -> affected cache keys.
    prefix_index: HashMap<NetAddr, Vec<IpAddr>>,
}

impl HostCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn host_net(ip: IpAddr) -> NetAddr {
        match ip {
            IpAddr::V4(v4) => NetAddr::V4(ipnet::Ipv4Net::new(v4, 32).expect("valid /32")),
            IpAddr::V6(v6) => NetAddr::V6(ipnet::Ipv6Net::new(v6, 128).expect("valid /128")),
        }
    }

    fn index_entry(&mut self, target: IpAddr, entry: &HostEntry) {
        for &ip in &entry.visited_ips {
            let bucket = self.ip_index.entry_or_default(Self::host_net(ip));
            if !bucket.contains(&target) {
                bucket.push(target);
            }
        }
        for &pfx in &entry.resolving_prefixes {
            let bucket = self.prefix_index.entry(pfx).or_default();
            if !bucket.contains(&target) {
                bucket.push(target);
            }
        }
    }

    fn remove_entry_indices(&mut self, target: IpAddr, entry: &HostEntry) {
        for &ip in &entry.visited_ips {
            let hnet = Self::host_net(ip);
            let remove_node = if let Some(bucket) = self.ip_index.get_mut(&hnet) {
                bucket.retain(|&t| t != target);
                bucket.is_empty()
            } else {
                false
            };
            if remove_node {
                self.ip_index.remove(&hnet);
            }
        }
        for &pfx in &entry.resolving_prefixes {
            let remove_key = if let Some(bucket) = self.prefix_index.get_mut(&pfx) {
                bucket.retain(|&t| t != target);
                bucket.is_empty()
            } else {
                false
            };
            if remove_key {
                self.prefix_index.remove(&pfx);
            }
        }
    }

    /// Invalidates only cached entries whose multi-hop resolution chain could be affected by `changed` (RIB-5).
    /// Returns `true` if at least one cached host entry was invalidated (used by BGP NHU, REV-4).
    pub fn invalidate_prefix(&mut self, changed: NetAddr) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        let changed = changed.trunc();
        let mut to_invalidate: Vec<IpAddr> = Vec::new();
        if let Some(targets) = self.prefix_index.get(&changed) {
            to_invalidate.extend(targets.iter().copied());
        }
        for (_, targets) in self.ip_index.iter_in_prefix(changed) {
            to_invalidate.extend(targets.iter().copied());
        }
        let mut invalidated = false;
        for target in to_invalidate {
            if let Some(entry) = self.entries.remove(&target) {
                self.remove_entry_indices(target, &entry);
                invalidated = true;
            }
        }
        invalidated
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.ip_index = PrefixTrie::new();
        self.prefix_index.clear();
    }

    /// Resolves `target` recursively against `trie`, caching and returning the result.
    pub fn resolve<F>(
        &mut self,
        target: IpAddr,
        trie: &PrefixTrie<Vec<RouteEntry>>,
        _is_direct_fn: F,
    ) -> HostEntry
    where
        F: Fn(&RouteEntry) -> bool,
    {
        self.resolve_with(
            target,
            trie,
            |list| list.first().filter(|r| r.is_valid()),
            &Tunnels::default(),
        )
    }

    /// Resolves `target` using a custom best-route extractor closure.
    pub fn resolve_with<T, E>(
        &mut self,
        target: IpAddr,
        trie: &PrefixTrie<T>,
        extract_best: E,
        tunnels: &Tunnels,
    ) -> HostEntry
    where
        E: Fn(&T) -> Option<&RouteEntry>,
    {
        if let Some(cached) = self.entries.get(&target) {
            return cached.clone();
        }
        let resolved = resolve_recursive_generic(target, trie, &extract_best, tunnels, false);
        self.index_entry(target, &resolved);
        self.entries.insert(target, resolved.clone());
        resolved
    }
}

/// Like [`HostCache::resolve_with`], but labeled BGP routes count as well: they lead through a
/// tunnel to their next hop. This must not be used for routes of the same table, which could lead
/// to each other.
pub(crate) fn resolve_tunnel<T, E>(
    target: IpAddr,
    trie: &PrefixTrie<T>,
    extract_best: E,
    tunnels: &Tunnels,
) -> HostEntry
where
    E: Fn(&T) -> Option<&RouteEntry>,
{
    resolve_recursive_generic(target, trie, &extract_best, tunnels, true)
}

fn resolve_recursive_generic<T, E>(
    target: IpAddr,
    trie: &PrefixTrie<T>,
    extract_best: &E,
    tunnels: &Tunnels,
    with_labeled: bool,
) -> HostEntry
where
    E: Fn(&T) -> Option<&RouteEntry>,
{
    let mut visited_ips = Vec::new();
    let mut resolving_prefixes = Vec::new();
    let mut visited_set = HashSet::new();

    let mut out_nhs = Vec::new();
    let mut best_metric: Option<u32> = None;
    let mut special_dest: Option<RouteDest> = None;

    resolve_branch(
        target,
        0,
        0,
        &[],
        trie,
        extract_best,
        tunnels,
        with_labeled,
        &mut visited_set,
        &mut visited_ips,
        &mut resolving_prefixes,
        &mut out_nhs,
        &mut best_metric,
        &mut special_dest,
    );

    let dest = if !out_nhs.is_empty() {
        RouteDest::Unicast(out_nhs)
    } else if let Some(sd) = special_dest {
        sd
    } else {
        RouteDest::Unreachable
    };

    let first_prefix = resolving_prefixes.first().copied();
    HostEntry {
        target,
        resolving_prefix: first_prefix,
        resolving_prefixes,
        visited_ips,
        dest,
        igp_metric: best_metric,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_branch<T, E>(
    cur_ip: IpAddr,
    depth: usize,
    acc_metric: u32,
    // Of the routes on the way here, for the bottom of the stack
    acc_labels: &[u32],
    trie: &PrefixTrie<T>,
    extract_best: &E,
    tunnels: &Tunnels,
    with_labeled: bool,
    path_visited: &mut HashSet<IpAddr>,
    all_visited_ips: &mut Vec<IpAddr>,
    all_prefixes: &mut Vec<NetAddr>,
    out_nhs: &mut Vec<Nexthop>,
    best_metric: &mut Option<u32>,
    special_dest: &mut Option<RouteDest>,
) where
    E: Fn(&T) -> Option<&RouteEntry>,
{
    if !all_visited_ips.contains(&cur_ip) {
        all_visited_ips.push(cur_ip);
    }
    if depth >= MAX_RECURSION_DEPTH || !path_visited.insert(cur_ip) {
        return;
    }

    let Some((matched_prefix, bucket)) =
        trie.longest_prefix_match_matching(cur_ip, |b| extract_best(b).is_some())
    else {
        path_visited.remove(&cur_ip);
        return;
    };
    if !all_prefixes.contains(&matched_prefix) {
        all_prefixes.push(matched_prefix);
    }

    let Some(best) = extract_best(bucket) else {
        path_visited.remove(&cur_ip);
        return;
    };

    // RIB-3 + REV-4 / BIRD2:
    // - Never resolve through a route that is ITSELF recursive (e.g. iBGP or recursive multihop BGP),
    //   and never chain BGP -> BGP at depth > 0.
    // - DO allow resolving a multihop BGP next-hop through a non-recursive direct eBGP route
    //   (e.g. eBGP learning remote loopback /32, then running multihop BGP over it — REV-4)!
    // - Always reject our own local interface address (`Direct` with `from == Some(cur_ip)`).
    if best.attrs.source == RouteSource::Bgp {
        let is_direct_ebgp = depth == 0
            && best.attrs.igp_metric.is_none()
            && matches!(
                best.attrs.ext_attrs.get(&ExtAttrKey::BgpIsEbgp),
                Some(ExtAttrValue::Bool(true))
            );
        let is_labeled = depth == 0
            && with_labeled
            && best.attrs.ext_attrs.contains_key(&ExtAttrKey::BgpLabel);
        if !is_direct_ebgp && !is_labeled {
            path_visited.remove(&cur_ip);
            return;
        }
    }
    if best.attrs.source == RouteSource::Direct && best.attrs.from == Some(cur_ip) {
        path_visited.remove(&cur_ip);
        return;
    }

    let next_metric = acc_metric.saturating_add(best.attrs.igp_metric.unwrap_or(0));

    match &best.attrs.dest {
        RouteDest::Blackhole | RouteDest::Unreachable | RouteDest::Prohibit => {
            if special_dest.is_none() {
                *special_dest = Some(best.attrs.dest.clone());
            }
        }
        RouteDest::Unicast(nhs) => {
            for nh in nhs {
                let mut nh = nh.clone();
                if best.attrs.source != RouteSource::Bgp {
                    if with_labeled && tunnels.ends_at(&matched_prefix, &nh) {
                        nh.labels = vec![NO_LABEL];
                    } else {
                        tunnels.apply(&matched_prefix, &mut nh);
                    }
                }
                nh.labels.extend(acc_labels);
                // Case 1: Directly attached interface route (Direct or device-only route)
                if best.attrs.source == RouteSource::Direct
                    || (nh.gateway.is_none() && nh.interface.is_some())
                {
                    let resolved_nh = Nexthop {
                        gateway: Some(cur_ip),
                        ..nh
                    };
                    record_resolved_hop(resolved_nh, next_metric, out_nhs, best_metric);
                    continue;
                }

                // Case 2: Gateway on the link of a known interface, either because it is pinned
                // `onlink` or because it is link-local, as with every IPv6 IGP
                let link_local =
                    matches!(nh.gateway, Some(IpAddr::V6(ip)) if ip.is_unicast_link_local());
                if nh.interface.is_some() && (link_local || nh.onlink && nh.gateway.is_some()) {
                    record_resolved_hop(nh, next_metric, out_nhs, best_metric);
                    continue;
                }

                // Case 3: Indirect gateway -> recurse (preserving IGP ECMP across all `nhs`)
                if let Some(next_gw) = nh.gateway {
                    let before_len = out_nhs.len();
                    let covering = trie
                        .longest_prefix_match_matching(next_gw, |b| extract_best(b).is_some())
                        .map(|(prefix, _)| prefix);
                    resolve_branch(
                        next_gw,
                        depth + 1,
                        next_metric,
                        &nh.labels,
                        trie,
                        extract_best,
                        tunnels,
                        with_labeled,
                        path_visited,
                        all_visited_ips,
                        all_prefixes,
                        out_nhs,
                        best_metric,
                        special_dest,
                    );
                    // Other protocols, and direct eBGP, only have gateways that are on a link.
                    // Without `protocol direct` that link's subnet is not in the table, which
                    // knows no route to the gateway then, or just this one (a default route).
                    let on_link = match best.attrs.source {
                        // Those of the others are resolved already.
                        RouteSource::Bgp => {
                            best.attrs.igp_metric.is_none() || nh.interface.is_some()
                        }
                        _ => true,
                    };
                    if out_nhs.len() == before_len
                        && on_link
                        && covering.is_none_or(|prefix| prefix == matched_prefix)
                    {
                        record_resolved_hop(nh, next_metric, out_nhs, best_metric);
                    }
                }
            }
        }
    }

    path_visited.remove(&cur_ip);
}

fn record_resolved_hop(
    resolved_nh: Nexthop,
    metric: u32,
    out_nhs: &mut Vec<Nexthop>,
    best_metric: &mut Option<u32>,
) {
    match *best_metric {
        None => {
            *best_metric = Some(metric);
            out_nhs.push(resolved_nh);
        }
        Some(cur) if metric < cur => {
            *best_metric = Some(metric);
            out_nhs.clear();
            out_nhs.push(resolved_nh);
        }
        Some(cur) if metric == cur => {
            if !out_nhs.contains(&resolved_nh) {
                out_nhs.push(resolved_nh);
            }
        }
        Some(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{RouteAttrs, RouteSourceId};
    use std::str::FromStr;
    use std::sync::Arc;

    #[test]
    fn resolves_multihop_ibgp_ecmp_and_invalidates_deep_hop() {
        let mut trie = PrefixTrie::new();

        let p_link1 = NetAddr::from_str("10.0.1.0/24").unwrap();
        let p_link2 = NetAddr::from_str("10.0.2.0/24").unwrap();
        trie.insert(
            p_link1,
            vec![RouteEntry::new(
                p_link1,
                RouteSourceId::new("direct4", 1),
                Arc::new(RouteAttrs::new(
                    240,
                    RouteSource::Direct,
                    RouteDest::Unicast(vec![Nexthop::dev("eth0")]),
                )),
            )],
        );
        trie.insert(
            p_link2,
            vec![RouteEntry::new(
                p_link2,
                RouteSourceId::new("direct4", 2),
                Arc::new(RouteAttrs::new(
                    240,
                    RouteSource::Direct,
                    RouteDest::Unicast(vec![Nexthop::dev("eth1")]),
                )),
            )],
        );

        // IGP ECMP route to remote loopback 10.255.0.2/32 via 10.0.1.2 and 10.0.2.2
        let mut igp_attrs = RouteAttrs::new(
            150,
            RouteSource::Ospf,
            RouteDest::Unicast(vec![
                Nexthop::via("10.0.1.2".parse().unwrap()),
                Nexthop::via("10.0.2.2".parse().unwrap()),
            ]),
        );
        igp_attrs.igp_metric = Some(20);
        trie.insert(
            NetAddr::from_str("10.255.0.2/32").unwrap(),
            vec![RouteEntry::new(
                NetAddr::from_str("10.255.0.2/32").unwrap(),
                RouteSourceId::new("ospf4", 0),
                Arc::new(igp_attrs),
            )],
        );

        let mut cache = HostCache::new();
        let entry = cache.resolve(
            "10.255.0.2".parse().unwrap(),
            &trie,
            |r| r.attrs.source == RouteSource::Direct,
        );
        assert_eq!(entry.igp_metric, Some(20));
        assert_eq!(
            entry.dest,
            RouteDest::Unicast(vec![
                Nexthop::via_dev("10.0.1.2".parse().unwrap(), "eth0"),
                Nexthop::via_dev("10.0.2.2".parse().unwrap(), "eth1"),
            ])
        );
        assert_eq!(cache.len(), 1);

        // Changing deep hop prefix 10.0.2.0/24 MUST invalidate cached 10.255.0.2 entry!
        cache.invalidate_prefix(p_link2);
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn detects_recursive_nexthop_loop() {
        let mut trie = PrefixTrie::new();

        let a_attrs = Arc::new(RouteAttrs::new(
            200,
            RouteSource::Static,
            RouteDest::Unicast(vec![Nexthop::via("10.0.0.2".parse().unwrap())]),
        ));
        let b_attrs = Arc::new(RouteAttrs::new(
            200,
            RouteSource::Static,
            RouteDest::Unicast(vec![Nexthop::via("10.0.0.1".parse().unwrap())]),
        ));
        trie.insert(
            NetAddr::from_str("10.0.0.1/32").unwrap(),
            vec![RouteEntry::new(
                NetAddr::from_str("10.0.0.1/32").unwrap(),
                RouteSourceId::new("s", 0),
                a_attrs,
            )],
        );
        trie.insert(
            NetAddr::from_str("10.0.0.2/32").unwrap(),
            vec![RouteEntry::new(
                NetAddr::from_str("10.0.0.2/32").unwrap(),
                RouteSourceId::new("s", 0),
                b_attrs,
            )],
        );

        let mut cache = HostCache::new();
        let entry = cache.resolve("10.0.0.1".parse().unwrap(), &trie, |_| false);
        assert_eq!(entry.dest, RouteDest::Unreachable);
    }
}
