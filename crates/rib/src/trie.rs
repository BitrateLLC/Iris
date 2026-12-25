//! Binary radix / prefix trie for fast IPv4 & IPv6 LPM and subnet queries.
//!
//! Analogous to BIRD's `filter/trie.c` + `nest/rt-fib.c` prefix index.
//! Lookup complexity is O(W) where W <= 32 for IPv4 and W <= 128 for IPv6.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::ops::Bound;

use ipnet::IpNet;
use iris_types::NetAddr;

#[derive(Debug, Clone)]
struct TrieNode<T> {
    value: Option<T>,
    children: [Option<Box<TrieNode<T>>>; 2],
}

impl<T> Default for TrieNode<T> {
    fn default() -> Self {
        Self {
            value: None,
            children: [None, None],
        }
    }
}

impl<T> TrieNode<T> {
    fn is_empty(&self) -> bool {
        self.value.is_none() && self.children[0].is_none() && self.children[1].is_none()
    }
}

/// Prefix trie storing values keyed by `NetAddr` (either all IPv4 or all IPv6).
#[derive(Debug, Clone)]
pub struct PrefixTrie<T> {
    root: TrieNode<T>,
    /// Entries in the trie
    len: usize,
    /// Source-specific prefixes, which take no part in lookups by address.
    sourced: BTreeMap<NetAddr, T>,
}

impl<T> Default for PrefixTrie<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> PrefixTrie<T> {
    pub fn new() -> Self {
        Self {
            root: TrieNode::default(),
            len: 0,
            sourced: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.len + self.sourced.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn insert(&mut self, prefix: NetAddr, value: T) -> Option<T> {
        let prefix = prefix.trunc();
        if prefix.source().is_some() {
            return self.sourced.insert(prefix, value);
        }
        let (bits, plen, width) = net_to_bits(prefix);
        let mut node = &mut self.root;

        for depth in 0..plen {
            let bit = bit_at(bits, depth, width);
            node = node.children[bit].get_or_insert_with(|| Box::new(TrieNode::default()));
        }

        let prev = node.value.replace(value);
        if prev.is_none() {
            self.len += 1;
        }
        prev
    }

    pub fn get(&self, prefix: &NetAddr) -> Option<&T> {
        if prefix.source().is_some() {
            return self.sourced.get(&prefix.trunc());
        }
        let (bits, plen, width) = net_to_bits(prefix.trunc());
        let mut node = &self.root;
        for depth in 0..plen {
            let bit = bit_at(bits, depth, width);
            node = node.children[bit].as_deref()?;
        }
        node.value.as_ref()
    }

    pub fn get_mut(&mut self, prefix: &NetAddr) -> Option<&mut T> {
        if prefix.source().is_some() {
            return self.sourced.get_mut(&prefix.trunc());
        }
        let (bits, plen, width) = net_to_bits(prefix.trunc());
        let mut node = &mut self.root;
        for depth in 0..plen {
            let bit = bit_at(bits, depth, width);
            node = node.children[bit].as_deref_mut()?;
        }
        node.value.as_mut()
    }

    pub fn entry_or_default(&mut self, prefix: NetAddr) -> &mut T
    where
        T: Default,
    {
        let prefix = prefix.trunc();
        if prefix.source().is_some() {
            return self.sourced.entry(prefix).or_default();
        }
        let (bits, plen, width) = net_to_bits(prefix);
        let mut node = &mut self.root;
        for depth in 0..plen {
            let bit = bit_at(bits, depth, width);
            node = node.children[bit].get_or_insert_with(|| Box::new(TrieNode::default()));
        }
        if node.value.is_none() {
            node.value = Some(T::default());
            self.len += 1;
        }
        node.value.as_mut().expect("just inserted")
    }

    pub fn remove(&mut self, prefix: &NetAddr) -> Option<T> {
        if prefix.source().is_some() {
            return self.sourced.remove(&prefix.trunc());
        }
        let (bits, plen, width) = net_to_bits(prefix.trunc());
        let removed = remove_recursive(&mut self.root, bits, 0, plen, width);
        if removed.is_some() {
            self.len -= 1;
        }
        removed
    }

    /// Longest Prefix Match for an IP address in O(W) steps.
    pub fn longest_prefix_match(&self, ip: IpAddr) -> Option<(NetAddr, &T)> {
        self.longest_prefix_match_matching(ip, |_| true)
    }

    /// Longest Prefix Match skipping nodes that do not satisfy `predicate`
    /// (e.g. skipping prefixes whose only stored routes are `filtered`).
    pub fn longest_prefix_match_matching<F>(&self, ip: IpAddr, mut predicate: F) -> Option<(NetAddr, &T)>
    where
        F: FnMut(&T) -> bool,
    {
        let (bits, width, is_v4) = ip_to_bits(ip);
        let mut node = &self.root;
        let mut best: Option<(u8, &T)> = None;

        if let Some(ref val) = node.value
            && predicate(val) {
                best = Some((0, val));
            }

        for depth in 0..width {
            let bit = bit_at(bits, depth, width);
            let Some(next) = node.children[bit].as_deref() else {
                break;
            };
            node = next;
            if let Some(ref val) = node.value
                && predicate(val) {
                    best = Some((depth + 1, val));
                }
        }

        best.map(|(plen, val)| (bits_to_net(bits, plen, is_v4), val))
    }

    /// Iterates over all `(prefix, &value)` entries in lexicographical prefix order.
    pub fn iter(&self, is_v4: bool) -> Vec<(NetAddr, &T)> {
        let width = if is_v4 { 32 } else { 128 };
        let mut out = Vec::with_capacity(self.len());
        collect_subtree(&self.root, 0, 0, width, is_v4, &mut out);
        out.extend(self.sourced.iter().map(|(prefix, value)| (*prefix, value)));
        out
    }

    /// Iterates over all `(prefix, &mut value)` entries in lexicographical prefix order.
    pub fn iter_mut(&mut self, is_v4: bool) -> Vec<(NetAddr, &mut T)> {
        let width = if is_v4 { 32 } else { 128 };
        let mut out = Vec::with_capacity(self.len());
        collect_subtree_mut(&mut self.root, 0, 0, width, is_v4, &mut out);
        let sourced = self.sourced.iter_mut();
        out.extend(sourced.map(|(prefix, value)| (*prefix, value)));
        out
    }

    /// Calls `f` for every value.
    pub fn for_each(&self, mut f: impl FnMut(&T)) {
        fn visit<T>(node: &TrieNode<T>, f: &mut impl FnMut(&T)) {
            node.value.iter().for_each(&mut *f);
            for child in node.children.iter().flatten() {
                visit(child, f);
            }
        }
        visit(&self.root, &mut f);
        self.sourced.values().for_each(f);
    }

    /// Returns the next entries after the prefix `after`, or the first ones, in the order of
    /// `iter`. With `within`, only entries inside that prefix. Less than `limit` are the last.
    pub fn page(
        &self,
        within: NetAddr,
        after: Option<NetAddr>,
        limit: usize,
    ) -> Vec<(NetAddr, &T)> {
        let within = within.trunc();
        let (bits, plen, width) = net_to_bits(within);
        let mut page = Page {
            width,
            is_v4: matches!(within, NetAddr::V4(_)),
            limit,
            out: Vec::new(),
        };
        if after.is_none_or(|a| a.source().is_none()) {
            let mut node = Some(&self.root);
            for depth in 0..plen {
                let bit = bit_at(bits, depth, width);
                node = node.and_then(|n| n.children[bit].as_deref());
            }
            if let Some(node) = node {
                let after = after.map(|a| net_to_bits(a.trunc()));
                page.collect(node, bits, plen, after.map(|(bits, plen, _)| (bits, plen)));
            }
        }
        let mut out = page.out;
        let from = after.filter(|a| a.source().is_some());
        let from = from.map_or(Bound::Unbounded, Bound::Excluded);
        let inside = |net: &NetAddr| within.contains_net(&IpNet::from(*net).into());
        let sourced = self.sourced.range((from, Bound::Unbounded));
        let sourced = sourced.filter(|(net, _)| inside(net));
        let left = limit - out.len();
        out.extend(sourced.take(left).map(|(prefix, value)| (*prefix, value)));
        out
    }

    /// Returns all entries contained within `supernet` (analogous to BIRD `show route in <prefix>`).
    pub fn iter_in_prefix(&self, supernet: NetAddr) -> Vec<(NetAddr, &T)> {
        let supernet = supernet.trunc();
        let (bits, plen, width) = net_to_bits(supernet);
        let is_v4 = matches!(supernet, NetAddr::V4(_));
        let mut node = Some(&self.root);
        for depth in 0..plen {
            let bit = bit_at(bits, depth, width);
            node = node.and_then(|n| n.children[bit].as_deref());
        }
        let mut out = Vec::new();
        if let Some(node) = node {
            collect_subtree(node, bits, plen, width, is_v4, &mut out);
        }
        let inside = |net: &NetAddr| supernet.contains_net(&IpNet::from(*net).into());
        let sourced = self.sourced.iter().filter(|(net, _)| inside(net));
        out.extend(sourced.map(|(prefix, value)| (*prefix, value)));
        out
    }
}

struct Page<'a, T> {
    width: u8,
    is_v4: bool,
    limit: usize,
    out: Vec<(NetAddr, &'a T)>,
}

impl<'a, T> Page<'a, T> {
    /// `after` is only set on the way to that prefix.
    fn collect(&mut self, node: &'a TrieNode<T>, bits: u128, depth: u8, after: Option<(u128, u8)>) {
        if self.out.len() >= self.limit {
            return;
        }
        if after.is_none()
            && let Some(value) = &node.value
        {
            self.out.push((bits_to_net(bits, depth, self.is_v4), value));
        }
        if depth >= self.width {
            return;
        }
        let turn = after
            .filter(|(_, plen)| *plen > depth)
            .map(|(after, _)| bit_at(after, depth, self.width));
        for (bit, child) in node.children.iter().enumerate() {
            let Some(child) = child else { continue };
            if turn.is_some_and(|turn| bit < turn) {
                continue;
            }
            let bits = bits | (bit as u128) << (self.width - 1 - depth);
            self.collect(child, bits, depth + 1, after.filter(|_| turn == Some(bit)));
        }
    }
}

fn remove_recursive<T>(
    node: &mut TrieNode<T>,
    bits: u128,
    depth: u8,
    plen: u8,
    width: u8,
) -> Option<T> {
    if depth == plen {
        return node.value.take();
    }
    let bit = bit_at(bits, depth, width);
    let child = node.children[bit].as_deref_mut()?;
    let removed = remove_recursive(child, bits, depth + 1, plen, width);
    if child.is_empty() {
        node.children[bit] = None;
    }
    removed
}

fn collect_subtree<'a, T>(
    node: &'a TrieNode<T>,
    prefix_bits: u128,
    depth: u8,
    width: u8,
    is_v4: bool,
    out: &mut Vec<(NetAddr, &'a T)>,
) {
    if let Some(ref val) = node.value {
        out.push((bits_to_net(prefix_bits, depth, is_v4), val));
    }
    if depth >= width {
        return;
    }
    let shift = width - 1 - depth;
    if let Some(ref left) = node.children[0] {
        collect_subtree(left, prefix_bits, depth + 1, width, is_v4, out);
    }
    if let Some(ref right) = node.children[1] {
        let next_bits = prefix_bits | (1u128 << shift);
        collect_subtree(right, next_bits, depth + 1, width, is_v4, out);
    }
}

fn collect_subtree_mut<'a, T>(
    node: &'a mut TrieNode<T>,
    prefix_bits: u128,
    depth: u8,
    width: u8,
    is_v4: bool,
    out: &mut Vec<(NetAddr, &'a mut T)>,
) {
    if let Some(ref mut val) = node.value {
        out.push((bits_to_net(prefix_bits, depth, is_v4), val));
    }
    if depth >= width {
        return;
    }
    let shift = width - 1 - depth;
    let [left, right] = &mut node.children;
    if let Some(left) = left {
        collect_subtree_mut(left, prefix_bits, depth + 1, width, is_v4, out);
    }
    if let Some(right) = right {
        let next_bits = prefix_bits | (1u128 << shift);
        collect_subtree_mut(right, next_bits, depth + 1, width, is_v4, out);
    }
}

#[inline]
fn bit_at(bits: u128, depth: u8, width: u8) -> usize {
    ((bits >> (width - 1 - depth)) & 1) as usize
}

#[inline]
fn net_to_bits(prefix: NetAddr) -> (u128, u8, u8) {
    match prefix {
        NetAddr::V4(n) => (u128::from(u32::from(n.network())), n.prefix_len(), 32),
        NetAddr::V6(n) | NetAddr::V6From(n, _) => {
            (u128::from(n.network()), n.prefix_len(), 128)
        }
    }
}

#[inline]
fn ip_to_bits(ip: IpAddr) -> (u128, u8, bool) {
    match ip {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32, true),
        IpAddr::V6(v6) => (u128::from(v6), 128, false),
    }
}

#[inline]
fn bits_to_net(bits: u128, plen: u8, is_v4: bool) -> NetAddr {
    if is_v4 {
        let mask = if plen == 0 {
            0u32
        } else {
            u32::MAX << (32 - plen)
        };
        let ip = std::net::Ipv4Addr::from((bits as u32) & mask);
        NetAddr::V4(ipnet::Ipv4Net::new(ip, plen).expect("valid v4 plen"))
    } else {
        let mask = if plen == 0 {
            0u128
        } else {
            u128::MAX << (128 - plen)
        };
        let ip = std::net::Ipv6Addr::from(bits & mask);
        NetAddr::V6(ipnet::Ipv6Net::new(ip, plen).expect("valid v6 plen"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn ipv4_lpm_and_subnet_query() {
        let mut trie = PrefixTrie::new();
        trie.insert(NetAddr::from_str("0.0.0.0/0").unwrap(), "default");
        trie.insert(NetAddr::from_str("10.0.0.0/8").unwrap(), "corp");
        trie.insert(NetAddr::from_str("10.10.0.0/16").unwrap(), "dc1");
        trie.insert(NetAddr::from_str("10.10.5.0/24").unwrap(), "rack5");
        trie.insert(NetAddr::from_str("192.168.1.0/24").unwrap(), "lan");

        assert_eq!(trie.len(), 5);
        assert_eq!(
            trie.longest_prefix_match("10.10.5.42".parse().unwrap()).unwrap().1,
            &"rack5"
        );
        assert_eq!(
            trie.longest_prefix_match("10.10.9.1".parse().unwrap()).unwrap().1,
            &"dc1"
        );
        assert_eq!(
            trie.longest_prefix_match("8.8.8.8".parse().unwrap()).unwrap().1,
            &"default"
        );

        let in_dc1 = trie.iter_in_prefix(NetAddr::from_str("10.10.0.0/16").unwrap());
        assert_eq!(in_dc1.len(), 2);

        assert_eq!(trie.remove(&NetAddr::from_str("10.10.5.0/24").unwrap()), Some("rack5"));
        assert_eq!(trie.len(), 4);
        assert_eq!(
            trie.longest_prefix_match("10.10.5.42".parse().unwrap()).unwrap().1,
            &"dc1"
        );
    }

    #[test]
    fn pages_have_the_same_entries_in_the_same_order() {
        let nets = [
            "::/0",
            "2001:db8::/32",
            "2001:db8::/48",
            "2001:db8:8000::/33",
            "2001:db8:abcd::/48",
            "2001:db8:abcd::1/128",
            "2001:db9::/32",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
            "2001:db8::/32 from 2001:db8::/48",
            "2001:db9::/32 from 2001:db8::/48",
        ];
        let mut trie = PrefixTrie::new();
        for net in nets {
            trie.insert(NetAddr::from_str(net).unwrap(), net);
        }
        let mut count = 0;
        trie.for_each(|_| count += 1);
        assert_eq!(count, nets.len());
        for (within, limit) in [("::/0", 1), ("::/0", 3), ("::/0", 99), ("2001:db8::/32", 2)] {
            let within = NetAddr::from_str(within).unwrap();
            let mut all = Vec::new();
            let mut after = None;
            loop {
                let page = trie.page(within, after, limit);
                assert!(page.len() <= limit);
                all.extend(page.iter().copied());
                after = page.last().map(|(net, _)| *net);
                if page.len() < limit {
                    break;
                }
            }
            assert_eq!(all, trie.iter_in_prefix(within), "{within} by {limit}");
        }
        // The last one of a page may be gone by the time of the next.
        let after = NetAddr::from_str("2001:db8:1::/48").unwrap();
        let page = trie.page(NetAddr::from_str("::/0").unwrap(), Some(after), 1);
        assert_eq!(page[0].1, &"2001:db8:8000::/33");
    }

    #[test]
    fn ipv6_lpm_works() {
        let mut trie = PrefixTrie::new();
        trie.insert(NetAddr::from_str("::/0").unwrap(), "v6_default");
        trie.insert(NetAddr::from_str("2001:db8::/32").unwrap(), "doc");
        trie.insert(NetAddr::from_str("2001:db8:abcd::/48").unwrap(), "site");

        assert_eq!(
            trie.longest_prefix_match("2001:db8:abcd:1::99".parse().unwrap())
                .unwrap()
                .1,
            &"site"
        );
        assert_eq!(
            trie.longest_prefix_match("2001:db8:ffff::1".parse().unwrap())
                .unwrap()
                .1,
            &"doc"
        );
        assert_eq!(
            trie.longest_prefix_match("2606:4700::1111".parse().unwrap())
                .unwrap()
                .1,
            &"v6_default"
        );
    }
}
