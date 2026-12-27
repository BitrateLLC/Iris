//! Radix trie for fast IPv4 & IPv6 LPM and subnet queries.
//!
//! Bits that lead nowhere else take no nodes of their own, so there are at most twice as many nodes
//! as prefixes, and a lookup visits about as many nodes as the number of prefixes has bits.
//!
//! The nodes are in one list and refer to each other by their places in it. That takes a fraction of
//! the memory that a node of its own from the allocator does.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::ops::{Bound, Index, IndexMut, Range};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use iris_types::NetAddr;

/// The bits of an address
trait Bits: Copy + Ord {
    const COUNT: u8;

    /// The first `len` bits, with zeros after them
    fn first(self, len: u8) -> Self;
    /// How many bits at the beginning are the same
    fn common(self, other: Self) -> u8;
    /// The bit after the first `len` ones
    fn bit(self, len: u8) -> usize;
    fn prefix(self, len: u8) -> NetAddr;
}

macro_rules! impl_bits {
    ($bits:ty, $family:ident, $net:ident) => {
        impl Bits for $bits {
            const COUNT: u8 = <$bits>::BITS as u8;

            fn first(self, len: u8) -> Self {
                self & <$bits>::MAX.unbounded_shl(u32::from(Self::COUNT - len))
            }

            fn common(self, other: Self) -> u8 {
                (self ^ other).leading_zeros() as u8
            }

            fn bit(self, len: u8) -> usize {
                (self >> (Self::COUNT - 1 - len) & 1) as usize
            }

            fn prefix(self, len: u8) -> NetAddr {
                NetAddr::$family($net::new(self.into(), len).expect("a valid length"))
            }
        }
    };
}

impl_bits!(u32, V4, Ipv4Net);
impl_bits!(u128, V6, Ipv6Net);

/// The first `len` bits of an address; the others are zero. The order is the one of the trie: a
/// prefix comes before those that it contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key<B> {
    bits: B,
    len: u8,
}

impl<B: Bits> Key<B> {
    fn new(address: impl Into<B>, len: u8) -> Self {
        let bits = address.into().first(len);
        Self { bits, len }
    }

    fn of_address(address: impl Into<B>) -> Self {
        Self::new(address, B::COUNT)
    }

    fn prefix(self) -> NetAddr {
        self.bits.prefix(self.len)
    }

    /// How many bits at the beginning are the same
    fn common(self, other: Self) -> u8 {
        self.bits.common(other.bits).min(self.len).min(other.len)
    }

    fn contains(self, other: Self) -> bool {
        self.common(other) == self.len
    }
}

/// The key of a prefix in the tree for its address family
enum AnyKey {
    V4(Key<u32>),
    V6(Key<u128>),
}

impl AnyKey {
    fn of(prefix: NetAddr) -> Self {
        match prefix {
            NetAddr::V4(n) => Self::V4(Key::new(n.addr(), n.prefix_len())),
            NetAddr::V6(n) | NetAddr::V6From(n, _) => Self::V6(Key::new(n.addr(), n.prefix_len())),
        }
    }

    fn ipv4(&self) -> Option<Key<u32>> {
        match self {
            Self::V4(key) => Some(*key),
            Self::V6(_) => None,
        }
    }

    fn ipv6(&self) -> Option<Key<u128>> {
        match self {
            Self::V4(_) => None,
            Self::V6(key) => Some(*key),
        }
    }
}

/// The place of a node or a value in its list, or [`NONE`]
type Place = u32;
const NONE: Place = Place::MAX;

#[derive(Debug, Clone, Copy)]
struct Node<B> {
    key: Key<B>,
    /// Nodes without a value have two children.
    value: Place,
    children: [Place; 2],
}

/// So many entries of a list are next to each other.
const CHUNK: usize = 512;

/// A list whose places are used again. It is in several parts, so that nothing has to move when it
/// becomes longer.
#[derive(Debug, Clone)]
struct Slots<T> {
    chunks: Vec<Vec<T>>,
    free: Vec<Place>,
}

impl<T> Default for Slots<T> {
    fn default() -> Self {
        Self {
            chunks: Vec::new(),
            free: Vec::new(),
        }
    }
}

impl<T> Slots<T> {
    fn get(&self, place: Place) -> Option<&T> {
        let place = place as usize;
        self.chunks.get(place / CHUNK)?.get(place % CHUNK)
    }

    fn get_mut(&mut self, place: Place) -> Option<&mut T> {
        let place = place as usize;
        self.chunks.get_mut(place / CHUNK)?.get_mut(place % CHUNK)
    }

    fn add(&mut self, item: T) -> Place {
        if let Some(place) = self.free.pop() {
            self[place] = item;
            return place;
        }
        if self.chunks.last().is_none_or(|chunk| chunk.len() == CHUNK) {
            let is_first = self.chunks.is_empty();
            let room = if is_first { 0 } else { CHUNK };
            self.chunks.push(Vec::with_capacity(room));
        }
        let place = self.size();
        assert!(place < NONE as usize, "too many entries");
        self.chunks.last_mut().expect("there is one").push(item);
        place as Place
    }

    /// The number of places
    fn size(&self) -> usize {
        let last = self.chunks.last().map_or(0, Vec::len);
        self.chunks.len().saturating_sub(1) * CHUNK + last
    }

    fn len(&self) -> usize {
        self.size() - self.free.len()
    }
}

impl<T> Index<Place> for Slots<T> {
    type Output = T;

    fn index(&self, place: Place) -> &T {
        self.get(place).expect("a place in the list")
    }
}

impl<T> IndexMut<Place> for Slots<T> {
    fn index_mut(&mut self, place: Place) -> &mut T {
        self.get_mut(place).expect("a place in the list")
    }
}

/// The entries of one address family
#[derive(Debug, Clone)]
struct Tree<B, T> {
    root: Place,
    nodes: Slots<Node<B>>,
    values: Slots<Option<T>>,
}

impl<B, T> Default for Tree<B, T> {
    fn default() -> Self {
        Self {
            root: NONE,
            nodes: Slots::default(),
            values: Slots::default(),
        }
    }
}

impl<B: Bits, T> Tree<B, T> {
    fn node(&self, place: Place) -> Option<&Node<B>> {
        self.nodes.get(place)
    }

    fn value(&self, node: &Node<B>) -> Option<&T> {
        self.values.get(node.value)?.as_ref()
    }

    /// The node above all entries inside of `key`, which may be there itself.
    fn first_inside(&self, key: Key<B>) -> Option<&Node<B>> {
        let mut node = self.node(self.root)?;
        while node.key.len < key.len && node.key.contains(key) {
            node = self.node(node.children[key.bits.bit(node.key.len)])?;
        }
        key.contains(node.key).then_some(node)
    }

    fn find(&self, key: Key<B>) -> Option<Place> {
        let node = self.first_inside(key)?;
        (node.key == key && node.value != NONE).then_some(node.value)
    }

    fn get(&self, key: Key<B>) -> Option<&T> {
        self.values[self.find(key)?].as_ref()
    }

    fn get_mut(&mut self, key: Key<B>) -> Option<&mut T> {
        let place = self.find(key)?;
        self.values[place].as_mut()
    }

    /// The place for the value of `key`, with new nodes if necessary. The caller has to fill it.
    fn slot(&mut self, key: Key<B>) -> &mut Option<T> {
        // The node above, and which of its children this is about
        let mut above = None;
        let mut place = self.root;
        let place = loop {
            let old = self.node(place).copied();
            let common = old.map_or(key.len, |node| node.key.common(key));
            if let Some(node) = old
                && node.key.len == common
            {
                if common == key.len {
                    break place;
                }
                let bit = key.bits.bit(common);
                above = Some((place, bit));
                place = node.children[bit];
                continue;
            }
            // The node here, if any, belongs below a new one.
            let mut children = [NONE; 2];
            if let Some(old) = old {
                children[old.key.bits.bit(common)] = place;
            }
            let key = Key {
                bits: key.bits.first(common),
                len: common,
            };
            place = self.nodes.add(Node {
                key,
                value: NONE,
                children,
            });
            match above {
                Some((above, bit)) => self.nodes[above].children[bit] = place,
                None => self.root = place,
            }
        };
        let node = &mut self.nodes[place];
        if node.value == NONE {
            node.value = self.values.add(None);
        }
        &mut self.values[node.value]
    }

    fn take_value(&mut self, node: Place) -> Option<T> {
        let place = std::mem::replace(&mut self.nodes[node].value, NONE);
        let value = self.values.get_mut(place)?.take();
        self.values.free.push(place);
        value
    }

    fn remove(&mut self, key: Key<B>) -> Option<T> {
        // The last two nodes on the way, with the child that the way goes on with
        let mut above: [Option<(Place, usize)>; 2] = [None; 2];
        let mut place = self.root;
        loop {
            let node = self.node(place)?;
            if node.key.len >= key.len || !node.key.contains(key) {
                if node.key != key {
                    return None;
                }
                break;
            }
            let bit = key.bits.bit(node.key.len);
            above = [above[1], Some((place, bit))];
            place = node.children[bit];
        }
        let removed = self.take_value(place)?;
        // The node above may only have been there for this one.
        let mut left = self.without_useless(place);
        for above in above.into_iter().rev() {
            let Some((place, bit)) = above else {
                self.root = left;
                break;
            };
            self.nodes[place].children[bit] = left;
            if left != NONE {
                break;
            }
            left = self.without_useless(place);
        }
        self.shrink();
        Some(removed)
    }

    /// Takes out a node without a value that is not needed to connect two others. Returns what
    /// comes in its place.
    fn without_useless(&mut self, place: Place) -> Place {
        let Node {
            value, children, ..
        } = self.nodes[place];
        if value != NONE || !children.contains(&NONE) {
            return place;
        }
        self.nodes.free.push(place);
        // One of them is there at most.
        children[0].min(children[1])
    }

    /// Gives back memory after most entries are gone.
    fn shrink(&mut self) {
        let is_sparse = self.nodes.size() > 1024 && self.nodes.len() < self.nodes.size() / 8;
        if self.root == NONE {
            *self = Self::default();
        } else if is_sparse {
            let mut old = std::mem::take(self);
            let root = old.root;
            self.root = self.take_from(&mut old, root);
        }
    }

    fn take_from(&mut self, old: &mut Self, place: Place) -> Place {
        let Some(mut node) = old.node(place).copied() else {
            return NONE;
        };
        if node.value != NONE {
            node.value = self.values.add(old.values[node.value].take());
        }
        let new = self.nodes.add(node);
        for (i, child) in node.children.into_iter().enumerate() {
            self.nodes[new].children[i] = self.take_from(old, child);
        }
        new
    }

    fn longest_match(
        &self,
        key: Key<B>,
        mut predicate: impl FnMut(&T) -> bool,
    ) -> Option<(NetAddr, &T)> {
        let mut best = None;
        let mut next = self.node(self.root);
        while let Some(node) = next.filter(|node| node.key.contains(key)) {
            if let Some(value) = self.value(node)
                && predicate(value)
            {
                best = Some((node, value));
            }
            if node.key.len == key.len {
                break;
            }
            next = self.node(node.children[key.bits.bit(node.key.len)]);
        }
        best.map(|(node, value)| (node.key.prefix(), value))
    }

    /// Calls `f` for up to `left` entries after `after`, from the node on.
    fn visit<'a>(
        &'a self,
        node: Option<&'a Node<B>>,
        after: Option<Key<B>>,
        left: &mut usize,
        f: &mut impl FnMut(NetAddr, &'a T),
    ) {
        let Some(node) = node.filter(|_| *left > 0) else {
            return;
        };
        if after.is_none_or(|after| node.key > after)
            && let Some(value) = self.value(node)
        {
            *left -= 1;
            f(node.key.prefix(), value);
        }
        for child in &node.children[later_children(node.key, after)] {
            self.visit(self.node(*child), after, left, f);
        }
    }
}

/// Which children of a node can have entries after `after`
fn later_children<B: Bits>(key: Key<B>, after: Option<Key<B>>) -> Range<usize> {
    let first = match after.filter(|after| key <= *after) {
        None => 0,
        Some(after) => match key.common(after) {
            // All that is left of the way to `after` comes before it.
            common if common < key.len => 2,
            common if after.len > common => after.bits.bit(common),
            _ => 0,
        },
    };
    first..2
}

/// See [`PrefixTrie::retain_page`].
struct Retain<F> {
    left: usize,
    last: Option<NetAddr>,
    keep: F,
}

impl<F> Retain<F> {
    fn page<B: Bits, T>(&mut self, tree: &mut Tree<B, T>, after: Option<Key<B>>)
    where
        F: FnMut(NetAddr, &mut T) -> bool,
    {
        tree.root = self.visit(tree, tree.root, after);
        tree.shrink();
    }

    /// Returns what is there afterwards.
    fn visit<B: Bits, T>(
        &mut self,
        tree: &mut Tree<B, T>,
        place: Place,
        after: Option<Key<B>>,
    ) -> Place
    where
        F: FnMut(NetAddr, &mut T) -> bool,
    {
        let Some(node) = tree.node(place).copied().filter(|_| self.left > 0) else {
            return place;
        };
        if after.is_none_or(|after| node.key > after)
            && node.value != NONE
            && let Some(value) = &mut tree.values[node.value]
        {
            let prefix = node.key.prefix();
            self.left -= 1;
            self.last = Some(prefix);
            if !(self.keep)(prefix, value) {
                tree.take_value(place);
            }
        }
        for i in later_children(node.key, after) {
            let child = self.visit(tree, node.children[i], after);
            if child != node.children[i] {
                tree.nodes[place].children[i] = child;
            }
        }
        tree.without_useless(place)
    }
}

/// Prefix trie storing values keyed by `NetAddr` (either all IPv4 or all IPv6).
#[derive(Debug, Clone)]
pub struct PrefixTrie<T> {
    ipv4: Tree<u32, T>,
    ipv6: Tree<u128, T>,
    /// Source-specific prefixes, which take no part in lookups by address.
    sourced: BTreeMap<NetAddr, T>,
}

impl<T> Default for PrefixTrie<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Does something with the tree for the address family of a prefix.
macro_rules! in_tree {
    ([$($trie:tt)*], $prefix:expr, |$tree:ident, $key:ident| $do:expr) => {
        match AnyKey::of($prefix) {
            AnyKey::V4($key) => {
                let $tree = $($trie)*.ipv4;
                $do
            }
            AnyKey::V6($key) => {
                let $tree = $($trie)*.ipv6;
                $do
            }
        }
    };
}

impl<T> PrefixTrie<T> {
    pub fn new() -> Self {
        Self {
            ipv4: Tree::default(),
            ipv6: Tree::default(),
            sourced: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.ipv4.values.len() + self.ipv6.values.len() + self.sourced.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn insert(&mut self, prefix: NetAddr, value: T) -> Option<T> {
        if prefix.source().is_some() {
            return self.sourced.insert(prefix.trunc(), value);
        }
        in_tree!([&mut self], prefix, |tree, key| tree.slot(key)).replace(value)
    }

    pub fn get(&self, prefix: &NetAddr) -> Option<&T> {
        if prefix.source().is_some() {
            return self.sourced.get(&prefix.trunc());
        }
        in_tree!([&self], *prefix, |tree, key| tree.get(key))
    }

    pub fn get_mut(&mut self, prefix: &NetAddr) -> Option<&mut T> {
        if prefix.source().is_some() {
            return self.sourced.get_mut(&prefix.trunc());
        }
        in_tree!([&mut self], *prefix, |tree, key| tree.get_mut(key))
    }

    pub fn entry_or_default(&mut self, prefix: NetAddr) -> &mut T
    where
        T: Default,
    {
        if prefix.source().is_some() {
            return self.sourced.entry(prefix.trunc()).or_default();
        }
        in_tree!([&mut self], prefix, |tree, key| tree.slot(key)).get_or_insert_default()
    }

    pub fn remove(&mut self, prefix: &NetAddr) -> Option<T> {
        if prefix.source().is_some() {
            return self.sourced.remove(&prefix.trunc());
        }
        in_tree!([&mut self], *prefix, |tree, key| tree.remove(key))
    }

    /// Longest Prefix Match for an IP address.
    pub fn longest_prefix_match(&self, ip: IpAddr) -> Option<(NetAddr, &T)> {
        self.longest_prefix_match_matching(ip, |_| true)
    }

    /// Longest Prefix Match skipping nodes that do not satisfy `predicate`
    /// (e.g. skipping prefixes whose only stored routes are `filtered`).
    pub fn longest_prefix_match_matching<F>(
        &self,
        ip: IpAddr,
        predicate: F,
    ) -> Option<(NetAddr, &T)>
    where
        F: FnMut(&T) -> bool,
    {
        match ip {
            IpAddr::V4(ip) => self.ipv4.longest_match(Key::of_address(ip), predicate),
            IpAddr::V6(ip) => self.ipv6.longest_match(Key::of_address(ip), predicate),
        }
    }

    /// Iterates over all `(prefix, &value)` entries in lexicographical prefix order.
    pub fn iter(&self) -> Vec<(NetAddr, &T)> {
        let mut out = Vec::with_capacity(self.len());
        self.visit(&mut |prefix, value| out.push((prefix, value)));
        out
    }

    /// Calls `f` for every entry, in the order of `iter`.
    pub fn for_each(&self, mut f: impl FnMut(NetAddr, &T)) {
        self.visit(&mut |prefix, value| f(prefix, value));
    }

    fn visit<'a>(&'a self, f: &mut impl FnMut(NetAddr, &'a T)) {
        let mut left = usize::MAX;
        self.ipv4
            .visit(self.ipv4.node(self.ipv4.root), None, &mut left, f);
        self.ipv6
            .visit(self.ipv6.node(self.ipv6.root), None, &mut left, f);
        self.sourced
            .iter()
            .for_each(|(prefix, value)| f(*prefix, value));
    }

    /// The same to change the values.
    pub fn for_each_mut(&mut self, mut f: impl FnMut(NetAddr, &mut T)) {
        self.retain_page(None, usize::MAX, |prefix, value| {
            f(prefix, value);
            true
        });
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
        let mut left = limit;
        let mut out = Vec::new();
        if after.is_none_or(|a| a.source().is_none()) {
            let mut push = |prefix, value| out.push((prefix, value));
            match (AnyKey::of(within), after.map(AnyKey::of)) {
                (AnyKey::V4(within), after) => {
                    let after = after.as_ref().and_then(AnyKey::ipv4);
                    self.ipv4
                        .visit(self.ipv4.first_inside(within), after, &mut left, &mut push);
                }
                (AnyKey::V6(within), after) => {
                    let after = after.as_ref().and_then(AnyKey::ipv6);
                    self.ipv6
                        .visit(self.ipv6.first_inside(within), after, &mut left, &mut push);
                }
            }
        }
        let from = after.filter(|a| a.source().is_some());
        let from = from.map_or(Bound::Unbounded, Bound::Excluded);
        let inside = |net: &NetAddr| within.contains_net(&IpNet::from(*net).into());
        let sourced = self.sourced.range((from, Bound::Unbounded));
        let sourced = sourced.filter(|(net, _)| inside(net));
        out.extend(sourced.take(left).map(|(prefix, value)| (*prefix, value)));
        out
    }

    /// Calls `keep` for up to `limit` entries after the prefix `after`, or for the first ones, in the
    /// order of `iter`, and removes those for which it returns false. Returns the last prefix that
    /// it was called for if there may be more after that.
    pub fn retain_page(
        &mut self,
        after: Option<NetAddr>,
        limit: usize,
        keep: impl FnMut(NetAddr, &mut T) -> bool,
    ) -> Option<NetAddr> {
        let mut retain = Retain {
            left: limit,
            last: None,
            keep,
        };
        if after.is_none_or(|a| a.source().is_none()) {
            let after = after.map(AnyKey::of);
            if !matches!(after, Some(AnyKey::V6(_))) {
                retain.page(&mut self.ipv4, after.as_ref().and_then(AnyKey::ipv4));
            }
            retain.page(&mut self.ipv6, after.as_ref().and_then(AnyKey::ipv6));
        }
        let Retain {
            mut left,
            mut last,
            mut keep,
        } = retain;
        let from = after.filter(|a| a.source().is_some());
        let from = from.map_or(Bound::Unbounded, Bound::Excluded);
        let mut gone = Vec::new();
        for (prefix, value) in self.sourced.range_mut((from, Bound::Unbounded)).take(left) {
            left -= 1;
            last = Some(*prefix);
            if !keep(*prefix, value) {
                gone.push(*prefix);
            }
        }
        for prefix in gone {
            self.sourced.remove(&prefix);
        }
        last.filter(|_| left == 0)
    }

    /// Returns all entries contained within `supernet`.
    pub fn iter_in_prefix(&self, supernet: NetAddr) -> Vec<(NetAddr, &T)> {
        self.page(supernet, None, usize::MAX)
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
            trie.longest_prefix_match("10.10.5.42".parse().unwrap())
                .unwrap()
                .1,
            &"rack5"
        );
        assert_eq!(
            trie.longest_prefix_match("10.10.9.1".parse().unwrap())
                .unwrap()
                .1,
            &"dc1"
        );
        assert_eq!(
            trie.longest_prefix_match("8.8.8.8".parse().unwrap())
                .unwrap()
                .1,
            &"default"
        );

        let in_dc1 = trie.iter_in_prefix(NetAddr::from_str("10.10.0.0/16").unwrap());
        assert_eq!(in_dc1.len(), 2);

        assert_eq!(
            trie.remove(&NetAddr::from_str("10.10.5.0/24").unwrap()),
            Some("rack5")
        );
        assert_eq!(trie.len(), 4);
        assert_eq!(
            trie.longest_prefix_match("10.10.5.42".parse().unwrap())
                .unwrap()
                .1,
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
        trie.for_each(|_, _| count += 1);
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
        for limit in [1, 3, 10, 99] {
            let mut rest = trie.clone();
            let (mut seen, mut after) = (Vec::new(), None);
            loop {
                let mut count = 0;
                after = rest.retain_page(after, limit, |net, value| {
                    count += 1;
                    seen.push((net, *value));
                    value.contains("/48")
                });
                assert!(count <= limit);
                if after.is_none() {
                    break;
                }
            }
            let all = trie.iter().into_iter().map(|(net, value)| (net, *value));
            assert_eq!(seen, all.collect::<Vec<_>>());
            let kept = trie
                .iter()
                .into_iter()
                .filter(|(_, value)| value.contains("/48"));
            assert_eq!(rest.iter(), kept.collect::<Vec<_>>());
            assert_eq!(rest.len(), 4);
        }
        // The last one of a page may be gone by the time of the next.
        let after = NetAddr::from_str("2001:db8:1::/48").unwrap();
        let page = trie.page(NetAddr::from_str("::/0").unwrap(), Some(after), 1);
        assert_eq!(page[0].1, &"2001:db8:8000::/33");
    }

    /// In the order of the trie
    fn net_key(net: NetAddr) -> (IpAddr, u8) {
        let net = IpNet::from(net);
        (net.network(), net.prefix_len())
    }

    /// Against a map, with prefixes that are close to each other so that nodes come and go
    #[test]
    fn behaves_like_a_sorted_map() {
        let mut random = 1u64;
        let mut next = |n: u64| {
            random = random
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (random >> 33) % n
        };
        for is_v4 in [true, false] {
            let mut trie = PrefixTrie::new();
            let mut map = BTreeMap::new();
            let everything = if is_v4 { "0.0.0.0/0" } else { "::/0" };
            for round in 0..20_000 {
                let len = next(9) as u8;
                let bits = (next(256) as u8) & 0xff_u16.unbounded_shl(8 - u32::from(len)) as u8;
                let net = if is_v4 {
                    format!("10.0.0.{bits}/{}", 24 + len)
                } else {
                    format!("2001:db8::{bits:x}/{}", 120 + len)
                };
                let net = NetAddr::from_str(&net).unwrap();
                if next(2) == 0 {
                    assert_eq!(
                        trie.insert(net, round),
                        map.insert(net_key(net), (net, round)).map(|e| e.1)
                    );
                } else {
                    assert_eq!(trie.remove(&net), map.remove(&net_key(net)).map(|e| e.1));
                }
                assert_eq!(trie.get(&net), map.get(&net_key(net)).map(|e| &e.1));
                assert_eq!(
                    trie.get_mut(&net).copied(),
                    map.get(&net_key(net)).map(|e| e.1)
                );
                assert_eq!(trie.len(), map.len());
                if round % 16 != 0 {
                    continue;
                }
                let expected: Vec<_> = map.values().map(|(net, value)| (*net, value)).collect();
                assert_eq!(trie.iter(), expected);
                let inside = expected.iter().filter(|(other, _)| net.contains_net(other));
                assert_eq!(
                    trie.iter_in_prefix(net),
                    inside.copied().collect::<Vec<_>>()
                );
                let later = map.range((Bound::Excluded(net_key(net)), Bound::Unbounded));
                let later: Vec<_> = later
                    .map(|(_, (net, value))| (*net, value))
                    .take(5)
                    .collect();
                assert_eq!(trie.page(everything.parse().unwrap(), Some(net), 5), later);
                let mut rest = trie.clone();
                let mut seen = Vec::new();
                rest.retain_page(Some(net), 5, |net, value| {
                    seen.push((net, *value));
                    *value % 3 == 0
                });
                assert_eq!(
                    seen,
                    later
                        .iter()
                        .map(|(net, value)| (*net, **value))
                        .collect::<Vec<_>>()
                );
                let is_gone = |entry: &&(NetAddr, &i32)| later.contains(entry) && *entry.1 % 3 != 0;
                let kept: Vec<_> = expected
                    .iter()
                    .filter(|entry| !is_gone(entry))
                    .copied()
                    .collect();
                assert_eq!((rest.iter(), rest.len()), (kept.clone(), kept.len()));
                // Without useless nodes, everything can still be found and removed.
                for (net, value) in &kept {
                    assert_eq!(rest.remove(net), Some(**value));
                }
                assert_eq!((rest.ipv4.nodes.len(), rest.ipv6.nodes.len()), (0, 0));
                let ip = IpNet::from(net).addr();
                let longest = expected
                    .iter()
                    .rfind(|(other, _)| other.contains_net(&IpNet::from(ip).into()));
                assert_eq!(trie.longest_prefix_match(ip), longest.copied());
            }
        }
    }

    #[test]
    fn memory_is_given_back() {
        let net = |i: u32| NetAddr::V4(Ipv4Net::new((i << 8).into(), 24).unwrap());
        let mut trie = PrefixTrie::new();
        (0..10_000).for_each(|i| assert_eq!(trie.insert(net(i), i), None));
        assert!(trie.ipv4.nodes.size() < 20_000);
        (0..9_900).for_each(|i| assert_eq!(trie.remove(&net(i)), Some(i)));
        assert!(trie.ipv4.nodes.size() <= 2_500);
        assert!((9_900..10_000).all(|i| trie.get(&net(i)) == Some(&i)));
        assert_eq!(trie.retain_page(None, 1_000, |_, _| false), None);
        assert_eq!((trie.len(), trie.ipv4.nodes.size()), (0, 0));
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
