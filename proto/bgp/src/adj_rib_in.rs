//! Routes that a neighbor has sent or gets, counted by address family.

use std::collections::HashMap;
use std::hash::Hash;
use std::ops::Deref;

use iris_types::{AddrFamily, NetAddr};

/// A prefix and its path ID (RFC 7911)
pub(crate) type PathKey = (NetAddr, u32);

/// `I` tells the paths for the same prefix from each other.
pub(crate) struct AdjRib<I, T> {
    paths: HashMap<(NetAddr, I), T>,
    ipv4: usize,
}

pub(crate) type AdjRibIn<T> = AdjRib<u32, T>;

impl<I, T> Default for AdjRib<I, T> {
    fn default() -> Self {
        Self {
            paths: HashMap::new(),
            ipv4: 0,
        }
    }
}

/// Reading is as with any map. What changes the number of paths goes through the methods below.
impl<I, T> Deref for AdjRib<I, T> {
    type Target = HashMap<(NetAddr, I), T>;

    fn deref(&self) -> &Self::Target {
        &self.paths
    }
}

impl<I: Clone + Eq + Hash, T> AdjRib<I, T> {
    pub fn count(&self, family: AddrFamily) -> usize {
        match family {
            AddrFamily::Ipv4 => self.ipv4,
            AddrFamily::Ipv6 => self.paths.len() - self.ipv4,
        }
    }

    pub fn insert(&mut self, key: (NetAddr, I), path: T) {
        let family = key.0.family();
        if self.paths.insert(key, path).is_none() && family == AddrFamily::Ipv4 {
            self.ipv4 += 1;
        }
    }

    pub fn remove(&mut self, key: &(NetAddr, I)) -> Option<T> {
        let found = self.paths.remove(key);
        if found.is_some() && key.0.family() == AddrFamily::Ipv4 {
            self.ipv4 -= 1;
        }
        found
    }

    /// Removes the paths for which `gone` holds, and tells which they were.
    pub fn extract(&mut self, mut gone: impl FnMut(&(NetAddr, I), &T) -> bool) -> Vec<(NetAddr, I)> {
        let paths = self.paths.extract_if(|key, path| gone(key, path));
        let keys: Vec<(NetAddr, I)> = paths.map(|(key, _)| key).collect();
        let is_ipv4 = |(prefix, _): &&(NetAddr, I)| prefix.family() == AddrFamily::Ipv4;
        self.ipv4 -= keys.iter().filter(is_ipv4).count();
        keys
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&(NetAddr, I), &mut T)> {
        self.paths.iter_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_by_family() {
        let key = |prefix: &str, id| (prefix.parse::<NetAddr>().unwrap(), id);
        let mut rib = AdjRibIn::default();
        for (prefix, id) in [
            ("10.0.0.0/8", 1),
            ("10.0.0.0/8", 2),
            ("10.0.0.0/8", 2),
            ("2001:db8::/32", 0),
        ] {
            rib.insert(key(prefix, id), id);
        }
        let counts = |rib: &AdjRibIn<u32>| {
            let count = |family| rib.count(family);
            (count(AddrFamily::Ipv4), count(AddrFamily::Ipv6))
        };
        assert_eq!(counts(&rib), (2, 1));
        assert_eq!(rib.remove(&key("10.0.0.0/8", 1)), Some(1));
        assert_eq!(rib.remove(&key("10.0.0.0/8", 1)), None);
        assert_eq!(counts(&rib), (1, 1));
        assert_eq!(rib.extract(|_, id| *id == 0), [key("2001:db8::/32", 0)]);
        assert_eq!(counts(&rib), (1, 0));
    }
}
