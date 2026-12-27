//! Hash maps by prefix.

use std::hash::Hash;

use ipnet::Ipv4Net;

use crate::{AddrFamily, FastMap, NetAddr, shrink_sparse};

/// A map whose keys are a prefix and something that tells apart several entries for the same prefix.
/// Entries for IPv4 take less memory than with a [`FastMap`], where they need as much as IPv6.
#[derive(Debug, Clone)]
pub struct PrefixMap<T, I = ()> {
    ipv4: FastMap<(Ipv4Net, I), T>,
    ipv6: FastMap<(NetAddr, I), T>,
}

impl<T, I> Default for PrefixMap<T, I> {
    fn default() -> Self {
        Self {
            ipv4: FastMap::default(),
            ipv6: FastMap::default(),
        }
    }
}

impl<T, I: Copy + Eq + Hash> PrefixMap<T, I> {
    pub fn len(&self) -> usize {
        self.ipv4.len() + self.ipv6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn count(&self, family: AddrFamily) -> usize {
        match family {
            AddrFamily::Ipv4 => self.ipv4.len(),
            AddrFamily::Ipv6 => self.ipv6.len(),
        }
    }

    pub fn get(&self, key: &(NetAddr, I)) -> Option<&T> {
        match key.0 {
            NetAddr::V4(net) => self.ipv4.get(&(net, key.1)),
            _ => self.ipv6.get(key),
        }
    }

    pub fn get_mut(&mut self, key: &(NetAddr, I)) -> Option<&mut T> {
        match key.0 {
            NetAddr::V4(net) => self.ipv4.get_mut(&(net, key.1)),
            _ => self.ipv6.get_mut(key),
        }
    }

    pub fn entry_or_default(&mut self, key: (NetAddr, I)) -> &mut T
    where
        T: Default,
    {
        match key.0 {
            NetAddr::V4(net) => self.ipv4.entry((net, key.1)).or_default(),
            _ => self.ipv6.entry(key).or_default(),
        }
    }

    pub fn contains_key(&self, key: &(NetAddr, I)) -> bool {
        self.get(key).is_some()
    }

    /// Returns the value that was there before.
    pub fn insert(&mut self, key: (NetAddr, I), value: T) -> Option<T> {
        match key.0 {
            NetAddr::V4(net) => self.ipv4.insert((net, key.1), value),
            _ => self.ipv6.insert(key, value),
        }
    }

    pub fn remove(&mut self, key: &(NetAddr, I)) -> Option<T> {
        match key.0 {
            NetAddr::V4(net) => {
                let removed = self.ipv4.remove(&(net, key.1));
                shrink_sparse(&mut self.ipv4);
                removed
            }
            _ => {
                let removed = self.ipv6.remove(key);
                shrink_sparse(&mut self.ipv6);
                removed
            }
        }
    }

    /// Removes the entries for which `gone` holds, and tells which they were.
    pub fn extract(&mut self, mut gone: impl FnMut((NetAddr, I), &T) -> bool) -> Vec<(NetAddr, I)> {
        let ipv4 = self
            .ipv4
            .extract_if(|key, value| gone((NetAddr::V4(key.0), key.1), value));
        let mut keys: Vec<_> = ipv4.map(|((net, id), _)| (NetAddr::V4(net), id)).collect();
        let ipv6 = self.ipv6.extract_if(|key, value| gone(*key, value));
        keys.extend(ipv6.map(|(key, _)| key));
        shrink_sparse(&mut self.ipv4);
        shrink_sparse(&mut self.ipv6);
        keys
    }

    pub fn keys(&self) -> impl Iterator<Item = (NetAddr, I)> {
        self.iter().map(|(key, _)| key)
    }

    pub fn iter(&self) -> impl Iterator<Item = ((NetAddr, I), &T)> {
        let ipv4 = self
            .ipv4
            .iter()
            .map(|((net, id), value)| ((NetAddr::V4(*net), *id), value));
        ipv4.chain(self.ipv6.iter().map(|(key, value)| (*key, value)))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = ((NetAddr, I), &mut T)> {
        let ipv4 = self.ipv4.iter_mut();
        let ipv4 = ipv4.map(|((net, id), value)| ((NetAddr::V4(*net), *id), value));
        ipv4.chain(self.ipv6.iter_mut().map(|(key, value)| (*key, value)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_by_family() {
        let key = |prefix: &str, id| (prefix.parse::<NetAddr>().unwrap(), id);
        let mut map = PrefixMap::default();
        for (prefix, id) in [
            ("10.0.0.0/8", 1),
            ("10.0.0.0/8", 2),
            ("10.0.0.0/8", 2),
            ("2001:db8::/32", 0),
        ] {
            map.insert(key(prefix, id), id);
        }
        let counts = |map: &PrefixMap<u32, u32>| {
            let count = |family| map.count(family);
            (count(AddrFamily::Ipv4), count(AddrFamily::Ipv6))
        };
        assert_eq!(counts(&map), (2, 1));
        assert_eq!(map.keys().count(), 3);
        assert_eq!(map.remove(&key("10.0.0.0/8", 1)), Some(1));
        assert_eq!(map.remove(&key("10.0.0.0/8", 1)), None);
        assert_eq!(counts(&map), (1, 1));
        assert_eq!(map.extract(|_, id| *id == 0), [key("2001:db8::/32", 0)]);
        assert_eq!(counts(&map), (1, 0));
    }
}
