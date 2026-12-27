//! The next hops of a route.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::Nexthop;

/// A list that copies share until one of them changes. Most routes have the same next hops as many
/// others.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Hops(
    // Not a slice, whose length would be in all attributes
    Arc<Vec<Nexthop>>,
);

impl Hops {
    /// Whether there is no copy.
    pub fn is_alone(&self) -> bool {
        Arc::strong_count(&self.0) == 1
    }
}

impl Deref for Hops {
    type Target = [Nexthop];

    fn deref(&self) -> &[Nexthop] {
        &self.0
    }
}

impl DerefMut for Hops {
    fn deref_mut(&mut self) -> &mut [Nexthop] {
        Arc::<Vec<_>>::make_mut(&mut self.0)
    }
}

impl From<Vec<Nexthop>> for Hops {
    fn from(hops: Vec<Nexthop>) -> Self {
        Self(Arc::new(hops))
    }
}

impl From<Nexthop> for Hops {
    fn from(hop: Nexthop) -> Self {
        Self(Arc::new(vec![hop]))
    }
}

impl FromIterator<Nexthop> for Hops {
    fn from_iter<I: IntoIterator<Item = Nexthop>>(hops: I) -> Self {
        Self(Arc::new(hops.into_iter().collect()))
    }
}

impl<'a> IntoIterator for &'a Hops {
    type Item = &'a Nexthop;
    type IntoIter = std::slice::Iter<'a, Nexthop>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &'a mut Hops {
    type Item = &'a mut Nexthop;
    type IntoIter = std::slice::IterMut<'a, Nexthop>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

impl Serialize for Hops {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Hops {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::deserialize(deserializer).map(Self::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_change_on_their_own() {
        let hops = Hops::from(vec![Nexthop::dev("eth0"), Nexthop::dev("eth1")]);
        let mut copy = hops.clone();
        assert!(Arc::ptr_eq(&hops.0, &copy.0));
        copy[1].weight = 7;
        assert_ne!(hops, copy);
        assert_eq!(hops[1], Nexthop::dev("eth1"));
        let json = serde_json::to_string(&copy).unwrap();
        assert_eq!(json, serde_json::to_string(&copy.to_vec()).unwrap());
        assert_eq!(serde_json::from_str::<Hops>(&json).unwrap(), copy);
    }
}
