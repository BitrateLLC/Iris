//! The attributes of a route that only some protocols know.

use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{ExtAttrKey, ExtAttrValue};

/// A map in the order of the keys. There are many routes, and many of them only differ in a few of
/// these attributes: from what they were before a filter, or from others of the same neighbor. So
/// what is the same can be in one place for all of them.
#[derive(Clone, Default)]
pub struct ExtAttrs {
    /// Which attributes are in `own`, with a bit for each
    own_keys: u64,
    own: Vec<ExtAttrValue>,
    /// These only count where there is none in `own`.
    base: Option<Arc<ExtAttrs>>,
}

/// All keys in their order
const KEYS: &[ExtAttrKey] = {
    use ExtAttrKey::*;
    &[
        BgpLocalPref,
        BgpMed,
        BgpAsPath,
        BgpOrigin,
        BgpNextHop,
        BgpNextHopExplicit,
        BgpMedExplicit,
        BgpMedExternal,
        BgpHasNoExport,
        BgpCommunity,
        BgpExtCommunity,
        BgpIpv6ExtCommunity,
        BgpLargeCommunity,
        BgpOriginatorId,
        BgpClusterList,
        BgpAtomicAggregate,
        BgpAggregator,
        BgpPeerRouterId,
        BgpPeerAs,
        BgpOwnRole,
        BgpIsEbgp,
        BgpFromConfed,
        BgpFromRrClient,
        BgpPreferOlder,
        BgpAigp,
        BgpOtc,
        BgpLabel,
        BgpPrefixSid,
        BgpsecPath,
        BgpsecValid,
        BgpUnknownTransitive,
        OspfRouteType,
        OspfMetric1,
        OspfMetric2,
        OspfTag,
        RipMetric,
        RipTag,
        IsisMetric,
        IsisLevel,
        IsisTag,
        RiftMetric,
        RiftTag,
        KernelMetric,
        PipeTrace,
    ]
};

const _: () = {
    let mut i = 0;
    while i < KEYS.len() {
        assert!(KEYS[i] as usize == i);
        i += 1;
    }
    assert!(i == ExtAttrKey::PipeTrace as usize + 1 && i <= u64::BITS as usize);
};

const fn bit_of(key: ExtAttrKey) -> u64 {
    1 << key as u32
}

/// What is mostly the same for all routes of a neighbor
const COMMON: u64 = {
    use ExtAttrKey::*;
    bit_of(BgpLocalPref)
        | bit_of(BgpOrigin)
        | bit_of(BgpNextHop)
        | bit_of(BgpNextHopExplicit)
        | bit_of(BgpMedExplicit)
        | bit_of(BgpMedExternal)
        | bit_of(BgpHasNoExport)
        | bit_of(BgpAtomicAggregate)
        | bit_of(BgpPeerRouterId)
        | bit_of(BgpPeerAs)
        | bit_of(BgpOwnRole)
        | bit_of(BgpIsEbgp)
        | bit_of(BgpFromConfed)
        | bit_of(BgpFromRrClient)
        | bit_of(BgpPreferOlder)
        | bit_of(BgpsecValid)
};

/// Where the attribute with this bit is among those with `keys`
fn place_of(keys: u64, bit: u64) -> usize {
    (keys & (bit - 1)).count_ones() as usize
}

impl ExtAttrs {
    pub fn new() -> Self {
        Self::default()
    }

    fn keys(&self) -> u64 {
        self.own_keys | self.base_keys()
    }

    fn base_keys(&self) -> u64 {
        self.base.as_ref().map_or(0, |base| base.keys())
    }

    fn at(&self, bit: u64) -> Option<&ExtAttrValue> {
        let mut attrs = self;
        while attrs.own_keys & bit == 0 {
            attrs = attrs.base.as_ref()?;
        }
        attrs.own.get(place_of(attrs.own_keys, bit))
    }

    pub fn get(&self, key: &ExtAttrKey) -> Option<&ExtAttrValue> {
        self.at(bit_of(*key))
    }

    pub fn get_mut(&mut self, key: &ExtAttrKey) -> Option<&mut ExtAttrValue> {
        let bit = bit_of(*key);
        if self.own_keys & bit == 0 {
            let value = self.at(bit)?.clone();
            self.insert(*key, value);
        }
        self.own.get_mut(place_of(self.own_keys, bit))
    }

    pub fn contains_key(&self, key: &ExtAttrKey) -> bool {
        self.keys() & bit_of(*key) != 0
    }

    pub fn insert(&mut self, key: ExtAttrKey, value: ExtAttrValue) {
        let bit = bit_of(key);
        let place = place_of(self.own_keys, bit);
        if self.own_keys & bit != 0 {
            self.own[place] = value;
        } else {
            self.own.insert(place, value);
            self.own_keys |= bit;
        }
    }

    pub fn get_or_insert_with(
        &mut self,
        key: ExtAttrKey,
        value: impl FnOnce() -> ExtAttrValue,
    ) -> &mut ExtAttrValue {
        let bit = bit_of(key);
        if self.own_keys & bit == 0 {
            let value = self.at(bit).cloned().unwrap_or_else(value);
            self.insert(key, value);
        }
        &mut self.own[place_of(self.own_keys, bit)]
    }

    pub fn remove(&mut self, key: &ExtAttrKey) -> Option<ExtAttrValue> {
        let bit = bit_of(*key);
        if self.base_keys() & bit != 0 {
            self.unshare();
        }
        if self.own_keys & bit == 0 {
            return None;
        }
        let removed = self.own.remove(place_of(self.own_keys, bit));
        self.own_keys &= !bit;
        Some(removed)
    }

    pub fn len(&self) -> usize {
        self.keys().count_ones() as usize
    }

    pub fn is_empty(&self) -> bool {
        self.keys() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ExtAttrKey, &ExtAttrValue)> {
        let mut rest = self.keys();
        std::iter::from_fn(move || {
            let key = KEYS.get(rest.trailing_zeros() as usize)?;
            let bit = bit_of(*key);
            rest &= !bit;
            Some((key, self.at(bit)?))
        })
    }

    /// Takes a copy of everything that is shared.
    fn unshare(&mut self) {
        if self.base.is_some() {
            let own = self.iter().map(|(_, value)| value.clone()).collect();
            *self = Self {
                own_keys: self.keys(),
                own,
                base: None,
            };
        }
    }

    /// Prepares for being stored: takes no more memory than necessary, and copies will share it.
    pub fn compact(&mut self) {
        self.compact_with(|common| Arc::new(common.to_attrs()));
    }

    /// Does the same. Where many are to be stored, `share` can return a copy that is already there of
    /// those attributes that are mostly the same for all routes of a neighbor.
    pub fn compact_with(&mut self, share: impl FnOnce(&CommonAttrs<'_>) -> Arc<Self>) {
        // Hardly anything of what is shared would be of use.
        if self.own.len() > (self.base_keys() & !self.own_keys).count_ones() as usize {
            self.unshare();
        }
        if self.base.is_none() && self.own_keys & COMMON != 0 {
            self.base = Some(share(&CommonAttrs(self)));
            let mut rest = self.own_keys;
            self.own.retain(|_| {
                let bit = rest.isolate_lowest_one();
                rest &= !bit;
                COMMON & bit == 0
            });
            self.own_keys &= !COMMON;
            self.own.shrink_to_fit();
            if !self.own.is_empty() {
                let base = Some(Arc::new(std::mem::take(self)));
                self.base = base;
            }
        } else if self.base.is_none() && !self.own.is_empty() {
            self.own.shrink_to_fit();
            let base = Some(Arc::new(std::mem::take(self)));
            self.base = base;
        } else {
            self.own.shrink_to_fit();
        }
    }
}

/// Those attributes of a route that are mostly the same for all routes of a neighbor
pub struct CommonAttrs<'a>(&'a ExtAttrs);

impl CommonAttrs<'_> {
    fn keys(&self) -> u64 {
        self.0.own_keys & COMMON
    }

    fn values(&self) -> impl Iterator<Item = &ExtAttrValue> {
        let mut rest = self.keys();
        std::iter::from_fn(move || {
            let bit = rest.isolate_lowest_one();
            rest &= !bit;
            (bit != 0).then(|| &self.0.own[place_of(self.0.own_keys, bit)])
        })
    }

    pub fn to_attrs(&self) -> ExtAttrs {
        let mut own = Vec::with_capacity(self.keys().count_ones() as usize);
        own.extend(self.values().cloned());
        ExtAttrs {
            own_keys: self.keys(),
            own,
            base: None,
        }
    }

    /// Whether these are all attributes of `other`, which [`CommonAttrs::to_attrs`] returned.
    pub fn is(&self, other: &ExtAttrs) -> bool {
        self.keys() == other.own_keys && self.values().eq(&other.own)
    }
}

impl Hash for CommonAttrs<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.keys().hash(state);
        self.values().for_each(|value| value.hash(state));
    }
}

impl PartialEq for ExtAttrs {
    fn eq(&self, other: &Self) -> bool {
        if self.keys() != other.keys() {
            return false;
        }
        let is_shared = match (&self.base, &other.base) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if is_shared && self.own_keys == other.own_keys {
            self.own == other.own
        } else {
            self.iter().eq(other.iter())
        }
    }
}

impl Eq for ExtAttrs {}

impl Hash for ExtAttrs {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.keys().hash(state);
        self.iter().for_each(|(_, value)| value.hash(state));
    }
}

impl fmt::Debug for ExtAttrs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl Extend<(ExtAttrKey, ExtAttrValue)> for ExtAttrs {
    fn extend<I: IntoIterator<Item = (ExtAttrKey, ExtAttrValue)>>(&mut self, attributes: I) {
        for (key, value) in attributes {
            self.insert(key, value);
        }
    }
}

impl FromIterator<(ExtAttrKey, ExtAttrValue)> for ExtAttrs {
    fn from_iter<I: IntoIterator<Item = (ExtAttrKey, ExtAttrValue)>>(attributes: I) -> Self {
        let mut all = Self::new();
        all.extend(attributes);
        all
    }
}

impl Serialize for ExtAttrs {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.iter())
    }
}

impl<'de> Deserialize<'de> for ExtAttrs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map = BTreeMap::<ExtAttrKey, ExtAttrValue>::deserialize(deserializer)?;
        Ok(map.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn works_like_a_map() {
        use ExtAttrKey::{BgpLocalPref, BgpMed, BgpOrigin};
        let number = ExtAttrValue::U32;
        let mut attrs = ExtAttrs::new();
        attrs.insert(BgpOrigin, number(0));
        attrs.insert(BgpLocalPref, number(100));
        attrs.insert(BgpLocalPref, number(200));
        assert_eq!(attrs.get(&BgpLocalPref), Some(&number(200)));
        assert!(!attrs.contains_key(&BgpMed));
        *attrs.get_or_insert_with(BgpMed, || number(5)) = number(6);
        let keys: Vec<_> = attrs.iter().map(|(key, _)| *key).collect();
        assert_eq!(keys, [BgpLocalPref, BgpMed, BgpOrigin]);

        let json = serde_json::to_string(&attrs).unwrap();
        assert_eq!(
            json,
            r#"{"BgpLocalPref":{"U32":200},"BgpMed":{"U32":6},"BgpOrigin":{"U32":0}}"#
        );
        assert_eq!(serde_json::from_str::<ExtAttrs>(&json).unwrap(), attrs);
        assert_eq!(attrs.remove(&BgpMed), Some(number(6)));
        assert_eq!(attrs.remove(&BgpMed), None);
        assert_eq!(attrs.len(), 2);
    }

    /// Whatever is shared makes no difference.
    #[test]
    fn copies_share_most() {
        use std::hash::BuildHasher;
        let hasher = std::hash::RandomState::new();
        let mut map = BTreeMap::new();
        let mut attrs = ExtAttrs::new();
        let mut number = 1u32;
        for round in 0..20_000 {
            // Some numbers that look random
            number = number.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let key = KEYS[(number >> 8) as usize % 12];
            let value = ExtAttrValue::U32(number >> 30);
            match (number >> 20) % 8 {
                0..3 => {
                    attrs.insert(key, value.clone());
                    map.insert(key, value);
                }
                3 => assert_eq!(attrs.remove(&key), map.remove(&key)),
                4 => match (attrs.get_mut(&key), map.get_mut(&key)) {
                    (Some(a), Some(b)) => (*a, *b) = (value.clone(), value),
                    (a, b) => assert_eq!(a, b),
                },
                5 => {
                    let a = attrs.get_or_insert_with(key, || value.clone());
                    assert_eq!(a, map.entry(key).or_insert(value));
                }
                6 => attrs.compact(),
                _ => attrs = attrs.clone(),
            }
            assert!(attrs.iter().eq(map.iter()), "{round}");
            assert_eq!(attrs.len(), map.len());
            assert!(KEYS.iter().all(|key| attrs.get(key) == map.get(key)));
            let plain: ExtAttrs = map.clone().into_iter().collect();
            assert_eq!(attrs, plain);
            assert_eq!(hasher.hash_one(&attrs), hasher.hash_one(&plain));
        }

        attrs = KEYS[..8]
            .iter()
            .map(|key| (*key, ExtAttrValue::U32(0)))
            .collect();
        attrs.compact();
        let mut changed = attrs.clone();
        changed.insert(KEYS[3], ExtAttrValue::U32(1));
        changed.compact();
        assert_ne!(changed, attrs);
        assert_eq!(changed.own.len(), 1);
        assert!(Arc::ptr_eq(
            changed.base.as_ref().unwrap(),
            attrs.base.as_ref().unwrap()
        ));

        // Another route with the same common attributes
        attrs.unshare();
        let mut other = attrs.clone();
        let mut known = Arc::default();
        attrs.compact_with(|common| {
            known = Arc::new(common.to_attrs());
            Arc::clone(&known)
        });
        assert_eq!(known.keys(), 0xff & COMMON);
        other.compact_with(|common| {
            assert!(common.is(&known) && !common.is(&ExtAttrs::new()));
            Arc::clone(&known)
        });
        assert_eq!(attrs, other);
        assert_eq!(Arc::strong_count(&known), 3);
    }
}
