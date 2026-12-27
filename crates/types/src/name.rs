//! Names of protocols, which every route carries.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::Numbered;

static NAMES: Numbered<&'static str> = Numbered::new();

/// The name of a protocol. Copying and comparing it costs next to nothing, but making one from a
/// string takes a lock: keep it instead of making it anew for every route.
///
/// Equal names share one string, which stays in memory until the program ends. There are only as
/// many as protocols that ever had routes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProtoName(
    // A number instead of a pointer and a length, as every route has this
    u32,
);

impl ProtoName {
    pub fn new(name: &str) -> Self {
        Self(NAMES.number_of(name, || Box::leak(name.into())))
    }

    pub fn as_str(self) -> &'static str {
        NAMES.get(self.0)
    }
}

impl Deref for ProtoName {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for ProtoName {
    fn from(name: &str) -> Self {
        Self::new(name)
    }
}

impl From<String> for ProtoName {
    fn from(name: String) -> Self {
        Self::new(&name)
    }
}

impl From<&String> for ProtoName {
    fn from(name: &String) -> Self {
        Self::new(name)
    }
}

// Equal names are the same string, so the address says it all.
impl Hash for ProtoName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u32(self.0);
    }
}

impl PartialEq<str> for ProtoName {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for ProtoName {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for ProtoName {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other
    }
}

impl Ord for ProtoName {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for ProtoName {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for ProtoName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl fmt::Debug for ProtoName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl Serialize for ProtoName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ProtoName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_names_are_the_same() {
        let (a, b) = (ProtoName::new("bgp1"), ProtoName::from("bgp1".to_string()));
        assert!(a == b && std::ptr::eq(a.as_str(), b.as_str()));
        assert!(a != ProtoName::new("bgp2") && a < ProtoName::new("bgp2"));
        assert!(ProtoName::new("") == ProtoName::new(""));
        assert_eq!(a, "bgp1");
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(json, "\"bgp1\"");
        assert_eq!(serde_json::from_str::<ProtoName>(&json).unwrap(), a);
    }
}
