//! The link state database.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::lsa::Kind;
use crate::packet::{DO_NOT_AGE, Lsa, LsaHeader, LsaKey, MAX_AGE, Version};

/// Where an LSA belongs, and is flooded in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scope {
    /// The index of the interface
    Link(u32),
    Area(Ipv4Addr),
    As,
}

pub type DbKey = (Scope, LsaKey);

#[derive(Debug)]
pub struct Entry {
    pub lsa: Lsa,
    /// When it had the age that is in its header.
    pub since: Instant,
    /// When this instance got here or was made.
    pub arrived: Instant,
    /// Made since this instance of Iris started, not learned from a neighbor.
    pub own: bool,
    /// Sent to neighbors that did not ask for it, or received like that.
    pub flooded: bool,
    /// Made soon after the instance before it.
    pub hurried: bool,
}

impl Entry {
    /// The header with the age that the LSA has now.
    pub fn header(&self, now: Instant) -> LsaHeader {
        let mut header = self.lsa.header;
        if header.age & DO_NOT_AGE == 0 {
            let passed = now.duration_since(self.since).as_secs();
            header.age = (u64::from(header.age) + passed).min(MAX_AGE.into()) as u16;
        }
        header
    }

    /// The LSA to send, which gets a second older on the way.
    pub fn aged(&self, now: Instant) -> Lsa {
        let mut lsa = self.lsa.clone();
        lsa.header = self.header(now);
        if !lsa.header.is_max_age() {
            lsa.header.age += 1;
        }
        lsa
    }

    /// Stops the clock at the end, so that others remove the LSA too.
    pub fn expire(&mut self, now: Instant) {
        self.lsa.header.age = MAX_AGE;
        self.since = now;
    }

    pub fn arrived_within(&self, time: Duration, now: Instant) -> bool {
        now.duration_since(self.arrived) < time
    }
}

#[derive(Debug)]
pub struct Db {
    pub version: Version,
    pub map: BTreeMap<DbKey, Entry>,
}

impl Db {
    pub fn new(version: Version) -> Self {
        Self {
            version,
            map: BTreeMap::new(),
        }
    }

    /// All LSAs of a kind that are not being removed.
    pub fn of_kind(&self, scope: Scope, kind: Kind) -> impl Iterator<Item = &Lsa> {
        self.range(scope, kind, Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST)
    }

    /// The same, with one ID.
    pub fn with_id(&self, scope: Scope, kind: Kind, id: Ipv4Addr) -> impl Iterator<Item = &Lsa> {
        self.range(scope, kind, id, id)
    }

    fn range(
        &self,
        scope: Scope,
        kind: Kind,
        first: Ipv4Addr,
        last: Ipv4Addr,
    ) -> impl Iterator<Item = &Lsa> {
        let kind = kind.number(self.version);
        let key = |id, router| (scope, LsaKey { kind, id, router });
        let range = key(first, Ipv4Addr::UNSPECIFIED)..=key(last, Ipv4Addr::BROADCAST);
        let lsas = self.map.range(range).map(|(_, entry)| &entry.lsa);
        lsas.filter(|lsa| !lsa.header.is_max_age())
    }
}
