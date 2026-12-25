//! At which level of the fabric a node is (RFC 9692 6.7)
//!
//! Only those at the top have to be told. Everybody else is one level below the highest neighbor.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::packet::{LEAF, Place, TOP_OF_FABRIC};

/// How long to keep a level that nobody offers any more
const HOLD: Duration = Duration::from_secs(1);

/// What the configuration says about the level
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Role {
    /// Finds out itself.
    #[default]
    Auto,
    Leaf,
    /// A leaf that also uses links to other leaves
    LeafToLeaf,
    Top,
    Level(u8),
}

impl Role {
    pub fn place(self) -> Option<Place> {
        match self {
            Self::Leaf => Some(Place::Leaf),
            Self::LeafToLeaf => Some(Place::LeafToLeaf),
            Self::Top => Some(Place::Top),
            Self::Auto | Self::Level(_) => None,
        }
    }
}

struct Offer {
    system: u64,
    level: u8,
    until: Instant,
}

pub struct Ztp {
    role: Role,
    /// By link
    offers: BTreeMap<u32, Offer>,
    /// The highest one
    best: Option<u8>,
    /// Who makes that
    makers: BTreeSet<u64>,
    hold: Option<Instant>,
    level: Option<u8>,
}

impl Ztp {
    pub fn new(role: Role) -> Self {
        let mut ztp = Self {
            role,
            offers: BTreeMap::new(),
            best: None,
            makers: BTreeSet::new(),
            hold: None,
            level: None,
        };
        ztp.level = ztp.wanted();
        ztp
    }

    pub fn level(&self) -> Option<u8> {
        self.level
    }

    pub fn offer(&mut self, link: u32, system: u64, level: u8, until: Instant) {
        if level == LEAF {
            self.withdraw(link);
        } else {
            let offer = Offer {
                system,
                level,
                until,
            };
            self.offers.insert(link, offer);
        }
    }

    pub fn withdraw(&mut self, link: u32) {
        self.offers.remove(&link);
    }

    /// Whether our level comes from the node at the other end
    pub fn depends_on(&self, link: u32) -> bool {
        let offer = self.offers.get(&link);
        self.role == Role::Auto && offer.is_some_and(|o| self.makers.contains(&o.system))
    }

    fn wanted(&self) -> Option<u8> {
        match self.role {
            Role::Auto => self.best.map(|level| level.saturating_sub(1)),
            Role::Leaf | Role::LeafToLeaf => Some(LEAF),
            Role::Top => Some(TOP_OF_FABRIC),
            Role::Level(level) => Some(level),
        }
    }

    fn compare(&mut self) -> Option<u8> {
        let best = self.offers.values().map(|o| o.level).max();
        let makers = self.offers.values().filter(|o| Some(o.level) == best);
        self.makers = makers.map(|o| o.system).collect();
        best
    }

    /// Returns whether the level is another one now.
    pub fn compute(&mut self, now: Instant, has_nodes_below: bool) -> bool {
        self.offers.retain(|_, offer| offer.until > now);
        if self.hold.is_some_and(|until| until > now) {
            return false;
        }
        let is_lost = self.role == Role::Auto && self.compare() < self.best;
        if self.hold.is_none() && is_lost && has_nodes_below {
            // What those below offer may come from us, so let them notice first.
            self.hold = Some(now + HOLD);
            return false;
        }
        if self.hold.take().is_some() || is_lost {
            // All of them have to say again what they have.
            self.offers.clear();
        }
        self.best = self.compare();
        let level = self.wanted();
        std::mem::replace(&mut self.level, level) != level
    }
}
