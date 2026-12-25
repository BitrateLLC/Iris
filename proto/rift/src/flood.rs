//! What is known about the fabric, and who has to know it (RFC 9692 6.3)

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::packet::{Direction, Element, LEAF, TieHeader, TieId, kind};

/// Copies of the same version whose lifetimes differ by less are the same.
const LIFETIME_DIFFERENCE: u32 = 400;
/// After what time something without an answer is sent again
const RESEND: Duration = Duration::from_secs(1);

/// Where a neighbor is
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    North,
    South,
    /// At the same level
    Beside,
}

impl Side {
    pub fn of(own: u8, other: u8) -> Self {
        match other.cmp(&own) {
            Ordering::Greater => Self::North,
            Ordering::Less => Self::South,
            Ordering::Equal => Self::Beside,
        }
    }
}

pub struct Content {
    /// As its origin has written and signed it
    pub raw: Vec<u8>,
    pub element: Element,
}

pub struct Stored {
    pub seq: u64,
    pub until: Instant,
    /// Where its origin is
    pub level: u8,
    /// `None` if only somebody else has this version
    pub content: Option<Content>,
    /// It is up to others to pass it on. These links have asked us for it all the same.
    pub left_to_others: Option<BTreeSet<u32>>,
}

/// Which version is newer
pub fn compare(a: &TieHeader, b: &TieHeader) -> Ordering {
    // The numbers start again after the highest one.
    match (a.seq.wrapping_sub(b.seq) as i64).cmp(&0) {
        Ordering::Equal if a.lifetime.abs_diff(b.lifetime) <= LIFETIME_DIFFERENCE => {
            Ordering::Equal
        }
        Ordering::Equal => a.lifetime.cmp(&b.lifetime),
        other => other,
    }
}

impl Stored {
    pub fn header(&self, id: TieId, now: Instant) -> TieHeader {
        TieHeader {
            id,
            seq: self.seq,
            lifetime: self.until.saturating_duration_since(now).as_secs() as u32,
        }
    }
}

/// What two neighbors tell each other (RFC 9692 6.3.4)
#[derive(Debug, Clone, Copy)]
pub struct Scope {
    pub own: u64,
    pub level: u8,
    pub is_top: bool,
    pub peer: u64,
    pub side: Side,
}

impl Scope {
    /// Whether the neighbor gets it. `level` is that of its origin.
    pub fn floods(&self, id: &TieId, level: u8) -> bool {
        let is_own = id.origin == self.own;
        match (id.direction, self.side) {
            (Direction::North, Side::North) => true,
            (Direction::North, Side::South) => false,
            // Leaves only talk about themselves.
            (Direction::North, Side::Beside) => self.is_top || self.level == LEAF && is_own,
            (Direction::South, Side::South) if id.kind == kind::NODE => level == self.level,
            // Nodes hear about others at their level through those below.
            (Direction::South, Side::North) if id.kind == kind::NODE => level > self.level,
            (Direction::South, Side::Beside) if id.kind == kind::NODE => {
                !self.is_top && (self.level != LEAF || is_own)
            }
            (Direction::South, Side::North) => id.origin == self.peer,
            (Direction::South, Side::South) => is_own,
            (Direction::South, Side::Beside) => is_own && !self.is_top,
        }
    }

    /// Whether the neighbor gets to know that we have it
    pub fn describes(&self, id: &TieId, level: u8) -> bool {
        let is_own = id.origin == self.own;
        match (id.direction, self.side) {
            (Direction::North, Side::South) => !is_own,
            (_, Side::Beside) if !self.is_top => is_own,
            _ => self.floods(id, level),
        }
    }

    /// Whether we want it if the neighbor has it
    pub fn requests(&self, id: &TieId) -> bool {
        let is_from_peer = id.origin == self.peer;
        match (id.direction, self.side) {
            (Direction::South, Side::North) => true,
            (Direction::North, Side::North) => false,
            (Direction::North, Side::South) => true,
            (Direction::South, Side::South) => is_from_peer || id.kind == kind::NODE,
            (Direction::North, Side::Beside) if self.is_top => true,
            (_, Side::Beside) => is_from_peer,
        }
    }
}

/// What a neighbor still has to get
#[derive(Default)]
pub struct Queues {
    pub send: BTreeSet<TieId>,
    /// When to send it again
    pub waiting: BTreeMap<TieId, Instant>,
    pub acknowledge: BTreeMap<TieId, TieHeader>,
    pub request: BTreeMap<TieId, TieHeader>,
    /// How many times it was told what we have, and when that happens again
    pub rounds: u32,
    pub next_round: Option<Instant>,
}

impl Queues {
    pub fn remove(&mut self, id: &TieId) {
        self.send.remove(id);
        self.waiting.remove(id);
        self.acknowledge.remove(id);
        self.request.remove(id);
    }

    pub fn send(&mut self, header: TieHeader) {
        self.waiting.remove(&header.id);
        if let Some(known) = self.acknowledge.get(&header.id) {
            if compare(known, &header).is_ge() {
                return;
            }
            self.acknowledge.remove(&header.id);
        }
        self.send.insert(header.id);
    }

    pub fn acknowledge(&mut self, header: TieHeader) {
        self.remove(&header.id);
        self.acknowledge.insert(header.id, header);
    }

    pub fn request(&mut self, header: TieHeader) {
        self.remove(&header.id);
        self.request.insert(header.id, header);
    }

    pub fn sent(&mut self, id: TieId, now: Instant) {
        self.send.remove(&id);
        self.waiting.insert(id, now + RESEND);
    }

    /// Those without an answer go out again.
    pub fn tick(&mut self, now: Instant) {
        let late = self.waiting.iter().filter(|(_, at)| **at <= now);
        let late: Vec<_> = late.map(|(id, _)| *id).collect();
        for id in late {
            self.waiting.remove(&id);
            self.send.insert(id);
        }
    }
}
