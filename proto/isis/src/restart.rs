//! Graceful restarts of this router itself (RFC 8706 3).
//!
//! The old process asks the neighbors to wait and leaves its LSPs behind. The new one asks them
//! for all LSPs, including its own ones, and says nothing itself until it has the same routes
//! again, so that nobody else notices.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use tracing::info;

use crate::engine::{Circuit, Engine};
use crate::packet::{Entry, Lsp, LspId, Node, Restart as Signal, System};

/// How long the neighbors are asked to wait, in seconds
const PLANNED: u16 = 120;
/// How often to ask a neighbor that has not answered (T1)
const RETRY: Duration = Duration::from_secs(3);
/// How long to wait for neighbors that were there before (T2)
const NEIGHBORS_WAIT: Duration = Duration::from_secs(60);
/// How long others should avoid this router if the neighbors did not wait
const OVERLOAD: Duration = Duration::from_secs(60);

/// The list of LSPs from a neighbor
#[derive(Debug, Clone, Copy, Default)]
struct Listed {
    has_start: bool,
    has_end: bool,
}

#[derive(Debug)]
pub struct Restart {
    /// When the first neighbor stops waiting (T3)
    expires: Option<Instant>,
    neighbors_until: Instant,
    /// Without any neighbor by then, there is none.
    lonely_until: Instant,
    /// By interface and level
    listed: BTreeMap<(u32, usize), Listed>,
    /// What the neighbors have, but we do not yet
    missing: [BTreeSet<LspId>; 2],
    pub is_synced: bool,
    /// The other protocols have their routes back.
    finish_at: Option<Instant>,
}

impl Restart {
    /// The neighbors on an interface have told us everything that there is.
    fn is_listed(&self, index: u32, level: usize) -> bool {
        let listed = self.listed.get(&(index, level));
        listed.is_some_and(|l| l.has_start && l.has_end)
    }

    pub fn list(&mut self, index: u32, level: usize, (first, last): (LspId, LspId)) {
        let listed = self.listed.entry((index, level)).or_default();
        listed.has_start |= first == LspId::default();
        listed.has_end |= last == LspId::LAST;
    }

    pub fn miss(&mut self, level: usize, entry: &Entry) {
        if entry.lifetime != 0 && entry.sequence != 0 {
            self.missing[level].insert(entry.id);
        }
    }

    pub fn received(&mut self, level: usize, lsp: &Lsp) {
        self.missing[level].remove(&lsp.entry.id);
    }

    /// A neighbor will wait for so long.
    pub fn acknowledged(&mut self, now: Instant, seconds: u16) {
        let at = now + Duration::from_secs(seconds.into());
        self.expires = Some(self.expires.map_or(at, |old| old.min(at)));
    }
}

impl Engine {
    /// Asks the neighbors to act as if nothing happened for a while.
    pub fn announce_restart(&mut self) {
        self.is_leaving = true;
        for (index, level) in self.sides() {
            self.send_hello(index, level, None);
        }
    }

    /// The hellos that this router sends
    fn sides(&self) -> Vec<(u32, usize)> {
        let all = self.circuits.values().filter(|c| !c.is_passive);
        let all = all.flat_map(|c| {
            let levels = (0..2).filter(|level| match c.is_lan {
                true => c.cfg.levels.has(*level),
                false => *level == 0,
            });
            levels.map(|level| (c.index, level))
        });
        all.collect()
    }

    /// Whether all neighbors know that this router is about to restart
    pub fn is_restart_known(&self) -> bool {
        let sides = self.circuits.values().flat_map(|c| &c.sides);
        let mut up = sides.flat_map(|s| s.adjacencies.values().filter(|a| a.is_up));
        up.all(|a| a.knows_plan)
    }

    /// Says that this process takes the place of another one that has announced its restart.
    pub fn begin_restart(&mut self, now: Instant) {
        let holds = self.cfg.interfaces.iter();
        let holds = holds.map(|i| i.hello_interval.saturating_mul(i.multiplier.into()));
        let longest = Duration::from_secs(holds.max().unwrap_or(0).into());
        self.restart = Some(Restart {
            expires: None,
            neighbors_until: now + NEIGHBORS_WAIT,
            lonely_until: now + longest.min(NEIGHBORS_WAIT),
            listed: BTreeMap::new(),
            missing: Default::default(),
            is_synced: false,
            finish_at: None,
        });
    }

    /// Whether the LSPs are not all there yet
    pub(crate) fn is_syncing(&self) -> bool {
        self.restart.as_ref().is_some_and(|r| !r.is_synced)
    }

    /// Whether the routes are complete again
    pub fn has_rejoined(&self) -> bool {
        !self.is_syncing()
            && self
                .levels
                .iter()
                .flatten()
                .all(|l| l.backoff.run_at().is_none())
    }

    /// Ends the restart soon: the rest of this process has its routes back.
    pub fn finish_restart_at(&mut self, at: Instant) {
        if let Some(restart) = &mut self.restart {
            restart.finish_at = Some(at);
        }
    }

    /// What to say about restarts on an interface, and when to repeat it
    pub(crate) fn signal(
        &self,
        circuit: &Circuit,
        level: usize,
        acknowledge: Option<(System, u16)>,
    ) -> (Signal, Option<Duration>) {
        let mut levels = (0..2).filter(|l| circuit.cfg.levels.has(*l));
        let request = self.restart.as_ref().is_some_and(|restart| {
            !restart.is_synced
                && match circuit.is_lan {
                    true => !restart.is_listed(circuit.index, level),
                    false => levels.any(|level| {
                        let is_there = circuit.sides[0].adjacencies.values();
                        let mut is_there = is_there.map(|a| a.levels.has(level));
                        // Without a neighbor, nobody knows which levels it has.
                        is_there.next().unwrap_or(true) && !restart.is_listed(circuit.index, level)
                    }),
                }
        });
        let signal = Signal {
            request,
            acknowledge,
            planned: self.is_leaving,
            ..Signal::default()
        };
        (signal, request.then_some(RETRY))
    }

    /// How long neighbors have to wait for the next hello
    pub(crate) fn hold(&self, circuit: &Circuit) -> u16 {
        let cfg = &circuit.cfg;
        let hold = cfg.hello_interval.saturating_mul(cfg.multiplier.into());
        match self.is_leaving {
            true => hold.max(PLANNED),
            false => hold,
        }
    }

    /// While restarting, this router still has the role on a network that the others think it has.
    pub(crate) fn keep_role(&mut self, index: u32, level: usize) {
        let own = self.system;
        let Some(circuit) = self.circuits.get(&index) else {
            return;
        };
        let named = circuit.up(level).map(|(_, a)| a.network);
        let named = named.filter(|n| n.circuit != 0).last();
        let Some(network) = named else {
            return;
        };
        let mut others = self.circuits.values().filter(|c| c.index != index);
        let is_free = others.all(|c| c.id != network.circuit);
        let circuit = self.circuits.get_mut(&index).expect("checked above");
        if network.system == own {
            if !is_free {
                return;
            }
            circuit.id = network.circuit;
        }
        let side = &mut circuit.sides[level];
        if side.network != Some(network) {
            side.network = Some(network);
            side.next_hello = self.now;
        }
    }

    /// Whether the neighbors are there that our own LSPs from before the restart name. Without
    /// these LSPs, there is nothing to wait for.
    fn has_old_neighbors(&self) -> bool {
        self.levels.iter().enumerate().all(|(number, level)| {
            let Some(level) = level else { return true };
            let lsps = level.db.lsps.values().filter(|s| !s.is_purged());
            let own = lsps.filter(|s| s.lsp.entry.id.node == Node::router(self.system));
            let mut links = own.flat_map(|s| s.lsp.links());
            links.all(|to| {
                self.circuits.values().any(|c| match to.circuit {
                    0 => !c.is_lan && c.up(number).any(|(_, a)| a.system == to.system),
                    _ => c.network(number) == Some(to),
                })
            })
        })
    }

    fn is_complete(&self, restart: &Restart) -> bool {
        let mut up = self.circuits.values().flat_map(|circuit| {
            let levels = (0..2).filter(|level| circuit.up(*level).next().is_some());
            levels.map(|level| (circuit.index, level))
        });
        if self.neighbor_counts().1 == 0 {
            return self.now >= restart.lonely_until;
        }
        up.all(|(index, level)| restart.is_listed(index, level))
            && restart.missing.iter().all(BTreeSet::is_empty)
            && self.has_old_neighbors()
    }

    /// Goes on with the restart, if there is one.
    pub(crate) fn check_restart(&mut self) {
        let Some(restart) = &self.restart else {
            return;
        };
        let now = self.now;
        if !restart.is_synced {
            let is_late = restart.expires.is_some_and(|at| now >= at);
            let is_complete = self.is_complete(restart);
            if !is_complete && !is_late && now < restart.neighbors_until {
                return;
            }
            let reason = match (is_complete, is_late) {
                (true, _) => "all LSPs are back",
                (_, true) => "the neighbors do not wait any longer",
                _ => "it took too long",
            };
            info!(protocol = %self.name, reason, "IS-IS has its routes back after the restart");
            if !is_complete && is_late {
                self.avoid_until = Some(now + OVERLOAD);
            }
            self.restart.as_mut().expect("checked above").is_synced = true;
            for circuit in self.circuits.values_mut() {
                circuit.sides.iter_mut().for_each(|s| s.next_hello = now);
            }
            for level in self.levels.iter_mut().flatten() {
                level.backoff.event(now);
            }
            return;
        }
        if restart.finish_at.is_none_or(|at| now < at) || !self.has_rejoined() {
            return;
        }
        self.restart = None;
        // From now on, this router speaks for itself.
        let own = self.system;
        for level in self.levels.iter_mut().flatten() {
            let ids = level.db.lsps.iter().filter(|(id, _)| id.node.system == own);
            let old = ids.map(|(id, stored)| (*id, stored.lsp.entry.sequence));
            level.strange.extend(old);
        }
        let indexes: Vec<u32> = self.circuits.keys().copied().collect();
        for index in indexes {
            (0..2).for_each(|level| self.elect(index, level));
        }
        self.write_later();
    }
}
