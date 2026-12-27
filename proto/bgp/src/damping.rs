//! Route flap damping (RFC 2439, with the parameters RFC 7196 recommends).
//!
//! Every time a peer withdraws or changes a path, the path gets a penalty that decays
//! exponentially. From `suppress` on, the path is kept out of the routing table until the penalty
//! has dropped to `reuse`. Announcing a path costs nothing, and neither does losing the session.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use iris_core::{DampedRoute, DampingSource, DampingState};
use iris_types::{AddrFamily, DampingConfig, NetAddr};
use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::{info, warn};

/// Penalties of Table 1 in RFC 7196.
pub(crate) const WITHDRAWAL: f64 = 1000.0;
pub(crate) const ATTRIBUTE_CHANGE: f64 = 500.0;

/// Prefix and ADD-PATH ID, as in the Adj-RIB-In.
type Path = (NetAddr, u32);

/// Most paths a session keeps the history of, at about 170 bytes each. Without a limit, a peer could
/// fill the memory by announcing and withdrawing ever new prefixes.
const MAX_PATHS: usize = if cfg!(test) { 100 } else { 100_000 };

#[derive(Clone, Copy)]
struct History {
    /// Penalty at `updated`; it is only decayed when needed.
    penalty: f64,
    updated: Instant,
    flaps: u32,
    suppressed: bool,
    /// When the path can be used again or, if it is not suppressed, forgotten.
    due: Instant,
}

impl History {
    fn decayed(&self, cfg: &DampingConfig, now: Instant) -> f64 {
        let half_lives = (now - self.updated).as_secs_f64() / f64::from(cfg.half_life_secs);
        self.penalty * (-half_lives).exp2()
    }
}

/// The flap history of one peer's paths, shared with `irisctl show damping`.
pub(crate) struct Damper {
    state: Mutex<State>,
    reconfigured: Notify,
}

impl Damper {
    pub(crate) fn config(&self) -> Option<DampingConfig> {
        self.state.lock().expect("damper lock poisoned").cfg
    }

    /// Without a configuration, it ignores all flaps until it gets one.
    pub(crate) fn new(protocol: &str, cfg: Option<DampingConfig>) -> Self {
        Self {
            state: Mutex::new(State::new(protocol, cfg)),
            reconfigured: Notify::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("damping lock poisoned")
    }

    /// History outlives a session, but with `neighbor range` the next peer may be another one.
    pub(crate) fn start_session(&self, peer: IpAddr) {
        let mut state = self.state();
        if state.peer.replace(peer).is_some_and(|old| old != peer) {
            state.clear();
        }
    }

    /// Records a flap. Returns whether the path has to leave the routing table because of it.
    pub(crate) fn flap(&self, path: Path, penalty: f64) -> bool {
        self.state().flap(path, penalty, Instant::now())
    }

    /// Whether the path must stay out of the routing table for now.
    pub(crate) fn holds(&self, path: Path) -> bool {
        let state = self.state();
        state.cfg.is_some() && state.holds(path, Instant::now())
    }

    /// Waits until there is something to do for [`Damper::take_changed`].
    pub(crate) async fn changed(&self) {
        let next_due = self.state().next_due();
        let due = async {
            match next_due {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = self.reconfigured.notified() => {}
            () = due => {}
        }
    }

    /// Drops outdated history. Returns the paths for which [`Damper::holds`] may have changed other
    /// than by a flap: their penalty has decayed, or the configuration is a new one.
    pub(crate) fn take_changed(&self) -> Vec<Path> {
        self.state().take_changed(Instant::now())
    }

    /// The number of suppressed paths for `irisctl show protocols`.
    /// How many routes of an address family are not used.
    pub(crate) fn suppressed(&self, family: AddrFamily) -> usize {
        let state = self.state();
        if state.cfg.is_none_or(|cfg| cfg.monitor_only) {
            return 0;
        }
        let paths = state.suppressed.iter();
        paths
            .filter(|(_, (prefix, _))| prefix.family() == family)
            .count()
    }

    pub(crate) fn summary(&self) -> String {
        let state = self.state();
        let count = state.suppressed.len();
        match state.cfg {
            None => String::new(),
            Some(cfg) if cfg.monitor_only => format!(", would damp:{count}"),
            Some(_) => format!(", damped:{count}"),
        }
    }
}

struct State {
    protocol: String,
    cfg: Option<DampingConfig>,
    peer: Option<IpAddr>,
    paths: HashMap<Path, History>,
    /// The `due` of every entry in `paths`, so that one timer is enough for all of them.
    suppressed: BTreeSet<(Instant, Path)>,
    watched: BTreeSet<(Instant, Path)>,
    /// Paths that a new configuration started or stopped holding.
    changed: BTreeSet<Path>,
    limit_reported: bool,
}

impl State {
    fn new(protocol: &str, cfg: Option<DampingConfig>) -> Self {
        Self {
            protocol: protocol.to_string(),
            cfg,
            peer: None,
            paths: HashMap::new(),
            suppressed: BTreeSet::new(),
            watched: BTreeSet::new(),
            changed: BTreeSet::new(),
            limit_reported: false,
        }
    }

    fn clear(&mut self) {
        *self = Self {
            peer: self.peer,
            ..Self::new(&self.protocol, self.cfg)
        };
    }

    fn flap(&mut self, path: Path, penalty: f64, now: Instant) -> bool {
        let Some(cfg) = self.cfg else {
            return false;
        };
        let old = self.paths.get(&path);
        let was_suppressed = old.is_some_and(|h| h.suppressed && h.due > now);
        let penalty = (old.map_or(0.0, |h| h.decayed(&cfg, now)) + penalty).min(cfg.max_penalty());
        let history = History {
            penalty,
            updated: now,
            flaps: old.map_or(0, |h| h.flaps).saturating_add(1),
            suppressed: was_suppressed || penalty >= f64::from(cfg.suppress),
            due: now,
        };
        if old.is_none() && self.paths.len() >= MAX_PATHS {
            self.report_limit();
            if history.suppressed && self.watched.is_empty() {
                return false;
            }
        }
        let suppressed_now = history.suppressed && !was_suppressed;
        let due = self.schedule(&cfg, path, history);
        if self.paths.len() > MAX_PATHS
            // The first one due has the lowest penalty, so new prefixes do not displace a path that
            // is about to be suppressed.
            && let Some((_, path)) = self.watched.pop_first()
        {
            self.paths.remove(&path);
        }
        if suppressed_now {
            info!(
                protocol = %self.protocol, prefix = %path.0, path_id = path.1,
                penalty = penalty as u32, reuse_in_secs = (due - now).as_secs(),
                monitor_only = cfg.monitor_only, "route flap damping: suppressed"
            );
        }
        suppressed_now && !cfg.monitor_only
    }

    fn report_limit(&mut self) {
        if !self.limit_reported {
            self.limit_reported = true;
            warn!(
                protocol = %self.protocol, limit = MAX_PATHS,
                "route flap damping: too many flapping paths, dropping those with the lowest penalty"
            );
        }
    }

    fn holds(&self, path: Path, now: Instant) -> bool {
        self.cfg.is_some_and(|cfg| !cfg.monitor_only)
            && self
                .paths
                .get(&path)
                .is_some_and(|h| h.suppressed && h.due > now)
    }

    fn next_due(&self) -> Option<Instant> {
        let first = |queue: &BTreeSet<(Instant, Path)>| queue.first().map(|(due, _)| *due);
        match (first(&self.suppressed), first(&self.watched)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn take_changed(&mut self, now: Instant) -> Vec<Path> {
        let mut changed = std::mem::take(&mut self.changed);
        while let Some(&(due, path)) = self.suppressed.first()
            && due <= now
            && let Some(cfg) = self.cfg
            && let Some(&history) = self.paths.get(&path)
        {
            info!(protocol = %self.protocol, prefix = %path.0, path_id = path.1, "route flap damping: reused");
            let history = History {
                penalty: history.decayed(&cfg, now),
                updated: now,
                suppressed: false,
                ..history
            };
            self.schedule(&cfg, path, history);
            if !cfg.monitor_only {
                changed.insert(path);
            }
        }
        while let Some(&(due, path)) = self.watched.first()
            && due <= now
        {
            self.watched.pop_first();
            self.paths.remove(&path);
        }
        if self.paths.len() < MAX_PATHS / 2 {
            self.limit_reported = false;
        }
        changed.into_iter().collect()
    }

    fn configure(&mut self, new: Option<DampingConfig>, now: Instant) {
        let old = std::mem::replace(&mut self.cfg, new);
        let held = |cfg: Option<DampingConfig>, h: &History| {
            h.suppressed && cfg.is_some_and(|cfg| !cfg.monitor_only)
        };
        let Some(old_cfg) = old else {
            return; // nothing was recorded
        };
        let paths = std::mem::take(&mut self.paths);
        self.suppressed.clear();
        self.watched.clear();
        for (path, before) in paths {
            let mut after = History {
                suppressed: false,
                ..before
            };
            if let Some(cfg) = new {
                after.penalty = before.decayed(&old_cfg, now).min(cfg.max_penalty());
                after.updated = now;
                let limit = if before.suppressed {
                    cfg.reuse
                } else {
                    cfg.suppress
                };
                after.suppressed = after.penalty >= f64::from(limit);
                self.schedule(&cfg, path, after);
            }
            if held(old, &before) != held(new, &after) {
                self.changed.insert(path);
            }
        }
    }

    /// Stores `history` and works out when it is due.
    fn schedule(&mut self, cfg: &DampingConfig, path: Path, mut history: History) -> Instant {
        let target = if history.suppressed {
            f64::from(cfg.reuse)
        } else {
            // Below the smallest penalty, or a single flap would be forgotten at once.
            (f64::from(cfg.reuse) / 2.0).min(ATTRIBUTE_CHANGE / 2.0)
        };
        let half_lives = (history.penalty / target).log2().max(0.0);
        history.due =
            history.updated + Duration::from_secs_f64(half_lives * f64::from(cfg.half_life_secs));
        let due = history.due;
        if let Some(old) = self.paths.insert(path, history) {
            self.queue(old.suppressed).remove(&(old.due, path));
        }
        self.queue(history.suppressed).insert((due, path));
        due
    }

    fn queue(&mut self, suppressed: bool) -> &mut BTreeSet<(Instant, Path)> {
        if suppressed {
            &mut self.suppressed
        } else {
            &mut self.watched
        }
    }
}

impl DampingSource for Damper {
    fn damped_routes(&self) -> Vec<DampedRoute> {
        // The session waits for this lock, so only copy while holding it.
        let (protocol, cfg, mut paths) = {
            let state = self.state();
            let Some(cfg) = state.cfg else {
                return Vec::new();
            };
            let paths: Vec<(Path, History)> = state.paths.iter().map(|(&p, &h)| (p, h)).collect();
            (state.protocol.clone(), cfg, paths)
        };
        let now = Instant::now();
        paths.sort_unstable_by_key(|&(path, _)| path);
        paths
            .into_iter()
            .map(|((prefix, path_id), h)| DampedRoute {
                protocol: protocol.clone(),
                prefix,
                path_id,
                penalty: h.decayed(&cfg, now) as u32,
                flaps: h.flaps,
                state: match (h.suppressed, cfg.monitor_only) {
                    (false, _) => DampingState::Watched,
                    (true, false) => DampingState::Suppressed,
                    (true, true) => DampingState::WouldSuppress,
                },
                reuse_in_secs: h
                    .suppressed
                    .then(|| h.due.saturating_duration_since(now).as_secs()),
            })
            .collect()
    }

    fn configure(&self, cfg: Option<DampingConfig>) {
        let mut state = self.state();
        if state.cfg != cfg {
            state.configure(cfg, Instant::now());
            drop(state);
            self.reconfigured.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    fn state() -> State {
        State::new("p", Some(DampingConfig::default()))
    }

    fn path() -> Path {
        ("192.0.2.0/24".parse().unwrap(), 0)
    }

    #[test]
    fn suppresses_at_the_threshold_and_reuses_after_decay() {
        let mut d = state();
        let t0 = Instant::now();
        for _ in 0..5 {
            assert!(!d.flap(path(), WITHDRAWAL, t0));
        }
        assert!(!d.flap(path(), ATTRIBUTE_CHANGE, t0) && !d.holds(path(), t0));
        assert!(d.flap(path(), ATTRIBUTE_CHANGE, t0), "6000 suppresses");
        assert!(!d.flap(path(), WITHDRAWAL, t0), "only reported once");

        // 7000 needs log2(7000 / 750) = 3.22 half-lives to reach 750.
        let reuse = t0 + MIN * 48;
        assert!(d.holds(path(), reuse) && d.take_changed(reuse).is_empty());
        assert_eq!(d.take_changed(reuse + MIN), [path()]);
        assert!(!d.holds(path(), reuse + MIN));

        // The rest of the history goes away without any further event.
        assert!(d.take_changed(reuse + MIN * 60).is_empty());
        assert!(d.paths.is_empty() && d.next_due().is_none());
    }

    #[test]
    fn suppression_is_bounded_and_rare_flaps_are_harmless() {
        let mut d = state();
        let t0 = Instant::now();
        for _ in 0..1000 {
            d.flap(path(), WITHDRAWAL, t0);
        }
        assert_eq!(d.take_changed(t0 + MIN * 60), [path()], "max-suppress-time");

        let mut d = state();
        for i in 0..100 {
            let now = t0 + MIN * 10 * i;
            d.take_changed(now);
            assert!(!d.flap(path(), WITHDRAWAL, now), "flap {i}");
        }
        assert_eq!((d.watched.len(), d.suppressed.len()), (1, 0));
    }

    #[test]
    fn a_new_configuration_applies_to_the_recorded_history() {
        let monitor = DampingConfig {
            monitor_only: true,
            ..DampingConfig::default()
        };
        let mut d = State::new("p", Some(monitor));
        let t0 = Instant::now();
        for _ in 0..8 {
            assert!(!d.flap(path(), WITHDRAWAL, t0));
        }
        d.configure(Some(DampingConfig::default()), t0);
        assert!(d.holds(path(), t0));
        assert_eq!(d.take_changed(t0), [path()]);
        // Other thresholds alone do not end a suppression, unless the penalty is below `reuse`.
        let reuse = |reuse| DampingConfig {
            suppress: 10000,
            reuse,
            ..DampingConfig::default()
        };
        d.configure(Some(reuse(1000)), t0);
        assert!(d.holds(path(), t0) && d.take_changed(t0).is_empty());
        d.configure(Some(reuse(9000)), t0);
        assert!(!d.holds(path(), t0));
        assert_eq!(d.take_changed(t0), [path()]);
        d.configure(None, t0);
        assert!(d.paths.is_empty() && d.next_due().is_none());
        assert!(!d.flap(path(), WITHDRAWAL, t0) && d.paths.is_empty());
    }

    #[test]
    fn full_history_drops_the_lowest_penalties_first() {
        let nth = |i: usize| {
            (
                NetAddr::V4(ipnet::Ipv4Net::new((i as u32).into(), 32).unwrap()),
                0,
            )
        };
        let mut d = state();
        let t0 = Instant::now();
        for _ in 0..5 {
            d.flap(path(), WITHDRAWAL, t0);
        }
        for i in 0..MAX_PATHS * 3 {
            d.flap(nth(i), WITHDRAWAL, t0);
        }
        assert_eq!((d.paths.len(), d.watched.len()), (MAX_PATHS, MAX_PATHS));
        assert!(d.flap(path(), WITHDRAWAL, t0), "its history is still there");

        // Once every entry is suppressed, further paths are left alone.
        d.clear();
        d.cfg = Some(DampingConfig {
            suppress: 1000,
            ..DampingConfig::default()
        });
        for i in 0..MAX_PATHS {
            assert!(d.flap(nth(i), WITHDRAWAL, t0));
        }
        assert!(!d.flap(path(), WITHDRAWAL, t0) && !d.holds(path(), t0));
        assert!(!d.flap(path(), ATTRIBUTE_CHANGE, t0) && d.paths.len() == MAX_PATHS);
    }
}
