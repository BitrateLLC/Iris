//! Routes into virtual networks (RFC 4364, RFC 7432) and SR policies in a session. A neighbor
//! that says which route targets it wants (RFC 4684) gets no others.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use iris_core::{Lease, OverlayRoute, OverlayTable, OverlayWatch, own_target};
use iris_types::{OverlayFamily, OverlayInfo, OverlayKey, RouteAttrs, RouteEntry, RouteSourceId};
use tokio::time::{Instant, sleep_until};

use crate::kept::{Stay, last_resort};
use crate::packet::{BgpMessage, PathAttribute, RR_SUBTYPE_BORR, RR_SUBTYPE_EORR, UpdateMessage};

/// How many bytes of routes go into one message.
const NLRI_BYTES: usize = 2048;
/// How long to wait for the neighbor to say which routes it wants
const MEMBERSHIP_WAIT: Duration = Duration::from_secs(60);

/// What a neighbor is told about a route
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Announcement {
    pub next_hop: IpAddr,
    pub info: OverlayInfo,
    pub attributes: Vec<PathAttribute>,
    /// Keeps the label in `info` for as long as the neighbor may use it.
    pub lease: Option<Arc<Lease>>,
}

/// What a neighbor has said about routes of one family
#[derive(Default)]
pub(crate) struct Received {
    pub announced: Vec<(OverlayKey, OverlayInfo)>,
    pub withdrawn: Vec<OverlayKey>,
    /// Without them, it must not announce the routes.
    pub attributes: Option<RouteAttrs>,
    pub others: Vec<(u8, Vec<u8>)>,
}

/// What a session makes of a route, or `None` if the neighbor must not get it
pub(crate) type Announce<'a> = &'a dyn Fn(&OverlayKey, &OverlayRoute) -> Option<Announcement>;

/// The part of a session for these families. What the neighbor said is gone together with it,
/// except for what is [kept](Self::keep).
pub(crate) struct OverlaySession {
    table: OverlayTable,
    watch: OverlayWatch,
    protocol: String,
    local_as: u32,
    families: BTreeSet<OverlayFamily>,
    /// What the neighbor has
    sent: BTreeMap<OverlayKey, Arc<Announcement>>,
    queue: BTreeMap<OverlayKey, Option<Arc<Announcement>>>,
    /// For when the queue is empty
    finally: Vec<(OverlayFamily, BgpMessage)>,
    /// The first bits of the route targets that the neighbor wants, and how many. `None`: it does
    /// not say.
    memberships: Option<BTreeSet<(u64, u8)>>,
    /// The neighbor may not have said everything about them yet.
    wait_until: Option<Instant>,
    /// There is something to compare although no route has changed.
    is_due: bool,
    /// During an enhanced refresh, or after a restart: what the neighbor has not repeated yet
    stale: BTreeMap<OverlayFamily, BTreeSet<OverlayKey>>,
    /// Those that are from before the session
    restarted: BTreeMap<OverlayFamily, Stay>,
    /// Routes of this router may still be missing, so that nobody is told that these were all.
    is_recovering: bool,
}

/// The routes of a neighbor that is gone for now
pub(crate) struct KeptRoutes {
    table: OverlayTable,
    protocol: String,
    families: BTreeMap<OverlayFamily, Stay>,
}

fn keys_of(table: &OverlayTable, family: OverlayFamily, protocol: &str) -> BTreeSet<OverlayKey> {
    let is_theirs = |key: &OverlayKey| {
        let routes = table.get(key);
        let mut names = routes.iter().map(|r| &r.route.source.proto_name);
        names.any(|n| **n == *protocol)
    };
    let known = table.keys(|key| key.family() == family);
    known.into_iter().filter(is_theirs).collect()
}

impl KeptRoutes {
    /// When there is something to do
    pub fn deadline(&self) -> Option<Instant> {
        self.families.values().map(|stay| stay.until).min()
    }

    /// Removes the routes whose time is over, or makes them a last resort.
    pub fn check(&mut self) {
        let now = Instant::now();
        for (family, stay) in std::mem::take(&mut self.families) {
            if stay.until > now {
                self.families.insert(family, stay);
            } else if let Some(next) = stay.next() {
                self.make_last_resort(family);
                self.families.insert(family, next);
            } else {
                self.table.release_family(family, &self.protocol);
            }
        }
    }

    fn make_last_resort(&self, family: OverlayFamily) {
        for key in keys_of(&self.table, family, &self.protocol) {
            let routes = self.table.get(&key);
            let mut theirs = routes.iter();
            let Some(old) = theirs.find(|r| *r.route.source.proto_name == *self.protocol) else {
                continue;
            };
            match last_resort(&old.route) {
                Some(route) => {
                    let route = OverlayRoute {
                        route,
                        ..(**old).clone()
                    };
                    self.table.update(key, route);
                }
                None => self.table.withdraw(&key, &self.protocol),
            }
        }
    }
}

impl Drop for KeptRoutes {
    fn drop(&mut self) {
        for family in self.families.keys() {
            self.table.release_family(*family, &self.protocol);
        }
    }
}

fn withdrawal(family: OverlayFamily, routes: Vec<OverlayKey>) -> BgpMessage {
    BgpMessage::Update(UpdateMessage {
        attributes: vec![PathAttribute::OverlayUnreach { family, routes }],
        ..Default::default()
    })
}

fn refresh_marker(family: OverlayFamily, subtype: u8) -> BgpMessage {
    let (afi, safi) = family.afi_safi();
    BgpMessage::RouteRefresh { afi, subtype, safi }
}

impl OverlaySession {
    /// The caller has to [compare](Self::compare) next.
    pub fn new(
        table: OverlayTable,
        protocol: &str,
        local_as: u32,
        families: BTreeSet<OverlayFamily>,
        is_recovering: bool,
    ) -> Self {
        let says = families.contains(&OverlayFamily::RouteTargets);
        let ends = families.iter();
        Self {
            watch: table.watch(),
            table,
            protocol: protocol.into(),
            local_as,
            sent: BTreeMap::new(),
            queue: BTreeMap::new(),
            finally: ends.map(|f| (*f, withdrawal(*f, Vec::new()))).collect(),
            families,
            memberships: says.then(BTreeSet::new),
            wait_until: says.then(|| Instant::now() + MEMBERSHIP_WAIT),
            is_due: false,
            stale: BTreeMap::new(),
            restarted: BTreeMap::new(),
            is_recovering,
        }
    }

    /// Ends the session, but not the routes of the families that `stay` has something for.
    pub fn keep(
        mut self,
        stay: impl Fn(OverlayFamily) -> Option<Stay>,
    ) -> KeptRoutes {
        let mut kept = KeptRoutes {
            table: self.table.clone(),
            protocol: self.protocol.clone(),
            families: BTreeMap::new(),
        };
        for family in self.families.clone() {
            let Some(stay) = stay(family) else {
                continue;
            };
            // What is from before the last restart has had its time, unless it was a last
            // resort. Then, all of it is one now.
            let old = self.restarted.remove(&family);
            let last = old.filter(|old| old.is_long_lived && stay.then.is_some());
            if last.is_some() {
                kept.make_last_resort(family);
            } else if old.is_some() {
                self.sweep(family);
            }
            kept.families.insert(family, last.unwrap_or(stay));
            self.families.remove(&family);
        }
        kept
    }

    /// Goes on with the routes from before the session, as long as the neighbor still forwards
    /// packets for them. The others are gone.
    pub fn resume(
        &mut self,
        mut kept: KeptRoutes,
        is_good: impl Fn(OverlayFamily, Stay) -> bool,
        limit: Instant,
    ) {
        for (family, stay) in std::mem::take(&mut kept.families) {
            if self.takes(family) && is_good(family, stay) {
                let keys = keys_of(&self.table, family, &self.protocol);
                self.stale.insert(family, keys);
                self.restarted.insert(family, stay.while_syncing(limit));
            } else {
                self.table.release_family(family, &self.protocol);
            }
        }
    }

    /// The other protocols of this router have their routes back.
    pub fn recovered(&mut self) {
        self.is_recovering = false;
    }

    fn sweep(&mut self, family: OverlayFamily) {
        self.restarted.remove(&family);
        for key in self.stale.remove(&family).into_iter().flatten() {
            self.forget(&key);
        }
    }

    pub fn takes(&self, family: OverlayFamily) -> bool {
        self.families.contains(&family)
    }

    fn is_wanted(&self, route: &OverlayRoute) -> bool {
        let Some(wanted) = &self.memberships else {
            return true;
        };
        let matches = |target: u64| {
            let mut wanted = wanted.iter();
            wanted.any(|&(first, bits)| (target ^ first).leading_zeros() >= u32::from(bits))
        };
        let mut targets = route.targets().peekable();
        // This is only about route targets.
        targets.peek().is_none() || targets.any(matches)
    }

    /// The same key for what this router wants as for what others in this AS want
    fn normal(&self, key: OverlayKey) -> OverlayKey {
        match key {
            OverlayKey::RouteTarget {
                origin_as: 0,
                target,
                len: 96,
            } => OverlayKey::RouteTarget {
                origin_as: self.local_as,
                target,
                len: 96,
            },
            key => key,
        }
    }

    /// Queues what the neighbor does not know yet. `own` is what to say about wanted targets.
    pub fn compare(&mut self, announce: Announce<'_>, own: Option<&Announcement>) {
        self.is_due = false;
        let changed = self.watch.take();
        self.look_at(changed, announce, own);
    }

    fn look_at(
        &mut self,
        changed: Option<BTreeSet<OverlayKey>>,
        announce: Announce<'_>,
        own: Option<&Announcement>,
    ) {
        let mut keys: BTreeSet<OverlayKey> = match changed {
            Some(keys) => keys.into_iter().map(|key| self.normal(key)).collect(),
            None => {
                let families = &self.families;
                let all = self.table.keys(|key| families.contains(&key.family()));
                let wanted = self.table.wanted().into_iter().map(own_target);
                let all = all.into_iter().chain(wanted);
                let all = all.map(|key| self.normal(key));
                all.chain(self.sent.keys().cloned()).collect()
            }
        };
        keys.retain(|key| {
            let family = key.family();
            let can_wait = self.wait_until.is_some() && family != OverlayFamily::RouteTargets;
            self.families.contains(&family) && !can_wait
        });
        for key in keys {
            let new = self.announcement(&key, announce, own);
            match (new, self.sent.get(&key)) {
                (Some(new), Some(old)) if new == **old => {
                    self.queue.remove(&key);
                }
                (Some(new), _) => {
                    self.queue.insert(key, Some(Arc::new(new)));
                }
                (None, Some(_)) => {
                    self.queue.insert(key, None);
                }
                (None, None) => {
                    self.queue.remove(&key);
                }
            }
        }
    }

    fn announcement(
        &self,
        key: &OverlayKey,
        announce: Announce<'_>,
        own: Option<&Announcement>,
    ) -> Option<Announcement> {
        let routes = self.table.get(key);
        if let OverlayKey::RouteTarget {
            origin_as, target, ..
        } = key
        {
            if *origin_as == self.local_as && self.table.is_wanted(*target) {
                return own.cloned();
            }
            // RFC 4684 3.2: the best one may be one that the neighbor must not get, and another
            // one matters all the same.
            return routes.iter().find_map(|route| announce(key, route));
        }
        let best = routes.first()?;
        self.is_wanted(best).then(|| announce(key, best))?
    }

    /// Waits for something to do, after which the caller has to [compare](Self::compare).
    pub async fn event(&mut self) {
        if self.is_due {
            return;
        }
        let end = self.wait_until;
        let sweep_at = self.restarted.values().map(|stay| stay.until).min();
        tokio::select! {
            () = sleep_until(sweep_at.unwrap_or_else(Instant::now)), if sweep_at.is_some() => {
                let now = Instant::now();
                let over = self.restarted.iter().filter(|(_, stay)| stay.until <= now);
                for family in over.map(|(family, _)| *family).collect::<Vec<_>>() {
                    self.sweep(family);
                }
            }
            () = self.watch.changed() => {}
            () = sleep_until(end.unwrap_or_else(Instant::now)), if end.is_some() => {
                self.memberships_known();
            }
        }
    }

    /// Everything has to be looked at.
    fn start_over(&mut self) {
        self.watch = self.table.watch();
        self.is_due = true;
    }

    fn memberships_known(&mut self) {
        if self.wait_until.take().is_some() {
            self.start_over();
        }
    }

    /// The neighbor has sent all routes of a family.
    pub fn end_of_rib(&mut self, family: OverlayFamily) {
        if family == OverlayFamily::RouteTargets {
            self.memberships_known();
        }
        if self.restarted.contains_key(&family) {
            self.sweep(family);
        }
    }

    /// Starts to send everything again. Returns the message that has to come first.
    pub fn resend(&mut self, family: OverlayFamily, enhanced: bool) -> Option<BgpMessage> {
        if !self.takes(family) {
            return None;
        }
        let known = self.sent.iter().filter(|(key, _)| key.family() == family);
        for (key, announcement) in known {
            let again = || Some(announcement.clone());
            self.queue.entry(key.clone()).or_insert_with(again);
        }
        if !enhanced {
            return None;
        }
        let end = refresh_marker(family, RR_SUBTYPE_EORR);
        self.finally.push((family, end));
        Some(refresh_marker(family, RR_SUBTYPE_BORR))
    }

    /// The neighbor starts or ends to send everything again (RFC 7313).
    pub fn refreshed(&mut self, family: OverlayFamily, subtype: u8) {
        if subtype == RR_SUBTYPE_BORR && self.takes(family) {
            let known = keys_of(&self.table, family, &self.protocol);
            self.stale.insert(family, known);
        } else if subtype == RR_SUBTYPE_EORR {
            self.sweep(family);
        }
    }

    pub fn next_message(&mut self) -> Option<BgpMessage> {
        let Some((key, announcement)) = self.queue.pop_first() else {
            // The routes to this router may depend on which targets it wants.
            let is_waiting = self.wait_until.is_some() || self.is_recovering;
            let can_go = |f: OverlayFamily| !is_waiting || f == OverlayFamily::RouteTargets;
            let next = self.finally.iter().position(|(f, _)| can_go(*f))?;
            return Some(self.finally.remove(next).1);
        };
        let family = key.family();
        let mut keys = vec![key];
        let mut size = 0;
        let mut buf = Vec::new();
        // The next ones for which the same is true
        while size < NLRI_BYTES
            && let Some(next) = self.queue.first_entry()
            && next.key().family() == family
            && match (next.get(), &announcement) {
                (None, None) => true,
                (Some(a), Some(b)) => a.next_hop == b.next_hop && a.attributes == b.attributes,
                _ => false,
            }
        {
            let (key, own) = next.remove_entry();
            buf.clear();
            key.write(own.as_ref().map(|a| &a.info), &mut buf);
            size += buf.len();
            if let Some(own) = own {
                self.sent.insert(key.clone(), own);
            }
            keys.push(key);
        }
        let Some(first) = announcement else {
            for key in &keys {
                self.sent.remove(key);
            }
            return Some(withdrawal(family, keys));
        };
        self.sent.insert(keys[0].clone(), first.clone());
        let info = |key: OverlayKey| {
            let info = self.sent[&key].info.clone();
            (key, info)
        };
        let routes = keys.into_iter().map(info).collect();
        let mut attributes = vec![PathAttribute::OverlayReach {
            family,
            next_hop: first.next_hop,
            routes,
        }];
        attributes.extend(first.attributes.iter().cloned());
        Some(BgpMessage::Update(UpdateMessage {
            attributes,
            ..Default::default()
        }))
    }

    /// Takes routes from the neighbor.
    pub fn receive(&mut self, received: Received) {
        let before = self.memberships.clone();
        for key in received.withdrawn {
            self.forget(&key);
        }
        let attrs = received.attributes.map(Arc::new);
        for (key, info) in received.announced {
            if !self.takes(key.family()) {
                continue;
            }
            let Some(attrs) = attrs.clone() else {
                self.forget(&key);
                continue;
            };
            if let (OverlayKey::RouteTarget { target, len, .. }, Some(wanted)) =
                (&key, &mut self.memberships)
            {
                wanted.insert((*target, len.saturating_sub(32)));
            }
            if let Some(stale) = self.stale.get_mut(&key.family()) {
                stale.remove(&key);
            }
            // The prefix means nothing.
            let net = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED).into();
            let source = RouteSourceId::new(self.protocol.clone(), 0);
            let route = OverlayRoute {
                route: RouteEntry::new(net, source, attrs),
                info,
                attributes: received.others.clone(),
            };
            self.table.update(key, route);
        }
        if self.memberships != before && self.wait_until.is_none() {
            self.start_over();
        }
    }

    fn forget(&mut self, key: &OverlayKey) {
        if let (OverlayKey::RouteTarget { target, len, .. }, Some(wanted)) =
            (key, &mut self.memberships)
        {
            // Another AS may want the same.
            let is_theirs = |k: &OverlayKey| {
                let OverlayKey::RouteTarget {
                    target: t, len: l, ..
                } = k
                else {
                    return false;
                };
                k != key && (t, l) == (target, len)
            };
            let same = self.table.keys(is_theirs);
            let is_needed = same.iter().any(|k| {
                let routes = self.table.get(k);
                let mut names = routes.iter().map(|r| &r.route.source.proto_name);
                names.any(|name| **name == *self.protocol)
            });
            if !is_needed {
                wanted.remove(&(*target, len.saturating_sub(32)));
            }
        }
        self.table.withdraw(key, &self.protocol);
    }
}

impl Drop for OverlaySession {
    fn drop(&mut self) {
        for family in &self.families {
            self.table.release_family(*family, &self.protocol);
        }
    }
}
