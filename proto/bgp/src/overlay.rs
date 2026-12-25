//! Routes into virtual networks (RFC 4364, RFC 7432) and SR policies in a session. A neighbor
//! that says which route targets it wants (RFC 4684) gets no others.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use iris_core::{OverlayRoute, OverlayTable, OverlayWatch, own_target};
use iris_types::{OverlayFamily, OverlayInfo, OverlayKey, RouteAttrs, RouteEntry, RouteSourceId};
use tokio::time::{Instant, sleep_until};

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

/// The part of a session for these families. What the neighbor said is gone together with it.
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
    /// During an enhanced refresh: what the neighbor has not repeated yet
    stale: BTreeMap<OverlayFamily, BTreeSet<OverlayKey>>,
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
        tokio::select! {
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
            let name = &self.protocol;
            let is_theirs = |key: &OverlayKey| {
                let routes = self.table.get(key);
                let mut names = routes.iter().map(|r| &r.route.source.proto_name);
                names.any(|n| **n == **name)
            };
            let known = self.table.keys(|key| key.family() == family);
            let known = known.into_iter().filter(is_theirs).collect();
            self.stale.insert(family, known);
        } else if subtype == RR_SUBTYPE_EORR {
            for key in self.stale.remove(&family).into_iter().flatten() {
                self.forget(&key);
            }
        }
    }

    pub fn next_message(&mut self) -> Option<BgpMessage> {
        let Some((key, announcement)) = self.queue.pop_first() else {
            let is_waiting = self.wait_until.is_some();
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
        self.table.release_all(&self.protocol);
    }
}
