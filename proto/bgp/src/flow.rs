//! Flow specifications (RFC 8955, RFC 8956) in a session. Rules from a neighbor are checked with
//! RFC 9117 before anything happens to packets because of them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use ipnet::IpNet;
use iris_core::FlowTable;
use iris_rib::{RoutingTableHandle, TableChangeEvent};
use iris_types::{
    AsPathSegment, ExtAttrKey, ExtAttrValue, FlowRule, NetAddr, RouteAttrs, RouteEntry,
    RouteSource, RouteSourceId, as_path_first_as,
};
use tokio::sync::{broadcast, watch};
use tokio::time::{Instant, sleep_until};
use tracing::debug;

use crate::kept::{Stay, last_resort};
use crate::packet::{
    AFI_IPV4, AFI_IPV6, BgpMessage, PathAttribute, RR_SUBTYPE_BORR, RR_SUBTYPE_EORR,
    SAFI_FLOW_SPEC, UpdateMessage,
};

/// How many bytes of withdrawn rules go into one message.
const WITHDRAWN_BYTES: usize = 2048;

/// How long to wait for more changes of unicast routes before looking at the rules again
const SETTLE: Duration = Duration::from_secs(1);

/// The routes that the rules of an address family are compared with
struct Unicast {
    table: RoutingTableHandle,
    changes: broadcast::Receiver<TableChangeEvent>,
}

/// The part of a session for rules. What the neighbor said is gone together with it,
/// except for what is [kept](Self::keep).
pub(crate) struct FlowSession {
    table: FlowTable,
    protocol: String,
    /// For IPv4 and IPv6: whether the neighbor takes part
    families: [bool; 2],
    /// Whether the neighbor's rules are checked, and with which routes
    checked: bool,
    unicast: [Option<Unicast>; 2],
    changes: watch::Receiver<()>,
    /// From the neighbor
    learned: BTreeMap<FlowRule, RouteEntry>,
    /// Those to check again, and when
    doubtful: BTreeSet<FlowRule>,
    check_at: Option<Instant>,
    /// What the neighbor has. `None`: it needs the attributes again.
    sent: BTreeMap<FlowRule, Option<Vec<PathAttribute>>>,
    /// Rules to announce with their attributes, or to withdraw
    queue: VecDeque<(FlowRule, Option<Vec<PathAttribute>>)>,
    /// For when the queue is empty
    finally: Vec<BgpMessage>,
    /// For IPv4 and IPv6: the rules from before the session that the neighbor has not repeated
    restarted: [Option<(Stay, BTreeSet<FlowRule>)>; 2],
    is_recovering: bool,
}

/// The rules of a neighbor that is gone for now
pub(crate) struct KeptRules {
    table: FlowTable,
    protocol: String,
    learned: BTreeMap<FlowRule, RouteEntry>,
    /// For IPv4 and IPv6
    families: [Option<Stay>; 2],
}

impl KeptRules {
    /// When there is something to do
    pub fn deadline(&self) -> Option<Instant> {
        self.families.iter().flatten().map(|stay| stay.until).min()
    }

    fn release(&mut self, v6: bool) {
        self.families[usize::from(v6)] = None;
        for (rule, _) in self.learned.extract_if(.., |rule, _| rule.is_v6() == v6) {
            self.table.withdraw(&rule, &self.protocol);
        }
    }

    /// Removes the rules whose time is over, or makes them a last resort.
    pub fn check(&mut self) {
        let now = Instant::now();
        for v6 in [false, true] {
            let family = &mut self.families[usize::from(v6)];
            let Some(stay) = family.filter(|stay| stay.until <= now) else {
                continue;
            };
            *family = stay.next();
            match family {
                Some(_) => self.make_last_resort(v6),
                None => self.release(v6),
            }
        }
    }

    fn make_last_resort(&mut self, v6: bool) {
        self.learned.retain(|rule, route| {
            if rule.is_v6() != v6 {
                return true;
            }
            let Some(new) = last_resort(route) else {
                self.table.withdraw(rule, &self.protocol);
                return false;
            };
            *route = new.clone();
            let is_feasible = self.table.is_feasible(rule, &self.protocol);
            self.table.update(rule.clone(), new, is_feasible);
            true
        });
    }
}

impl Drop for KeptRules {
    fn drop(&mut self) {
        for rule in self.learned.keys() {
            self.table.withdraw(rule, &self.protocol);
        }
    }
}

/// What there is to do for a [`FlowSession`]
pub(crate) enum FlowEvent {
    /// [`FlowSession::compare`]
    Changed,
    /// [`FlowSession::check_again`]
    Doubtful,
}

fn afi(v6: bool) -> u16 {
    if v6 { AFI_IPV6 } else { AFI_IPV4 }
}

fn withdrawal(v6: bool, rules: Vec<FlowRule>) -> BgpMessage {
    BgpMessage::Update(UpdateMessage {
        attributes: vec![PathAttribute::FlowUnreach { v6, rules }],
        ..Default::default()
    })
}

fn refresh_marker(v6: bool, subtype: u8) -> BgpMessage {
    BgpMessage::RouteRefresh {
        afi: afi(v6),
        subtype,
        safi: SAFI_FLOW_SPEC,
    }
}

/// The next change that can matter; waits forever if there are no routes to look at.
async fn next_change(unicast: &mut Option<Unicast>) -> Option<TableChangeEvent> {
    let Some(unicast) = unicast else {
        return std::future::pending().await;
    };
    match unicast.changes.recv().await {
        Ok(event) => Some(event),
        // Too many at once: all rules are in doubt.
        Err(broadcast::error::RecvError::Lagged(_)) => None,
        Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
    }
}

impl FlowSession {
    /// `tables`: the unicast routes of both families, `None` for one that the neighbor does not
    /// want rules for. The caller has to [compare](Self::compare) next.
    pub fn new(
        table: FlowTable,
        protocol: &str,
        checked: bool,
        tables: [Option<RoutingTableHandle>; 2],
        is_recovering: bool,
    ) -> Self {
        let families = [tables[0].is_some(), tables[1].is_some()];
        let ends = [false, true]
            .into_iter()
            .filter(|v6| families[usize::from(*v6)]);
        Self {
            changes: table.subscribe(),
            table,
            protocol: protocol.into(),
            families,
            checked,
            finally: ends.map(|v6| withdrawal(v6, Vec::new())).collect(),
            unicast: tables.map(|table| {
                let table = table.filter(|_| checked)?;
                let changes = table.subscribe_changes();
                Some(Unicast { table, changes })
            }),
            learned: BTreeMap::new(),
            doubtful: BTreeSet::new(),
            check_at: None,
            sent: BTreeMap::new(),
            queue: VecDeque::new(),
            restarted: [None, None],
            is_recovering,
        }
    }

    /// Ends the session, but not the rules of the families that `stay` has something for.
    pub fn keep(mut self, stay: impl Fn(bool) -> Option<Stay>) -> KeptRules {
        let mut kept = KeptRules {
            table: self.table.clone(),
            protocol: self.protocol.clone(),
            learned: BTreeMap::new(),
            families: [None, None],
        };
        for v6 in [false, true] {
            let Some(stay) = stay(v6).filter(|_| self.takes(v6)) else {
                continue;
            };
            // As in `OverlaySession::keep`
            let old = self.restarted[usize::from(v6)]
                .as_ref()
                .map(|(stay, _)| *stay);
            let last = old.filter(|old| old.is_long_lived && stay.then.is_some());
            if last.is_none() && old.is_some() {
                self.sweep(v6);
            }
            let theirs = self.learned.extract_if(.., |rule, _| rule.is_v6() == v6);
            kept.learned.extend(theirs);
            kept.families[usize::from(v6)] = Some(last.unwrap_or(stay));
            if last.is_some() {
                kept.make_last_resort(v6);
            }
        }
        kept
    }

    /// Goes on with the rules from before the session, except for those that are not good.
    pub fn resume(
        &mut self,
        mut kept: KeptRules,
        is_good: impl Fn(bool, Stay) -> bool,
        limit: Instant,
    ) {
        for v6 in [false, true] {
            let stay = kept.families[usize::from(v6)];
            let Some(stay) = stay.filter(|stay| self.takes(v6) && is_good(v6, *stay)) else {
                kept.release(v6);
                continue;
            };
            let theirs = kept.learned.extract_if(.., |rule, _| rule.is_v6() == v6);
            let theirs: BTreeMap<_, _> = theirs.collect();
            let rules = theirs.keys().cloned().collect();
            self.restarted[usize::from(v6)] = Some((stay.while_syncing(limit), rules));
            self.learned.extend(theirs);
        }
    }

    /// The other protocols of this router have their routes back.
    pub fn recovered(&mut self) {
        self.is_recovering = false;
    }

    /// The neighbor has sent all rules of a family.
    pub fn end_of_rib(&mut self, v6: bool) {
        self.sweep(v6);
    }

    fn sweep(&mut self, v6: bool) {
        let rules = self.restarted[usize::from(v6)].take();
        for rule in rules.into_iter().flat_map(|(_, rules)| rules) {
            self.forget(&rule);
        }
    }

    fn takes(&self, v6: bool) -> bool {
        self.families[usize::from(v6)]
    }

    /// Queues what the neighbor does not know yet. `attributes` makes those of a route, or returns
    /// `None` if the neighbor must not get it.
    pub fn compare(&mut self, attributes: impl Fn(&RouteEntry) -> Option<Vec<PathAttribute>>) {
        let best = self.table.best().into_iter();
        let best = best.filter(|(rule, _)| self.takes(rule.is_v6()));
        let wanted: BTreeMap<_, _> = best
            .filter_map(|(rule, route)| Some((rule, attributes(&route)?)))
            .collect();
        let gone = self.sent.keys().filter(|rule| !wanted.contains_key(*rule));
        self.queue = gone.map(|rule| (rule.clone(), None)).collect();
        for (rule, attributes) in wanted {
            if self.sent.get(&rule).and_then(Option::as_ref) != Some(&attributes) {
                self.queue.push_back((rule, Some(attributes)));
            }
        }
    }

    /// Waits for something to do.
    pub async fn event(&mut self) -> FlowEvent {
        loop {
            let [v4, v6] = &mut self.unicast;
            let check_at = self.check_at;
            let sweep_at = self
                .restarted
                .iter()
                .flatten()
                .map(|(stay, _)| stay.until)
                .min();
            let event = tokio::select! {
                () = sleep_until(sweep_at.unwrap_or_else(Instant::now)), if sweep_at.is_some() => {
                    let is_over = |v6: &bool| {
                        let family = self.restarted[usize::from(*v6)].as_ref();
                        family.is_some_and(|(stay, _)| Some(stay.until) <= sweep_at)
                    };
                    for v6 in [false, true].into_iter().filter(is_over).collect::<Vec<_>>() {
                        self.sweep(v6);
                    }
                    continue;
                }
                changed = self.changes.changed() => match changed {
                    Ok(()) => return FlowEvent::Changed,
                    Err(_) => std::future::pending().await,
                },
                () = sleep_until(check_at.unwrap_or_else(Instant::now)), if check_at.is_some() => {
                    return FlowEvent::Doubtful;
                }
                event = next_change(v4) => event,
                event = next_change(v6) => event,
            };
            let overlaps = |rule: &FlowRule| {
                let Some(event) = &event else { return true };
                match (rule.destination(), event.prefix) {
                    (Some(IpNet::V4(a)), NetAddr::V4(b)) => a.contains(&b) || b.contains(&a),
                    (Some(IpNet::V6(a)), NetAddr::V6(b)) => a.contains(&b) || b.contains(&a),
                    _ => false,
                }
            };
            let affected = self.learned.keys().filter(|rule| overlaps(rule));
            self.doubtful.extend(affected.cloned());
            if !self.doubtful.is_empty() && check_at.is_none() {
                self.check_at = Some(Instant::now() + SETTLE);
            }
        }
    }

    /// Starts to send everything again. Returns the message that has to come first.
    pub fn resend(&mut self, v6: bool, enhanced: bool) -> Option<BgpMessage> {
        let known = self.sent.iter_mut().filter(|(rule, _)| rule.is_v6() == v6);
        known.for_each(|(_, attributes)| *attributes = None);
        if !enhanced || !self.takes(v6) {
            return None;
        }
        self.finally.push(refresh_marker(v6, RR_SUBTYPE_EORR));
        Some(refresh_marker(v6, RR_SUBTYPE_BORR))
    }

    pub fn next_message(&mut self) -> Option<BgpMessage> {
        let Some((rule, attributes)) = self.queue.pop_front() else {
            let can_end = !self.is_recovering && !self.finally.is_empty();
            return can_end.then(|| self.finally.remove(0));
        };
        let v6 = rule.is_v6();
        let Some(attributes) = attributes else {
            let mut size = rule.nlri().len();
            let mut withdrawn = vec![rule];
            while size < WITHDRAWN_BYTES
                && let Some((rule, _)) = self
                    .queue
                    .pop_front_if(|(rule, a)| a.is_none() && rule.is_v6() == v6)
            {
                size += rule.nlri().len();
                withdrawn.push(rule);
            }
            for rule in &withdrawn {
                self.sent.remove(rule);
            }
            return Some(withdrawal(v6, withdrawn));
        };
        let mut update = UpdateMessage::default();
        update.attributes.push(PathAttribute::FlowReach {
            v6,
            rules: vec![rule.clone()],
        });
        update.attributes.extend(attributes.iter().cloned());
        self.sent.insert(rule, Some(attributes));
        Some(BgpMessage::Update(update))
    }

    /// Takes rules from the neighbor. Without attributes, it must not announce them.
    pub async fn receive(
        &mut self,
        announced: Vec<FlowRule>,
        withdrawn: Vec<FlowRule>,
        attrs: Option<RouteAttrs>,
    ) {
        for rule in withdrawn {
            self.forget(&rule);
        }
        let attrs = attrs.map(std::sync::Arc::new);
        for rule in announced {
            if !self.takes(rule.is_v6()) {
                continue;
            }
            if let Some((_, stale)) = &mut self.restarted[usize::from(rule.is_v6())] {
                stale.remove(&rule);
            }
            let Some(attrs) = attrs.clone() else {
                self.forget(&rule);
                continue;
            };
            let net: NetAddr = match rule.is_v6() {
                false => IpAddr::V4(Ipv4Addr::UNSPECIFIED).into(),
                true => IpAddr::V6(Ipv6Addr::UNSPECIFIED).into(),
            };
            let source = RouteSourceId::new(self.protocol.clone(), 0);
            let route = RouteEntry::new(net, source, attrs);
            self.learned.insert(rule.clone(), route.clone());
            let is_feasible = self.is_feasible(&rule, &route).await;
            self.table.update(rule, route, is_feasible);
        }
    }

    fn forget(&mut self, rule: &FlowRule) {
        self.learned.remove(rule);
        self.doubtful.remove(rule);
        self.table.withdraw(rule, &self.protocol);
    }

    /// Checks the rules that changed unicast routes may matter for.
    pub async fn check_again(&mut self) {
        self.check_at = None;
        for rule in std::mem::take(&mut self.doubtful) {
            if let Some(route) = self.learned.get(&rule) {
                let is_feasible = self.is_feasible(&rule, route).await;
                self.table.set_feasible(&rule, &self.protocol, is_feasible);
            }
        }
    }

    /// Whether the neighbor may decide about these packets (RFC 8955 6, RFC 9117 4): only who
    /// gets them anyway may ask for something else to happen to them.
    async fn is_feasible(&self, rule: &FlowRule, route: &RouteEntry) -> bool {
        if !self.checked {
            return true;
        }
        let Some(destination) = rule.destination() else {
            return false;
        };
        let path = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
            Some(ExtAttrValue::AsPath(path)) => &path[..],
            _ => &[],
        };
        if path.iter().all(AsPathSegment::is_confed) {
            // From our own network
            return true;
        }
        let Some(unicast) = &self.unicast[usize::from(rule.is_v6())] else {
            return false;
        };
        let Some(best) = best_match(&unicast.table, destination).await else {
            return false;
        };
        if best.attrs.source != RouteSource::Bgp || originator(&best) != originator(route) {
            return false;
        }
        let is_external = matches!(
            route.attrs.ext_attrs.get(&ExtAttrKey::BgpIsEbgp),
            Some(ExtAttrValue::Bool(true))
        );
        if is_external && as_path_first_as(path) != first_as(&best) {
            debug!(protocol = %self.protocol, %rule, "the AS path of a flow rule starts elsewhere");
            return false;
        }
        // Nobody else may have announced a part of the network.
        let mut inside = unicast.table.walk(Some(NetAddr::from(destination)));
        while let Ok(Some(page)) = inside.next().await {
            let mut routes = page.iter().flat_map(|p| &p.routes);
            if routes.any(|r| {
                r.is_valid()
                    && r.attrs.source == RouteSource::Bgp
                    && NetAddr::from(destination) != r.prefix
                    && peer_as(r) != peer_as(&best)
            }) {
                return false;
            }
        }
        true
    }
}

impl Drop for FlowSession {
    fn drop(&mut self) {
        for rule in self.learned.keys() {
            self.table.withdraw(rule, &self.protocol);
        }
    }
}

/// The best route to the longest prefix that covers all of a network
async fn best_match(table: &RoutingTableHandle, net: IpNet) -> Option<RouteEntry> {
    let covers = |route: &RouteEntry| match (route.prefix, net) {
        (NetAddr::V4(a), IpNet::V4(b)) => a.contains(&b),
        (NetAddr::V6(a), IpNet::V6(b)) => a.contains(&b),
        _ => false,
    };
    if let Some(route) = table.lookup_lpm(net.network()).await.ok()?
        && covers(&route)
    {
        return Some(route);
    }
    // There is a longer one.
    let mut net = Some(net);
    while let Some(candidate) = net {
        let found = table.query_routes(Some(candidate.into())).await.ok()?;
        let routes = found.into_iter().flat_map(|p| p.routes);
        if let Some(best) = routes.into_iter().find(RouteEntry::is_valid) {
            return Some(best);
        }
        net = candidate.supernet();
    }
    None
}

fn originator(route: &RouteEntry) -> Option<IpAddr> {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpOriginatorId) {
        Some(ExtAttrValue::Ipv4(id)) => Some((*id).into()),
        _ => route.attrs.from,
    }
}

fn first_as(route: &RouteEntry) -> Option<u32> {
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
        Some(ExtAttrValue::AsPath(path)) => as_path_first_as(path),
        _ => None,
    }
}

fn peer_as(route: &RouteEntry) -> Option<u32> {
    let is_external = matches!(
        route.attrs.ext_attrs.get(&ExtAttrKey::BgpIsEbgp),
        Some(ExtAttrValue::Bool(true))
    );
    match route.attrs.ext_attrs.get(&ExtAttrKey::BgpPeerAs) {
        Some(ExtAttrValue::U32(asn)) if is_external => Some(*asn),
        // The neighbor of our network that it came from
        _ => first_as(route),
    }
}
