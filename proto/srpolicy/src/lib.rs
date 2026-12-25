//! SR policies (RFC 9256): chooses the best path of each, from the configuration, BGP (RFC 9830)
//! and PCEP, and finds out how it begins. BGP routes and packets with the binding label of a
//! policy take it.

mod encoding;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{
    ActivePolicy, Binding, Candidate, CandidateId, LabelEntry, NextHops, OverlayRoute, PolicyEntry,
    PolicyKey, PolicyOrigin, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext,
    SegmentList, Segments,
};
use iris_rib::ChannelConfig;
use iris_types::csid::compress;
use iris_types::{
    ExtAttrKey, ExtAttrValue, Nexthop, OverlayInfo, OverlayKey, ProtoClass, RouteSource, Sid,
    SidAction,
};
use tokio::sync::mpsc;
use tracing::{info, warn};

/// How long to wait for more changes
const SETTLE: Duration = Duration::from_millis(50);
/// A route with it is for whoever gets it.
const NO_ADVERTISE: (u16, u16) = (0xffff, 0xff02);

/// A path from the configuration
#[derive(Debug, Clone)]
pub struct PathConfig {
    pub key: PolicyKey,
    pub discriminator: u32,
    pub candidate: Candidate,
    /// The routers that should use it instead of this one, by their router IDs
    pub headends: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone)]
pub struct SrPolicyConfig {
    pub name: String,
    pub table: String,
    pub paths: Vec<PathConfig>,
}

pub struct SrPolicyProtocol {
    cfg: SrPolicyConfig,
}

impl SrPolicyProtocol {
    pub fn new(cfg: SrPolicyConfig) -> Self {
        Self { cfg }
    }
}

struct Manager {
    cfg: SrPolicyConfig,
    ctx: ProtocolContext,
    next_hops: NextHops,
    /// The labels and segments that lead into policies
    bindings: BTreeMap<PolicyKey, Binding>,
    active: BTreeMap<PolicyKey, CandidateId>,
}

fn purpose(key: &PolicyKey) -> String {
    format!("policy: {key}")
}

/// RFC 9830 4.2: whether a policy from BGP is for this router, and its path
fn from_bgp(route: &OverlayRoute, router_id: Ipv4Addr) -> Option<Candidate> {
    let mut targets = route.targets().peekable();
    let is_for_us = match targets.peek() {
        Some(_) => {
            targets.any(|t| t >> 48 == 0x0102 && Ipv4Addr::from((t >> 16) as u32) == router_id)
        }
        None => {
            let communities = route.route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity);
            matches!(communities, Some(ExtAttrValue::Communities(c)) if c.contains(&NO_ADVERTISE))
        }
    };
    let attribute = route.attribute(encoding::TUNNEL).filter(|_| is_for_us)?;
    encoding::read(attribute)
}

/// Who a policy from BGP is from (RFC 9830 2.1)
fn originator(route: &OverlayRoute) -> (u32, IpAddr) {
    let attrs = &route.route.attrs.ext_attrs;
    let asn = match attrs.get(&ExtAttrKey::BgpPeerAs) {
        Some(ExtAttrValue::U32(asn)) => *asn,
        _ => 0,
    };
    let mut origins = route.communities().filter(|c| c >> 48 == 0x0103);
    let router = origins.next().map(|c| Ipv4Addr::from((c >> 16) as u32));
    let from = |key: ExtAttrKey| match attrs.get(&key) {
        Some(ExtAttrValue::Ipv4(ip)) => Some(*ip),
        Some(ExtAttrValue::Ip(IpAddr::V4(ip))) => Some(*ip),
        Some(ExtAttrValue::U32(id)) => Some(Ipv4Addr::from(*id)),
        _ => None,
    };
    let router = router
        .or_else(|| from(ExtAttrKey::BgpOriginatorId))
        .or_else(|| from(ExtAttrKey::BgpPeerRouterId));
    (asn, router.unwrap_or(Ipv4Addr::UNSPECIFIED).into())
}

/// Better ones are greater (RFC 9256 2.9).
fn rank(id: &CandidateId, c: &Candidate) -> impl Ord + use<> {
    let originator = std::cmp::Reverse(id.originator);
    (c.preference, id.origin, originator, id.discriminator)
}

/// Divides a weight among several next hops, whose own weights are single bytes.
fn scale(weights: &[(u32, Vec<Nexthop>)]) -> Vec<Nexthop> {
    let share = |(weight, hops): &(u32, Vec<Nexthop>)| f64::from(*weight) / hops.len() as f64;
    let largest = weights.iter().map(share).fold(0.0, f64::max);
    let sum: u32 = weights.iter().map(|(w, _)| *w).sum();
    let is_simple = sum < 256 && weights.iter().all(|(_, hops)| hops.len() == 1);
    let mut out = Vec::new();
    for (weight, hops) in weights {
        let share = match is_simple {
            true => f64::from(*weight),
            false => share(&(*weight, hops.clone())) * 255.0 / largest,
        };
        out.extend(hops.iter().cloned().map(|hop| Nexthop {
            weight: if weights.len() == 1 {
                hop.weight
            } else {
                share.max(1.0) as u8
            },
            ..hop
        }));
    }
    out
}

impl Manager {
    fn find_candidates(&self) -> BTreeMap<PolicyKey, Vec<(CandidateId, Candidate)>> {
        let mut all = self.ctx.policies.candidates();
        for path in self.cfg.paths.iter().filter(|p| p.headends.is_empty()) {
            let id = CandidateId {
                origin: PolicyOrigin::Config,
                originator: (0, Ipv4Addr::UNSPECIFIED.into()),
                discriminator: path.discriminator,
            };
            let mut candidate = path.candidate.clone();
            if candidate.computed.is_some() {
                let found = self.ctx.policies.computed(path.key, &id);
                candidate.lists = found.unwrap_or_default();
            }
            let candidates = all.entry(path.key).or_default();
            candidates.push((id, candidate));
        }
        // Only the best route for each counts (RFC 9830 2.1).
        let is_policy = |key: &OverlayKey| matches!(key, OverlayKey::Policy { .. });
        for key in self.ctx.overlay.keys(is_policy) {
            let OverlayKey::Policy {
                distinguisher,
                color,
                endpoint,
            } = key
            else {
                continue;
            };
            let routes = self.ctx.overlay.get(&key);
            let Some(route) = routes.first() else {
                continue;
            };
            let is_ours = *route.route.source.proto_name == *self.cfg.name;
            if is_ours || route.route.attrs.source != RouteSource::Bgp {
                continue;
            }
            let Some(candidate) = from_bgp(route, self.ctx.router_id) else {
                continue;
            };
            let id = CandidateId {
                origin: PolicyOrigin::Bgp,
                originator: originator(route),
                discriminator: distinguisher,
            };
            let candidates = all.entry(PolicyKey { color, endpoint }).or_default();
            candidates.push((id, candidate));
        }
        all
    }

    /// How the path begins, if there is a way to the first segment (RFC 9256 5.1)
    async fn begin(&mut self, list: &SegmentList, labels: &[LabelEntry]) -> Option<Vec<Nexthop>> {
        match &list.segments {
            Segments::Labels(all) => {
                let (first, rest) = all.split_first()?;
                let entry = labels.iter().find(|l| l.label == *first)?;
                let hops = entry.hops.clone().filter(|h| !h.is_empty())?;
                let hops = hops.into_iter().map(|mut hop| {
                    hop.onlink = hop.gateway.is_some() && hop.interface.is_some();
                    hop.labels.extend(rest);
                    hop
                });
                Some(hops.collect())
            }
            Segments::Sids(all) => {
                let first = all.first()?.address;
                // Our own segment for a link says which neighbor is the first.
                let own = self
                    .ctx
                    .sids
                    .list()
                    .into_iter()
                    .find(|s| s.address == first);
                if let Some(SidAction::EndX(mut hop)) = own.map(|sid| sid.action) {
                    hop.segments = compress(&all[1..]).filter(|s| !s.is_empty())?;
                    return Some(vec![hop]);
                }
                let segments = compress(all)?;
                let mut way = self.next_hops.way(first.into()).await?;
                for hop in &mut way.hops {
                    hop.labels.clear();
                    hop.segments.clone_from(&segments);
                }
                Some(way.hops)
            }
        }
    }

    async fn sync(&mut self) {
        let labels = self.ctx.labels.list();
        let (mut active, mut entries) = (BTreeMap::new(), Vec::new());
        let mut chosen = BTreeMap::new();
        let (mut bindings, mut sids) = (BTreeMap::new(), Vec::new());
        for (key, mut candidates) in self.find_candidates() {
            candidates.sort_by_key(|(a, x)| std::cmp::Reverse(rank(a, x)));
            let first = entries.len();
            let mut best = None;
            for (id, candidate) in candidates {
                let mut found = Vec::new();
                for list in &candidate.lists {
                    let hops = self.begin(list, &labels).await;
                    found.extend(hops.map(|hops| (list.weight, hops)));
                }
                // Somebody else may have what it has to have.
                let name = &self.cfg.name;
                let is_free = match candidate.binding {
                    Binding::Any => false,
                    Binding::Label(label) => {
                        let is_taken = |l: &LabelEntry| l.label == label && l.protocol != *name;
                        label >= 16 && !labels.iter().any(is_taken)
                    }
                    Binding::Sid(sid) => self.ctx.sids.is_free_for(name, sid),
                };
                let is_blocked = candidate.binding_only && !is_free;
                let is_valid = !found.is_empty() && !is_blocked;
                if is_valid && best.is_none() {
                    best = Some((entries.len(), scale(&found)));
                }
                entries.push(PolicyEntry {
                    key,
                    id,
                    candidate,
                    binding: None,
                    is_valid,
                    is_active: false,
                });
            }
            let drops = |e: &PolicyEntry| e.candidate.drop_if_invalid;
            let dropping = entries[first..].iter().position(drops);
            let (at, policy) = match (best, dropping) {
                (Some((at, hops)), _) => {
                    let policy = ActivePolicy {
                        hops,
                        is_dropped: false,
                        metric: None,
                    };
                    (at, policy)
                }
                // RFC 9256 8.2: rather nothing than some other way
                (None, Some(at)) => {
                    let policy = ActivePolicy {
                        hops: Vec::new(),
                        is_dropped: true,
                        metric: None,
                    };
                    (first + at, policy)
                }
                (None, None) => continue,
            };
            let entry = &mut entries[at];
            entry.is_active = true;
            entry.binding = match self.sid(&entry.candidate, &policy, &sids) {
                Some(sid) => {
                    let address = sid.address;
                    sids.push(sid);
                    Some(Binding::Sid(address))
                }
                None => self.bind(&key, &entry.candidate, &policy),
            };
            bindings.extend(entry.binding.map(|binding| (key, binding)));
            chosen.insert(key, entry.id.clone());
            active.insert(key, policy);
        }
        for (key, old) in &self.bindings {
            if let Binding::Label(label) = old
                && bindings.get(key) != Some(old)
            {
                self.ctx.labels.release(&self.cfg.name, *label);
            }
        }
        self.ctx.sids.set(&self.cfg.name, sids);
        for (key, id) in &chosen {
            if self.active.get(key) != Some(id) {
                info!(protocol = %self.cfg.name, "policy {key} uses the path {} from {:?}",
                    id.discriminator, id.origin);
            }
        }
        for key in self.active.keys().filter(|key| !chosen.contains_key(key)) {
            warn!(protocol = %self.cfg.name, "policy {key} has no valid path any more");
        }
        (self.bindings, self.active) = (bindings, chosen);
        self.ctx
            .policies
            .set_active(&self.cfg.name, active, entries);
    }

    /// The segment that leads into a policy. Linux can only have one list of segments there, so
    /// that it is the one with the most weight.
    fn sid(&self, candidate: &Candidate, policy: &ActivePolicy, known: &[Sid]) -> Option<Sid> {
        let Binding::Sid(address) = candidate.binding else {
            return None;
        };
        let is_free = self.ctx.sids.is_free_for(&self.cfg.name, address)
            && known.iter().all(|sid| sid.address != address);
        let hop = policy.hops.iter().max_by_key(|hop| hop.weight)?;
        (is_free && !hop.segments.is_empty()).then(|| Sid {
            address,
            action: SidAction::EndB6(hop.segments.clone()),
            next: None,
            psp: false,
        })
    }

    /// Gives a policy a label that leads into it (RFC 9256 6).
    fn bind(
        &self,
        key: &PolicyKey,
        candidate: &Candidate,
        policy: &ActivePolicy,
    ) -> Option<Binding> {
        let name = &self.cfg.name;
        let is_mpls = policy.hops.iter().all(|hop| hop.segments.is_empty());
        if !is_mpls || policy.hops.is_empty() {
            return None;
        }
        let set = |label| {
            let mut hops = policy.hops.clone();
            // Linux knows that only for routes to addresses.
            hops.iter_mut().for_each(|hop| hop.onlink = false);
            self.ctx.labels.set(name, label, &purpose(key), Some(hops))
        };
        if let Binding::Label(label) = candidate.binding
            && label >= 16
            && set(label)
        {
            return Some(candidate.binding);
        }
        let label = self.ctx.labels.assign(name, &purpose(key))?;
        set(label).then_some(Binding::Label(label))
    }

    /// Sends the paths for other routers.
    fn tell(&self) {
        for path in &self.cfg.paths {
            if path.headends.is_empty() {
                continue;
            }
            let key = OverlayKey::Policy {
                distinguisher: path.discriminator,
                color: path.key.color,
                endpoint: path.key.endpoint,
            };
            let for_router = |id: &Ipv4Addr| 0x0102 << 48 | u64::from(u32::from(*id)) << 16;
            let targets: Vec<u64> = path.headends.iter().map(for_router).collect();
            let from = IpAddr::V4(self.ctx.router_id);
            let mut route =
                OverlayRoute::own(&self.cfg.name, from, &targets, OverlayInfo::default());
            let attribute = encoding::write(&path.candidate);
            route.attributes.push((encoding::TUNNEL, attribute));
            self.ctx.overlay.update(key, route);
        }
    }

    fn status(&self, since: SystemTime) -> ProtoStatus {
        let entries = self.ctx.policies.list();
        let known: BTreeSet<_> = entries.iter().map(|e| e.key).collect();
        let sent = self.cfg.paths.iter().filter(|p| !p.headends.is_empty());
        let mut info = format!("policies: {} of {} usable", self.active.len(), known.len());
        let sent = sent.count();
        if sent > 0 {
            info += &format!(", paths for others: {sent}");
        }
        ProtoStatus {
            name: self.cfg.name.clone(),
            class: ProtoClass::Srpolicy,
            table: self.cfg.table.clone(),
            state: ProtoState::Up,
            info,
            since,
        }
    }
}

#[async_trait]
impl Protocol for SrPolicyProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Srpolicy
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            export_enabled: false,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let mut watch = ctx.overlay.watch();
        let mut proposals = ctx.policies.proposals();
        let mut labels = ctx.labels.subscribe();
        let since = SystemTime::now();
        let mut manager = Manager {
            next_hops: NextHops::open(&ctx).await,
            cfg: self.cfg,
            ctx,
            bindings: BTreeMap::new(),
            active: BTreeMap::new(),
        };
        manager.tell();
        loop {
            manager.sync().await;
            // Its own labels are nothing new.
            labels.mark_unchanged();
            loop {
                tokio::select! {
                    () = manager.ctx.cancel.cancelled() => break,
                    () = watch.changed() => break,
                    Ok(()) = proposals.changed() => break,
                    Ok(()) = labels.changed() => break,
                    () = manager.next_hops.changed() => {
                        if !manager.next_hops.refresh().await.is_empty() {
                            break;
                        }
                    }
                    cmd = cmd_rx.recv() => match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let _ = reply.send(manager.status(since));
                        }
                        Some(ProtoCmd::Reload(reply)) => {
                            let _ = reply.send(Ok(()));
                        }
                        Some(ProtoCmd::Shutdown) | None => {
                            manager.ctx.sids.set(&manager.cfg.name, Vec::new());
                            manager.ctx.channel.detach().await?;
                            return Ok(());
                        }
                    },
                }
            }
            if manager.ctx.cancel.is_cancelled() {
                break;
            }
            tokio::time::sleep(SETTLE).await;
            watch.take();
            proposals.mark_unchanged();
        }
        manager.ctx.sids.set(&manager.cfg.name, Vec::new());
        manager.ctx.channel.detach().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
