//! VPNs of BGP and MPLS or SRv6 (RFC 4364, RFC 4659, RFC 9252): the routes of a VRF go to other
//! routers together with a label that leads into it, and theirs with the right target come here.
//! With VXLAN instead, EVPN carries the routes (RFC 9135, RFC 9136).

mod srv6;
mod vxlan;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Context;
use async_trait::async_trait;
use iris_core::{
    ChannelSettings, NextHops, OverlayRoute, ProtoCmd, ProtoState, ProtoStatus, Protocol,
    ProtocolContext, VrfGateway, Way, is_route_target, next_event, second_channel,
};
use iris_rib::{ChannelConfig, ChannelHandle, RouteEvent};
use iris_types::{
    AddrFamily, ExtAttrKey, ExtAttrValue, ExtCommunity, NetAddr, Nexthop, OverlayInfo, OverlayKey,
    ProtoClass, Rd, RouteAttrs, RouteDest, RouteEntry, RouteSource, RouteSourceId, Sid, Vrf,
};
use tokio::sync::mpsc;
use tracing::{info, warn};

use vxlan::Tunnel;

/// So that the own routes count more than the same from elsewhere
const PREFERENCE: u16 = 200;
const LABEL_FOR: &str = "routes of the VRF";
/// How often to look whether the VRF is there
const RETRY: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct L3vpnConfig {
    pub name: String,
    pub rd: Rd,
    pub import_targets: BTreeSet<u64>,
    pub export_targets: BTreeSet<u64>,
    /// Packets are to be sent to this segment instead of having a label.
    pub sid: Option<Sid>,
    /// The device of the network that connects the parts of the VPN
    pub vxlan: Option<String>,
    /// Use ways to other routers even if nothing says that they respect labels.
    pub without_tunnels: bool,
    /// For one or both families
    pub channels: Vec<ChannelSettings>,
}

pub struct L3vpnProtocol {
    cfg: L3vpnConfig,
}

impl L3vpnProtocol {
    pub fn new(cfg: L3vpnConfig) -> Self {
        Self { cfg }
    }
}

/// What tells the paths to a network apart. A host can have two of them from the same router
/// while it changes its MAC address, so for hosts it is all that is known.
type PathKey = (Rd, u32, Option<OverlayKey>, RouteSourceId);

fn path_key(key: &OverlayKey, rd: Rd, source: RouteSourceId) -> PathKey {
    match key {
        OverlayKey::Mac { .. } => (rd, 0, Some(key.clone()), source),
        OverlayKey::Prefix { tag, .. } => (rd, *tag, None, source),
        _ => (rd, 0, None, source),
    }
}

struct Vpn {
    cfg: L3vpnConfig,
    ctx: ProtocolContext,
    second: Option<ChannelHandle>,
    device: String,
    label: Option<u32>,
    next_hops: NextHops,
    /// The ways that are in the table, by route and who said so
    imported: BTreeMap<OverlayKey, Vec<(RouteSourceId, IpAddr, u64)>>,
    /// Those that would be there if there was a way to the next hop
    waiting: BTreeSet<OverlayKey>,
    ids: HashMap<PathKey, u64>,
    next_id: u64,
    tunnel: Option<Tunnel>,
    /// The own routes, if they may have to be told again
    routes: BTreeMap<NetAddr, RouteEntry>,
    problem: Option<String>,
}

impl Vpn {
    fn channel(&self, family: AddrFamily) -> Option<(&ChannelSettings, &ChannelHandle)> {
        let at = self.cfg.channels.iter().position(|c| c.family == family)?;
        let handle = match at {
            0 => &self.ctx.channel,
            _ => self.second.as_ref()?,
        };
        Some((&self.cfg.channels[at], handle))
    }

    /// Tells others about a route of the VRF.
    fn export(&mut self, net: NetAddr, route: Option<RouteEntry>) {
        let rd = self.cfg.rd;
        let key = match self.cfg.vxlan {
            Some(_) => OverlayKey::Prefix { rd, tag: 0, net },
            None => OverlayKey::Vpn { rd, net },
        };
        let is_foreign = |r: &RouteEntry| *r.source.proto_name != *self.cfg.name;
        let route = route.filter(is_foreign).filter(RouteEntry::is_valid);
        if self.cfg.vxlan.is_some() {
            match &route {
                Some(route) => self.routes.insert(net, route.clone()),
                None => self.routes.remove(&net),
            };
        }
        let (Some(route), true) = (route, self.is_ready()) else {
            return self.ctx.overlay.withdraw(&key, &self.cfg.name);
        };
        // Another VRF of this router can send its packets here directly.
        let into = Nexthop {
            interface: Some(self.device.clone()),
            ..Nexthop::default()
        };
        let mut attrs = RouteAttrs {
            preference: PREFERENCE,
            source: RouteSource::Static,
            dest: RouteDest::Unicast(vec![into].into()),
            igp_metric: None,
            from: None,
            ext_attrs: route.attrs.ext_attrs.clone(),
        };
        // The way there is this router.
        for local in [
            ExtAttrKey::BgpNextHop,
            ExtAttrKey::BgpNextHopExplicit,
            ExtAttrKey::BgpOriginatorId,
            ExtAttrKey::BgpClusterList,
            ExtAttrKey::BgpPeerRouterId,
            ExtAttrKey::BgpPeerAs,
            ExtAttrKey::BgpOwnRole,
            ExtAttrKey::BgpIsEbgp,
            ExtAttrKey::BgpFromRrClient,
            ExtAttrKey::BgpLabel,
            ExtAttrKey::BgpPrefixSid,
        ] {
            attrs.ext_attrs.remove(&local);
        }
        // Who is in the VPN does not decide who else is (RFC 4364 4.3.1).
        let mut communities = attrs.ext_communities();
        communities.retain(|c| !matches!(c, ExtCommunity::Plain(c) if is_route_target(*c)));
        let targets = self.cfg.export_targets.iter();
        communities.extend(targets.map(|t| ExtCommunity::Plain(*t)));
        let mut label = self.label.unwrap_or(srv6::NO_LABEL);
        if let Some(tunnel) = &self.tunnel {
            communities.extend(tunnel.communities());
            let next_hop = ExtAttrValue::Ip(tunnel.local);
            attrs.ext_attrs.insert(ExtAttrKey::BgpNextHop, next_hop);
            label = tunnel.vni;
        }
        attrs.set_ext_communities(communities);
        let segment = self.cfg.sid.as_ref().map(srv6::write);
        let route = OverlayRoute {
            route: RouteEntry::new(
                net,
                RouteSourceId::new(self.cfg.name.clone(), 0),
                Arc::new(attrs),
            ),
            info: OverlayInfo {
                labels: vec![label],
                ..OverlayInfo::default()
            },
            attributes: segment.map(|s| (srv6::PREFIX_SID, s)).into_iter().collect(),
        };
        self.ctx.overlay.update(key, route);
    }

    fn is_ready(&self) -> bool {
        self.label.is_some() || self.cfg.sid.is_some() || self.tunnel.is_some()
    }

    /// Where packets for a route from elsewhere go
    async fn dest(
        &mut self,
        net: NetAddr,
        route: &OverlayRoute,
    ) -> Option<(RouteDest, Option<Way>)> {
        let local = self.tunnel.as_ref().map(|t| t.local);
        let Some(next_hop) = route.next_hop().filter(|n| Some(*n) != local) else {
            // From another VRF here
            return Some((route.route.attrs.dest.clone(), None));
        };
        if self.cfg.vxlan.is_some() {
            let way = self.next_hops.way(next_hop).await?;
            let hop = self
                .tunnel
                .as_mut()?
                .hop(net, next_hop, route.router_mac()?);
            return Some((RouteDest::Unicast(vec![hop].into()), Some(way)));
        }
        let label = route.info.labels.first().copied().unwrap_or(0);
        if let Some(policy) = self.ctx.policies.steer(&route.route.attrs, next_hop) {
            let mut hops = policy.hops.clone();
            let segment = route.attribute(srv6::PREFIX_SID);
            let sid = segment.and_then(|a| srv6::read(a, label));
            for hop in &mut hops {
                match (sid, hop.segments.is_empty()) {
                    (Some(sid), _) if hop.labels.is_empty() => hop.segments.push(sid),
                    (None, true) if label >= 16 => hop.labels.extend(&route.info.labels),
                    _ => return None,
                }
            }
            let way = Way {
                hops: Vec::new(),
                metric: policy.metric.unwrap_or(0),
                is_tunnel: true,
            };
            let dest = match policy.is_dropped {
                true => RouteDest::Blackhole,
                false => RouteDest::Unicast(hops.into()),
            };
            return Some((dest, Some(way)));
        }
        let segment = route.attribute(srv6::PREFIX_SID);
        if let Some(sid) = segment.and_then(|a| srv6::read(a, label)) {
            let mut way = self.next_hops.way(sid.into()).await?;
            for hop in &mut way.hops {
                hop.labels.clear();
                hop.segments = vec![sid];
            }
            return Some((RouteDest::Unicast(way.hops.clone().into()), Some(way)));
        }
        let mut way = self.next_hops.way(next_hop).await?;
        if !(way.is_tunnel || self.cfg.without_tunnels) || label < 16 {
            return None;
        }
        for hop in &mut way.hops {
            hop.labels.extend(&route.info.labels);
        }
        Some((RouteDest::Unicast(way.hops.clone().into()), Some(way)))
    }

    /// Which route in the table comes from something that is known, if any
    fn about(&self, key: &OverlayKey) -> Option<(Rd, NetAddr)> {
        match (key, &self.cfg.vxlan) {
            (OverlayKey::Vpn { rd, net }, None) | (OverlayKey::Prefix { rd, net, .. }, Some(_)) => {
                Some((*rd, *net))
            }
            // RFC 9135: a host in a network of the VRF
            (OverlayKey::Mac { rd, ip, .. }, Some(_)) => Some((*rd, (*ip)?.into())),
            _ => None,
        }
    }

    /// Finds the VXLAN device. Returns whether something has changed.
    async fn set_up_vxlan(&mut self, device: &str) -> bool {
        let found = match self.ctx.kernel.ethernet().await {
            Ok(eth) => Tunnel::find(&eth, device, &self.device),
            Err(e) => Err(e.to_string()),
        };
        let gateway = found.as_ref().ok().map(|t| VrfGateway {
            vni: t.vni,
            mac: t.mac,
            targets: self.cfg.export_targets.clone(),
        });
        self.ctx.overlay.set_gateway(&self.device, gateway);
        let is_same = match (&self.tunnel, &found) {
            (Some(old), Ok(new)) => old.is_same(new),
            (None, Err(_)) => true,
            _ => false,
        };
        self.problem = found.as_ref().err().cloned();
        if !is_same {
            if let Some(mut old) = self.tunnel.take() {
                old.entries.clear(&*self.ctx.kernel).await;
            }
            self.tunnel = found.ok();
        }
        !is_same
    }

    /// Everything again: the way into the VRF or to the others is different.
    async fn redo(&mut self) -> anyhow::Result<()> {
        for (net, route) in self.routes.clone() {
            self.export(net, Some(route));
        }
        let mut keys = std::mem::take(&mut self.waiting);
        keys.extend(self.imported.keys().cloned());
        for key in keys {
            self.import(&key).await?;
        }
        self.tell_kernel().await;
        Ok(())
    }

    /// Where the other ends of the tunnels are
    async fn tell_kernel(&mut self) {
        let Some(tunnel) = &mut self.tunnel else {
            return;
        };
        let routers = self
            .imported
            .values()
            .flatten()
            .map(|(_, router, _)| *router);
        if let Err(e) = tunnel
            .tell_kernel(&*self.ctx.kernel, routers.collect())
            .await
        {
            self.problem = Some(format!("cannot set up the tunnels: {e}"));
        }
    }

    /// Brings the table up to date with what is known about a route.
    async fn import(&mut self, key: &OverlayKey) -> anyhow::Result<()> {
        let Some((rd, net)) = self.about(key) else {
            return Ok(());
        };
        if self.channel(net.family()).is_none() {
            return Ok(());
        }
        let mut old = self.imported.remove(key).unwrap_or_default();
        let mut new = Vec::new();
        self.waiting.remove(key);
        for route in self.ctx.overlay.get(key) {
            let source = &route.route.source;
            let is_ours = *source.proto_name == *self.cfg.name;
            if is_ours
                || self.cfg.vxlan.is_some() && !vxlan::is_usable(key, &route, self.tunnel.as_ref())
                || !route
                    .targets()
                    .any(|t| self.cfg.import_targets.contains(&t))
            {
                continue;
            }
            let Some((dest, way)) = self.dest(net, &route).await else {
                self.waiting.insert(key.clone());
                continue;
            };
            let id = *self
                .ids
                .entry(path_key(key, rd, *source))
                .or_insert(self.next_id);
            self.next_id = self.next_id.max(id + 1);
            let Some((channel, handle)) = self.channel(net.family()) else {
                break;
            };
            let mut attrs = (*route.route.attrs).clone();
            attrs.preference = channel.preference;
            attrs.source = RouteSource::Bgp;
            attrs.dest = dest;
            attrs.igp_metric = way.map(|w| w.metric);
            attrs.ext_attrs.remove(&ExtAttrKey::BgpNextHop);
            let is_ebgp = ExtAttrValue::Bool(false);
            attrs.ext_attrs.insert(ExtAttrKey::BgpIsEbgp, is_ebgp);
            let entry = RouteEntry::new(
                net,
                RouteSourceId::new(self.cfg.name.clone(), id),
                self.ctx.interner.intern(attrs),
            );
            handle.update(entry).await?;
            old.retain(|(_, _, i)| *i != id);
            let next_hop = route.next_hop().unwrap_or(Ipv4Addr::UNSPECIFIED.into());
            new.push((*source, next_hop, id));
        }
        for (source, _, id) in old {
            if matches!(key, OverlayKey::Mac { .. }) {
                self.ids.remove(&path_key(key, rd, source));
            }
            if let Some((_, handle)) = self.channel(net.family()) {
                let source = RouteSourceId::new(self.cfg.name.clone(), id);
                handle.withdraw(net, source).await?;
            }
        }
        if !new.is_empty() {
            self.imported.insert(key.clone(), new);
        }
        Ok(())
    }

    /// Finds the VRF in the kernel and says which label leads into it.
    async fn set_up(&mut self) -> bool {
        let known = self.ctx.kernel.list_interfaces().await.unwrap_or_default();
        let device = known.iter().find(|i| i.name == self.device);
        let table = device.and_then(|i| i.vrf_table);
        self.problem = match table {
            Some(table) => {
                let targets = self.cfg.import_targets.iter().copied().collect();
                self.ctx.vrf_targets.set(&self.cfg.name, targets, table);
                None
            }
            None => {
                self.ctx.vrf_targets.release_all(&self.cfg.name);
                Some(format!("there is no VRF {}", self.device))
            }
        };
        if let (Some(_), Some(device)) = (table, self.cfg.vxlan.clone()) {
            return self.set_up_vxlan(&device).await;
        }
        if self.cfg.sid.is_some() || self.cfg.vxlan.is_some() {
            return false;
        }
        if self.label.is_none() {
            self.label = self.ctx.labels.assign(&self.cfg.name, LABEL_FOR);
        }
        let Some(label) = self.label else {
            self.problem = Some("no free MPLS label".into());
            return false;
        };
        let hops = table.map(|_| {
            vec![Nexthop {
                interface: Some(self.device.clone()),
                ..Nexthop::default()
            }]
        });
        self.ctx.labels.set(&self.cfg.name, label, LABEL_FOR, hops);
        false
    }

    fn status(&self, since: SystemTime) -> ProtoStatus {
        let own = self.ctx.overlay.count(&self.cfg.name);
        let own: usize = own.values().sum();
        let info = match &self.problem {
            Some(problem) => problem.clone(),
            None => {
                let label = match (&self.cfg.sid, &self.tunnel) {
                    (Some(sid), _) => format!("segment {}", sid.address),
                    (None, Some(tunnel)) => format!("vni {}", tunnel.vni),
                    (None, None) => format!("label {}", self.label.unwrap_or(0)),
                };
                let mut info = format!(
                    "rd {}, {label}, imported: {}, exported: {own}",
                    self.cfg.rd,
                    self.imported.len()
                );
                if !self.waiting.is_empty() {
                    info += &format!(", without a way: {}", self.waiting.len());
                }
                info
            }
        };
        ProtoStatus {
            name: self.cfg.name.clone(),
            class: ProtoClass::L3vpn,
            table: self.cfg.channels[0].table.clone(),
            state: match self.problem {
                Some(_) => ProtoState::Start,
                None => ProtoState::Up,
            },
            info,
            since,
        }
    }
}

#[async_trait]
impl Protocol for L3vpnProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::L3vpn
    }

    fn table_name(&self) -> &str {
        &self.cfg.channels[0].table
    }

    fn referenced_tables(&self) -> Vec<String> {
        self.cfg.channels.iter().map(|c| c.table.clone()).collect()
    }

    fn channel_config(&self) -> ChannelConfig {
        self.cfg.channels[0].config(&self.cfg.name, false)
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let cfg = self.cfg;
        let Vrf::Named(device) = ctx.vrf.clone() else {
            anyhow::bail!("l3vpn '{}' needs a VRF", cfg.name);
        };
        let second = second_channel(&ctx, &cfg.name, &cfg.channels).await?;
        let mut interfaces = ctx.kernel.subscribe_interface_events();
        let mut watch = ctx.overlay.watch();
        let mut policies = ctx.policies.subscribe();
        ctx.overlay
            .set_wanted(&cfg.name, cfg.import_targets.clone());
        info!(protocol = %cfg.name, vrf = device, rd = %cfg.rd, "VPN started");
        let mut vpn = Vpn {
            next_hops: NextHops::open(&ctx).await,
            cfg,
            ctx,
            second,
            device,
            label: None,
            imported: BTreeMap::new(),
            waiting: BTreeSet::new(),
            ids: HashMap::new(),
            next_id: 0,
            tunnel: None,
            routes: BTreeMap::new(),
            problem: None,
        };
        vpn.set_up().await;
        let since = SystemTime::now();
        let mut retry = tokio::time::interval(RETRY);
        let mut is_due = true;
        loop {
            if std::mem::take(&mut is_due) {
                let is_vpn = |key: &OverlayKey| vpn.about(key).is_some();
                let keys = match watch.take() {
                    Some(keys) => keys.into_iter().filter(is_vpn).collect(),
                    None => {
                        let mut all: BTreeSet<_> = vpn.imported.keys().cloned().collect();
                        all.extend(vpn.ctx.overlay.keys(is_vpn));
                        all
                    }
                };
                for key in keys {
                    let done = vpn.import(&key).await;
                    done.context("cannot reach the routing table")?;
                }
                vpn.tell_kernel().await;
            }
            let interface_event = async {
                match &mut interfaces {
                    Some(events) => events.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = vpn.ctx.cancel.cancelled() => break,
                () = watch.changed() => is_due = true,
                () = vpn.next_hops.changed() => {
                    let changed = vpn.next_hops.refresh().await;
                    if !changed.is_empty() {
                        let mut keys = std::mem::take(&mut vpn.waiting);
                        keys.extend(vpn.imported.keys().cloned());
                        for key in keys {
                            vpn.import(&key).await?;
                        }
                        vpn.tell_kernel().await;
                    }
                }
                Ok(()) = policies.changed() => {
                    let mut keys = std::mem::take(&mut vpn.waiting);
                    keys.extend(vpn.imported.keys().cloned());
                    for key in keys {
                        vpn.import(&key).await?;
                    }
                }
                (_, event) = next_event(&vpn.ctx.channel, &vpn.second) => match event {
                    Some(RouteEvent::RouteChanged { prefix, new, .. }) => vpn.export(prefix, new),
                    Some(_) => {}
                    None => break,
                },
                event = interface_event => match event {
                    Some(()) => if vpn.set_up().await {
                        vpn.redo().await?;
                    },
                    None => interfaces = None,
                },
                _ = retry.tick(), if vpn.problem.is_some() || vpn.tunnel.is_some() => {
                    if vpn.set_up().await {
                        vpn.redo().await?;
                    } else {
                        vpn.tell_kernel().await;
                    }
                    if let Some(problem) = &vpn.problem {
                        warn!(protocol = %vpn.cfg.name, "{problem}");
                    }
                }
                cmd = cmd_rx.recv() => match cmd {
                    Some(ProtoCmd::GetStatus(reply)) => {
                        let _ = reply.send(vpn.status(since));
                    }
                    Some(ProtoCmd::Reload(reply)) => {
                        let _ = reply.send(Ok(()));
                    }
                    Some(ProtoCmd::Shutdown) | None => break,
                },
            }
        }
        if let Some(mut tunnel) = vpn.tunnel {
            tunnel.entries.clear(&*vpn.ctx.kernel).await;
            vpn.ctx.overlay.set_gateway(&vpn.device, None);
        }
        if let Some(second) = vpn.second {
            second.detach().await?;
        }
        vpn.ctx.channel.detach().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
