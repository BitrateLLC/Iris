//! Ethernet networks that reach over several routers (RFC 7432) through VXLAN (RFC 8365) or MPLS:
//! the kernel says which hosts are here, BGP where the others are.
//!
//! Nobody has to flood packets to find out, and hosts can move from one router to another.
//! Routing between networks in one step on both ends (RFC 9135) needs a VRF with `l3vpn`.

mod labels;
mod multicast;
mod network;
mod segment;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use ipnet::IpNet;
use iris_core::{
    NextHops, OverlayRoute, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext,
    VrfGateway,
};
use iris_rib::ChannelConfig;
use iris_sys::SysError;
use iris_sys::bridge::{BridgeFilter, Entries, Ethernet, FdbEntry, LabelPorts, LinkKind};
use iris_types::{OverlayKey, ProtoClass, Rd, interface_matches};
use tokio::sync::mpsc;
use tracing::{info, warn};

use labels::Tunnels;
use multicast::{Plan, Proxy};
use network::{Host, Network, Remote, Tunnel};
pub use segment::{Election, SegmentConfig};
use segment::{Segment, Shared};

/// How long to wait for more changes
const SETTLE: Duration = Duration::from_millis(50);
/// How long to look at everything again if the kernel does not say that something has changed
const RESCAN: Duration = Duration::from_secs(30);

/// How long to wait for the address of somebody on the way
const RETRY: Duration = Duration::from_secs(1);

/// Frames get these marks: from here on for each router that shares a link, and from there on for
/// each shared link. The first two bytes say `Ir`.
const ROUTER_MARKS: u32 = 0x4972_0001;
const SEGMENT_MARKS: u32 = 0x4972_8000;

/// What the configuration says about a network
#[derive(Debug, Clone, Default)]
pub struct NetworkConfig {
    pub rd: Option<Rd>,
    pub import_targets: BTreeSet<u64>,
    pub export_targets: BTreeSet<u64>,
    /// In a bridge with several networks
    pub vlan: Option<u16>,
    /// One end of a cable, if it uses MPLS instead of VXLAN
    pub mpls: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EvpnConfig {
    pub name: String,
    pub table: String,
    /// Patterns for the VXLAN devices to use; empty: all
    pub interfaces: Vec<String>,
    /// Route targets of networks that have none are this and their number.
    pub asn: Option<u32>,
    /// By VNI
    pub networks: BTreeMap<u32, NetworkConfig>,
    /// Tell others the addresses of this router in the networks.
    pub advertise_gateway: bool,
    /// Send labeled packets to neighbors even if no tunnel leads there.
    pub without_tunnels: bool,
    /// Say who wants which packets for many receivers.
    pub proxy: bool,
    /// Links that other routers share, by interface
    pub segments: BTreeMap<String, SegmentConfig>,
}

/// `<AS:number>`
fn target(asn: u32, number: u32) -> u64 {
    match u16::try_from(asn) {
        Ok(asn) => 2 << 48 | u64::from(asn) << 32 | u64::from(number),
        Err(_) => 0x0202 << 48 | u64::from(asn) << 16 | u64::from(number as u16),
    }
}

pub struct EvpnProtocol {
    cfg: EvpnConfig,
}

impl EvpnProtocol {
    pub fn new(cfg: EvpnConfig) -> Self {
        Self { cfg }
    }
}

struct Evpn {
    cfg: EvpnConfig,
    ctx: ProtocolContext,
    /// By VNI
    networks: BTreeMap<u32, Network>,
    /// What other routers have been told
    told: BTreeMap<OverlayKey, OverlayRoute>,
    entries: Entries,
    segments: BTreeMap<String, Segment>,
    /// Those of [`Self::segments`] for which this router sends packets for everybody, by network
    led: BTreeSet<(u32, u32)>,
    proxy: Proxy,
    tunnels: Tunnels,
    filter: BridgeFilter,
    label_ports: LabelPorts,
    problem: Option<String>,
}

/// What there is for a network in this router
struct Place {
    tunnel: Tunnel,
    port: u32,
    bridge: u32,
    local: IpAddr,
}

impl Evpn {
    /// Finds out which networks there are.
    fn find_networks(&mut self, eth: &Ethernet) {
        let mut found = BTreeMap::new();
        let mut places = BTreeMap::new();
        self.problem = None;
        for (vni, cfg) in &self.cfg.networks {
            let Some(name) = &cfg.mpls else {
                continue;
            };
            let link = eth.link_named(name).filter(|l| l.up);
            let bridge = link.and_then(|l| l.controller).and_then(|c| eth.link(c));
            let bridge = bridge.filter(|b| b.kind == LinkKind::Bridge);
            let (Some(link), Some(bridge)) = (link, bridge) else {
                self.problem = Some(format!("{name} is not in a bridge"));
                continue;
            };
            let LinkKind::Veth { peer } = link.kind else {
                self.problem = Some(format!("{name} is no `veth` interface"));
                continue;
            };
            let labels = &self.ctx.labels;
            let label = labels.assign(&self.cfg.name, &format!("network {vni}"));
            let place = label.map(|label| Place {
                tunnel: Tunnel::Mpls { peer, label },
                port: link.index,
                bridge: bridge.index,
                local: self.ctx.router_id.into(),
            });
            places.extend(place.map(|p| (*vni, p)));
        }
        for link in &eth.links {
            let LinkKind::Vxlan {
                vni,
                local,
                port,
                learns,
            } = link.kind
            else {
                continue;
            };
            // The device of a VRF is not a network of its own.
            if self.ctx.overlay.leads_to_vrf(vni) {
                continue;
            }
            let patterns = &self.cfg.interfaces;
            let is_ours =
                patterns.is_empty() || patterns.iter().any(|p| interface_matches(p, &link.name));
            if places.contains_key(&vni) {
                continue;
            }
            let bridge = link.controller.and_then(|c| eth.link(c));
            let bridge = bridge.filter(|b| b.kind == LinkKind::Bridge);
            let (true, true, Some(bridge)) = (is_ours, link.up, bridge) else {
                continue;
            };
            let Some(local) = local else {
                self.problem = Some(format!("{} has no `local` address", link.name));
                continue;
            };
            if learns && !self.networks.contains_key(&vni) {
                let name = &link.name;
                warn!(protocol = %self.cfg.name, "{name} should be `nolearning`");
            }
            let place = Place {
                tunnel: Tunnel::Vxlan(port),
                port: link.index,
                bridge: bridge.index,
                local,
            };
            places.insert(vni, place);
        }
        for (vni, place) in places {
            let (Some(bridge), Some(link)) = (eth.link(place.bridge), eth.link(place.port)) else {
                continue;
            };
            let cfg = self.cfg.networks.get(&vni).cloned().unwrap_or_default();
            let automatic = self.cfg.asn.map(|asn| target(asn, vni));
            let targets = |set: &BTreeSet<u64>| {
                let unset = cfg.import_targets.is_empty() && cfg.export_targets.is_empty();
                match automatic {
                    Some(automatic) if unset => [automatic].into(),
                    _ => set.clone(),
                }
            };
            let (import_targets, export_targets) =
                (targets(&cfg.import_targets), targets(&cfg.export_targets));
            if import_targets.is_empty() && export_targets.is_empty() {
                continue;
            }
            // The one that has the IP addresses of this router in the network
            let gateway = match cfg.vlan {
                None => Some(bridge),
                Some(vlan) => eth.links.iter().find(|l| {
                    let parent = bridge.index;
                    l.kind == LinkKind::Vlan { parent, id: vlan }
                }),
            };
            let old = self.networks.remove(&vni);
            if old.is_none() {
                info!(protocol = %self.cfg.name, vni, device = link.name, "network found");
            }
            let mut rd = cfg
                .rd
                .unwrap_or(Rd::of_router(self.ctx.router_id, vni as u16));
            while found.values().any(|n: &Network| n.rd == rd) {
                rd.0 = rd.0 & !0xffff | u64::from((rd.0 as u16).wrapping_add(1));
            }
            let network = Network {
                number: vni,
                tunnel: place.tunnel,
                rd,
                import_targets,
                export_targets,
                vlan: cfg.vlan,
                port: place.port,
                segments: BTreeMap::new(),
                silent: BTreeSet::new(),
                bridge: place.bridge,
                gateway: gateway.map(|g| (g.index, g.mac)),
                vrf: gateway
                    .and_then(|g| g.controller)
                    .and_then(|c| eth.link(c))
                    .map(|l| l.name.clone()),
                local: place.local,
                hosts: old.map(|n| n.hosts).unwrap_or_default(),
            };
            found.insert(vni, network);
        }
        self.networks = found;
        self.find_segments(eth);
        let networks = self.networks.values();
        let wanted = networks.flat_map(|n| n.import_targets.iter().copied());
        let segments = self.segments.values().filter(|s| s.is_up());
        let wanted = wanted.chain(segments.map(|s| s.cfg.esi.target()));
        self.ctx
            .overlay
            .set_wanted(&self.cfg.name, wanted.collect());
    }

    /// Finds the shared links that are there, and the networks on them.
    fn find_segments(&mut self, eth: &Ethernet) {
        for (name, segment) in &mut self.segments {
            let mut ports = BTreeMap::new();
            if let Some(link) = eth.link_named(name).filter(|l| l.up && l.has_carrier) {
                let is_part = |l: &&iris_sys::bridge::EthernetLink| {
                    let is_vlan =
                        matches!(l.kind, LinkKind::Vlan { parent, .. } if parent == link.index);
                    l.up && (l.index == link.index || is_vlan)
                };
                let parts = eth.links.iter().filter(is_part);
                ports.extend(parts.filter_map(|l| Some((l.index, l.controller?))));
            }
            let networks = self.networks.values_mut();
            let bridges: BTreeSet<u32> = networks.map(|n| n.bridge).collect();
            ports.retain(|_, bridge| bridges.contains(bridge));
            for network in self.networks.values_mut() {
                let here = ports.iter().filter(|(_, b)| **b == network.bridge);
                let here = here.map(|(port, _)| (*port, segment.cfg.esi));
                network.segments.extend(here);
            }
            segment.set_ports(ports);
        }
    }

    /// Decides for which shared links this router sends packets for everybody, and what may not
    /// leave through them.
    fn elect(&mut self, shared: &Shared, remotes: &BTreeMap<u32, Remote>) -> BridgeFilter {
        let mut filter = BridgeFilter::default();
        self.led.clear();
        let mut neighbors = BTreeSet::new();
        for (i, (_, segment)) in self.segments.iter().enumerate() {
            let esi = segment.cfg.esi;
            for network in self.networks.values_mut() {
                let here = segment.ports.iter().filter(|(_, b)| **b == network.bridge);
                for (port, _) in here {
                    let remote = &remotes[&network.number];
                    let number = network.vlan.map_or(network.number, u32::from);
                    let who = (network.local, number);
                    if shared.is_leader(segment, who, |r| remote.has_link(esi, r)) {
                        self.led.insert((network.number, *port));
                    } else {
                        let is_single = segment.cfg.single_active;
                        filter.blocked.insert((network.port, *port, is_single));
                        if is_single {
                            filter.blocked.insert((*port, network.port, true));
                            network.silent.insert(*port);
                        }
                    }
                    // What comes from the link must not go back there.
                    match network.tunnel {
                        Tunnel::Vxlan(udp) => {
                            let others = shared.neighbors(esi).into_iter();
                            neighbors.extend(others.map(|router| (router, udp, *port)));
                        }
                        Tunnel::Mpls { .. } => {
                            filter.marked.insert((SEGMENT_MARKS + i as u32, *port));
                        }
                    }
                }
            }
        }
        let mut routers: Vec<IpAddr> = neighbors.iter().map(|(router, ..)| *router).collect();
        routers.dedup();
        for (router, udp, port) in neighbors {
            let number = routers.iter().position(|r| *r == router).unwrap_or(0);
            let mark = ROUTER_MARKS + number as u32;
            filter.marks.insert((router, udp), mark);
            filter.marked.insert((mark, port));
        }
        filter
    }

    /// The label for frames from a shared link, if there is a network over MPLS on it
    fn segment_label(&self, segment: &Segment) -> Option<u32> {
        let is_mpls = |n: &Network| matches!(n.tunnel, Tunnel::Mpls { .. });
        let mut here = self.networks.values().filter(|n| is_mpls(n));
        let esi = segment.cfg.esi;
        if !here.any(|n| n.has_segment(esi)) {
            return None;
        }
        let labels = &self.ctx.labels;
        labels.assign(&self.cfg.name, &format!("segment {esi}"))
    }

    /// Says that this router is on its shared links.
    fn segment_routes(&self) -> Vec<(OverlayKey, OverlayRoute)> {
        let mut out = Vec::new();
        for segment in self.segments.values().filter(|s| s.is_up()) {
            let esi = segment.cfg.esi;
            let here = self.networks.values().filter(|n| n.has_segment(esi));
            let here: Vec<_> = here.collect();
            let Some(first) = here.first() else {
                continue;
            };
            let targets = here.iter().flat_map(|n| n.export_targets.iter().copied());
            let targets = targets.collect();
            let about = (first.local, &targets);
            let label = self.segment_label(segment);
            out.extend(segment.routes(&self.cfg.name, self.ctx.router_id, about, label));
        }
        out
    }

    /// When to look at everything again if nothing happens
    fn pause(&self) -> Duration {
        let segments = self.segments.values().filter_map(Segment::waits);
        let retry = self.tunnels.is_waiting.then_some(RETRY);
        let all = segments.chain(retry).chain(self.proxy.next());
        all.min().map_or(RESCAN, |t| t.min(RESCAN))
    }

    /// Brings everything into line with what the kernel and other routers say.
    async fn sync(&mut self) -> Result<(), SysError> {
        let eth = self.ctx.kernel.ethernet().await?;
        self.find_networks(&eth);
        let addresses = if self.cfg.advertise_gateway {
            self.ctx.kernel.list_interfaces().await?
        } else {
            Vec::new()
        };
        let routes = self.ctx.overlay.find(|key, route| {
            let is_about_networks = matches!(
                key,
                OverlayKey::Mac { .. }
                    | OverlayKey::Multicast { .. }
                    | OverlayKey::EthernetAd { .. }
                    | OverlayKey::EthernetSegment { .. }
                    | OverlayKey::Listener { .. }
                    | OverlayKey::SegmentListener { .. }
            );
            is_about_networks && *route.route.source.proto_name != *self.cfg.name
        });
        let shared = Shared::new(&routes);
        let remotes = self.networks.iter();
        let remotes = remotes.map(|(vni, n)| (*vni, Remote::new(n, &routes)));
        let remotes: BTreeMap<u32, Remote> = remotes.collect();
        let filter = self.elect(&shared, &remotes);
        // Before others know that this router has the link
        let mut result = Ok(());
        if filter != self.filter {
            let name = &self.cfg.name;
            result = self.ctx.kernel.filter_bridges(name, &filter).await;
            if result.is_ok() {
                self.filter = filter;
            }
        }
        let mut labeled = BTreeMap::new();
        let mut plan = Plan::default();
        let mut told = BTreeMap::new();
        let (mut fdb, mut neighbors) = (BTreeSet::new(), BTreeSet::new());
        for (vni, network) in &mut self.networks {
            let vrf = network.vrf.as_deref();
            let vrf: Option<VrfGateway> = vrf.and_then(|vrf| self.ctx.overlay.gateway(vrf));
            let vrf = vrf.filter(|_| matches!(network.tunnel, Tunnel::Vxlan(_)));
            let remote = &remotes[vni];
            for (mac, routers) in network.update_hosts(&eth, remote) {
                warn!(protocol = %self.cfg.name, vni,
                    "{mac} keeps moving between here and {routers}, so there may be two of it: \
                     it is left there");
            }
            let own = addresses
                .iter()
                .find(|i| Some(i.index) == network.gateway.map(|g| g.0));
            let own = own.map(|i| i.addrs.iter().map(|n| IpNet::from(*n).addr()).collect());
            let is_proxy = self.cfg.proxy && matches!(network.tunnel, Tunnel::Vxlan(_));
            told.extend(network.routes(&self.cfg.name, is_proxy, vrf.as_ref(), own));
            if is_proxy {
                let leads = |port| self.led.contains(&(*vni, port));
                let about = (remote, &eth);
                let name = &self.cfg.name;
                told.extend(self.proxy.update(name, network, about, leads, &mut plan));
            }
            let entries = (&mut fdb, &mut neighbors);
            labeled.insert(*vni, network.entries(remote, &shared, &eth, entries));
        }
        told.extend(self.segment_routes());
        result = result.and(self.set_labels(&eth, &shared, &remotes, &labeled).await);

        for (key, route) in &told {
            if self.told.get(key) != Some(route) {
                self.ctx.overlay.update(key.clone(), route.clone());
            }
        }
        for key in self.told.keys().filter(|key| !told.contains_key(key)) {
            self.ctx.overlay.withdraw(key, &self.cfg.name);
        }
        self.told = told;
        let ports = self.networks.values();
        let ports = ports.flat_map(|n| n.segments.keys().copied().chain([n.port]));
        let ports = ports.collect();
        let gateways = self.networks.values().filter_map(|n| n.gateway);
        let gateways = gateways.map(|g| g.0).collect();
        let kernel = &*self.ctx.kernel;
        let devices = (&ports, &gateways);
        let entries = self.entries.set(kernel, &eth, devices, fdb, neighbors);
        let result = result.and(entries.await);
        if self.cfg.proxy {
            let name = &self.cfg.name;
            self.proxy.apply(kernel, name, &eth, plan).await;
        }
        result
    }

    /// Sends and receives frames of the networks over MPLS.
    async fn set_labels(
        &mut self,
        eth: &Ethernet,
        shared: &Shared,
        remotes: &BTreeMap<u32, Remote>,
        hosts: &BTreeMap<u32, BTreeMap<[u8; 6], (IpAddr, u32)>>,
    ) -> Result<(), SysError> {
        let is_mpls = |n: &&Network| matches!(n.tunnel, Tunnel::Mpls { .. });
        let networks: Vec<&Network> = self.networks.values().filter(is_mpls).collect();
        let mut routers = BTreeSet::new();
        for network in &networks {
            routers.extend(remotes[&network.number].routers.keys());
            routers.extend(hosts[&network.number].values().map(|(router, _)| router));
        }
        self.tunnels.update(&self.ctx, eth, routers).await;
        let marks = self.segments.values().enumerate().filter_map(|(i, s)| {
            let label = self.segment_label(s)?;
            Some((label, SEGMENT_MARKS + i as u32))
        });
        let marks = marks.collect();
        let ports = networks.iter().filter_map(|network| {
            let about = (&remotes[&network.number], shared);
            let hosts = &hosts[&network.number];
            self.tunnels.port(network, about, eth, hosts, &marks)
        });
        let new = labels::all(&self.ctx, eth, ports.collect());
        if new != self.label_ports {
            self.ctx.kernel.set_label_ports(&new).await?;
            self.label_ports = new;
        }
        Ok(())
    }

    /// Leaves nothing behind.
    async fn clear(&mut self) {
        let kernel = &*self.ctx.kernel;
        self.entries.clear(kernel).await;
        self.proxy.clear(kernel, &self.cfg.name).await;
        if self.label_ports != LabelPorts::default() {
            let _ = kernel.set_label_ports(&LabelPorts::default()).await;
        }
        if self.filter != BridgeFilter::default() {
            let none = BridgeFilter::default();
            let _ = kernel.filter_bridges(&self.cfg.name, &none).await;
        }
    }

    fn status(&self, since: SystemTime) -> ProtoStatus {
        let hosts = |kind: fn(&Host) -> bool| {
            let all = self.networks.values().flat_map(|n| n.hosts.values());
            all.filter(|h| kind(h)).count()
        };
        let here = hosts(|h| h.is_here);
        let elsewhere: BTreeSet<_> = self.entries.fdb.iter().map(|e| (e.port, e.mac)).collect();
        let elsewhere = elsewhere
            .iter()
            .filter(|(_, mac)| *mac != FdbEntry::EVERYBODY);
        let routers = self.entries.fdb.iter();
        let routers: BTreeSet<IpAddr> = routers
            .flat_map(|e| e.remote.iter().chain(&e.others).copied())
            .chain(self.tunnels.routers())
            .collect();
        let shared = match self.segments.values().filter(|s| s.is_up()).count() {
            0 => String::new(),
            up => {
                let (all, led) = (self.segments.len(), self.led.len());
                format!(", shared links: {up} of {all} up, leader for {led}")
            }
        };
        ProtoStatus {
            name: self.cfg.name.clone(),
            class: ProtoClass::Evpn,
            table: self.cfg.table.clone(),
            state: match self.problem {
                Some(_) => ProtoState::Start,
                None => ProtoState::Up,
            },
            info: self.problem.clone().unwrap_or_else(|| {
                format!(
                    "networks: {}, routers: {}, hosts here: {here}, elsewhere: {}{shared}",
                    self.networks.len(),
                    routers.len(),
                    elsewhere.count()
                )
            }),
            since,
        }
    }
}

#[async_trait]
impl Protocol for EvpnProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Evpn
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
        let mut events = ctx.kernel.subscribe_neighbor_events();
        let mut watch = ctx.overlay.watch();
        let since = SystemTime::now();
        let segments = self.cfg.segments.iter();
        let segments = segments.map(|(name, cfg)| (name.clone(), Segment::new(cfg.clone())));
        let mut evpn = Evpn {
            segments: segments.collect(),
            led: BTreeSet::new(),
            proxy: Proxy::default(),
            tunnels: Tunnels::new(NextHops::open(&ctx).await, self.cfg.without_tunnels),
            filter: BridgeFilter::default(),
            label_ports: LabelPorts::default(),
            cfg: self.cfg,
            ctx,
            networks: BTreeMap::new(),
            told: BTreeMap::new(),
            entries: Entries::default(),
            problem: None,
        };
        let mut pause = Duration::ZERO;
        loop {
            let kernel_event = async {
                match &mut events {
                    Some(events) => events.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = evpn.ctx.cancel.cancelled() => break,
                () = watch.changed() => {}
                event = kernel_event => if event.is_none() {
                    events = None;
                },
                () = evpn.tunnels.next_hops.changed() => {
                    evpn.tunnels.next_hops.refresh().await;
                }
                () = tokio::time::sleep(pause) => {}
                cmd = cmd_rx.recv() => match cmd {
                    Some(ProtoCmd::GetStatus(reply)) => {
                        let _ = reply.send(evpn.status(since));
                        continue;
                    }
                    Some(ProtoCmd::Reload(reply)) => {
                        let _ = reply.send(Ok(()));
                    }
                    Some(ProtoCmd::Shutdown) | None => break,
                },
            }
            tokio::time::sleep(SETTLE).await;
            if let Some(events) = &mut events {
                while events.try_recv().is_ok() {}
            }
            watch.take();
            if let Err(e) = evpn.sync().await {
                evpn.problem = Some(format!("cannot read or set MAC addresses: {e}"));
            }
            pause = evpn.pause();
        }
        evpn.clear().await;
        evpn.ctx.channel.detach().await?;
        Ok(())
    }
}

type Routes = [(OverlayKey, Arc<OverlayRoute>)];

#[cfg(test)]
mod tests;
