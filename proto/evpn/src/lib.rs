//! Ethernet networks that reach over several routers (RFC 7432) through VXLAN (RFC 8365): the
//! kernel says which hosts are here, BGP where the others are.
//!
//! Nobody has to flood packets to find out, and hosts can move from one router to another.
//! Routing between networks in one step on both ends (RFC 9135) needs a VRF with `l3vpn`.

mod network;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use ipnet::IpNet;
use iris_core::{
    OverlayRoute, ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext, VrfGateway,
};
use iris_rib::ChannelConfig;
use iris_sys::SysError;
use iris_sys::bridge::{Entries, Ethernet, FdbEntry, LinkKind};
use iris_types::{OverlayKey, ProtoClass, Rd, interface_matches};
use tokio::sync::mpsc;
use tracing::{info, warn};

use network::{Host, Network, Remote};

/// How long to wait for more changes
const SETTLE: Duration = Duration::from_millis(50);
/// How long to look at everything again if the kernel does not say that something has changed
const RESCAN: Duration = Duration::from_secs(30);

/// What the configuration says about a network
#[derive(Debug, Clone, Default)]
pub struct NetworkConfig {
    pub rd: Option<Rd>,
    pub import_targets: BTreeSet<u64>,
    pub export_targets: BTreeSet<u64>,
    /// In a bridge with several networks
    pub vlan: Option<u16>,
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
    problem: Option<String>,
}

impl Evpn {
    /// Finds out which networks there are.
    fn find_networks(&mut self, eth: &Ethernet) {
        let mut found = BTreeMap::new();
        self.problem = None;
        for link in &eth.links {
            let LinkKind::Vxlan { vni, local, learns } = link.kind else {
                continue;
            };
            // The device of a VRF is not a network of its own.
            if self.ctx.overlay.leads_to_vrf(vni) {
                continue;
            }
            let patterns = &self.cfg.interfaces;
            let is_ours =
                patterns.is_empty() || patterns.iter().any(|p| interface_matches(p, &link.name));
            let cfg = self.cfg.networks.get(&vni).cloned().unwrap_or_default();
            let bridge = link.controller.and_then(|c| eth.link(c));
            let bridge = bridge.filter(|b| b.kind == LinkKind::Bridge);
            let (true, true, Some(bridge)) = (is_ours, link.up, bridge) else {
                continue;
            };
            let Some(local) = local else {
                self.problem = Some(format!("{} has no `local` address", link.name));
                continue;
            };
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
                if learns {
                    let name = &link.name;
                    warn!(protocol = %self.cfg.name, "{name} should be `nolearning`");
                }
                info!(protocol = %self.cfg.name, vni, device = link.name, "network found");
            }
            let mut rd = cfg
                .rd
                .unwrap_or(Rd::of_router(self.ctx.router_id, vni as u16));
            while found.values().any(|n: &Network| n.rd == rd) {
                rd.0 = rd.0 & !0xffff | u64::from((rd.0 as u16).wrapping_add(1));
            }
            let network = Network {
                rd,
                import_targets,
                export_targets,
                vlan: cfg.vlan,
                port: link.index,
                bridge: bridge.index,
                gateway: gateway.map(|g| (g.index, g.mac)),
                vrf: gateway
                    .and_then(|g| g.controller)
                    .and_then(|c| eth.link(c))
                    .map(|l| l.name.clone()),
                local,
                hosts: old.map(|n| n.hosts).unwrap_or_default(),
            };
            found.insert(vni, network);
        }
        self.networks = found;
        let networks = self.networks.values();
        let wanted = networks.flat_map(|n| n.import_targets.iter().copied());
        self.ctx
            .overlay
            .set_wanted(&self.cfg.name, wanted.collect());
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
            let is_about_hosts =
                matches!(key, OverlayKey::Mac { .. } | OverlayKey::Multicast { .. });
            let is_ours = *route.route.source.proto_name == *self.cfg.name;
            is_about_hosts && !is_ours && route.is_vxlan()
        });
        let mut told = BTreeMap::new();
        let (mut fdb, mut neighbors) = (BTreeSet::new(), BTreeSet::new());
        for (vni, network) in &mut self.networks {
            let vrf = network.vrf.as_deref();
            let vrf: Option<VrfGateway> = vrf.and_then(|vrf| self.ctx.overlay.gateway(vrf));
            let remote = Remote::new(network, &routes);
            for (mac, routers) in network.update_hosts(&eth, &remote) {
                warn!(protocol = %self.cfg.name, vni,
                    "{mac} keeps moving between here and {routers}, so there may be two of it: \
                     it is left there");
            }
            let own = addresses
                .iter()
                .find(|i| Some(i.index) == network.gateway.map(|g| g.0));
            let own = own.map(|i| i.addrs.iter().map(|n| IpNet::from(*n).addr()).collect());
            let routes = network.routes(&self.cfg.name, *vni, vrf.as_ref(), own);
            told.extend(routes);
            network.entries(&remote, &eth, &mut fdb, &mut neighbors);
        }

        for (key, route) in &told {
            if self.told.get(key) != Some(route) {
                self.ctx.overlay.update(key.clone(), route.clone());
            }
        }
        for key in self.told.keys().filter(|key| !told.contains_key(key)) {
            self.ctx.overlay.withdraw(key, &self.cfg.name);
        }
        self.told = told;
        let ports = self.networks.values().map(|n| n.port).collect();
        let gateways = self.networks.values().filter_map(|n| n.gateway);
        let gateways = gateways.map(|g| g.0).collect();
        let kernel = &*self.ctx.kernel;
        let devices = (&ports, &gateways);
        let entries = self.entries.set(kernel, &eth, devices, fdb, neighbors);
        entries.await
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
        let routers: BTreeSet<IpAddr> = self.entries.fdb.iter().filter_map(|e| e.remote).collect();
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
                    "networks: {}, routers: {}, hosts here: {here}, elsewhere: {}",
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
        let mut evpn = Evpn {
            cfg: self.cfg,
            ctx,
            networks: BTreeMap::new(),
            told: BTreeMap::new(),
            entries: Entries::default(),
            problem: None,
        };
        let mut rescan = tokio::time::interval(RESCAN);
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
                _ = rescan.tick() => {}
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
        }
        evpn.entries.clear(&*evpn.ctx.kernel).await;
        evpn.ctx.channel.detach().await?;
        Ok(())
    }
}

type Routes = [(OverlayKey, Arc<OverlayRoute>)];

#[cfg(test)]
mod tests;
