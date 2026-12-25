//! Networks over MPLS (RFC 7432): each router has a label for a network, and one for each shared
//! link. Frames get to the router through a tunnel, such as one of LDP.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

use iris_core::{NextHops, ProtocolContext};
use iris_sys::bridge::{Ethernet, LabelPort, LabelPorts, LabelWay, LinkKind};
use tracing::debug;

use crate::network::{Network, Remote, Tunnel};
use crate::segment::Shared;

/// The ways to other routers
pub struct Tunnels {
    pub next_hops: NextHops,
    known: BTreeMap<IpAddr, LabelWay>,
    needs_none: bool,
    /// The kernel looks for the address of somebody on the way.
    pub is_waiting: bool,
}

/// Makes the kernel look for the MAC address of somebody on a link.
fn ask(ip: IpAddr) {
    let any: IpAddr = match ip {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    // The discard service: whoever gets this ignores it.
    let sent = UdpSocket::bind((any, 0)).and_then(|s| s.send_to(&[], (ip, 9)));
    if let Err(e) = sent {
        debug!(%ip, "cannot send to the next hop: {e}");
    }
}

impl Tunnels {
    pub fn new(next_hops: NextHops, needs_none: bool) -> Self {
        Self {
            needs_none,
            next_hops,
            known: BTreeMap::new(),
            is_waiting: false,
        }
    }

    /// Finds the ways to these routers.
    pub async fn update(
        &mut self,
        ctx: &ProtocolContext,
        eth: &Ethernet,
        routers: BTreeSet<IpAddr>,
    ) {
        self.known.clear();
        self.is_waiting = false;
        for router in routers {
            let Some(way) = self.next_hops.way(router).await else {
                continue;
            };
            let Some(hop) = way
                .hops
                .first()
                .filter(|_| way.is_tunnel || self.needs_none)
            else {
                continue;
            };
            let link = hop.interface.as_ref().and_then(|name| eth.link_named(name));
            let (Some(link), true) = (link, hop.segments.is_empty()) else {
                continue;
            };
            let gateway = hop.gateway.unwrap_or(router);
            let mac = ctx.kernel.neighbor_mac(link.index, gateway).await;
            let (Ok(Some(mac)), Some(source)) = (mac, link.mac) else {
                self.is_waiting = true;
                ask(gateway);
                continue;
            };
            let way = LabelWay {
                interface: link.index,
                source,
                gateway: mac,
                labels: hop.labels.clone(),
            };
            self.known.insert(router, way);
        }
    }

    pub fn routers(&self) -> impl Iterator<Item = IpAddr> {
        self.known.keys().copied()
    }

    /// The way with more labels at the end
    fn way(&self, router: IpAddr, labels: &[u32]) -> Option<LabelWay> {
        let mut way = self.known.get(&router)?.clone();
        way.labels.extend(labels);
        Some(way)
    }

    /// What the kernel needs for a network. `hosts` says which router they are behind, `marks`
    /// which mark frames from a shared link of this router get by their label.
    pub fn port(
        &self,
        network: &Network,
        (remote, shared): (&Remote, &Shared),
        eth: &Ethernet,
        hosts: &BTreeMap<[u8; 6], (IpAddr, u32)>,
        marks: &BTreeMap<u32, u32>,
    ) -> Option<LabelPort> {
        let Tunnel::Mpls { peer, label } = network.tunnel else {
            return None;
        };
        let hosts = hosts.iter();
        let hosts = hosts.filter_map(|(mac, (router, label))| {
            let way = self.way(*router, &[*label])?;
            Some((*mac, way))
        });
        let everybody = remote.routers.iter();
        let everybody = everybody.filter_map(|(router, f)| self.way(*router, &[f.label]));
        let from_port = network.segments.iter().filter_map(|(port, esi)| {
            let ways = remote.routers.iter().filter_map(|(router, flood)| {
                let access = shared.access(*esi, *router).filter(|a| a.label != 0);
                let more = access.map(|a| a.label);
                let labels: Vec<u32> = [flood.label].into_iter().chain(more).collect();
                self.way(*router, &labels)
            });
            Some((eth.link(*port)?.name.clone(), ways.collect()))
        });
        Some(LabelPort {
            port: network.port,
            peer,
            label,
            hosts: hosts.collect(),
            everybody: everybody.collect(),
            from_port: from_port.collect(),
            marks: marks.clone(),
        })
    }
}

/// All together, with the links where labeled packets may come in
pub fn all(ctx: &ProtocolContext, eth: &Ethernet, ports: Vec<LabelPort>) -> LabelPorts {
    if ports.is_empty() {
        return LabelPorts::default();
    }
    let is_uplink = |l: &&iris_sys::bridge::EthernetLink| {
        let is_simple = !matches!(l.kind, LinkKind::Bridge | LinkKind::Vxlan { .. });
        let is_other = ports.iter().all(|p| p.port != l.index && p.peer != l.index);
        l.up && l.name != "lo" && is_simple && is_other && ctx.labels.accepts(&l.name)
    };
    let uplinks = eth.links.iter().filter(is_uplink).map(|l| l.index);
    LabelPorts {
        uplinks: uplinks.collect(),
        ports,
    }
}
