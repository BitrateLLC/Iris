//! What links are like, for traffic engineering (RFC 5305 3, RFC 5307, RFC 7308, RFC 8570)

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use iris_core::{NOT_RESERVABLE, TeEnd, TeLink, TeNetwork};
use iris_types::te::{Groups, read_groups, write_groups};

use crate::engine::{Circuit, Engine, nearest};
use crate::packet::{BASE, Link, Node, SubTlv};
use crate::sr::is_from_elsewhere;

pub const SUB_GROUP: u8 = 3;
pub const SUB_LOCAL: u8 = 6;
const SUB_REMOTE: u8 = 8;
const SUB_BANDWIDTH: u8 = 9;
const SUB_RESERVABLE: u8 = 10;
const SUB_FREE: u8 = 11;
pub const SUB_GROUPS: u8 = 14;
pub const SUB_METRIC: u8 = 18;
pub const SUB_DELAY: u8 = 34;

/// There are only three bytes for it.
pub fn short_metric(metric: u32) -> [u8; 3] {
    let [_, a, b, c] = metric.min(0xff_ffff).to_be_bytes();
    [a, b, c]
}

fn read_link(from: Ipv4Addr, to: TeEnd, link: &Link) -> TeLink {
    let mut out = TeLink {
        from,
        to,
        local: None,
        remote: None,
        metric: link.metric,
        free: NOT_RESERVABLE,
        groups: Groups::new(),
    };
    let ip = |value: &[u8]| {
        let ip = value.first_chunk::<4>();
        ip.map(|ip| IpAddr::V4(Ipv4Addr::from(*ip)))
    };
    for (kind, value) in &link.subs {
        match *kind {
            SUB_LOCAL => out.local = ip(value),
            SUB_REMOTE => out.remote = ip(value),
            SUB_FREE => {
                let values = value.as_chunks::<4>().0;
                for (free, bytes) in out.free.iter_mut().zip(values) {
                    *free = f32::from_be_bytes(*bytes);
                }
            }
            SUB_GROUP | SUB_GROUPS => out.groups.extend(read_groups(value)),
            SUB_METRIC => {
                if let [a, b, c] = value[..] {
                    out.metric = u32::from_be_bytes([0, a, b, c]);
                }
            }
            _ => {}
        }
    }
    out
}

impl Engine {
    /// The sub-TLVs of a link of ours
    pub(crate) fn link_attributes(&self, circuit: &Circuit, level: usize) -> Vec<SubTlv> {
        let te = &circuit.cfg.te;
        let mut out = Vec::new();
        if self.cfg.traffic_engineering.is_none() || te.is_empty() {
            return out;
        }
        if let Some(address) = circuit.addresses.first() {
            out.push((SUB_LOCAL, address.octets().to_vec()));
        }
        let mut up = circuit.up(level);
        if let Some((_, adjacency)) = up.next().filter(|_| !circuit.is_lan)
            && let Some(address) = nearest(circuit, adjacency)
        {
            out.push((SUB_REMOTE, address.octets().to_vec()));
        }
        let groups = write_groups(&te.groups);
        if let Some(first) = groups.first_chunk::<4>() {
            out.push((SUB_GROUP, first.to_vec()));
        }
        if groups.len() > 4 {
            out.push((SUB_GROUPS, groups));
        }
        let bandwidth = te.bandwidth.unwrap_or(0) as f32;
        let reservable = te.reservable.map_or(bandwidth, |r| r as f32);
        let free = self.free.get(&circuit.name);
        let free = free.copied().unwrap_or([reservable; 8]);
        out.push((SUB_BANDWIDTH, bandwidth.to_be_bytes().to_vec()));
        out.push((SUB_RESERVABLE, reservable.to_be_bytes().to_vec()));
        let free = free.iter().flat_map(|f| f.to_be_bytes());
        out.push((SUB_FREE, free.collect()));
        if let Some(metric) = te.metric {
            out.push((SUB_METRIC, short_metric(metric).to_vec()));
        }
        if let Some((least, most)) = te.delay {
            let both = [least.to_be_bytes(), most.to_be_bytes()];
            out.push((SUB_DELAY, both.concat()));
        }
        out
    }

    /// The network with what can be reserved in it
    pub fn te_network(&self) -> TeNetwork {
        let mut out = TeNetwork {
            own: self.cfg.traffic_engineering,
            ..TeNetwork::default()
        };
        if out.own.is_none() {
            return out;
        }
        let mut networks: BTreeMap<Node, Ipv4Addr> = BTreeMap::new();
        for level in self.levels.iter().flatten() {
            let address = |node: &Node| level.network.get(node)?.router_id;
            let Some(reached) = level.paths.get(&BASE) else {
                continue;
            };
            for node in reached.keys() {
                let (Some(from), Some(said)) = (address(node), level.network.get(node)) else {
                    continue;
                };
                out.routers.insert(from, from.into());
                let segments = &mut out.segments;
                for (_, reachable) in &said.reachable {
                    let prefix = reachable.prefix;
                    let is_host = prefix.prefix_len() == prefix.max_prefix_len();
                    if is_host && !reachable.is_down && !is_from_elsewhere(&reachable.subs) {
                        segments.hosts.insert(prefix.addr(), from);
                    }
                }
                for (_, link) in said.links.iter().filter(|(t, _)| *t == BASE) {
                    let to = if link.to.circuit == 0 {
                        address(&link.to).map(TeEnd::Router)
                    } else {
                        // It has no address, but has to be told apart from others.
                        let number = networks.len() as u32 + 1;
                        let id = networks.entry(link.to).or_insert(number.into());
                        Some(TeEnd::Network(*id))
                    };
                    if let Some(to) = to {
                        segments.add_link(TeEnd::Router(from), to, link.metric);
                        if let TeEnd::Network(_) = to {
                            segments.add_link(to, TeEnd::Router(from), 0);
                        }
                    }
                    out.links.extend(to.map(|to| read_link(from, to, link)));
                }
            }
        }
        out.links.dedup();
        for level in self.levels.iter().flatten() {
            let address = |system| level.network.get(&Node::router(system))?.router_id;
            level.announced.describe(address, &mut out.segments);
        }
        out
    }
}
