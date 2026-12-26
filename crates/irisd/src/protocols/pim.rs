//! Starts PIM and MSDP.

use std::time::Duration;

use ipnet::IpNet;
use iris_config::more::{MoreProtoConfig, PimSettings};
use iris_core::{ChannelSettings, Protocol};
use iris_pim::{
    InterfaceSettings as PimInterface, MsdpSettings, PeerSettings, PimConfig, PimProtocol,
    QuerierSettings, Settings as PimEngine,
};
use iris_types::AddrFamily;

pub fn build(
    cfg: &MoreProtoConfig,
    c: &PimSettings,
    mut channels: Vec<ChannelSettings>,
) -> Box<dyn Protocol> {
    let name = cfg.name.clone();
    let channel = channels.remove(0);
    Box::new(PimProtocol::new(PimConfig {
        name,
        settings: pim(c, channel.family == AddrFamily::Ipv6),
        table: channel.table,
        msdp: c.msdp.as_ref().map(|m| MsdpSettings {
            address: m.address,
            originator: m.originator.unwrap_or(m.address),
            peers: m
                .peers
                .iter()
                .map(|p| PeerSettings {
                    address: p.address,
                    mesh: p.mesh_group.clone(),
                    is_default: p.is_default,
                    auth: p.auth.clone(),
                })
                .collect(),
        }),
    }))
}

fn pim(c: &PimSettings, is_v6: bool) -> PimEngine {
    let seconds = |n: u16| Duration::from_secs(n.into());
    let net = |text: &str| text.parse::<IpNet>().expect("valid");
    let everything = net(if is_v6 { "ff00::/8" } else { "224.0.0.0/4" });
    let points = c.points.iter().flat_map(|(address, ranges)| {
        let all = ranges.is_empty().then_some(everything);
        let ranges = ranges.iter().map(|range| IpNet::from(*range)).chain(all);
        ranges.map(|range| (range, *address))
    });
    let mut source_specific: Vec<IpNet> = c.source_specific.iter().map(|n| (*n).into()).collect();
    if source_specific.is_empty() {
        source_specific = if is_v6 {
            // ff3x::/32 in every scope (RFC 4607)
            (0..16)
                .map(|scope| net(&format!("ff3{scope:x}::/32")))
                .collect()
        } else {
            vec![net("232.0.0.0/8")]
        };
    }
    let interfaces = c.interfaces.iter().map(|i| PimInterface {
        pattern: i.pattern.clone(),
        priority: i.priority,
        hello_interval: i.hello_interval,
        passive: i.passive,
        querier: i.querier.as_ref().map(|q| QuerierSettings {
            version: q.version,
            query_interval: seconds(q.query_interval),
            response_interval: seconds(q.response_interval),
            robustness: q.robustness,
            last_member_interval: seconds(q.last_member_interval),
        }),
    });
    PimEngine {
        is_v6,
        points: points.collect(),
        source_specific,
        interfaces: interfaces.collect(),
        join_interval: seconds(c.join_interval),
        keepalive: seconds(c.keepalive),
        is_direct: c.shortest_path,
        register_source: c.register_source,
    }
}
