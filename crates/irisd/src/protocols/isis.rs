//! Starts IS-IS.

use std::net::Ipv4Addr;
use std::time::Duration;

use iris_config::more::{IsisMetricStyle, IsisSettings, MoreProtoConfig};
use iris_core::{ChannelSettings, Protocol};
use iris_isis::{
    InterfaceConfig, IsisConfig, IsisProtocol, Levels, MetricStyle, Settings as IsisEngine,
};
use iris_types::AddrFamily;

pub fn build(
    cfg: &MoreProtoConfig,
    c: &IsisSettings,
    channels: Vec<ChannelSettings>,
    router_id: Ipv4Addr,
) -> Box<dyn Protocol> {
    let name = cfg.name.clone();
    Box::new(IsisProtocol::new(IsisConfig {
        name,
        settings: isis(c, &channels, router_id),
        channels,
    }))
}

/// The digits of a router ID, 3 for each part
fn system_id(router_id: Ipv4Addr) -> [u8; 6] {
    let digits = router_id
        .octets()
        .into_iter()
        .flat_map(|part| [part / 100, part / 10 % 10, part % 10]);
    let digits: Vec<u8> = digits.collect();
    std::array::from_fn(|n| digits[2 * n] << 4 | digits[2 * n + 1])
}

fn isis(c: &IsisSettings, channels: &[ChannelSettings], router_id: Ipv4Addr) -> IsisEngine {
    let levels = |(one, two)| Levels { one, two };
    let has = |family| channels.iter().any(|c| c.family == family);
    let interfaces = c.interfaces.iter().map(|i| InterfaceConfig {
        pattern: i.pattern.clone(),
        levels: levels(i.levels.unwrap_or(c.levels)),
        is_link: i.is_link,
        metric: i.metric,
        priority: i.priority,
        hello_interval: i.hello_interval,
        multiplier: i.multiplier,
        passive: i.passive,
        padding: i.padding,
        bfd: i.bfd,
        auth: i.auth.clone(),
        te: i.te.clone(),
    });
    let area_auth = c.area_auth.as_ref().unwrap_or(&c.auth);
    IsisEngine {
        areas: c.areas.clone(),
        system: c.system.unwrap_or(system_id(router_id)),
        levels: levels(c.levels),
        hostname: c.hostname.clone(),
        ipv4: has(AddrFamily::Ipv4),
        ipv6: has(AddrFamily::Ipv6),
        multi_topology: c.multi_topology,
        metric_style: match c.metric_style {
            IsisMetricStyle::Wide => MetricStyle::Wide,
            IsisMetricStyle::Narrow => MetricStyle::Narrow,
            IsisMetricStyle::Both => MetricStyle::Both,
        },
        interfaces: interfaces.collect(),
        auth: [area_auth.clone(), c.auth.clone()],
        overload: c.overload,
        overload_at_start: Duration::from_secs(c.overload_at_start.into()),
        lifetime: c.lifetime,
        refresh: c.refresh,
        lsp_size: c.lsp_size,
        leak: c.leak.iter().map(|net| (*net).into()).collect(),
        traffic_engineering: c.traffic_engineering,
        router_id,
        segment_routing: c.segment_routing.clone(),
        algorithms: c.algorithms.clone(),
        locators: c.locators.clone(),
        fast_reroute: c.fast_reroute,
        spf_delay: c.spf_delay,
    }
}
