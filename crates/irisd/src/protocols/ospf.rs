//! Starts OSPF.

use anyhow::Result;
use iris_config::{
    IrisConfig, OspfAreaConfig, OspfAreaKind, OspfInterfaceConfig, OspfNetworkType, OspfProtoConfig,
};
use iris_core::{IrisDaemon, Protocol};
use iris_ospf::{OspfConfig, OspfProtocol};

pub fn build(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    o: &OspfProtoConfig,
) -> Result<Box<dyn Protocol>> {
    let roa = Some(daemon.roa_table());
    let in_filter = cfg.build_filter(o.import_filter.as_deref(), roa.clone())?;
    let export_filter = match o.export_filter.as_deref() {
        Some(name) => Some(cfg.build_filter(Some(name), roa)?),
        None => None,
    };
    Ok(Box::new(OspfProtocol::new(OspfConfig {
        name: o.name.clone(),
        table: o.table.clone(),
        preference: o.preference,
        link_state: o.link_state,
        settings: settings(o),
        in_filter,
        export_filter,
    })))
}

fn ospf_area(area: &OspfAreaConfig) -> iris_ospf::AreaConfig {
    let ranges = area.ranges.iter().map(|r| iris_ospf::Range {
        prefix: r.prefix.into(),
        cost: r.cost,
        advertise: !r.hide,
    });
    let interface = |i: &OspfInterfaceConfig| iris_ospf::InterfaceConfig {
        name: i.name.clone(),
        network_type: i.network_type.map(|kind| match kind {
            OspfNetworkType::Broadcast => iris_ospf::NetworkType::Broadcast,
            OspfNetworkType::PointToPoint => iris_ospf::NetworkType::PointToPoint,
            OspfNetworkType::NonBroadcast => iris_ospf::NetworkType::NonBroadcast,
            OspfNetworkType::PointToMultipoint => iris_ospf::NetworkType::PointToMultipoint,
        }),
        neighbors: i.neighbors.clone(),
        multi_area: i.multi_area,
        cost: i.cost,
        hello_interval: i.hello_interval_secs,
        dead_interval: i.dead_interval_secs,
        priority: i.priority,
        passive: i.passive,
        bfd: i.bfd,
        bfd_strict: i.bfd_strict,
        graceful_shutdown: i.graceful_shutdown,
        ldp_sync: i.ldp_sync,
        auth: i.auth.clone(),
        instance: i.instance,
        te: i.te.clone(),
    };
    let virtual_links =
        area.virtual_links
            .iter()
            .map(|(router, link)| iris_ospf::VirtualLinkConfig {
                router: *router,
                interface: interface(link),
            });
    let networks = area.networks.iter();
    iris_ospf::AreaConfig {
        id: area.id,
        kind: match area.kind {
            OspfAreaKind::Normal => iris_ospf::AreaKind::Normal,
            OspfAreaKind::Stub => iris_ospf::AreaKind::Stub,
            OspfAreaKind::Nssa => iris_ospf::AreaKind::Nssa,
        },
        summary: area.summary,
        default_cost: area.default_cost,
        always_translate: area.always_translate,
        ranges: ranges.collect(),
        networks: networks.map(|(net, cost)| ((*net).into(), *cost)).collect(),
        locators: area.locators.clone(),
        interfaces: area.interfaces.iter().map(interface).collect(),
        virtual_links: virtual_links.collect(),
    }
}

/// What can change while it runs, too
pub fn settings(o: &OspfProtoConfig) -> iris_ospf::Settings {
    iris_ospf::Settings {
        version: match (o.version, o.family) {
            (3, iris_types::AddrFamily::Ipv4) => iris_ospf::Version::V3Ipv4,
            (3, _) => iris_ospf::Version::V3,
            _ => iris_ospf::Version::V2,
        },
        spf_delay: o.spf_delay,
        areas: o.areas.iter().map(ospf_area).collect(),
        stub_router: o.stub_router,
        fast_reroute: o.fast_reroute,
        exports: o.export_filter.is_some(),
        algorithms: o.algorithms.clone(),
        traffic_engineering: o.traffic_engineering,
        segment_routing: o.segment_routing.clone(),
    }
}
