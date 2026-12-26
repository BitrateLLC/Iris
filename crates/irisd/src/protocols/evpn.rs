//! Starts EVPN.

use iris_config::more::{EvpnElection, EvpnSettings, MoreProtoConfig};
use iris_core::Protocol;
use iris_evpn::{Election, EvpnConfig, EvpnProtocol, NetworkConfig, SegmentConfig};

pub fn build(cfg: &MoreProtoConfig, c: &EvpnSettings) -> Box<dyn Protocol> {
    let name = cfg.name.clone();
    let networks = c.networks.iter().map(|(vni, n)| {
        let network = NetworkConfig {
            rd: n.rd,
            import_targets: n.import_targets.clone(),
            export_targets: n.export_targets.clone(),
            vlan: n.vlan,
            mpls: n.mpls.clone(),
        };
        (*vni, network)
    });
    let segments = c.segments.iter().map(|(interface, s)| {
        let segment = SegmentConfig {
            esi: s.esi,
            single_active: s.single_active,
            election: match s.election {
                EvpnElection::Modulo => Election::Modulo,
                EvpnElection::HighestWeight => Election::HighestWeight,
                EvpnElection::Preference(p) => Election::Preference(p),
            },
        };
        (interface.clone(), segment)
    });
    Box::new(EvpnProtocol::new(EvpnConfig {
        name,
        table: cfg.table().into(),
        interfaces: c.interfaces.clone(),
        asn: c.asn,
        networks: networks.collect(),
        advertise_gateway: c.advertise_gateway,
        proxy: c.proxy,
        without_tunnels: c.without_tunnels,
        segments: segments.collect(),
    }))
}
