//! Starts the protocols of [`iris_config::more`].

use std::net::Ipv4Addr;
use std::time::Duration;

use ipnet::IpNet;
use iris_config::more::{
    EvpnElection, IsisMetricStyle, IsisSettings, MoreKind, MoreProtoConfig, PcepLsp, PcepLspKind,
    PimSettings, PolicyBinding, PolicySegments, RiftKey, RiftLevel, RiftSettings, RipSplitHorizon,
    RsvpSettings,
};
use iris_core::{
    Binding, Candidate, ChannelSettings, Computation, Constraints, PolicyKey, Protocol,
    SegmentKind, SegmentList, Segments,
};
use iris_evpn::{Election, EvpnConfig, EvpnProtocol, NetworkConfig, SegmentConfig};
use iris_isis::{
    InterfaceConfig, IsisConfig, IsisProtocol, Levels, MetricStyle, Settings as IsisEngine,
};
use iris_l3vpn::{L3vpnConfig, L3vpnProtocol};
use iris_nhrp::{NhrpConfig, NhrpProtocol, Settings as NhrpEngine};
use iris_pcep::{PcepConfig, PcepProtocol, Setup, Wanted};
use iris_pim::{
    InterfaceSettings as PimInterface, MsdpSettings, PeerSettings, PimConfig, PimProtocol,
    QuerierSettings, Settings as PimEngine,
};
use iris_rift::{
    InterfaceConfig as RiftInterface, Key, RiftConfig, RiftProtocol, Role, Settings as RiftEngine,
};
use iris_rip::{InterfaceSettings, RipConfig, RipProtocol, SplitHorizon};
use iris_rsvp::{ProtectionConfig, RsvpConfig, RsvpProtocol, Settings, Step, TunnelConfig};
use iris_srpolicy::{PathConfig, SrPolicyConfig, SrPolicyProtocol};
use iris_types::AddrFamily;

pub fn build(
    cfg: &MoreProtoConfig,
    mut channels: Vec<ChannelSettings>,
    router_id: Ipv4Addr,
) -> Box<dyn Protocol> {
    let name = cfg.name.clone();
    match &cfg.kind {
        MoreKind::L3vpn(c) => Box::new(L3vpnProtocol::new(L3vpnConfig {
            name,
            rd: c.rd,
            import_targets: c.import_targets.clone(),
            export_targets: c.export_targets.clone(),
            sid: c.sid.clone(),
            vxlan: c.vxlan.clone(),
            without_tunnels: c.without_tunnels,
            channels,
        })),
        MoreKind::Rsvp(c) => Box::new(RsvpProtocol::new(RsvpConfig {
            name,
            settings: rsvp(c, router_id),
            channel: channels.remove(0),
        })),
        MoreKind::Pcep(c) => Box::new(PcepProtocol::new(PcepConfig {
            name,
            table: cfg.table().into(),
            address: c.address,
            servers: c.servers.clone(),
            clients: c.clients.clone(),
            keepalive: c.keepalive,
            router_id,
            accept_initiated: c.accept_initiated,
            wanted: c.lsps.iter().map(pcep_lsp).collect(),
        })),
        MoreKind::Nhrp(c) => {
            let channel = channels.remove(0);
            Box::new(NhrpProtocol::new(NhrpConfig {
                interface: c.interface.clone(),
                source: c.source,
                settings: NhrpEngine {
                    name: name.clone(),
                    is_v6: channel.family == AddrFamily::Ipv6,
                    servers: c.servers.clone(),
                    peers: c.peers.clone(),
                    holding_time: c.holding_time,
                    password: c.password.clone(),
                    is_unique: c.unique,
                    takes_shortcuts: c.shortcut,
                    gives_shortcuts: c.redirect,
                },
                name,
                channel,
            }))
        }
        MoreKind::Pim(c) => {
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
        MoreKind::Rift(c) => Box::new(RiftProtocol::new(RiftConfig {
            name,
            settings: rift(c, &channels, router_id),
            channels,
        })),
        MoreKind::Isis(c) => Box::new(IsisProtocol::new(IsisConfig {
            name,
            settings: isis(c, &channels, router_id),
            channels,
        })),
        MoreKind::Rip(c) => {
            let seconds = |s: u32| Duration::from_secs(s.into());
            let interfaces = c.interfaces.iter().map(|i| InterfaceSettings {
                pattern: i.pattern.clone(),
                metric: i.metric,
                passive: i.passive,
                split_horizon: match i.split_horizon {
                    RipSplitHorizon::Poison => SplitHorizon::Poison,
                    RipSplitHorizon::Quiet => SplitHorizon::Quiet,
                    RipSplitHorizon::Off => SplitHorizon::Off,
                },
                auth: i.auth.clone(),
            });
            Box::new(RipProtocol::new(RipConfig {
                name,
                interfaces: interfaces.collect(),
                update: seconds(c.update),
                timeout: seconds(c.timeout),
                garbage: seconds(c.garbage),
                channel: channels.remove(0),
            }))
        }
        MoreKind::Srpolicy(paths) => {
            let paths = paths.iter().map(|p| {
                let lists = p.lists.iter().map(|(weight, segments)| SegmentList {
                    weight: *weight,
                    segments: match segments {
                        PolicySegments::Labels(all) => Segments::Labels(all.clone()),
                        PolicySegments::Sids(all) => Segments::Sids(all.clone()),
                    },
                });
                let name = p
                    .name
                    .as_ref()
                    .map_or(p.policy.clone(), |name| format!("{}/{name}", p.policy));
                PathConfig {
                    key: PolicyKey {
                        color: p.color,
                        endpoint: p.endpoint,
                    },
                    discriminator: p.number,
                    candidate: Candidate {
                        name: Some(name),
                        preference: p.preference,
                        binding: match p.binding {
                            None => Binding::Any,
                            Some(PolicyBinding::Label(label)) => Binding::Label(label),
                            Some(PolicyBinding::Sid(sid)) => Binding::Sid(sid),
                        },
                        binding_only: p.binding_only,
                        drop_if_invalid: p.drop_if_invalid,
                        lists: lists.collect(),
                        computed: p.computed.as_ref().map(|c| Computation {
                            kind: match c.srv6 {
                                true => SegmentKind::Sids,
                                false => SegmentKind::Labels,
                            },
                            exclude: c.groups.exclude.clone(),
                            include_any: c.groups.include_any.clone(),
                            include_all: c.groups.include_all.clone(),
                        }),
                    },
                    headends: p.headends.clone(),
                }
            });
            Box::new(SrPolicyProtocol::new(SrPolicyConfig {
                name,
                table: cfg.table().into(),
                paths: paths.collect(),
            }))
        }
        MoreKind::Evpn(c) => {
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
    }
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

fn rift(c: &RiftSettings, channels: &[ChannelSettings], router_id: Ipv4Addr) -> RiftEngine {
    let has = |family| channels.iter().any(|c| c.family == family);
    let keys = |all: &[RiftKey]| {
        let all = all.iter().map(|k| Key {
            id: k.id,
            algorithm: k.algorithm,
            secret: k.key.clone(),
        });
        all.collect()
    };
    let interfaces = c.interfaces.iter().map(|i| RiftInterface {
        pattern: i.pattern.clone(),
        metric: i.metric,
        bandwidth: i.bandwidth,
        passive: i.passive,
        bfd: i.bfd,
    });
    RiftEngine {
        system: c.system.unwrap_or(u32::from(router_id).into()),
        hostname: c.hostname.clone(),
        role: match c.level {
            RiftLevel::Auto => Role::Auto,
            RiftLevel::Leaf => Role::Leaf,
            RiftLevel::LeafToLeaf => Role::LeafToLeaf,
            RiftLevel::Top => Role::Top,
            RiftLevel::Number(level) => Role::Level(level),
        },
        pod: c.pod,
        overload: c.overload,
        flood_reduction: c.flood_reduction,
        discard: c.discard,
        holdtime: c.holding_time,
        lifetime: c.lifetime,
        ipv4: has(AddrFamily::Ipv4),
        ipv6: has(AddrFamily::Ipv6),
        interfaces: interfaces.collect(),
        auth: keys(&c.auth),
        origin_auth: keys(&c.origin_auth),
    }
}

/// In bytes per second instead of megabits
fn bandwidth(megabits: u64) -> f32 {
    megabits as f32 * 125_000.0
}

fn pcep_lsp(lsp: &PcepLsp) -> Wanted {
    Wanted {
        name: lsp.name.clone(),
        client: lsp.client,
        from: lsp.from,
        to: lsp.to,
        setup: match lsp.kind {
            PcepLspKind::Rsvp => Setup::Rsvp,
            PcepLspKind::Labels => Setup::Labels,
            PcepLspKind::Srv6 => Setup::Srv6,
        },
        wanted: Constraints {
            bandwidth: bandwidth(lsp.bandwidth),
            priority: lsp.setup,
            exclude: lsp.groups.exclude.clone(),
            include_any: lsp.groups.include_any.clone(),
            include_all: lsp.groups.include_all.clone(),
            avoid: Vec::new(),
        },
        hold: lsp.hold,
        via: lsp.via.clone(),
        color: lsp.color,
        preference: lsp.preference,
    }
}

fn rsvp(c: &RsvpSettings, router_id: Ipv4Addr) -> Settings {
    let tunnels = c.tunnels.iter().map(|t| TunnelConfig {
        name: t.name.clone(),
        to: t.to,
        bandwidth: bandwidth(t.bandwidth),
        setup: t.setup,
        hold: t.hold,
        path: t
            .path
            .iter()
            .map(|hop| Step {
                address: hop.address,
                len: 32,
                loose: hop.loose,
            })
            .collect(),
        ask: t.ask,
        exclude: t.exclude.clone(),
        include_any: t.include_any.clone(),
        include_all: t.include_all.clone(),
        protection: t.protection.map(|p| ProtectionConfig {
            node: p.node,
            bandwidth: p.bandwidth,
        }),
        routes: t.routes.clone(),
    });
    let interfaces = c.interfaces.iter();
    Settings {
        address: c.address.unwrap_or(router_id),
        interfaces: interfaces
            .map(|(pattern, limit)| (pattern.clone(), limit.map(bandwidth)))
            .collect(),
        refresh: Duration::from_secs(c.refresh.into()),
        hello: c.hello.map(|s| Duration::from_secs(s.into())),
        reduce: c.refresh_reduction,
        node_hello: Duration::from_secs(c.node_hello.into()),
        tunnels: tunnels.collect(),
    }
}
