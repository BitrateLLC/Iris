//! The blocks of [`crate::more`]

use std::collections::BTreeSet;

use iris_types::csid::Flavor;
use iris_types::{AddrFamily, Rd};

use super::Writer;
use super::isis::isis;
use super::nhrp::nhrp;
use super::pcep::pcep;
use super::pim::pim;
use super::rift::rift;
use super::rip::rip;
use super::rsvp::rsvp;
use crate::IrisConfig;
use crate::more::{
    EvpnElection, EvpnSettings, L3vpnSettings, MoreKind, MoreProtoConfig, PolicyBinding,
    PolicyPath, PolicySegments,
};

fn targets(w: &mut Writer, key: &str, all: &BTreeSet<u64>) {
    if !all.is_empty() {
        // The same as a route distinguisher but for the kind
        let rd = |t: &u64| Rd(t >> 56 << 48 | t & 0xffff_ffff_ffff);
        let all: Vec<String> = all.iter().map(|t| rd(t).to_string()).collect();
        w.line(format!("{key} {}", all.join(" ")));
    }
}

pub(super) fn more(w: &mut Writer, cfg: &IrisConfig, c: &MoreProtoConfig) {
    match &c.kind {
        MoreKind::L3vpn(vpn) => l3vpn(w, vpn),
        MoreKind::Evpn(evpn) => self::evpn(w, evpn),
        MoreKind::Srpolicy(paths) => sr_policies(w, paths),
        MoreKind::Rsvp(c) => rsvp(w, c),
        MoreKind::Pcep(c) => pcep(w, c),
        MoreKind::Rip(c) => rip(w, c),
        MoreKind::Isis(c) => isis(w, c),
        MoreKind::Nhrp(c) => nhrp(w, c),
        MoreKind::Rift(c) => rift(w, c),
        MoreKind::Pim(settings) => {
            let is_v6 = c.channels.iter().any(|c| c.family == AddrFamily::Ipv6);
            pim(w, settings, is_v6);
        }
    }
    for channel in &c.channels {
        if !c.kind.has_channels() {
            w.line(format!("table {}", channel.table));
            continue;
        }
        w.channel(&channel.table, |w| {
            let default = c.kind.default_preference();
            w.opt("preference", channel.preference, default);
        });
        w.flow(
            cfg,
            (&channel.table, &c.name),
            &channel.import_filter,
            &channel.export_filter,
        );
    }
}

fn both_targets(w: &mut Writer, import: &BTreeSet<u64>, export: &BTreeSet<u64>) {
    if import == export {
        targets(w, "target", import);
    } else {
        targets(w, "receive-target", import);
        targets(w, "send-target", export);
    }
}

fn evpn(w: &mut Writer, c: &EvpnSettings) {
    w.some("as", c.asn);
    if !c.interfaces.is_empty() {
        w.line(format!("interface {}", c.interfaces.join(" ")));
    }
    w.flag("advertise-gateway", c.advertise_gateway);
    w.flag("multicast-proxy", c.proxy);
    w.flag("without-tunnels", c.without_tunnels);
    for (vni, n) in &c.networks {
        let kind = if n.mpls.is_some() { "network" } else { "vni" };
        w.block(&format!("{kind} {vni}"), |w| {
            w.some("mpls", n.mpls.as_ref());
            w.some("rd", n.rd);
            both_targets(w, &n.import_targets, &n.export_targets);
            w.some("vlan", n.vlan);
        });
    }
    for (interface, s) in &c.segments {
        w.block(&format!("segment {interface}"), |w| {
            w.line(format!("esi {}", s.esi));
            w.flag("single-active", s.single_active);
            match s.election {
                EvpnElection::Modulo => {}
                EvpnElection::HighestWeight => w.line("election highest-weight"),
                EvpnElection::Preference(p) => w.line(format!("election preference {p}")),
            }
        });
    }
}

fn sr_policies(w: &mut Writer, paths: &[PolicyPath]) {
    for all in paths.chunk_by(|a, b| a.policy == b.policy && b.number > a.number) {
        let first = &all[0];
        w.block(&format!("policy {}", first.policy), |w| {
            w.line(format!("color {}", first.color));
            w.line(format!("endpoint {}", first.endpoint));
            if !first.headends.is_empty() {
                let all: Vec<String> = first.headends.iter().map(ToString::to_string).collect();
                w.line(format!("headend {}", all.join(" ")));
            }
            if let Some(binding) = first.binding {
                let only = if first.binding_only { " only" } else { "" };
                w.line(match binding {
                    PolicyBinding::Label(label) => format!("binding {label}{only}"),
                    PolicyBinding::Sid(sid) => format!("binding {sid}{only}"),
                });
            }
            w.flag("drop-if-invalid", first.drop_if_invalid);
            for path in all {
                let name = path.name.as_ref().map(|n| format!(" {n}"));
                w.block(&format!("path{}", name.unwrap_or_default()), |w| {
                    w.opt("preference", path.preference, 100);
                    if let Some(computed) = &path.computed {
                        let kind = if computed.srv6 { "srv6" } else { "labels" };
                        w.line(format!("pce {kind}"));
                        super::te::link_groups(w, &computed.groups);
                    }
                    for (weight, segments) in &path.lists {
                        let segments: Vec<String> = match segments {
                            PolicySegments::Labels(all) => all.iter().map(u32::to_string).collect(),
                            PolicySegments::Sids(all) => {
                                let mut out: Vec<_> =
                                    all.iter().map(|s| s.address.to_string()).collect();
                                if let Some((behavior, structure)) = all[0].kind {
                                    let flavor = match behavior {
                                        Flavor::END_WITH_NEXT => "next-csid",
                                        _ => "replace-csid",
                                    };
                                    out.push(format!("{flavor} {structure}"));
                                }
                                out
                            }
                        };
                        let weight = match weight {
                            1 => String::new(),
                            weight => format!(" weight {weight}"),
                        };
                        w.line(format!("segments {}{weight}", segments.join(" ")));
                    }
                });
            }
        });
    }
}

fn l3vpn(w: &mut Writer, c: &L3vpnSettings) {
    w.line(format!("rd {}", c.rd));
    both_targets(w, &c.import_targets, &c.export_targets);
    w.some("srv6-sid", c.sid.as_ref().map(|s| s.address));
    w.some("vxlan", c.vxlan.as_ref());
    w.flag("without-tunnels", c.without_tunnels);
}
