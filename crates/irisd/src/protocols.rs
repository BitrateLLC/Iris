//! Starts the protocols of a configuration. All but the simplest can be left out when Iris is
//! compiled: each of them has a feature with the name of its block in the configuration.

#[cfg(feature = "aggregate")]
mod aggregate;
#[cfg(feature = "babel")]
mod babel;
#[cfg(feature = "bfd")]
mod bfd;
#[cfg(feature = "bgp")]
mod bgp;
#[cfg(feature = "bmp")]
mod bmp;
#[cfg(feature = "evpn")]
mod evpn;
#[cfg(feature = "flowspec")]
mod flowspec;
#[cfg(feature = "isis")]
mod isis;
#[cfg(feature = "l3vpn")]
mod l3vpn;
#[cfg(feature = "ldp")]
mod ldp;
#[cfg(feature = "mrt")]
mod mrt;
#[cfg(feature = "nhrp")]
mod nhrp;
#[cfg(feature = "ospf")]
mod ospf;
#[cfg(feature = "pcep")]
mod pcep;
#[cfg(feature = "pim")]
mod pim;
#[cfg(feature = "radv")]
mod radv;
#[cfg(feature = "rift")]
mod rift;
#[cfg(feature = "rip")]
mod rip;
#[cfg(feature = "rpki")]
mod rpki;
#[cfg(feature = "rsvp")]
mod rsvp;
#[cfg(feature = "sr-policy")]
mod sr_policy;
#[cfg(feature = "vrrp")]
mod vrrp;

use std::time::Duration;

use anyhow::{Context, Result};
use iris_config::{IrisConfig, ProtocolConfig, more};
use iris_core::{ChannelSettings, InVrf, IrisDaemon, Protocol};
use iris_direct::DirectProtocol;
use iris_kernel::KernelProtocol;
use iris_pipe::PipeProtocol;
use iris_static::{StaticProtocol, StaticRouteSpec};
use iris_types::Vrf;

/// The blocks whose protocols are part of this program
const COMPILED: &[&str] = &[
    "direct",
    "kernel",
    "pipe",
    "static",
    #[cfg(feature = "aggregate")]
    "aggregate",
    #[cfg(feature = "babel")]
    "babel",
    #[cfg(feature = "bfd")]
    "bfd",
    #[cfg(feature = "bgp")]
    "bgp",
    #[cfg(feature = "bmp")]
    "bmp",
    #[cfg(feature = "evpn")]
    "evpn",
    #[cfg(feature = "flowspec")]
    "flowspec",
    #[cfg(feature = "isis")]
    "isis",
    #[cfg(feature = "l3vpn")]
    "l3vpn",
    #[cfg(feature = "ldp")]
    "ldp",
    #[cfg(feature = "mrt")]
    "mrt",
    #[cfg(feature = "nhrp")]
    "nhrp",
    #[cfg(feature = "ospf")]
    "ospf",
    #[cfg(feature = "pcep")]
    "pcep",
    #[cfg(feature = "pim")]
    "pim",
    #[cfg(feature = "radv")]
    "radv",
    #[cfg(feature = "rift")]
    "rift",
    #[cfg(feature = "rip")]
    "rip",
    #[cfg(feature = "rpki")]
    "rpki",
    #[cfg(feature = "rsvp")]
    "rsvp",
    #[cfg(feature = "sr-policy")]
    "sr-policy",
    #[cfg(feature = "vrrp")]
    "vrrp",
];

/// Whether this program has everything that the configuration needs.
pub fn check(cfg: &IrisConfig) -> Result<()> {
    check_for(cfg, COMPILED)
}

fn check_for(cfg: &IrisConfig, compiled: &[&str]) -> Result<()> {
    for p in &cfg.protocols {
        let kinds = [Some(p.kind()), p.uses_bfd().then_some("bfd")];
        if let Some(missing) = kinds
            .into_iter()
            .flatten()
            .find(|kind| !compiled.contains(kind))
        {
            anyhow::bail!(
                "`{} {}` needs `{missing}`, which this irisd was compiled without; it has: {}",
                p.kind(),
                p.name(),
                compiled.join(", ")
            );
        }
    }
    Ok(())
}

#[cfg(any(feature = "bgp", feature = "rpki"))]
fn read_key<T>(file: &str, read: impl Fn(&str) -> Result<T, String>) -> Result<T> {
    let text = std::fs::read_to_string(file).with_context(|| format!("cannot read {file}"))?;
    read(&text).map_err(|why| anyhow::anyhow!("{file}: {why}"))
}

/// In bytes per second instead of megabits
#[cfg(any(feature = "pcep", feature = "rsvp"))]
fn bandwidth(megabits: u64) -> f32 {
    megabits as f32 * 125_000.0
}

pub async fn build(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    proto_cfg: &ProtocolConfig,
) -> Result<Box<dyn Protocol>> {
    let protocol = build_anywhere(daemon, cfg, proto_cfg).await?;
    let vrf = proto_cfg.vrf();
    Ok(match vrf {
        Vrf::Any => protocol,
        _ => Box::new(InVrf { protocol, vrf }),
    })
}

/// The options that a protocol can change without a restart
#[cfg_attr(not(feature = "ospf"), allow(unused_variables))]
pub fn options(proto_cfg: &ProtocolConfig) -> Option<iris_core::Options> {
    #[cfg(feature = "ospf")]
    if let ProtocolConfig::Ospf(o) = proto_cfg {
        return Some(std::sync::Arc::new(ospf::settings(o)));
    }
    None
}

async fn build_anywhere(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    proto_cfg: &ProtocolConfig,
) -> Result<Box<dyn Protocol>> {
    let roa = Some(daemon.roa_table());
    match proto_cfg {
        ProtocolConfig::Static(s) => {
            let in_filter = cfg.build_filter(s.import_filter.as_deref(), roa)?;
            let mut specs = Vec::with_capacity(s.routes.len());
            for r in &s.routes {
                let (prefix, dest) = r.to_prefix_and_dest()?;
                specs.push(StaticRouteSpec {
                    prefix,
                    dest,
                    preference: r.preference,
                });
            }
            Ok(Box::new(
                StaticProtocol::new(
                    s.name.clone(),
                    s.table.clone(),
                    s.preference,
                    in_filter,
                    specs,
                )
                .with_keep_filtered(s.keep_filtered)
                .with_import_limit(s.import_limit),
            ))
        }
        ProtocolConfig::Direct(d) => {
            let table = daemon
                .get_table(&d.table)
                .await
                .with_context(|| format!("unknown table '{}'", d.table))?;
            let in_filter = cfg.build_filter(d.import_filter.as_deref(), roa)?;
            Ok(Box::new(DirectProtocol::new(
                d.name.clone(),
                d.table.clone(),
                table.family(),
                d.preference,
                Duration::from_secs(d.scan_interval_secs.max(1)),
                d.interfaces.clone(),
                d.exclude.clone(),
                in_filter,
            )))
        }
        ProtocolConfig::Pipe(p) => {
            let in_filter = cfg.build_filter(p.import_filter.as_deref(), roa.clone())?;
            let out_filter = cfg.build_export_filter(p.export_filter.as_deref(), roa)?;
            Ok(Box::new(
                PipeProtocol::new(
                    p.name.clone(),
                    p.table.clone(),
                    p.peer_table.clone(),
                    in_filter,
                    out_filter,
                )
                .with_transparent(p.transparent),
            ))
        }
        ProtocolConfig::Kernel(k) => {
            let table = daemon
                .get_table(&k.table)
                .await
                .with_context(|| format!("unknown table '{}'", k.table))?;
            let in_filter = cfg.build_filter(k.import_filter.as_deref(), roa.clone())?;
            let out_filter = cfg.build_export_filter(k.export_filter.as_deref(), roa)?;
            Ok(Box::new(
                KernelProtocol::new(
                    k.name.clone(),
                    k.table.clone(),
                    table.family(),
                    k.kernel_table,
                    k.preference,
                    k.learn,
                    k.persist,
                    k.ecmp_limit,
                    in_filter,
                    out_filter,
                )
                .with_metric(k.metric)
                .with_preferred_source(k.preferred_source)
                .with_scan_time_secs(k.scan_time_secs),
            ))
        }

        #[cfg(feature = "aggregate")]
        ProtocolConfig::Aggregator(a) => aggregate::build(daemon, cfg, a),
        #[cfg(feature = "babel")]
        ProtocolConfig::Babel(b) => babel::build(daemon, cfg, b).await,
        #[cfg(feature = "bfd")]
        ProtocolConfig::Bfd(b) => Ok(bfd::build(b)),
        #[cfg(feature = "bgp")]
        ProtocolConfig::Bgp(b) => bgp::build(daemon, cfg, b).await,
        #[cfg(feature = "bmp")]
        ProtocolConfig::Bmp(b) => Ok(bmp::build(b)),
        #[cfg(feature = "flowspec")]
        ProtocolConfig::Flowspec(f) => Ok(flowspec::build(f)),
        #[cfg(feature = "ldp")]
        ProtocolConfig::Ldp(l) => ldp::build(daemon, cfg, l).await,
        #[cfg(feature = "mrt")]
        ProtocolConfig::Mrt(m) => Ok(mrt::build(cfg, m)),
        #[cfg(feature = "ospf")]
        ProtocolConfig::Ospf(o) => ospf::build(daemon, cfg, o),
        #[cfg(feature = "radv")]
        ProtocolConfig::Radv(r) => Ok(radv::build(r)),
        #[cfg(feature = "rpki")]
        ProtocolConfig::Rpki(r) => rpki::build(r),
        #[cfg(feature = "vrrp")]
        ProtocolConfig::Vrrp(v) => Ok(vrrp::build(v)),

        ProtocolConfig::More(more) => build_more(daemon, cfg, more),
        #[allow(unreachable_patterns)]
        _ => anyhow::bail!("this irisd was compiled without `{}`", proto_cfg.kind()),
    }
}

fn build_more(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    more: &more::MoreProtoConfig,
) -> Result<Box<dyn Protocol>> {
    let roa = Some(daemon.roa_table());
    let mut channels = Vec::new();
    for c in &more.channels {
        channels.push(ChannelSettings {
            table: c.table.clone(),
            family: c.family,
            preference: c.preference,
            in_filter: cfg.build_filter(c.import_filter.as_deref(), roa.clone())?,
            out_filter: cfg.build_export_filter(c.export_filter.as_deref(), roa.clone())?,
        });
    }

    match &more.kind {
        #[cfg(feature = "evpn")]
        more::MoreKind::Evpn(c) => Ok(evpn::build(more, c)),
        #[cfg(feature = "isis")]
        more::MoreKind::Isis(c) => Ok(isis::build(more, c, channels, cfg.router_id)),
        #[cfg(feature = "l3vpn")]
        more::MoreKind::L3vpn(c) => Ok(l3vpn::build(more, c, channels)),
        #[cfg(feature = "nhrp")]
        more::MoreKind::Nhrp(c) => Ok(nhrp::build(more, c, channels)),
        #[cfg(feature = "pcep")]
        more::MoreKind::Pcep(c) => Ok(pcep::build(more, c, cfg.router_id)),
        #[cfg(feature = "pim")]
        more::MoreKind::Pim(c) => Ok(pim::build(more, c, channels)),
        #[cfg(feature = "rift")]
        more::MoreKind::Rift(c) => Ok(rift::build(more, c, channels, cfg.router_id)),
        #[cfg(feature = "rip")]
        more::MoreKind::Rip(c) => Ok(rip::build(more, c, channels)),
        #[cfg(feature = "rsvp")]
        more::MoreKind::Rsvp(c) => Ok(rsvp::build(more, c, channels, cfg.router_id)),
        #[cfg(feature = "sr-policy")]
        more::MoreKind::Srpolicy(paths) => Ok(sr_policy::build(more, paths)),

        #[allow(unreachable_patterns)]
        _ => anyhow::bail!("this irisd was compiled without `{}`", more.kind.name()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocols_that_are_left_out_are_refused() {
        let peer = "local as 65001; neighbor 192.0.2.2 as 65002; table main4 { receive all; send nothing; }";
        let check = |text: &str, compiled: &[&str]| {
            let cfg =
                IrisConfig::from_text(&format!("router-id 192.0.2.1; table main4 ipv4; {text}"))
                    .unwrap();
            check_for(&cfg, compiled).map_err(|e| e.to_string())
        };
        let bgp = format!("bgp x {{ {peer} }}");
        assert_eq!(check(&bgp, &["bgp"]), Ok(()));
        let error = check(&bgp, &["static", "rip"]).unwrap_err();
        assert!(error.starts_with("`bgp x` needs `bgp`"), "{error}");
        assert!(error.ends_with("static, rip"), "{error}");
        // Without BFD, nobody would notice that the option does nothing.
        let error = check(&format!("bgp x {{ {peer} bfd; }}"), &["bgp"]).unwrap_err();
        assert!(error.starts_with("`bgp x` needs `bfd`"), "{error}");
        let error = check("sr-policy x { disabled; }", &["bgp"]).unwrap_err();
        assert!(
            error.starts_with("`sr-policy x` needs `sr-policy`"),
            "{error}"
        );
    }

    /// Every protocol has a feature with the name of its block.
    #[test]
    fn everything_is_there_by_default() {
        let manifest = include_str!("../Cargo.toml");
        let (_, features) = manifest.split_once("\ndefault = [\n").unwrap();
        let (default, _) = features.split_once(']').unwrap();
        let default = default.split(',').map(|f| f.trim().trim_matches('"'));
        let default: Vec<_> = default.filter(|f| !f.is_empty()).collect();
        assert_eq!(default.len() + 4, COMPILED.len());
        assert!(default.iter().all(|f| COMPILED.contains(f)));
    }
}
