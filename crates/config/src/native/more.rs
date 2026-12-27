//! The blocks of [`crate::more`]

use std::collections::BTreeSet;

use iris_types::csid::{Flavor, Segment};
use iris_types::{AddrFamily, Esi, Rd, Sid, SidAction, Vrf};

use super::{Args, Block, Builder, NO_TABLE, Result, sid_structure};
use crate::more::{
    EvpnElection, EvpnNetwork, EvpnSegment, EvpnSettings, L3vpnSettings, MoreChannelConfig,
    MoreKind, MoreProtoConfig, PolicyBinding, PolicyComputation, PolicyPath, PolicySegments,
};

/// `<AS:number>` or `<IPv4 address:number>`
fn targets(args: Vec<Args<'_>>) -> Result<BTreeSet<u64>> {
    let mut all = BTreeSet::new();
    for mut a in args {
        while a.peek().is_some() {
            // The same as a route distinguisher, but its kind is one byte. The other is 2.
            let Rd(value) = a.parse("a route target such as 65001:1")?;
            let (kind, number) = (value >> 48, value & 0xffff_ffff_ffff);
            all.insert(kind << 56 | 2 << 48 | number);
        }
        a.done()?;
    }
    Ok(all)
}

/// The targets of routes that are taken, and those to announce with routes
fn both_targets(b: &mut Block<'_>) -> Result<(BTreeSet<u64>, BTreeSet<u64>)> {
    let both = targets(b.take_all("target"))?;
    let mut import = targets(b.take_all("receive-target"))?;
    let mut export = targets(b.take_all("send-target"))?;
    import.extend(&both);
    export.extend(&both);
    Ok((import, export))
}

const VNI: std::ops::RangeInclusive<u64> = 1..=0xff_ffff;

fn segment(s: &mut Block<'_>) -> Result<EvpnSegment> {
    let esi = s.get("esi", |a| {
        a.parse::<Esi>("ten hexadecimal numbers such as 00:01:02:03:04:05:06:07:08:09")
    })?;
    // RFC 7432 5: the first byte says where the rest is from.
    let is_fine = |esi: &Esi| *esi != Esi::NONE && esi.0 != [0xff; 10];
    let Some(esi) = esi.filter(is_fine) else {
        return Err(s.err("needs `esi <number>;`, the same on all routers of the link"));
    };
    let election = s.get("election", |a| {
        Ok(if a.eat("modulo") {
            EvpnElection::Modulo
        } else if a.eat("highest-weight") {
            EvpnElection::HighestWeight
        } else if a.eat("preference") {
            EvpnElection::Preference(a.num(0..=0xffff)?)
        } else {
            return Err(a.err("must be `modulo`, `highest-weight` or `preference <number>`"));
        })
    })?;
    Ok(EvpnSegment {
        esi,
        single_active: s.flag("single-active", false)?,
        election: election.unwrap_or_default(),
    })
}

fn evpn(b: &mut Block<'_>) -> Result<EvpnSettings> {
    let mut c = EvpnSettings {
        asn: b.get("as", |a| a.num(1..=u64::from(u32::MAX)))?,
        advertise_gateway: b.flag("advertise-gateway", false)?,
        proxy: b.flag("multicast-proxy", false)?,
        without_tunnels: b.flag("without-tunnels", false)?,
        ..EvpnSettings::default()
    };
    for mut a in b.take_all("interface") {
        while a.peek().is_some() {
            c.interfaces
                .push(a.word("the name of a VXLAN device")?.into());
        }
        a.done()?;
    }
    let networks = b.take_all("vni").into_iter().map(|a| ("vni", a));
    let over_mpls = b.take_all("network").into_iter().map(|a| ("network", a));
    for (kind, mut a) in networks.chain(over_mpls).collect::<Vec<_>>() {
        let vni: u32 = a.num(VNI)?;
        let mut n = a.block(format!("{kind} {vni}"))?;
        let (import_targets, export_targets) = both_targets(&mut n)?;
        let network = EvpnNetwork {
            rd: n.get("rd", |a| a.parse("a route distinguisher such as 65001:1"))?,
            import_targets,
            export_targets,
            vlan: n.get("vlan", |a| a.num(1..=4094))?,
            mpls: match kind {
                "network" => n.get("mpls", |a| Ok(a.word("the name of an interface")?.into()))?,
                _ => None,
            },
        };
        if kind == "network" && network.mpls.is_none() {
            return Err(n.err("needs `mpls <interface>;`"));
        }
        if c.networks.insert(vni, network).is_some() {
            return Err(n.err("is already there"));
        }
        n.finish()?;
    }
    for mut a in b.take_all("segment") {
        let interface: String = a.word("the name of an interface")?.into();
        let mut s = a.block(format!("segment {interface}"))?;
        let segment = segment(&mut s)?;
        let mut others = c.segments.values();
        if others.any(|o| o.esi == segment.esi) {
            return Err(s.err("has the same `esi` as another one"));
        }
        if c.segments.insert(interface, segment).is_some() {
            return Err(s.err("is already there"));
        }
        s.finish()?;
    }
    if c.asn.is_none() && c.networks.is_empty() {
        return Err(b.err("needs `as <number>;` or a `vni` block"));
    }
    let has_none = |n: &EvpnNetwork| n.import_targets.is_empty() && n.export_targets.is_empty();
    if c.asn.is_none()
        && let Some((vni, _)) = c.networks.iter().find(|(_, n)| has_none(n))
    {
        return Err(b.err(format!("needs `as <number>;` or a `target` for vni {vni}")));
    }
    Ok(c)
}

fn segments(a: &mut Args<'_>) -> Result<PolicySegments> {
    let (mut labels, mut sids) = (Vec::new(), Vec::<Segment>::new());
    let others = ["weight", "next-csid", "replace-csid"];
    while a.peek().is_some_and(|word| !others.contains(&&*word.text)) {
        if a.peek().is_some_and(|word| word.text.contains(':')) {
            sids.push(a.ipv6("a segment is an IPv6 address or a label")?.into());
        } else {
            labels.push(a.num(16..=0xf_ffff)?);
        }
    }
    let behavior = if a.eat("next-csid") {
        Some(Flavor::END_WITH_NEXT)
    } else if a.eat("replace-csid") {
        Some(Flavor::END_WITH_REPLACE)
    } else {
        None
    };
    if let Some(behavior) = behavior {
        let structure = sid_structure(a)?;
        if behavior == Flavor::END_WITH_REPLACE && !matches!(structure.own(), 16 | 32) {
            return Err(a.err("`replace-csid` needs 16 or 32 bits for node and function"));
        }
        if sids.is_empty() {
            return Err(a.err("only SRv6 segments can be compressed"));
        }
        for sid in &mut sids {
            sid.kind = Some((behavior, structure));
        }
    }
    match (labels.is_empty(), sids.is_empty()) {
        (false, true) => Ok(PolicySegments::Labels(labels)),
        (true, false) => Ok(PolicySegments::Sids(sids)),
        (true, true) => Err(a.err("needs labels or SRv6 segments")),
        (false, false) => Err(a.err("cannot have both labels and SRv6 segments")),
    }
}

fn sr_policies(b: &mut Block<'_>) -> Result<Vec<PolicyPath>> {
    let mut paths: Vec<PolicyPath> = Vec::new();
    let mut known = BTreeSet::new();
    for mut a in b.take_all("policy") {
        let policy: String = a.word("a name for the policy")?.into();
        let mut p = a.block(format!("policy {policy}"))?;
        let color = p.get("color", |a| a.num(1..=u64::from(u32::MAX)))?;
        let color = color.ok_or_else(|| p.err("needs `color <number>;`"))?;
        let endpoint = p.get("endpoint", |a| a.ip())?;
        let endpoint = endpoint.ok_or_else(|| p.err("needs `endpoint <address>;`"))?;
        if !known.insert((color, endpoint)) {
            return Err(p.err("has the color and endpoint of another policy"));
        }
        let mut headends = Vec::new();
        for mut a in p.take_all("headend") {
            while a.peek().is_some() {
                headends.push(a.parse("the router ID of another router")?);
            }
            a.done()?;
        }
        let drop_if_invalid = p.flag("drop-if-invalid", false)?;
        let (mut binding, mut binding_only) = (None, false);
        if let Some(mut a) = p.take("binding")? {
            let is_sid = a.peek().is_some_and(|word| word.text.contains(':'));
            binding = Some(match is_sid {
                true => PolicyBinding::Sid(a.ipv6("a binding is an IPv6 address or a label")?),
                false => PolicyBinding::Label(a.num(16..=0xf_ffff)?),
            });
            binding_only = a.eat("only");
            a.done()?;
        }
        let before = paths.len();
        for mut a in p.take_all("path") {
            let name = match a.peek() {
                Some(_) => Some(a.word("a name for the path")?.into()),
                None => None,
            };
            let mut c = a.block("path".into())?;
            let mut lists = Vec::new();
            for mut a in c.take_all("segments") {
                let segments = segments(&mut a)?;
                let weight = if a.eat("weight") {
                    a.num(1..=u64::from(u32::MAX))?
                } else {
                    1
                };
                a.done()?;
                lists.push((weight, segments));
            }
            let srv6 = c.get("pce", |a| {
                const WANT: &str = "`labels` or `srv6`";
                match a.word(WANT)? {
                    "labels" => Ok(false),
                    "srv6" => Ok(true),
                    word => Err(a.invalid(word, WANT)),
                }
            })?;
            let groups = super::te::link_groups(&mut c)?;
            let computed = srv6.map(|srv6| PolicyComputation { srv6, groups });
            if lists.is_empty() == computed.is_none() {
                return Err(
                    c.err("needs either `segments <label or SRv6 segment> ...;` or `pce <kind>;`")
                );
            }
            let preference = c.get("preference", |a| a.num(0..=u64::from(u32::MAX)))?;
            c.finish()?;
            paths.push(PolicyPath {
                policy: policy.clone(),
                color,
                endpoint,
                number: (paths.len() - before) as u32 + 1,
                name,
                preference: preference.unwrap_or(100),
                binding,
                binding_only,
                drop_if_invalid,
                lists,
                computed,
                headends: headends.clone(),
            });
        }
        if !headends.is_empty() && paths[before..].iter().any(|path| path.computed.is_some()) {
            return Err(p.err("cannot have both `headend` and a path from a PCE"));
        }
        if paths.len() == before {
            return Err(p.err("needs a `path` block"));
        }
        p.finish()?;
    }
    Ok(paths)
}

impl Builder {
    pub(super) fn more(
        &mut self,
        kind: &str,
        name: String,
        vrf: Option<Vrf>,
        mut b: Block<'_>,
    ) -> Result<MoreProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let mut channels = Vec::new();
        let settings = self.channels(&mut b)?;
        let families: Vec<AddrFamily> = settings.iter().map(|(t, _)| t.family).collect();
        let kind = match kind {
            "l3vpn" => MoreKind::L3vpn(self.l3vpn(&mut b, &families)?),
            "evpn" => MoreKind::Evpn(evpn(&mut b)?),
            "sr-policy" => MoreKind::Srpolicy(sr_policies(&mut b)?),
            "rsvp" => MoreKind::Rsvp(super::rsvp::rsvp(&mut b)?),
            "pcep" => MoreKind::Pcep(super::pcep::pcep(&mut b)?),
            "rip" | "nhrp" => {
                if families.len() > 1 {
                    return Err(
                        b.err("deals with one address family: use another block for the other")
                    );
                }
                let is_v6 = families.contains(&AddrFamily::Ipv6);
                if kind == "rip" {
                    MoreKind::Rip(super::rip::rip(&mut b, is_v6)?)
                } else {
                    MoreKind::Nhrp(super::nhrp::nhrp(&mut b, is_v6)?)
                }
            }
            "pim" => {
                // It has no routes, but looks up the way to senders.
                let Some(name) = self.table_option(&mut b, "table", None)? else {
                    return Err(b.err("needs a `table <name>;`"));
                };
                let family = self.table_named(&name).map(|t| t.family);
                let family = family.expect("was just found");
                channels.push(MoreChannelConfig {
                    family,
                    table: name,
                    preference: 0,
                    import_filter: None,
                    export_filter: None,
                });
                MoreKind::Pim(super::pim::pim(&mut b, family)?)
            }
            "isis" => MoreKind::Isis(super::isis::isis(&mut b)?),
            "rift" => MoreKind::Rift(super::rift::rift(&mut b)?),
            _ => unreachable!("only called for `more::KINDS`"),
        };
        if kind.is_ipv4_only() && families.contains(&AddrFamily::Ipv6) {
            return Err(b.err("only deals with IPv4"));
        }
        if families.is_empty() && kind.has_channels() {
            return Err(b.err(NO_TABLE));
        }
        if matches!(kind, MoreKind::L3vpn(_)) && !matches!(vrf, Some(Vrf::Named(_))) {
            return Err(b.err("needs `vrf <name>;`"));
        }
        if matches!(kind, MoreKind::Evpn(_)) && vrf.is_some() {
            return Err(b.err("belongs to no VRF: its bridges can"));
        }
        let is_global = matches!(
            kind,
            MoreKind::Srpolicy(_)
                | MoreKind::Rsvp(_)
                | MoreKind::Pcep(_)
                | MoreKind::Pim(_)
                | MoreKind::Nhrp(_)
        );
        if is_global && vrf.is_some() {
            return Err(b.err("cannot be in a VRF"));
        }
        for (table, mut block) in settings {
            let common = self.channel(&mut block, &table)?;
            let export_filter = self.policy(&mut block, "send")?;
            channels.push(MoreChannelConfig {
                family: table.family,
                table: table.name,
                preference: common.preference.unwrap_or(kind.default_preference()),
                import_filter: common.import,
                export_filter,
            });
            block.finish()?;
        }
        b.finish()?;
        Ok(MoreProtoConfig {
            name,
            disabled,
            vrf: vrf.unwrap_or_default(),
            channels,
            kind,
        })
    }

    fn l3vpn(&mut self, b: &mut Block<'_>, families: &[AddrFamily]) -> Result<L3vpnSettings> {
        let rd = b.get("rd", |a| a.parse("a route distinguisher such as 65001:1"))?;
        let rd = rd.ok_or_else(|| b.err("needs an `rd <AS:number>;`"))?;
        let (import_targets, export_targets) = both_targets(b)?;
        if import_targets.is_empty() && export_targets.is_empty() {
            return Err(b.err("needs a `target <AS:number>;`"));
        }
        let sid = b.get("srv6-sid", |a| {
            let address = a.ipv6("a segment is an IPv6 address")?;
            for family in families {
                self.sid_uses.push((a.stmt.loc.clone(), address, *family));
            }
            // `finish` puts in what the segment does.
            let action = SidAction::End;
            Ok(Sid {
                address,
                action,
                next: None,
                psp: false,
            })
        })?;
        let vxlan = b.get("vxlan", |a| a.word("the name of a VXLAN device"))?;
        if sid.is_some() && vxlan.is_some() {
            return Err(b.err("cannot use both `srv6-sid` and `vxlan`"));
        }
        Ok(L3vpnSettings {
            vxlan: vxlan.map(Into::into),
            rd,
            import_targets,
            export_targets,
            sid,
            without_tunnels: b.flag("without-tunnels", false)?,
        })
    }
}
