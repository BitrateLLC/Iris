//! The blocks of [`crate::more`]

use std::collections::BTreeSet;

use iris_types::csid::{Flavor, Segment};
use iris_types::{AddrFamily, Rd, Sid, SidAction, Vrf};

use super::{Args, Block, Builder, Result, sid_structure};
use crate::more::{
    EvpnNetwork, EvpnSettings, L3vpnSettings, MoreChannelConfig, MoreKind, MoreProtoConfig,
    PolicyPath, PolicySegments,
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

/// What is imported and what exported
fn both_targets(b: &mut Block<'_>) -> Result<(BTreeSet<u64>, BTreeSet<u64>)> {
    let both = targets(b.take_all("target"))?;
    let mut import = targets(b.take_all("import-target"))?;
    let mut export = targets(b.take_all("export-target"))?;
    import.extend(&both);
    export.extend(&both);
    Ok((import, export))
}

const VNI: std::ops::RangeInclusive<u64> = 1..=0xff_ffff;

fn evpn(b: &mut Block<'_>) -> Result<EvpnSettings> {
    let mut c = EvpnSettings {
        asn: b.get("as", |a| a.num(1..=u64::from(u32::MAX)))?,
        advertise_gateway: b.flag("advertise-gateway", false)?,
        ..EvpnSettings::default()
    };
    for mut a in b.take_all("interface") {
        while a.peek().is_some() {
            c.interfaces
                .push(a.word("the name of a VXLAN device")?.into());
        }
        a.done()?;
    }
    for mut a in b.take_all("vni") {
        let vni: u32 = a.num(VNI)?;
        let mut n = a.block(format!("vni {vni}"))?;
        let (import_targets, export_targets) = both_targets(&mut n)?;
        let network = EvpnNetwork {
            rd: n.get("rd", |a| a.parse("a route distinguisher such as 65001:1"))?,
            import_targets,
            export_targets,
            vlan: n.get("vlan", |a| a.num(1..=4094))?,
        };
        if c.networks.insert(vni, network).is_some() {
            return Err(n.err("is already there"));
        }
        n.finish()?;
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
        let (mut binding, mut binding_only) = (0, false);
        if let Some(mut a) = p.take("binding")? {
            binding = a.num(16..=0xf_ffff)?;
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
            if lists.is_empty() {
                return Err(c.err("needs `segments <label or SRv6 segment> ...;`"));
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
                headends: headends.clone(),
            });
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
        let mut settings = Vec::new();
        for (family, block) in b.channels()? {
            settings.push((family, block));
        }
        let families: Vec<AddrFamily> = settings.iter().map(|(f, _)| *f).collect();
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
            "pim" => MoreKind::Pim(super::pim::pim(&mut b, &families)?),
            "isis" => MoreKind::Isis(super::isis::isis(&mut b)?),
            "rift" => MoreKind::Rift(super::rift::rift(&mut b)?),
            _ => unreachable!("only called for `more::KINDS`"),
        };
        if kind.is_ipv4_only() && families.contains(&AddrFamily::Ipv6) {
            return Err(b.err("only deals with IPv4"));
        }
        if families.is_empty() && kind.has_channels() {
            return Err(b.err("needs an `ipv4` or `ipv6` block"));
        }
        if !families.is_empty() && !kind.has_channels() {
            return Err(b.err("does not exchange routes with a table"));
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
        for (family, mut block) in settings {
            let common = self.channel(&mut block, family)?;
            let export_filter = self.policy(&mut block, "export")?;
            let is_filtered =
                common.preference.is_some() || common.import.is_some() || export_filter.is_some();
            if matches!(kind, MoreKind::Pim(_)) && is_filtered {
                return Err(block.err("only `table` can be set here, as PIM has no routes"));
            }
            channels.push(MoreChannelConfig {
                family,
                table: common.table,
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
            let next = None;
            Ok(Sid {
                address,
                action,
                next,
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
