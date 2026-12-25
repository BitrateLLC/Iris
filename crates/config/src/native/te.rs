//! What links are like beyond their cost, and algorithms that go by that: the same for OSPF and
//! IS-IS.

use ipnet::{IpNet, Ipv6Net};
use iris_types::te::{
    AlgorithmDefinition, Algorithms, Groups, LastHop, LinkTe, MAX_DELAY, Metric, PrefixSid,
    SegmentRouting,
};

use super::{Args, Block, Result, label_range};
use crate::SR_LABELS;
use crate::more::LinkGroups;
use crate::syntax::Body;

/// RFC 7308 has no end, but this is more than anybody uses.
const LAST_GROUP: u64 = 255;
/// In megabits per second, up to what 32 bits hold in bytes with the precision that they have
pub(super) const BANDWIDTH: std::ops::RangeInclusive<u64> = 1..=100_000_000;

pub(super) fn groups(b: &mut Block<'_>, key: &'static str) -> Result<Groups> {
    let mut out = Groups::new();
    for mut a in b.take_all(key) {
        while a.peek().is_some() {
            out.insert(a.num(0..=LAST_GROUP)?);
        }
        a.done()?;
    }
    Ok(out)
}

/// What the links of a path have to be like, for protocols that only know the first groups
pub(super) fn link_groups(b: &mut Block<'_>) -> Result<LinkGroups> {
    let out = LinkGroups {
        exclude: groups(b, "exclude")?,
        include_any: groups(b, "include-any")?,
        include_all: groups(b, "include-all")?,
    };
    let is_far = |groups: &Groups| groups.iter().any(|group| *group > 31);
    if is_far(&out.exclude) || is_far(&out.include_any) || is_far(&out.include_all) {
        return Err(b.err("can only go by the groups 0 to 31"));
    }
    Ok(out)
}

/// The priorities to get bandwidth and to keep it
pub(super) fn priorities(b: &mut Block<'_>) -> Result<(u8, u8)> {
    let priorities = b.get("priority", |a| {
        let setup = a.num(0..=7)?;
        // It must not lose to those that it could take the bandwidth from.
        let hold = match a.peek() {
            Some(_) => a.num(0..=u64::from(setup))?,
            None => setup,
        };
        Ok((setup, hold))
    })?;
    Ok(priorities.unwrap_or((7, 7)))
}

fn risks(b: &mut Block<'_>, key: &'static str) -> Result<std::collections::BTreeSet<u32>> {
    let mut out = std::collections::BTreeSet::new();
    for mut a in b.take_all(key) {
        while a.peek().is_some() {
            out.insert(a.num(0..=u64::from(u32::MAX))?);
        }
        a.done()?;
    }
    Ok(out)
}

/// The `te` block of an interface
pub(super) fn link(b: &mut Block<'_>) -> Result<LinkTe> {
    let mut out = LinkTe::default();
    let Some(a) = b.take("te")? else {
        return Ok(out);
    };
    let mut b = a.block(format!("{} te", b.what))?;
    out.metric = b.get("metric", |a| a.num(1..=u64::from(u32::MAX) - 1))?;
    out.groups = groups(&mut b, "groups")?;
    out.risks = risks(&mut b, "srlg")?;
    out.delay = b.get("delay", |a| {
        let least: u32 = a.num(1..=u64::from(MAX_DELAY))?;
        let most = match a.peek() {
            Some(_) => a.num(u64::from(least)..=u64::from(MAX_DELAY))?,
            None => least,
        };
        Ok((least, most))
    })?;
    let bytes = |a: &mut Args<'_>| Ok(a.num::<u64>(BANDWIDTH)? * 125_000);
    out.bandwidth = b.get("bandwidth", bytes)?;
    out.reservable = b.get("reservable", bytes)?;
    if out.reservable.is_some() && out.bandwidth.is_none() {
        return Err(b.err("`reservable` needs `bandwidth`"));
    }
    if out.is_empty() {
        return Err(b.err("needs at least one attribute, such as `metric 10;`"));
    }
    b.finish()?;
    Ok(out)
}

/// The `flex-algorithm` statements of a protocol
pub(super) fn algorithms(b: &mut Block<'_>) -> Result<Algorithms> {
    let mut out = Algorithms::new();
    for mut a in b.take_all("flex-algorithm") {
        let number = a.num(128..=255)?;
        if out.iter().any(|(other, _)| *other == number) {
            return Err(a.err(format!("algorithm {number} is there twice")));
        }
        if !matches!(a.stmt.body, Body::Block(_)) {
            a.done()?;
            out.push((number, None));
            continue;
        }
        let mut b = a.block(format!("{} flex-algorithm {number}", b.what))?;
        let metric = b.get("metric", |a| {
            const WANT: &str = "`igp`, `delay` or `te`";
            let word = a.word(WANT)?;
            let metric = Metric::ALL.iter().find(|m| m.0 == word);
            metric.map(|m| m.1).ok_or_else(|| a.invalid(word, WANT))
        })?;
        let priority = b.get("priority", |a| a.num(0..=255))?;
        let definition = AlgorithmDefinition {
            priority: priority.unwrap_or(AlgorithmDefinition::DEFAULT_PRIORITY),
            metric: metric.unwrap_or_default(),
            exclude: groups(&mut b, "exclude")?,
            include_any: groups(&mut b, "include-any")?,
            include_all: groups(&mut b, "include-all")?,
            exclude_risks: risks(&mut b, "exclude-srlg")?,
            prefix_metric: b.flag("prefix-metric", false)?,
        };
        b.finish()?;
        out.push((number, Some(definition)));
    }
    Ok(out)
}

/// `algorithm <number>` behind something that belongs to one of those
fn algorithm(a: &mut Args<'_>, known: &Algorithms) -> Result<u8> {
    if !a.eat("algorithm") {
        return Ok(0);
    }
    let number = a.num(128..=255)?;
    if known.iter().all(|(other, _)| *other != number) {
        return Err(a.err(format!("needs `flex-algorithm {number}`")));
    }
    Ok(number)
}

/// The labels of a protocol for prefixes
pub(super) fn segment_routing(
    b: &mut Block<'_>,
    algorithms: &Algorithms,
) -> Result<Option<SegmentRouting>> {
    let Some(a) = b.take("segment-routing")? else {
        return Ok(None);
    };
    let mut b = a.block(format!("{} segment-routing", b.what))?;
    let block = b.get("global-block", |a| label_range(a))?;
    let (first, last) = block.unwrap_or(SR_LABELS);
    let mut prefix_sids: Vec<PrefixSid> = Vec::new();
    for mut a in b.take_all("prefix-sid") {
        let prefix = IpNet::from(a.prefix()?);
        if !a.eat("index") {
            return Err(a.err("expected `index <number>`"));
        }
        let index = a.num(0..=u64::from(last - first))?;
        let algorithm = algorithm(&mut a, algorithms)?;
        let last_hop = if a.eat("no-php") {
            LastHop::Keep
        } else if a.eat("explicit-null") {
            LastHop::ExplicitNull
        } else {
            LastHop::Pop
        };
        if prefix_sids
            .iter()
            .any(|s| (s.prefix, s.algorithm) == (prefix, algorithm) || s.index == index)
        {
            return Err(a.err("this prefix or index is already in use"));
        }
        a.done()?;
        prefix_sids.push(PrefixSid {
            prefix,
            index,
            algorithm,
            last_hop,
        });
    }
    b.finish()?;
    Ok(Some(SegmentRouting {
        global_block: first..=last,
        prefix_sids,
    }))
}

/// The prefixes for the addresses of SRv6 segments, with their algorithms
pub(super) fn locators(b: &mut Block<'_>, algorithms: &Algorithms) -> Result<Vec<(Ipv6Net, u8)>> {
    let mut out: Vec<(Ipv6Net, u8)> = Vec::new();
    for mut a in b.take_all("locator") {
        let IpNet::V6(prefix) = a.prefix()?.into() else {
            return Err(a.err("a locator is an IPv6 prefix"));
        };
        if prefix.prefix_len() == 0 || out.iter().any(|(net, _)| *net == prefix) {
            return Err(a.err(format!("{prefix} cannot be a locator, or already is one")));
        }
        let algorithm = algorithm(&mut a, algorithms)?;
        a.done()?;
        out.push((prefix, algorithm));
    }
    Ok(out)
}
