use iris_auth::MacAlgorithm;

use super::{Block, Result, mac_algorithm, password};
use crate::more::{RiftInterface, RiftKey, RiftLevel, RiftSettings};

const ANY: std::ops::RangeInclusive<u64> = 0..=0xffff_ffff;

/// The keys of one kind, which have numbers up to `max`
fn keys(b: &mut Block<'_>, name: &'static str, max: u64) -> Result<Vec<RiftKey>> {
    let mut keys: Vec<RiftKey> = Vec::new();
    for mut a in b.take_all(name) {
        let algorithms = [MacAlgorithm::HmacSha256, MacAlgorithm::HmacSha512];
        let algorithm = mac_algorithm(&mut a, &algorithms)?;
        if !a.eat("key") {
            return Err(a.err("expected `key <id> \"password\"` after the type"));
        }
        // 0 stands for no key.
        let id = a.num(1..=max)?;
        if keys.iter().any(|k| k.id == id) {
            return Err(a.err(format!("key {id} is there twice")));
        }
        let key = password(&mut a, 255)?;
        keys.push(RiftKey { id, algorithm, key });
        a.done()?;
    }
    Ok(keys)
}

pub(super) fn rift(b: &mut Block<'_>) -> Result<RiftSettings> {
    let mut interfaces = Vec::new();
    for mut a in b.take_all("interface") {
        let pattern: String = a.word("the name of an interface")?.into();
        let mut i = a.block(format!("interface {pattern}"))?;
        interfaces.push(RiftInterface {
            pattern,
            metric: i.get("metric", |a| a.num(1..=0xff_ffff))?.unwrap_or(1),
            bandwidth: i
                .get("bandwidth", |a| a.num(1..=0x7fff_ffff))?
                .unwrap_or(RiftInterface::BANDWIDTH),
            passive: i.flag("passive", false)?,
            bfd: i.bfd()?,
        });
        i.finish()?;
    }
    if interfaces.is_empty() {
        return Err(b.err("needs `interface <name>;`"));
    }
    let level = b.get("level", |a| {
        for (word, level) in [
            ("top-of-fabric", RiftLevel::Top),
            ("leaf", RiftLevel::Leaf),
            ("leaf-to-leaf", RiftLevel::LeafToLeaf),
        ] {
            if a.eat(word) {
                return Ok(level);
            }
        }
        if a.peek()
            .is_some_and(|word| word.text.parse::<u8>().is_err())
        {
            return Err(a.err("expected `top-of-fabric`, `leaf`, `leaf-to-leaf` or a number"));
        }
        Ok(RiftLevel::Number(a.num(0..=24)?))
    })?;
    let system = b.get("system-id", |a| {
        let what = "a system ID such as 0000.0000.0a00.0001";
        let word = a.word(what)?;
        let digits = word.replace('.', "");
        let id = u64::from_str_radix(&digits, 16).ok();
        let id = id.filter(|id| digits.len() == 16 && *id != 0);
        id.ok_or_else(|| a.invalid(word, what))
    })?;
    let hostname = b.get("hostname", |a| {
        a.word("a name for this node").map(String::from)
    })?;
    Ok(RiftSettings {
        system,
        level: level.unwrap_or_default(),
        hostname: hostname.filter(|name| !name.is_empty() && name.len() <= 255),
        pod: b.get("pod", |a| a.num(ANY))?.unwrap_or(0),
        overload: b.flag("overload", false)?,
        flood_reduction: b.flag("flood-reduction", true)?,
        discard: b.flag("discard-default", true)?,
        holding_time: b
            .get("holding-time", |a| a.secs(3..=600))?
            .unwrap_or(RiftSettings::HOLDING_TIME),
        lifetime: b
            .get("lifetime", |a| a.secs(600..=0x7fff_ffff))?
            .unwrap_or(RiftSettings::LIFETIME),
        auth: keys(b, "authentication", 0xff)?,
        origin_auth: keys(b, "origin-authentication", 0xff_ffff)?,
        interfaces,
    })
}
