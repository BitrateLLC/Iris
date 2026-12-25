use iris_auth::{MacAlgorithm, RipAuth, RipKey};

use super::{Args, Block, OSPF_MACS, Result, key_with_id, mac_algorithm, password};
use crate::more::{RipInterface, RipSettings, RipSplitHorizon};

const SECONDS: std::ops::RangeInclusive<u64> = 1..=86400;

/// `md5` or the name of an algorithm, and a key. Signs with the first one there is.
fn key(a: &mut Args<'_>) -> Result<RipKey> {
    let algorithm: Option<MacAlgorithm> = match a.eat("md5") {
        true => None,
        false => Some(mac_algorithm(a, &OSPF_MACS)?),
    };
    let (id, key) = key_with_id(a, if algorithm.is_none() { 16 } else { 255 })?;
    Ok(RipKey { id, algorithm, key })
}

fn authentication(b: &mut Block<'_>) -> Result<RipAuth> {
    let mut auth = RipAuth::None;
    for mut a in b.take_all("authentication") {
        auth = if a.eat("simple") {
            if auth != RipAuth::None {
                return Err(a.err("`simple` cannot be used together with others"));
            }
            RipAuth::Password(password(&mut a, 16)?)
        } else {
            let mut keys = match auth {
                RipAuth::None => Vec::new(),
                RipAuth::Keys(keys) => keys,
                RipAuth::Password(_) => {
                    return Err(a.err("`simple` cannot be used together with others"));
                }
            };
            let key = key(&mut a)?;
            if keys.iter().any(|k| k.id == key.id) {
                return Err(a.err(format!("key {} is there twice", key.id)));
            }
            keys.push(key);
            RipAuth::Keys(keys)
        };
        a.done()?;
    }
    Ok(auth)
}

pub(super) fn rip(b: &mut Block<'_>, is_v6: bool) -> Result<RipSettings> {
    let mut interfaces = Vec::new();
    for mut a in b.take_all("interface") {
        let pattern: String = a.word("the name of an interface")?.into();
        let mut i = a.block(format!("interface {pattern}"))?;
        let split_horizon = i.get("split-horizon", |a| {
            let what = "`poison`, `on` or `off`";
            match a.word(what)? {
                "poison" => Ok(RipSplitHorizon::Poison),
                "on" => Ok(RipSplitHorizon::Quiet),
                "off" => Ok(RipSplitHorizon::Off),
                other => Err(a.invalid(other, what)),
            }
        })?;
        let auth = authentication(&mut i)?;
        if is_v6 && auth != RipAuth::None {
            return Err(i.err("RIPng has no authentication of its own"));
        }
        interfaces.push(RipInterface {
            metric: i.get("metric", |a| a.num(1..=15))?.unwrap_or(1),
            passive: i.flag("passive", false)?,
            split_horizon: split_horizon.unwrap_or_default(),
            auth,
            pattern,
        });
        i.finish()?;
    }
    if interfaces.is_empty() {
        return Err(b.err("needs `interface <name>;`"));
    }
    let update = b.get("update-interval", |a| a.secs(SECONDS))?;
    let update = update.unwrap_or(30);
    let timeout = b.get("timeout", |a| a.secs(SECONDS))?;
    let timeout = timeout.unwrap_or(update * 6);
    if timeout <= update {
        return Err(b.err("`timeout` must be longer than `update-interval`"));
    }
    Ok(RipSettings {
        interfaces,
        update,
        timeout,
        garbage: b
            .get("garbage-time", |a| a.secs(SECONDS))?
            .unwrap_or(update * 4),
    })
}
