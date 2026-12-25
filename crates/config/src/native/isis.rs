use iris_auth::{IsisAuth, IsisKey};

use super::{Args, Block, OSPF_MACS, Result, mac_algorithm, password, spf_delay, te};
use crate::more::{IsisInterface, IsisMetricStyle, IsisSettings};

/// The hexadecimal digits of an address, which can have dots anywhere
fn digits(text: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = text
        .chars()
        .filter(|c| *c != '.')
        .map(|c| Some(c.to_digit(16)? as u8))
        .collect();
    let digits = digits.filter(|d| d.len().is_multiple_of(2))?;
    Some(
        digits
            .as_chunks()
            .0
            .iter()
            .map(|[a, b]| a << 4 | b)
            .collect(),
    )
}

fn area(a: &mut Args<'_>) -> Result<Vec<u8>> {
    let what = "an area such as 49.0001";
    let word = a.word(what)?;
    let area = digits(word).filter(|area| (1..=13).contains(&area.len()));
    area.ok_or_else(|| a.invalid(word, what))
}

fn system(a: &mut Args<'_>) -> Result<[u8; 6]> {
    let what = "a system ID such as 0100.0000.0001";
    let word = a.word(what)?;
    let system = digits(word).and_then(|id| id.try_into().ok());
    system.ok_or_else(|| a.invalid(word, what))
}

fn authentication(b: &mut Block<'_>, key: &'static str) -> Result<IsisAuth> {
    const ALONE: &str = "`simple` and `hmac-md5` cannot be used together with others";
    let mut auth = IsisAuth::None;
    for mut a in b.take_all(key) {
        let is_first = auth == IsisAuth::None;
        auth = if a.eat("simple") {
            IsisAuth::Password(password(&mut a, 254)?)
        } else if a.eat("hmac-md5") {
            IsisAuth::Md5(password(&mut a, 254)?)
        } else {
            let mut keys = match auth {
                IsisAuth::None => Vec::new(),
                IsisAuth::Keys(keys) => keys,
                _ => return Err(a.err(ALONE)),
            };
            let algorithm = mac_algorithm(&mut a, &OSPF_MACS)?;
            if !a.eat("key") {
                return Err(a.err("expected `key <id> \"password\"` after the type"));
            }
            let id = a.num(0..=0xffff)?;
            if keys.iter().any(|k: &IsisKey| k.id == id) {
                return Err(a.err(format!("key {id} is there twice")));
            }
            let key = password(&mut a, 255)?;
            keys.push(IsisKey { id, algorithm, key });
            a.done()?;
            auth = IsisAuth::Keys(keys);
            continue;
        };
        if !is_first {
            return Err(a.err(ALONE));
        }
        a.done()?;
    }
    Ok(auth)
}

/// Which of the levels 1 and 2
fn levels(b: &mut Block<'_>) -> Result<Option<(bool, bool)>> {
    b.get("level", |a| {
        let one = a.eat("1");
        let two = a.eat("2");
        if !one && !two {
            return Err(a.err("expected `1`, `2` or `1 2`"));
        }
        Ok((one, two))
    })
}

const SECONDS: std::ops::RangeInclusive<u64> = 1..=65535;

fn interface(a: Args<'_>, pattern: String) -> Result<IsisInterface> {
    let mut i = a.block(format!("interface {pattern}"))?;
    let is_link = i.get("network-type", |a| {
        let what = "`ptp` or `broadcast`";
        match a.word(what)? {
            "ptp" => Ok(true),
            "broadcast" => Ok(false),
            other => Err(a.invalid(other, what)),
        }
    })?;
    let out = IsisInterface {
        pattern,
        levels: levels(&mut i)?,
        is_link: is_link.unwrap_or(false),
        metric: i.get("metric", |a| a.num(0..=0xff_fffe))?,
        priority: i.get("priority", |a| a.num(0..=127))?.unwrap_or(64),
        hello_interval: i.get("hello-interval", |a| a.secs(1..=600))?.unwrap_or(3) as u16,
        multiplier: i.get("hello-multiplier", |a| a.num(2..=100))?.unwrap_or(10),
        passive: i.flag("passive", false)?,
        padding: i.flag("padding", true)?,
        bfd: i.bfd()?,
        auth: authentication(&mut i, "authentication")?,
        te: te::link(&mut i)?,
    };
    i.finish()?;
    Ok(out)
}

pub(super) fn isis(b: &mut Block<'_>) -> Result<IsisSettings> {
    let mut areas = Vec::new();
    for mut a in b.take_all("area") {
        while a.peek().is_some() {
            areas.push(area(&mut a)?);
        }
        a.done()?;
    }
    if areas.is_empty() || areas.len() > 3 {
        return Err(b.err("needs `area <number>;`, up to 3 times"));
    }
    let levels = levels(b)?.unwrap_or((false, true));
    let mut interfaces = Vec::new();
    for mut a in b.take_all("interface") {
        let pattern: String = a.word("the name of an interface")?.into();
        let i = interface(a, pattern)?;
        if i.levels
            .is_some_and(|(one, two)| one && !levels.0 || two && !levels.1)
        {
            return Err(b.err(format!(
                "interface {} is in a level that this router is not in",
                i.pattern
            )));
        }
        interfaces.push(i);
    }
    if interfaces.is_empty() {
        return Err(b.err("needs `interface <name>;`"));
    }
    let metric_style = b.get("metric-style", |a| {
        let what = "`wide`, `narrow` or `both`";
        match a.word(what)? {
            "wide" => Ok(IsisMetricStyle::Wide),
            "narrow" => Ok(IsisMetricStyle::Narrow),
            "both" => Ok(IsisMetricStyle::Both),
            other => Err(a.invalid(other, what)),
        }
    })?;
    let mut leak = Vec::new();
    for mut a in b.take_all("leak") {
        while a.peek().is_some() {
            leak.push(a.prefix()?);
        }
        a.done()?;
    }
    if !leak.is_empty() && levels != (true, true) {
        return Err(b.err("`leak` needs `level 1 2;`"));
    }
    let lifetime = b.get("lifetime", |a| a.secs(SECONDS))?.unwrap_or(1200);
    let refresh = b.get("refresh", |a| a.secs(SECONDS))?;
    let refresh = refresh.unwrap_or(lifetime / 4 * 3);
    if refresh >= lifetime {
        return Err(b.err("`refresh` must be shorter than `lifetime`"));
    }
    let traffic_engineering = b.get("traffic-engineering", |a| {
        a.parse("an IPv4 address of this router")
    })?;
    let algorithms = te::algorithms(b)?;
    let has_te = interfaces.iter().any(|i| !i.te.is_empty());
    if has_te && traffic_engineering.is_none() && algorithms.is_empty() {
        return Err(b.err("`te` needs `traffic-engineering <address>;` or a `flex-algorithm`"));
    }
    let segment_routing = te::segment_routing(b, &algorithms)?;
    let locators = te::locators(b, &algorithms)?;
    if !algorithms.is_empty() && segment_routing.is_none() && locators.is_empty() {
        return Err(b.err("`flex-algorithm` needs `segment-routing` or a `locator`"));
    }
    if segment_routing.is_some() && metric_style == Some(IsisMetricStyle::Narrow) {
        return Err(b.err("`segment-routing` needs wide metrics"));
    }
    Ok(IsisSettings {
        areas,
        system: b.get("system-id", system)?,
        levels,
        hostname: b
            .get("hostname", |a| {
                a.word("a name for this router").map(String::from)
            })?
            .filter(|name| !name.is_empty() && name.len() <= 255),
        multi_topology: b.flag("multi-topology", false)?,
        metric_style: metric_style.unwrap_or_default(),
        interfaces,
        auth: authentication(b, "authentication")?,
        area_auth: match b.stmts.iter().any(|s| s.key() == "area-authentication") {
            true => Some(authentication(b, "area-authentication")?),
            false => None,
        },
        overload: b.flag("overload", false)?,
        overload_at_start: b
            .get("overload-at-start", |a| a.secs(1..=86400))?
            .unwrap_or(0),
        lifetime: lifetime as u16,
        refresh: refresh as u16,
        lsp_size: b.get("lsp-size", |a| a.num(512..=8972))?.unwrap_or(1492),
        leak,
        traffic_engineering,
        segment_routing,
        algorithms,
        locators,
        fast_reroute: b.flag("fast-reroute", false)?,
        spf_delay: spf_delay(b)?,
    })
}
