//! `protocol radv`

use iris_types::{AdvertisedPrefix, AdvertisementConfig, RouterPreference, is_domain_name};

use super::*;
use crate::RadvProtoConfig;

/// Seconds for BIRD's prefixes that say nothing else
const VALID: u32 = 86400;
const PREFERRED: u32 = 14400;

/// What BIRD can set for an interface or for all of them
#[derive(Clone, Default)]
struct Common {
    prefixes: Vec<(AdvertisedPrefix, bool)>,
    dns_servers: Vec<Ipv6Addr>,
    dns_search: Vec<String>,
    dns_lifetime: Option<u32>,
}

pub(super) fn parse(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut disabled = false;
    let mut all = Common::default();
    let mut found: Vec<(Vec<String>, AdvertisementConfig, Common)> = Vec::new();
    cur.expect(&TokKind::LBrace)?;
    each_stmt(cur, state, |kw, cur, state| {
        match kw {
            "disabled" => disabled = parse_on_off_opt(cur, true),
            "prefix" | "rdnss" | "dnssl" => return common(kw, cur, state, &mut all),
            "interface" => {
                let mut names = vec![interface_name(cur, "radv")?];
                while cur.eat_if(&TokKind::Comma) {
                    names.push(interface_name(cur, "radv")?);
                }
                let (cfg, own) = interface(cur, state)?;
                found.push((names, cfg, own));
                return Ok(());
            }
            "ipv6" => {
                cur.skip_statement()?;
                return Ok(());
            }
            "debug" | "description" => {
                state.info(cur.line(), format!("radv '{kw}' was left out"));
                return cur.skip_statement();
            }
            other => return Err(unsupported("radv option", other)),
        }
        cur.expect(&TokKind::Semi)
    })?;
    if found.is_empty() {
        return Err(ConfigError::BirdConfParse(format!(
            "radv '{name}' was left out: it has no interface"
        )));
    }
    let mut interfaces = Vec::new();
    for (names, mut cfg, own) in found {
        for (prefix, skip) in own.prefixes.iter().chain(&all.prefixes) {
            // BIRD only announces those that the interface has, and picks them by a pattern.
            if prefix.prefix.prefix_len() == 0 {
                if *skip {
                    cfg.own_prefixes = false;
                } else {
                    (cfg.valid, cfg.preferred) = (prefix.valid, prefix.preferred);
                }
                if !prefix.on_link || !prefix.autonomous {
                    state.lossy(
                        cur.line(),
                        format!("radv '{name}': name each prefix that is not onlink or autonomous"),
                    );
                }
            } else if *skip || prefix.prefix.prefix_len() < 64 {
                state.lossy(
                    cur.line(),
                    format!(
                        "radv '{name}': the options for prefix {} were left out; Iris needs each \
                         announced prefix by itself",
                        prefix.prefix
                    ),
                );
            } else {
                cfg.prefixes.push(prefix.clone());
            }
        }
        cfg.dns_servers = [own.dns_servers, all.dns_servers.clone()].concat();
        cfg.dns_search = [own.dns_search, all.dns_search.clone()].concat();
        if let Some(lifetime) = own.dns_lifetime.or(all.dns_lifetime) {
            cfg.dns_lifetime = lifetime;
        }
        interfaces.extend(names.into_iter().map(|interface| AdvertisementConfig {
            interface,
            ..cfg.clone()
        }));
    }
    state.protocols.push(ProtocolConfig::Radv(RadvProtoConfig {
        name,
        table: "master6".into(),
        disabled,
        interfaces,
    }));
    Ok(())
}

/// The options that BIRD takes inside and outside of `interface`
fn common(
    kw: &str,
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    out: &mut Common,
) -> Result<(), ConfigError> {
    let server = |cur: &mut Cursor<'_>| value(cur, "radv DNS server");
    let domain = |cur: &mut Cursor<'_>| {
        let name = cur.next_str_or_word("radv domain")?;
        match name.trim_end_matches('.') {
            name if is_domain_name(name) => Ok(name.to_string()),
            _ => Err(unsupported("radv domain", &name)),
        }
    };
    match kw {
        "prefix" => {
            let prefix = value(cur, "radv prefix")?;
            let mut p = AdvertisedPrefix {
                valid: VALID,
                preferred: PREFERRED,
                ..AdvertisedPrefix::new(prefix)
            };
            let mut skip = false;
            if cur.eat_if(&TokKind::LBrace) {
                each_stmt(cur, state, |kw, cur, state| {
                    match kw {
                        "skip" => skip = parse_on_off_opt(cur, true),
                        "onlink" => p.on_link = parse_on_off_opt(cur, true),
                        "autonomous" => p.autonomous = parse_on_off_opt(cur, true),
                        "valid" if cur.eat_word("lifetime") => p.valid = value(cur, "lifetime")?,
                        "preferred" if cur.eat_word("lifetime") => {
                            p.preferred = value(cur, "lifetime")?;
                        }
                        other => return Err(unsupported("radv prefix option", other)),
                    }
                    ignore_sensitive(cur, state);
                    cur.expect(&TokKind::Semi)
                })?;
                out.prefixes.push((p, skip));
                return Ok(());
            }
            out.prefixes.push((p, skip));
        }
        _ if cur.eat_if(&TokKind::LBrace) => {
            return each_stmt(cur, state, |kw, cur, state| {
                match kw {
                    "ns" => out.dns_servers.push(server(cur)?),
                    "domain" => out.dns_search.push(domain(cur)?),
                    "lifetime" if cur.eat_word("mult") => {
                        cur.next_word("multiplier")?;
                        state.lossy(cur.line(), "radv 'lifetime mult' was left out");
                    }
                    "lifetime" => out.dns_lifetime = Some(value(cur, "lifetime")?),
                    other => return Err(unsupported("radv DNS option", other)),
                }
                cur.expect(&TokKind::Semi)
            });
        }
        "rdnss" => out.dns_servers.push(server(cur)?),
        _ => out.dns_search.push(domain(cur)?),
    }
    cur.expect(&TokKind::Semi)
}

fn ignore_sensitive(cur: &mut Cursor<'_>, state: &mut ParserState) {
    if cur.eat_word("sensitive") && parse_on_off_opt(cur, true) {
        state.lossy(
            cur.line(),
            "radv 'sensitive' was left out: Iris has no trigger",
        );
    }
}

fn interface(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
) -> Result<(AdvertisementConfig, Common), ConfigError> {
    let mut cfg = AdvertisementConfig::new(String::new());
    (cfg.valid, cfg.preferred) = (VALID, PREFERRED);
    let mut own = Common::default();
    let (mut min, mut lifetime) = (None, None);
    if !cur.eat_if(&TokKind::LBrace) {
        cur.expect(&TokKind::Semi)?;
    } else {
        each_stmt(cur, state, |kw, cur, state| {
            match kw {
                "prefix" if !cur.eat_word("linger") => return common(kw, cur, state, &mut own),
                "rdnss" | "dnssl" if !cur.eat_word("local") => {
                    return common(kw, cur, state, &mut own);
                }
                "max" if cur.eat_word("ra") && cur.eat_word("interval") => {
                    cfg.max_interval = value(cur, "interval")?;
                }
                "min" if cur.eat_word("ra") && cur.eat_word("interval") => {
                    min = Some(value(cur, "interval")?);
                }
                "managed" => cfg.managed = parse_on_off_opt(cur, true),
                "other" if cur.eat_word("config") => cfg.other_config = parse_on_off_opt(cur, true),
                "link" if cur.eat_word("mtu") => {
                    cfg.mtu = Some(value(cur, "MTU")?).filter(|mtu| *mtu != 0);
                }
                "reachable" if cur.eat_word("time") => cfg.reachable_ms = value(cur, "time")?,
                "retrans" if cur.eat_word("timer") => cfg.retransmit_ms = value(cur, "time")?,
                "current" if cur.eat_word("hop") && cur.eat_word("limit") => {
                    cfg.hop_limit = value(cur, "hop limit")?;
                }
                "default" if cur.eat_word("lifetime") => {
                    lifetime = Some(value(cur, "lifetime")?);
                    ignore_sensitive(cur, state);
                }
                "default" if cur.eat_word("preference") => {
                    let name = cur.next_word("preference")?;
                    let known = RouterPreference::ALL.iter().find(|(n, _)| *n == name);
                    cfg.preference = known.ok_or_else(|| unsupported("preference", &name))?.1;
                }
                "min" | "solicited" | "prefix" | "route" => {
                    state.info(cur.line(), format!("radv '{kw} ...' was left out"));
                    return cur.skip_statement();
                }
                other => return Err(unsupported("radv interface option", other)),
            }
            cur.expect(&TokKind::Semi)
        })?;
    }
    cfg.min_interval = min.unwrap_or((cfg.max_interval / 3).max(3));
    cfg.lifetime = lifetime.unwrap_or(cfg.max_interval.saturating_mul(3));
    cfg.dns_lifetime = u32::from(cfg.max_interval) * 3;
    Ok((cfg, own))
}
