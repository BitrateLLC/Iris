//! `protocol babel`

use iris_auth::BabelAuth;
use iris_types::DelayCost;

use super::bfd::micros;
use super::*;
use crate::{BabelChannelConfig, BabelInterfaceEntryConfig, BabelProtoConfig};

/// What BIRD sets for an interface, but Iris for all of a `babel` block
#[derive(Clone, PartialEq)]
struct Shared {
    port: u16,
    hello_secs: u16,
    update_secs: u16,
    auth: BabelAuth,
}

pub(super) fn parse(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut disabled = false;
    let mut shared: Option<Shared> = None;
    let mut interfaces = Vec::new();
    let mut channels: Vec<(AddrFamily, BabelChannelConfig)> = Vec::new();
    cur.expect(&TokKind::LBrace)?;
    each_stmt(cur, state, |kw, cur, state| {
        match kw {
            "disabled" => disabled = parse_on_off_opt(cur, true),
            "ipv4" | "ipv6" => {
                let family = if kw == "ipv4" {
                    AddrFamily::Ipv4
                } else {
                    AddrFamily::Ipv6
                };
                cur.eat_word("sadr");
                let ch = parse_channel_block(cur, state, &name, family)?;
                ch.note_unused(state, cur.line());
                let table = ch.table.unwrap_or(ch.default_table);
                channels.retain(|(f, _)| *f != family);
                channels.push((
                    family,
                    BabelChannelConfig {
                        table,
                        preference: ch.preference.unwrap_or(130),
                        import_filter: ch.import_filter.flatten(),
                        export_filter: ch.export_filter.flatten(),
                    },
                ));
                return Ok(());
            }
            "interface" => {
                let mut names = vec![interface_name(cur, "babel")?];
                while cur.eat_if(&TokKind::Comma) {
                    names.push(interface_name(cur, "babel")?);
                }
                let (rxcost, delay_cost, own) = interface(cur, state)?;
                if *shared.get_or_insert_with(|| own.clone()) != own {
                    state.lossy(
                        cur.line(),
                        format!(
                            "babel '{name}': intervals, port and authentication are the same for \
                             all interfaces of a block in Iris; those of the first were kept"
                        ),
                    );
                }
                let named = names.into_iter();
                interfaces.extend(named.map(|pattern| BabelInterfaceEntryConfig {
                    pattern,
                    rxcost,
                    delay_cost,
                }));
                return Ok(());
            }
            "debug" | "randomize" => {
                state.info(cur.line(), format!("babel '{kw}' was left out"));
                return cur.skip_statement();
            }
            "description" => {
                let text = cur.next_str_or_word("description")?;
                state.info(cur.line(), format!("description \"{text}\" was left out"));
            }
            other => return Err(unsupported("babel option", other)),
        }
        cur.expect(&TokKind::Semi)
    })?;
    let mut channels = channels.into_iter().map(|(_, c)| c);
    let channel = channels.next().ok_or_else(|| no_channel("babel", &name))?;
    let shared = shared.ok_or_else(|| {
        ConfigError::BirdConfParse(format!("babel '{name}' was left out: it has no interface"))
    })?;
    state
        .protocols
        .push(ProtocolConfig::Babel(BabelProtoConfig {
            name,
            disabled,
            vrf: Vrf::Any,
            bind_addr: (Ipv6Addr::UNSPECIFIED, shared.port).into(),
            hello_interval_secs: shared.hello_secs,
            update_interval_secs: shared.update_secs,
            channel,
            second: channels.next(),
            peers: Vec::new(),
            interfaces,
            auth: shared.auth,
        }));
    Ok(())
}

fn interface(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
) -> Result<(u16, Option<DelayCost>, Shared), ConfigError> {
    let mut rxcost = None;
    let (mut hello, mut update) = (None, None);
    let mut port = 6696;
    let (mut wireless, mut tunnel) = (false, false);
    let mut penalty = None;
    let (mut min_rtt, mut max_rtt) = (10_000, 120_000);
    let mut mac = false;
    let mut auth = BabelAuth::default();
    if !cur.eat_if(&TokKind::LBrace) {
        cur.expect(&TokKind::Semi)?;
    } else {
        each_stmt(cur, state, |kw, cur, state| {
            match kw {
                "port" => port = value(cur, "babel port")?,
                "rxcost" => rxcost = Some(value(cur, "rxcost")?),
                "type" => match cur.next_word("babel interface type")?.as_str() {
                    "wired" => (wireless, tunnel) = (false, false),
                    "wireless" => (wireless, tunnel) = (true, false),
                    "tunnel" => (wireless, tunnel) = (false, true),
                    other => return Err(unsupported("babel interface type", other)),
                },
                "hello" if cur.eat_word("interval") => hello = Some(micros(cur)?),
                "update" if cur.eat_word("interval") => update = Some(micros(cur)?),
                "authentication" => {
                    mac = !cur.eat_word("none");
                    if mac && !cur.eat_word("mac") {
                        return Err(unsupported("babel authentication", "without 'mac'"));
                    }
                    auth.permissive = cur.eat_word("permissive");
                }
                "password" => {
                    let password = cur.next_str_or_word("babel password")?;
                    let mut algorithm = MacAlgorithm::HmacSha256;
                    if cur.eat_if(&TokKind::LBrace) {
                        each_stmt(cur, state, |kw, cur, state| match kw {
                            "algorithm" => {
                                let name = cur.read_raw_until_semi()?.to_ascii_lowercase();
                                let known = MacAlgorithm::from_name(&name.replace(' ', "-"));
                                algorithm =
                                    known.ok_or_else(|| unsupported("babel algorithm", &name))?;
                                Ok(())
                            }
                            "id" => {
                                state.info(cur.line(), "babel does not use the 'id' of a password");
                                cur.skip_statement()
                            }
                            other => Err(unsupported("babel password option", other)),
                        })?;
                        auth.keys.push((algorithm, password));
                        return Ok(());
                    }
                    auth.keys.push((algorithm, password));
                }
                "next" => return Err(unsupported("babel interface option", "next hop")),
                "rtt" if cur.eat_word("cost") => penalty = Some(value(cur, "rtt cost")?),
                "rtt" if cur.eat_word("min") => min_rtt = micros(cur)?,
                "rtt" if cur.eat_word("max") => max_rtt = micros(cur)?,
                // How BIRD does its work, not what it does
                "limit" | "rx" | "tx" | "check" | "extended" | "rtt" | "send" => {
                    state.info(cur.line(), format!("babel '{kw}' was left out"));
                    return cur.skip_statement();
                }
                other => return Err(unsupported("babel interface option", other)),
            }
            cur.expect(&TokKind::Semi)
        })?;
    }
    if !mac {
        auth = BabelAuth::default();
    }
    let hello = hello.unwrap_or(4_000_000);
    let update = update.unwrap_or(hello * 4);
    let mut secs = |time: u64| {
        if !time.is_multiple_of(1_000_000) {
            state.lossy(
                cur.line(),
                "babel intervals were rounded up to whole seconds",
            );
        }
        time.div_ceil(1_000_000).clamp(1, u16::MAX.into()) as u16
    };
    let shared = Shared {
        port,
        hello_secs: secs(hello),
        update_secs: secs(update),
        auth,
    };
    let default = if wireless { 256 } else { 96 };
    let penalty = penalty.unwrap_or(if tunnel { 96 } else { 0 });
    let millis = |micros: u64| micros.div_ceil(1000).clamp(1, u32::MAX.into()) as u32;
    let (min_ms, max_ms) = (millis(min_rtt), millis(max_rtt));
    let delay_cost = (penalty > 0 && min_ms < max_ms).then_some(DelayCost {
        penalty,
        min_ms,
        max_ms,
    });
    Ok((rxcost.unwrap_or(default), delay_cost, shared))
}
