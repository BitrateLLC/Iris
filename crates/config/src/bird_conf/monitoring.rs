//! `protocol mrt` and `protocol bmp`

use iris_types::interface_matches;

use super::*;
use crate::{BmpProtoConfig, MrtProtoConfig};

pub(super) fn mrt(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut disabled = false;
    let (mut table, mut file, mut period) = (None, None, 0);
    cur.expect(&TokKind::LBrace)?;
    each_stmt(cur, state, |kw, cur, state| {
        match kw {
            "disabled" => disabled = parse_on_off_opt(cur, true),
            "table" => table = Some(cur.next_str_or_word("mrt table")?),
            "filename" => file = Some(cur.next_str_or_word("mrt file name")?),
            "period" => period = value(cur, "mrt period")?,
            "filter" | "where" => {
                cur.skip_statement()?;
                state.lossy(
                    cur.line(),
                    format!("mrt '{name}' has no filter in Iris: it writes the whole table"),
                );
                return Ok(());
            }
            "always" | "debug" => {
                state.info(cur.line(), format!("mrt '{kw}' was left out"));
                return cur.skip_statement();
            }
            "description" => {
                let text = cur.next_str_or_word("description")?;
                state.info(cur.line(), format!("description \"{text}\" was left out"));
            }
            other => return Err(unsupported("mrt option", other)),
        }
        cur.expect(&TokKind::Semi)
    })?;
    let missing =
        |what| ConfigError::BirdConfParse(format!("mrt '{name}' was left out: it has no '{what}'"));
    let filename = file.ok_or_else(|| missing("filename"))?;
    let table = table.ok_or_else(|| missing("table"))?;
    if period == 0 {
        return Err(missing("period"));
    }
    state.mrt.push(MrtProtoConfig {
        name,
        table,
        disabled,
        filename,
        period_secs: period,
        local_as: None,
    });
    Ok(())
}

fn word(cur: &mut Cursor<'_>, expected: &str) -> Result<(), ConfigError> {
    if cur.eat_word(expected) {
        return Ok(());
    }
    let line = cur.line();
    Err(ConfigError::BirdConfParse(format!(
        "expected '{expected}' at line {line}"
    )))
}

pub(super) fn bmp(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let (mut disabled, mut adj_rib_in) = (false, false);
    let (mut ip, mut port) = (None, None);
    let mut sys_name = "Not defined".to_string();
    cur.expect(&TokKind::LBrace)?;
    let line = cur.line();
    each_stmt(cur, state, |kw, cur, state| {
        match kw {
            "disabled" => disabled = parse_on_off_opt(cur, true),
            "station" if cur.eat_word("address") => loop {
                if cur.eat_word("ip") {
                    ip = Some(value(cur, "bmp station address")?);
                } else if cur.eat_word("port") {
                    port = Some(value(cur, "bmp station port")?);
                } else {
                    break;
                }
            },
            "system" if cur.eat_word("name") => {
                sys_name = cur.next_str_or_word("bmp system name")?;
            }
            "monitoring" if cur.eat_word("rib") => {
                word(cur, "in")?;
                let is_before = cur.eat_word("pre_policy");
                if !is_before {
                    word(cur, "post_policy")?;
                }
                let is_on = parse_on_off_opt(cur, true);
                if is_before {
                    adj_rib_in = is_on;
                }
            }
            "system" | "tx" | "debug" => {
                state.info(cur.line(), format!("bmp '{kw}' was left out"));
                return cur.skip_statement();
            }
            "local" if cur.eat_word("address") => {
                cur.next_word("bmp local address")?;
                state.lossy(cur.line(), "bmp 'local address' was left out");
            }
            "description" => {
                let text = cur.next_str_or_word("description")?;
                state.info(cur.line(), format!("description \"{text}\" was left out"));
            }
            other => return Err(unsupported("bmp option", other)),
        }
        cur.expect(&TokKind::Semi)
    })?;
    let (Some(ip), Some(port)) = (ip, port) else {
        return Err(ConfigError::BirdConfParse(format!(
            "bmp '{name}' was left out: it has no 'station address ip ... port ...'"
        )));
    };
    if !adj_rib_in {
        state.lossy(
            line,
            format!("bmp '{name}': Iris reports the best routes of a table, not all accepted ones"),
        );
    }
    state.bmp.push(BmpProtoConfig {
        name,
        table: String::new(),
        disabled,
        collector: SocketAddr::new(ip, port),
        sys_name,
        local_as: None,
        loc_rib: false,
        adj_rib_in,
        adj_rib_out: false,
        statistics_interval: None,
    });
    Ok(())
}

/// Adds one block for each table, as all of them are known now.
pub(super) fn finish(state: &mut ParserState) {
    let mut local_as = None;
    let mut bgp_tables: Vec<String> = Vec::new();
    for protocol in &state.protocols {
        if let ProtocolConfig::Bgp(bgp) = protocol {
            local_as.get_or_insert(bgp.local_as);
            for table in std::iter::once(&bgp.table).chain(&bgp.secondary_table) {
                if !bgp_tables.contains(table) {
                    bgp_tables.push(table.clone());
                }
            }
        }
    }
    if bgp_tables.is_empty() {
        bgp_tables.push("master4".to_string());
    }
    let name = |name: &str, table: &str, at: usize| match at {
        0 => name.to_string(),
        _ => format!("{name}_{table}"),
    };

    for bmp in std::mem::take(&mut state.bmp) {
        for (at, table) in bgp_tables.iter().enumerate() {
            state.protocols.push(ProtocolConfig::Bmp(BmpProtoConfig {
                name: name(&bmp.name, table, at),
                table: table.clone(),
                local_as,
                ..bmp.clone()
            }));
        }
    }
    for mrt in std::mem::take(&mut state.mrt) {
        let tables = state.tables.iter().map(|t| &t.name);
        let tables: Vec<_> = tables
            .filter(|t| interface_matches(&mrt.table, t))
            .cloned()
            .collect();
        if tables.is_empty() {
            let text = format!("mrt '{}' was left out: no table '{}'", mrt.name, mrt.table);
            state.lossy(1, text);
        }
        for (at, table) in tables.iter().enumerate() {
            let protocol = ProtocolConfig::Mrt(MrtProtoConfig {
                name: name(&mrt.name, table, at),
                table: table.clone(),
                local_as,
                ..mrt.clone()
            });
            state.protocols.push(protocol);
        }
    }
}
