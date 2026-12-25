//! How often BFD sessions send, which BIRD can set in several places.

use iris_types::BfdTimers;

use super::*;

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct BfdOptions {
    min_tx_ms: Option<u32>,
    min_rx_ms: Option<u32>,
    multiplier: Option<u8>,
}

impl BfdOptions {
    pub fn timers(self) -> BfdTimers {
        BfdTimers {
            min_tx_ms: self.min_tx_ms.unwrap_or(100),
            min_rx_ms: self.min_rx_ms.unwrap_or(10),
            multiplier: self.multiplier.unwrap_or(5),
        }
    }

    fn or(self, other: Self) -> Self {
        Self {
            min_tx_ms: self.min_tx_ms.or(other.min_tx_ms),
            min_rx_ms: self.min_rx_ms.or(other.min_rx_ms),
            multiplier: self.multiplier.or(other.multiplier),
        }
    }

    /// Reads the options up to the closing brace.
    pub fn parse(cur: &mut Cursor<'_>, state: &mut ParserState) -> Result<Self, ConfigError> {
        let mut out = Self::default();
        each_stmt(cur, state, |kw, cur, state| {
            match kw {
                "interval" => {
                    out.min_tx_ms = Some(millis(cur)?);
                    out.min_rx_ms = out.min_tx_ms;
                }
                "min" if cur.eat_word("tx") && cur.eat_word("interval") => {
                    out.min_tx_ms = Some(millis(cur)?);
                }
                "min" if cur.eat_word("rx") && cur.eat_word("interval") => {
                    out.min_rx_ms = Some(millis(cur)?);
                }
                "multiplier" => out.multiplier = Some(value(cur, "multiplier")?),
                "idle" | "passive" => {
                    state.info(cur.line(), format!("bfd '{kw}' was left out"));
                    return cur.skip_statement();
                }
                "graceful" => state.lossy(cur.line(), "'bfd graceful' became plain 'bfd'"),
                other => return Err(unsupported("bfd option", other)),
            }
            cur.expect(&TokKind::Semi)
        })?;
        Ok(out)
    }
}

/// What the sessions of other protocols take from the options in `protocol bfd`
#[derive(Default)]
pub(super) struct BfdDefaults {
    direct: Option<BfdOptions>,
    multihop: Option<BfdOptions>,
}

impl BfdDefaults {
    /// Reads what follows `interface` or `multihop` in `protocol bfd`.
    pub fn parse(
        cur: &mut Cursor<'_>,
        state: &mut ParserState,
        multihop: bool,
    ) -> Result<(), ConfigError> {
        let mut patterns = Vec::new();
        if !multihop {
            patterns.push(cur.next_str_or_word("bfd interface")?);
            while cur.eat_if(&TokKind::Comma) {
                patterns.push(cur.next_str_or_word("bfd interface")?);
            }
        }
        let options = if cur.eat_if(&TokKind::LBrace) {
            BfdOptions::parse(cur, state)?
        } else {
            BfdOptions::default()
        };
        let place = if multihop {
            &mut state.bfd_defaults.multihop
        } else {
            &mut state.bfd_defaults.direct
        };
        let is_first = place.is_none();
        place.get_or_insert(options);
        if !is_first || patterns.iter().any(|p| p != "*") {
            state.lossy(
                cur.line(),
                "Iris has no BFD options for an interface: those of the first block were given \
                 to all sessions; change them with `bfd { ... }` in the other protocols",
            );
        }
        Ok(())
    }
}

/// Gives each session its timers, now that all of `protocol bfd` is known.
pub(super) fn finish(state: &mut ParserState) {
    let direct = state.bfd_defaults.direct.unwrap_or_default();
    let multihop = state.bfd_defaults.multihop.unwrap_or_default();
    for protocol in &mut state.protocols {
        match protocol {
            ProtocolConfig::Bgp(c) if c.bfd.is_some() => {
                let own = state.bfd_options.get(&c.name).copied().unwrap_or_default();
                let default = if c.multihop.is_some() {
                    multihop
                } else {
                    direct
                };
                c.bfd = Some(own.or(default).timers());
            }
            ProtocolConfig::Ospf(c) => {
                let interfaces = c.areas.iter_mut().flat_map(|a| &mut a.interfaces);
                for i in interfaces.filter(|i| i.bfd.is_some()) {
                    i.bfd = Some(direct.timers());
                }
            }
            _ => {}
        }
    }
}

/// A time with the unit `s`, `ms` or `us`
pub(super) fn micros(cur: &mut Cursor<'_>) -> Result<u64, ConfigError> {
    let raw = cur.next_word("time")?;
    let end = raw.find(|c: char| !c.is_ascii_digit()).unwrap_or(raw.len());
    let (digits, mut unit) = raw.split_at(end);
    for word in ["s", "ms", "us"] {
        if unit.is_empty() && cur.eat_word(word) {
            unit = word;
        }
    }
    let invalid = || ConfigError::BirdConfParse(format!("invalid time '{raw}'"));
    let scale = match unit {
        "s" => 1_000_000,
        "ms" => 1000,
        "us" => 1,
        _ => return Err(invalid()),
    };
    let number: u32 = digits.parse().map_err(|_| invalid())?;
    Ok(u64::from(number) * scale)
}

fn millis(cur: &mut Cursor<'_>) -> Result<u32, ConfigError> {
    let ms = micros(cur)?.div_ceil(1000).max(1);
    Ok(ms.min(u32::MAX.into()) as u32)
}
