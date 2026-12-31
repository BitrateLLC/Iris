//! Parser for Iris's native configuration format (`iris.conf`).
//!
//! [`crate::syntax`] produces a tree of statements. Each block parser here takes the options it
//! knows out of a [`Block`], and [`Block::finish`] rejects whatever is left, so a misspelled
//! option is always an error with a line number.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::Path;
use std::str::FromStr;

use ipnet::IpNet;
use iris_auth::{
    BabelAuth, BfdAuth, BfdAuthType, MacAlgorithm, OspfAuth, TcpAoAlgorithm, TcpAoKey, TcpAuth,
};
use iris_filter::{DslError, DslFilter, FilterAction};
use iris_rib::{ChannelLimit, LimitAction};
use iris_sys::{KRT_DEFAULT_METRIC, RT_TABLE_MAIN};
use iris_types::csid::SidStructure;
use iris_types::te::Algorithms;
use iris_types::{
    AddrFamily, AdvertisedPrefix, AdvertisedRoute, AdvertisementConfig, AigpMode, BfdTimers,
    BgpRole, BgpsecConfig, DampingConfig, DelayCost, FlowActions, FlowField, FlowPart, FlowPrefix,
    FlowRule, FlowSpecMode, GracefulRestart, NetAddr, NextHopScope, OrfConfig, OrfPrefix,
    OverlayFamily, RouterPreference, Sid, SidAction, SpfDelay, Vrf, is_domain_name,
};

use crate::more::KINDS;
use crate::syntax::{Body, Loc, Stmt, Word, load};
use crate::*;

mod isis;
mod more;
mod nhrp;
mod pcep;
mod pim;
mod rift;
mod rip;
mod rsvp;
mod te;

const U16: RangeInclusive<u64> = 0..=u16::MAX as u64;
/// OSPF metrics have 24 bits, and the last one means unreachable.
const OSPF_METRIC: RangeInclusive<u64> = 1..=0xff_fffe;
const U32: RangeInclusive<u64> = 0..=u32::MAX as u64;
const PORT: RangeInclusive<u64> = 1..=u16::MAX as u64;
const ASN: RangeInclusive<u64> = 1..=u32::MAX as u64;
const SECS: RangeInclusive<u64> = 1..=u32::MAX as u64;
/// Bounds for the penalties and times of route flap damping.
const PENALTY: RangeInclusive<u64> = 1..=1_000_000;
const DAY: RangeInclusive<u64> = 1..=86_400;
const SECS16: RangeInclusive<u64> = 1..=u16::MAX as u64;

/// The algorithms of RFC 5709
const OSPF_MACS: [MacAlgorithm; 4] = [
    MacAlgorithm::HmacSha1,
    MacAlgorithm::HmacSha256,
    MacAlgorithm::HmacSha384,
    MacAlgorithm::HmacSha512,
];

/// Everything allowed at the top level, for spelling suggestions.
const TOP_LEVEL: [&str; 26] = [
    "router-id",
    "control-socket",
    "mpls",
    "srv6",
    "table",
    "let",
    "include",
    "function",
    "filter",
    "template",
    "static",
    "direct",
    "kernel",
    "pipe",
    "bgp",
    "ospf",
    "bfd",
    "rpki",
    "mrt",
    "bmp",
    "aggregate",
    "babel",
    "vrrp",
    "radv",
    "ldp",
    "flowspec",
];

/// Kinds of protocols that can stand in a list after `send to <name>`, with their filter constants
pub(crate) const SOURCES: [(&str, &str); 12] = [
    ("static", "RTS_STATIC"),
    ("direct", "RTS_DIRECT"),
    ("kernel", "RTS_KERNEL"),
    ("bgp", "RTS_BGP"),
    ("ospf", "RTS_OSPF"),
    ("babel", "RTS_BABEL"),
    ("aggregate", "RTS_AGGREGATED"),
    ("rsvp", "RTS_RSVP"),
    ("rip", "RTS_RIP"),
    ("isis", "RTS_ISIS"),
    ("nhrp", "RTS_NHRP"),
    ("rift", "RTS_RIFT"),
];

/// MPLS labels without a special meaning
const LABELS: RangeInclusive<u32> = 16..=0xf_ffff;

/// For protocols that exchange routes with tables
const NO_TABLE: &str = "exchanges routes with no table; the block of a table says which, as in \
                        `table main4 ipv4 { receive from <name> all; }`";

/// Which ways routes can go between tables and protocols of this kind
fn ways(kind: &str) -> &'static [&'static str] {
    match kind {
        "static" | "direct" | "nhrp" | "rsvp" => &["receive"],
        "ldp" => &["send"],
        "kernel" | "bgp" | "ospf" | "aggregate" | "babel" | "l3vpn" | "rip" | "isis" | "rift" => {
            &["receive", "send"]
        }
        _ => &[],
    }
}

/// The begin of a statement in the block of a table, such as `receive from name`
fn flow_to(way: &str, name: &str) -> String {
    let word = if way == "send" { "to" } else { "from" };
    format!("{way} {word} {name}")
}

/// Words that stand for a policy, so that nothing can have them as its name
const POLICY_WORDS: [&str; 6] = ["all", "nothing", "none", "only", "filter", "where"];

/// The first line of a filter that came from a list with names. It tells `emit` that it can write
/// the list again.
pub(crate) const NAMED_SOURCES: &str = "# from these blocks\n";

type Result<T> = std::result::Result<T, ConfigError>;

/// Also returns whether the text includes other files.
pub(crate) fn parse(text: &str, path: &Path) -> Result<(IrisConfig, bool)> {
    parse_config(text, path).map_err(|e| match (old_format(text), e) {
        (Some(hint), ConfigError::Syntax { file, line, msg }) => ConfigError::Syntax {
            msg: format!("{msg}\n{hint}"),
            file,
            line,
        },
        (_, e) => e,
    })
}

const RECEIVE_FROM: &str = "`receive from <name> ...;` in the block of the table";
const SEND_TO: &str = "`send to <name> ...;` in the block of the table";

/// What options were called before
const RENAMED: [(&str, &str); 9] = [
    ("receive", RECEIVE_FROM),
    ("send", SEND_TO),
    ("import", RECEIVE_FROM),
    ("export", SEND_TO),
    ("import-limit", "`accept-limit`"),
    ("export-limit", "`send-limit`"),
    ("import-target", "`receive-target`"),
    ("export-target", "`send-target`"),
    ("peer-table", "`from <table> to <table> all;`"),
];

/// Says how to write an option now that was called `key` before.
fn renamed(stmt: &Stmt, key: &str, what: &str) -> Option<ConfigError> {
    let (_, new) = RENAMED.iter().find(|(old, _)| *old == key)?;
    let old = stmt.key();
    let msg = format!("`{old}` in `{what}` is now written {new}");
    Some(stmt.loc.err(msg))
}

/// Recognizes the format that Iris used to load, to say what to do instead of only what is wrong.
fn old_format(text: &str) -> Option<&'static str> {
    text.lines().map(str::trim_start).find_map(|l| {
        if l.starts_with("router_id") || l.starts_with("[[") {
            Some("this looks like the old TOML format, which Iris no longer reads; see the README")
        } else {
            None
        }
    })
}

fn parse_config(text: &str, path: &Path) -> Result<(IrisConfig, bool)> {
    let start = Loc::new(path, 1);
    let mut b = Builder::default();
    let (stmts, has_includes) = load(text, path)?;
    // The other statements need to know the address families of the tables.
    let (tables, others): (Vec<_>, Vec<_>) = stmts.iter().partition(|s| s.key() == "table");
    for stmt in tables.into_iter().chain(others) {
        b.top_level(stmt)?;
    }
    Ok((b.finish(&start)?, has_includes))
}

/// The value words of one statement, read left to right.
struct Args<'a> {
    stmt: &'a Stmt,
    pos: usize,
}

impl<'a> Args<'a> {
    fn new(stmt: &'a Stmt) -> Self {
        Self { stmt, pos: 1 }
    }

    fn err(&self, msg: impl Into<String>) -> ConfigError {
        self.stmt.loc.err(msg)
    }

    fn peek(&self) -> Option<&'a Word> {
        self.stmt.words.get(self.pos)
    }

    /// Consumes `keyword` if it is next.
    fn eat(&mut self, keyword: &str) -> bool {
        let hit = self.peek().is_some_and(|w| !w.quoted && w.text == keyword);
        self.pos += usize::from(hit);
        hit
    }

    fn word(&mut self, what: &str) -> Result<&'a str> {
        let word = self
            .peek()
            .ok_or_else(|| self.err(format!("`{}` needs {what}", self.stmt.key())))?;
        self.pos += 1;
        Ok(&word.text)
    }

    fn invalid(&self, got: &str, want: &str) -> ConfigError {
        let line = self.stmt.words[self.pos - 1].line;
        self.stmt.loc.at(line).err(format!("`{got}` is not {want}"))
    }

    fn parse<T: FromStr>(&mut self, what: &str) -> Result<T> {
        let word = self.word(what)?;
        word.parse().map_err(|_| self.invalid(word, what))
    }

    fn integer(&self, text: &str, scale: u64, range: &RangeInclusive<u64>) -> Option<u64> {
        let n = text.parse::<u64>().ok()?.checked_mul(scale)?;
        range.contains(&n).then_some(n)
    }

    fn num<T: TryFrom<u64>>(&mut self, range: RangeInclusive<u64>) -> Result<T> {
        let want = format!("a number from {} to {}", range.start(), range.end());
        let word = self.word(&want)?;
        self.integer(word, 1, &range)
            .and_then(|n| T::try_from(n).ok())
            .ok_or_else(|| self.invalid(word, &want))
    }

    /// Seconds, or a value with a unit: `90`, `90s`, `5m`, `1h`.
    fn secs<T: TryFrom<u64>>(&mut self, range: RangeInclusive<u64>) -> Result<T> {
        let want = format!("a time from {}s to {}s", range.start(), range.end());
        let word = self.word(&want)?;
        let (digits, scale) = match word.as_bytes().last() {
            Some(b's') => (&word[..word.len() - 1], 1),
            Some(b'm') => (&word[..word.len() - 1], 60),
            Some(b'h') => (&word[..word.len() - 1], 3600),
            Some(b'd') => (&word[..word.len() - 1], 86400),
            _ => (word, 1),
        };
        self.integer(digits, scale, &range)
            .and_then(|n| T::try_from(n).ok())
            .ok_or_else(|| self.invalid(word, &want))
    }

    /// Sub-second times must have a unit: a bare number would read as seconds elsewhere.
    fn millis(&mut self) -> Result<u32> {
        let want = "a time with a unit, such as 300ms or 1s";
        let word = self.word(want)?;
        let (digits, scale) = if let Some(d) = word.strip_suffix("ms") {
            (d, 1)
        } else if let Some(d) = word.strip_suffix('s') {
            (d, 1000)
        } else {
            return Err(self.invalid(word, want));
        };
        self.integer(digits, scale, &(1..=u64::from(u32::MAX)))
            .map(|n| n as u32)
            .ok_or_else(|| self.invalid(word, want))
    }

    fn ipv6(&mut self, or_else: &str) -> Result<Ipv6Addr> {
        match self.ip()? {
            IpAddr::V6(ip) => Ok(ip),
            IpAddr::V4(_) => Err(self.err(or_else)),
        }
    }

    fn ip(&mut self) -> Result<IpAddr> {
        self.parse("an IP address")
    }

    fn prefix(&mut self) -> Result<NetAddr> {
        // `NetAddr` drops host bits while parsing, so look at the address as written.
        let net: IpNet = self.parse("a prefix such as 192.0.2.0/24")?;
        if net.addr() != net.network() {
            return Err(self.err(format!(
                "`{net}` has host bits set; did you mean {}?",
                net.trunc()
            )));
        }
        Ok(net.into())
    }

    /// `ADDR [port N]`. A link-local address can carry its interface index, as in `fe80::1%2`.
    fn endpoint(&mut self, default_port: Option<u16>) -> Result<SocketAddr> {
        let word = self.word("an IP address")?;
        let host = if word.contains(':') {
            format!("[{word}]:0")
        } else {
            format!("{word}:0")
        };
        let mut addr: SocketAddr = host
            .parse()
            .map_err(|_| self.invalid(word, "an IP address"))?;
        addr.set_port(match default_port {
            _ if self.eat("port") => self.num(PORT)?,
            Some(port) => port,
            None => return Err(self.err(format!("`{}` needs `port <number>`", self.stmt.key()))),
        });
        Ok(addr)
    }

    fn no_more_words(&self) -> Result<()> {
        let Some(extra) = self.peek() else {
            return Ok(());
        };
        let hint = if extra.line > self.stmt.words[self.pos - 1].line {
            "; is a `;` missing on the line before?"
        } else {
            ""
        };
        let msg = format!("unexpected `{}` in `{}`{hint}", extra.text, self.stmt.key());
        Err(self.stmt.loc.at(extra.line).err(msg))
    }

    /// The statement must end here.
    fn done(self) -> Result<()> {
        self.no_more_words()?;
        match self.stmt.body {
            Body::None => Ok(()),
            _ => Err(self.err(format!(
                "`{}` does not take a `{{ ... }}` block",
                self.stmt.key()
            ))),
        }
    }

    /// The statement may end in a block.
    fn block(self, what: String) -> Result<Block<'a>> {
        self.no_more_words()?;
        let stmts = match &self.stmt.body {
            Body::Block(stmts) => stmts.as_slice(),
            _ => &[],
        };
        Ok(Block::new(self.stmt.loc.clone(), what, stmts))
    }
}

/// The options of one `{ ... }` block.
struct Block<'a> {
    loc: Loc,
    /// How to refer to this block in messages, such as `bgp upstream`.
    what: String,
    stmts: &'a [Stmt],
    taken: Vec<bool>,
    known: Vec<&'static str>,
    /// The tables that a protocol exchanges routes with
    channels: &'a [Attached],
    /// In the options for a table: its name
    table: &'a str,
}

/// A table that a protocol exchanges routes with, and a statement like `ipv4 { ... }` that has the
/// options for it. What the block of the table says is among them: `receive all;`
type Attached = (TableConfig, Stmt);

impl<'a> Block<'a> {
    fn new(loc: Loc, what: String, stmts: &'a [Stmt]) -> Self {
        Self {
            loc,
            what,
            stmts,
            taken: vec![false; stmts.len()],
            known: Vec::new(),
            channels: &[],
            table: "",
        }
    }

    fn err(&self, msg: impl std::fmt::Display) -> ConfigError {
        self.loc.err(format!("{}: {msg}", self.what))
    }

    /// Takes an option that may be given any number of times.
    fn take_all(&mut self, key: &'static str) -> Vec<Args<'a>> {
        self.known.push(key);
        let mut found = Vec::new();
        for (stmt, taken) in self.stmts.iter().zip(&mut self.taken) {
            if stmt.key() == key {
                *taken = true;
                found.push(Args::new(stmt));
            }
        }
        found
    }

    /// Takes an option that may be given at most once.
    fn take(&mut self, key: &'static str) -> Result<Option<Args<'a>>> {
        let mut found = self.take_all(key).into_iter();
        let first = found.next();
        if let (Some(first), Some(again)) = (&first, found.next()) {
            let line = first.stmt.loc.line();
            return Err(again.err(format!("`{key}` is already set on line {line}")));
        }
        Ok(first)
    }

    /// Takes a single-value option.
    fn get<T>(
        &mut self,
        key: &'static str,
        read: impl FnOnce(&mut Args<'a>) -> Result<T>,
    ) -> Result<Option<T>> {
        let Some(mut args) = self.take(key)? else {
            return Ok(None);
        };
        let value = read(&mut args)?;
        args.done()?;
        Ok(Some(value))
    }

    /// Takes a switch: `key;` and `key on;` turn it on, `key off;` turns it off.
    fn flag(&mut self, key: &'static str, default: bool) -> Result<bool> {
        let value = self.get(key, |a| {
            if a.peek().is_none() || a.eat("on") {
                Ok(true)
            } else if a.eat("off") {
                Ok(false)
            } else {
                Err(a.err(format!("`{key}` is a switch: use `{key};`, `on` or `off`")))
            }
        })?;
        Ok(value.unwrap_or(default))
    }

    /// `vrf <name>;` or `vrf default;`
    fn vrf(&mut self) -> Result<Option<Vrf>> {
        self.get("vrf", |a| {
            Ok(match a.word("a name")? {
                "default" => Vrf::Outside,
                name => Vrf::Named(name.to_string()),
            })
        })
    }

    /// `bfd;`, `bfd off;` or `bfd { ... }`
    fn bfd(&mut self) -> Result<Option<BfdTimers>> {
        let Some(mut b) = self.bfd_block()? else {
            return Ok(None);
        };
        let timers = b.bfd_timers()?;
        b.finish()?;
        Ok(Some(timers))
    }

    /// The options of `bfd`, if it is on
    fn bfd_block(&mut self) -> Result<Option<Block<'a>>> {
        let Some(mut a) = self.take("bfd")? else {
            return Ok(None);
        };
        if a.eat("off") {
            a.done()?;
            return Ok(None);
        }
        a.eat("on");
        a.block(format!("{} bfd", self.what)).map(Some)
    }

    fn bfd_timers(&mut self) -> Result<BfdTimers> {
        let default = BfdTimers::default();
        Ok(BfdTimers {
            min_tx_ms: self
                .get("min-tx", Args::millis)?
                .unwrap_or(default.min_tx_ms),
            min_rx_ms: self
                .get("min-rx", Args::millis)?
                .unwrap_or(default.min_rx_ms),
            multiplier: self
                .get("multiplier", |a| a.num(1..=255))?
                .unwrap_or(default.multiplier),
        })
    }

    /// Rejects every option that was not taken.
    fn finish(self) -> Result<()> {
        let Some(i) = self.taken.iter().position(|taken| !taken) else {
            return Ok(());
        };
        let stmt = &self.stmts[i];
        // A pipe is the only one that names its tables in another way.
        let key = match stmt.key() {
            "table" if self.what.starts_with("pipe ") => "peer-table",
            key => key,
        };
        if let Some(error) = renamed(stmt, key, &self.what) {
            return Err(error);
        }
        Err(stmt.loc.err(format!(
            "unknown option `{}` in `{}`{}",
            stmt.key(),
            self.what,
            suggest(stmt.key(), &self.known)
        )))
    }
}

/// ` (did you mean ...?)` when one of `known` is close to `word`.
fn suggest(word: &str, known: &[&str]) -> String {
    let normalized = word.replace('_', "-");
    known
        .iter()
        .map(|k| (edit_distance(&normalized, k), k))
        .min()
        .filter(|(distance, k)| *distance <= (k.len() / 3).clamp(1, 3))
        .map_or_else(String::new, |(_, k)| format!("; did you mean `{k}`?"))
}

fn edit_distance(a: &str, b: &str) -> usize {
    let mut row: Vec<usize> = (0..=b.chars().count()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, cb) in b.chars().enumerate() {
            let substitute = diagonal + usize::from(ca != cb);
            diagonal = row[j + 1];
            row[j + 1] = substitute.min(diagonal + 1).min(row[j] + 1);
        }
    }
    row[b.chars().count()]
}

/// `<penalty> [min <time>] [max <time>]`, by default as in RFC 9616
fn delay_cost(a: &mut Args<'_>) -> Result<DelayCost> {
    let penalty = a.num(1..=65534)?;
    let (mut min_ms, mut max_ms) = (10, 120);
    if a.eat("min") {
        min_ms = a.millis()?;
    }
    if a.eat("max") {
        max_ms = a.millis()?;
    }
    if min_ms >= max_ms {
        return Err(a.err("the `max` time must be longer than the `min` time"));
    }
    Ok(DelayCost {
        penalty,
        min_ms,
        max_ms,
    })
}

fn vrrp(name: String, mut b: Block<'_>) -> Result<VrrpProtoConfig> {
    let disabled = b.flag("disabled", false)?;
    let interface = b.get("interface", |a| {
        a.word("an interface name").map(str::to_string)
    })?;
    let vrid = b.get("vrid", |a| a.num(1..=255))?;
    let mut addresses: Vec<IpAddr> = Vec::new();
    for mut a in b.take_all("address") {
        loop {
            let addr = a.ip()?;
            let unusable = match addr {
                IpAddr::V4(ip) => ip.is_broadcast(),
                IpAddr::V6(_) => false,
            };
            if unusable || addr.is_multicast() || addr.is_loopback() || addr.is_unspecified() {
                return Err(a.err(format!("`{addr}` cannot be a virtual address")));
            }
            if addresses.contains(&addr) {
                return Err(a.err(format!("`{addr}` is given twice")));
            }
            addresses.push(addr);
            if a.peek().is_none() {
                break;
            }
        }
        a.done()?;
    }
    let config = VrrpProtoConfig {
        name,
        table: NO_TABLE_NAME.into(),
        disabled,
        interface: String::new(),
        vrid: 0,
        addresses,
        priority: b.get("priority", |a| a.num(1..=255))?.unwrap_or(100),
        interval_ms: b.get("interval", Args::millis)?.unwrap_or(1000),
        preempt: b.flag("preempt", true)?,
        version: b.get("version", |a| a.num(2..=3))?.unwrap_or(3),
    };
    let missing = b.err("needs `interface <name>;`, `vrid <1-255>;` and `address <ip>;`");
    b.finish()?;
    match (interface, vrid) {
        (Some(interface), Some(vrid)) if !config.addresses.is_empty() => Ok(VrrpProtoConfig {
            interface,
            vrid,
            ..config
        }),
        _ => Err(missing),
    }
}

fn radv(name: String, mut b: Block<'_>) -> Result<RadvProtoConfig> {
    let disabled = b.flag("disabled", false)?;
    let mut interfaces = Vec::new();
    for mut a in b.take_all("interface") {
        let pattern = a.word("an interface name")?.to_string();
        let mut i = a.block(format!("{} interface {pattern}", b.what))?;
        interfaces.push(advertisement(pattern, &mut i)?);
        i.finish()?;
    }
    if interfaces.is_empty() {
        return Err(b.err("needs an `interface <name>;`"));
    }
    b.finish()?;
    Ok(RadvProtoConfig {
        name,
        table: NO_TABLE_NAME.into(),
        disabled,
        interfaces,
    })
}

/// The families of a session besides plain routes
/// Also returns whether to become the next hop of the routes into VPNs.
fn overlay_families(b: &mut Block<'_>) -> Result<(Vec<OverlayFamily>, bool)> {
    let mut all = Vec::new();
    let mut next_hop_self = false;
    if b.flag("route-targets", false)? {
        all.push(OverlayFamily::RouteTargets);
    }
    for (key, v4, v6) in [
        ("vpn", OverlayFamily::Vpn4, OverlayFamily::Vpn6),
        ("sr-policy", OverlayFamily::Policy4, OverlayFamily::Policy6),
    ] {
        b.get(key, |a| {
            let mut found = Vec::new();
            while a.peek().is_some() {
                if key == "vpn" && a.eat("next-hop-self") {
                    next_hop_self = true;
                    break;
                }
                found.push(match a.word("`ipv4` or `ipv6`")? {
                    "ipv4" => v4,
                    "ipv6" => v6,
                    other => return Err(a.invalid(other, "`ipv4` or `ipv6`")),
                });
            }
            // Without any: both
            all.extend(if found.is_empty() {
                vec![v4, v6]
            } else {
                found
            });
            Ok(())
        })?;
    }
    if b.flag("evpn", false)? {
        all.push(OverlayFamily::Evpn);
    }
    all.sort();
    all.dedup();
    Ok((all, next_hop_self))
}

fn flowspec(name: String, mut b: Block<'_>) -> Result<FlowspecProtoConfig> {
    let disabled = b.flag("disabled", false)?;
    let nftables = b.flag("nftables", false)?;
    let mut rules: Vec<(FlowRule, FlowActions)> = Vec::new();
    for a in b.take_all("rule") {
        let mut r = a.block(format!("{} rule", b.what))?;
        let rule = flow_rule(&mut r)?;
        let Some(actions) = r.get("then", flow_actions)? else {
            return Err(r.err("needs `then <actions>;`"));
        };
        if rules.iter().any(|(other, _)| *other == rule) {
            return Err(r.err("there is already a rule for the same packets"));
        }
        r.finish()?;
        rules.push((rule, actions));
    }
    b.finish()?;
    Ok(FlowspecProtoConfig {
        name,
        table: NO_TABLE_NAME.into(),
        disabled,
        rules,
        nftables,
    })
}

/// Which packets a rule is for
fn flow_rule(b: &mut Block<'_>) -> Result<FlowRule> {
    let mut parts = Vec::new();
    let family = b.get("family", |a| match a.word("`ipv4` or `ipv6`")? {
        "ipv4" => Ok(false),
        "ipv6" => Ok(true),
        other => Err(a.invalid(other, "`ipv4` or `ipv6`")),
    })?;
    let mut families = Vec::from_iter(family);
    for (key, part) in [
        ("destination", FlowPart::Destination as fn(FlowPrefix) -> _),
        ("source", FlowPart::Source),
    ] {
        if let Some(prefix) = b.get(key, |a| a.parse::<FlowPrefix>("a prefix"))? {
            families.push(prefix.address.is_ipv6());
            parts.push(part(prefix));
        }
    }
    for field in FlowField::EVERY {
        let tests = b.get(field.name(), |a| {
            let mut tests = Vec::new();
            loop {
                let word = a.word("what to compare with")?;
                let more = field.read_tests(word);
                tests.extend(more.ok_or_else(|| a.invalid(word, "a valid test"))?);
                if a.peek().is_none() {
                    return Ok(tests);
                }
            }
        })?;
        parts.extend(tests.map(|tests| FlowPart::Tests(field, tests)));
    }
    let Some(v6) = families.first() else {
        return Err(b.err("needs `family ipv4;` or `family ipv6;` without a prefix"));
    };
    if !families.iter().all(|other| other == v6) {
        return Err(b.err("a rule is either for IPv4 or for IPv6"));
    }
    FlowRule::new(*v6, parts).map_err(|e| b.err(e))
}

/// What happens to the packets
fn flow_actions(a: &mut Args<'_>) -> Result<FlowActions> {
    const ACTIONS: &str = "`accept`, `discard`, `rate`, `packet-rate`, `mark`, `redirect`, `sample` \
                           or `continue`";
    let mut actions = FlowActions::default();
    loop {
        match a.word(ACTIONS)? {
            "accept" => {}
            "discard" => actions.rate = Some(0),
            "rate" => actions.rate = Some(a.num(0..=u64::MAX)?),
            "packet-rate" => actions.packet_rate = Some(a.num(0..=u64::MAX)?),
            "mark" => actions.dscp = Some(a.num(0..=63)?),
            "sample" => actions.sample = true,
            "continue" => actions.go_on = true,
            "redirect" => {
                let word = a.word("a route target or an address")?;
                if let Ok(address) = word.parse() {
                    actions.target = Some(address);
                    if a.peek().is_none() {
                        return Ok(actions);
                    }
                    continue;
                }
                let target = FlowActions::read_redirect(word);
                let target = target.ok_or_else(|| a.invalid(word, "a route target"))?;
                actions.redirect = Some(target);
            }
            other => return Err(a.invalid(other, ACTIONS)),
        }
        if a.peek().is_none() {
            return Ok(actions);
        }
    }
}

fn advertisement(interface: String, b: &mut Block<'_>) -> Result<AdvertisementConfig> {
    const FOREVER: RangeInclusive<u64> = 0..=u32::MAX as u64;
    let mut cfg = AdvertisementConfig::new(interface);
    let ipv6 = |a: &mut Args<'_>| match a.prefix()? {
        NetAddr::V6(prefix) => Ok(prefix),
        other => Err(a.err(format!("`{other}` is not an IPv6 prefix"))),
    };
    if let Some(max) = b.get("max-interval", |a| a.secs(4..=1800))? {
        cfg.max_interval = max;
        cfg.min_interval = AdvertisementConfig::default_min_interval(max);
        cfg.lifetime = max * 3;
        cfg.dns_lifetime = u32::from(max) * 3;
    }
    if let Some(min) = b.get("min-interval", |a| a.secs(3..=1350))? {
        cfg.min_interval = min;
    }
    if let Some(lifetime) = b.get("lifetime", |a| a.secs(0..=9000))? {
        cfg.lifetime = lifetime;
    }
    cfg.vrrp = b.get("vrrp", |a| a.num(1..=255))?;
    cfg.preference = b.get("preference", preference)?.unwrap_or_default();
    cfg.managed = b.flag("managed", false)?;
    cfg.other_config = b.flag("other-config", false)?;
    if let Some(limit) = b.get("hop-limit", |a| a.num(0..=255))? {
        cfg.hop_limit = limit;
    }
    cfg.reachable_ms = b.get("reachable-time", Args::millis)?.unwrap_or(0);
    cfg.retransmit_ms = b.get("retransmit-time", Args::millis)?.unwrap_or(0);
    cfg.mtu = b.get("mtu", |a| a.num(1280..=u64::from(u32::MAX)))?;
    cfg.own_prefixes = b.flag("own-prefixes", true)?;
    if let Some(valid) = b.get("valid-lifetime", |a| a.secs(FOREVER))? {
        cfg.valid = valid;
        cfg.preferred = cfg.preferred.min(valid);
    }
    if let Some(preferred) = b.get("preferred-lifetime", |a| a.secs(FOREVER))? {
        cfg.preferred = preferred;
    }
    for mut a in b.take_all("prefix") {
        let mut p = AdvertisedPrefix {
            valid: cfg.valid,
            preferred: cfg.preferred,
            ..AdvertisedPrefix::new(ipv6(&mut a)?)
        };
        let mut o = a.block(format!("{} prefix {}", b.what, p.prefix))?;
        if let Some(valid) = o.get("valid-lifetime", |a| a.secs(FOREVER))? {
            p.valid = valid;
            p.preferred = p.preferred.min(valid);
        }
        if let Some(preferred) = o.get("preferred-lifetime", |a| a.secs(FOREVER))? {
            p.preferred = preferred;
        }
        p.on_link = o.flag("on-link", true)?;
        p.autonomous = o.flag("autonomous", true)?;
        o.finish()?;
        cfg.prefixes.push(p);
    }
    for mut a in b.take_all("route") {
        let prefix = ipv6(&mut a)?;
        let mut o = a.block(format!("{} route {prefix}", b.what))?;
        cfg.routes.push(AdvertisedRoute {
            prefix,
            preference: o.get("preference", preference)?.unwrap_or_default(),
            lifetime: o
                .get("lifetime", |a| a.secs(FOREVER))?
                .unwrap_or(u32::from(cfg.max_interval) * 3),
        });
        o.finish()?;
    }
    for mut a in b.take_all("dns-server") {
        while a.peek().is_some() {
            cfg.dns_servers.push(a.parse("an IPv6 address")?);
        }
        a.done()?;
    }
    for mut a in b.take_all("dns-search") {
        while a.peek().is_some() {
            let name = a.word("a domain name")?;
            if !is_domain_name(name) {
                return Err(a.invalid(name, "a domain name"));
            }
            cfg.dns_search.push(name.to_string());
        }
        a.done()?;
    }
    if let Some(lifetime) = b.get("dns-lifetime", |a| a.secs(FOREVER))? {
        cfg.dns_lifetime = lifetime;
    }
    cfg.nat64 = b.get("nat64-prefix", |a| {
        let prefix = ipv6(a)?;
        if ![32, 40, 48, 56, 64, 96].contains(&prefix.prefix_len()) {
            return Err(a.err("a NAT64 prefix has a length of 32, 40, 48, 56, 64 or 96"));
        }
        Ok(prefix)
    })?;
    Ok(cfg)
}

fn preference(a: &mut Args<'_>) -> Result<RouterPreference> {
    const WANT: &str = "`low`, `medium` or `high`";
    let word = a.word(WANT)?;
    let known = RouterPreference::ALL.iter().find(|(name, _)| *name == word);
    known.map(|(_, p)| *p).ok_or_else(|| a.invalid(word, WANT))
}

fn mpls(mut b: Block<'_>) -> Result<MplsConfig> {
    let mut routes: Vec<MplsRouteConfig> = Vec::new();
    for mut a in b.take_all("route") {
        let label = a.num(u64::from(*LABELS.start())..=u64::from(*LABELS.end()))?;
        if routes.iter().any(|r| r.label == label) {
            return Err(a.err(format!("label {label} already has a route")));
        }
        let nexthops = next_hops(&mut a)?;
        if nexthops.is_empty() && !a.eat("local") {
            return Err(a.err("expected `via <address>` or `local`"));
        }
        a.done()?;
        routes.push(MplsRouteConfig { label, nexthops });
    }
    let config = MplsConfig {
        interfaces: b.get("interfaces", word_list)?.unwrap_or_default(),
        labels: b
            .get("labels", |a| label_range(a))?
            .unwrap_or(DEFAULT_LABELS),
        routes,
    };
    if let Some(r) = config.routes.iter().find(|r| {
        let (first, last) = config.labels;
        (first..=last).contains(&r.label)
    }) {
        let (first, last) = config.labels;
        return Err(b.err(format!(
            "label {} is one of those that Iris assigns itself, `labels {first}-{last};`",
            r.label
        )));
    }
    b.finish()?;
    Ok(config)
}

/// `16000-23999`
fn label_range(a: &mut Args<'_>) -> Result<(u32, u32)> {
    const WANT: &str = "a range of MPLS labels as in `16000-23999`";
    let text = a.word(WANT)?;
    let range = text.split_once('-').and_then(|(first, last)| {
        let range: (u32, u32) = (first.parse().ok()?, last.parse().ok()?);
        let valid = LABELS.contains(&range.0) && LABELS.contains(&range.1) && range.0 <= range.1;
        valid.then_some(range)
    });
    range.ok_or_else(|| a.invalid(text, WANT))
}

/// The options every table attachment has.
struct Channel {
    table: String,
    preference: Option<u16>,
    import: Option<String>,
}

/// What the block of a table says about a protocol or a template
struct Flow {
    table: TableConfig,
    /// `receive` or `send` and the policy, without the name
    stmt: Stmt,
}

/// A policy like `static, my-peer`: which routes of `table` go somewhere
struct SourceList {
    loc: Loc,
    table: String,
    /// The name of its filter
    filter: String,
    words: Vec<String>,
}

#[derive(Default)]
struct Builder {
    router_id: Option<Ipv4Addr>,
    control_socket: Option<String>,
    mpls: Option<MplsConfig>,
    srv6: Option<Srv6Config>,
    tables: Vec<TableConfig>,
    functions: Vec<String>,
    function_locs: Vec<Loc>,
    filters: BTreeMap<String, FilterConfig>,
    /// Where each filter's script starts.
    filter_locs: HashMap<String, Loc>,
    protocols: Vec<ProtocolConfig>,
    /// Where each protocol and template is
    names: HashMap<String, Loc>,
    /// By the name of the protocol or template
    flows: BTreeMap<String, Vec<Flow>>,
    bgp_templates: HashMap<String, Vec<Stmt>>,
    /// Which families the sessions with a template have, if there are any sessions
    template_families: HashMap<String, Vec<AddrFamily>>,
    /// The sessions with a template
    template_sessions: HashMap<String, Vec<String>>,
    source_lists: Vec<SourceList>,
    /// The protocols that each table takes routes from
    received: HashMap<String, HashSet<String>>,
    // Filters may be used before they are defined, so uses are checked at the end.
    filter_uses: Vec<(Loc, String)>,
    /// The segments that routes of these families refer to
    sid_uses: Vec<(Loc, Ipv6Addr, AddrFamily)>,
}

impl Builder {
    fn top_level(&mut self, stmt: &Stmt) -> Result<()> {
        let mut args = Args::new(stmt);
        match stmt.key() {
            "router-id" => {
                if self.router_id.is_some() {
                    return Err(args.err("`router-id` is already set"));
                }
                self.router_id = Some(args.parse("an IPv4 address")?);
                args.done()
            }
            "control-socket" => {
                if self.control_socket.is_some() {
                    return Err(args.err("`control-socket` is already set"));
                }
                self.control_socket = Some(args.word("a path")?.to_string());
                args.done()
            }
            "table" => {
                let name = self.name(&mut args)?;
                let family = if args.eat("ipv4") {
                    AddrFamily::Ipv4
                } else if args.eat("ipv6") {
                    AddrFamily::Ipv6
                } else {
                    return Err(args.err("expected `table <name> ipv4;` or `table <name> ipv6;`"));
                };
                if self.tables.iter().any(|t| t.name == name) {
                    return Err(args.err(format!("table `{name}` is already defined")));
                }
                let table = TableConfig { name, family };
                self.tables.push(table.clone());
                let block = args.block(format!("table {}", table.name))?;
                self.table_flows(&table, block)
            }
            "function" => {
                let Body::Raw(text, _) = &stmt.body else {
                    return Err(args.err("expected `function name(...) { ... }`"));
                };
                self.functions.push(text.clone());
                self.function_locs.push(stmt.loc.clone());
                Ok(())
            }
            "filter" => {
                let name = self.name(&mut args)?;
                args.no_more_words()?;
                let Body::Raw(text, line) = &stmt.body else {
                    return Err(args.err("expected `filter <name> { ... }`"));
                };
                if [ACCEPT_ALL_FILTER, REJECT_ALL_FILTER].contains(&name.as_str()) {
                    return Err(args.err(format!("`{name}` is built in; pick another name")));
                }
                if self.filters.contains_key(&name) {
                    return Err(args.err(format!("filter `{name}` is already defined")));
                }
                self.add_filter(name, text.clone(), stmt.loc.at(*line));
                Ok(())
            }
            "template" => {
                if !args.eat("bgp") {
                    return Err(args.err("expected `template bgp <name> { ... }`"));
                }
                let name = self.name(&mut args)?;
                args.no_more_words()?;
                let Body::Block(stmts) = &stmt.body else {
                    return Err(args.err("expected `template bgp <name> { ... }`"));
                };
                if self
                    .bgp_templates
                    .insert(name.clone(), stmts.clone())
                    .is_some()
                {
                    return Err(args.err(format!("template `{name}` is already defined")));
                }
                let what = format!("template bgp {name}");
                reject_tables(&what, &name, stmts, &self.tables)?;
                self.new_name(name, &args)
            }
            "static" | "direct" | "kernel" | "pipe" | "bgp" | "ospf" | "bfd" | "rpki" | "mrt"
            | "bmp" | "aggregate" | "babel" | "vrrp" | "radv" | "ldp" | "flowspec" => {
                self.protocol(stmt, args)
            }
            kind if KINDS.contains(&kind) => self.protocol(stmt, args),
            "mpls" => {
                if self.mpls.is_some() {
                    return Err(args.err("there is already an `mpls` block"));
                }
                self.mpls = Some(mpls(args.block("mpls".into())?)?);
                Ok(())
            }
            "srv6" => {
                if self.srv6.is_some() {
                    return Err(args.err("there is already an `srv6` block"));
                }
                self.srv6 = Some(srv6(args.block("srv6".into())?)?);
                Ok(())
            }
            key => Err(args.err(format!(
                "unknown statement `{key}`{}",
                suggest(key, &[&TOP_LEVEL[..], &KINDS].concat())
            ))),
        }
    }

    fn name(&self, args: &mut Args<'_>) -> Result<String> {
        let name = args.word("a name")?;
        let ok = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':');
        if name.is_empty() || !name.chars().all(ok) {
            return Err(args.invalid(name, "a valid name (letters, digits, `_`, `-`, `.`, `:`)"));
        }
        Ok(name.to_string())
    }

    fn protocol(&mut self, stmt: &Stmt, mut args: Args<'_>) -> Result<()> {
        let kind = stmt.key();
        let name = self.name(&mut args)?;
        self.new_name(name.clone(), &args)?;

        let what = format!("{kind} {name}");
        if kind == "bgp" && args.eat("from") {
            let template = args.word("a template name")?;
            let base = self
                .bgp_templates
                .get(template)
                .ok_or_else(|| args.err(format!("there is no template `{template}`")))?;
            let own = match &stmt.body {
                Body::Block(stmts) => stmts.as_slice(),
                _ => &[],
            };
            let merged = merge(base, own);
            args.no_more_words()?;
            let mut block = Block::new(stmt.loc.clone(), what, &merged);
            let channels = self.attach(kind, &name, Some(template), &block)?;
            self.note_received(&name, &channels);
            let sessions = self.template_sessions.entry(template.to_string());
            sessions.or_default().push(name.clone());
            let used = self.template_families.entry(template.to_string());
            used.or_default()
                .extend(channels.iter().map(|(t, _)| t.family));
            block.channels = &channels;
            let vrf = block.vrf()?;
            let mut bgp = self.bgp(name, block)?;
            bgp.vrf = vrf.unwrap_or_default();
            self.protocols.push(ProtocolConfig::Bgp(Box::new(bgp)));
            return Ok(());
        }

        if !matches!(stmt.body, Body::Block(_)) {
            return Err(args.err(format!("expected `{what} {{ ... }}`")));
        }
        let mut block = args.block(what)?;
        let channels = self.attach(kind, &name, None, &block)?;
        self.note_received(&name, &channels);
        block.channels = &channels;
        let vrf = block.vrf()?;
        if KINDS.contains(&kind) {
            let more = self.more(kind, name, vrf, block)?;
            self.protocols.push(ProtocolConfig::More(Box::new(more)));
            return Ok(());
        }
        let useless = block.err("cannot be in a VRF");
        let mut protocol = match kind {
            "static" => ProtocolConfig::Static(self.static_routes(name, block)?),
            "direct" => ProtocolConfig::Direct(self.direct(name, block)?),
            "kernel" => ProtocolConfig::Kernel(self.kernel(name, block)?),
            "pipe" => ProtocolConfig::Pipe(self.pipe(name, block)?),
            "bgp" => ProtocolConfig::Bgp(Box::new(self.bgp(name, block)?)),
            "ospf" => ProtocolConfig::Ospf(self.ospf(name, block)?),
            "bfd" => ProtocolConfig::Bfd(self.bfd(name, block)?),
            "rpki" => ProtocolConfig::Rpki(self.rpki(name, block)?),
            "mrt" => ProtocolConfig::Mrt(self.mrt(name, block)?),
            "bmp" => ProtocolConfig::Bmp(self.bmp(name, block)?),
            "aggregate" => ProtocolConfig::Aggregator(self.aggregate(name, block)?),
            "babel" => ProtocolConfig::Babel(self.babel(name, block)?),
            "vrrp" => ProtocolConfig::Vrrp(vrrp(name, block)?),
            "radv" => ProtocolConfig::Radv(radv(name, block)?),
            "ldp" => ProtocolConfig::Ldp(self.ldp(name, block)?),
            "flowspec" => ProtocolConfig::Flowspec(flowspec(name, block)?),
            _ => unreachable!("top_level only passes protocol kinds"),
        };
        if let Some(vrf) = vrf {
            *protocol.vrf_mut().ok_or(useless)? = vrf;
        }
        self.protocols.push(protocol);
        Ok(())
    }

    /// Protocols and templates have different names, as tables refer to both.
    fn new_name(&mut self, name: String, args: &Args<'_>) -> Result<()> {
        if POLICY_WORDS.contains(&name.as_str()) {
            return Err(args.err(format!(
                "`{name}` cannot be a name, as it already means something after `send to`"
            )));
        }
        if let Some(first) = self.names.get(&name) {
            let line = first.line();
            return Err(args.err(format!("the name `{name}` is already used on line {line}")));
        }
        self.names.insert(name, args.stmt.loc.clone());
        Ok(())
    }

    /// Reads which routes go into a table and out of it.
    fn table_flows(&mut self, table: &TableConfig, mut b: Block<'_>) -> Result<()> {
        for (key, word) in [("receive", "from"), ("send", "to")] {
            for mut a in b.take_all(key) {
                if !a.eat(word) {
                    return Err(a.err(format!(
                        "expected `{key} {word} <name>` and which routes, as in \
                         `{key} {word} my-peer all;`"
                    )));
                }
                let name = self.name(&mut a)?;
                let flows = self.flows.entry(name).or_default();
                let is_same = |f: &&Flow| f.table.name == table.name && f.stmt.key() == key;
                if let Some(first) = flows.iter().find(is_same) {
                    let line = first.stmt.loc.line();
                    let name = &a.stmt.words[2].text;
                    return Err(a.err(format!(
                        "`{key} {word} {name}` is already set on line {line}"
                    )));
                }
                let mut stmt = a.stmt.clone();
                stmt.words.drain(1..3);
                flows.push(Flow {
                    table: table.clone(),
                    stmt,
                });
            }
        }
        b.finish()
    }

    /// Finds the tables that a protocol exchanges routes with, in the order of its `ipv4` and
    /// `ipv6` blocks. What a table says about the protocol replaces what it says about the
    /// template.
    fn attach(
        &self,
        kind: &str,
        name: &str,
        template: Option<&str>,
        block: &Block<'_>,
    ) -> Result<Vec<Attached>> {
        let what = &block.what;
        let ways = ways(kind);
        let named = |name: &str| self.flows.get(name).map_or(&[][..], Vec::as_slice);
        let own = named(name);
        let is_family = |s: &&Stmt| matches!(s.key(), "ipv4" | "ipv6");
        if let Some(flow) = own.iter().find(|f| !ways.contains(&f.stmt.key())) {
            return Err(flow.stmt.loc.err(match (kind, ways) {
                ("pipe", _) => {
                    format!(
                        "`{what}` itself says what it passes on: `from <table> to <table> all;`"
                    )
                }
                ("mrt" | "bmp" | "pim", _) => {
                    format!("`{what}` has no routes; it only needs `table <name>;` in its block")
                }
                (_, []) => format!("`{what}` does not exchange routes with tables"),
                (_, [way, ..]) => {
                    format!("`{what}` only works with `{}`", flow_to(way, name))
                }
            }));
        }
        if ways.is_empty() {
            let is_table = |s: &&Stmt| is_family(s) || s.key() == "table";
            return match block.stmts.iter().find(is_table) {
                Some(stmt) if !matches!(kind, "pipe" | "mrt" | "bmp" | "pim") => Err(stmt
                    .loc
                    .err(format!("`{what}` does not exchange routes with tables"))),
                _ => Ok(Vec::new()),
            };
        }
        reject_tables(what, name, block.stmts, &self.tables)?;

        let mut families: Vec<(AddrFamily, Option<&Stmt>)> = Vec::new();
        for stmt in block.stmts.iter().filter(is_family) {
            let family = match stmt.key() {
                "ipv4" => AddrFamily::Ipv4,
                _ => AddrFamily::Ipv6,
            };
            if let Some((_, Some(first))) = families.iter().find(|(f, _)| *f == family) {
                let line = first.loc.line();
                return Err(stmt
                    .loc
                    .err(format!("`{family}` is already set on line {line}")));
            }
            families.push((family, Some(stmt)));
        }
        for family in [AddrFamily::Ipv4, AddrFamily::Ipv6] {
            if families.iter().all(|(f, _)| *f != family) {
                families.push((family, None));
            }
        }

        let mut channels: Vec<Attached> = Vec::new();
        let mut left_out = None;
        for (family, options) in families {
            let mut flows: Vec<&Flow> = Vec::new();
            for way in ways {
                let of = |name| {
                    let is_wanted = |f: &&Flow| f.table.family == family && f.stmt.key() == *way;
                    named(name).iter().filter(is_wanted)
                };
                let before = flows.len();
                flows.extend(of(name));
                if flows.len() == before {
                    flows.extend(template.into_iter().flat_map(of));
                }
            }
            let Some(first) = flows.first() else {
                if let Some(stmt) = options {
                    let inside = match &stmt.body {
                        Body::Block(stmts) => stmts.as_slice(),
                        _ => &[],
                    };
                    let is_policy =
                        |s: &&Stmt| matches!(s.key(), "receive" | "send" | "import" | "export");
                    let old = inside.iter().find(is_policy);
                    let what_inside = format!("{what} {family}");
                    if let Some(error) = old.and_then(|s| renamed(s, s.key(), &what_inside)) {
                        return Err(error);
                    }
                    // The usual way for what is only there to get routes
                    let way = if kind == "kernel" { "send" } else { ways[0] };
                    return Err(stmt.loc.err(format!(
                        "no table says what to do with the {family} routes of `{what}`; add \
                         `{} all;` to the block of an {family} table",
                        flow_to(way, name)
                    )));
                }
                continue;
            };
            let table = &first.table;
            if kind == "bgp" && options.is_none() {
                let error = block.err(format!(
                    "needs `{family};` to exchange the routes of table `{}` with the neighbor",
                    table.name
                ));
                if own.iter().any(|f| f.table.family == family) {
                    return Err(error);
                }
                // Not every session with the template has to exchange routes of both families.
                left_out.get_or_insert(error);
                continue;
            }
            if let Some(other) = flows.iter().find(|f| f.table.name != table.name) {
                let line = first.stmt.loc.line();
                return Err(other.stmt.loc.err(format!(
                    "`{what}` already uses the {family} table `{}` on line {line}, and only one \
                     for each address family is possible",
                    table.name
                )));
            }

            let mut stmts = Vec::new();
            if let Some(options) = options {
                let options = Args::new(options).block(format!("{what} {family}"))?;
                stmts.extend_from_slice(options.stmts);
                if let Some(old) = stmts.iter().find(|s| matches!(s.key(), "receive" | "send")) {
                    let key = old.key();
                    return Err(old.loc.err(format!(
                        "`{key}` does not go here, but as `{} ...;` into the block of table `{}`",
                        flow_to(key, name),
                        table.name
                    )));
                }
            }
            // Without a statement for it, nothing is taken. Protocols do the same for `send`, but
            // for OSPF it matters if there is one.
            if ways.contains(&"receive") && flows.iter().all(|f| f.stmt.key() != "receive") {
                let word = |text: &str| Word {
                    text: text.into(),
                    quoted: false,
                    line: block.loc.line(),
                };
                stmts.push(Stmt {
                    loc: block.loc.clone(),
                    words: vec![word("receive"), word(REJECT_ALL_FILTER)],
                    body: Body::None,
                });
            }
            stmts.extend(flows.iter().map(|f| f.stmt.clone()));
            channels.push((
                table.clone(),
                Stmt {
                    loc: options.map_or(&block.loc, |s| &s.loc).clone(),
                    words: vec![Word {
                        text: family.to_string(),
                        quoted: false,
                        line: block.loc.line(),
                    }],
                    body: Body::Block(stmts),
                },
            ));
        }
        if let (true, Some(error)) = (channels.is_empty(), left_out) {
            return Err(error);
        }
        // For BGP, the first one is the main family of the session. The others do not care, so
        // that moving a block changes nothing.
        if kind != "bgp" {
            channels.sort_by_key(|(table, _)| table.family != AddrFamily::Ipv4);
        }
        Ok(channels)
    }

    /// Checks what tables say about templates, also if no session uses it. Returns the names of
    /// filters that are only there for this.
    fn check_template_flows(&mut self) -> Result<Vec<String>> {
        let mut found = Vec::new();
        for (name, flows) in &self.flows {
            if !self.bgp_templates.contains_key(name) {
                continue;
            }
            let families = self.template_families.get(name);
            for flow in flows {
                let family = flow.table.family;
                if families.is_some_and(|f| !f.contains(&family)) {
                    return Err(flow.stmt.loc.err(format!(
                        "this does nothing, as no session with the template `{name}` has \
                         `{family};`"
                    )));
                }
                let what = format!(
                    "template bgp {name} {} {}",
                    flow.table.name,
                    flow.stmt.key()
                );
                found.push((flow.stmt.clone(), what, flow.table.name.clone()));
            }
        }
        for (stmt, what, table) in &found {
            let from = (stmt.key() == "send").then_some(table.as_str());
            self.policy_of(Args::new(stmt), what.clone(), from)?;
        }
        Ok(found.into_iter().map(|(_, what, _)| what).collect())
    }

    /// Remembers which tables take routes from a protocol.
    fn note_received(&mut self, protocol: &str, channels: &[Attached]) {
        for (table, options) in channels {
            let Body::Block(stmts) = &options.body else {
                continue;
            };
            let policy = stmts.iter().find(|s| s.key() == "receive");
            let policy = policy.and_then(|s| s.words.get(1));
            if policy.is_some_and(|w| w.text != REJECT_ALL_FILTER) {
                let names = self.received.entry(table.name.clone()).or_default();
                names.insert(protocol.to_string());
            }
        }
    }

    /// Writes the filters of lists like `static, my-peer`, now that all names are known.
    fn resolve_sources(&mut self) -> Result<()> {
        // Pipes leave the names of routes as they are.
        let mut ways = Vec::new();
        let mut ranges = HashSet::new();
        for protocol in &self.protocols {
            let is_open = |f: &Option<String>| f.as_deref() != Some(REJECT_ALL_FILTER);
            match protocol {
                ProtocolConfig::Pipe(p) => {
                    if is_open(&p.export_filter) {
                        ways.push((&p.table, &p.peer_table));
                    }
                    if is_open(&p.import_filter) {
                        ways.push((&p.peer_table, &p.table));
                    }
                }
                ProtocolConfig::Bgp(b) if b.peer_range.is_some() => {
                    ranges.insert(b.name.as_str());
                }
                _ => {}
            }
        }
        let mut has_more = true;
        while has_more {
            has_more = false;
            for (from, to) in &ways {
                let names = self.received.get(*from).cloned().unwrap_or_default();
                let there = self.received.entry((*to).clone()).or_default();
                let before = there.len();
                there.extend(names);
                has_more |= there.len() > before;
            }
        }

        for list in std::mem::take(&mut self.source_lists) {
            let mut kinds: Vec<&str> = Vec::new();
            let mut names: Vec<&str> = Vec::new();
            for word in &list.words {
                let kind = SOURCES.iter().find(|(kind, _)| kind == word);
                let known = self.names.get(word);
                let own = std::slice::from_ref(word);
                let blocks = match (kind, known) {
                    (Some(_), Some(at)) => {
                        return Err(list.loc.err(format!(
                            "`{word}` can mean all `{word}` blocks, or the one with this name on \
                             line {}; give that another name",
                            at.line()
                        )));
                    }
                    (Some((_, constant)), None) => {
                        if !kinds.contains(constant) {
                            kinds.push(constant);
                        }
                        continue;
                    }
                    (None, Some(_)) if self.bgp_templates.contains_key(word) => self
                        .template_sessions
                        .get(word)
                        .map_or(&[][..], Vec::as_slice),
                    (None, Some(_)) => own,
                    (None, None) => {
                        let known = self.names.keys().map(String::as_str);
                        let known: Vec<&str> =
                            known.chain(SOURCES.iter().map(|(kind, _)| *kind)).collect();
                        return Err(list.loc.err(format!(
                            "`{word}` is neither a kind of protocol, such as `static`, nor the \
                             name of one{}",
                            suggest(word, &known)
                        )));
                    }
                };
                let received = self.received.get(&list.table);
                let is_there = |b: &&String| received.is_some_and(|names| names.contains(*b));
                let blocks: Vec<&str> =
                    blocks.iter().filter(is_there).map(String::as_str).collect();
                if blocks.is_empty() {
                    return Err(list.loc.err(format!(
                        "there are no routes from `{word}` in table `{}`, as it does not receive any",
                        list.table
                    )));
                }
                for block in blocks {
                    if !names.contains(&block) {
                        names.push(block);
                    }
                }
            }
            let mut any = Vec::new();
            if !kinds.is_empty() {
                any.push(format!("source ~ [ {} ]", kinds.join(", ")));
            }
            any.extend(names.iter().map(|name| match ranges.contains(name) {
                // Each neighbor has a session of its own.
                true => format!("proto ~ \"{name}/*\""),
                false => format!("proto = \"{name}\""),
            }));
            let mark = if names.is_empty() { "" } else { NAMED_SOURCES };
            let script = format!("{mark}if {} then accept; reject;", any.join(" || "));
            self.filter_locs.insert(list.filter.clone(), list.loc);
            self.filters.insert(list.filter, FilterConfig { script });
        }
        Ok(())
    }

    fn reject_all(&mut self) -> String {
        let filter = FilterConfig {
            script: "reject;".into(),
        };
        self.filters.insert(REJECT_ALL_FILTER.into(), filter);
        REJECT_ALL_FILTER.into()
    }

    fn add_filter(&mut self, name: String, script: String, loc: Loc) {
        self.filter_locs.insert(name.clone(), loc);
        self.filters.insert(name, FilterConfig { script });
    }

    /// Takes an option that names a table; `family` is what the table has to hold.
    fn table_option(
        &self,
        b: &mut Block<'_>,
        key: &'static str,
        family: Option<AddrFamily>,
    ) -> Result<Option<String>> {
        b.get(key, |a| {
            let table = self.known_table(a.word("a table name")?, &a.stmt.loc)?;
            if let Some(want) = family
                && table.family != want
            {
                return Err(a.err(format!(
                    "table `{}` holds {} routes, but {want} is needed here",
                    table.name, table.family
                )));
            }
            Ok(table.name.clone())
        })
    }

    /// The table with this name, or an error that says what to do
    fn known_table(&self, name: &str, loc: &Loc) -> Result<&TableConfig> {
        self.table_named(name).ok_or_else(|| {
            let names: Vec<&str> = self.tables.iter().map(|t| t.name.as_str()).collect();
            let hint = match suggest(name, &names) {
                hint if hint.is_empty() => {
                    format!("; create it with `table {name} ipv4;` or `table {name} ipv6;`")
                }
                hint => hint,
            };
            loc.err(format!("there is no table `{name}`{hint}"))
        })
    }

    fn table_named(&self, name: &str) -> Option<&TableConfig> {
        self.tables.iter().find(|t| t.name == name)
    }

    /// Takes the tables to exchange routes with and their options. There is at most one table for
    /// each address family.
    fn channels<'a>(&self, b: &mut Block<'a>) -> Result<Vec<(TableConfig, Block<'a>)>> {
        // `attach` has looked at them.
        b.take_all("ipv4");
        b.take_all("ipv6");
        let channels = b.channels.iter().map(|(table, options)| {
            let what = format!("{} {}", b.what, table.family);
            let mut block = Args::new(options).block(what)?;
            block.table = &table.name;
            Ok((table.clone(), block))
        });
        channels.collect()
    }

    /// Finishes `b` and returns its only table.
    fn one_channel<'a>(
        &self,
        b: Block<'a>,
        channels: Vec<(TableConfig, Block<'a>)>,
    ) -> Result<(TableConfig, Block<'a>)> {
        let wrong_count = b.err(if channels.is_empty() {
            NO_TABLE
        } else {
            "only deals with one address family; add a second block with another name for the other"
        });
        b.finish()?;
        match <[_; 1]>::try_from(channels) {
            Ok([channel]) => Ok(channel),
            Err(_) => Err(wrong_count),
        }
    }

    /// Takes a `receive` or `send` policy and returns the name of the filter that implements it.
    fn policy(&mut self, b: &mut Block<'_>, key: &'static str) -> Result<Option<String>> {
        let Some(args) = b.take(key)? else {
            return Ok(None);
        };
        // Names cannot contain spaces, so this never clashes with a filter from the file.
        let from = (key == "send").then_some(b.table);
        let inline = format!("{} {key}", b.what);
        self.policy_of(args, inline, from).map(Some)
    }

    /// Reads the policy at the end of a statement. If it is written in place, `inline` becomes the
    /// name of its filter. If the routes come from a table, that is `from`.
    fn policy_of(
        &mut self,
        mut args: Args<'_>,
        inline: String,
        from: Option<&str>,
    ) -> Result<String> {
        const WANT: &str = "`all`, `nothing`, `filter <name>`, `filter { ... }`, \
                            `where <condition>` or a list like `static, my-peer`";
        let stmt = args.stmt;
        match args.word(WANT)? {
            ACCEPT_ALL_FILTER => {
                self.add_filter(ACCEPT_ALL_FILTER.into(), "accept;".into(), stmt.loc.clone());
                args.done()?;
                Ok(ACCEPT_ALL_FILTER.to_string())
            }
            REJECT_ALL_FILTER => {
                self.add_filter(REJECT_ALL_FILTER.into(), "reject;".into(), stmt.loc.clone());
                args.done()?;
                Ok(REJECT_ALL_FILTER.to_string())
            }
            "filter" => {
                if let Body::Raw(text, line) = &stmt.body {
                    self.add_filter(inline.clone(), text.clone(), stmt.loc.at(*line));
                    return Ok(inline);
                }
                let name = args.word("a filter name")?.to_string();
                self.filter_uses.push((stmt.loc.clone(), name.clone()));
                args.done()?;
                Ok(name)
            }
            "where" => {
                let Body::Raw(expr, line) = &stmt.body else {
                    return Err(args.err("expected a condition after `where`"));
                };
                // The newline ends a trailing `#` comment in the condition.
                let script = format!("if {expr}\nthen accept; reject;");
                self.add_filter(inline.clone(), script, stmt.loc.at(*line));
                Ok(inline)
            }
            "none" => Err(args.err("`none` is now written `nothing`")),
            "only" if from.is_some() => {
                let rest: Vec<&str> = std::iter::from_fn(|| args.word("").ok()).collect();
                let rest = rest.join(" ");
                Err(args.err(format!(
                    "`only` is not needed any more; just write `{rest}`"
                )))
            }
            first => {
                let mut text = first.to_string();
                while args.peek().is_some() {
                    text = text + " " + args.word("a name")?;
                }
                let words: Vec<String> = text.split(',').map(|w| w.trim().to_string()).collect();
                if let Some(word) = words.iter().find(|w| w.is_empty() || w.contains(' ')) {
                    return Err(args.err(format!(
                        "`{word}` is not a policy; expected {WANT}. Put commas between names"
                    )));
                }
                let Some(table) = from else {
                    return Err(args.err(format!(
                        "`{text}` is not possible here, as these are the routes of one protocol; \
                         expected `all`, `nothing`, `filter ...` or `where ...`"
                    )));
                };
                args.done()?;
                // Not all names are known yet; `resolve_sources` fills in the script.
                self.source_lists.push(SourceList {
                    loc: stmt.loc.clone(),
                    table: table.to_string(),
                    filter: inline.clone(),
                    words,
                });
                Ok(inline)
            }
        }
    }

    fn channel(&mut self, b: &mut Block<'_>, table: &TableConfig) -> Result<Channel> {
        Ok(Channel {
            table: table.name.clone(),
            preference: b.get("preference", |a| a.num(U16))?,
            import: self.policy(b, "receive")?,
        })
    }

    fn static_routes(&mut self, name: String, mut b: Block<'_>) -> Result<StaticProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let routes = b.take_all("route");
        let channel = self.channels(&mut b)?;
        let what = b.what.clone();
        let (table, mut ch) = self.one_channel(b, channel)?;

        let mut parsed = Vec::with_capacity(routes.len());
        for mut a in routes {
            let prefix = a.prefix()?;
            if prefix.family() != table.family {
                return Err(a.err(format!(
                    "{prefix} does not belong in the {} table of `{what}`",
                    table.family
                )));
            }
            let from = if a.eat("from") {
                let source = match IpNet::from(a.prefix()?) {
                    IpNet::V6(source) => prefix.from_source(source),
                    IpNet::V4(_) => None,
                };
                Some(source.ok_or_else(|| {
                    a.err("`from` needs an IPv6 prefix other than ::/0, and only works for IPv6")
                })?)
            } else {
                None
            };
            parsed.push(static_route(a, from.unwrap_or(prefix))?);
        }
        let common = self.channel(&mut ch, &table)?;
        let cfg = StaticProtoConfig {
            name,
            table: common.table,
            disabled,
            vrf: Vrf::Any,
            preference: common.preference.unwrap_or(200),
            keep_filtered: ch.flag("keep-filtered", false)?,
            import_limit: limit(&mut ch, "accept-limit", false)?,
            import_filter: common.import,
            routes: parsed,
        };
        ch.finish()?;
        Ok(cfg)
    }

    fn direct(&mut self, name: String, mut b: Block<'_>) -> Result<DirectProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let scan_interval_secs = b.get("scan-interval", |a| a.secs(SECS))?.unwrap_or(10);
        let interfaces = b.get("interfaces", word_list)?.unwrap_or_default();
        let exclude = b.get("exclude-interfaces", word_list)?.unwrap_or_default();
        let channel = self.channels(&mut b)?;
        let (table, mut ch) = self.one_channel(b, channel)?;
        let common = self.channel(&mut ch, &table)?;
        ch.finish()?;
        Ok(DirectProtoConfig {
            name,
            table: common.table,
            disabled,
            vrf: Vrf::Any,
            preference: common.preference.unwrap_or(240),
            scan_interval_secs,
            interfaces,
            exclude,
            import_filter: common.import,
        })
    }

    fn kernel(&mut self, name: String, mut b: Block<'_>) -> Result<KernelProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let kernel_table = b.get("kernel-table", |a| a.num(1..=u64::from(u32::MAX)))?;
        let metric = b.get("metric", |a| a.num(U32))?;
        let scan_time_secs = b.get("scan-interval", |a| a.secs(SECS))?.unwrap_or(20);
        let learn = b.flag("learn", false)?;
        let persist = b.flag("persist", false)?;
        let ecmp_limit = b.get("ecmp-limit", |a| a.num(1..=256))?;
        let preferred_source = b.get("preferred-source", Args::ip)?;
        let channel = self.channels(&mut b)?;
        let (table, mut ch) = self.one_channel(b, channel)?;
        let common = self.channel(&mut ch, &table)?;
        let export_filter = self.policy(&mut ch, "send")?;
        ch.finish()?;
        Ok(KernelProtoConfig {
            name,
            table: common.table,
            disabled,
            vrf: Vrf::Any,
            kernel_table: kernel_table.unwrap_or(RT_TABLE_MAIN),
            preference: common.preference.unwrap_or(10),
            metric: metric.unwrap_or(KRT_DEFAULT_METRIC),
            scan_time_secs,
            learn,
            persist,
            ecmp_limit,
            preferred_source,
            import_filter: common.import,
            export_filter,
        })
    }

    fn pipe(&mut self, name: String, mut b: Block<'_>) -> Result<PipeProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let transparent = b.get("mode", |a| match a.word("`transparent` or `opaque`")? {
            "transparent" => Ok(true),
            "opaque" => Ok(false),
            other => Err(a.invalid(other, "`transparent` or `opaque`")),
        })?;
        const WANT: &str = "`from <table> to <table>` and what to pass on, such as `all`";
        let mut ways: Vec<(String, String, String)> = Vec::new();
        for mut a in b.take_all("from") {
            let table = |a: &mut Args<'_>| -> Result<String> {
                let table = a.word(WANT)?;
                self.known_table(table, &a.stmt.loc)?;
                Ok(table.to_string())
            };
            let from = table(&mut a)?;
            if !a.eat("to") {
                return Err(a.err(format!("expected {WANT}")));
            }
            let to = table(&mut a)?;
            if let Some((first_from, first_to, _)) = ways.first()
                && (&from, &to) != (first_to, first_from)
            {
                return Err(a.err(format!(
                    "the only other way possible here is `from {first_to} to {first_from}`"
                )));
            }
            if ways.len() == 2 {
                return Err(a.err("both ways are already set"));
            }
            let inline = format!("{} from {from} to {to}", b.what);
            let policy = self.policy_of(a, inline, Some(&from))?;
            ways.push((from, to, policy));
        }
        let missing = b.err(format!("needs {WANT}"));
        b.finish()?;
        let mut ways = ways.into_iter();
        let (table, peer_table, there) = ways.next().ok_or(missing)?;
        Ok(PipeProtoConfig {
            name,
            table,
            peer_table,
            disabled,
            transparent: transparent.unwrap_or(true),
            // A way that is not there is closed.
            import_filter: Some(match ways.next() {
                Some((_, _, back)) => back,
                None => self.reject_all(),
            }),
            export_filter: Some(there),
        })
    }

    fn bgp(&mut self, name: String, mut b: Block<'_>) -> Result<BgpProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let local = b.get("local", |a| {
            let addr = if a.eat("as") {
                None
            } else {
                let ip = a.ip()?;
                if !a.eat("as") {
                    return Err(a.err("expected `local [<address>] as <asn>;`"));
                }
                Some(ip)
            };
            Ok((addr, a.num(ASN)?))
        })?;
        let neighbor = b.get("neighbor", neighbor)?;
        let listen_addr = b.get("listen", |a| a.endpoint(Some(179)))?;
        let passive = b.flag("passive", false)?;
        let hold_time = b.get("hold-time", |a| a.secs(U16))?.unwrap_or(90);
        let rs_client = b.flag("rs-client", false)?;
        let enforce_first_as = b.flag("enforce-first-as", false)?;
        let rr_client = b.flag("rr-client", false)?;
        let rr_cluster_id = b.get("rr-cluster-id", |a| a.parse("an IPv4 address"))?;
        let graceful_restart = b.get("graceful-restart", graceful_restart_mode)?;
        // RFC 4724 gives the restart time 12 bits.
        let long_lived_gr = b.get("long-lived-graceful-restart", graceful_restart_mode)?;
        // RFC 9494 gives it 24 bits.
        let long_lived_gr_time = b.get("long-lived-stale-time", |a| a.secs(1..=0xFF_FFFF))?;
        let gr_time = b
            .get("graceful-restart-time", |a| a.secs(0..=4095))?
            .unwrap_or(120);
        let bfd = b.bfd()?;
        let rpki_reload = b.flag("rpki-reload", false)?;
        let graceful_notification = b.flag("graceful-notification", false)?;
        let honor_blackhole = b.flag("honor-blackhole", false)?;
        let send_validation_state = b.flag("send-validation-state", false)?;
        let damping = damping(&mut b)?;
        let password = b.get("password", |a| Ok(a.word("a quoted password")?.to_string()))?;
        let mut keys = Vec::new();
        for mut a in b.take_all("tcp-ao") {
            keys.push(tcp_ao_key(&mut a)?);
            a.done()?;
        }
        let tcp_auth = match password {
            Some(_) if !keys.is_empty() => {
                return Err(b.err("takes either `password` or `tcp-ao`, not both"));
            }
            Some(password) => TcpAuth::Md5(password),
            None if keys.is_empty() => TcpAuth::None,
            None => TcpAuth::Ao(keys),
        };
        let extended_messages = b.flag("extended-messages", false)?;
        let link_state = b.flag("link-state", false)?;
        let (overlays, vpn_next_hop_self) = overlay_families(&mut b)?;
        let segment_routing = te::segment_routing(&mut b, &Vec::new())?;
        let flow_spec = b.get("flowspec", |a| {
            Ok(if a.eat("unchecked") {
                FlowSpecMode::Unchecked
            } else if a.eat("off") {
                FlowSpecMode::Off
            } else {
                a.eat("on");
                FlowSpecMode::On
            })
        })?;
        let confederation = b.get("confederation", |a| a.num(ASN))?;
        let confederation_member = b.flag("confederation-member", false)?;
        let aigp = b.get("aigp", |a| match a.word("`on`, `off` or `originate`")? {
            "on" => Ok(AigpMode::On),
            "off" => Ok(AigpMode::Off),
            "originate" => Ok(AigpMode::Originate),
            other => Err(a.invalid(other, "`on`, `off` or `originate`")),
        })?;
        let prefer_older = b.flag("prefer-older", false)?;
        let srv6 = b.flag("srv6", false)?;
        let multihop = b.get("multihop", |a| a.num(1..=255))?;
        let ttl_security = b.flag("ttl-security", false)?;
        let extended_next_hop = b.flag("extended-next-hop", false)?;
        let local_role = b.get("role", role)?;
        let allow_local_as = b.get("allow-local-as", |a| a.num(0..=255))?.unwrap_or(0);
        let allow_as_sets = b.flag("allow-as-sets", false)?;
        let previous_as = b.get("previous-as", |a| a.num(ASN))?;
        let bgpsec = bgpsec(&mut b)?;
        let mut labels = Vec::new();
        for mut a in b.take_all("label") {
            labels.push(a.word("a label")?.to_string());
            a.done()?;
        }
        let send_hold_time = b.get("send-hold-time", |a| {
            let time = a.secs(U16)?;
            if time != 0 && time <= hold_time {
                return Err(a.err("must be longer than `hold-time`, or 0"));
            }
            Ok(time)
        })?;
        let graceful_shutdown = b.flag("graceful-shutdown", false)?;
        let graceful_shutdown_auto_lp = b.flag("honor-graceful-shutdown", false)?;

        let mut channels = self.channels(&mut b)?.into_iter();
        let no_local = b.err("needs `local [<address>] as <asn>;`");
        let no_neighbor = b.err("needs `neighbor <address> as <asn>;`");
        let no_srv6 =
            b.err("`srv6-sid` needs `srv6;` in the block, and does not go with `labeled`");
        let no_channel = b.err(NO_TABLE);
        b.finish()?;
        let (local_addr, local_as) = local.ok_or(no_local)?;
        let neighbor = neighbor.ok_or(no_neighbor)?;
        let (table, ch) = channels.next().ok_or(no_channel)?;
        let first = self.bgp_channel(ch, &table, false)?;
        let second = match channels.next() {
            Some((table, ch)) => Some(self.bgp_channel(ch, &table, true)?),
            None => None,
        };

        let channels = [Some(&first), second.as_ref()];
        let conflicts = |c: &&BgpChannel| c.srv6_sid.is_some() && (!srv6 || c.labeled);
        if channels.iter().flatten().any(conflicts) {
            return Err(no_srv6);
        }

        let keep = |own| {
            if rs_client { NextHopScope::Always } else { own }
        };
        let mut cfg = BgpProtoConfig {
            name,
            table: first.common.table,
            disabled,
            vrf: Vrf::Any,
            local_as,
            peer_as: neighbor.asn,
            peer_external: neighbor.external,
            peer_addr: neighbor.addr,
            peer_interface: neighbor.interface,
            peer_port: neighbor.port,
            listen_addr,
            // Nobody to dial when the neighbor is a range.
            passive: passive || neighbor.range.is_some(),
            local_addr,
            tcp_auth,
            hold_time,
            preference: first.common.preference.unwrap_or(100),
            next_hop_self: first.next_hop_self,
            next_hop_keep: keep(first.next_hop_keep),
            rs_client,
            enforce_first_as,
            igp_table: first.igp_table,
            rr_client,
            rr_cluster_id,
            graceful_restart: graceful_restart.unwrap_or(GracefulRestart::On),
            gr_time,
            long_lived_gr: long_lived_gr.unwrap_or(GracefulRestart::Off),
            long_lived_gr_time: long_lived_gr_time.unwrap_or(LONG_LIVED_STALE_TIME),
            bfd,
            rpki_reload,
            graceful_notification,
            honor_blackhole,
            send_validation_state,
            orf: first.orf,
            secondary_orf: OrfConfig::default(),
            damping,
            keep_filtered: first.keep_filtered,
            add_path_rx: first.add_path.0,
            add_path_tx: first.add_path.1,
            multihop,
            ttl_security,
            extended_next_hop,
            extended_messages,
            link_state,
            flow_spec: flow_spec.unwrap_or_default(),
            overlays,
            vpn_next_hop_self,
            segment_routing,
            confederation,
            confederation_member,
            aigp,
            prefer_older,
            local_role,
            allow_local_as,
            allow_as_sets,
            previous_as,
            bgpsec,
            labels,
            send_hold_time,
            graceful_shutdown,
            graceful_shutdown_auto_lp,
            peer_range: neighbor.range.map(|r| r.to_string()),
            labeled: first.labeled,
            secondary_labeled: false,
            srv6,
            srv6_sid: first.srv6_sid,
            secondary_srv6_sid: None,
            secondary_table: None,
            other_table: None,
            secondary_local_addr: None,
            secondary_igp_table: None,
            secondary_preference: None,
            secondary_next_hop_self: None,
            secondary_next_hop_keep: None,
            secondary_add_path_rx: None,
            secondary_add_path_tx: None,
            secondary_keep_filtered: None,
            secondary_import_limit: None,
            secondary_receive_limit: None,
            secondary_export_limit: None,
            secondary_import_filter: None,
            secondary_export_filter: None,
            import_limit: first.import_limit,
            receive_limit: first.receive_limit,
            export_limit: first.export_limit,
            import_filter: first.common.import,
            export_filter: first.export,
        };
        if let Some(second) = second {
            // Set every value: `None` would fall back to the first channel for some of them.
            cfg.secondary_labeled = second.labeled;
            cfg.secondary_srv6_sid = second.srv6_sid;
            cfg.secondary_table = Some(second.common.table);
            cfg.secondary_local_addr = second.next_hop_address;
            cfg.secondary_igp_table = second.igp_table;
            cfg.secondary_preference = Some(second.common.preference.unwrap_or(100));
            cfg.secondary_next_hop_self = Some(second.next_hop_self);
            cfg.secondary_next_hop_keep = Some(keep(second.next_hop_keep));
            cfg.secondary_add_path_rx = Some(second.add_path.0);
            cfg.secondary_add_path_tx = Some(second.add_path.1);
            cfg.secondary_keep_filtered = Some(second.keep_filtered);
            cfg.secondary_import_limit = second.import_limit;
            cfg.secondary_receive_limit = second.receive_limit;
            cfg.secondary_export_limit = second.export_limit;
            cfg.secondary_orf = second.orf;
            cfg.secondary_import_filter = second.common.import;
            cfg.secondary_export_filter = second.export;
        }
        Ok(cfg)
    }

    fn bgp_channel(
        &mut self,
        mut b: Block<'_>,
        table: &TableConfig,
        second: bool,
    ) -> Result<BgpChannel> {
        let family = table.family;
        let next_hop_address = b.get("next-hop-address", |a| {
            if !second {
                return Err(a.err(
                    "the first address family announces the session's own address; \
                     set it with `local <address> as <asn>;`",
                ));
            }
            a.ip()
        })?;
        let channel = BgpChannel {
            common: self.channel(&mut b, table)?,
            export: self.policy(&mut b, "send")?,
            next_hop_address,
            labeled: b.flag("labeled", false)?,
            srv6_sid: b.get("srv6-sid", |a| {
                let address = a.ipv6("a segment is an IPv6 address")?;
                self.sid_uses.push((a.stmt.loc.clone(), address, family));
                // `finish` puts in what the segment does.
                let action = SidAction::End;
                Ok(Sid {
                    address,
                    action,
                    next: None,
                    psp: false,
                })
            })?,
            next_hop_self: next_hop_scope(&mut b, "next-hop-self")?,
            next_hop_keep: next_hop_scope(&mut b, "next-hop-keep")?,
            igp_table: self.table_option(&mut b, "igp-table", Some(family))?,
            add_path: b
                .get("add-paths", |a| {
                    match a.word("`rx`, `tx`, `both` or `off`")? {
                        "rx" => Ok((true, false)),
                        "tx" => Ok((false, true)),
                        "both" => Ok((true, true)),
                        "off" => Ok((false, false)),
                        other => Err(a.invalid(other, "`rx`, `tx`, `both` or `off`")),
                    }
                })?
                .unwrap_or_default(),
            keep_filtered: b.flag("keep-filtered", false)?,
            import_limit: limit(&mut b, "accept-limit", true)?,
            receive_limit: limit(&mut b, "receive-limit", true)?,
            export_limit: limit(&mut b, "send-limit", true)?,
            orf: orf(&mut b, family)?,
        };
        b.finish()?;
        Ok(channel)
    }

    fn ospf(&mut self, name: String, mut b: Block<'_>) -> Result<OspfProtoConfig> {
        const OLD: [&str; 14] = [
            "transport",
            "stub-area",
            "nssa",
            "default-cost",
            "hello-interval",
            "dead-interval",
            "network-type",
            "network-mask",
            "priority",
            "bfd",
            "authentication",
            "network",
            "summary",
            "neighbor",
        ];
        if let Some(stmt) = b.stmts.iter().find(|s| OLD.contains(&s.key())) {
            return Err(stmt.loc.err(format!(
                "`{}` does not go here; OSPF options are now set like this: \
                 `area 0 {{ interface eth0 {{ cost 10; }} }}`",
                stmt.key()
            )));
        }
        let version = b.get("version", |a| a.num(2..=3))?.unwrap_or(2);
        let disabled = b.flag("disabled", false)?;
        let stub_router = b.flag("stub-router", false)?;
        let fast_reroute = b.flag("fast-reroute", false)?;
        let spf_delay = spf_delay(&mut b)?;
        let algorithms = te::algorithms(&mut b)?;
        let traffic_engineering = b.get("traffic-engineering", |a| {
            let address = a.ip()?;
            if address.is_ipv4() != (version == 2) {
                return Err(a.err("needs an IPv4 address for version 2 and an IPv6 address for 3"));
            }
            Ok(address)
        })?;
        let segment_routing = te::segment_routing(&mut b, &algorithms)?;
        let link_state = match b.take("link-state")? {
            Some(mut a) => {
                let instance = if a.eat("instance") {
                    a.num(0..=u64::MAX)?
                } else {
                    0
                };
                a.done()?;
                Some(instance)
            }
            None => None,
        };
        let mut areas = Vec::new();
        for mut a in b.take_all("area") {
            let word = a.word("an area ID")?;
            let id = word.parse::<u32>().map(Ipv4Addr::from);
            let id = id
                .or_else(|_| word.parse())
                .map_err(|_| a.invalid(word, "an area ID such as 0 or 0.0.0.1"))?;
            let block = a.block(format!("{} area {word}", b.what))?;
            areas.push(ospf_area(id, version, &algorithms, block)?);
        }
        if !algorithms.is_empty()
            && segment_routing.is_none()
            && areas.iter().all(|area| area.locators.is_empty())
        {
            return Err(b.err("`flex-algorithm` needs `segment-routing` or a `locator`"));
        }
        let channel = self.channels(&mut b)?;
        let (table, mut ch) = self.one_channel(b, channel)?;
        let family = table.family;
        if version == 2 && family == AddrFamily::Ipv6 {
            return Err(ch.err("OSPFv2 needs an IPv4 table"));
        }
        let common = self.channel(&mut ch, &table)?;
        let export_filter = self.policy(&mut ch, "send")?;
        ch.finish()?;
        let mut ospf = OspfProtoConfig {
            name,
            table: common.table,
            disabled,
            vrf: Vrf::Any,
            version,
            family,
            stub_router,
            fast_reroute,
            segment_routing,
            algorithms,
            traffic_engineering,
            spf_delay,
            link_state,
            areas,
            preference: common.preference.unwrap_or(150),
            import_filter: common.import,
            export_filter,
        };
        ospf.use_default_instance();
        Ok(ospf)
    }

    fn bfd(&mut self, name: String, mut b: Block<'_>) -> Result<BfdProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let bind_addr = b
            .get("listen", |a| a.endpoint(Some(3784)))?
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 3784)));
        let mut neighbors = Vec::new();
        for mut a in b.take_all("neighbor") {
            let peer_addr = a.endpoint(Some(3784))?;
            let mut n = a.block(format!("{} neighbor {}", b.what, peer_addr.ip()))?;
            let entry = BfdNeighborEntryConfig {
                peer_addr,
                timers: n.bfd_timers()?,
                auth: n.get("authentication", bfd_auth)?,
                demand_secs: n.get("demand", |a| a.secs(1..=86400))?,
                echo: n.flag("echo", false)?,
                interface: n.get("interface", |a| {
                    a.word("an interface name").map(str::to_string)
                })?,
            };
            if entry.echo && entry.demand_secs.is_some() {
                return Err(n.err("`echo` does not go together with `demand`"));
            }
            if entry.interface.is_some() && !entry.echo {
                return Err(n.err("`interface` is only for `echo`"));
            }
            neighbors.push(entry);
            n.finish()?;
        }
        let auth = b.get("authentication", bfd_auth)?;
        let demand_secs = b.get("demand", |a| a.secs(1..=86400))?;
        b.finish()?;
        Ok(BfdProtoConfig {
            name,
            table: NO_TABLE_NAME.into(),
            disabled,
            vrf: Vrf::Any,
            bind_addr,
            neighbors,
            auth,
            demand_secs,
        })
    }

    fn rpki(&mut self, name: String, mut b: Block<'_>) -> Result<RpkiProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let ssh = match b.take("ssh")? {
            Some(a) => {
                let mut b = a.block("`ssh`".into())?;
                let path = |a: &mut Args<'_>| a.word("a file name").map(str::to_string);
                let user = b.get("user", |a| a.word("a user name").map(str::to_string))?;
                let private_key = b.get("private-key", path)?;
                let known_hosts = b.get("known-hosts", path)?;
                let missing = b.err("needs `user <name>;` and `private-key \"<file>\";`");
                b.finish()?;
                let (Some(user), Some(private_key)) = (user, private_key) else {
                    return Err(missing);
                };
                Some(RpkiSshConfig {
                    user,
                    private_key,
                    known_hosts,
                })
            }
            None => None,
        };
        let default_port = if ssh.is_some() { 22 } else { 323 };
        let server = b.get("server", |a| {
            let host = a.word("a host name or an IP address")?;
            let is_name = |c: char| c.is_ascii_alphanumeric() || "-_.:%".contains(c);
            if host.starts_with(['-', '.']) || !host.chars().all(is_name) {
                return Err(a.invalid(host, "a host name or an IP address"));
            }
            let port = match a.eat("port") {
                true => a.num(PORT)?,
                false => default_port,
            };
            Ok((host.to_string(), port))
        })?;
        if ssh.is_some() && server.is_none() {
            return Err(b.err("`ssh` needs `server <name>;`"));
        }
        let mut interval = |key, default| {
            let given = b.get(key, |a| {
                Ok(RpkiInterval {
                    secs: a.secs(SECS)?,
                    keep: a.eat("keep"),
                })
            })?;
            let default = RpkiInterval {
                secs: default,
                keep: false,
            };
            Result::Ok(given.unwrap_or(default))
        };
        let refresh = interval("refresh", 600)?;
        let retry = interval("retry", 30)?;
        let expire = interval("expire", 7200)?;
        let versions = 0..=u64::from(RTR_VERSION);
        let max_version = b
            .get("max-version", |a| a.num(versions.clone()))?
            .unwrap_or(RTR_VERSION);
        let min_version = b
            .get("min-version", |a| a.num(0..=u64::from(max_version)))?
            .unwrap_or(0);
        let ignore_max_length = b.flag("ignore-max-length", false)?;
        let mut roa_tables = Vec::new();
        for mut a in b.take_all("roa-table") {
            let want = "a name of letters, digits and `_`";
            let name = a.word(want)?;
            // It has to be a single word in filters.
            let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
            if name.starts_with(|c: char| c.is_ascii_digit()) || !name.chars().all(is_word) {
                return Err(a.invalid(name, want));
            }
            roa_tables.push(name.to_string());
            a.done()?;
        }
        let mut static_roas = Vec::new();
        for mut a in b.take_all("roa") {
            let prefix = a.prefix()?;
            let bits = if prefix.family() == AddrFamily::Ipv4 {
                32
            } else {
                128
            };
            let len = prefix.prefix_len();
            let max_len = if a.eat("max") {
                a.num(u64::from(len)..=bits)?
            } else {
                len
            };
            if !a.eat("as") {
                return Err(a.err("expected `roa <prefix> [max <length>] as <asn>;`"));
            }
            static_roas.push(StaticRoaEntryConfig {
                prefix: prefix.to_string(),
                max_len,
                // AS 0 marks a prefix that nobody may originate (RFC 7607).
                asn: a.num(U32)?,
            });
            a.done()?;
        }
        let mut static_aspas: Vec<(u32, Vec<u32>)> = Vec::new();
        for mut a in b.take_all("aspa") {
            let customer = a.num(ASN)?;
            if !a.eat("providers") {
                return Err(a.err("expected `aspa <customer> providers <asn> ...;`"));
            }
            let mut providers = Vec::new();
            while a.peek().is_some() {
                // AS 0 says that there is none.
                providers.push(a.num(U32)?);
            }
            if providers.is_empty() || providers.contains(&customer) {
                return Err(a.err("needs the providers of the AS, or `0` if it has none"));
            }
            if static_aspas.iter().any(|(known, _)| *known == customer) {
                return Err(a.err(format!("AS {customer} already has providers")));
            }
            static_aspas.push((customer, providers));
        }
        let mut router_keys = Vec::new();
        for mut a in b.take_all("router-key") {
            let asn = a.num(ASN)?;
            router_keys.push((
                asn,
                a.word("the name of a file with a public key")?.to_string(),
            ));
            a.done()?;
        }
        b.finish()?;
        Ok(RpkiProtoConfig {
            name,
            table: NO_TABLE_NAME.into(),
            disabled,
            server,
            ssh,
            refresh,
            retry,
            expire,
            min_version,
            max_version,
            ignore_max_length,
            roa_tables,
            static_roas,
            static_aspas,
            router_keys,
        })
    }

    fn mrt(&mut self, name: String, mut b: Block<'_>) -> Result<MrtProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let table = self.table_option(&mut b, "table", None)?;
        let filename = b.get("file", |a| a.word("a file name").map(str::to_string))?;
        let period_secs = b.get("interval", |a| a.secs(SECS))?.unwrap_or(300);
        let local_as = b.get("local-as", |a| a.num(ASN))?;
        let missing = b.err("needs `table <name>;` and `file \"<name>\";`");
        b.finish()?;
        let (Some(table), Some(filename)) = (table, filename) else {
            return Err(missing);
        };
        Ok(MrtProtoConfig {
            name,
            table,
            disabled,
            filename,
            period_secs,
            local_as,
        })
    }

    fn bmp(&mut self, name: String, mut b: Block<'_>) -> Result<BmpProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let table = self.table_option(&mut b, "table", None)?;
        let collector = b.get("collector", |a| a.endpoint(None))?;
        let sys_name = b.get("system-name", |a| a.word("a name").map(str::to_string))?;
        let local_as = b.get("local-as", |a| a.num(ASN))?;
        let loc_rib = b.flag("loc-rib", false)?;
        let adj_rib_in = b.flag("adj-rib-in", false)?;
        let adj_rib_out = b.flag("adj-rib-out", false)?;
        let statistics_interval = b.get("statistics-interval", |a| a.secs(SECS))?;
        if loc_rib && local_as.is_none() {
            return Err(b.err("`loc-rib` needs `local-as <asn>;`"));
        }
        let missing = b.err("needs `table <name>;` and `collector <address> port <port>;`");
        b.finish()?;
        let (Some(table), Some(collector)) = (table, collector) else {
            return Err(missing);
        };
        Ok(BmpProtoConfig {
            name,
            table,
            disabled,
            collector,
            sys_name: sys_name.unwrap_or_else(|| "irisd".to_string()),
            local_as,
            loc_rib,
            adj_rib_in,
            adj_rib_out,
            statistics_interval,
        })
    }

    fn aggregate(&mut self, name: String, mut b: Block<'_>) -> Result<AggregatorProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let local_as = b.get("local-as", |a| a.num(ASN))?;
        let summary_args = b.take_all("summary");
        let what = b.what.clone();
        let channel = self.channels(&mut b)?;
        let (table, mut ch) = self.one_channel(b, channel)?;
        let mut summaries = Vec::new();
        for mut a in summary_args {
            let prefix = a.prefix()?;
            if prefix.family() != table.family {
                return Err(a.err(format!(
                    "{prefix} does not belong in the {} table of `{what}`",
                    table.family
                )));
            }
            let mut s = a.block(format!("{what} summary {prefix}"))?;
            summaries.push(AggregateSummaryConfig {
                prefix: prefix.to_string(),
                preference: s.get("preference", |a| a.num(U16))?,
                as_set: s.flag("as-set", false)?,
                summary_only: s.flag("summary-only", false)?,
                min_contributors: s
                    .get("min-contributors", |a| a.num(1..=u64::from(u32::MAX)))?
                    .unwrap_or(1),
            });
            s.finish()?;
        }
        let common = self.channel(&mut ch, &table)?;
        let export_filter = self.policy(&mut ch, "send")?;
        ch.finish()?;
        Ok(AggregatorProtoConfig {
            name,
            table: common.table,
            disabled,
            preference: common.preference.unwrap_or(190),
            local_as,
            summaries,
            import_filter: common.import,
            export_filter,
        })
    }

    fn babel(&mut self, name: String, mut b: Block<'_>) -> Result<BabelProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let bind_addr = b.get("listen", |a| a.endpoint(Some(6696)))?;
        let hello_interval_secs = b.get("hello-interval", |a| a.secs(SECS16))?.unwrap_or(4);
        let update_interval_secs = b.get("update-interval", |a| a.secs(SECS16))?.unwrap_or(16);
        let mut interfaces = Vec::new();
        for mut a in b.take_all("interface") {
            let pattern = a.word("an interface name")?.to_string();
            let mut i = a.block(format!("{} interface {pattern}", b.what))?;
            interfaces.push(BabelInterfaceEntryConfig {
                pattern,
                rxcost: i.get("rx-cost", |a| a.num(1..=65534))?.unwrap_or(96),
                delay_cost: i.get("delay-cost", delay_cost)?,
            });
            i.finish()?;
        }
        let bind_addr = match bind_addr {
            Some(addr) if interfaces.is_empty() || addr.ip() == Ipv6Addr::UNSPECIFIED => addr,
            Some(_) => return Err(b.err("`interface` only works with `listen ::`")),
            None if interfaces.is_empty() => {
                return Err(b.err(
                    "needs an `interface <name>;` to look for neighbors on, or \
                     `listen <address> [port <port>];` and a `neighbor`",
                ));
            }
            None => (Ipv6Addr::UNSPECIFIED, 6696).into(),
        };
        let mut peers = Vec::new();
        for mut a in b.take_all("neighbor") {
            let endpoint = a.endpoint(Some(6696))?;
            let mut n = a.block(format!("{} neighbor {}", b.what, endpoint.ip()))?;
            peers.push(BabelPeerEntryConfig {
                endpoint,
                gateway: n.get("gateway", Args::ip)?.unwrap_or(endpoint.ip()),
                interface: n.get("interface", |a| a.word("a name").map(str::to_string))?,
                rxcost: n.get("rx-cost", |a| a.num(1..=65534))?.unwrap_or(96),
                delay_cost: n.get("delay-cost", delay_cost)?,
            });
            n.finish()?;
        }
        let mut auth = BabelAuth::default();
        for mut a in b.take_all("authentication") {
            let algorithm = mac_algorithm(&mut a, &MacAlgorithm::ALL)?;
            auth.keys.push((algorithm, password(&mut a, 255)?));
            a.done()?;
        }
        auth.permissive = b.flag("accept-unauthenticated", false)?;
        if auth.permissive && auth.keys.is_empty() {
            return Err(b.err("`accept-unauthenticated` needs `authentication`"));
        }
        let mut channels = Vec::new();
        for (table, mut ch) in self.channels(&mut b)? {
            let common = self.channel(&mut ch, &table)?;
            channels.push(BabelChannelConfig {
                table: common.table,
                preference: common.preference.unwrap_or(130),
                import_filter: common.import,
                export_filter: self.policy(&mut ch, "send")?,
            });
            ch.finish()?;
        }
        let missing = b.err(NO_TABLE);
        b.finish()?;
        let mut channels = channels.into_iter();
        Ok(BabelProtoConfig {
            name,
            disabled,
            vrf: Vrf::Any,
            bind_addr,
            hello_interval_secs,
            update_interval_secs,
            channel: channels.next().ok_or(missing)?,
            second: channels.next(),
            peers,
            interfaces,
            auth,
        })
    }

    fn ldp(&mut self, name: String, mut b: Block<'_>) -> Result<LdpProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let mut interfaces = Vec::new();
        for mut a in b.take_all("interface") {
            let name = a.word("an interface name")?.to_string();
            let mut i = a.block(format!("{} interface {name}", b.what))?;
            let hold_time = i.get("hold-time", |a| a.secs(SECS16))?.unwrap_or(15);
            let hello_interval = i.get("hello-interval", |a| a.secs(SECS16))?;
            let hello_interval = hello_interval.unwrap_or((hold_time / 3).clamp(1, 5));
            if hello_interval >= hold_time {
                return Err(i.err("`hold-time` must be longer than `hello-interval`"));
            }
            interfaces.push(LdpInterfaceConfig {
                name,
                hello_interval,
                hold_time,
            });
            i.finish()?;
        }
        if interfaces.is_empty() {
            return Err(b.err("needs an `interface <name>;`"));
        }
        let mut passwords = BTreeMap::new();
        for mut a in b.take_all("neighbor") {
            let id = match a.ip()? {
                IpAddr::V4(id) => id,
                IpAddr::V6(_) => return Err(a.err("a neighbor is a router ID, such as 10.0.0.2")),
            };
            let mut n = a.block(format!("{} neighbor {id}", b.what))?;
            if let Some(password) = n.get("password", |a| password(a, 80))? {
                passwords.insert(id, password);
            }
            n.finish()?;
        }
        let keepalive_time = b
            .get("keepalive-time", |a| a.secs(3..=65535))?
            .unwrap_or(180);
        let prefer_ipv4 = b.flag("prefer-ipv4", false)?;
        let targeted = b.flag("targeted", false)?;
        let mut channels = Vec::new();
        for (table, mut ch) in self.channels(&mut b)? {
            let family = table.family;
            let transport_address = ch.get("transport-address", |a| {
                let ip = a.ip()?;
                let usable = match ip {
                    IpAddr::V4(_) => family == AddrFamily::Ipv4,
                    IpAddr::V6(ip) => family == AddrFamily::Ipv6 && !ip.is_unicast_link_local(),
                };
                if usable {
                    Ok(ip)
                } else {
                    Err(a.err(format!("sessions over {family} cannot use {ip}")))
                }
            })?;
            channels.push(LdpChannelConfig {
                table: table.name,
                transport_address,
                export_filter: self.policy(&mut ch, "send")?,
            });
            ch.finish()?;
        }
        if channels.is_empty() {
            return Err(b.err(NO_TABLE));
        }
        b.finish()?;
        Ok(LdpProtoConfig {
            name,
            disabled,
            channels,
            interfaces,
            keepalive_time,
            prefer_ipv4,
            targeted,
            passwords,
        })
    }

    fn finish(mut self, start: &Loc) -> Result<IrisConfig> {
        let only_checked = self.check_template_flows()?;
        for (loc, name) in &self.filter_uses {
            if !self.filters.contains_key(name) {
                let names: Vec<&str> = self.filters.keys().map(String::as_str).collect();
                let hint = suggest(name, &names);
                return Err(loc.err(format!("there is no filter `{name}`{hint}")));
            }
        }

        let unknown = self.flows.iter();
        let unknown = unknown.filter(|(name, _)| !self.names.contains_key(*name));
        if let Some((name, flows)) = unknown.min_by_key(|(_, flows)| flows[0].stmt.loc.line()) {
            let hint = if self.table_named(name).is_some() {
                "; a `pipe` passes routes on from one table to another".to_string()
            } else {
                let names: Vec<&str> = self.names.keys().map(String::as_str).collect();
                suggest(name, &names)
            };
            let loc = &flows[0].stmt.loc;
            return Err(loc.err(format!("there is no protocol or template `{name}`{hint}")));
        }

        self.resolve_sources()?;

        let sids = self.srv6.as_ref().map_or(&[][..], |c| &c.sids);
        let find = |address| sids.iter().find(|s| s.address == address);
        for (loc, address, family) in &self.sid_uses {
            if !find(*address).is_some_and(|sid| sid.action.unwraps(*family)) {
                return Err(loc.err(format!(
                    "the `srv6` block has no segment {address} that unwraps {family} packets"
                )));
            }
        }
        for protocol in &mut self.protocols {
            if let ProtocolConfig::Bgp(bgp) = protocol
                && bgp.secondary_table.is_none()
                && (bgp.srv6 || bgp.extended_next_hop && bgp.igp_table.is_some())
            {
                // Only where it matters, as sessions restart when it changes.
                let is_v6 = self
                    .tables
                    .iter()
                    .any(|t| t.name == bgp.table && t.family == AddrFamily::Ipv6);
                let other = if is_v6 {
                    AddrFamily::Ipv4
                } else {
                    AddrFamily::Ipv6
                };
                bgp.other_table = main_table(&self.tables, other).map(str::to_string);
            }
            if let ProtocolConfig::More(more) = protocol
                && let Some(sid) = more.sid_mut()
            {
                sid.clone_from(find(sid.address).expect("was just found"));
            }
            if let ProtocolConfig::Bgp(bgp) = protocol {
                let own = [&mut bgp.srv6_sid, &mut bgp.secondary_srv6_sid];
                for sid in own.into_iter().flatten() {
                    sid.clone_from(find(sid.address).expect("was just found"));
                }
            }
        }

        let mut cfg = IrisConfig {
            router_id: self
                .router_id
                .ok_or_else(|| start.err("missing `router-id <ipv4>;`"))?,
            control_socket: self
                .control_socket
                .unwrap_or_else(|| "/run/iris/iris.ctl".to_string()),
            mpls: self.mpls,
            srv6: self.srv6,
            tables: self.tables,
            functions: self.functions,
            filters: self.filters,
            protocols: self.protocols,
        };

        check_script(&cfg, &self.function_locs, "", None)?;
        for (name, filter) in &cfg.filters {
            let loc = self.filter_locs.get(name);
            check_script(&cfg, &self.function_locs, &filter.script, loc)?;
        }
        for name in only_checked {
            cfg.filters.remove(&name);
        }
        cfg.validate().map_err(|e| match e {
            ConfigError::Protocol { name, msg } => match self.names.get(&name) {
                Some(loc) => loc.err(msg),
                None => ConfigError::Protocol { name, msg },
            },
            other => other,
        })?;
        Ok(cfg)
    }
}

/// Compiles a filter to report its errors at the line they are on in the file.
fn check_script(
    cfg: &IrisConfig,
    function_locs: &[Loc],
    script: &str,
    script_loc: Option<&Loc>,
) -> Result<()> {
    let full = cfg.compose_dsl_script(script);
    let Err(e) = DslFilter::compile("check", &full, FilterAction::Reject, None) else {
        return Ok(());
    };
    let (mut line, msg) = match e {
        DslError::At { line, msg } => (Some(line), msg),
        other => (None, other.to_string()),
    };
    // `compose_dsl_script` puts the functions first, each followed by a newline.
    for (function, loc) in cfg.functions.iter().zip(function_locs) {
        let lines = function.matches('\n').count() + 1;
        match &mut line {
            Some(l) if *l <= lines => return Err(loc.at(loc.line() + *l - 1).err(msg)),
            Some(l) => *l -= lines,
            None => {}
        }
    }
    match (script_loc.or(function_locs.first()), line) {
        (Some(loc), Some(line)) => Err(loc.at(loc.line() + line - 1).err(msg)),
        (Some(loc), None) => Err(loc.err(msg)),
        (None, _) => Err(ConfigError::Validation(msg)),
    }
}

/// Protocols once named their tables themselves. Says how to write this now.
fn reject_tables(what: &str, name: &str, stmts: &[Stmt], tables: &[TableConfig]) -> Result<()> {
    let Some(stmt) = stmts.iter().find(|s| s.key() == "table") else {
        return Ok(());
    };
    let table = stmt.words.get(1).map_or("main4", |w| &w.text);
    let known = tables.iter().find(|t| t.name == table);
    let family = known.map_or(AddrFamily::Ipv4, |t| t.family);
    let kind = match what.split_once(' ') {
        Some(("template", _)) | None => "bgp",
        Some((kind, _)) => kind,
    };
    let flows = ways(kind)
        .iter()
        .map(|way| format!("`{} ...;`", flow_to(way, name)));
    let flows = flows.collect::<Vec<_>>().join(" and ");
    Err(stmt.loc.err(format!(
        "`table` does not go into `{what}` any more: write {flows} into the block \
         `table {table} {family} {{ ... }}`, and other options into `{family} {{ ... }}` here"
    )))
}

/// Applies a protocol's own options on top of its template's. An option replaces the template's
/// option of the same name; `ipv4` and `ipv6` blocks are merged option by option.
fn merge(base: &[Stmt], own: &[Stmt]) -> Vec<Stmt> {
    let is_channel = |s: &Stmt| matches!(s.key(), "ipv4" | "ipv6") && s.words.len() == 1;
    let is_same = |a: &Stmt, b: &Stmt| a.key() == b.key();
    let mut out: Vec<Stmt> = Vec::new();
    for stmt in base {
        match own.iter().find(|o| is_same(o, stmt)) {
            Some(o) if is_channel(stmt) => {
                let body = |s: &Stmt| match &s.body {
                    Body::Block(stmts) => stmts.clone(),
                    _ => Vec::new(),
                };
                out.push(Stmt {
                    body: Body::Block(merge(&body(stmt), &body(o))),
                    ..o.clone()
                });
            }
            Some(_) => {}
            None => out.push(stmt.clone()),
        }
    }
    // Only the first block of a family was merged; `Builder::attach` rejects a repeated one.
    for (i, o) in own.iter().enumerate() {
        let first = own[..i].iter().all(|earlier| !is_same(earlier, o));
        if !(first && is_channel(o) && base.iter().any(|s| is_same(s, o))) {
            out.push(o.clone());
        }
    }
    out
}

fn word_list(a: &mut Args<'_>) -> Result<Vec<String>> {
    let mut out = vec![a.word("at least one interface name")?.to_string()];
    while a.peek().is_some() {
        out.push(a.word("an interface name")?.to_string());
    }
    Ok(out)
}

/// Only protocols with sessions can end one because of a limit.
fn limit(b: &mut Block<'_>, key: &'static str, has_session: bool) -> Result<Option<ChannelLimit>> {
    b.get(key, |a| {
        let max_routes = a.num(1..=u64::from(u32::MAX))?;
        let mut action = LimitAction::Block;
        if a.eat("action") {
            let known = if has_session {
                "`block`, `warn`, `restart` or `disable`"
            } else {
                "`block` or `warn`"
            };
            action = match a.word(known)? {
                "block" => LimitAction::Block,
                "warn" => LimitAction::Warn,
                "restart" if has_session => LimitAction::Restart,
                "disable" if has_session => LimitAction::Disable,
                other => return Err(a.invalid(other, known)),
            };
        }
        Ok(ChannelLimit { max_routes, action })
    })
}

fn next_hop_scope(b: &mut Block<'_>, key: &'static str) -> Result<NextHopScope> {
    let scope = b.get(key, |a| {
        if a.peek().is_none() {
            return Ok(NextHopScope::Always);
        }
        let known = "`on`, `off`, `ebgp` or `ibgp`";
        match a.word(known)? {
            "on" => Ok(NextHopScope::Always),
            "off" => Ok(NextHopScope::Never),
            "ebgp" => Ok(NextHopScope::FromEbgp),
            "ibgp" => Ok(NextHopScope::FromIbgp),
            other => Err(a.invalid(other, known)),
        }
    })?;
    Ok(scope.unwrap_or_default())
}

/// When a link-state protocol calculates its routes
fn spf_delay(b: &mut Block<'_>) -> Result<SpfDelay> {
    let mut delay = SpfDelay::default();
    let Some(a) = b.take("spf-delay")? else {
        return Ok(delay);
    };
    let mut b = a.block(format!("{} spf-delay", b.what))?;
    for (key, value) in [
        ("initial", &mut delay.initial_ms),
        ("short", &mut delay.short_ms),
        ("long", &mut delay.long_ms),
        ("learn", &mut delay.learn_ms),
        ("hold-down", &mut delay.hold_down_ms),
    ] {
        *value = b.get(key, Args::millis)?.unwrap_or(*value);
    }
    if delay.hold_down_ms <= delay.learn_ms {
        return Err(b.err("`hold-down` must be longer than `learn`"));
    }
    b.finish()?;
    Ok(delay)
}

fn ospf_area(
    id: Ipv4Addr,
    version: u8,
    algorithms: &Algorithms,
    mut b: Block<'_>,
) -> Result<OspfAreaConfig> {
    let stub = b.flag("stub-area", false)?;
    let kind = match (stub, b.flag("nssa", false)?) {
        (true, true) => {
            return Err(b.err("an area is either a `stub-area` or an `nssa`"));
        }
        (true, _) => OspfAreaKind::Stub,
        (_, true) => OspfAreaKind::Nssa,
        _ => OspfAreaKind::Normal,
    };
    if kind == OspfAreaKind::Normal
        && let Some(stmt) = b
            .stmts
            .iter()
            .find(|s| ["no-summary", "default-cost"].contains(&s.key()))
    {
        let msg = format!("`{}` needs `stub-area` or `nssa`", stmt.key());
        return Err(stmt.loc.err(msg));
    }
    let summary = !b.flag("no-summary", false)?;
    let default_cost = b.get("default-cost", |a| a.num(OSPF_METRIC))?;
    let always_translate = b.flag("always-translate", false)?;
    if always_translate && kind != OspfAreaKind::Nssa {
        return Err(b.err("`always-translate` needs `nssa`"));
    }
    let mut ranges = Vec::new();
    for mut a in b.take_all("range") {
        let prefix = a.prefix()?;
        let hide = a.eat("hide");
        let cost = if a.eat("cost") {
            Some(a.num(OSPF_METRIC)?)
        } else {
            None
        };
        a.done()?;
        ranges.push(OspfRangeConfig { prefix, cost, hide });
    }
    let mut networks = Vec::new();
    for mut a in b.take_all("network") {
        let prefix = a.prefix()?;
        let cost = if a.eat("cost") { a.num(U16)? } else { 10 };
        a.done()?;
        networks.push((prefix, cost));
    }
    let mut stmts = b.stmts.iter();
    if version != 3
        && let Some(stmt) = stmts.find(|s| s.key() == "locator")
    {
        return Err(stmt.loc.err("SRv6 needs OSPF version 3"));
    }
    let locators = te::locators(&mut b, algorithms)?;
    let mut interfaces = Vec::new();
    for mut a in b.take_all("interface") {
        let name = a.word("an interface name")?.to_string();
        let block = a.block(format!("{} interface {name}", b.what))?;
        interfaces.push(ospf_interface(name, version, block)?);
    }
    let mut virtual_links = Vec::new();
    for mut a in b.take_all("virtual-link") {
        let router: Ipv4Addr = a.parse("the router ID of the other end")?;
        let name = format!("area {id} virtual-link {router}");
        let mut l = a.block(format!("{} virtual-link {router}", b.what))?;
        let mut link = OspfInterfaceConfig::new(name);
        ospf_session(&mut link, version, &mut l)?;
        l.finish()?;
        virtual_links.push((router, link));
    }
    b.finish()?;
    Ok(OspfAreaConfig {
        id,
        kind,
        summary,
        default_cost,
        always_translate,
        ranges,
        networks,
        locators,
        interfaces,
        virtual_links,
    })
}

fn ospf_interface(name: String, version: u8, mut b: Block<'_>) -> Result<OspfInterfaceConfig> {
    let mut i = OspfInterfaceConfig::new(name);
    i.network_type = b.get("network-type", |a| {
        const WANT: &str = "`ptp`, `broadcast`, `nbma` or `ptmp`";
        let word = a.word(WANT)?;
        let kind = OspfNetworkType::ALL.iter().find(|k| k.0 == word);
        kind.map(|k| k.1).ok_or_else(|| a.invalid(word, WANT))
    })?;
    for mut a in b.take_all("neighbor") {
        i.neighbors.push(a.ip()?);
        a.done()?;
    }
    i.multi_area = b.flag("multi-area", false)?;
    let kinds = [
        OspfNetworkType::NonBroadcast,
        OspfNetworkType::PointToMultipoint,
    ];
    if !i.neighbors.is_empty() && !i.network_type.is_some_and(|k| kinds.contains(&k)) {
        return Err(b.err("`neighbor` needs `network-type nbma;` or `network-type ptmp;`"));
    }
    if i.multi_area && i.network_type.is_some() {
        return Err(b.err("a `multi-area` interface has no `network-type`: it is always `ptp`"));
    }
    i.cost = b.get("cost", |a| a.num(1..=65535))?.unwrap_or(i.cost);
    i.priority = b.get("priority", |a| a.num(0..=255))?.unwrap_or(i.priority);
    i.passive = b.flag("passive", false)?;
    if let Some(mut bfd) = b.bfd_block()? {
        i.bfd = Some(bfd.bfd_timers()?);
        i.bfd_strict = bfd.flag("strict", false)?;
        bfd.finish()?;
    }
    i.graceful_shutdown = b.flag("graceful-shutdown", false)?;
    i.ldp_sync = b.flag("ldp-sync", false)?;
    i.te = te::link(&mut b)?;
    ospf_session(&mut i, version, &mut b)?;
    b.finish()?;
    Ok(i)
}

/// The options that an interface and a virtual link have in common
fn ospf_session(i: &mut OspfInterfaceConfig, version: u8, b: &mut Block<'_>) -> Result<()> {
    if let Some(hello) = b.get("hello-interval", |a| a.secs(SECS16))? {
        i.hello_interval_secs = hello;
        i.dead_interval_secs = u32::from(hello) * 4;
    }
    if let Some(dead) = b.get("dead-interval", |a| a.secs(SECS))? {
        i.dead_interval_secs = dead;
    }
    i.auth = b
        .get("authentication", |a| {
            let auth = ospf_auth(a)?;
            let fits = |auth: &OspfAuth| match auth {
                OspfAuth::Cryptographic {
                    algorithm: Some(_),
                    extended,
                    ..
                } => !extended,
                _ => false,
            };
            if version == 3 && !fits(&auth) {
                return Err(a.err(
                    "OSPFv3 needs one of the HMAC types, whose sequence numbers are always extended",
                ));
            }
            Ok(auth)
        })?
        .unwrap_or_default();
    if let Some(instance) = b.get("instance", |a| a.num(0..=255))? {
        if version == 2 {
            return Err(b.err("`instance` needs `version 3`"));
        }
        i.instance = instance;
    }
    Ok(())
}

/// Labels as in `100/200`, the outermost first. 0-15 have special meanings (RFC 3032).
fn labels(a: &mut Args<'_>) -> Result<Vec<u32>> {
    const WANT: &str = "MPLS labels from 16 to 1048575 as in `100/200`";
    let text = a.word(WANT)?;
    let labels: Option<Vec<u32>> = text
        .split('/')
        .map(|l| l.parse().ok().filter(|l| LABELS.contains(l)))
        .collect();
    labels.ok_or_else(|| a.invalid(text, WANT))
}

/// `(via [ADDR] [interface NAME] [weight N] [onlink] [label N/N])*`
fn next_hops(a: &mut Args<'_>) -> Result<Vec<StaticNexthopConfig>> {
    let mut nexthops = Vec::new();
    while a.eat("via") {
        let nexthop = match a.peek() {
            Some(w) if w.text != "interface" => Some(a.ip()?),
            _ => None,
        };
        let interface = match a.eat("interface") {
            true => Some(a.word("an interface name")?.to_string()),
            false => None,
        };
        if nexthop.is_none() && interface.is_none() {
            return Err(a.err("`via` needs an address or `interface <name>`"));
        }
        nexthops.push(StaticNexthopConfig {
            nexthop,
            interface,
            weight: if a.eat("weight") { a.num(1..=255)? } else { 1 },
            onlink: a.eat("onlink"),
            labels: if a.eat("label") {
                labels(a)?
            } else {
                Vec::new()
            },
            segments: if a.eat("segments") {
                segments(a)?
            } else {
                Vec::new()
            },
        });
    }
    Ok(nexthops)
}

/// `fc00:2::1 fc00:3::1`, in the order of travel
fn segments(a: &mut Args<'_>) -> Result<Vec<Ipv6Addr>> {
    /// The routing header has one byte for its length.
    const MOST: usize = 127;
    let mut segments = Vec::new();
    while let Some(Ok(segment)) = a.peek().map(|w| w.text.parse()) {
        a.word("a segment")?;
        segments.push(segment);
    }
    if (1..=MOST).contains(&segments.len()) {
        Ok(segments)
    } else {
        Err(a.err("`segments` needs 1 to 127 IPv6 addresses"))
    }
}

/// `block 32 node 16 function 16`: how many bits the parts of a segment have
fn sid_structure(a: &mut Args<'_>) -> Result<SidStructure> {
    const WANT: &str = "`block <bits> node <bits> [function <bits>]`";
    if !a.eat("block") {
        return Err(a.err(format!("expected {WANT}")));
    }
    let block = a.num(1..=127)?;
    if !a.eat("node") {
        return Err(a.err(format!("expected {WANT}")));
    }
    let node = a.num(0..=127)?;
    let function = match a.eat("function") {
        true => a.num(0..=127)?,
        false => 0,
    };
    let structure = SidStructure::new(block, node, function);
    structure.ok_or_else(|| a.err("these are no parts of 128 bits"))
}

fn srv6(mut b: Block<'_>) -> Result<Srv6Config> {
    const WANT: &str = "`end`, `end-x`, `end-dx4`, `end-dx6`, `end-dt4`, `end-dt6` or `end-dt46`";
    let mut sids: Vec<Sid> = Vec::new();
    for mut a in b.take_all("sid") {
        let address = a.ipv6("a segment is an IPv6 address")?;
        if sids.iter().any(|s| s.address == address) {
            return Err(a.err(format!("there is already a segment {address}")));
        }
        let word = a.word(WANT)?;
        let table = |a: &mut Args<'_>| {
            if a.eat("table") {
                a.num(1..=u64::from(u32::MAX))
            } else {
                Err(a.err("expected `table <number>`"))
            }
        };
        let neighbor = |a: &mut Args<'_>, v4: bool| {
            let hops = next_hops(a)?;
            let [hop] = &hops[..] else {
                return Err(a.err("expected `via <address>`, just once"));
            };
            if hop.nexthop.is_none_or(|ip| ip.is_ipv4() != v4) {
                let family = if v4 { "IPv4" } else { "IPv6" };
                return Err(a.err(format!("`{word}` needs an {family} address after `via`")));
            }
            if matches!(hop.nexthop, Some(IpAddr::V6(ip)) if ip.is_unicast_link_local()) {
                return Err(a.err("Linux cannot use link-local addresses here"));
            }
            if hop.onlink || hop.weight != 1 || !hop.labels.is_empty() || !hop.segments.is_empty() {
                return Err(a.err("only an address and an interface are possible here"));
            }
            Ok(hop.to_nexthop())
        };
        let action = match word {
            "end" => SidAction::End,
            "end-x" => SidAction::EndX(neighbor(&mut a, false)?),
            "end-dx4" => SidAction::EndDx4(neighbor(&mut a, true)?),
            "end-dx6" => SidAction::EndDx6(neighbor(&mut a, false)?),
            "end-dt4" => SidAction::EndDt4(table(&mut a)?),
            "end-dt6" => SidAction::EndDt6(table(&mut a)?),
            "end-dt46" => SidAction::EndDt46(table(&mut a)?),
            other => return Err(a.invalid(other, WANT)),
        };
        let psp = a.eat("psp");
        if psp && action != SidAction::End {
            return Err(a.err("Linux only knows `psp` for `end`"));
        }
        let next = match a.eat("next-csid") {
            true if psp => return Err(a.err("`psp` does not go together with `next-csid`")),
            true => Some(sid_structure(&mut a)?),
            false => None,
        };
        let sid = Sid {
            address,
            action,
            next,
            psp,
        };
        if let Some(structure) = next {
            if !matches!(sid.action, SidAction::End | SidAction::EndX(_)) {
                return Err(a.err("`next-csid` only works with `end` and `end-x`"));
            }
            if structure.block % 8 != 0 || structure.own() % 8 != 0 || structure.argument == 0 {
                return Err(a.err(
                    "Linux needs a block and a node with function that are whole bytes, and room \
                     for an argument",
                ));
            }
            if sid.prefix().addr() != address {
                return Err(a.err("the bits behind node and function have to be zero"));
            }
        }
        a.done()?;
        sids.push(sid);
    }
    let interfaces = b.get("interfaces", word_list)?.unwrap_or_default();
    b.finish()?;
    Ok(Srv6Config { interfaces, sids })
}

/// `route PREFIX NEXT-HOPS [preference N];` or
/// `route PREFIX blackhole|unreachable|prohibit [preference N];`
fn static_route(mut a: Args<'_>, prefix: NetAddr) -> Result<StaticRouteConfig> {
    let nexthops = next_hops(&mut a)?;
    let mut dest = None;
    if nexthops.is_empty() {
        const WANT: &str = "`via <address>`, `blackhole`, `unreachable` or `prohibit`";
        let word = a.word(WANT)?;
        if !["blackhole", "unreachable", "prohibit"].contains(&word) {
            return Err(a.invalid(word, &format!("a destination; expected {WANT}")));
        }
        dest = Some(word.to_string());
    }
    let preference = if a.eat("preference") {
        Some(a.num(U16)?)
    } else {
        None
    };
    a.done()?;
    Ok(StaticRouteConfig {
        prefix: prefix.to_string(),
        nexthops,
        dest,
        preference,
    })
}

struct BgpChannel {
    common: Channel,
    export: Option<String>,
    next_hop_address: Option<IpAddr>,
    labeled: bool,
    srv6_sid: Option<Sid>,
    next_hop_self: NextHopScope,
    next_hop_keep: NextHopScope,
    igp_table: Option<String>,
    /// Receive, send.
    add_path: (bool, bool),
    keep_filtered: bool,
    import_limit: Option<ChannelLimit>,
    receive_limit: Option<ChannelLimit>,
    export_limit: Option<ChannelLimit>,
    orf: OrfConfig,
}

struct Neighbor {
    addr: IpAddr,
    interface: Option<String>,
    port: u16,
    /// 0 for a range that accepts any AS, and with `external`
    asn: u32,
    /// Any AS but this one
    external: bool,
    range: Option<NetAddr>,
}

/// `bgpsec;` or `bgpsec { … }`.
fn bgpsec(b: &mut Block<'_>) -> Result<Option<BgpsecConfig>> {
    let Some(a) = b.take("bgpsec")? else {
        return Ok(None);
    };
    let mut b = a.block(format!("{} bgpsec", b.what))?;
    let config = BgpsecConfig {
        key: b.get("key", |a| {
            a.word("the name of a file with a private key")
                .map(str::to_string)
        })?,
        send_only: b.flag("send-only", false)?,
        transparent_neighbor: b.flag("transparent-neighbor", false)?,
    };
    b.finish()?;
    Ok(Some(config))
}

/// `orf-receive;` and any number of `orf-send PREFIX [min N] [max N];`.
fn orf(b: &mut Block<'_>, family: AddrFamily) -> Result<OrfConfig> {
    let receive = b.flag("orf-receive", false)?;
    let mut send = Vec::new();
    for mut a in b.take_all("orf-send") {
        let prefix = a.prefix()?;
        if prefix.family() != family {
            return Err(a.err(format!("`{prefix}` is not an {family} prefix")));
        }
        let len = u64::from(prefix.prefix_len());
        let bits = if family == AddrFamily::Ipv4 { 32 } else { 128 };
        let min_len = a.eat("min").then(|| a.num(len + 1..=bits)).transpose()?;
        let max_from = min_len.map_or(len + 1, u64::from);
        let max_len = a.eat("max").then(|| a.num(max_from..=bits)).transpose()?;
        a.done()?;
        send.push(OrfPrefix {
            prefix,
            min_len,
            max_len,
        });
    }
    Ok(OrfConfig { receive, send })
}

/// `damping;`, `damping off;` or `damping { ... }`.
fn damping(b: &mut Block<'_>) -> Result<Option<DampingConfig>> {
    let Some(mut args) = b.take("damping")? else {
        return Ok(None);
    };
    if args.eat("off") {
        args.done()?;
        return Ok(None);
    }
    args.eat("on");
    let default = DampingConfig::default();
    let mut d = args.block(format!("{} damping", b.what))?;
    let config = DampingConfig {
        suppress: d
            .get("suppress", |a| a.num(PENALTY))?
            .unwrap_or(default.suppress),
        reuse: d.get("reuse", |a| a.num(PENALTY))?.unwrap_or(default.reuse),
        half_life_secs: d
            .get("half-life", |a| a.secs(DAY))?
            .unwrap_or(default.half_life_secs),
        max_suppress_secs: d
            .get("max-suppress-time", |a| a.secs(DAY))?
            .unwrap_or(default.max_suppress_secs),
        monitor_only: d.flag("monitor-only", false)?,
    };
    d.finish()?;
    Ok(Some(config))
}

/// Splits `ADDR[%INTERFACE]`.
pub(crate) fn split_interface(text: &str) -> Option<(IpAddr, Option<String>)> {
    let (addr, interface) = match text.split_once('%') {
        Some((_, "")) => return None,
        Some((addr, name)) => (addr, Some(name.to_string())),
        None => (text, None),
    };
    Some((addr.parse().ok()?, interface))
}

fn neighbor(a: &mut Args<'_>) -> Result<Neighbor> {
    if a.eat("range") {
        let range = a.prefix()?;
        let external = a.eat("external");
        return Ok(Neighbor {
            addr: match range {
                NetAddr::V4(n) => IpAddr::V4(n.network()),
                NetAddr::V6(n) | NetAddr::V6From(n, _) => IpAddr::V6(n.network()),
            },
            interface: None,
            port: 179,
            asn: if !external && a.eat("as") {
                a.num(ASN)?
            } else {
                0
            },
            external,
            range: Some(range),
        });
    }
    const WANT: &str =
        "an IP address, or a link-local one with its interface, such as fe80::1%eth0";
    let word = a.word(WANT)?;
    let (addr, interface) = split_interface(word).ok_or_else(|| a.invalid(word, WANT))?;
    let port = if a.eat("port") { a.num(PORT)? } else { 179 };
    let external = a.eat("external");
    if !external && !a.eat("as") {
        return Err(a.err(
            "expected `neighbor <address> [port <port>] as <asn>;`, or `external` instead of \
             the AS",
        ));
    }
    Ok(Neighbor {
        addr,
        interface,
        port,
        asn: if external { 0 } else { a.num(ASN)? },
        external,
        range: None,
    })
}

fn graceful_restart_mode(a: &mut Args<'_>) -> Result<GracefulRestart> {
    if a.peek().is_none() || a.eat("on") {
        Ok(GracefulRestart::On)
    } else if a.eat("off") {
        Ok(GracefulRestart::Off)
    } else if a.eat("aware") {
        Ok(GracefulRestart::Aware)
    } else {
        Err(a.err("this option can be `on`, `off` or `aware`"))
    }
}

fn password(a: &mut Args<'_>, max: usize) -> Result<String> {
    let word = a.word("a password")?;
    if (1..=max).contains(&word.len()) {
        Ok(word.to_string())
    } else {
        Err(a.err(format!("this password must have 1 to {max} bytes")))
    }
}

/// The name of one of the `allowed` algorithms.
fn mac_algorithm(a: &mut Args<'_>, allowed: &[MacAlgorithm]) -> Result<MacAlgorithm> {
    let names: Vec<_> = allowed.iter().map(|m| m.name()).collect();
    let what = format!("one of {}", names.join(", "));
    let word = a.word(&what)?;
    MacAlgorithm::from_name(word)
        .filter(|m| allowed.contains(m))
        .ok_or_else(|| a.invalid(word, &what))
}

/// `key <id> "password"`
fn key_with_id(a: &mut Args<'_>, max: usize) -> Result<(u8, String)> {
    if !a.eat("key") {
        return Err(a.err("expected `key <id> \"password\"` after the type"));
    }
    Ok((a.num(0..=255)?, password(a, max)?))
}

/// `<algorithm> key <id> "password" [receive-id <id>]`
fn tcp_ao_key(a: &mut Args<'_>) -> Result<TcpAoKey> {
    let what = format!(
        "one of {}",
        TcpAoAlgorithm::ALL.map(TcpAoAlgorithm::name).join(", ")
    );
    let word = a.word(&what)?;
    let algorithm = TcpAoAlgorithm::from_name(word).ok_or_else(|| a.invalid(word, &what))?;
    let (send_id, key) = key_with_id(a, 80)?;
    let receive_id = if a.eat("receive-id") {
        a.num(0..=255)?
    } else {
        send_id
    };
    Ok(TcpAoKey {
        send_id,
        receive_id,
        algorithm,
        key,
    })
}

fn ospf_auth(a: &mut Args<'_>) -> Result<OspfAuth> {
    if a.eat("simple") {
        return Ok(OspfAuth::Simple(password(a, 8)?));
    }
    let algorithm = if a.eat("md5") {
        None
    } else {
        Some(mac_algorithm(a, &OSPF_MACS)?)
    };
    let (key_id, key) = key_with_id(a, if algorithm.is_none() { 16 } else { 255 })?;
    let extended = a.eat("extended-sequence");
    if extended && algorithm.is_none() {
        return Err(a.err("`extended-sequence` needs one of the HMAC types"));
    }
    Ok(OspfAuth::Cryptographic {
        key_id,
        key,
        algorithm,
        extended,
    })
}

fn bfd_auth(a: &mut Args<'_>) -> Result<BfdAuth> {
    let what = format!(
        "one of {}",
        BfdAuthType::ALL.map(BfdAuthType::name).join(", ")
    );
    let word = a.word(&what)?;
    let kind = BfdAuthType::from_name(word).ok_or_else(|| a.invalid(word, &what))?;
    let (key_id, key) = key_with_id(a, kind.max_key_len())?;
    Ok(BfdAuth { kind, key_id, key })
}

fn role(a: &mut Args<'_>) -> Result<BgpRole> {
    const WANT: &str = "`provider`, `customer`, `peer`, `rs-server` or `rs-client`";
    match a.word(WANT)? {
        "provider" => Ok(BgpRole::Provider),
        "customer" => Ok(BgpRole::Customer),
        "peer" => Ok(BgpRole::Peer),
        "rs-server" => Ok(BgpRole::RsServer),
        "rs-client" => Ok(BgpRole::RsClient),
        other => Err(a.invalid(other, WANT)),
    }
}
