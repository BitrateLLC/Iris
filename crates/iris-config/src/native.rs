//! Parser for Iris's native configuration format (`iris.conf`).
//!
//! [`crate::syntax`] produces a tree of statements. Each block parser here takes the options it
//! knows out of a [`Block`], and [`Block::finish`] rejects whatever is left, so a misspelled
//! option is always an error with a line number.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::Path;
use std::str::FromStr;

use ipnet::IpNet;
use iris_filter::{DslError, DslFilter, FilterAction};
use iris_rib::{ChannelLimit, LimitAction};
use iris_sys::{KRT_DEFAULT_METRIC, RT_TABLE_MAIN};
use iris_types::{
    AddrFamily, BgpRole, DampingConfig, GracefulRestart, NetAddr, OrfConfig, OrfPrefix,
};

use crate::syntax::{Body, Loc, Stmt, Word, load};
use crate::*;

const U16: RangeInclusive<u64> = 0..=u16::MAX as u64;
const U32: RangeInclusive<u64> = 0..=u32::MAX as u64;
const PORT: RangeInclusive<u64> = 1..=u16::MAX as u64;
const ASN: RangeInclusive<u64> = 1..=u32::MAX as u64;
const SECS: RangeInclusive<u64> = 1..=u32::MAX as u64;
/// Bounds for the penalties and times of route flap damping.
const PENALTY: RangeInclusive<u64> = 1..=1_000_000;
const DAY: RangeInclusive<u64> = 1..=86_400;
const SECS16: RangeInclusive<u64> = 1..=u16::MAX as u64;

/// Everything allowed at the top level, for spelling suggestions.
const TOP_LEVEL: [&str; 21] = [
    "router-id",
    "control-socket",
    "table",
    "define",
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
];

/// Route sources usable directly after `import` / `export`, with their filter constants.
const SOURCES: [(&str, &str); 8] = [
    ("static", "RTS_STATIC"),
    ("direct", "RTS_DIRECT"),
    ("kernel", "RTS_KERNEL"),
    ("bgp", "RTS_BGP"),
    ("ospf", "RTS_OSPF"),
    ("pipe", "RTS_PIPE"),
    ("babel", "RTS_BABEL"),
    ("aggregate", "RTS_AGGREGATED"),
];

type Result<T> = std::result::Result<T, ConfigError>;

pub(crate) fn parse(text: &str, path: &Path) -> Result<IrisConfig> {
    parse_config(text, path).map_err(|e| match (foreign_format(text), e) {
        (Some(hint), ConfigError::Syntax { file, line, msg }) => ConfigError::Syntax {
            msg: format!("{msg}\n{}", hint.replace("FILE", &file)),
            file,
            line,
        },
        (_, e) => e,
    })
}

/// Recognizes the formats Iris used to load, to say what to do instead of only what is wrong.
fn foreign_format(text: &str) -> Option<&'static str> {
    text.lines().map(str::trim_start).find_map(|l| {
        if l.starts_with("router id") || l.starts_with("protocol ") {
            Some("this looks like a BIRD config; convert it with: irisd convert FILE -o iris.conf")
        } else if l.starts_with("router_id") || l.starts_with("[[") {
            Some("this looks like the old TOML format, which Iris no longer reads; see the README")
        } else {
            None
        }
    })
}

fn parse_config(text: &str, path: &Path) -> Result<IrisConfig> {
    let start = Loc::new(path, 1);
    let mut b = Builder::default();
    for stmt in load(text, path)? {
        b.top_level(&stmt)?;
    }
    b.finish(&start)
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
}

impl<'a> Block<'a> {
    fn new(loc: Loc, what: String, stmts: &'a [Stmt]) -> Self {
        Self {
            loc,
            what,
            stmts,
            taken: vec![false; stmts.len()],
            known: Vec::new(),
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

    /// Takes the `ipv4` and `ipv6` blocks, in the order they are written.
    fn channels(&mut self) -> Result<Vec<(AddrFamily, Block<'a>)>> {
        let mut found = Vec::new();
        for (key, family) in [("ipv4", AddrFamily::Ipv4), ("ipv6", AddrFamily::Ipv6)] {
            if let Some(args) = self.take(key)? {
                let pos = self.stmts.iter().position(|s| s.key() == key);
                let what = format!("{} {key}", self.what);
                found.push((pos, family, args.block(what)?));
            }
        }
        found.sort_by_key(|(pos, ..)| *pos);
        Ok(found
            .into_iter()
            .map(|(_, family, block)| (family, block))
            .collect())
    }

    /// Rejects every option that was not taken.
    fn finish(self) -> Result<()> {
        let Some(i) = self.taken.iter().position(|taken| !taken) else {
            return Ok(());
        };
        let stmt = &self.stmts[i];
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
        table: default_table(AddrFamily::Ipv4),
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

/// The options every table attachment has.
struct Channel {
    table: String,
    preference: Option<u16>,
    import: Option<String>,
}

#[derive(Default)]
struct Builder {
    router_id: Option<Ipv4Addr>,
    control_socket: Option<String>,
    tables: Vec<TableConfig>,
    functions: Vec<String>,
    function_locs: Vec<Loc>,
    filters: BTreeMap<String, FilterConfig>,
    /// Where each filter's script starts.
    filter_locs: HashMap<String, Loc>,
    protocols: Vec<ProtocolConfig>,
    protocol_locs: HashMap<String, Loc>,
    bgp_templates: HashMap<String, Vec<Stmt>>,
    // Tables and filters may be used before they are defined, so uses are checked at the end.
    table_uses: Vec<(Loc, String, Option<AddrFamily>)>,
    filter_uses: Vec<(Loc, String)>,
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
                if ["master4", "master6"].contains(&name.as_str()) {
                    return Err(args.err(format!("table `{name}` always exists; remove this line")));
                }
                if self.tables.iter().any(|t| t.name == name) {
                    return Err(args.err(format!("table `{name}` is already defined")));
                }
                self.tables.push(TableConfig { name, family });
                args.done()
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
                Ok(())
            }
            "static" | "direct" | "kernel" | "pipe" | "bgp" | "ospf" | "bfd" | "rpki" | "mrt"
            | "bmp" | "aggregate" | "babel" | "vrrp" => self.protocol(stmt, args),
            key => Err(args.err(format!(
                "unknown statement `{key}`{}",
                suggest(key, &TOP_LEVEL)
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
        if let Some(first) = self.protocol_locs.get(&name) {
            let line = first.line();
            return Err(args.err(format!("the name `{name}` is already used on line {line}")));
        }
        self.protocol_locs.insert(name.clone(), stmt.loc.clone());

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
            let block = Block::new(stmt.loc.clone(), what, &merged);
            let bgp = self.bgp(name, block)?;
            self.protocols.push(ProtocolConfig::Bgp(Box::new(bgp)));
            return Ok(());
        }

        if !matches!(stmt.body, Body::Block(_)) {
            return Err(args.err(format!("expected `{what} {{ ... }}`")));
        }
        let block = args.block(what)?;
        let protocol = match kind {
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
            _ => unreachable!("top_level only passes protocol kinds"),
        };
        self.protocols.push(protocol);
        Ok(())
    }

    fn add_filter(&mut self, name: String, script: String, loc: Loc) {
        self.filter_locs.insert(name.clone(), loc);
        self.filters.insert(name, FilterConfig { script });
    }

    /// Takes a `table` option; `family` is what the table has to hold.
    fn table(&mut self, b: &mut Block<'_>, family: Option<AddrFamily>) -> Result<Option<String>> {
        self.table_option(b, "table", family)
    }

    fn table_option(
        &mut self,
        b: &mut Block<'_>,
        key: &'static str,
        family: Option<AddrFamily>,
    ) -> Result<Option<String>> {
        b.get(key, |a| {
            let table = a.word("a table name")?.to_string();
            self.table_uses
                .push((a.stmt.loc.clone(), table.clone(), family));
            Ok(table)
        })
    }

    /// Takes an `import` or `export` policy and returns the name of the filter that implements it.
    fn policy(&mut self, b: &mut Block<'_>, key: &'static str) -> Result<Option<String>> {
        let Some(mut args) = b.take(key)? else {
            return Ok(None);
        };
        let stmt = args.stmt;
        // Names cannot contain spaces, so this never clashes with a filter from the file.
        let inline = format!("{} {key}", b.what);
        const WANT: &str = "`all`, `none`, `filter <name>`, `filter { ... }`, `where <condition>` \
                            or route sources such as `static bgp`";
        match args.word(WANT)? {
            ACCEPT_ALL_FILTER => {
                self.add_filter(ACCEPT_ALL_FILTER.into(), "accept;".into(), stmt.loc.clone());
                args.done()?;
                Ok(Some(ACCEPT_ALL_FILTER.to_string()))
            }
            REJECT_ALL_FILTER => {
                self.add_filter(REJECT_ALL_FILTER.into(), "reject;".into(), stmt.loc.clone());
                args.done()?;
                Ok(Some(REJECT_ALL_FILTER.to_string()))
            }
            "filter" => {
                if let Body::Raw(text, line) = &stmt.body {
                    self.add_filter(inline.clone(), text.clone(), stmt.loc.at(*line));
                    return Ok(Some(inline));
                }
                let name = args.word("a filter name")?.to_string();
                self.filter_uses.push((stmt.loc.clone(), name.clone()));
                args.done()?;
                Ok(Some(name))
            }
            "where" => {
                let Body::Raw(expr, line) = &stmt.body else {
                    return Err(args.err(format!("expected `{key} where <condition>;`")));
                };
                // The newline ends a trailing `#` comment in the condition.
                let script = format!("if {expr}\nthen accept; reject;");
                self.add_filter(inline.clone(), script, stmt.loc.at(*line));
                Ok(Some(inline))
            }
            _ => {
                args.pos -= 1;
                let mut sources = Vec::new();
                while args.peek().is_some() {
                    let word = args.word(WANT)?;
                    let Some((_, constant)) = SOURCES.iter().find(|(name, _)| *name == word) else {
                        return Err(args.invalid(word, &format!("a policy; expected {WANT}")));
                    };
                    sources.push(*constant);
                }
                let list = sources.join(", ");
                let script = format!("if source ~ [ {list} ] then accept; reject;");
                self.add_filter(inline.clone(), script, stmt.loc.clone());
                args.done()?;
                Ok(Some(inline))
            }
        }
    }

    fn channel(&mut self, b: &mut Block<'_>, family: AddrFamily) -> Result<Channel> {
        Ok(Channel {
            table: self
                .table(b, Some(family))?
                .unwrap_or_else(|| default_table(family)),
            preference: b.get("preference", |a| a.num(U16))?,
            import: self.policy(b, "import")?,
        })
    }

    fn static_routes(&mut self, name: String, mut b: Block<'_>) -> Result<StaticProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let routes = b.take_all("route");
        let channel = b.channels()?;
        let what = b.what.clone();
        let (family, mut ch) = one_channel(b, channel)?;

        let mut parsed = Vec::with_capacity(routes.len());
        for mut a in routes {
            let prefix = a.prefix()?;
            if prefix.family() != family {
                return Err(a.err(format!("{prefix} does not belong in the {family} `{what}`")));
            }
            parsed.push(static_route(a, prefix)?);
        }
        let common = self.channel(&mut ch, family)?;
        let cfg = StaticProtoConfig {
            name,
            table: common.table,
            disabled,
            preference: common.preference.unwrap_or(200),
            keep_filtered: ch.flag("keep-filtered", false)?,
            import_limit: import_limit(&mut ch)?,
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
        let channel = b.channels()?;
        let (family, mut ch) = one_channel(b, channel)?;
        let common = self.channel(&mut ch, family)?;
        ch.finish()?;
        Ok(DirectProtoConfig {
            name,
            table: common.table,
            disabled,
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
        let channel = b.channels()?;
        let (family, mut ch) = one_channel(b, channel)?;
        let common = self.channel(&mut ch, family)?;
        let export_filter = self.policy(&mut ch, "export")?;
        ch.finish()?;
        Ok(KernelProtoConfig {
            name,
            table: common.table,
            disabled,
            kernel_table: kernel_table.unwrap_or(RT_TABLE_MAIN),
            preference: common.preference.unwrap_or(10),
            metric: metric.unwrap_or(KRT_DEFAULT_METRIC),
            scan_time_secs,
            learn,
            persist,
            ecmp_limit,
            import_filter: common.import,
            export_filter,
        })
    }

    fn pipe(&mut self, name: String, mut b: Block<'_>) -> Result<PipeProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let table = self.table(&mut b, None)?;
        let peer_table = self.table_option(&mut b, "peer-table", None)?;
        let transparent = b.get("mode", |a| match a.word("`transparent` or `opaque`")? {
            "transparent" => Ok(true),
            "opaque" => Ok(false),
            other => Err(a.invalid(other, "`transparent` or `opaque`")),
        })?;
        let import_filter = self.policy(&mut b, "import")?;
        let export_filter = self.policy(&mut b, "export")?;
        let missing = b.err("needs `table <name>;` and `peer-table <name>;`");
        b.finish()?;
        let (Some(table), Some(peer_table)) = (table, peer_table) else {
            return Err(missing);
        };
        Ok(PipeProtoConfig {
            name,
            table,
            peer_table,
            disabled,
            transparent: transparent.unwrap_or(true),
            import_filter,
            export_filter,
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
        let graceful_restart = b.get("graceful-restart", |a| {
            if a.peek().is_none() || a.eat("on") {
                Ok(GracefulRestart::On)
            } else if a.eat("off") {
                Ok(GracefulRestart::Off)
            } else if a.eat("aware") {
                Ok(GracefulRestart::Aware)
            } else {
                Err(a.err("`graceful-restart` can be `on`, `off` or `aware`"))
            }
        })?;
        // RFC 4724 gives the restart time 12 bits.
        let gr_time = b
            .get("graceful-restart-time", |a| a.secs(0..=4095))?
            .unwrap_or(120);
        let bfd = b.flag("bfd", false)?;
        let rpki_reload = b.flag("rpki-reload", false)?;
        let graceful_notification = b.flag("graceful-notification", false)?;
        let honor_blackhole = b.flag("honor-blackhole", false)?;
        let send_validation_state = b.flag("send-validation-state", false)?;
        let damping = damping(&mut b)?;
        let multihop = b.get("multihop", |a| a.num(1..=255))?;
        let ttl_security = b.flag("ttl-security", false)?;
        let extended_next_hop = b.flag("extended-next-hop", false)?;
        let local_role = b.get("role", role)?;
        let allow_local_as = b.get("allow-local-as", |a| a.num(0..=255))?.unwrap_or(0);
        let graceful_shutdown = b.flag("graceful-shutdown", false)?;
        let graceful_shutdown_auto_lp = b.flag("honor-graceful-shutdown", false)?;

        let mut channels = b.channels()?.into_iter();
        let no_local = b.err("needs `local [<address>] as <asn>;`");
        let no_neighbor = b.err("needs `neighbor <address> as <asn>;`");
        let no_channel = b.err("needs an `ipv4` or `ipv6` block");
        b.finish()?;
        let (local_addr, local_as) = local.ok_or(no_local)?;
        let neighbor = neighbor.ok_or(no_neighbor)?;
        let (family, ch) = channels.next().ok_or(no_channel)?;
        let first = self.bgp_channel(ch, family, false)?;
        let second = match channels.next() {
            Some((family, ch)) => Some(self.bgp_channel(ch, family, true)?),
            None => None,
        };

        let mut cfg = BgpProtoConfig {
            name,
            table: first.common.table,
            disabled,
            local_as,
            peer_as: neighbor.asn,
            peer_addr: neighbor.addr,
            peer_interface: neighbor.interface,
            peer_port: neighbor.port,
            listen_addr,
            // Nobody to dial when the neighbor is a range.
            passive: passive || neighbor.range.is_some(),
            local_addr,
            hold_time,
            preference: first.common.preference.unwrap_or(100),
            next_hop_self: first.next_hop_self,
            next_hop_keep: first.next_hop_keep || rs_client,
            rs_client,
            enforce_first_as,
            igp_table: first.igp_table,
            rr_client,
            rr_cluster_id,
            graceful_restart: graceful_restart.unwrap_or(GracefulRestart::On),
            gr_time,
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
            local_role,
            allow_local_as,
            graceful_shutdown,
            graceful_shutdown_auto_lp,
            peer_range: neighbor.range.map(|r| r.to_string()),
            secondary_table: None,
            secondary_local_addr: None,
            secondary_igp_table: None,
            secondary_preference: None,
            secondary_next_hop_self: None,
            secondary_next_hop_keep: None,
            secondary_add_path_rx: None,
            secondary_add_path_tx: None,
            secondary_keep_filtered: None,
            secondary_import_limit: None,
            secondary_import_filter: None,
            secondary_export_filter: None,
            import_limit: first.import_limit,
            import_filter: first.common.import,
            export_filter: first.export,
        };
        if let Some(second) = second {
            // Set every value: `None` would fall back to the first channel for some of them.
            cfg.secondary_table = Some(second.common.table);
            cfg.secondary_local_addr = second.next_hop_address;
            cfg.secondary_igp_table = second.igp_table;
            cfg.secondary_preference = Some(second.common.preference.unwrap_or(100));
            cfg.secondary_next_hop_self = Some(second.next_hop_self);
            cfg.secondary_next_hop_keep = Some(second.next_hop_keep || rs_client);
            cfg.secondary_add_path_rx = Some(second.add_path.0);
            cfg.secondary_add_path_tx = Some(second.add_path.1);
            cfg.secondary_keep_filtered = Some(second.keep_filtered);
            cfg.secondary_import_limit = second.import_limit;
            cfg.secondary_orf = second.orf;
            cfg.secondary_import_filter = second.common.import;
            cfg.secondary_export_filter = second.export;
        }
        Ok(cfg)
    }

    fn bgp_channel(
        &mut self,
        mut b: Block<'_>,
        family: AddrFamily,
        second: bool,
    ) -> Result<BgpChannel> {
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
            common: self.channel(&mut b, family)?,
            export: self.policy(&mut b, "export")?,
            next_hop_address,
            next_hop_self: b.flag("next-hop-self", false)?,
            next_hop_keep: b.flag("next-hop-keep", false)?,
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
            import_limit: import_limit(&mut b)?,
            orf: orf(&mut b, family)?,
        };
        b.finish()?;
        Ok(channel)
    }

    fn ospf(&mut self, name: String, mut b: Block<'_>) -> Result<OspfProtoConfig> {
        let version = b.get("version", |a| a.num(2..=3))?.unwrap_or(2);
        let v2_only = [
            "stub-area",
            "default-cost",
            "network-type",
            "network-mask",
            "priority",
            "bfd",
            "authentication",
            "summary",
        ];
        if version == 3
            && let Some(stmt) = b.stmts.iter().find(|s| v2_only.contains(&s.key()))
        {
            return Err(stmt
                .loc
                .err(format!("`{}` only works with `version 2`", stmt.key())));
        }

        let disabled = b.flag("disabled", false)?;
        let mut bind_addr = None;
        let mut raw_local_ip = None;
        let mut raw_interface = None;
        b.get("transport", |a| {
            if a.eat("udp") {
                bind_addr = Some(a.endpoint(None)?);
            } else if a.eat("raw") {
                if version == 3 {
                    return Err(
                        a.err("OSPFv3 only supports `transport udp <address> port <port>;`")
                    );
                }
                raw_local_ip = Some(a.parse("an IPv4 address")?);
                if a.eat("interface") {
                    raw_interface = Some(a.word("an interface name")?.to_string());
                }
            } else {
                return Err(a.err(
                    "expected `transport raw <address> [interface <name>];` \
                     or `transport udp <address> port <port>;`",
                ));
            }
            Ok(())
        })?;
        let area_id = b.get("area", |a| {
            let word = a.word("an area ID")?;
            word.parse::<u32>()
                .map(Ipv4Addr::from)
                .or_else(|_| word.parse())
                .map_err(|_| a.invalid(word, "an area ID such as 0 or 0.0.0.1"))
        })?;
        let hello_interval_secs = b.get("hello-interval", |a| a.secs(SECS16))?.unwrap_or(10);
        let dead_interval_secs = b
            .get("dead-interval", |a| a.secs(SECS))?
            .unwrap_or(u32::from(hello_interval_secs) * 4);
        let router_priority = b.get("priority", |a| a.num(0..=255))?.unwrap_or(1);
        let broadcast = b
            .get("network-type", |a| {
                match a.word("`ptp` or `broadcast`")? {
                    "ptp" => Ok(false),
                    "broadcast" => Ok(true),
                    other => Err(a.invalid(other, "`ptp` or `broadcast`")),
                }
            })?
            .unwrap_or(false);
        let network_mask = b.get("network-mask", |a| a.parse("a netmask"))?;
        let bfd = b.flag("bfd", false)?;
        let stub_area = b.flag("stub-area", false)?;
        // An OSPF summary metric has 24 bits.
        let default_cost = b.get("default-cost", |a| a.num(1..=0xff_ffff))?;
        let auth = b.get("authentication", |a| {
            if a.eat("simple") {
                Ok((a.word("a password")?.to_string(), None))
            } else if a.eat("md5") {
                if !a.eat("key") {
                    return Err(a.err("expected `authentication md5 key <id> \"password\";`"));
                }
                let id = a.num(0..=255)?;
                Ok((a.word("a password")?.to_string(), Some(id)))
            } else {
                Err(a.err(
                    "expected `authentication simple \"password\";` \
                     or `authentication md5 key <id> \"password\";`",
                ))
            }
        })?;
        let (auth_password, auth_key_id) = auth.map_or((None, None), |(p, id)| (Some(p), id));
        let stubs = networks(&mut b, "network")?;
        let summaries = networks(&mut b, "summary")?;
        let mut peers = Vec::new();
        for mut a in b.take_all("neighbor") {
            let peer_router_id = a.parse("a router ID")?;
            let mut n = a.block(format!("{} neighbor {peer_router_id}", b.what))?;
            let endpoint = n.get("address", |a| a.endpoint(None))?;
            let gateway = n.get("gateway", Args::ip)?;
            let interface = n.get("interface", |a| a.word("a name").map(str::to_string))?;
            let cost = n.get("cost", |a| a.num(1..=65535))?.unwrap_or(10);
            let missing = n.err("needs `address <address> port <port>;`");
            let wrong_family = n.err(format!(
                "the gateway of an OSPFv{version} neighbor must be IPv{}",
                if version == 3 { 6 } else { 4 }
            ));
            n.finish()?;
            let peer_endpoint = endpoint.ok_or(missing)?;
            let gateway = gateway.unwrap_or(peer_endpoint.ip());
            if gateway.is_ipv6() != (version == 3) {
                return Err(wrong_family);
            }
            peers.push(OspfPeerEntryConfig {
                peer_router_id,
                peer_endpoint,
                gateway,
                interface,
                cost,
            });
        }

        let family = if version == 3 {
            AddrFamily::Ipv6
        } else {
            AddrFamily::Ipv4
        };
        let channel = b.channels()?;
        let no_area = b.err("needs `area <id>;`");
        let (found, mut ch) = one_channel(b, channel)?;
        if found != family {
            return Err(ch.err(format!("OSPFv{version} needs an `{family}` block instead")));
        }
        let common = self.channel(&mut ch, family)?;
        let export_filter = self.policy(&mut ch, "export")?;
        ch.finish()?;
        Ok(OspfProtoConfig {
            name,
            table: common.table,
            disabled,
            version,
            area_id: area_id.ok_or(no_area)?,
            bind_addr,
            raw_local_ip,
            raw_interface,
            hello_interval_secs,
            dead_interval_secs,
            preference: common.preference.unwrap_or(150),
            router_priority,
            broadcast,
            network_mask,
            bfd,
            stub_area,
            default_cost,
            auth_password,
            auth_key_id,
            stubs,
            summaries,
            peers,
            import_filter: common.import,
            export_filter,
        })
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
            neighbors.push(BfdNeighborEntryConfig {
                peer_addr,
                min_tx_ms: n.get("min-tx", Args::millis)?.unwrap_or(100),
                min_rx_ms: n.get("min-rx", Args::millis)?.unwrap_or(100),
                multiplier: n.get("multiplier", |a| a.num(1..=255))?.unwrap_or(3),
            });
            n.finish()?;
        }
        b.finish()?;
        Ok(BfdProtoConfig {
            name,
            table: default_table(AddrFamily::Ipv4),
            disabled,
            bind_addr,
            neighbors,
        })
    }

    fn rpki(&mut self, name: String, mut b: Block<'_>) -> Result<RpkiProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let remote = b.get("server", |a| a.endpoint(Some(323)))?;
        let refresh_secs = b.get("refresh", |a| a.secs(SECS))?.unwrap_or(600);
        let retry_secs = b.get("retry", |a| a.secs(SECS))?.unwrap_or(30);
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
        b.finish()?;
        Ok(RpkiProtoConfig {
            name,
            table: default_table(AddrFamily::Ipv4),
            disabled,
            remote,
            refresh_secs,
            retry_secs,
            static_roas,
        })
    }

    fn mrt(&mut self, name: String, mut b: Block<'_>) -> Result<MrtProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let table = self.table(&mut b, None)?;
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
        let table = self.table(&mut b, None)?;
        let collector = b.get("collector", |a| a.endpoint(None))?;
        let sys_name = b.get("system-name", |a| a.word("a name").map(str::to_string))?;
        let local_as = b.get("local-as", |a| a.num(ASN))?;
        let loc_rib = b.flag("loc-rib", false)?;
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
        })
    }

    fn aggregate(&mut self, name: String, mut b: Block<'_>) -> Result<AggregatorProtoConfig> {
        let disabled = b.flag("disabled", false)?;
        let local_as = b.get("local-as", |a| a.num(ASN))?;
        let summary_args = b.take_all("summary");
        let what = b.what.clone();
        let channel = b.channels()?;
        let (family, mut ch) = one_channel(b, channel)?;
        let mut summaries = Vec::new();
        for mut a in summary_args {
            let prefix = a.prefix()?;
            if prefix.family() != family {
                return Err(a.err(format!("{prefix} does not belong in the {family} `{what}`")));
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
        let common = self.channel(&mut ch, family)?;
        let export_filter = self.policy(&mut ch, "export")?;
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
        let mut peers = Vec::new();
        for mut a in b.take_all("neighbor") {
            let endpoint = a.endpoint(Some(6696))?;
            let mut n = a.block(format!("{} neighbor {}", b.what, endpoint.ip()))?;
            peers.push(BabelPeerEntryConfig {
                endpoint,
                gateway: n.get("gateway", Args::ip)?.unwrap_or(endpoint.ip()),
                interface: n.get("interface", |a| a.word("a name").map(str::to_string))?,
                rxcost: n.get("rx-cost", |a| a.num(1..=65534))?.unwrap_or(96),
            });
            n.finish()?;
        }
        let missing = b.err("needs `listen <address> [port <port>];`");
        let channel = b.channels()?;
        let (family, mut ch) = one_channel(b, channel)?;
        let common = self.channel(&mut ch, family)?;
        let export_filter = self.policy(&mut ch, "export")?;
        ch.finish()?;
        Ok(BabelProtoConfig {
            name,
            table: common.table,
            disabled,
            bind_addr: bind_addr.ok_or(missing)?,
            hello_interval_secs,
            update_interval_secs,
            preference: common.preference.unwrap_or(130),
            peers,
            import_filter: common.import,
            export_filter,
        })
    }

    fn finish(self, start: &Loc) -> Result<IrisConfig> {
        let mut tables = vec![
            TableConfig {
                name: default_table(AddrFamily::Ipv4),
                family: AddrFamily::Ipv4,
            },
            TableConfig {
                name: default_table(AddrFamily::Ipv6),
                family: AddrFamily::Ipv6,
            },
        ];
        tables.extend(self.tables);
        for (loc, name, want) in &self.table_uses {
            let Some(table) = tables.iter().find(|t| t.name == *name) else {
                let names: Vec<&str> = tables.iter().map(|t| t.name.as_str()).collect();
                return Err(loc.err(format!(
                    "there is no table `{name}`{}",
                    suggest(name, &names)
                )));
            };
            if let Some(want) = want
                && table.family != *want
            {
                return Err(loc.err(format!(
                    "table `{name}` holds {} routes, but {want} is needed here",
                    table.family
                )));
            }
        }
        for (loc, name) in &self.filter_uses {
            if !self.filters.contains_key(name) {
                let names: Vec<&str> = self.filters.keys().map(String::as_str).collect();
                let hint = suggest(name, &names);
                return Err(loc.err(format!("there is no filter `{name}`{hint}")));
            }
        }

        let cfg = IrisConfig {
            router_id: self
                .router_id
                .ok_or_else(|| start.err("missing `router-id <ipv4>;`"))?,
            control_socket: self
                .control_socket
                .unwrap_or_else(|| "/run/iris/iris.ctl".to_string()),
            tables,
            functions: self.functions,
            filters: self.filters,
            protocols: self.protocols,
        };

        check_script(&cfg, &self.function_locs, "", None)?;
        for (name, filter) in &cfg.filters {
            let loc = self.filter_locs.get(name);
            check_script(&cfg, &self.function_locs, &filter.script, loc)?;
        }
        cfg.validate().map_err(|e| match e {
            ConfigError::Protocol { name, msg } => match self.protocol_locs.get(&name) {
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

/// Applies a protocol's own options on top of its template's. An option replaces the template's
/// option of the same name; `ipv4` and `ipv6` blocks are merged option by option.
fn merge(base: &[Stmt], own: &[Stmt]) -> Vec<Stmt> {
    let is_channel = |s: &Stmt| matches!(s.key(), "ipv4" | "ipv6");
    let mut out: Vec<Stmt> = Vec::new();
    for stmt in base {
        match own.iter().find(|o| o.key() == stmt.key()) {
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
    // Only the first block of a family was merged; `Block::take` rejects a repeated one.
    for (i, o) in own.iter().enumerate() {
        let first = own[..i].iter().all(|earlier| earlier.key() != o.key());
        if !(first && is_channel(o) && base.iter().any(|s| s.key() == o.key())) {
            out.push(o.clone());
        }
    }
    out
}

/// Finishes `b` and returns its only address family block.
fn one_channel<'a>(
    b: Block<'a>,
    channels: Vec<(AddrFamily, Block<'a>)>,
) -> Result<(AddrFamily, Block<'a>)> {
    let wrong_count = b.err(if channels.is_empty() {
        "needs an `ipv4` or `ipv6` block (`ipv4;` is enough for the defaults)"
    } else {
        "handles one address family; add a second block with another name for the other"
    });
    b.finish()?;
    match <[_; 1]>::try_from(channels) {
        Ok([channel]) => Ok(channel),
        Err(_) => Err(wrong_count),
    }
}

fn default_table(family: AddrFamily) -> String {
    match family {
        AddrFamily::Ipv4 => "master4".to_string(),
        AddrFamily::Ipv6 => "master6".to_string(),
    }
}

fn word_list(a: &mut Args<'_>) -> Result<Vec<String>> {
    let mut out = vec![a.word("at least one interface name")?.to_string()];
    while a.peek().is_some() {
        out.push(a.word("an interface name")?.to_string());
    }
    Ok(out)
}

fn import_limit(b: &mut Block<'_>) -> Result<Option<ChannelLimit>> {
    b.get("import-limit", |a| {
        let max_routes = a.num(1..=u64::from(u32::MAX))?;
        let mut action = LimitAction::Block;
        if a.eat("action") {
            action = match a.word("`block` or `warn`")? {
                "block" => LimitAction::Block,
                "warn" => LimitAction::Warn,
                other => return Err(a.invalid(other, "`block` or `warn`")),
            };
        }
        Ok(ChannelLimit { max_routes, action })
    })
}

fn networks(b: &mut Block<'_>, key: &'static str) -> Result<Vec<OspfStubEntryConfig>> {
    let mut out = Vec::new();
    for mut a in b.take_all(key) {
        let prefix = a.prefix()?.to_string();
        let cost = if a.eat("cost") { a.num(U16)? } else { 10 };
        a.done()?;
        out.push(OspfStubEntryConfig { prefix, cost });
    }
    Ok(out)
}

/// `route PREFIX (via [ADDR] [interface NAME] [weight N] [onlink])+ [preference N];` or
/// `route PREFIX blackhole|unreachable|prohibit [preference N];`
fn static_route(mut a: Args<'_>, prefix: NetAddr) -> Result<StaticRouteConfig> {
    let mut nexthops = Vec::new();
    let mut dest = None;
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
        let weight = if a.eat("weight") { a.num(1..=255)? } else { 1 };
        nexthops.push(StaticNexthopConfig {
            nexthop,
            interface,
            weight,
            onlink: a.eat("onlink"),
        });
    }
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
    next_hop_self: bool,
    next_hop_keep: bool,
    igp_table: Option<String>,
    /// Receive, send.
    add_path: (bool, bool),
    keep_filtered: bool,
    import_limit: Option<ChannelLimit>,
    orf: OrfConfig,
}

struct Neighbor {
    addr: IpAddr,
    interface: Option<String>,
    port: u16,
    /// 0 accepts any AS, which only a range may do.
    asn: u32,
    range: Option<NetAddr>,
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
        return Ok(Neighbor {
            addr: match range {
                NetAddr::V4(n) => IpAddr::V4(n.network()),
                NetAddr::V6(n) => IpAddr::V6(n.network()),
            },
            interface: None,
            port: 179,
            asn: if a.eat("as") { a.num(ASN)? } else { 0 },
            range: Some(range),
        });
    }
    const WANT: &str =
        "an IP address, or a link-local one with its interface, such as fe80::1%eth0";
    let word = a.word(WANT)?;
    let (addr, interface) = split_interface(word).ok_or_else(|| a.invalid(word, WANT))?;
    let port = if a.eat("port") { a.num(PORT)? } else { 179 };
    if !a.eat("as") {
        return Err(a.err("expected `neighbor <address> [port <port>] as <asn>;`"));
    }
    Ok(Neighbor {
        addr,
        interface,
        port,
        asn: a.num(ASN)?,
        range: None,
    })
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
