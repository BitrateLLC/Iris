//! Native BIRD2 `.conf` configuration parser.
//!
//! Translates BIRD2-style block syntax (`router id`, `define`, `include`, `ipv4/ipv6 table`,
//! `filter`, `protocol static|direct|kernel|pipe|bgp|ospf|bfd|rpki|device`) directly into
//! [`IrisConfig`], allowing `irisd -c bird.conf` and `irisd -p -c bird.conf` to work out of
//! the box alongside TOML configs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use iris_filter::FilterAction;
use iris_rib::{ChannelLimit, LimitAction};
use iris_sys::RT_TABLE_MAIN;
use iris_types::{AddrFamily, BgpRole};

use crate::{
    BfdNeighborEntryConfig, BfdProtoConfig, BgpProtoConfig, ConfigError, DirectProtoConfig,
    FilterConfig, IrisConfig, KernelProtoConfig, OspfProtoConfig, OspfStubEntryConfig,
    PipeProtoConfig, ProtocolConfig, RpkiProtoConfig, StaticProtoConfig, StaticRoaEntryConfig,
    StaticRouteConfig, TableConfig,
};

const MAX_INCLUDE_DEPTH: usize = 16;
const REJECT_ALL_FILTER: &str = "__bird_none";

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    start: usize,
    end: usize,
    line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Word(String),
    Str(String),
    LBrace,
    RBrace,
    Semi,
    Comma,
    Eq,
}

impl TokKind {
    fn as_word(&self) -> Option<&str> {
        match self {
            TokKind::Word(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_str_or_word(&self) -> Option<&str> {
        match self {
            TokKind::Word(s) | TokKind::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Heuristic to determine whether a config file should be parsed as BIRD2 `.conf`
/// rather than TOML.
pub fn looks_like_bird_conf(path: Option<&Path>, content: &str) -> bool {
    if let Some(p) = path
        && let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            if ext.eq_ignore_ascii_case("conf") || ext.eq_ignore_ascii_case("bird") {
                return true;
            }
            if ext.eq_ignore_ascii_case("toml") {
                return false;
            }
        }
    let trimmed = strip_leading_comments(content);
    let first_word = trimmed
        .split(|c: char| c.is_whitespace() || matches!(c, '{' | ';' | '='))
        .next()
        .unwrap_or("");
    matches!(
        first_word,
        "router"
            | "protocol"
            | "template"
            | "function"
            | "filter"
            | "define"
            | "include"
            | "ipv4"
            | "ipv6"
            | "log"
            | "debug"
            | "timeformat"
            | "watchdog"
            | "control"
    )
}

fn strip_leading_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix('#') {
            s = match rest.find('\n') {
                Some(idx) => &rest[idx + 1..],
                None => "",
            };
        } else if let Some(rest) = s.strip_prefix("/*") {
            s = match rest.find("*/") {
                Some(idx) => &rest[idx + 2..],
                None => "",
            };
        } else {
            return s;
        }
    }
}

fn tokenize(src: &str) -> Result<Vec<Token>, ConfigError> {
    let bytes = src.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        // Line comment `# ...`
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start_line = line;
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(ConfigError::BirdConfParse(format!(
                    "unterminated block comment starting at line {start_line}"
                )));
            }
            continue;
        }
        let start = i;
        match b {
            b'{' => {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::LBrace,
                    start,
                    end: i,
                    line,
                });
            }
            b'}' => {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::RBrace,
                    start,
                    end: i,
                    line,
                });
            }
            b';' => {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::Semi,
                    start,
                    end: i,
                    line,
                });
            }
            b',' => {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::Comma,
                    start,
                    end: i,
                    line,
                });
            }
            b'=' => {
                i += 1;
                tokens.push(Token {
                    kind: TokKind::Eq,
                    start,
                    end: i,
                    line,
                });
            }
            b'"' | b'\'' => {
                let quote = b;
                let start_line = line;
                i += 1;
                let mut val = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == b'\n' {
                        line += 1;
                    }
                    if c == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        val.push(bytes[i] as char);
                        i += 1;
                        continue;
                    }
                    if c == quote {
                        i += 1;
                        closed = true;
                        break;
                    }
                    let ch = src[i..].chars().next().unwrap();
                    val.push(ch);
                    i += ch.len_utf8();
                }
                if !closed {
                    return Err(ConfigError::BirdConfParse(format!(
                        "unterminated string literal at line {start_line}"
                    )));
                }
                tokens.push(Token {
                    kind: TokKind::Str(val),
                    start,
                    end: i,
                    line,
                });
            }
            _ => {
                while i < bytes.len() {
                    let c = bytes[i];
                    if c.is_ascii_whitespace()
                        || matches!(c, b'{' | b'}' | b';' | b',' | b'=' | b'#' | b'"' | b'\'')
                    {
                        break;
                    }
                    if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                        break;
                    }
                    i += 1;
                }
                let word = src[start..i].to_string();
                tokens.push(Token {
                    kind: TokKind::Word(word),
                    start,
                    end: i,
                    line,
                });
            }
        }
    }

    Ok(tokens)
}

struct ParserState {
    router_id: Option<Ipv4Addr>,
    control_socket: String,
    tables: Vec<TableConfig>,
    table_names: HashSet<String>,
    functions: Vec<String>,
    filters: BTreeMap<String, FilterConfig>,
    protocols: Vec<ProtocolConfig>,
    defines: HashMap<String, String>,
    templates: HashMap<String, String>,
    inline_counter: usize,
    anon_proto_counter: HashMap<String, usize>,
}

impl ParserState {
    fn new() -> Self {
        let mut table_names = HashSet::new();
        table_names.insert("master4".to_string());
        table_names.insert("master6".to_string());
        Self {
            router_id: None,
            control_socket: "/run/iris/iris.ctl".to_string(),
            tables: vec![
                TableConfig {
                    name: "master4".to_string(),
                    family: AddrFamily::Ipv4,
                },
                TableConfig {
                    name: "master6".to_string(),
                    family: AddrFamily::Ipv6,
                },
            ],
            table_names,
            functions: Vec::new(),
            filters: BTreeMap::new(),
            protocols: Vec::new(),
            defines: HashMap::new(),
            templates: HashMap::new(),
            inline_counter: 0,
            anon_proto_counter: HashMap::new(),
        }
    }

    fn ensure_table(&mut self, name: String, family: AddrFamily) {
        if self.table_names.insert(name.clone()) {
            self.tables.push(TableConfig { name, family });
        }
    }

    fn ensure_reject_all_filter(&mut self) -> String {
        self.filters
            .entry(REJECT_ALL_FILTER.to_string())
            .or_insert_with(|| FilterConfig {
                default_action: FilterAction::Reject,
                script: Some("reject;".to_string()),
                rules: Vec::new(),
            });
        REJECT_ALL_FILTER.to_string()
    }

    fn register_inline_filter(&mut self, prefix: &str, script: String) -> String {
        self.inline_counter += 1;
        let name = format!("__inline_{prefix}_{}", self.inline_counter);
        let expanded = self.expand_defines_in_script(&script);
        self.filters.insert(
            name.clone(),
            FilterConfig {
                default_action: FilterAction::Reject,
                script: Some(expanded),
                rules: Vec::new(),
            },
        );
        name
    }

    fn resolve_value<'a>(&'a self, raw: &'a str) -> &'a str {
        self.defines.get(raw).map(|s| s.as_str()).unwrap_or(raw)
    }

    /// Substitutes `define` identifiers appearing as whole identifier tokens inside a filter body.
    fn expand_defines_in_script(&self, script: &str) -> String {
        if self.defines.is_empty() {
            return script.to_string();
        }
        let mut out = String::with_capacity(script.len());
        let bytes = script.as_bytes();
        let mut i = 0;
        let mut in_quote: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_quote {
                let ch = script[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                if b == q {
                    in_quote = None;
                }
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_quote = Some(b);
                out.push(b as char);
                i += 1;
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                {
                    i += 1;
                }
                let ident = &script[start..i];
                if let Some(val) = self.defines.get(ident) {
                    out.push_str(val);
                } else {
                    out.push_str(ident);
                }
            } else {
                let ch = script[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    fn next_anon_name(&mut self, kind: &str) -> String {
        let n = self
            .anon_proto_counter
            .entry(kind.to_string())
            .or_insert(0);
        *n += 1;
        format!("{kind}{n}")
    }
}

struct Cursor<'a> {
    src: &'a str,
    tokens: Vec<Token>,
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(src: &'a str) -> Result<Self, ConfigError> {
        let tokens = tokenize(src)?;
        Ok(Self {
            src,
            tokens,
            pos: 0,
        })
    }

    fn eof(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_word(&self) -> Option<&str> {
        self.peek().and_then(|t| t.kind.as_word())
    }

    fn next(&mut self) -> Result<&Token, ConfigError> {
        let tok = self
            .tokens
            .get(self.pos)
            .ok_or_else(|| ConfigError::BirdConfParse("unexpected end of file".into()))?;
        self.pos += 1;
        Ok(tok)
    }

    fn next_word(&mut self, ctx: &str) -> Result<String, ConfigError> {
        let tok = self.next()?;
        tok.kind
            .as_word()
            .map(ToString::to_string)
            .ok_or_else(|| {
                ConfigError::BirdConfParse(format!(
                    "expected {ctx} at line {}, found {:?}",
                    tok.line, tok.kind
                ))
            })
    }

    fn next_str_or_word(&mut self, ctx: &str) -> Result<String, ConfigError> {
        let tok = self.next()?;
        tok.kind
            .as_str_or_word()
            .map(ToString::to_string)
            .ok_or_else(|| {
                ConfigError::BirdConfParse(format!(
                    "expected {ctx} at line {}, found {:?}",
                    tok.line, tok.kind
                ))
            })
    }

    fn expect(&mut self, expected: &TokKind) -> Result<(), ConfigError> {
        let tok = self.next()?;
        if &tok.kind == expected {
            Ok(())
        } else {
            Err(ConfigError::BirdConfParse(format!(
                "expected {expected:?} at line {}, found {:?}",
                tok.line, tok.kind
            )))
        }
    }

    fn eat_if(&mut self, expected: &TokKind) -> bool {
        if self.peek().is_some_and(|t| &t.kind == expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn eat_word(&mut self, word: &str) -> bool {
        if self.peek_word() == Some(word) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// Consumes a balanced `{ ... }` block and returns the raw slice inside the braces.
    fn read_raw_block(&mut self) -> Result<String, ConfigError> {
        let open = self.next()?.clone();
        if open.kind != TokKind::LBrace {
            return Err(ConfigError::BirdConfParse(format!(
                "expected '{{' at line {}",
                open.line
            )));
        }
        let body_start = open.end;
        let mut depth = 1usize;
        while !self.eof() {
            let tok = self.next()?.clone();
            match tok.kind {
                TokKind::LBrace => depth += 1,
                TokKind::RBrace => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(self.src[body_start..tok.start].trim().to_string());
                    }
                }
                _ => {}
            }
        }
        Err(ConfigError::BirdConfParse(format!(
            "unclosed '{{' starting at line {}",
            open.line
        )))
    }

    /// Consumes tokens up to `;` (respecting nested braces) and returns the raw slice before `;`.
    fn read_raw_until_semi(&mut self) -> Result<String, ConfigError> {
        let start = self
            .peek()
            .ok_or_else(|| ConfigError::BirdConfParse("unexpected EOF before ';'".into()))?
            .start;
        let mut depth = 0usize;
        while !self.eof() {
            let tok = self.next()?.clone();
            match tok.kind {
                TokKind::LBrace => depth += 1,
                TokKind::RBrace => depth = depth.saturating_sub(1),
                TokKind::Semi if depth == 0 => {
                    return Ok(self.src[start..tok.start].trim().to_string());
                }
                _ => {}
            }
        }
        Err(ConfigError::BirdConfParse(
            "unexpected EOF waiting for ';'".into(),
        ))
    }

    /// Skips the rest of the current statement until `;` (or a balanced `{ ... }` block).
    fn skip_statement(&mut self) -> Result<(), ConfigError> {
        let mut depth = 0usize;
        while !self.eof() {
            let tok = self.next()?;
            match tok.kind {
                TokKind::LBrace => depth += 1,
                TokKind::RBrace => {
                    if depth == 0 {
                        self.pos -= 1;
                        return Ok(());
                    }
                    depth -= 1;
                    if depth == 0 {
                        self.eat_if(&TokKind::Semi);
                        return Ok(());
                    }
                }
                TokKind::Semi if depth == 0 => return Ok(()),
                _ => {}
            }
        }
        Ok(())
    }
}

/// Parses a BIRD2 `.conf` string into a validated [`IrisConfig`].
pub fn parse_bird_conf(content: &str, base_dir: Option<&Path>) -> Result<IrisConfig, ConfigError> {
    let mut state = ParserState::new();
    let mut visited = HashSet::new();
    parse_unit(content, base_dir, 0, &mut visited, &mut state)?;

    let router_id = state.router_id.ok_or_else(|| {
        ConfigError::Validation("BIRD config is missing 'router id <ipv4>;'".into())
    })?;

    let cfg = IrisConfig {
        router_id,
        control_socket: state.control_socket,
        tables: state.tables,
        functions: state.functions,
        filters: state.filters,
        protocols: state.protocols,
    };
    cfg.validate()?;
    Ok(cfg)
}

fn parse_unit(
    content: &str,
    base_dir: Option<&Path>,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    state: &mut ParserState,
) -> Result<(), ConfigError> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(ConfigError::BirdConfParse(
            "include nesting depth exceeded maximum (16)".into(),
        ));
    }
    let mut cur = Cursor::new(content)?;
    while !cur.eof() {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let kw = cur.next_word("top-level directive")?;
        match kw.as_str() {
            "router" => {
                let id_kw = cur.next_word("'id'")?;
                if id_kw != "id" {
                    return Err(ConfigError::BirdConfParse(format!(
                        "expected 'router id', got 'router {id_kw}'"
                    )));
                }
                if cur.eat_word("from") {
                    cur.skip_statement()?;
                } else {
                    let raw = cur.next_str_or_word("router id IPv4")?;
                    let resolved = state.resolve_value(&raw);
                    let rid = Ipv4Addr::from_str(resolved).map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid router id '{resolved}': {e}"))
                    })?;
                    state.router_id = Some(rid);
                    cur.expect(&TokKind::Semi)?;
                }
            }
            "control" => {
                if cur.eat_word("socket") {
                    let sock = cur.next_str_or_word("control socket path")?;
                    state.control_socket = sock;
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "define" => {
                let name = cur.next_word("define identifier")?;
                cur.expect(&TokKind::Eq)?;
                let val = cur.read_raw_until_semi()?;
                let val = val.trim_matches('"').trim_matches('\'').to_string();
                state.defines.insert(name, val);
            }
            "include" => {
                let pattern = cur.next_str_or_word("include path")?;
                cur.expect(&TokKind::Semi)?;
                let paths = resolve_include_paths(&pattern, base_dir)?;
                for path in paths {
                    let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                    if !visited.insert(canon.clone()) {
                        return Err(ConfigError::BirdConfParse(format!(
                            "cyclic include detected for '{}'",
                            path.display()
                        )));
                    }
                    let included = std::fs::read_to_string(&path)?;
                    parse_unit(&included, path.parent(), depth + 1, visited, state)?;
                    visited.remove(&canon);
                }
            }
            "ipv4" | "ipv6" => {
                let fam = if kw == "ipv4" {
                    AddrFamily::Ipv4
                } else {
                    AddrFamily::Ipv6
                };
                if cur.eat_word("table") {
                    let name = cur.next_word("table name")?;
                    cur.expect(&TokKind::Semi)?;
                    state.ensure_table(name, fam);
                } else {
                    cur.skip_statement()?;
                }
            }
            "function" => {
                // Capture full `function <name>(...) [-> <ret>] { <body> }` verbatim for DSL compiler
                let sig_start = cur
                    .peek()
                    .ok_or_else(|| ConfigError::BirdConfParse("unexpected EOF after 'function'".into()))?
                    .start;
                let mut header_end = sig_start;
                while let Some(tok) = cur.peek() {
                    if tok.kind == TokKind::LBrace {
                        header_end = tok.start;
                        break;
                    }
                    cur.next()?;
                }
                let sig = cur.src[sig_start..header_end].trim();
                let body = cur.read_raw_block()?;
                cur.eat_if(&TokKind::Semi);
                let raw_fn = format!("function {sig} {{\n{body}\n}}");
                let expanded = state.expand_defines_in_script(&raw_fn);
                state.functions.push(expanded);
            }
            "filter" => {
                let name = cur.next_word("filter name")?;
                let body = cur.read_raw_block()?;
                cur.eat_if(&TokKind::Semi);
                let expanded = state.expand_defines_in_script(&body);
                state.filters.insert(
                    name,
                    FilterConfig {
                        default_action: FilterAction::Reject,
                        script: Some(expanded),
                        rules: Vec::new(),
                    },
                );
            }
            "template" => {
                let _ptype = cur.next_word("template protocol type")?;
                let tname = cur.next_word("template name")?;
                let mut combined = String::new();
                if cur.eat_word("from") {
                    let parent = cur.next_word("parent template name")?;
                    let parent_body = state.templates.get(&parent).ok_or_else(|| {
                        ConfigError::BirdConfParse(format!("unknown template '{parent}'"))
                    })?;
                    combined.push_str(parent_body);
                    combined.push('\n');
                }
                let body = cur.read_raw_block()?;
                cur.eat_if(&TokKind::Semi);
                combined.push_str(&body);
                state.templates.insert(tname, combined);
            }
            "protocol" => {
                parse_protocol(&mut cur, state)?;
            }
            "log" | "debug" | "timeformat" | "watchdog" | "roa4" | "roa6" => {
                cur.skip_statement()?;
            }
            other => {
                return Err(ConfigError::BirdConfParse(format!(
                    "unsupported top-level directive '{other}'"
                )));
            }
        }
    }
    Ok(())
}

fn resolve_include_paths(
    pattern: &str,
    base_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, ConfigError> {
    let raw_path = Path::new(pattern);
    let full = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else if let Some(dir) = base_dir {
        dir.join(raw_path)
    } else {
        raw_path.to_path_buf()
    };

    let full_str = full.to_string_lossy();
    if !full_str.contains('*') {
        return Ok(vec![full]);
    }

    let parent = full.parent().unwrap_or_else(|| Path::new("."));
    let file_pat = full
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("*");
    let mut matches = Vec::new();
    if parent.exists() {
        for entry in std::fs::read_dir(parent)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file()
                && let Some(name) = path.file_name().and_then(|s| s.to_str())
                    && wildcard_match(file_pat, name) {
                        matches.push(path);
                    }
        }
    }
    matches.sort();
    Ok(matches)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut match_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            match_ti = ti;
        } else if let Some(sp) = star {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Default)]
struct ParsedChannel {
    table: Option<String>,
    import_filter: Option<Option<String>>,
    export_filter: Option<Option<String>>,
    next_hop_self: Option<bool>,
    igp_table: Option<String>,
    add_path_rx: Option<bool>,
    add_path_tx: Option<bool>,
    extended_next_hop: Option<bool>,
    keep_filtered: Option<bool>,
    import_limit: Option<ChannelLimit>,
}

fn parse_filter_clause(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    label: &str,
) -> Result<Option<String>, ConfigError> {
    if cur.eat_word("all") {
        cur.expect(&TokKind::Semi)?;
        return Ok(None);
    }
    if cur.eat_word("none") {
        cur.expect(&TokKind::Semi)?;
        return Ok(Some(state.ensure_reject_all_filter()));
    }
    if cur.eat_word("filter") {
        if cur.peek().is_some_and(|t| t.kind == TokKind::LBrace) {
            let body = cur.read_raw_block()?;
            cur.eat_if(&TokKind::Semi);
            return Ok(Some(state.register_inline_filter(label, body)));
        }
        let fname = cur.next_word("filter name")?;
        cur.expect(&TokKind::Semi)?;
        return Ok(Some(fname));
    }
    if cur.eat_word("where") {
        let expr = cur.read_raw_until_semi()?;
        let script = format!("if {expr} then accept;\nreject;");
        return Ok(Some(state.register_inline_filter(label, script)));
    }
    Err(ConfigError::BirdConfParse(format!(
        "expected 'all', 'none', 'filter', or 'where' after {label}"
    )))
}

fn parse_on_off_opt(cur: &mut Cursor<'_>, default: bool) -> bool {
    if cur.eat_word("on") || cur.eat_word("yes") || cur.eat_word("true") {
        true
    } else if cur.eat_word("off") || cur.eat_word("no") || cur.eat_word("false") {
        false
    } else {
        default
    }
}

fn parse_channel_block(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    proto_name: &str,
    family: AddrFamily,
) -> Result<ParsedChannel, ConfigError> {
    let mut ch = ParsedChannel {
        table: Some(match family {
            AddrFamily::Ipv4 => "master4".to_string(),
            AddrFamily::Ipv6 => "master6".to_string(),
        }),
        ..Default::default()
    };

    if cur.eat_if(&TokKind::Semi) {
        return Ok(ch);
    }
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let kw = cur.next_word("channel option")?;
        match kw.as_str() {
            "table" => {
                ch.table = Some(cur.next_word("table name")?);
                cur.expect(&TokKind::Semi)?;
            }
            "import" => {
                if cur.eat_word("keep") && cur.eat_word("filtered") {
                    ch.keep_filtered = Some(parse_on_off_opt(cur, true));
                    cur.expect(&TokKind::Semi)?;
                } else if cur.eat_word("limit") {
                    let raw_max = cur.next_word("import limit")?;
                    let max_routes: usize = state
                        .resolve_value(&raw_max)
                        .parse()
                        .map_err(|e| ConfigError::BirdConfParse(format!("invalid import limit: {e}")))?;
                    let mut action = LimitAction::Block;
                    if cur.eat_word("action") {
                        let act = cur.next_word("limit action")?;
                        action = match act.as_str() {
                            "warn" => LimitAction::Warn,
                            "block" | "restart" | "disable" => LimitAction::Block,
                            other => {
                                return Err(ConfigError::BirdConfParse(format!(
                                    "unsupported import limit action '{other}'"
                                )));
                            }
                        };
                    }
                    cur.expect(&TokKind::Semi)?;
                    ch.import_limit = Some(ChannelLimit { max_routes, action });
                } else {
                    ch.import_filter =
                        Some(parse_filter_clause(cur, state, &format!("{proto_name}_in"))?);
                }
            }
            "export" => {
                ch.export_filter =
                    Some(parse_filter_clause(cur, state, &format!("{proto_name}_out"))?);
            }
            "next" => {
                if cur.eat_word("hop") && cur.eat_word("self") {
                    // Optional `ebgp` / `ibgp` qualifier
                    let _ = cur.eat_word("ebgp") || cur.eat_word("ibgp");
                    ch.next_hop_self = Some(parse_on_off_opt(cur, true));
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "igp" => {
                if cur.eat_word("table") {
                    ch.igp_table = Some(cur.next_word("igp table name")?);
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "extended" => {
                if cur.eat_word("next") && cur.eat_word("hop") {
                    ch.extended_next_hop = Some(parse_on_off_opt(cur, true));
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "add"
                if cur.eat_word("paths") => {
                    if cur.eat_word("rx") {
                        ch.add_path_rx = Some(true);
                    } else if cur.eat_word("tx") {
                        ch.add_path_tx = Some(true);
                    } else if cur.eat_word("on") || cur.eat_word("both") {
                        ch.add_path_rx = Some(true);
                        ch.add_path_tx = Some(true);
                    } else if cur.eat_word("off") {
                        ch.add_path_rx = Some(false);
                        ch.add_path_tx = Some(false);
                    } else {
                        ch.add_path_rx = Some(true);
                        ch.add_path_tx = Some(true);
                    }
                    cur.expect(&TokKind::Semi)?;
                }
            _ => {
                cur.skip_statement()?;
            }
        }
    }
    cur.eat_if(&TokKind::Semi);
    Ok(ch)
}

fn parse_protocol(cur: &mut Cursor<'_>, state: &mut ParserState) -> Result<(), ConfigError> {
    let mut ptype = cur.next_word("protocol type")?;
    // Handle `protocol ospf v2 <name>` and `protocol ospf v3 <name>`
    if ptype == "ospf" {
        if cur.eat_word("v2") {
            // default v2
        } else if cur.eat_word("v3") {
            ptype = "ospfv3".to_string();
        }
    }
    let name = if cur.peek().is_some_and(|t| t.kind == TokKind::LBrace)
        || cur.peek_word() == Some("from")
    {
        state.next_anon_name(&ptype)
    } else {
        cur.next_word("protocol name")?
    };

    if cur.eat_word("from") {
        let tname = cur.next_word("template name")?;
        let tpl_body = state
            .templates
            .get(&tname)
            .ok_or_else(|| ConfigError::BirdConfParse(format!("unknown template '{tname}'")))?
            .clone();
        let own_body = cur.read_raw_block()?;
        cur.eat_if(&TokKind::Semi);
        let merged = format!("{{ {tpl_body}\n{own_body} }}");
        let mut merged_cur = Cursor::new(&merged)?;
        return dispatch_protocol(&ptype, name, &mut merged_cur, state);
    }

    dispatch_protocol(&ptype, name, cur, state)
}

fn dispatch_protocol(
    ptype: &str,
    name: String,
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
) -> Result<(), ConfigError> {
    match ptype {
        "device" => {
            let _ = cur.read_raw_block()?;
            cur.eat_if(&TokKind::Semi);
            Ok(())
        }
        "static" => parse_static_proto(cur, state, name),
        "direct" => parse_direct_proto(cur, state, name),
        "kernel" => parse_kernel_proto(cur, state, name),
        "pipe" => parse_pipe_proto(cur, state, name),
        "bgp" => parse_bgp_proto(cur, state, name),
        "ospf" => parse_ospf_proto(cur, state, name, 2),
        "ospfv3" => parse_ospf_proto(cur, state, name, 3),
        "bfd" => parse_bfd_proto(cur, state, name),
        "rpki" => parse_rpki_proto(cur, state, name),
        other => Err(ConfigError::BirdConfParse(format!(
            "unsupported protocol type '{other}'"
        ))),
    }
}

fn parse_static_proto(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut cfg = StaticProtoConfig {
        name: name.clone(),
        table: "master4".to_string(),
        disabled: false,
        preference: 200,
        import_filter: None,
        routes: Vec::new(),
    };
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let kw = cur.next_word("static option")?;
        match kw.as_str() {
            "disabled" => {
                cfg.disabled = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "preference" => {
                let v = cur.next_word("preference")?;
                cfg.preference = state
                    .resolve_value(&v)
                    .parse()
                    .map_err(|e| ConfigError::BirdConfParse(format!("invalid preference: {e}")))?;
                cur.expect(&TokKind::Semi)?;
            }
            "ipv4" | "ipv6" => {
                let fam = if kw == "ipv4" {
                    AddrFamily::Ipv4
                } else {
                    AddrFamily::Ipv6
                };
                let ch = parse_channel_block(cur, state, &name, fam)?;
                if let Some(t) = ch.table {
                    cfg.table = t;
                }
                if let Some(f) = ch.import_filter {
                    cfg.import_filter = f;
                }
            }
            "route" => {
                let raw_pfx = cur.next_word("route prefix")?;
                let prefix = state.resolve_value(&raw_pfx).to_string();
                let target = cur.next_word("route target")?;
                let mut route = StaticRouteConfig {
                    prefix,
                    nexthop: None,
                    interface: None,
                    dest: None,
                    preference: None,
                };
                match target.as_str() {
                    "via" => {
                        let first = cur.next()?.clone();
                        match first.kind {
                            TokKind::Str(iface) => {
                                route.interface = Some(iface);
                            }
                            TokKind::Word(w) => {
                                let resolved = state.resolve_value(&w);
                                if let Ok(ip) = IpAddr::from_str(resolved) {
                                    route.nexthop = Some(ip);
                                    if let Some(TokKind::Str(iface)) =
                                        cur.peek().map(|t| &t.kind).cloned()
                                    {
                                        cur.next()?;
                                        route.interface = Some(iface);
                                    }
                                } else {
                                    route.interface = Some(resolved.to_string());
                                }
                            }
                            other => {
                                return Err(ConfigError::BirdConfParse(format!(
                                    "expected gateway or interface after 'via', found {other:?}"
                                )));
                            }
                        }
                    }
                    "blackhole" | "unreachable" | "prohibit" => {
                        route.dest = Some(target);
                    }
                    other => {
                        return Err(ConfigError::BirdConfParse(format!(
                            "unsupported static route target '{other}'"
                        )));
                    }
                }
                // Optional inline attribute block `{ ... }`
                if cur.peek().is_some_and(|t| t.kind == TokKind::LBrace) {
                    let _ = cur.read_raw_block()?;
                }
                cur.eat_if(&TokKind::Semi);
                cfg.routes.push(route);
            }
            _ => cur.skip_statement()?,
        }
    }
    cur.eat_if(&TokKind::Semi);
    state.protocols.push(ProtocolConfig::Static(cfg));
    Ok(())
}

fn parse_direct_proto(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut cfg = DirectProtoConfig {
        name: name.clone(),
        table: "master4".to_string(),
        disabled: false,
        preference: 240,
        scan_interval_secs: 10,
        interfaces: Vec::new(),
        exclude: vec!["lo".to_string()],
        import_filter: None,
    };
    let mut custom_exclude = false;
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let kw = cur.next_word("direct option")?;
        match kw.as_str() {
            "disabled" => {
                cfg.disabled = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "preference" => {
                let v = cur.next_word("preference")?;
                cfg.preference = state
                    .resolve_value(&v)
                    .parse()
                    .map_err(|e| ConfigError::BirdConfParse(format!("invalid preference: {e}")))?;
                cur.expect(&TokKind::Semi)?;
            }
            "ipv4" | "ipv6" => {
                let fam = if kw == "ipv4" {
                    AddrFamily::Ipv4
                } else {
                    AddrFamily::Ipv6
                };
                let ch = parse_channel_block(cur, state, &name, fam)?;
                if let Some(t) = ch.table {
                    cfg.table = t;
                }
                if let Some(f) = ch.import_filter {
                    cfg.import_filter = f;
                }
            }
            "interface" => loop {
                let neg = cur.eat_word("-");
                let pat = cur.next_str_or_word("interface pattern")?;
                if neg || pat.starts_with('-') {
                    if !custom_exclude {
                        cfg.exclude.clear();
                        custom_exclude = true;
                    }
                    cfg.exclude.push(pat.trim_start_matches('-').to_string());
                } else {
                    cfg.interfaces.push(pat);
                }
                if !cur.eat_if(&TokKind::Comma) {
                    break;
                }
            },
            _ => cur.skip_statement()?,
        }
    }
    cur.eat_if(&TokKind::Semi);
    state.protocols.push(ProtocolConfig::Direct(cfg));
    Ok(())
}

fn parse_kernel_proto(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut cfg = KernelProtoConfig {
        name: name.clone(),
        table: "master4".to_string(),
        disabled: false,
        kernel_table: RT_TABLE_MAIN,
        preference: 10,
        learn: false,
        persist: false,
        ecmp_limit: None,
        import_filter: None,
        export_filter: None,
    };
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let kw = cur.next_word("kernel option")?;
        match kw.as_str() {
            "disabled" => {
                cfg.disabled = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "preference" => {
                let v = cur.next_word("preference")?;
                cfg.preference = state
                    .resolve_value(&v)
                    .parse()
                    .map_err(|e| ConfigError::BirdConfParse(format!("invalid preference: {e}")))?;
                cur.expect(&TokKind::Semi)?;
            }
            "learn" => {
                cfg.learn = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "persist" => {
                cfg.persist = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "kernel" => {
                if cur.eat_word("table") {
                    let v = cur.next_word("kernel table id")?;
                    cfg.kernel_table = state.resolve_value(&v).parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid kernel table: {e}"))
                    })?;
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "merge" => {
                if cur.eat_word("paths") {
                    let enabled = parse_on_off_opt(cur, true);
                    let mut limit = 16usize;
                    if cur.eat_word("limit") {
                        let v = cur.next_word("ecmp limit")?;
                        limit = state.resolve_value(&v).parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid merge paths limit: {e}"))
                        })?;
                    }
                    cfg.ecmp_limit = if enabled { Some(limit) } else { None };
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "ipv4" | "ipv6" => {
                let fam = if kw == "ipv4" {
                    AddrFamily::Ipv4
                } else {
                    AddrFamily::Ipv6
                };
                let ch = parse_channel_block(cur, state, &name, fam)?;
                if let Some(t) = ch.table {
                    cfg.table = t;
                }
                if let Some(f) = ch.import_filter {
                    cfg.import_filter = f;
                }
                if let Some(f) = ch.export_filter {
                    cfg.export_filter = f;
                }
            }
            _ => cur.skip_statement()?,
        }
    }
    cur.eat_if(&TokKind::Semi);
    state.protocols.push(ProtocolConfig::Kernel(cfg));
    Ok(())
}

fn parse_pipe_proto(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut cfg = PipeProtoConfig {
        name: name.clone(),
        table: "master4".to_string(),
        peer_table: String::new(),
        disabled: false,
        transparent: true,
        import_filter: None,
        export_filter: None,
    };
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let kw = cur.next_word("pipe option")?;
        match kw.as_str() {
            "disabled" => {
                cfg.disabled = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "table" => {
                cfg.table = cur.next_word("table name")?;
                cur.expect(&TokKind::Semi)?;
            }
            "peer" => {
                if cur.eat_word("table") {
                    cfg.peer_table = cur.next_word("peer table name")?;
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "import" => {
                cfg.import_filter =
                    parse_filter_clause(cur, state, &format!("{name}_in"))?;
            }
            "export" => {
                cfg.export_filter =
                    parse_filter_clause(cur, state, &format!("{name}_out"))?;
            }
            _ => cur.skip_statement()?,
        }
    }
    cur.eat_if(&TokKind::Semi);
    state.protocols.push(ProtocolConfig::Pipe(cfg));
    Ok(())
}

fn parse_bgp_proto(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut table = None;
    let mut disabled = false;
    let mut local_as: Option<u32> = None;
    let mut peer_as: Option<u32> = None;
    let mut peer_addr: Option<IpAddr> = None;
    let mut peer_port: u16 = 179;
    let mut listen_addr: Option<SocketAddr> = None;
    let mut passive = false;
    let mut local_addr: Option<IpAddr> = None;
    let mut hold_time: u16 = 90;
    let mut preference: u16 = 100;
    let mut next_hop_self = false;
    let mut igp_table: Option<String> = None;
    let mut rr_client = false;
    let mut rr_cluster_id: Option<Ipv4Addr> = None;
    let mut graceful_restart = true;
    let mut gr_time: u16 = 120;
    let mut bfd = false;
    let mut rpki_reload = false;
    let mut keep_filtered = false;
    let mut add_path_rx = false;
    let mut add_path_tx = false;
    let mut multihop: Option<u8> = None;
    let mut ttl_security = false;
    let mut extended_next_hop = false;
    let mut local_role: Option<BgpRole> = None;
    let mut allow_local_as: u8 = 0;
    let mut graceful_shutdown = false;
    let mut peer_range: Option<String> = None;
    let mut primary_family: Option<AddrFamily> = None;
    let mut secondary_table: Option<String> = None;
    let mut secondary_import_filter: Option<String> = None;
    let mut secondary_export_filter: Option<String> = None;
    let mut import_limit: Option<ChannelLimit> = None;
    let mut import_filter: Option<String> = None;
    let mut export_filter: Option<String> = None;

    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let kw = cur.next_word("bgp option")?;
        match kw.as_str() {
            "disabled" => {
                disabled = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "preference" => {
                let v = cur.next_word("preference")?;
                preference = state
                    .resolve_value(&v)
                    .parse()
                    .map_err(|e| ConfigError::BirdConfParse(format!("invalid preference: {e}")))?;
                cur.expect(&TokKind::Semi)?;
            }
            "local" => {
                // `local role provider|customer|peer|rs_server|rs_client;` OR `local [<ip>] as <asn>;`
                if cur.eat_word("role") {
                    let role_word = cur.next_word("BGP role")?;
                    local_role = Some(match role_word.as_str() {
                        "provider" => BgpRole::Provider,
                        "customer" => BgpRole::Customer,
                        "peer" => BgpRole::Peer,
                        "rs_server" => BgpRole::RsServer,
                        "rs_client" => BgpRole::RsClient,
                        other => {
                            return Err(ConfigError::BirdConfParse(format!(
                                "unknown BGP role '{other}'"
                            )));
                        }
                    });
                    cur.expect(&TokKind::Semi)?;
                } else {
                    if !cur.eat_word("as") {
                        let ip_raw = cur.next_word("local ip")?;
                        let ip_str = state.resolve_value(&ip_raw);
                        local_addr = Some(IpAddr::from_str(ip_str).map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid local ip '{ip_str}': {e}"))
                        })?);
                        if !cur.eat_word("as") {
                            return Err(ConfigError::BirdConfParse(
                                "expected 'as' in BGP local clause".into(),
                            ));
                        }
                    }
                    let asn_raw = cur.next_word("local ASN")?;
                    local_as = Some(state.resolve_value(&asn_raw).parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid local ASN '{asn_raw}': {e}"))
                    })?);
                    cur.expect(&TokKind::Semi)?;
                }
            }
            "source" => {
                if cur.eat_word("address") {
                    let ip_raw = cur.next_word("source address")?;
                    let ip_str = state.resolve_value(&ip_raw);
                    local_addr = Some(IpAddr::from_str(ip_str).map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid source address '{ip_str}': {e}"))
                    })?);
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "neighbor" => {
                if cur.eat_word("range") {
                    let rng_raw = cur.next_word("neighbor range CIDR")?;
                    let rng_str = state.resolve_value(&rng_raw).to_string();
                    let net = iris_types::NetAddr::from_str(&rng_str).map_err(|e| {
                        ConfigError::BirdConfParse(format!(
                            "invalid neighbor range '{rng_str}': {e}"
                        ))
                    })?;
                    peer_range = Some(rng_str);
                    peer_addr = Some(match net {
                        iris_types::NetAddr::V4(v4) => IpAddr::V4(v4.network()),
                        iris_types::NetAddr::V6(v6) => IpAddr::V6(v6.network()),
                    });
                    passive = true;
                    if cur.eat_word("port") {
                        let p_raw = cur.next_word("neighbor port")?;
                        peer_port = state.resolve_value(&p_raw).parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid neighbor port: {e}"))
                        })?;
                    }
                    if cur.eat_word("as") {
                        let asn_raw = cur.next_word("neighbor ASN")?;
                        peer_as = Some(state.resolve_value(&asn_raw).parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!(
                                "invalid peer ASN '{asn_raw}': {e}"
                            ))
                        })?);
                    } else {
                        peer_as = Some(0);
                    }
                    if listen_addr.is_none() {
                        let bind_ip = match net {
                            iris_types::NetAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                            iris_types::NetAddr::V6(_) => {
                                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                            }
                        };
                        listen_addr = Some(SocketAddr::new(bind_ip, peer_port));
                    }
                    cur.expect(&TokKind::Semi)?;
                } else {
                    let ip_raw = cur.next_word("neighbor ip")?;
                    let ip_str = state.resolve_value(&ip_raw);
                    peer_addr = Some(IpAddr::from_str(ip_str).map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid neighbor ip '{ip_str}': {e}"))
                    })?);
                    if cur.eat_word("port") {
                        let p_raw = cur.next_word("neighbor port")?;
                        peer_port = state.resolve_value(&p_raw).parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid neighbor port: {e}"))
                        })?;
                    }
                    if cur.eat_word("as") {
                        let asn_raw = cur.next_word("neighbor ASN")?;
                        peer_as = Some(state.resolve_value(&asn_raw).parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!(
                                "invalid peer ASN '{asn_raw}': {e}"
                            ))
                        })?);
                    }
                    cur.expect(&TokKind::Semi)?;
                }
            }
            "hold" => {
                if cur.eat_word("time") {
                    let v = cur.next_word("hold time")?;
                    hold_time = state.resolve_value(&v).parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid hold time: {e}"))
                    })?;
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "passive" => {
                passive = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "listen" => {
                let _ = cur.eat_word("bgp");
                let mut ip = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
                let mut port = 179u16;
                while !cur.eof() && !cur.eat_if(&TokKind::Semi) {
                    if cur.eat_word("address") {
                        let v = cur.next_word("listen address")?;
                        ip = IpAddr::from_str(state.resolve_value(&v)).map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid listen address: {e}"))
                        })?;
                    } else if cur.eat_word("port") {
                        let v = cur.next_word("listen port")?;
                        port = state.resolve_value(&v).parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid listen port: {e}"))
                        })?;
                    } else {
                        cur.next()?;
                    }
                }
                listen_addr = Some(SocketAddr::new(ip, port));
            }
            "graceful" => {
                if cur.eat_word("restart") {
                    if cur.eat_word("time") {
                        let v = cur.next_word("graceful restart time")?;
                        gr_time = state.resolve_value(&v).parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid gr_time: {e}"))
                        })?;
                    } else if cur.eat_word("aware") {
                        graceful_restart = true;
                    } else {
                        graceful_restart = parse_on_off_opt(cur, true);
                    }
                    cur.expect(&TokKind::Semi)?;
                } else if cur.eat_word("shutdown") {
                    graceful_shutdown = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "allow" => {
                if cur.eat_word("local") && cur.eat_word("as") {
                    if cur.eat_if(&TokKind::Semi) {
                        allow_local_as = 1;
                    } else {
                        let v = cur.next_word("allow local as count")?;
                        allow_local_as = state.resolve_value(&v).parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid allow local as: {e}"))
                        })?;
                        cur.expect(&TokKind::Semi)?;
                    }
                } else {
                    cur.skip_statement()?;
                }
            }
            "bfd" => {
                let _ = cur.eat_word("graceful");
                bfd = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "multihop" => {
                if cur.eat_if(&TokKind::Semi) {
                    multihop = Some(64);
                } else {
                    let v = cur.next_word("multihop hops")?;
                    let hops: u8 = state.resolve_value(&v).parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid multihop TTL: {e}"))
                    })?;
                    multihop = Some(hops);
                    cur.expect(&TokKind::Semi)?;
                }
            }
            "ttl" => {
                if cur.eat_word("security") {
                    ttl_security = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "rr" => {
                if cur.eat_word("client") {
                    rr_client = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                } else if cur.eat_word("cluster") && cur.eat_word("id") {
                    let v = cur.next_word("rr cluster id")?;
                    rr_cluster_id = Some(Ipv4Addr::from_str(state.resolve_value(&v)).map_err(
                        |e| ConfigError::BirdConfParse(format!("invalid rr cluster id: {e}")),
                    )?);
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "rpki" => {
                if cur.eat_word("reload") {
                    rpki_reload = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                } else {
                    cur.skip_statement()?;
                }
            }
            "ipv4" | "ipv6" => {
                let fam = if kw == "ipv4" {
                    AddrFamily::Ipv4
                } else {
                    AddrFamily::Ipv6
                };
                let ch = parse_channel_block(cur, state, &name, fam)?;
                if primary_family.is_none() || primary_family == Some(fam) {
                    primary_family = Some(fam);
                    if let Some(t) = ch.table {
                        table = Some(t);
                    }
                    if let Some(f) = ch.import_filter {
                        import_filter = f;
                    }
                    if let Some(f) = ch.export_filter {
                        export_filter = f;
                    }
                } else {
                    if let Some(t) = ch.table {
                        secondary_table = Some(t);
                    }
                    if let Some(f) = ch.import_filter {
                        secondary_import_filter = f;
                    }
                    if let Some(f) = ch.export_filter {
                        secondary_export_filter = f;
                    }
                }
                if let Some(v) = ch.next_hop_self {
                    next_hop_self = v;
                }
                if ch.igp_table.is_some() {
                    igp_table = ch.igp_table;
                }
                if let Some(v) = ch.add_path_rx {
                    add_path_rx = v;
                }
                if let Some(v) = ch.add_path_tx {
                    add_path_tx = v;
                }
                if let Some(v) = ch.extended_next_hop {
                    extended_next_hop = v;
                }
                if let Some(v) = ch.keep_filtered {
                    keep_filtered = v;
                }
                if ch.import_limit.is_some() {
                    import_limit = ch.import_limit;
                }
            }
            _ => cur.skip_statement()?,
        }
    }
    cur.eat_if(&TokKind::Semi);

    let peer_addr = peer_addr.ok_or_else(|| {
        ConfigError::Validation(format!("bgp '{name}' is missing 'neighbor <ip> as <asn>;'"))
    })?;
    let local_as = local_as.ok_or_else(|| {
        ConfigError::Validation(format!("bgp '{name}' is missing 'local as <asn>;'"))
    })?;
    let peer_as = peer_as.ok_or_else(|| {
        ConfigError::Validation(format!("bgp '{name}' is missing peer ASN"))
    })?;
    let table = table.unwrap_or_else(|| match peer_addr {
        IpAddr::V4(_) => "master4".to_string(),
        IpAddr::V6(_) => "master6".to_string(),
    });

    state.protocols.push(ProtocolConfig::Bgp(BgpProtoConfig {
        name,
        table,
        disabled,
        local_as,
        peer_as,
        peer_addr,
        peer_port,
        listen_addr,
        passive,
        local_addr,
        hold_time,
        preference,
        next_hop_self,
        igp_table,
        rr_client,
        rr_cluster_id,
        graceful_restart,
        gr_time,
        bfd,
        rpki_reload,
        keep_filtered,
        add_path_rx,
        add_path_tx,
        multihop,
        ttl_security,
        extended_next_hop,
        local_role,
        allow_local_as,
        graceful_shutdown,
        peer_range,
        secondary_table,
        secondary_local_addr: None,
        secondary_import_filter,
        secondary_export_filter,
        import_limit,
        import_filter,
        export_filter,
    }));
    Ok(())
}

fn parse_ospf_proto(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
    version: u8,
) -> Result<(), ConfigError> {
    let mut cfg = OspfProtoConfig {
        name: name.clone(),
        table: if version == 3 {
            "master6".to_string()
        } else {
            "master4".to_string()
        },
        disabled: false,
        version,
        area_id: Ipv4Addr::UNSPECIFIED,
        bind_addr: None,
        raw_local_ip: None,
        raw_interface: None,
        hello_interval_secs: 10,
        dead_interval_secs: 40,
        preference: 150,
        router_priority: 1,
        broadcast: false,
        network_mask: None,
        bfd: false,
        stub_area: false,
        default_cost: None,
        auth_password: None,
        auth_key_id: None,
        stubs: Vec::new(),
        summaries: Vec::new(),
        peers: Vec::new(),
        import_filter: None,
        export_filter: None,
    };

    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let kw = cur.next_word("ospf option")?;
        match kw.as_str() {
            "disabled" => {
                cfg.disabled = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "preference" => {
                let v = cur.next_word("preference")?;
                cfg.preference = state
                    .resolve_value(&v)
                    .parse()
                    .map_err(|e| ConfigError::BirdConfParse(format!("invalid preference: {e}")))?;
                cur.expect(&TokKind::Semi)?;
            }
            "ipv4" | "ipv6" => {
                let fam = if kw == "ipv6" {
                    AddrFamily::Ipv6
                } else {
                    AddrFamily::Ipv4
                };
                let ch = parse_channel_block(cur, state, &name, fam)?;
                if let Some(t) = ch.table {
                    cfg.table = t;
                }
                if let Some(f) = ch.import_filter {
                    cfg.import_filter = f;
                }
                if let Some(f) = ch.export_filter {
                    cfg.export_filter = f;
                }
            }
            "bind" => {
                let v = cur.next_str_or_word("ospf bind_addr")?;
                cfg.bind_addr = Some(SocketAddr::from_str(state.resolve_value(&v)).map_err(
                    |e| ConfigError::BirdConfParse(format!("invalid ospf bind addr '{v}': {e}")),
                )?);
                cur.expect(&TokKind::Semi)?;
            }
            "stub" => {
                let pfx = cur.next_word("stub prefix")?;
                let mut cost = 10u16;
                if cur.eat_word("cost") {
                    let c = cur.next_word("stub cost")?;
                    cost = state.resolve_value(&c).parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid stub cost: {e}"))
                    })?;
                }
                cur.expect(&TokKind::Semi)?;
                cfg.stubs.push(OspfStubEntryConfig {
                    prefix: state.resolve_value(&pfx).to_string(),
                    cost,
                });
            }
            "area" => {
                let raw_area = cur.next_word("ospf area id")?;
                let resolved = state.resolve_value(&raw_area);
                cfg.area_id = if let Ok(n) = resolved.parse::<u32>() {
                    Ipv4Addr::from(n)
                } else {
                    Ipv4Addr::from_str(resolved).map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid ospf area '{resolved}': {e}"))
                    })?
                };
                cur.expect(&TokKind::LBrace)?;
                while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
                    if cur.eat_if(&TokKind::Semi) {
                        continue;
                    }
                    let akw = cur.next_word("area option")?;
                    if akw == "interface" {
                        let iface = cur.next_str_or_word("ospf interface")?;
                        if cfg.raw_interface.is_none() && !iface.contains('*') {
                            cfg.raw_interface = Some(iface);
                        }
                        if cur.eat_if(&TokKind::LBrace) {
                            while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
                                if cur.eat_if(&TokKind::Semi) {
                                    continue;
                                }
                                let ikw = cur.next_word("interface option")?;
                                match ikw.as_str() {
                                    "hello" => {
                                        let v = cur.next_word("hello")?;
                                        cfg.hello_interval_secs =
                                            state.resolve_value(&v).parse().map_err(|e| {
                                                ConfigError::BirdConfParse(format!(
                                                    "invalid ospf hello: {e}"
                                                ))
                                            })?;
                                        cur.expect(&TokKind::Semi)?;
                                    }
                                    "dead" => {
                                        let v = cur.next_word("dead")?;
                                        cfg.dead_interval_secs =
                                            state.resolve_value(&v).parse().map_err(|e| {
                                                ConfigError::BirdConfParse(format!(
                                                    "invalid ospf dead: {e}"
                                                ))
                                            })?;
                                        cur.expect(&TokKind::Semi)?;
                                    }
                                    "priority" => {
                                        let v = cur.next_word("priority")?;
                                        cfg.router_priority =
                                            state.resolve_value(&v).parse().map_err(|e| {
                                                ConfigError::BirdConfParse(format!(
                                                    "invalid ospf priority: {e}"
                                                ))
                                            })?;
                                        cur.expect(&TokKind::Semi)?;
                                    }
                                    "type" => {
                                        let t = cur.next_word("ospf link type")?;
                                        cfg.broadcast = t == "broadcast";
                                        cur.expect(&TokKind::Semi)?;
                                    }
                                    "bfd" => {
                                        cfg.bfd = parse_on_off_opt(cur, true);
                                        cur.expect(&TokKind::Semi)?;
                                    }
                                    "authentication" => {
                                        let mode = cur.next_word("ospf auth mode")?;
                                        if mode == "cryptographic" && cfg.auth_key_id.is_none() {
                                            cfg.auth_key_id = Some(1);
                                        }
                                        cur.expect(&TokKind::Semi)?;
                                    }
                                    "password" => {
                                        let pw = cur.next_str_or_word("ospf password")?;
                                        cfg.auth_password = Some(pw);
                                        if cur.eat_if(&TokKind::LBrace) {
                                            while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
                                                if cur.eat_if(&TokKind::Semi) {
                                                    continue;
                                                }
                                                let pkw = cur.next_word("password option")?;
                                                if pkw == "id" {
                                                    let idv = cur.next_word("key id")?;
                                                    cfg.auth_key_id = Some(
                                                        state.resolve_value(&idv).parse().map_err(
                                                            |e| {
                                                                ConfigError::BirdConfParse(format!(
                                                                    "invalid ospf key id: {e}"
                                                                ))
                                                            },
                                                        )?,
                                                    );
                                                    cur.expect(&TokKind::Semi)?;
                                                } else {
                                                    cur.skip_statement()?;
                                                }
                                            }
                                            cur.eat_if(&TokKind::Semi);
                                        } else {
                                            cur.expect(&TokKind::Semi)?;
                                        }
                                    }
                                    _ => cur.skip_statement()?,
                                }
                            }
                            cur.eat_if(&TokKind::Semi);
                        } else {
                            cur.eat_if(&TokKind::Semi);
                        }
                    } else if akw == "stub" {
                        cfg.stub_area = parse_on_off_opt(cur, true);
                        cur.expect(&TokKind::Semi)?;
                    } else if akw == "default" {
                        if cur.eat_word("cost") {
                            let c = cur.next_word("ospf default cost")?;
                            cfg.default_cost = Some(
                                state.resolve_value(&c).parse().map_err(|e| {
                                    ConfigError::BirdConfParse(format!(
                                        "invalid ospf default cost: {e}"
                                    ))
                                })?,
                            );
                            cur.expect(&TokKind::Semi)?;
                        } else {
                            cur.skip_statement()?;
                        }
                    } else if akw == "networks" {
                        cur.expect(&TokKind::LBrace)?;
                        while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
                            if cur.eat_if(&TokKind::Semi) {
                                continue;
                            }
                            let pfx = cur.next_word("summary prefix")?;
                            cur.expect(&TokKind::Semi)?;
                            cfg.summaries.push(OspfStubEntryConfig {
                                prefix: state.resolve_value(&pfx).to_string(),
                                cost: 10,
                            });
                        }
                        cur.eat_if(&TokKind::Semi);
                    } else {
                        cur.skip_statement()?;
                    }
                }
                cur.eat_if(&TokKind::Semi);
            }
            _ => cur.skip_statement()?,
        }
    }
    cur.eat_if(&TokKind::Semi);
    if cfg.bind_addr.is_none() && cfg.raw_local_ip.is_none() {
        cfg.raw_local_ip = state.router_id;
    }
    state.protocols.push(ProtocolConfig::Ospf(cfg));
    Ok(())
}

fn parse_bfd_proto(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut cfg = BfdProtoConfig {
        name,
        table: "master4".to_string(),
        disabled: false,
        bind_addr: SocketAddr::from(([0, 0, 0, 0], 3784)),
        neighbors: Vec::new(),
    };
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let kw = cur.next_word("bfd option")?;
        match kw.as_str() {
            "disabled" => {
                cfg.disabled = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "bind" => {
                let v = cur.next_str_or_word("bfd bind addr")?;
                cfg.bind_addr = SocketAddr::from_str(state.resolve_value(&v)).map_err(|e| {
                    ConfigError::BirdConfParse(format!("invalid bfd bind addr '{v}': {e}"))
                })?;
                cur.expect(&TokKind::Semi)?;
            }
            "neighbor" => {
                let ip_raw = cur.next_word("bfd neighbor ip")?;
                let ip = IpAddr::from_str(state.resolve_value(&ip_raw)).map_err(|e| {
                    ConfigError::BirdConfParse(format!("invalid bfd neighbor ip: {e}"))
                })?;
                let mut port = 3784u16;
                if cur.eat_word("port") {
                    let p = cur.next_word("bfd neighbor port")?;
                    port = state.resolve_value(&p).parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid bfd port: {e}"))
                    })?;
                }
                let mut nb = BfdNeighborEntryConfig {
                    peer_addr: SocketAddr::new(ip, port),
                    min_tx_ms: 100,
                    min_rx_ms: 100,
                    multiplier: 3,
                };
                if cur.eat_if(&TokKind::LBrace) {
                    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
                        if cur.eat_if(&TokKind::Semi) {
                            continue;
                        }
                        let nkw = cur.next_word("bfd neighbor option")?;
                        match nkw.as_str() {
                            "interval" => {
                                let v = cur.next_word("interval")?;
                                let ms: u32 = state.resolve_value(&v).parse().map_err(|e| {
                                    ConfigError::BirdConfParse(format!("invalid interval: {e}"))
                                })?;
                                let _ = cur.eat_word("ms");
                                nb.min_tx_ms = ms;
                                nb.min_rx_ms = ms;
                                cur.expect(&TokKind::Semi)?;
                            }
                            "multiplier" => {
                                let v = cur.next_word("multiplier")?;
                                nb.multiplier = state.resolve_value(&v).parse().map_err(|e| {
                                    ConfigError::BirdConfParse(format!("invalid multiplier: {e}"))
                                })?;
                                cur.expect(&TokKind::Semi)?;
                            }
                            _ => cur.skip_statement()?,
                        }
                    }
                }
                cur.eat_if(&TokKind::Semi);
                cfg.neighbors.push(nb);
            }
            _ => cur.skip_statement()?,
        }
    }
    cur.eat_if(&TokKind::Semi);
    state.protocols.push(ProtocolConfig::Bfd(cfg));
    Ok(())
}

fn parse_rpki_proto(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut cfg = RpkiProtoConfig {
        name,
        table: "master4".to_string(),
        disabled: false,
        remote: None,
        refresh_secs: 600,
        retry_secs: 30,
        static_roas: Vec::new(),
    };
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let kw = cur.next_word("rpki option")?;
        match kw.as_str() {
            "disabled" => {
                cfg.disabled = parse_on_off_opt(cur, true);
                cur.expect(&TokKind::Semi)?;
            }
            "remote" => {
                let raw = cur.next_str_or_word("rpki remote")?;
                let resolved = state.resolve_value(&raw);
                let mut port = 323u16;
                if cur.eat_word("port") {
                    let p = cur.next_word("rpki port")?;
                    port = state.resolve_value(&p).parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid rpki port: {e}"))
                    })?;
                }
                let sock = if let Ok(sa) = SocketAddr::from_str(resolved) {
                    sa
                } else {
                    let ip = IpAddr::from_str(resolved).map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid rpki remote '{resolved}': {e}"))
                    })?;
                    SocketAddr::new(ip, port)
                };
                cfg.remote = Some(sock);
                cur.expect(&TokKind::Semi)?;
            }
            "refresh" => {
                let v = cur.next_word("refresh")?;
                cfg.refresh_secs = state.resolve_value(&v).parse().map_err(|e| {
                    ConfigError::BirdConfParse(format!("invalid rpki refresh: {e}"))
                })?;
                cur.expect(&TokKind::Semi)?;
            }
            "retry" => {
                let v = cur.next_word("retry")?;
                cfg.retry_secs = state.resolve_value(&v).parse().map_err(|e| {
                    ConfigError::BirdConfParse(format!("invalid rpki retry: {e}"))
                })?;
                cur.expect(&TokKind::Semi)?;
            }
            "roa" => {
                let pfx = cur.next_word("roa prefix")?;
                let _ = cur.eat_word("max");
                let max_len: u8 = state
                    .resolve_value(&cur.next_word("roa max_len")?)
                    .parse()
                    .map_err(|e| ConfigError::BirdConfParse(format!("invalid roa max_len: {e}")))?;
                let _ = cur.eat_word("as");
                let asn: u32 = state
                    .resolve_value(&cur.next_word("roa asn")?)
                    .parse()
                    .map_err(|e| ConfigError::BirdConfParse(format!("invalid roa asn: {e}")))?;
                cur.expect(&TokKind::Semi)?;
                cfg.static_roas.push(StaticRoaEntryConfig {
                    prefix: state.resolve_value(&pfx).to_string(),
                    max_len,
                    asn,
                });
            }
            _ => cur.skip_statement()?,
        }
    }
    cur.eat_if(&TokKind::Semi);
    state.protocols.push(ProtocolConfig::Rpki(cfg));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::RoaTable;

    #[test]
    fn parses_realistic_bird2_conf_with_defines_filters_and_protocols() {
        let conf = r#"
# Example BIRD2 configuration for Iris
define MY_AS = 65001;
define PEER_AS = 65002;
define MY_RID = 10.255.0.1;

router id MY_RID;
log syslog all;
ipv4 table cust4;

function is_internal() -> bool {
    if net ~ [ 10.0.0.0/8+ ] then return true;
    return false;
}

filter bgp_in {
    if roa_check() == ROA_INVALID then reject;
    if is_internal() then {
        bgp_local_pref = 150;
        accept;
    }
    accept;
}

protocol device {
    scan time 10;
}

protocol direct direct4 {
    ipv4;
    interface "eth*", -"lo";
}

protocol static static4 {
    ipv4 {
        table master4;
        import all;
    };
    route 192.0.2.0/24 blackhole;
    route 198.51.100.0/24 via 10.0.0.2 "eth0";
}

protocol pipe p_cust {
    table master4;
    peer table cust4;
    import where net ~ [ 10.0.0.0/8+ ];
    export none;
}

protocol kernel kernel4 {
    kernel table 254;
    learn;
    persist;
    merge paths on limit 8;
    ipv4 {
        import all;
        export where proto != "direct4";
    };
}

protocol bgp upstream1 {
    local 192.0.2.1 as MY_AS;
    neighbor 192.0.2.2 port 179 as PEER_AS;
    hold time 60;
    graceful restart on;
    bfd on;
    ipv4 {
        table master4;
        import filter bgp_in;
        export none;
        next hop self;
        add paths on;
        import keep filtered on;
        import limit 1000 action warn;
    };
}

protocol ospf v2 ospf4 {
    bind 0.0.0.0:10089;
    stub 10.10.0.0/24 cost 5;
    area 0.0.0.0 {
        interface "eth0" {
            hello 5;
            dead 20;
            type broadcast;
        };
    };
}
"#;
        let cfg = IrisConfig::from_bird_conf_str(conf).expect("valid bird.conf");
        assert_eq!(cfg.router_id, Ipv4Addr::new(10, 255, 0, 1));
        assert!(cfg.tables.iter().any(|t| t.name == "cust4"));
        assert_eq!(cfg.protocols.len(), 6);

        let bgp = cfg
            .protocols
            .iter()
            .find_map(|p| match p {
                ProtocolConfig::Bgp(b) => Some(b),
                _ => None,
            })
            .expect("bgp protocol");
        assert_eq!(bgp.local_as, 65001);
        assert_eq!(bgp.peer_as, 65002);
        assert_eq!(bgp.hold_time, 60);
        assert!(bgp.next_hop_self);
        assert!(bgp.add_path_rx && bgp.add_path_tx);
        assert!(bgp.keep_filtered);
        assert!(bgp.bfd);
        assert_eq!(bgp.import_filter.as_deref(), Some("bgp_in"));
        assert_eq!(bgp.export_filter.as_deref(), Some(REJECT_ALL_FILTER));
        assert_eq!(bgp.import_limit.unwrap().max_routes, 1000);

        let kernel = cfg
            .protocols
            .iter()
            .find_map(|p| match p {
                ProtocolConfig::Kernel(k) => Some(k),
                _ => None,
            })
            .expect("kernel protocol");
        assert!(kernel.learn && kernel.persist);
        assert_eq!(kernel.ecmp_limit, Some(8));

        // Verify all compiled filters (explicit + inline `where` + `none`) build cleanly
        for fname in cfg.filters.keys() {
            cfg.build_filter(Some(fname), Some(RoaTable::new()))
                .expect("filter compiles");
        }
    }

    #[test]
    fn supports_bgp_template_inheritance() {
        let conf = r#"
router id 10.0.0.1;

template bgp ibgp_base {
    local as 65001;
    hold time 45;
    bfd on;
    ipv4 {
        next hop self;
        add paths tx;
    };
}

protocol bgp rr1 from ibgp_base {
    neighbor 10.0.0.2 as 65001;
    ipv4 {
        import all;
        export none;
    };
}
"#;
        let cfg = IrisConfig::from_bird_conf_str(conf).unwrap();
        assert_eq!(cfg.protocols.len(), 1);
        let ProtocolConfig::Bgp(b) = &cfg.protocols[0] else {
            panic!("expected BGP");
        };
        assert_eq!(b.name, "rr1");
        assert_eq!(b.local_as, 65001);
        assert_eq!(b.peer_as, 65001);
        assert_eq!(b.hold_time, 45);
        assert_eq!(b.effective_listen_addr(), "0.0.0.0:179".parse().unwrap());
        assert!(b.bfd);
        assert!(b.next_hop_self);
        assert!(b.add_path_tx);
        assert_eq!(b.export_filter.as_deref(), Some(REJECT_ALL_FILTER));
    }

    #[test]
    fn resolves_bird_conf_include_glob() {
        let dir = std::env::temp_dir().join(format!("iris-bird-inc-{}", std::process::id()));
        let peers_dir = dir.join("peers");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&peers_dir).unwrap();

        std::fs::write(
            peers_dir.join("p1.conf"),
            r#"
protocol static inc_static {
    ipv4;
    route 203.0.113.0/24 blackhole;
}
"#,
        )
        .unwrap();

        let main_path = dir.join("bird.conf");
        std::fs::write(
            &main_path,
            r#"
router id 10.0.0.99;
include "peers/*.conf";
"#,
        )
        .unwrap();

        let cfg = IrisConfig::from_file(&main_path).expect("from_file loads bird.conf + include");
        assert_eq!(cfg.router_id, Ipv4Addr::new(10, 0, 0, 99));
        assert_eq!(cfg.protocols.len(), 1);
        assert_eq!(cfg.protocols[0].name(), "inc_static");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_ospf_stub_area_and_rejects_backbone_stub() {
        let valid_conf = r#"
router id 10.0.0.1;
protocol ospf v2 ospf_stub {
    ipv4 { import all; };
    area 0.0.0.1 {
        stub;
        default cost 25;
        interface "eth0" {
            hello 5;
            dead 20;
        };
    };
}
"#;
        let cfg = IrisConfig::from_bird_conf_str(valid_conf).expect("stub area 0.0.0.1 parses");
        let ProtocolConfig::Ospf(o) = &cfg.protocols[0] else {
            panic!("expected OSPF");
        };
        assert_eq!(o.area_id, Ipv4Addr::new(0, 0, 0, 1));
        assert!(o.stub_area);
        assert_eq!(o.default_cost, Some(25));

        let bad_backbone = r#"
router id 10.0.0.1;
protocol ospf v2 ospf_bad {
    ipv4 { import all; };
    area 0.0.0.0 {
        stub;
    };
}
"#;
        let err = IrisConfig::from_bird_conf_str(bad_backbone).unwrap_err();
        assert!(
            err.to_string().contains("backbone area 0.0.0.0"),
            "unexpected error: {err}"
        );
    }
}
