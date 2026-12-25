//! Reads BIRD2 `.conf` files for `irisd convert`.
//!
//! The daemon itself never loads this format. Reading goes on after an option Iris cannot
//! express: the option is skipped and recorded as a [`Note`] for the user.

mod babel;
mod bfd;
mod expr;
mod monitoring;
mod radv;

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::str::FromStr;

use iris_auth::{MacAlgorithm, OspfAuth, TcpAoAlgorithm, TcpAoKey, TcpAuth};
use iris_rib::{ChannelLimit, LimitAction};
use iris_sys::{KRT_DEFAULT_METRIC, RT_TABLE_MAIN};
use iris_types::{
    AddrFamily, AigpMode, BgpRole, FlowSpecMode, GracefulRestart, NetAddr, NextHopScope, OrfConfig,
    SpfDelay, Vrf,
};

use crate::convert::Note;
use crate::include::resolve_include_paths;
use crate::{
    ACCEPT_ALL_FILTER, BfdNeighborEntryConfig, BfdProtoConfig, BgpProtoConfig, ConfigError,
    DirectProtoConfig, FilterConfig, IrisConfig, KernelProtoConfig, LONG_LIVED_STALE_TIME,
    OspfAreaConfig, OspfAreaKind, OspfInterfaceConfig, OspfNetworkType, OspfProtoConfig,
    OspfRangeConfig, PipeProtoConfig, ProtocolConfig, REJECT_ALL_FILTER, RTR_VERSION, RpkiInterval,
    RpkiProtoConfig, RpkiSshConfig, StaticNexthopConfig, StaticProtoConfig, StaticRoaEntryConfig,
    StaticRouteConfig, TableConfig,
};

/// The values of `define`, as text
type Defines = Rc<RefCell<HashMap<String, String>>>;

const MAX_INCLUDE_DEPTH: usize = 16;

/// Types that start a declaration in BIRD's filter language.
const FILTER_TYPES: [&str; 16] = [
    "int",
    "bool",
    "ip",
    "prefix",
    "rd",
    "pair",
    "quad",
    "ec",
    "lc",
    "string",
    "bytestring",
    "bgpmask",
    "bgppath",
    "clist",
    "eclist",
    "lclist",
];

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
}

/// The text of a value that may be a string.
fn unquoted(value: &str) -> &str {
    let inner = |q| value.strip_prefix(q)?.strip_suffix(q);
    inner('"').or_else(|| inner('\'')).unwrap_or(value)
}

/// An error that makes the whole file unreadable, unlike one in a single statement.
fn broken(file: &str, line: usize, msg: impl Into<String>) -> ConfigError {
    ConfigError::Syntax {
        file: file.to_string(),
        line,
        msg: msg.into(),
    }
}

fn tokenize(src: &str, file: &str) -> Result<Vec<Token>, ConfigError> {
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
                return Err(broken(
                    file,
                    start_line,
                    "comment is never closed with `*/`",
                ));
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
                    return Err(broken(file, start_line, "string is never closed"));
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
    roa_tables: Vec<String>,
    functions: Vec<String>,
    function_names: HashSet<String>,
    filters: BTreeMap<String, FilterConfig>,
    protocols: Vec<ProtocolConfig>,
    defines: Defines,
    templates: HashMap<String, String>,
    inline_counter: usize,
    anon_proto_counter: HashMap<String, usize>,
    file: String,
    notes: Vec<Note>,
    bfd_defaults: bfd::BfdDefaults,
    /// By the name of the protocol
    bfd_options: HashMap<String, bfd::BfdOptions>,
    /// These need to know all tables.
    mrt: Vec<crate::MrtProtoConfig>,
    bmp: Vec<crate::BmpProtoConfig>,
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
            roa_tables: Vec::new(),
            functions: Vec::new(),
            function_names: HashSet::new(),
            filters: BTreeMap::new(),
            protocols: Vec::new(),
            defines: Defines::default(),
            templates: HashMap::new(),
            inline_counter: 0,
            anon_proto_counter: HashMap::new(),
            file: String::new(),
            notes: Vec::new(),
            bfd_defaults: bfd::BfdDefaults::default(),
            bfd_options: HashMap::new(),
            mrt: Vec::new(),
            bmp: Vec::new(),
        }
    }

    /// Records something the converted file does not do the way BIRD does.
    fn lossy(&mut self, line: usize, text: impl Into<String>) {
        self.note(line, text.into(), true);
    }

    /// Records something left out that has no effect on routing.
    fn info(&mut self, line: usize, text: impl Into<String>) {
        self.note(line, text.into(), false);
    }

    fn note(&mut self, line: usize, text: String, lossy: bool) {
        let at = format!("{}:{line}", self.file);
        self.notes.push(Note { at, text, lossy });
    }

    /// If a statement could not be read, records why and moves on to the next one.
    fn skip_failed(
        &mut self,
        cur: &mut Cursor<'_>,
        start: usize,
        result: Result<(), ConfigError>,
    ) -> Result<(), ConfigError> {
        match result {
            Ok(()) => Ok(()),
            Err(ConfigError::BirdConfParse(msg) | ConfigError::Validation(msg)) => {
                let line = cur.line_at(start);
                self.lossy(line, msg);
                cur.pos = start;
                cur.skip_statement()?;
                // Always move on, or the caller would try the same statement forever.
                cur.pos = cur.pos.max(start + 1);
                Ok(())
            }
            Err(fatal) => Err(fatal),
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
                script: "reject;".to_string(),
            });
        REJECT_ALL_FILTER.to_string()
    }

    fn ensure_accept_all_filter(&mut self) -> String {
        self.filters
            .entry(ACCEPT_ALL_FILTER.to_string())
            .or_insert_with(|| FilterConfig {
                script: "accept;".to_string(),
            });
        ACCEPT_ALL_FILTER.to_string()
    }

    fn register_inline_filter(&mut self, prefix: &str, script: String) -> String {
        self.inline_counter += 1;
        // The space keeps it apart from every filter named in the file.
        let name = format!("{prefix} {}", self.inline_counter);
        let expanded = self.expand_defines_in_script(&script);
        self.filters
            .insert(name.clone(), FilterConfig { script: expanded });
        name
    }

    /// Whether a filter checks ROAs, itself or in a function it calls.
    fn uses_roa(&self, filter: Option<&str>) -> bool {
        let filter = filter.and_then(|name| self.filters.get(name));
        filter.is_some_and(|f| crate::uses_roa(&self.functions, &f.script))
    }

    /// Substitutes `define` identifiers appearing as whole identifier tokens inside a filter body.
    /// Skips `#`, `//`, and `/* ... */` comments so apostrophes like `# don't` never break quote state (CFG-9).
    fn expand_defines_in_script(&self, script: &str) -> String {
        let defines = self.defines.borrow();
        if defines.is_empty() {
            return script.to_string();
        }
        let mut out = String::with_capacity(script.len());
        let bytes = script.as_bytes();
        let mut i = 0;
        let mut in_quote: Option<u8> = None;
        // Parameters and local variables hide a define of the same name.
        let mut declared: HashSet<&str> = HashSet::new();
        let mut after_type = false;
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
            // Line comments (`# ...` or `// ...`): copy verbatim until newline
            if b == b'#' || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/') {
                while i < bytes.len() {
                    let ch = script[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }
            // Block comments (`/* ... */`): copy verbatim
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                out.push_str("/*");
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                        out.push_str("*/");
                        i += 2;
                        break;
                    }
                    let ch = script[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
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
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &script[start..i];
                let is_type = FILTER_TYPES.contains(&ident) || (after_type && ident == "set");
                if after_type && !is_type {
                    declared.insert(ident);
                }
                after_type = is_type;
                match defines.get(ident) {
                    Some(val) if !declared.contains(ident) => out.push_str(val),
                    _ => out.push_str(ident),
                }
            } else {
                after_type &= b.is_ascii_whitespace();
                let ch = script[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    fn next_anon_name(&mut self, kind: &str) -> String {
        let n = self.anon_proto_counter.entry(kind.to_string()).or_insert(0);
        *n += 1;
        format!("{kind}{n}")
    }
}

struct Cursor<'a> {
    src: &'a str,
    tokens: Vec<Token>,
    pos: usize,
    defines: Defines,
    /// Line to report for everything in a body merged from a template, which has no lines of its own.
    fixed_line: Option<usize>,
}

impl<'a> Cursor<'a> {
    /// Removes `vrf "name";` or `vrf default;` from the block that starts here. The last one
    /// counts, as after those of templates.
    fn take_vrf(&mut self) -> Option<(Vrf, usize)> {
        let mut found = None;
        let mut depth = 0;
        let mut i = self.pos;
        while let Some(token) = self.tokens.get(i) {
            match &token.kind {
                TokKind::LBrace => depth += 1,
                TokKind::RBrace if depth <= 1 => break,
                TokKind::RBrace => depth -= 1,
                kind if depth == 1 && kind.as_word() == Some("vrf") => {
                    let starts = matches!(
                        self.tokens[i - 1].kind,
                        TokKind::LBrace | TokKind::RBrace | TokKind::Semi
                    );
                    let vrf = match self.tokens.get(i + 1).map(|t| &t.kind) {
                        Some(TokKind::Str(name)) => Vrf::Named(name.clone()),
                        Some(TokKind::Word(word)) if word == "default" => Vrf::Outside,
                        _ => return found,
                    };
                    if starts && self.tokens.get(i + 2).map(|t| &t.kind) == Some(&TokKind::Semi) {
                        found = Some((vrf, self.fixed_line.unwrap_or(token.line)));
                        self.tokens.drain(i..i + 3);
                        continue;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        found
    }

    fn new(src: &'a str, state: &ParserState) -> Result<Self, ConfigError> {
        let file = &state.file;
        let tokens = tokenize(src, file)?;
        // Without this a truncated file would convert as if the rest had never been there.
        let mut open = Vec::new();
        for tok in &tokens {
            match tok.kind {
                TokKind::LBrace => open.push(tok.line),
                TokKind::RBrace if open.pop().is_none() => {
                    return Err(broken(file, tok.line, "unexpected `}`"));
                }
                _ => {}
            }
        }
        if let Some(line) = open.pop() {
            return Err(broken(file, line, "`{` is never closed"));
        }
        Ok(Self {
            src,
            tokens,
            pos: 0,
            defines: Rc::clone(&state.defines),
            fixed_line: None,
        })
    }

    fn line_at(&self, pos: usize) -> usize {
        self.fixed_line
            .or_else(|| self.tokens.get(pos).or(self.tokens.last()).map(|t| t.line))
            .unwrap_or(1)
    }

    /// Line of the token read last.
    fn line(&self) -> usize {
        self.line_at(self.pos.saturating_sub(1))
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

    /// Reads a word. The name of a `define` and an expression in parentheses become their value.
    fn next_word(&mut self, ctx: &str) -> Result<String, ConfigError> {
        let start = self.pos;
        let tok = self.next()?;
        let Some(word) = tok.kind.as_word() else {
            return Err(ConfigError::BirdConfParse(format!(
                "expected {ctx} at line {}, found {:?}",
                tok.line, tok.kind
            )));
        };
        let word = word.to_string();
        if let Some(value) = self.defines.borrow().get(&word) {
            return Ok(unquoted(value).to_string());
        }
        if word.starts_with('(') {
            if let Some(value) = self.expression(start) {
                return Ok(value.to_string());
            }
            self.pos = start + 1;
        }
        Ok(word)
    }

    /// Computes the expression in parentheses that begins with the given token.
    fn expression(&mut self, start: usize) -> Option<u32> {
        let from = self.tokens[start].start;
        self.pos = start;
        let mut depth = 0i32;
        while let Some(TokKind::Word(word)) = self.peek().map(|t| &t.kind) {
            depth += word.matches('(').count() as i32 - word.matches(')').count() as i32;
            self.pos += 1;
            if depth <= 0 {
                break;
            }
        }
        let text = &self.src[from..self.tokens[self.pos - 1].end];
        let defines = self.defines.borrow();
        expr::evaluate(text, &|name| defines.get(name).cloned())
    }

    fn next_str_or_word(&mut self, ctx: &str) -> Result<String, ConfigError> {
        if let Some(TokKind::Str(text)) = self.peek().map(|t| &t.kind) {
            let text = text.clone();
            self.pos += 1;
            return Ok(text);
        }
        self.next_word(ctx)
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

    /// Consumes tokens up to `;` (respecting nested braces) and returns the source before `;`
    /// without its comments, which would swallow whatever is written after it.
    fn read_raw_until_semi(&mut self) -> Result<String, ConfigError> {
        let mut out = String::new();
        let mut end = None;
        let mut depth = 0usize;
        while let Some(tok) = self.peek() {
            match tok.kind {
                TokKind::Semi if depth == 0 => {
                    self.pos += 1;
                    return Ok(out);
                }
                TokKind::RBrace if depth == 0 => break,
                TokKind::RBrace => depth -= 1,
                TokKind::LBrace => depth += 1,
                _ => {}
            }
            // Only spaces and comments can be between two tokens.
            let gap = end.map_or("", |end| &self.src[end..tok.start]);
            if gap.trim().is_empty() {
                out.push_str(gap);
            } else {
                out.push(if gap.contains('\n') { '\n' } else { ' ' });
            }
            out.push_str(&self.src[tok.start..tok.end]);
            end = Some(tok.end);
            self.pos += 1;
        }
        Err(ConfigError::BirdConfParse("missing ';'".into()))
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

/// Reads a BIRD2 configuration. The result is not validated.
pub(crate) fn read(path: &Path) -> Result<(IrisConfig, Vec<Note>), ConfigError> {
    let content = std::fs::read_to_string(path)?;
    let mut state = ParserState::new();
    state.file = path.display().to_string();
    let mut visited = HashSet::new();
    visited.insert(std::fs::canonicalize(path)?);
    parse_unit(&content, path.parent(), 0, &mut visited, &mut state)?;

    bfd::finish(&mut state);
    monitoring::finish(&mut state);

    // Filters can only name a table that some block fills.
    let mut filled = HashSet::new();
    for protocol in &state.protocols {
        if let ProtocolConfig::Rpki(rpki) = protocol {
            filled.extend(rpki.roa_tables.iter().cloned());
        }
    }
    let mut empty = std::mem::take(&mut state.roa_tables);
    empty.retain(|table| !filled.contains(table));
    if !empty.is_empty() {
        let name = state.next_anon_name("rpki");
        let mut rpki = rpki_defaults(name);
        rpki.roa_tables = empty;
        state.protocols.push(ProtocolConfig::Rpki(rpki));
    }

    let router_id = state.router_id.ok_or_else(|| {
        ConfigError::Validation(format!(
            "{}: Iris needs a fixed router ID; add 'router id <ipv4>;' and convert again",
            path.display()
        ))
    })?;

    let cfg = IrisConfig {
        router_id,
        control_socket: state.control_socket,
        mpls: None,
        srv6: None,
        tables: state.tables,
        functions: state.functions,
        filters: state.filters,
        protocols: state.protocols,
    };
    Ok((cfg, state.notes))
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
    let cur = &mut Cursor::new(content, state)?;
    while !cur.eof() {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let start = cur.pos;
        let result = (|| {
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
                        return Err(ConfigError::BirdConfParse(
                            "'router id from' is not supported".into(),
                        ));
                    } else {
                        let raw = cur.next_str_or_word("router id IPv4")?;
                        let rid = Ipv4Addr::from_str(&raw).map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid router id '{raw}': {e}"))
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
                        return Err(ConfigError::BirdConfParse(
                            "unknown 'control' option".into(),
                        ));
                    }
                }
                "define" => {
                    // Not `next_word`, which looks up names.
                    let name = match &cur.next()?.kind {
                        TokKind::Word(name) => name.clone(),
                        _ => return Err(unsupported("'define' of", "something without a name")),
                    };
                    if state.defines.borrow().contains_key(&name) {
                        return Err(ConfigError::BirdConfParse(format!(
                            "duplicate define '{name}'"
                        )));
                    }
                    cur.expect(&TokKind::Eq)?;
                    let text = cur.read_raw_until_semi()?;
                    let text = state.expand_defines_in_script(text.trim());
                    let value = match expr::evaluate(&text, &|_| None) {
                        Some(number) => number.to_string(),
                        None if expr::needs_parentheses(&text) => format!("({text})"),
                        None => text,
                    };
                    state.defines.borrow_mut().insert(name, value);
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
                        let outer = std::mem::replace(&mut state.file, path.display().to_string());
                        let result =
                            parse_unit(&included, path.parent(), depth + 1, visited, state);
                        state.file = outer;
                        visited.remove(&canon);
                        result?;
                    }
                }
                "ipv4" | "ipv6" => {
                    let fam = if kw == "ipv4" {
                        AddrFamily::Ipv4
                    } else {
                        AddrFamily::Ipv6
                    };
                    // All IPv6 tables of Iris can hold source-specific routes.
                    cur.eat_word("sadr");
                    if cur.eat_word("table") {
                        let name = cur.next_word("table name")?;
                        cur.expect(&TokKind::Semi)?;
                        state.ensure_table(name, fam);
                    } else {
                        return Err(ConfigError::BirdConfParse(format!(
                            "'{kw}' at the top level can only define a table"
                        )));
                    }
                }
                "function" => {
                    // Capture full `function <name>(...) [-> <ret>] { <body> }` verbatim for DSL compiler
                    let sig_start = cur
                        .peek()
                        .ok_or_else(|| {
                            ConfigError::BirdConfParse("unexpected EOF after 'function'".into())
                        })?
                        .start;
                    let fn_name = match cur.peek().map(|t| &t.kind) {
                        Some(TokKind::Word(w)) => w.split('(').next().unwrap_or(w).to_string(),
                        _ => String::new(),
                    };
                    if !fn_name.is_empty() && !state.function_names.insert(fn_name.clone()) {
                        return Err(ConfigError::BirdConfParse(format!(
                            "duplicate function '{fn_name}'"
                        )));
                    }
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
                    if state.filters.contains_key(&name) {
                        return Err(ConfigError::BirdConfParse(format!(
                            "duplicate filter '{name}'"
                        )));
                    }
                    let body = cur.read_raw_block()?;
                    cur.eat_if(&TokKind::Semi);
                    let expanded = state.expand_defines_in_script(&body);
                    state
                        .filters
                        .insert(name, FilterConfig { script: expanded });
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
                    parse_protocol(cur, state)?;
                }
                "roa4" | "roa6" => {
                    if !cur.eat_word("table") {
                        return Err(unsupported("top-level directive", &kw));
                    }
                    let name = cur.next_word("ROA table name")?;
                    state.roa_tables.push(name);
                    cur.skip_statement()?;
                }
                "log" | "debug" | "timeformat" | "watchdog" => {
                    state.info(cur.line(), format!("'{kw}' was left out"));
                    cur.skip_statement()?;
                }
                other => {
                    return Err(ConfigError::BirdConfParse(format!(
                        "unsupported top-level directive '{other}'"
                    )));
                }
            }
            Ok(())
        })();
        state.skip_failed(cur, start, result)?;
    }
    Ok(())
}

#[derive(Default)]
struct ParsedChannel {
    /// Explicit `table <name>;` inside this channel block (`None` preserves inherited template table — CFG-10).
    table: Option<String>,
    /// Default table name for this channel's address family (`master4` / `master6`).
    default_table: String,
    preference: Option<u16>,
    source_address: Option<IpAddr>,
    import_filter: Option<Option<String>>,
    export_filter: Option<Option<String>>,
    next_hop_self: Option<NextHopScope>,
    next_hop_keep: Option<NextHopScope>,
    igp_table: Option<String>,
    add_path_rx: Option<bool>,
    add_path_tx: Option<bool>,
    extended_next_hop: Option<bool>,
    aigp: Option<AigpMode>,
    keep_filtered: Option<bool>,
    /// `Some(None)` is `import limit off`, which overrides a template's limit.
    import_limit: Option<Option<ChannelLimit>>,
    receive_limit: Option<Option<ChannelLimit>>,
    export_limit: Option<Option<ChannelLimit>>,
    rpki_reload: Option<bool>,
}

impl ParsedChannel {
    /// For protocols other than BGP and static.
    fn note_unused(&self, state: &mut ParserState, line: usize) {
        let limits = [self.import_limit, self.receive_limit, self.export_limit];
        if self.keep_filtered == Some(true) || limits.iter().any(|l| matches!(l, Some(Some(_)))) {
            state.lossy(
                line,
                "limits and 'import keep filtered' only work for bgp and static in Iris",
            );
        }
    }
}

fn parse_filter_clause(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    label: &str,
) -> Result<Option<String>, ConfigError> {
    if cur.eat_word("all") {
        cur.expect(&TokKind::Semi)?;
        return Ok(Some(state.ensure_accept_all_filter()));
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

fn parse_next_hop_scope(cur: &mut Cursor<'_>) -> NextHopScope {
    if cur.eat_word("ebgp") {
        NextHopScope::FromEbgp
    } else if cur.eat_word("ibgp") {
        NextHopScope::FromIbgp
    } else if parse_on_off_opt(cur, true) {
        NextHopScope::Always
    } else {
        NextHopScope::Never
    }
}

/// What follows `import limit`, `receive limit` or `export limit`; `None` for `off`.
fn parse_limit(cur: &mut Cursor<'_>) -> Result<Option<ChannelLimit>, ConfigError> {
    if cur.eat_word("off") {
        cur.expect(&TokKind::Semi)?;
        return Ok(None);
    }
    let raw_max = cur.next_word("limit")?;
    let max_routes = raw_max
        .parse()
        .map_err(|e| ConfigError::BirdConfParse(format!("invalid limit: {e}")))?;
    let action = if cur.eat_word("action") {
        cur.next_word("limit action")?
    } else {
        "disable".to_string()
    };
    cur.expect(&TokKind::Semi)?;
    let action = match action.as_str() {
        "warn" => LimitAction::Warn,
        "block" => LimitAction::Block,
        "restart" => LimitAction::Restart,
        "disable" => LimitAction::Disable,
        other => {
            return Err(ConfigError::BirdConfParse(format!(
                "unsupported limit action '{other}'"
            )));
        }
    };
    Ok(Some(ChannelLimit { max_routes, action }))
}

fn parse_channel_block(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    proto_name: &str,
    family: AddrFamily,
) -> Result<ParsedChannel, ConfigError> {
    let mut ch = ParsedChannel {
        table: None,
        default_table: match family {
            AddrFamily::Ipv4 => "master4".to_string(),
            AddrFamily::Ipv6 => "master6".to_string(),
        },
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
        let start = cur.pos;
        let result = (|| {
            let kw = cur.next_word("channel option")?;
            match kw.as_str() {
                "table" => {
                    ch.table = Some(cur.next_word("table name")?);
                    cur.expect(&TokKind::Semi)?;
                }
                "preference" => {
                    let v = cur.next_word("channel preference")?;
                    ch.preference = Some(v.parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid channel preference: {e}"))
                    })?);
                    cur.expect(&TokKind::Semi)?;
                }
                "source" => {
                    if cur.eat_word("address") {
                        let ip_raw = cur.next_word("channel source address")?;
                        let ip_str = ip_raw;
                        ch.source_address = Some(IpAddr::from_str(&ip_str).map_err(|e| {
                            ConfigError::BirdConfParse(format!(
                                "invalid channel source address '{ip_str}': {e}"
                            ))
                        })?);
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'source address <ip>;' in channel block".into(),
                        ));
                    }
                }
                "keep" => {
                    if cur.eat_word("filtered") {
                        ch.keep_filtered = Some(parse_on_off_opt(cur, true));
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'keep filtered [on|off];' in channel block".into(),
                        ));
                    }
                }
                "import" => {
                    if cur.eat_word("keep") && cur.eat_word("filtered") {
                        ch.keep_filtered = Some(parse_on_off_opt(cur, true));
                        cur.expect(&TokKind::Semi)?;
                    } else if cur.eat_word("limit") {
                        ch.import_limit = Some(parse_limit(cur)?);
                    } else {
                        ch.import_filter = Some(parse_filter_clause(
                            cur,
                            state,
                            &format!("{proto_name}_in"),
                        )?);
                    }
                }
                "receive" => {
                    if !cur.eat_word("limit") {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'receive limit' in channel block".into(),
                        ));
                    }
                    ch.receive_limit = Some(parse_limit(cur)?);
                }
                "export" if cur.eat_word("limit") => {
                    ch.export_limit = Some(parse_limit(cur)?);
                }
                "export" => {
                    ch.export_filter = Some(parse_filter_clause(
                        cur,
                        state,
                        &format!("{proto_name}_out"),
                    )?);
                }
                "next" => {
                    if cur.eat_word("hop") {
                        if cur.eat_word("self") {
                            ch.next_hop_self = Some(parse_next_hop_scope(cur));
                            cur.expect(&TokKind::Semi)?;
                        } else if cur.eat_word("keep") {
                            ch.next_hop_keep = Some(parse_next_hop_scope(cur));
                            cur.expect(&TokKind::Semi)?;
                        } else {
                            return Err(ConfigError::BirdConfParse(
                                "unsupported 'next hop' option in channel block".into(),
                            ));
                        }
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'next hop ...' in channel block".into(),
                        ));
                    }
                }
                "rpki" if cur.eat_word("reload") => {
                    ch.rpki_reload = Some(parse_on_off_opt(cur, true));
                    cur.expect(&TokKind::Semi)?;
                }
                "igp" => {
                    if cur.eat_word("table") {
                        ch.igp_table = Some(cur.next_word("igp table name")?);
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'igp table <name>;' in channel block".into(),
                        ));
                    }
                }
                "aigp" => {
                    ch.aigp = Some(if cur.eat_word("originate") {
                        AigpMode::Originate
                    } else if parse_on_off_opt(cur, true) {
                        AigpMode::On
                    } else {
                        AigpMode::Off
                    });
                    cur.expect(&TokKind::Semi)?;
                }
                "extended" => {
                    if cur.eat_word("next") && cur.eat_word("hop") {
                        ch.extended_next_hop = Some(parse_on_off_opt(cur, true));
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'extended next hop' in channel block".into(),
                        ));
                    }
                }
                "add" if cur.eat_word("paths") => {
                    if cur.eat_word("rx") {
                        ch.add_path_rx = Some(true);
                        ch.add_path_tx = Some(false);
                    } else if cur.eat_word("tx") {
                        ch.add_path_rx = Some(false);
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
                other => {
                    return Err(ConfigError::BirdConfParse(format!(
                        "unsupported channel option '{other}' in protocol '{proto_name}'"
                    )));
                }
            }
            Ok(())
        })();
        state.skip_failed(cur, start, result)?;
    }
    cur.eat_if(&TokKind::Semi);
    Ok(ch)
}

fn parse_protocol(cur: &mut Cursor<'_>, state: &mut ParserState) -> Result<(), ConfigError> {
    let line = cur.line();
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
        // Either body may end in a comment.
        let merged = format!("{{\n{tpl_body}\n{own_body}\n}}");
        let mut merged_cur = Cursor::new(&merged, state)?;
        merged_cur.fixed_line = Some(line);
        dispatch_protocol(&ptype, name, &mut merged_cur, state)?;
    } else {
        dispatch_protocol(&ptype, name, cur, state)?;
    }
    Ok(())
}

fn dispatch_protocol(
    ptype: &str,
    name: String,
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
) -> Result<(), ConfigError> {
    let vrf = cur.take_vrf();
    let known = state.protocols.len();
    let result = parse_protocol_body(ptype, name.clone(), cur, state);
    if let Some((vrf, line)) = vrf {
        let mut is_used = false;
        for protocol in &mut state.protocols[known..] {
            if let Some(slot) = protocol.vrf_mut() {
                *slot = vrf.clone();
                is_used = true;
            }
        }
        if !is_used && result.is_ok() {
            state.lossy(line, format!("'vrf' of {ptype} '{name}' was left out"));
        }
    }
    result
}

fn parse_protocol_body(
    ptype: &str,
    name: String,
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
) -> Result<(), ConfigError> {
    match ptype {
        "device" => {
            state.info(
                cur.line(),
                "'protocol device' is built in; Iris always watches interfaces",
            );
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
        "babel" => babel::parse(cur, state, name),
        "radv" => radv::parse(cur, state, name),
        "mrt" => monitoring::mrt(cur, state, name),
        "bmp" => monitoring::bmp(cur, state, name),
        "aggregator" => Err(ConfigError::BirdConfParse(format!(
            "aggregator '{name}' was left out: BIRD's merges routes to the same prefix by their \
             attributes, which Iris cannot do; the `aggregate` block of Iris announces one \
             network instead of many"
        ))),
        other => Err(ConfigError::BirdConfParse(format!(
            "unsupported protocol type '{other}'"
        ))),
    }
}

fn no_channel(kind: &str, name: &str) -> ConfigError {
    ConfigError::BirdConfParse(format!(
        "{kind} '{name}' was left out: it has no ipv4 or ipv6 channel"
    ))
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
        vrf: Vrf::Any,
        preference: 200,
        keep_filtered: false,
        import_limit: None,
        import_filter: None,
        routes: Vec::new(),
    };
    let mut has_channel = false;
    // One with ROAs instead of routes
    let mut rpki = rpki_defaults(name.clone());
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let start = cur.pos;
        let result = (|| {
            let kw = cur.next_word("static option")?;
            match kw.as_str() {
                "roa4" | "roa6" => roa_channel(cur, state, &mut rpki.roa_tables)?,
                "disabled" => {
                    cfg.disabled = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                }
                "preference" => {
                    let v = cur.next_word("preference")?;
                    cfg.preference = v.parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid preference: {e}"))
                    })?;
                    cur.expect(&TokKind::Semi)?;
                }
                "ipv4" | "ipv6" => {
                    let fam = if kw == "ipv4" {
                        AddrFamily::Ipv4
                    } else {
                        AddrFamily::Ipv6
                    };
                    let ch = parse_channel_block(cur, state, &name, fam)?;
                    has_channel = true;
                    if let Some(t) = ch.table {
                        cfg.table = t;
                    } else if cfg.table == "master4" && fam == AddrFamily::Ipv6 {
                        cfg.table = ch.default_table;
                    }
                    if let Some(pref) = ch.preference {
                        cfg.preference = pref;
                    }
                    if let Some(kf) = ch.keep_filtered {
                        cfg.keep_filtered = kf;
                    }
                    if let Some(limit) = ch.import_limit {
                        cfg.import_limit = limit;
                    }
                    if let Some(f) = ch.import_filter {
                        cfg.import_filter = f;
                    }
                }
                "route" => {
                    let raw_pfx = cur.next_word("route prefix")?;
                    let prefix = raw_pfx.to_string();
                    let target = cur.next_word("route target")?;
                    if target == "max" {
                        let max_len = value(cur, "ROA max length")?;
                        if !cur.eat_word("as") {
                            return Err(ConfigError::BirdConfParse("expected 'as <asn>'".into()));
                        }
                        let asn = value(cur, "ROA ASN")?;
                        cur.expect(&TokKind::Semi)?;
                        let roa = StaticRoaEntryConfig {
                            prefix,
                            max_len,
                            asn,
                        };
                        roa.to_record()?;
                        rpki.static_roas.push(roa);
                        return Ok(());
                    }
                    let mut route = StaticRouteConfig {
                        prefix,
                        nexthops: Vec::new(),
                        dest: None,
                        preference: None,
                    };
                    match target.as_str() {
                        "via" => {
                            // CFG-4 & CFG-16: Support ECMP `via A via B`, `ip%iface`, `dev "eth0"`, `onlink`, `weight N`
                            loop {
                                let mut nh = StaticNexthopConfig {
                                    nexthop: None,
                                    interface: None,
                                    weight: 1,
                                    onlink: false,
                                    labels: Vec::new(),
                                    segments: Vec::new(),
                                };
                                let first = cur.next()?.clone();
                                match first.kind {
                                    TokKind::Str(iface) => {
                                        nh.interface = Some(iface);
                                    }
                                    TokKind::Word(w) => {
                                        let resolved = w;
                                        if let Some((ip_part, iface_part)) =
                                            resolved.split_once('%')
                                        {
                                            nh.nexthop =
                                                Some(IpAddr::from_str(ip_part).map_err(|e| {
                                                    ConfigError::BirdConfParse(format!(
                                                        "invalid nexthop '{resolved}': {e}"
                                                    ))
                                                })?);
                                            nh.interface = Some(iface_part.to_string());
                                        } else if let Ok(ip) = IpAddr::from_str(&resolved) {
                                            nh.nexthop = Some(ip);
                                            if cur.eat_word("%") {
                                                nh.interface =
                                                    Some(cur.next_str_or_word("interface")?);
                                            }
                                            if let Some(TokKind::Str(iface)) =
                                                cur.peek().map(|t| &t.kind).cloned()
                                            {
                                                cur.next()?;
                                                nh.interface = Some(iface);
                                            }
                                        } else {
                                            nh.interface = Some(resolved.to_string());
                                        }
                                    }
                                    other => {
                                        return Err(ConfigError::BirdConfParse(format!(
                                            "expected gateway or interface after 'via', found {other:?}"
                                        )));
                                    }
                                }
                                loop {
                                    if cur.eat_word("dev") {
                                        nh.interface = Some(cur.next_str_or_word("route dev")?);
                                    } else if cur.eat_word("mpls") {
                                        loop {
                                            let label = cur.next_word("MPLS label")?;
                                            for l in label.split('/').filter(|l| !l.is_empty()) {
                                                nh.labels.push(l.parse().map_err(|_| {
                                                    ConfigError::BirdConfParse(format!(
                                                        "invalid MPLS label '{l}'"
                                                    ))
                                                })?);
                                            }
                                            if !label.ends_with('/') && !cur.eat_word("/") {
                                                break;
                                            }
                                        }
                                    } else if cur.eat_word("onlink") {
                                        nh.onlink = true;
                                    } else if cur.eat_word("weight") {
                                        let wv = cur.next_word("nexthop weight")?;
                                        nh.weight = wv.parse().map_err(|e| {
                                            ConfigError::BirdConfParse(format!(
                                                "invalid nexthop weight: {e}"
                                            ))
                                        })?;
                                    } else {
                                        break;
                                    }
                                }
                                route.nexthops.push(nh);
                                if !cur.eat_word("via") {
                                    break;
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
                    if cur.peek().is_some_and(|t| t.kind == TokKind::LBrace) {
                        return Err(ConfigError::BirdConfParse(
                            "this route was left out: Iris has no attribute blocks on static routes; set attributes in an import filter"
                                .into(),
                        ));
                    }
                    cur.expect(&TokKind::Semi)?;
                    route.to_prefix_and_dest()?;
                    cfg.routes.push(route);
                }
                "debug" => {
                    state.info(cur.line(), "'debug' was left out");
                    cur.skip_statement()?;
                }
                "description" => {
                    let text = cur.next_str_or_word("description")?;
                    cur.expect(&TokKind::Semi)?;
                    state.info(cur.line(), format!("description \"{text}\" was left out"));
                }
                other => {
                    return Err(ConfigError::BirdConfParse(format!(
                        "unsupported static option '{other}'"
                    )));
                }
            }
            Ok(())
        })();
        state.skip_failed(cur, start, result)?;
    }
    cur.eat_if(&TokKind::Semi);
    if !rpki.roa_tables.is_empty() {
        rpki.disabled = cfg.disabled;
        state.protocols.push(ProtocolConfig::Rpki(rpki));
        return Ok(());
    }
    if !has_channel {
        return Err(no_channel("static", &cfg.name));
    }
    state.protocols.push(ProtocolConfig::Static(cfg));
    Ok(())
}

fn parse_direct_proto(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut disabled = false;
    let mut preference = 240u16;
    let mut interfaces = Vec::new();
    // DEV-3: BIRD2 does not exclude `lo` by default; `iris-direct` filters 127/8 & ::1.
    let mut exclude = Vec::new();
    // CFG-3: Support both `ipv4;` and `ipv6;` channels inside a single `protocol direct`.
    let mut channels: Vec<(AddrFamily, ParsedChannel)> = Vec::new();
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let start = cur.pos;
        let result = (|| {
            let kw = cur.next_word("direct option")?;
            match kw.as_str() {
                "disabled" => {
                    disabled = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                }
                "preference" => {
                    let v = cur.next_word("preference")?;
                    preference = v.parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid preference: {e}"))
                    })?;
                    cur.expect(&TokKind::Semi)?;
                }
                "ipv4" | "ipv6" => {
                    let fam = if kw == "ipv4" {
                        AddrFamily::Ipv4
                    } else {
                        AddrFamily::Ipv6
                    };
                    let ch = parse_channel_block(cur, state, &name, fam)?;
                    ch.note_unused(state, cur.line());
                    if let Some(existing) = channels.iter_mut().find(|(f, _)| *f == fam) {
                        if ch.table.is_some() {
                            existing.1.table = ch.table;
                        }
                        if ch.preference.is_some() {
                            existing.1.preference = ch.preference;
                        }
                        if ch.import_filter.is_some() {
                            existing.1.import_filter = ch.import_filter;
                        }
                    } else {
                        channels.push((fam, ch));
                    }
                }
                "interface" => loop {
                    let neg = cur.eat_word("-");
                    let pat = cur.next_str_or_word("interface pattern")?;
                    if neg || pat.starts_with('-') {
                        exclude.push(pat.trim_start_matches('-').to_string());
                    } else {
                        interfaces.push(pat);
                    }
                    if !cur.eat_if(&TokKind::Comma) {
                        break;
                    }
                },
                "debug" => {
                    state.info(cur.line(), "'debug' was left out");
                    cur.skip_statement()?;
                }
                "description" => {
                    let text = cur.next_str_or_word("description")?;
                    cur.expect(&TokKind::Semi)?;
                    state.info(cur.line(), format!("description \"{text}\" was left out"));
                }
                other => {
                    return Err(ConfigError::BirdConfParse(format!(
                        "unsupported direct option '{other}'"
                    )));
                }
            }
            Ok(())
        })();
        state.skip_failed(cur, start, result)?;
    }
    cur.eat_if(&TokKind::Semi);
    if channels.is_empty() {
        return Err(no_channel("direct", &name));
    }
    let multi = channels.len() > 1;
    for (idx, (fam, ch)) in channels.into_iter().enumerate() {
        let proto_name = if multi && idx > 0 {
            let suffix = match fam {
                AddrFamily::Ipv4 => "v4",
                AddrFamily::Ipv6 => "v6",
            };
            format!("{name}_{suffix}")
        } else {
            name.clone()
        };
        state
            .protocols
            .push(ProtocolConfig::Direct(DirectProtoConfig {
                name: proto_name,
                table: ch.table.unwrap_or(ch.default_table),
                disabled,
                vrf: Vrf::Any,
                preference: ch.preference.unwrap_or(preference),
                scan_interval_secs: 10,
                interfaces: interfaces.clone(),
                exclude: exclude.clone(),
                import_filter: ch.import_filter.flatten(),
            }));
    }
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
        vrf: Vrf::Any,
        kernel_table: RT_TABLE_MAIN,
        preference: 10,
        metric: KRT_DEFAULT_METRIC,
        scan_time_secs: 60,
        learn: false,
        persist: false,
        ecmp_limit: None,
        preferred_source: None,
        import_filter: None,
        export_filter: None,
    };
    let mut has_channel = false;
    let mut explicit_table = false;
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let start = cur.pos;
        let result = (|| {
            let kw = cur.next_word("kernel option")?;
            match kw.as_str() {
                "disabled" => {
                    cfg.disabled = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                }
                "preference" => {
                    let v = cur.next_word("preference")?;
                    cfg.preference = v.parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid preference: {e}"))
                    })?;
                    cur.expect(&TokKind::Semi)?;
                }
                "metric" => {
                    let v = cur.next_word("kernel metric")?;
                    cfg.metric = v.parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid kernel metric: {e}"))
                    })?;
                    cur.expect(&TokKind::Semi)?;
                }
                "scan" => {
                    if cur.eat_word("time") {
                        let v = cur.next_word("scan time")?;
                        cfg.scan_time_secs = v.parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid scan time: {e}"))
                        })?;
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'scan time <secs>;' in kernel protocol".into(),
                        ));
                    }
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
                        cfg.kernel_table = v.parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid kernel table: {e}"))
                        })?;
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'kernel table <id>;' in kernel protocol".into(),
                        ));
                    }
                }
                "merge" => {
                    if cur.eat_word("paths") {
                        let enabled = parse_on_off_opt(cur, true);
                        let mut limit = 16usize;
                        if cur.eat_word("limit") {
                            let v = cur.next_word("ecmp limit")?;
                            limit = v.parse().map_err(|e| {
                                ConfigError::BirdConfParse(format!(
                                    "invalid merge paths limit: {e}"
                                ))
                            })?;
                        }
                        cfg.ecmp_limit = if enabled { Some(limit) } else { None };
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'merge paths [on|off] [limit N];' in kernel protocol".into(),
                        ));
                    }
                }
                "ipv4" | "ipv6" => {
                    let fam = if kw == "ipv4" {
                        AddrFamily::Ipv4
                    } else {
                        AddrFamily::Ipv6
                    };
                    let ch = parse_channel_block(cur, state, &name, fam)?;
                    ch.note_unused(state, cur.line());
                    has_channel = true;
                    if let Some(t) = ch.table {
                        cfg.table = t;
                        explicit_table = true;
                    } else if !explicit_table {
                        cfg.table = ch.default_table;
                    }
                    if let Some(pref) = ch.preference {
                        cfg.preference = pref;
                    }
                    if let Some(f) = ch.import_filter {
                        cfg.import_filter = f;
                    }
                    if let Some(f) = ch.export_filter {
                        cfg.export_filter = f;
                    }
                }
                "debug" => {
                    state.info(cur.line(), "'debug' was left out");
                    cur.skip_statement()?;
                }
                "description" => {
                    let text = cur.next_str_or_word("description")?;
                    cur.expect(&TokKind::Semi)?;
                    state.info(cur.line(), format!("description \"{text}\" was left out"));
                }
                other => {
                    return Err(ConfigError::BirdConfParse(format!(
                        "unsupported kernel option '{other}'"
                    )));
                }
            }
            Ok(())
        })();
        state.skip_failed(cur, start, result)?;
    }
    cur.eat_if(&TokKind::Semi);
    if !has_channel {
        return Err(no_channel("kernel", &cfg.name));
    }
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
        // Unlike every other protocol, a BIRD pipe exports everything by default.
        export_filter: Some(state.ensure_accept_all_filter()),
    };
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let start = cur.pos;
        let result = (|| {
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
                "mode" => {
                    let m = cur.next_word("pipe mode")?;
                    cfg.transparent = match m.as_str() {
                        "transparent" => true,
                        "opaque" => false,
                        other => {
                            return Err(ConfigError::BirdConfParse(format!(
                                "invalid pipe mode '{other}' (expected transparent or opaque)"
                            )));
                        }
                    };
                    cur.expect(&TokKind::Semi)?;
                }
                "peer" => {
                    if cur.eat_word("table") {
                        cfg.peer_table = cur.next_word("peer table name")?;
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'peer table <name>;' in pipe protocol".into(),
                        ));
                    }
                }
                "import" => {
                    cfg.import_filter = parse_filter_clause(cur, state, &format!("{name}_in"))?;
                }
                "export" => {
                    cfg.export_filter = parse_filter_clause(cur, state, &format!("{name}_out"))?;
                }
                "debug" => {
                    state.info(cur.line(), "'debug' was left out");
                    cur.skip_statement()?;
                }
                "description" => {
                    let text = cur.next_str_or_word("description")?;
                    cur.expect(&TokKind::Semi)?;
                    state.info(cur.line(), format!("description \"{text}\" was left out"));
                }
                other => {
                    return Err(ConfigError::BirdConfParse(format!(
                        "unsupported pipe option '{other}'"
                    )));
                }
            }
            Ok(())
        })();
        state.skip_failed(cur, start, result)?;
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
    let mut peer_interface: Option<String> = None;
    let mut peer_port: u16 = 179;
    let mut listen_addr: Option<SocketAddr> = None;
    let mut passive = false;
    let mut local_addr: Option<IpAddr> = None;
    let mut hold_time: u16 = 240;
    let mut preference: u16 = 100;
    let mut next_hop_self = NextHopScope::Never;
    let mut next_hop_keep = NextHopScope::Never;
    let mut rs_client = false;
    let mut enforce_first_as = false;
    let mut igp_table: Option<String> = None;
    let mut rr_client = false;
    let mut rr_cluster_id: Option<Ipv4Addr> = None;
    let mut graceful_restart = GracefulRestart::Aware;
    let mut gr_time: u16 = 120;
    let mut bfd = false;
    let mut rpki_reload: Option<bool> = None;
    let mut channel_rpki_reload: [Option<bool>; 2] = [None; 2];
    let mut keep_filtered = false;
    let mut add_path_rx = false;
    let mut add_path_tx = false;
    let mut multihop: Option<u8> = None;
    let mut direct = false;
    let mut ttl_security = false;
    let mut extended_next_hop = false;
    let mut extended_messages = false;
    let mut confederation: Option<u32> = None;
    let mut confederation_member = false;
    let mut aigp: Option<AigpMode> = None;
    let mut prefer_older = false;
    let mut password: Option<String> = None;
    let mut ao = false;
    // With their preference
    let mut ao_keys: Vec<(i8, TcpAoKey)> = Vec::new();
    let mut long_lived_gr = GracefulRestart::Aware;
    let mut long_lived_gr_time: u32 = LONG_LIVED_STALE_TIME;
    let mut local_role: Option<BgpRole> = None;
    let mut allow_local_as: u8 = 0;
    let mut allow_as_sets = false;
    let mut send_hold_time = None;
    let mut graceful_shutdown = false;
    let mut peer_range: Option<String> = None;
    let mut primary_family: Option<AddrFamily> = None;
    let mut kind = None;
    let mut secondary_table: Option<String> = None;
    let mut secondary_local_addr: Option<IpAddr> = None;
    let mut secondary_igp_table: Option<String> = None;
    let mut secondary_preference: Option<u16> = None;
    let mut secondary_next_hop_self: Option<NextHopScope> = None;
    let mut secondary_next_hop_keep: Option<NextHopScope> = None;
    let mut labeled = [None, None];
    let mut secondary_add_path_rx: Option<bool> = None;
    let mut secondary_add_path_tx: Option<bool> = None;
    let mut secondary_keep_filtered: Option<bool> = None;
    let mut secondary_import_limit: Option<ChannelLimit> = None;
    let mut secondary_receive_limit: Option<ChannelLimit> = None;
    let mut secondary_export_limit: Option<ChannelLimit> = None;
    let mut secondary_import_filter: Option<String> = None;
    let mut secondary_export_filter: Option<String> = None;
    let mut import_limit: Option<ChannelLimit> = None;
    let mut receive_limit: Option<ChannelLimit> = None;
    let mut export_limit: Option<ChannelLimit> = None;
    let mut import_filter: Option<String> = None;
    let mut export_filter: Option<String> = None;

    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let start = cur.pos;
        let result = (|| {
            let kw = cur.next_word("bgp option")?;
            match kw.as_str() {
                "disabled" => {
                    disabled = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                }
                "preference" => {
                    let v = cur.next_word("preference")?;
                    preference = v.parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid preference: {e}"))
                    })?;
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
                            let ip_str = ip_raw;
                            local_addr = Some(IpAddr::from_str(&ip_str).map_err(|e| {
                                ConfigError::BirdConfParse(format!(
                                    "invalid local ip '{ip_str}': {e}"
                                ))
                            })?);
                            if !cur.eat_word("as") {
                                return Err(ConfigError::BirdConfParse(
                                    "expected 'as' in BGP local clause".into(),
                                ));
                            }
                        }
                        let asn_raw = cur.next_word("local ASN")?;
                        local_as = Some(asn_raw.parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!(
                                "invalid local ASN '{asn_raw}': {e}"
                            ))
                        })?);
                        cur.expect(&TokKind::Semi)?;
                    }
                }
                "source" => {
                    if cur.eat_word("address") {
                        let ip_raw = cur.next_word("source address")?;
                        let ip_str = ip_raw;
                        local_addr = Some(IpAddr::from_str(&ip_str).map_err(|e| {
                            ConfigError::BirdConfParse(format!(
                                "invalid source address '{ip_str}': {e}"
                            ))
                        })?);
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'source address <ip>;' in bgp protocol".into(),
                        ));
                    }
                }
                "neighbor" => {
                    if cur.eat_word("range") {
                        let rng_raw = cur.next_word("neighbor range CIDR")?;
                        let rng_str = rng_raw.to_string();
                        let net = iris_types::NetAddr::from_str(&rng_str).map_err(|e| {
                            ConfigError::BirdConfParse(format!(
                                "invalid neighbor range '{rng_str}': {e}"
                            ))
                        })?;
                        peer_range = Some(rng_str);
                        peer_addr = Some(match net {
                            iris_types::NetAddr::V4(v4) => IpAddr::V4(v4.network()),
                            iris_types::NetAddr::V6(v6) | NetAddr::V6From(v6, _) => {
                                IpAddr::V6(v6.network())
                            }
                        });
                        passive = true;
                        if cur.eat_word("port") {
                            cur.next_word("neighbor port")?;
                            state.info(
                                cur.line(),
                                "the port of 'neighbor range' was left out: a range is never dialed",
                            );
                        }
                        if cur.eat_word("as") {
                            let asn_raw = cur.next_word("neighbor ASN")?;
                            peer_as = Some(asn_raw.parse().map_err(|e| {
                                ConfigError::BirdConfParse(format!(
                                    "invalid peer ASN '{asn_raw}': {e}"
                                ))
                            })?);
                        } else {
                            peer_as = Some(0);
                        }
                        kind = neighbor_kind(cur);
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        let ip_raw = cur.next_word("neighbor ip")?;
                        let ip_str = ip_raw;
                        let (ip, interface) =
                            crate::native::split_interface(&ip_str).ok_or_else(|| {
                                ConfigError::BirdConfParse(format!(
                                    "invalid neighbor ip '{ip_str}'"
                                ))
                            })?;
                        peer_addr = Some(ip);
                        if interface.is_some() {
                            peer_interface = interface;
                        }
                        if cur.eat_word("port") {
                            let p_raw = cur.next_word("neighbor port")?;
                            peer_port = p_raw.parse().map_err(|e| {
                                ConfigError::BirdConfParse(format!("invalid neighbor port: {e}"))
                            })?;
                        }
                        if cur.eat_word("as") {
                            let asn_raw = cur.next_word("neighbor ASN")?;
                            peer_as = Some(asn_raw.parse().map_err(|e| {
                                ConfigError::BirdConfParse(format!(
                                    "invalid peer ASN '{asn_raw}': {e}"
                                ))
                            })?);
                        }
                        if peer_as.is_none() {
                            kind = neighbor_kind(cur);
                        }
                        cur.expect(&TokKind::Semi)?;
                    }
                }
                "send" if cur.eat_word("hold") && cur.eat_word("time") => {
                    send_hold_time = Some(value(cur, "send hold time")?);
                    cur.expect(&TokKind::Semi)?;
                }
                "hold" => {
                    if cur.eat_word("time") {
                        let v = cur.next_word("hold time")?;
                        hold_time = v.parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid hold time: {e}"))
                        })?;
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'hold time <secs>;' in bgp protocol".into(),
                        ));
                    }
                }
                "interface" => {
                    peer_interface = Some(cur.next_str_or_word("interface name")?);
                    cur.expect(&TokKind::Semi)?;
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
                            ip = IpAddr::from_str(&v).map_err(|e| {
                                ConfigError::BirdConfParse(format!("invalid listen address: {e}"))
                            })?;
                        } else if cur.eat_word("port") {
                            let v = cur.next_word("listen port")?;
                            port = v.parse().map_err(|e| {
                                ConfigError::BirdConfParse(format!("invalid listen port: {e}"))
                            })?;
                        } else {
                            return Err(ConfigError::BirdConfParse(
                                "unsupported 'listen' option in bgp protocol".into(),
                            ));
                        }
                    }
                    listen_addr = Some(SocketAddr::new(ip, port));
                }
                "graceful" => {
                    if cur.eat_word("restart") {
                        if cur.eat_word("time") {
                            let v = cur.next_word("graceful restart time")?;
                            gr_time = v.parse().map_err(|e| {
                                ConfigError::BirdConfParse(format!("invalid gr_time: {e}"))
                            })?;
                        } else if cur.eat_word("aware") {
                            graceful_restart = GracefulRestart::Aware;
                        } else {
                            graceful_restart = if parse_on_off_opt(cur, true) {
                                GracefulRestart::On
                            } else {
                                GracefulRestart::Off
                            };
                        }
                        cur.expect(&TokKind::Semi)?;
                    } else if cur.eat_word("shutdown") {
                        graceful_shutdown = parse_on_off_opt(cur, true);
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "unsupported 'graceful' option in bgp protocol".into(),
                        ));
                    }
                }
                "password" => {
                    password = Some(cur.next_str_or_word("password")?);
                    cur.expect(&TokKind::Semi)?;
                }
                "authentication" => match cur.next_word("authentication type")?.as_str() {
                    // Without a password, `md5` does nothing.
                    "none" | "md5" => {
                        ao = false;
                        cur.expect(&TokKind::Semi)?;
                    }
                    "ao" => {
                        ao = true;
                        cur.expect(&TokKind::Semi)?;
                    }
                    other => return Err(unsupported("bgp authentication", other)),
                },
                "keys" => {
                    cur.expect(&TokKind::LBrace)?;
                    each_stmt(cur, state, |kw, cur, state| {
                        if kw != "key" {
                            return Err(unsupported("bgp key option", kw));
                        }
                        ao_keys.push(parse_tcp_ao_key(cur, state)?);
                        Ok(())
                    })?;
                    cur.expect(&TokKind::Semi)?;
                }
                "confederation" => {
                    if cur.eat_word("member") {
                        confederation_member = parse_on_off_opt(cur, true);
                    } else {
                        confederation = Some(value(cur, "confederation")?);
                    }
                    cur.expect(&TokKind::Semi)?;
                }
                "prefer" => {
                    if !cur.eat_word("older") {
                        return Err(unsupported("bgp option", "prefer"));
                    }
                    prefer_older = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                }
                "long" => {
                    if !cur.eat_word("lived") {
                        return Err(unsupported("bgp option", "long"));
                    }
                    if cur.eat_word("stale") && cur.eat_word("time") {
                        long_lived_gr_time = value(cur, "long lived stale time")?;
                    } else if cur.eat_word("graceful") && cur.eat_word("restart") {
                        long_lived_gr = if cur.eat_word("aware") {
                            GracefulRestart::Aware
                        } else if parse_on_off_opt(cur, true) {
                            GracefulRestart::On
                        } else {
                            GracefulRestart::Off
                        };
                    } else {
                        return Err(unsupported("bgp option", "long lived"));
                    }
                    cur.expect(&TokKind::Semi)?;
                }
                "allow" => {
                    if cur.eat_word("as") && cur.eat_word("sets") {
                        allow_as_sets = parse_on_off_opt(cur, true);
                        cur.expect(&TokKind::Semi)?;
                    } else if cur.eat_word("local") && cur.eat_word("as") {
                        if cur.eat_if(&TokKind::Semi) {
                            allow_local_as = u8::MAX;
                        } else {
                            let v = cur.next_word("allow local as count")?;
                            allow_local_as = v.parse().map_err(|e| {
                                ConfigError::BirdConfParse(format!("invalid allow local as: {e}"))
                            })?;
                            cur.expect(&TokKind::Semi)?;
                        }
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'allow local as [<n>];' in bgp protocol".into(),
                        ));
                    }
                }
                "enforce" => {
                    if cur.eat_word("first") && cur.eat_word("as") {
                        enforce_first_as = parse_on_off_opt(cur, true);
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'enforce first as [on|off];' in bgp protocol".into(),
                        ));
                    }
                }
                "rs" => {
                    if cur.eat_word("client") {
                        rs_client = parse_on_off_opt(cur, true);
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'rs client [on|off];' in bgp protocol".into(),
                        ));
                    }
                }
                "bfd" => {
                    if cur.eat_word("graceful") {
                        state.lossy(cur.line(), "'bfd graceful' became plain 'bfd'");
                    }
                    if cur.eat_if(&TokKind::LBrace) {
                        let options = bfd::BfdOptions::parse(cur, state)?;
                        state.bfd_options.insert(name.clone(), options);
                        bfd = true;
                    } else {
                        bfd = parse_on_off_opt(cur, true);
                        cur.expect(&TokKind::Semi)?;
                    }
                }
                "multihop" => {
                    direct = false;
                    if cur.eat_if(&TokKind::Semi) {
                        multihop = Some(64);
                    } else {
                        let v = cur.next_word("multihop hops")?;
                        let hops: u8 = v.parse().map_err(|e| {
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
                        return Err(ConfigError::BirdConfParse(
                            "expected 'ttl security [on|off];' in bgp protocol".into(),
                        ));
                    }
                }
                "rr" => {
                    if cur.eat_word("client") {
                        rr_client = parse_on_off_opt(cur, true);
                        cur.expect(&TokKind::Semi)?;
                    } else if cur.eat_word("cluster") && cur.eat_word("id") {
                        let v = cur.next_word("rr cluster id")?;
                        rr_cluster_id = Some(Ipv4Addr::from_str(&v).map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid rr cluster id: {e}"))
                        })?);
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "unsupported 'rr' option in bgp protocol".into(),
                        ));
                    }
                }
                "rpki" => {
                    if cur.eat_word("reload") {
                        rpki_reload = Some(parse_on_off_opt(cur, true));
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'rpki reload [on|off];' in bgp protocol".into(),
                        ));
                    }
                }
                "direct" => {
                    direct = true;
                    multihop = None;
                    cur.expect(&TokKind::Semi)?;
                }
                "debug" => {
                    state.info(cur.line(), "'debug' was left out");
                    cur.skip_statement()?;
                }
                "keepalive" => {
                    if cur.eat_word("time") {
                        let v = cur.next_word("keepalive time")?;
                        let _: u16 = v.parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid keepalive time: {e}"))
                        })?;
                        cur.expect(&TokKind::Semi)?;
                        state.lossy(cur.line(), "'keepalive time' was left out: Iris sends every third of the hold time");
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'keepalive time <secs>;' in bgp protocol".into(),
                        ));
                    }
                }
                "enable" => {
                    if cur.eat_word("route") && cur.eat_word("refresh") {
                        let on = parse_on_off_opt(cur, true);
                        cur.expect(&TokKind::Semi)?;
                        if !on {
                            return Err(ConfigError::BirdConfParse(
                                "disabling BGP route refresh ('enable route refresh off;') is not supported".into(),
                            ));
                        }
                    } else if cur.eat_word("as4") {
                        let on = parse_on_off_opt(cur, true);
                        cur.expect(&TokKind::Semi)?;
                        if !on {
                            return Err(ConfigError::BirdConfParse(
                                "disabling 4-byte ASN ('enable as4 off;') is not supported".into(),
                            ));
                        }
                    } else if cur.eat_word("extended") && cur.eat_word("messages") {
                        let on = parse_on_off_opt(cur, true);
                        cur.expect(&TokKind::Semi)?;
                        extended_messages = on;
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "unsupported 'enable' option in bgp protocol".into(),
                        ));
                    }
                }
                "capabilities" => {
                    let on = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                    if !on {
                        return Err(ConfigError::BirdConfParse(
                            "'capabilities off;' is not supported".into(),
                        ));
                    }
                }
                "connect" => {
                    let kind = if cur.eat_word("retry") {
                        Some("retry")
                    } else if cur.eat_word("delay") {
                        Some("delay")
                    } else {
                        None
                    };
                    if let Some(kind) = kind
                        && cur.eat_word("time")
                    {
                        let val = cur.next_word("connect time")?;
                        cur.expect(&TokKind::Semi)?;
                        state.lossy(
                            cur.line(),
                            format!(
                                "'connect {kind} time {val}' was left out: Iris has a fixed backoff"
                            ),
                        );
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'connect retry|delay time <secs>;' in bgp protocol".into(),
                        ));
                    }
                }
                "startup" => {
                    if cur.eat_word("hold") && cur.eat_word("time") {
                        let val = cur.next_word("startup hold time")?;
                        cur.expect(&TokKind::Semi)?;
                        state.lossy(
                            cur.line(),
                            format!("'startup hold time {val}' was left out"),
                        );
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'startup hold time <secs>;' in bgp protocol".into(),
                        ));
                    }
                }
                "interpret" => {
                    if cur.eat_word("communities") {
                        let on = parse_on_off_opt(cur, true);
                        cur.expect(&TokKind::Semi)?;
                        if !on {
                            return Err(ConfigError::BirdConfParse(
                                "'interpret communities off;' is not supported".into(),
                            ));
                        }
                    } else {
                        return Err(ConfigError::BirdConfParse(
                            "expected 'interpret communities [on|off];' in bgp protocol".into(),
                        ));
                    }
                }
                "description" => {
                    let text = cur.next_str_or_word("description")?;
                    cur.expect(&TokKind::Semi)?;
                    state.info(cur.line(), format!("description \"{text}\" was left out"));
                }
                "ipv4" | "ipv6" => {
                    let fam = if kw == "ipv4" {
                        AddrFamily::Ipv4
                    } else {
                        AddrFamily::Ipv6
                    };
                    let with_labels = cur.eat_word("mpls");
                    let ch = parse_channel_block(cur, state, &name, fam)?;
                    let known = &mut labeled
                        [usize::from(primary_family.is_some() && primary_family != Some(fam))];
                    if known.is_some_and(|old| old != with_labels) {
                        state.lossy(
                            cur.line(),
                            format!("bgp '{name}' has {kw} with and without labels; the last one was used"),
                        );
                    }
                    *known = Some(with_labels);
                    if primary_family.is_none() || primary_family == Some(fam) {
                        primary_family = Some(fam);
                        channel_rpki_reload[0] = ch.rpki_reload.or(channel_rpki_reload[0]);
                        // CFG-10: Preserve template's explicit `table` unless overridden here
                        if let Some(t) = ch.table {
                            table = Some(t);
                        } else if table.is_none() {
                            table = Some(ch.default_table);
                        }
                        if let Some(pref) = ch.preference {
                            preference = pref;
                        }
                        if let Some(src_ip) = ch.source_address {
                            local_addr = Some(src_ip);
                        }
                        if let Some(f) = ch.import_filter {
                            import_filter = f;
                        }
                        if let Some(f) = ch.export_filter {
                            export_filter = f;
                        }
                        if let Some(v) = ch.next_hop_self {
                            next_hop_self = v;
                        }
                        if let Some(v) = ch.next_hop_keep {
                            next_hop_keep = v;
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
                        if let Some(v) = ch.aigp {
                            if aigp.is_some_and(|old| old != v) {
                                state.lossy(
                                    cur.line(),
                                    format!("'aigp' of the last channel of bgp '{name}' became that of all"),
                                );
                            }
                            aigp = Some(v);
                        }
                        if let Some(v) = ch.keep_filtered {
                            keep_filtered = v;
                        }
                        if let Some(limit) = ch.import_limit {
                            import_limit = limit;
                        }
                        if let Some(limit) = ch.receive_limit {
                            receive_limit = limit;
                        }
                        if let Some(limit) = ch.export_limit {
                            export_limit = limit;
                        }
                    } else {
                        // CFG-5 & CFG-6 & REV-15: Keep secondary channel options isolated from primary channel
                        channel_rpki_reload[1] = ch.rpki_reload.or(channel_rpki_reload[1]);
                        if let Some(t) = ch.table {
                            secondary_table = Some(t);
                        } else if secondary_table.is_none() {
                            secondary_table = Some(ch.default_table);
                        }
                        if let Some(pref) = ch.preference {
                            secondary_preference = Some(pref);
                        }
                        if let Some(src_ip) = ch.source_address {
                            secondary_local_addr = Some(src_ip);
                        }
                        if let Some(f) = ch.import_filter {
                            secondary_import_filter = f;
                        }
                        if let Some(f) = ch.export_filter {
                            secondary_export_filter = f;
                        }
                        if let Some(v) = ch.next_hop_self {
                            secondary_next_hop_self = Some(v);
                        }
                        if let Some(v) = ch.next_hop_keep {
                            secondary_next_hop_keep = Some(v);
                        }
                        if ch.igp_table.is_some() {
                            secondary_igp_table = ch.igp_table;
                        }
                        if let Some(v) = ch.add_path_rx {
                            secondary_add_path_rx = Some(v);
                        }
                        if let Some(v) = ch.add_path_tx {
                            secondary_add_path_tx = Some(v);
                        }
                        if let Some(v) = ch.keep_filtered {
                            secondary_keep_filtered = Some(v);
                        }
                        if let Some(limit) = ch.import_limit {
                            secondary_import_limit = limit;
                        }
                        if let Some(limit) = ch.receive_limit {
                            secondary_receive_limit = limit;
                        }
                        if let Some(limit) = ch.export_limit {
                            secondary_export_limit = limit;
                        }
                        if let Some(v) = ch.extended_next_hop {
                            extended_next_hop = v;
                        }
                        if let Some(v) = ch.aigp {
                            if aigp.is_some_and(|old| old != v) {
                                state.lossy(
                                    cur.line(),
                                    format!("'aigp' of the last channel of bgp '{name}' became that of all"),
                                );
                            }
                            aigp = Some(v);
                        }
                    }
                }
                "mpls" => {
                    cur.skip_statement()?;
                    let text =
                        "the 'mpls' channel was left out: each prefix gets a label of its own";
                    state.info(cur.line(), text.to_string());
                }
                other => {
                    return Err(ConfigError::BirdConfParse(format!(
                        "unsupported bgp option '{other}' in protocol '{name}'"
                    )));
                }
            }
            Ok(())
        })();
        state.skip_failed(cur, start, result)?;
    }
    cur.eat_if(&TokKind::Semi);

    let peer_addr = peer_addr.ok_or_else(|| {
        ConfigError::Validation(format!("bgp '{name}' is missing 'neighbor <ip> as <asn>;'"))
    })?;
    if peer_interface.is_some()
        && !matches!(peer_addr, IpAddr::V6(ip) if ip.is_unicast_link_local())
    {
        state.info(
            cur.line(),
            format!("the interface of bgp '{name}' was left out: its neighbor is not link-local"),
        );
        peer_interface = None;
    }
    let local_as = local_as.ok_or_else(|| {
        ConfigError::Validation(format!("bgp '{name}' is missing 'local as <asn>;'"))
    })?;
    let peer_as = match (peer_as, kind) {
        (_, Some(NeighborKind::Internal)) => local_as,
        (_, Some(NeighborKind::External)) => 0,
        (Some(asn), None) => asn,
        (None, None) => {
            let text = format!("bgp '{name}' is missing peer ASN");
            return Err(ConfigError::Validation(text));
        }
    };
    let table = table.ok_or_else(|| no_channel("bgp", &name))?;
    if local_as == peer_as && !direct {
        multihop.get_or_insert(64);
    }
    if graceful_restart == GracefulRestart::Off {
        long_lived_gr = GracefulRestart::Off;
    }
    // BIRD re-runs export filters by itself when ROAs change, and import filters too if it still
    // has the routes (`import table`). Asking the peer for them again does no harm.
    let rpki_reload = rpki_reload.unwrap_or_else(|| {
        channel_rpki_reload[0].unwrap_or_else(|| state.uses_roa(import_filter.as_deref()))
            || channel_rpki_reload[1]
                .unwrap_or_else(|| state.uses_roa(secondary_import_filter.as_deref()))
    });
    let tcp_auth = if ao {
        // The first key is the one to sign with.
        ao_keys.sort_by_key(|(preference, _)| -preference);
        TcpAuth::Ao(ao_keys.into_iter().map(|(_, key)| key).collect())
    } else {
        password.map_or(TcpAuth::None, TcpAuth::Md5)
    };
    if secondary_table.is_some() {
        // BIRD's channels are independent, but Iris falls back to the first one for unset values.
        secondary_preference.get_or_insert(100);
        secondary_next_hop_self.get_or_insert_default();
        secondary_next_hop_keep.get_or_insert_default();
        secondary_add_path_rx.get_or_insert(false);
        secondary_add_path_tx.get_or_insert(false);
        secondary_keep_filtered.get_or_insert(false);
    }

    if rs_client {
        next_hop_keep = NextHopScope::Always;
        secondary_next_hop_keep = secondary_next_hop_keep.map(|_| NextHopScope::Always);
    }

    state
        .protocols
        .push(ProtocolConfig::Bgp(Box::new(BgpProtoConfig {
            name,
            table,
            disabled,
            vrf: Vrf::Any,
            local_as,
            peer_as,
            peer_external: kind == Some(NeighborKind::External),
            peer_addr,
            peer_interface,
            peer_port,
            listen_addr,
            passive,
            local_addr,
            tcp_auth,
            hold_time,
            preference,
            next_hop_self,
            next_hop_keep,
            rs_client,
            enforce_first_as,
            igp_table,
            rr_client,
            rr_cluster_id,
            graceful_restart,
            gr_time,
            long_lived_gr,
            long_lived_gr_time,
            bfd: bfd.then(Default::default),
            rpki_reload,
            graceful_notification: false,
            honor_blackhole: false,
            send_validation_state: false,
            orf: OrfConfig::default(),
            secondary_orf: OrfConfig::default(),
            damping: None,
            keep_filtered,
            add_path_rx,
            add_path_tx,
            multihop,
            ttl_security,
            extended_next_hop,
            extended_messages,
            link_state: false,
            flow_spec: FlowSpecMode::Off,
            overlays: Vec::new(),
            segment_routing: None,
            vpn_next_hop_self: false,
            confederation,
            confederation_member,
            aigp,
            prefer_older,
            local_role,
            allow_local_as,
            allow_as_sets,
            previous_as: None,
            bgpsec: None,
            labels: Vec::new(),
            send_hold_time,
            graceful_shutdown,
            graceful_shutdown_auto_lp: false,
            peer_range,
            labeled: labeled[0] == Some(true),
            secondary_labeled: labeled[1] == Some(true),
            srv6: false,
            srv6_sid: None,
            secondary_srv6_sid: None,
            secondary_table,
            secondary_local_addr,
            secondary_igp_table,
            secondary_preference,
            secondary_next_hop_self,
            secondary_next_hop_keep,
            secondary_add_path_rx,
            secondary_add_path_tx,
            secondary_keep_filtered,
            secondary_import_limit,
            secondary_receive_limit,
            secondary_export_limit,
            secondary_import_filter,
            secondary_export_filter,
            import_limit,
            receive_limit,
            export_limit,
            import_filter,
            export_filter,
        })));
    Ok(())
}

/// Reads statements up to the closing `}`, skipping and recording those `f` rejects.
fn each_stmt(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    mut f: impl FnMut(&str, &mut Cursor<'_>, &mut ParserState) -> Result<(), ConfigError>,
) -> Result<(), ConfigError> {
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let start = cur.pos;
        let result = match cur.next_word("option") {
            Ok(kw) => f(&kw, cur, state),
            Err(e) => Err(e),
        };
        state.skip_failed(cur, start, result)?;
    }
    cur.eat_if(&TokKind::Semi);
    Ok(())
}

fn unsupported(what: &str, option: &str) -> ConfigError {
    ConfigError::BirdConfParse(format!("unsupported {what} '{option}'"))
}

#[derive(Clone, Copy, PartialEq)]
enum NeighborKind {
    Internal,
    External,
}

/// What may stand in place of a neighbor's AS number
fn neighbor_kind(cur: &mut Cursor<'_>) -> Option<NeighborKind> {
    if cur.eat_word("internal") {
        Some(NeighborKind::Internal)
    } else if cur.eat_word("external") {
        Some(NeighborKind::External)
    } else {
        None
    }
}

/// Reads one value, which may be the name of a `define`.
fn value<T: FromStr>(cur: &mut Cursor<'_>, what: &str) -> Result<T, ConfigError> {
    let raw = cur.next_word(what)?;
    raw.parse()
        .map_err(|_| ConfigError::BirdConfParse(format!("invalid {what} '{raw}'")))
}

/// What a statement such as `default cost 5;` sets in an OSPF area
#[derive(Default)]
struct OspfDefault {
    nssa: bool,
    cost: Option<u32>,
    cost2: Option<u32>,
}

fn parse_ospf_area(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    id: Ipv4Addr,
    instance: u8,
) -> Result<OspfAreaConfig, ConfigError> {
    let mut area = OspfAreaConfig {
        id,
        kind: OspfAreaKind::Normal,
        summary: false,
        default_cost: None,
        always_translate: false,
        ranges: Vec::new(),
        networks: Vec::new(),
        locators: Vec::new(),
        interfaces: Vec::new(),
        virtual_links: Vec::new(),
    };
    let mut default = OspfDefault::default();
    let mut stub_cost = None;
    each_stmt(cur, state, |kw, cur, state| {
        match kw {
            "interface" => {
                let mut names = vec![interface_name(cur, "ospf")?];
                while cur.eat_if(&TokKind::Comma) {
                    names.push(interface_name(cur, "ospf")?);
                }
                let mut i = OspfInterfaceConfig::new(String::new());
                i.instance = instance;
                if cur.eat_word("instance") {
                    i.instance = value(cur, "ospf instance ID")?;
                }
                if cur.eat_if(&TokKind::LBrace) {
                    parse_ospf_interface(cur, state, &mut i)?;
                } else {
                    cur.expect(&TokKind::Semi)?;
                }
                let interfaces = names
                    .into_iter()
                    .map(|name| OspfInterfaceConfig { name, ..i.clone() });
                area.interfaces.extend(interfaces);
                return Ok(());
            }
            "virtual" if cur.eat_word("link") => {
                let router: Ipv4Addr = value(cur, "ospf router ID")?;
                let mut link = OspfInterfaceConfig::new(format!("area {id} virtual-link {router}"));
                link.instance = instance;
                if cur.eat_word("instance") {
                    link.instance = value(cur, "ospf instance ID")?;
                }
                if cur.eat_if(&TokKind::LBrace) {
                    parse_ospf_interface(cur, state, &mut link)?;
                } else {
                    cur.expect(&TokKind::Semi)?;
                }
                area.virtual_links.push((router, link));
                return Ok(());
            }
            "networks" => {
                cur.expect(&TokKind::LBrace)?;
                return each_stmt(cur, state, |prefix, cur, _| {
                    area.ranges.push(OspfRangeConfig {
                        prefix: ospf_prefix(prefix)?,
                        cost: None,
                        hide: cur.eat_word("hidden"),
                    });
                    cur.expect(&TokKind::Semi)
                });
            }
            "stubnet" => {
                let prefix = cur.next_word("stub network")?;
                let prefix = ospf_prefix(&prefix)?;
                let mut cost = 0;
                let mut hidden = false;
                if cur.eat_if(&TokKind::LBrace) {
                    each_stmt(cur, state, |kw, cur, _| {
                        match kw {
                            "cost" => cost = value(cur, "stub network cost")?,
                            "hidden" => hidden = parse_on_off_opt(cur, true),
                            other => return Err(unsupported("stub network option", other)),
                        }
                        cur.expect(&TokKind::Semi)
                    })?;
                } else {
                    cur.expect(&TokKind::Semi)?;
                }
                if hidden {
                    return Err(ConfigError::BirdConfParse(format!(
                        "stubnet {prefix} was left out: Iris cannot hide networks of interfaces"
                    )));
                }
                area.networks.push((prefix, cost));
                return Ok(());
            }
            "default" => match cur.next_word("ospf default option")?.as_str() {
                "nssa" => default.nssa = parse_on_off_opt(cur, true),
                "cost" => default.cost = Some(value(cur, "ospf default cost")?),
                "cost2" => default.cost2 = Some(value(cur, "ospf default cost")?),
                other => return Err(unsupported("ospf default option", other)),
            },
            "summary" => area.summary = parse_on_off_opt(cur, true),
            "translator" if cur.eat_word("stability") => {
                state.info(cur.line(), "'translator stability' was left out");
                return cur.skip_statement();
            }
            "translator" => area.always_translate = parse_on_off_opt(cur, true),
            "stub" if cur.eat_word("cost") => {
                stub_cost = Some(value(cur, "ospf stub cost")?);
            }
            "stub" if parse_on_off_opt(cur, true) => area.kind = OspfAreaKind::Stub,
            "nssa" if parse_on_off_opt(cur, true) => area.kind = OspfAreaKind::Nssa,
            "stub" | "nssa" => {}
            other => return Err(unsupported("ospf area option", other)),
        }
        cur.expect(&TokKind::Semi)
    })?;
    let default_cost = default.cost.or(stub_cost).unwrap_or(1000);
    match area.kind {
        OspfAreaKind::Normal => area.summary = true,
        OspfAreaKind::Nssa if area.summary => {
            area.default_cost = default
                .nssa
                .then_some(default.cost2.unwrap_or(default_cost));
        }
        _ => area.default_cost = Some(default_cost),
    }
    area.always_translate &= area.kind == OspfAreaKind::Nssa;
    Ok(area)
}

fn ospf_prefix(text: &str) -> Result<NetAddr, ConfigError> {
    let prefix = text;
    let invalid = || ConfigError::BirdConfParse(format!("invalid ospf network '{prefix}'"));
    prefix.parse().map_err(|_| invalid())
}

fn interface_name(cur: &mut Cursor<'_>, kind: &str) -> Result<String, ConfigError> {
    let name = cur.next_str_or_word("interface")?;
    if name.starts_with('-') || name.contains(['?', '/']) {
        return Err(ConfigError::BirdConfParse(format!(
            "{kind} interface '{name}': Iris needs a name, in which '*' stands for anything"
        )));
    }
    Ok(name)
}

fn parse_ospf_interface(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    cfg: &mut OspfInterfaceConfig,
) -> Result<(), ConfigError> {
    let mut auth = "none".to_string();
    let (mut key, mut key_id, mut algorithm) = (None, 1, None);
    let (mut dead, mut dead_count) = (None, 4);
    each_stmt(cur, state, |kw, cur, state| {
        match kw {
            "cost" => cfg.cost = value(cur, "ospf cost")?,
            "hello" => cfg.hello_interval_secs = value(cur, "ospf hello")?,
            "dead" if cur.eat_word("count") => {
                dead_count = value(cur, "ospf dead count")?;
            }
            "dead" => dead = Some(value(cur, "ospf dead interval")?),
            "priority" => cfg.priority = value(cur, "ospf priority")?,
            "stub" => cfg.passive = parse_on_off_opt(cur, true),
            "type" => {
                cfg.network_type = Some(match cur.next_word("ospf link type")?.as_str() {
                    "broadcast" | "bcast" => OspfNetworkType::Broadcast,
                    "ptp" | "pointopoint" => OspfNetworkType::PointToPoint,
                    "nbma" | "nonbroadcast" => OspfNetworkType::NonBroadcast,
                    "ptmp" | "pointomultipoint" => OspfNetworkType::PointToMultipoint,
                    other => return Err(unsupported("ospf interface type", other)),
                });
            }
            "strict" if cur.eat_word("nonbroadcast") => {
                parse_on_off_opt(cur, true);
            }
            "neighbors" => {
                cur.expect(&TokKind::LBrace)?;
                return each_stmt(cur, state, |ip, cur, _| {
                    let ip = ip.parse().map_err(|_| unsupported("ospf neighbor", ip))?;
                    cfg.neighbors.push(ip);
                    cur.eat_word("eligible");
                    cur.expect(&TokKind::Semi)
                });
            }
            "bfd" => cfg.bfd = parse_on_off_opt(cur, true).then(Default::default),
            // How BIRD does its work, not what it does
            "wait" | "retransmit" | "transmit" | "poll" | "rx" | "tx" | "check" | "link"
            | "ecmp" => {
                state.info(cur.line(), format!("ospf '{kw}' was left out"));
                return cur.skip_statement();
            }
            "authentication" => match cur.next_word("ospf auth mode")?.as_str() {
                mode @ ("none" | "simple" | "cryptographic") => auth = mode.to_string(),
                other => return Err(unsupported("ospf authentication", other)),
            },
            "password" => {
                if key.is_some() {
                    return Err(ConfigError::BirdConfParse(
                        "only the first OSPF password was kept".into(),
                    ));
                }
                let password = cur.next_str_or_word("ospf password")?;
                if cur.eat_if(&TokKind::LBrace) {
                    each_stmt(cur, state, |kw, cur, _| match kw {
                        "id" => {
                            key_id = value(cur, "ospf key id")?;
                            cur.expect(&TokKind::Semi)
                        }
                        "algorithm" => {
                            let name = cur.read_raw_until_semi()?.to_ascii_lowercase();
                            algorithm = match name.as_str() {
                                "keyed md5" | "md5" => None,
                                _ => Some(
                                    MacAlgorithm::from_name(&name.replace(' ', "-"))
                                        .filter(|a| *a != MacAlgorithm::Blake2s128)
                                        .ok_or_else(|| unsupported("ospf auth algorithm", &name))?,
                                ),
                            };
                            Ok(())
                        }
                        other => Err(unsupported("ospf password option", other)),
                    })?;
                    key = Some(password);
                    return Ok(());
                }
                key = Some(password);
            }
            other => return Err(unsupported("ospf interface option", other)),
        }
        cur.expect(&TokKind::Semi)
    })?;
    let hellos = u32::from(cfg.hello_interval_secs).saturating_mul(dead_count);
    cfg.dead_interval_secs = dead.unwrap_or(hellos);
    // BIRD ignores what does not fit into the packet.
    let cut = |key: String, max| match key.char_indices().find(|(i, c)| i + c.len_utf8() > max) {
        Some((end, _)) => key[..end].to_string(),
        None => key,
    };
    match (auth.as_str(), key) {
        ("cryptographic", Some(key)) => {
            cfg.auth = OspfAuth::Cryptographic {
                key_id,
                key: cut(key, if algorithm.is_none() { 16 } else { 255 }),
                algorithm,
                extended: false,
            };
        }
        ("simple", Some(key)) => cfg.auth = OspfAuth::Simple(cut(key, 8)),
        (_, Some(_)) => state.info(
            cur.line(),
            "the OSPF password was left out: BIRD ignores it without 'authentication'",
        ),
        (_, None) => {}
    }
    Ok(())
}

fn parse_ospf_proto(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
    version: u8,
) -> Result<(), ConfigError> {
    let family = if version == 3 { "6" } else { "4" };
    let mut cfg = OspfProtoConfig {
        name: name.clone(),
        table: format!("master{family}"),
        disabled: false,
        vrf: Vrf::Any,
        version,
        family: if version == 3 {
            AddrFamily::Ipv6
        } else {
            AddrFamily::Ipv4
        },
        stub_router: false,
        fast_reroute: false,
        spf_delay: SpfDelay::default(),
        segment_routing: None,
        algorithms: Vec::new(),
        traffic_engineering: None,
        link_state: None,
        areas: Vec::new(),
        preference: 150,
        import_filter: None,
        export_filter: None,
    };
    let mut instance = 0;
    cur.expect(&TokKind::LBrace)?;
    each_stmt(cur, state, |kw, cur, state| {
        match kw {
            "disabled" => cfg.disabled = parse_on_off_opt(cur, true),
            "preference" => cfg.preference = value(cur, "preference")?,
            "instance" if cur.eat_word("id") => {
                instance = value(cur, "ospf instance ID")?;
            }
            "stub" if cur.eat_word("router") => cfg.stub_router = parse_on_off_opt(cur, true),
            "ipv4" | "ipv6" => {
                let fam = if kw == "ipv6" {
                    AddrFamily::Ipv6
                } else {
                    AddrFamily::Ipv4
                };
                if version == 2 && kw == "ipv6" {
                    return Err(ConfigError::BirdConfParse(format!(
                        "ospf '{name}': OSPFv2 is only for IPv4"
                    )));
                }
                if version == 3 && kw == "ipv4" {
                    cfg.family = fam;
                    cfg.table = "master4".into();
                }
                let ch = parse_channel_block(cur, state, &name, fam)?;
                ch.note_unused(state, cur.line());
                if let Some(t) = ch.table {
                    cfg.table = t;
                }
                if let Some(pref) = ch.preference {
                    cfg.preference = pref;
                }
                if let Some(f) = ch.import_filter {
                    cfg.import_filter = f;
                }
                if let Some(f) = ch.export_filter {
                    cfg.export_filter = f;
                }
                return Ok(());
            }
            "area" => {
                let raw = cur.next_word("ospf area id")?;
                let id = raw.parse::<u32>().map(Ipv4Addr::from).or_else(|_| {
                    let id = raw.parse();
                    id.map_err(|_| unsupported("ospf area", &raw))
                })?;
                cur.expect(&TokKind::LBrace)?;
                let area = parse_ospf_area(cur, state, id, instance)?;
                cfg.areas.push(area);
                return Ok(());
            }
            "debug" | "tick" | "ecmp" | "merge" | "rfc1583compat" | "graceful" => {
                state.info(cur.line(), format!("ospf '{kw}' was left out"));
                return cur.skip_statement();
            }
            "description" => {
                let text = cur.next_str_or_word("description")?;
                state.info(cur.line(), format!("description \"{text}\" was left out"));
            }
            other => return Err(unsupported("ospf option", other)),
        }
        cur.expect(&TokKind::Semi)
    })?;
    if version == 3 {
        let weak = |auth: &OspfAuth| {
            matches!(
                auth,
                OspfAuth::Simple(_)
                    | OspfAuth::Cryptographic {
                        algorithm: None,
                        ..
                    }
            )
        };
        let interfaces = cfg.areas.iter_mut().flat_map(|a| &mut a.interfaces);
        for i in interfaces.filter(|i| weak(&i.auth)) {
            i.auth = OspfAuth::None;
            state.lossy(
                cur.line(),
                format!("ospf '{name}': OSPFv3 needs an HMAC, so authentication was left out"),
            );
        }
    }
    cfg.use_default_instance();
    state.protocols.push(ProtocolConfig::Ospf(cfg));
    Ok(())
}

fn parse_tcp_ao_key(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
) -> Result<(i8, TcpAoKey), ConfigError> {
    let (mut send_id, mut receive_id, mut key) = (None, None, None);
    let (mut algorithm, mut preference) = (TcpAoAlgorithm::HmacSha1, 0);
    cur.expect(&TokKind::LBrace)?;
    each_stmt(cur, state, |kw, cur, _| {
        match kw {
            "id" => {
                send_id = Some(value(cur, "key id")?);
                receive_id = send_id;
            }
            "send" if cur.eat_word("id") => send_id = Some(value(cur, "send id")?),
            "recv" if cur.eat_word("id") => receive_id = Some(value(cur, "recv id")?),
            "algorithm" => {
                let name = cur.read_raw_until_semi()?.to_ascii_lowercase();
                algorithm = match name.as_str() {
                    "cmac aes128" => TcpAoAlgorithm::AesCmac128,
                    _ => TcpAoAlgorithm::from_name(&name.replace(' ', "-"))
                        .ok_or_else(|| unsupported("TCP-AO algorithm", &name))?,
                };
                return Ok(());
            }
            "secret" => key = Some(cur.next_str_or_word("secret")?),
            "preferred" => preference = 1,
            "deprecated" => preference = -1,
            other => return Err(unsupported("TCP-AO key option", other)),
        }
        cur.expect(&TokKind::Semi)
    })?;
    cur.eat_if(&TokKind::Semi);
    let missing = || ConfigError::BirdConfParse("a TCP-AO key needs 'id' and 'secret'".into());
    Ok((
        preference,
        TcpAoKey {
            send_id: send_id.ok_or_else(missing)?,
            receive_id: receive_id.ok_or_else(missing)?,
            algorithm,
            key: key.ok_or_else(missing)?,
        },
    ))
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
        vrf: Vrf::Any,
        bind_addr: SocketAddr::from(([0, 0, 0, 0], 3784)),
        neighbors: Vec::new(),
        auth: None,
        demand_secs: None,
    };
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let start = cur.pos;
        let result = (|| {
            let kw = cur.next_word("bfd option")?;
            match kw.as_str() {
                "disabled" => {
                    cfg.disabled = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                }
                "bind" => {
                    let v = cur.next_str_or_word("bfd bind addr")?;
                    cfg.bind_addr = SocketAddr::from_str(&v).map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid bfd bind addr '{v}': {e}"))
                    })?;
                    cur.expect(&TokKind::Semi)?;
                }
                "neighbor" => {
                    let ip_raw = cur.next_word("bfd neighbor ip")?;
                    let ip = IpAddr::from_str(&ip_raw).map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid bfd neighbor ip: {e}"))
                    })?;
                    let mut port = 3784u16;
                    if cur.eat_word("port") {
                        let p = cur.next_word("bfd neighbor port")?;
                        port = p.parse().map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid bfd port: {e}"))
                        })?;
                    }
                    if cur.eat_word("dev") {
                        cur.next_str_or_word("bfd neighbor interface")?;
                        state.info(cur.line(), "the 'dev' of a bfd neighbor was left out");
                    }
                    if cur.eat_word("local") {
                        cur.next_word("bfd neighbor local address")?;
                        state.lossy(cur.line(), "the 'local' of a bfd neighbor was left out");
                    }
                    if cur.eat_word("multihop") && parse_on_off_opt(cur, true) {
                        port = 4784;
                    }
                    let mut nb = BfdNeighborEntryConfig {
                        peer_addr: SocketAddr::new(ip, port),
                        timers: bfd::BfdOptions::default().timers(),
                        auth: None,
                        demand_secs: None,
                        echo: false,
                        interface: None,
                    };
                    if cur.eat_if(&TokKind::LBrace) {
                        nb.timers = bfd::BfdOptions::parse(cur, state)?.timers();
                    }
                    cur.eat_if(&TokKind::Semi);
                    cfg.neighbors.push(nb);
                }
                "interface" => bfd::BfdDefaults::parse(cur, state, false)?,
                "multihop" => bfd::BfdDefaults::parse(cur, state, true)?,
                "accept" | "strict" | "zero" => {
                    state.info(cur.line(), format!("bfd '{kw}' was left out"));
                    cur.skip_statement()?;
                }
                "debug" => {
                    state.info(cur.line(), "'debug' was left out");
                    cur.skip_statement()?;
                }
                "description" => {
                    let text = cur.next_str_or_word("description")?;
                    cur.expect(&TokKind::Semi)?;
                    state.info(cur.line(), format!("description \"{text}\" was left out"));
                }
                other => {
                    return Err(ConfigError::BirdConfParse(format!(
                        "unsupported bfd option '{other}'"
                    )));
                }
            }
            Ok(())
        })();
        state.skip_failed(cur, start, result)?;
    }
    cur.eat_if(&TokKind::Semi);
    state.protocols.push(ProtocolConfig::Bfd(cfg));
    Ok(())
}

/// An `rpki` block with the defaults of BIRD
fn rpki_defaults(name: String) -> RpkiProtoConfig {
    let interval = |secs| RpkiInterval { secs, keep: false };
    RpkiProtoConfig {
        name,
        table: "master4".to_string(),
        disabled: false,
        server: None,
        ssh: None,
        refresh: interval(3600),
        retry: interval(600),
        expire: interval(7200),
        min_version: 0,
        max_version: RTR_VERSION,
        ignore_max_length: false,
        roa_tables: Vec::new(),
        static_roas: Vec::new(),
        static_aspas: Vec::new(),
        router_keys: Vec::new(),
    }
}

/// Reads the rest of `roa4 { table t; };`.
fn roa_channel(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    tables: &mut Vec<String>,
) -> Result<(), ConfigError> {
    if !cur.eat_if(&TokKind::LBrace) {
        return cur.expect(&TokKind::Semi);
    }
    each_stmt(cur, state, |kw, cur, _| match kw {
        "table" => {
            let name = cur.next_word("ROA table name")?;
            if !tables.contains(&name) {
                tables.push(name);
            }
            cur.expect(&TokKind::Semi)
        }
        other => Err(unsupported("option of a ROA channel", other)),
    })
}

fn parse_rpki_proto(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    name: String,
) -> Result<(), ConfigError> {
    let mut cfg = rpki_defaults(name);
    let mut port = None;
    cur.expect(&TokKind::LBrace)?;
    each_stmt(cur, state, |kw, cur, state| {
        match kw {
            "disabled" => cfg.disabled = parse_on_off_opt(cur, true),
            "remote" => {
                let raw = cur.next_str_or_word("rpki remote")?;
                cfg.server = Some((raw.to_string(), 0));
                if cur.eat_word("port") {
                    port = Some(value(cur, "rpki port")?);
                }
            }
            "port" => port = Some(value(cur, "rpki port")?),
            "refresh" | "retry" | "expire" => {
                let keep = cur.eat_word("keep");
                let secs = value(cur, "rpki interval")?;
                let interval = RpkiInterval { secs, keep };
                match kw {
                    "refresh" => cfg.refresh = interval,
                    "retry" => cfg.retry = interval,
                    _ => cfg.expire = interval,
                }
            }
            "ignore" if cur.eat_word("max") && cur.eat_word("length") => {
                cfg.ignore_max_length = parse_on_off_opt(cur, true);
            }
            "min" if cur.eat_word("version") => {
                cfg.min_version = value(cur, "rpki version")?;
                if cfg.min_version > RTR_VERSION {
                    cfg.min_version = RTR_VERSION;
                    let text = "'min version 2': Iris only speaks versions 0 and 1";
                    state.lossy(cur.line(), text);
                }
            }
            "max" if cur.eat_word("version") => {
                let version: u8 = value(cur, "rpki version")?;
                cfg.max_version = version.min(RTR_VERSION);
            }
            "transport" => match cur.next_word("rpki transport")?.as_str() {
                "tcp" => {
                    if cur.eat_if(&TokKind::LBrace) {
                        each_stmt(cur, state, |kw, cur, _| match kw {
                            "authentication" if cur.eat_word("none") => cur.expect(&TokKind::Semi),
                            other => Err(unsupported("option of 'transport tcp'", other)),
                        })?;
                        return Ok(());
                    }
                }
                "ssh" => {
                    let line = cur.line();
                    cur.expect(&TokKind::LBrace)?;
                    let (mut user, mut private_key, mut known_hosts) = (None, None, None);
                    each_stmt(cur, state, |kw, cur, _| {
                        let words: &[&str] = match kw {
                            "bird" => &["private", "key"],
                            "remote" => &["public", "key"],
                            "user" => &[],
                            other => return Err(unsupported("option of 'transport ssh'", other)),
                        };
                        if !words.iter().all(|w| cur.eat_word(w)) {
                            return Err(unsupported("option of 'transport ssh'", kw));
                        }
                        let text = Some(cur.next_str_or_word("rpki ssh option")?);
                        match kw {
                            "bird" => private_key = text,
                            "remote" => known_hosts = text,
                            _ => user = text,
                        }
                        cur.expect(&TokKind::Semi)
                    })?;
                    if known_hosts.is_none() {
                        state.lossy(
                            line,
                            "BIRD does not check the SSH key of this server; for Iris, it has to \
                             be in the file that 'known-hosts' names, or in ~/.ssh/known_hosts",
                        );
                    }
                    let (Some(user), Some(private_key)) = (user, private_key) else {
                        return Err(ConfigError::BirdConfParse(
                            "'transport ssh' needs 'user' and 'bird private key'".into(),
                        ));
                    };
                    cfg.ssh = Some(RpkiSshConfig {
                        user,
                        private_key,
                        known_hosts,
                    });
                    return Ok(());
                }
                other => return Err(unsupported("RPKI transport", other)),
            },
            "roa4" | "roa6" => return roa_channel(cur, state, &mut cfg.roa_tables),
            "debug" => {
                state.info(cur.line(), "'debug' was left out");
                return cur.skip_statement();
            }
            "description" => {
                let text = cur.next_str_or_word("description")?;
                state.info(cur.line(), format!("description \"{text}\" was left out"));
            }
            other => return Err(unsupported("rpki option", other)),
        }
        cur.expect(&TokKind::Semi)
    })?;
    let default_port = if cfg.ssh.is_some() { 22 } else { 323 };
    if let Some(server) = &mut cfg.server {
        server.1 = port.unwrap_or(default_port);
    }
    state.protocols.push(ProtocolConfig::Rpki(cfg));
    Ok(())
}
