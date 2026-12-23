//! Reads BIRD2 `.conf` files for `irisd convert`.
//!
//! The daemon itself never loads this format. Reading goes on after an option Iris cannot
//! express: the option is skipped and recorded as a [`Note`] for the user.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use iris_rib::{ChannelLimit, LimitAction};
use iris_sys::{KRT_DEFAULT_METRIC, RT_TABLE_MAIN};
use iris_types::{AddrFamily, BgpRole, GracefulRestart, OrfConfig};

use crate::convert::Note;
use crate::include::resolve_include_paths;
use crate::{
    ACCEPT_ALL_FILTER, BfdNeighborEntryConfig, BfdProtoConfig, BgpProtoConfig, ConfigError,
    DirectProtoConfig, FilterConfig, IrisConfig, KernelProtoConfig, OspfProtoConfig,
    OspfStubEntryConfig, PipeProtoConfig, ProtocolConfig, REJECT_ALL_FILTER, RpkiProtoConfig,
    StaticNexthopConfig, StaticProtoConfig, StaticRoaEntryConfig, StaticRouteConfig, TableConfig,
};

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

    fn as_str_or_word(&self) -> Option<&str> {
        match self {
            TokKind::Word(s) | TokKind::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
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
    functions: Vec<String>,
    function_names: HashSet<String>,
    filters: BTreeMap<String, FilterConfig>,
    protocols: Vec<ProtocolConfig>,
    defines: HashMap<String, String>,
    templates: HashMap<String, String>,
    inline_counter: usize,
    anon_proto_counter: HashMap<String, usize>,
    file: String,
    notes: Vec<Note>,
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
            function_names: HashSet::new(),
            filters: BTreeMap::new(),
            protocols: Vec::new(),
            defines: HashMap::new(),
            templates: HashMap::new(),
            inline_counter: 0,
            anon_proto_counter: HashMap::new(),
            file: String::new(),
            notes: Vec::new(),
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
        let Some(filter) = filter.and_then(|name| self.filters.get(name)) else {
            return false;
        };
        let mut names = vec!["roa_check"];
        // Functions are defined before they are used, so one pass finds all of them.
        for function in &self.functions {
            if names.iter().any(|n| function.contains(n)) {
                let signature = function.trim_start_matches("function ");
                names.extend(signature.split('(').next().map(str::trim));
            }
        }
        names.iter().any(|n| filter.script.contains(n))
    }

    /// Notes which protocols from index `first` on have filters that BIRD would run again
    /// whenever ROAs change. In Iris only BGP does that.
    fn note_roa(&mut self, line: usize, first: usize) {
        let stale: Vec<String> = self.protocols[first..]
            .iter()
            .filter(|p| !matches!(p, ProtocolConfig::Bgp(_)))
            .filter(|p| {
                p.referenced_filters()
                    .iter()
                    .any(|f| self.uses_roa(Some(f)))
            })
            .map(|p| p.name().to_string())
            .collect();
        for name in stale {
            self.lossy(
                line,
                format!(
                    "'{name}': its filter checks ROAs, but Iris does not run it again for \
                     existing routes when ROAs change"
                ),
            );
        }
    }

    fn note_bfd(&mut self, line: usize, name: &str) {
        self.lossy(
            line,
            format!(
                "'{name}': with 'bfd', Iris always uses 100 ms and a multiplier of 3, \
                 where BIRD's default multiplier is 5"
            ),
        );
    }

    fn resolve_value<'a>(&'a self, raw: &'a str) -> &'a str {
        self.defines.get(raw).map(|s| s.as_str()).unwrap_or(raw)
    }

    /// Substitutes `define` identifiers appearing as whole identifier tokens inside a filter body.
    /// Skips `#`, `//`, and `/* ... */` comments so apostrophes like `# don't` never break quote state (CFG-9).
    fn expand_defines_in_script(&self, script: &str) -> String {
        if self.defines.is_empty() {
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
                match self.defines.get(ident) {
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
    /// Line to report for everything in a body merged from a template, which has no lines of its own.
    fixed_line: Option<usize>,
}

impl<'a> Cursor<'a> {
    fn new(src: &'a str, file: &str) -> Result<Self, ConfigError> {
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

    fn next_word(&mut self, ctx: &str) -> Result<String, ConfigError> {
        let tok = self.next()?;
        tok.kind.as_word().map(ToString::to_string).ok_or_else(|| {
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

    let router_id = state.router_id.ok_or_else(|| {
        ConfigError::Validation(format!(
            "{}: Iris needs a fixed router ID; add 'router id <ipv4>;' and convert again",
            path.display()
        ))
    })?;

    let cfg = IrisConfig {
        router_id,
        control_socket: state.control_socket,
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
    let cur = &mut Cursor::new(content, &state.file)?;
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
                        let resolved = state.resolve_value(&raw);
                        let rid = Ipv4Addr::from_str(resolved).map_err(|e| {
                            ConfigError::BirdConfParse(format!(
                                "invalid router id '{resolved}': {e}"
                            ))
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
                    let name = cur.next_word("define identifier")?;
                    if state.defines.contains_key(&name) {
                        return Err(ConfigError::BirdConfParse(format!(
                            "duplicate define '{name}'"
                        )));
                    }
                    cur.expect(&TokKind::Eq)?;
                    let raw_val = cur.read_raw_until_semi()?;
                    // Preserve quoted string literals; expand nested defines; trim only outer whitespace
                    let trimmed = raw_val.trim();
                    let val = if (trimmed.starts_with('"') && trimmed.ends_with('"'))
                        || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
                    {
                        trimmed.to_string()
                    } else {
                        state.expand_defines_in_script(trimmed)
                    };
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
                    state.info(
                        cur.line(),
                        "ROA tables have no counterpart: Iris keeps one for all",
                    );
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
    next_hop_self: Option<bool>,
    next_hop_keep: Option<bool>,
    igp_table: Option<String>,
    add_path_rx: Option<bool>,
    add_path_tx: Option<bool>,
    extended_next_hop: Option<bool>,
    keep_filtered: Option<bool>,
    /// `Some(None)` is `import limit off`, which overrides a template's limit.
    import_limit: Option<Option<ChannelLimit>>,
    rpki_reload: Option<bool>,
}

impl ParsedChannel {
    /// For protocols other than BGP and static.
    fn note_unused(&self, state: &mut ParserState, line: usize) {
        if self.keep_filtered == Some(true) || matches!(self.import_limit, Some(Some(_))) {
            state.lossy(
                line,
                "'import limit' and 'import keep filtered' only work for bgp and static in Iris",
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
                    ch.preference = Some(state.resolve_value(&v).parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid channel preference: {e}"))
                    })?);
                    cur.expect(&TokKind::Semi)?;
                }
                "source" => {
                    if cur.eat_word("address") {
                        let ip_raw = cur.next_word("channel source address")?;
                        let ip_str = state.resolve_value(&ip_raw);
                        ch.source_address = Some(IpAddr::from_str(ip_str).map_err(|e| {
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
                        // This limit replaces a template's, and so does what is said about it.
                        let label = format!("'{proto_name}' {family}: import limit");
                        state.notes.retain(|n| !n.text.starts_with(&label));
                        if cur.eat_word("off") {
                            cur.expect(&TokKind::Semi)?;
                            ch.import_limit = Some(None);
                        } else {
                            let raw_max = cur.next_word("import limit")?;
                            let max_routes: usize =
                                state.resolve_value(&raw_max).parse().map_err(|e| {
                                    ConfigError::BirdConfParse(format!("invalid import limit: {e}"))
                                })?;
                            let action = if cur.eat_word("action") {
                                cur.next_word("limit action")?
                            } else {
                                "disable".to_string()
                            };
                            cur.expect(&TokKind::Semi)?;
                            let action = match action.as_str() {
                                "warn" => LimitAction::Warn,
                                "block" => LimitAction::Block,
                                "restart" | "disable" => {
                                    state.lossy(
                                        cur.line(),
                                        format!(
                                            "{label} {max_routes}: BIRD takes the protocol \
                                             down at the limit ('action {action}'), Iris only \
                                             blocks further routes"
                                        ),
                                    );
                                    LimitAction::Block
                                }
                                other => {
                                    return Err(ConfigError::BirdConfParse(format!(
                                        "unsupported import limit action '{other}'"
                                    )));
                                }
                            };
                            ch.import_limit = Some(Some(ChannelLimit { max_routes, action }));
                        }
                    } else {
                        ch.import_filter = Some(parse_filter_clause(
                            cur,
                            state,
                            &format!("{proto_name}_in"),
                        )?);
                    }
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
                            if cur.eat_word("ebgp") || cur.eat_word("ibgp") {
                                return Err(ConfigError::BirdConfParse(
                                    "'next hop self ebgp|ibgp' qualifier is not supported; use 'next hop self [on|off];'"
                                        .into(),
                                ));
                            }
                            ch.next_hop_self = Some(parse_on_off_opt(cur, true));
                            cur.expect(&TokKind::Semi)?;
                        } else if cur.eat_word("keep") {
                            ch.next_hop_keep = Some(parse_on_off_opt(cur, true));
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

    let before = state.protocols.len();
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
        let mut merged_cur = Cursor::new(&merged, &state.file)?;
        merged_cur.fixed_line = Some(line);
        dispatch_protocol(&ptype, name, &mut merged_cur, state)?;
    } else {
        dispatch_protocol(&ptype, name, cur, state)?;
    }
    state.note_roa(line, before);
    Ok(())
}

fn dispatch_protocol(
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
        preference: 200,
        keep_filtered: false,
        import_limit: None,
        import_filter: None,
        routes: Vec::new(),
    };
    let mut has_channel = false;
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let start = cur.pos;
        let result = (|| {
            let kw = cur.next_word("static option")?;
            match kw.as_str() {
                "disabled" => {
                    cfg.disabled = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                }
                "preference" => {
                    let v = cur.next_word("preference")?;
                    cfg.preference = state.resolve_value(&v).parse().map_err(|e| {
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
                    let prefix = state.resolve_value(&raw_pfx).to_string();
                    let target = cur.next_word("route target")?;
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
                                };
                                let first = cur.next()?.clone();
                                match first.kind {
                                    TokKind::Str(iface) => {
                                        nh.interface = Some(iface);
                                    }
                                    TokKind::Word(w) => {
                                        let resolved = state.resolve_value(&w);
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
                                        } else if let Ok(ip) = IpAddr::from_str(resolved) {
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
                                    } else if cur.eat_word("onlink") {
                                        nh.onlink = true;
                                    } else if cur.eat_word("weight") {
                                        let wv = cur.next_word("nexthop weight")?;
                                        nh.weight =
                                            state.resolve_value(&wv).parse().map_err(|e| {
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
                    preference = state.resolve_value(&v).parse().map_err(|e| {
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
        kernel_table: RT_TABLE_MAIN,
        preference: 10,
        metric: KRT_DEFAULT_METRIC,
        scan_time_secs: 60,
        learn: false,
        persist: false,
        ecmp_limit: None,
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
                    cfg.preference = state.resolve_value(&v).parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid preference: {e}"))
                    })?;
                    cur.expect(&TokKind::Semi)?;
                }
                "metric" => {
                    let v = cur.next_word("kernel metric")?;
                    cfg.metric = state.resolve_value(&v).parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid kernel metric: {e}"))
                    })?;
                    cur.expect(&TokKind::Semi)?;
                }
                "scan" => {
                    if cur.eat_word("time") {
                        let v = cur.next_word("scan time")?;
                        cfg.scan_time_secs = state.resolve_value(&v).parse().map_err(|e| {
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
                        cfg.kernel_table = state.resolve_value(&v).parse().map_err(|e| {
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
                            limit = state.resolve_value(&v).parse().map_err(|e| {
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
    let mut next_hop_self = false;
    let mut next_hop_keep = false;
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
    let mut local_role: Option<BgpRole> = None;
    let mut allow_local_as: u8 = 0;
    let mut graceful_shutdown = false;
    let mut peer_range: Option<String> = None;
    let mut primary_family: Option<AddrFamily> = None;
    let mut secondary_table: Option<String> = None;
    let mut secondary_local_addr: Option<IpAddr> = None;
    let mut secondary_igp_table: Option<String> = None;
    let mut secondary_preference: Option<u16> = None;
    let mut secondary_next_hop_self: Option<bool> = None;
    let mut secondary_next_hop_keep: Option<bool> = None;
    let mut secondary_add_path_rx: Option<bool> = None;
    let mut secondary_add_path_tx: Option<bool> = None;
    let mut secondary_keep_filtered: Option<bool> = None;
    let mut secondary_import_limit: Option<ChannelLimit> = None;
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
                    preference = state.resolve_value(&v).parse().map_err(|e| {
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
                            let ip_str = state.resolve_value(&ip_raw);
                            local_addr = Some(IpAddr::from_str(ip_str).map_err(|e| {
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
                        local_as = Some(state.resolve_value(&asn_raw).parse().map_err(|e| {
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
                        let ip_str = state.resolve_value(&ip_raw);
                        local_addr = Some(IpAddr::from_str(ip_str).map_err(|e| {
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
                            cur.next_word("neighbor port")?;
                            state.info(
                                cur.line(),
                                "the port of 'neighbor range' was left out: a range is never dialed",
                            );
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
                        cur.expect(&TokKind::Semi)?;
                    } else {
                        let ip_raw = cur.next_word("neighbor ip")?;
                        let ip_str = state.resolve_value(&ip_raw);
                        let (ip, interface) =
                            crate::native::split_interface(ip_str).ok_or_else(|| {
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
                            ip = IpAddr::from_str(state.resolve_value(&v)).map_err(|e| {
                                ConfigError::BirdConfParse(format!("invalid listen address: {e}"))
                            })?;
                        } else if cur.eat_word("port") {
                            let v = cur.next_word("listen port")?;
                            port = state.resolve_value(&v).parse().map_err(|e| {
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
                            gr_time = state.resolve_value(&v).parse().map_err(|e| {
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
                "allow" => {
                    if cur.eat_word("local") && cur.eat_word("as") {
                        if cur.eat_if(&TokKind::Semi) {
                            allow_local_as = u8::MAX;
                        } else {
                            let v = cur.next_word("allow local as count")?;
                            allow_local_as = state.resolve_value(&v).parse().map_err(|e| {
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
                    bfd = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                }
                "multihop" => {
                    direct = false;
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
                        rr_cluster_id =
                            Some(Ipv4Addr::from_str(state.resolve_value(&v)).map_err(|e| {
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
                        let _: u16 = state.resolve_value(&v).parse().map_err(|e| {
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
                        if on {
                            return Err(ConfigError::BirdConfParse(
                                "BGP extended messages (RFC 8654) are not yet supported".into(),
                            ));
                        }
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
                    let ch = parse_channel_block(cur, state, &name, fam)?;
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
                        if let Some(v) = ch.keep_filtered {
                            keep_filtered = v;
                        }
                        if let Some(limit) = ch.import_limit {
                            import_limit = limit;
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
                        if let Some(v) = ch.extended_next_hop {
                            extended_next_hop = v;
                        }
                    }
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
    let peer_as = peer_as
        .ok_or_else(|| ConfigError::Validation(format!("bgp '{name}' is missing peer ASN")))?;
    let table = table.ok_or_else(|| no_channel("bgp", &name))?;
    if local_as == peer_as && !direct {
        multihop.get_or_insert(64);
    }
    if multihop.is_some() {
        // BIRD then looks next hops up in the channel's own table.
        igp_table.get_or_insert_with(|| table.clone());
        if secondary_table.is_some() && secondary_igp_table.is_none() {
            secondary_igp_table.clone_from(&secondary_table);
        }
    }
    // BIRD re-runs export filters by itself when ROAs change, and import filters too if it still
    // has the routes (`import table`). Asking the peer for them again does no harm.
    let rpki_reload = rpki_reload.unwrap_or_else(|| {
        channel_rpki_reload[0].unwrap_or_else(|| state.uses_roa(import_filter.as_deref()))
            || channel_rpki_reload[1]
                .unwrap_or_else(|| state.uses_roa(secondary_import_filter.as_deref()))
    });
    if bfd {
        state.note_bfd(cur.line(), &name);
    }
    if secondary_table.is_some() {
        // BIRD's channels are independent, but Iris falls back to the first one for unset values.
        secondary_preference.get_or_insert(100);
        secondary_next_hop_self.get_or_insert(false);
        secondary_next_hop_keep = Some(secondary_next_hop_keep.unwrap_or(false) || rs_client);
        secondary_add_path_rx.get_or_insert(false);
        secondary_add_path_tx.get_or_insert(false);
        secondary_keep_filtered.get_or_insert(false);
    }

    state
        .protocols
        .push(ProtocolConfig::Bgp(Box::new(BgpProtoConfig {
            name,
            table,
            disabled,
            local_as,
            peer_as,
            peer_addr,
            peer_interface,
            peer_port,
            listen_addr,
            passive,
            local_addr,
            hold_time,
            preference,
            next_hop_self,
            next_hop_keep: next_hop_keep || rs_client,
            rs_client,
            enforce_first_as,
            igp_table,
            rr_client,
            rr_cluster_id,
            graceful_restart,
            gr_time,
            bfd,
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
            local_role,
            allow_local_as,
            graceful_shutdown,
            graceful_shutdown_auto_lp: false,
            peer_range,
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
            secondary_import_filter,
            secondary_export_filter,
            import_limit,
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

/// Reads one value, which may be the name of a `define`.
fn value<T: FromStr>(
    cur: &mut Cursor<'_>,
    state: &ParserState,
    what: &str,
) -> Result<T, ConfigError> {
    let raw = cur.next_word(what)?;
    state
        .resolve_value(&raw)
        .parse()
        .map_err(|_| ConfigError::BirdConfParse(format!("invalid {what} '{raw}'")))
}

enum DeadInterval {
    Secs(u32),
    /// Multiple of the hello interval.
    Count(u32),
}

/// Interface options whose effect depends on what else is set.
struct OspfLink {
    dead: DeadInterval,
    /// `None` until a `type` is written.
    broadcast: Option<bool>,
}

fn parse_ospf_area(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    cfg: &mut OspfProtoConfig,
    link: &mut OspfLink,
) -> Result<(), ConfigError> {
    let mut has_interface = false;
    each_stmt(cur, state, |kw, cur, state| match kw {
        "interface" => {
            let mut names = vec![cur.next_str_or_word("ospf interface")?];
            while cur.eat_if(&TokKind::Comma) {
                names.push(cur.next_str_or_word("ospf interface")?);
            }
            let names = names.join(", ");
            if std::mem::replace(&mut has_interface, true) {
                return Err(ConfigError::BirdConfParse(format!(
                    "ospf interface '{names}' was left out: Iris runs one interface per instance"
                )));
            }
            if names.starts_with('-') || names.contains(['*', '?', ',']) {
                state.lossy(
                    cur.line(),
                    format!(
                        "ospf interface '{names}': Iris needs one exact name in `transport raw`"
                    ),
                );
            } else {
                cfg.raw_interface = Some(names);
            }
            if cur.eat_if(&TokKind::LBrace) {
                parse_ospf_interface(cur, state, cfg, link)
            } else {
                cur.expect(&TokKind::Semi)
            }
        }
        // These only matter to a router in several areas. An Iris instance has one, and its
        // `summary` and `default-cost` announce routes into that area unconditionally.
        "networks" | "default" | "summary" => {
            state.info(
                cur.line(),
                format!("'{kw}' was left out: it has no effect with a single OSPF area"),
            );
            cur.skip_statement()
        }
        "stub" if cur.eat_word("cost") => {
            state.info(
                cur.line(),
                "'stub cost' was left out: it has no effect with a single OSPF area",
            );
            cur.skip_statement()
        }
        "stub" => {
            cfg.stub_area = parse_on_off_opt(cur, true);
            cur.expect(&TokKind::Semi)
        }
        other => Err(unsupported("ospf area option", other)),
    })
}

fn parse_ospf_interface(
    cur: &mut Cursor<'_>,
    state: &mut ParserState,
    cfg: &mut OspfProtoConfig,
    link: &mut OspfLink,
) -> Result<(), ConfigError> {
    let mut auth = "none".to_string();
    each_stmt(cur, state, |kw, cur, state| {
        match kw {
            "hello" => cfg.hello_interval_secs = value(cur, state, "ospf hello")?,
            "dead" => {
                link.dead = if cur.eat_word("count") {
                    DeadInterval::Count(value(cur, state, "ospf dead count")?)
                } else {
                    DeadInterval::Secs(value(cur, state, "ospf dead interval")?)
                };
            }
            "priority" => cfg.router_priority = value(cur, state, "ospf priority")?,
            "type" => {
                link.broadcast = match cur.next_word("ospf link type")?.as_str() {
                    "broadcast" | "bcast" => Some(true),
                    "ptp" | "pointopoint" => Some(false),
                    other => return Err(unsupported("ospf interface type", other)),
                };
            }
            "bfd" => cfg.bfd = parse_on_off_opt(cur, true),
            "authentication" => match cur.next_word("ospf auth mode")?.as_str() {
                mode @ ("none" | "simple" | "cryptographic") => auth = mode.to_string(),
                other => return Err(unsupported("ospf authentication", other)),
            },
            "password" => {
                if cfg.auth_password.is_some() {
                    return Err(ConfigError::BirdConfParse(
                        "only the first OSPF password was kept".into(),
                    ));
                }
                let password = cur.next_str_or_word("ospf password")?;
                if cur.eat_if(&TokKind::LBrace) {
                    each_stmt(cur, state, |kw, cur, state| match kw {
                        "id" => {
                            cfg.auth_key_id = Some(value(cur, state, "ospf key id")?);
                            cur.expect(&TokKind::Semi)
                        }
                        "algorithm" => {
                            let algorithm = cur.read_raw_until_semi()?.to_ascii_lowercase();
                            if algorithm != "keyed md5" && algorithm != "md5" {
                                return Err(unsupported("ospf auth algorithm", &algorithm));
                            }
                            Ok(())
                        }
                        other => Err(unsupported("ospf password option", other)),
                    })?;
                    cfg.auth_password = Some(password);
                    return Ok(());
                }
                cfg.auth_password = Some(password);
            }
            other => return Err(unsupported("ospf interface option", other)),
        }
        cur.expect(&TokKind::Semi)
    })?;
    match auth.as_str() {
        "cryptographic" if cfg.auth_password.is_some() => {
            cfg.auth_key_id.get_or_insert(1);
        }
        "simple" => cfg.auth_key_id = None,
        _ => {
            cfg.auth_key_id = None;
            if cfg.auth_password.take().is_some() {
                state.info(
                    cur.line(),
                    "the OSPF password was left out: BIRD ignores it without 'authentication'",
                );
            }
        }
    }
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

    let mut has_area = false;
    let mut link = OspfLink {
        dead: DeadInterval::Count(4),
        broadcast: None,
    };
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let start = cur.pos;
        let result = (|| {
            let kw = cur.next_word("ospf option")?;
            match kw.as_str() {
                "disabled" => {
                    cfg.disabled = parse_on_off_opt(cur, true);
                    cur.expect(&TokKind::Semi)?;
                }
                "preference" => {
                    let v = cur.next_word("preference")?;
                    cfg.preference = state.resolve_value(&v).parse().map_err(|e| {
                        ConfigError::BirdConfParse(format!("invalid preference: {e}"))
                    })?;
                    cur.expect(&TokKind::Semi)?;
                }
                "ipv4" | "ipv6" => {
                    let fam = if kw == "ipv6" {
                        AddrFamily::Ipv6
                    } else {
                        AddrFamily::Ipv4
                    };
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
                }
                "bind" => {
                    let v = cur.next_str_or_word("ospf bind_addr")?;
                    cfg.bind_addr =
                        Some(SocketAddr::from_str(state.resolve_value(&v)).map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid ospf bind addr '{v}': {e}"))
                        })?);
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
                    let resolved = state.resolve_value(&raw_area).to_string();
                    let area_id = if let Ok(n) = resolved.parse::<u32>() {
                        Ipv4Addr::from(n)
                    } else {
                        Ipv4Addr::from_str(&resolved).map_err(|e| {
                            ConfigError::BirdConfParse(format!(
                                "invalid ospf area '{resolved}': {e}"
                            ))
                        })?
                    };
                    if std::mem::replace(&mut has_area, true) {
                        return Err(ConfigError::BirdConfParse(format!(
                            "area '{resolved}' was left out: Iris runs one area per OSPF instance"
                        )));
                    }
                    cfg.area_id = area_id;
                    cur.expect(&TokKind::LBrace)?;
                    parse_ospf_area(cur, state, &mut cfg, &mut link)?;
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
                        "unsupported ospf option '{other}'"
                    )));
                }
            }
            Ok(())
        })();
        state.skip_failed(cur, start, result)?;
    }
    cur.eat_if(&TokKind::Semi);
    cfg.broadcast = link.broadcast.unwrap_or(false);
    cfg.dead_interval_secs = match link.dead {
        DeadInterval::Secs(secs) => secs,
        DeadInterval::Count(n) => u32::from(cfg.hello_interval_secs).saturating_mul(n),
    };
    if version == 3 {
        if cfg.bind_addr.is_none() {
            return Err(ConfigError::BirdConfParse(format!(
                "ospf v3 '{name}' was left out: BIRD speaks OSPFv3 over IP, Iris only over UDP"
            )));
        }
        let before = format!("{cfg:?}");
        cfg.raw_interface = None;
        cfg.router_priority = 1;
        cfg.broadcast = false;
        cfg.bfd = false;
        cfg.stub_area = false;
        cfg.auth_password = None;
        cfg.auth_key_id = None;
        if before != format!("{cfg:?}") {
            state.lossy(
                cur.line(),
                format!(
                    "ospf v3 '{name}': interface, priority, link type, BFD, stub area \
                     and authentication only work with OSPFv2 and were left out"
                ),
            );
        }
    } else if cfg.bind_addr.is_none() {
        if cfg.bfd {
            state.note_bfd(cur.line(), &name);
        }
        cfg.raw_local_ip = state.router_id;
        state.lossy(
            cur.line(),
            format!(
                "ospf '{name}': check `transport raw`; it must be the interface's own address, \
                 which BIRD looks up by itself, and the router ID was filled in"
            ),
        );
        if link.broadcast.is_none() {
            cfg.broadcast = true;
            state.lossy(
                cur.line(),
                format!(
                    "ospf '{name}': no 'type' was set, so BIRD chooses by interface; \
                     `network-type broadcast` is right for Ethernet, but remove it for a \
                     point-to-point link such as a tunnel"
                ),
            );
        }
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
                        min_rx_ms: 10,
                        multiplier: 5,
                    };
                    if cur.eat_if(&TokKind::LBrace) {
                        each_stmt(cur, state, |kw, cur, state| {
                            match kw {
                                "interval" => {
                                    nb.min_tx_ms = value(cur, state, "interval")?;
                                    nb.min_rx_ms = nb.min_tx_ms;
                                    let _ = cur.eat_word("ms");
                                }
                                "multiplier" => nb.multiplier = value(cur, state, "multiplier")?,
                                other => return Err(unsupported("bfd neighbor option", other)),
                            }
                            cur.expect(&TokKind::Semi)
                        })?;
                    }
                    cur.eat_if(&TokKind::Semi);
                    cfg.neighbors.push(nb);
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
        refresh_secs: 3600,
        retry_secs: 600,
        static_roas: Vec::new(),
    };
    cur.expect(&TokKind::LBrace)?;
    while !cur.eof() && !cur.eat_if(&TokKind::RBrace) {
        if cur.eat_if(&TokKind::Semi) {
            continue;
        }
        let start = cur.pos;
        let result = (|| {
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
                            ConfigError::BirdConfParse(format!(
                                "invalid rpki remote '{resolved}': {e}"
                            ))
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
                        .map_err(|e| {
                            ConfigError::BirdConfParse(format!("invalid roa max_len: {e}"))
                        })?;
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
                "transport" => {
                    let mode = cur.next_word("rpki transport")?;
                    if mode == "tcp" {
                        if cur.peek().is_some_and(|t| t.kind == TokKind::LBrace) {
                            let options = cur.read_raw_block()?;
                            if !options.is_empty() {
                                state.lossy(
                                    cur.line(),
                                    "the options of 'transport tcp' were left out",
                                );
                            }
                        }
                        cur.eat_if(&TokKind::Semi);
                    } else {
                        return Err(ConfigError::BirdConfParse(format!(
                            "unsupported RPKI transport '{mode}' (only 'tcp' is supported; SSH is not implemented)"
                        )));
                    }
                }
                "roa4" | "roa6" => {
                    let body = if cur.peek().is_some_and(|t| t.kind == TokKind::LBrace) {
                        cur.read_raw_block()?
                    } else {
                        String::new()
                    };
                    cur.eat_if(&TokKind::Semi);
                    // Only naming the table loses nothing: Iris keeps one table for all ROAs.
                    let plain = body
                        .split(';')
                        .map(str::trim)
                        .all(|o| o.is_empty() || o.starts_with("table "));
                    if !plain {
                        state.lossy(cur.line(), format!("the options of '{kw}' were left out"));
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
                        "unsupported rpki option '{other}'"
                    )));
                }
            }
            Ok(())
        })();
        state.skip_failed(cur, start, result)?;
    }
    cur.eat_if(&TokKind::Semi);
    state.protocols.push(ProtocolConfig::Rpki(cfg));
    Ok(())
}
