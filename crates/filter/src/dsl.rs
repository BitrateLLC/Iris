//! Filter DSL lexer, parser, and evaluator.
//!
//! Supported features:
//! - Prefix sets with `+`, `-`, `{lo,hi}` modifiers
//! - Bare IPv4/IPv6 literals, negative ints, `!~`, `/* ... */` / `#` / `//` comments
//! - `roa_check()` (RFC 6811/7607/6907 compliant, including AS0 / indeterminate origin AS)
//! - `defined(...)` attribute presence checks
//! - BGP attributes: `bgp_local_pref`, `bgp_med`, `bgp_origin`, `bgp_next_hop`, `bgp_path`
//!   (`.len`, `.first`, `.last`, `.empty`, `.prepend()`, `.delete()`), `bgp_community`,
//!   `bgp_large_community`, `bgp_ext_community` (`.add()`, `.delete()`, `.empty`, `.len`, `~`/`!~` with `*` wildcards)
//! - Core/OSPF attributes: `net`, `net.len`, `preference`, `source`, `proto`, `gw`, `ifname`,
//!   `from`, `dest` (`RTD_*`), `igp_metric`, `ospf_metric1`, `ospf_metric2`, `ospf_tag`,
//!   `rip_metric`, `rip_tag`, `isis_metric`, `isis_level`, `isis_tag`

use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use iris_types::{
    AsPathSegment, BgpRole, Direction, ExtAttrKey, ExtAttrValue, ExtCommunity, ExtCommunityPattern,
    Ipv6ExtCommunity, NetAddr, Nexthop, RoaStatus, RoaTable, RouteDest, RouteEntry, RouteSource,
    as_path_contains, as_path_first_as, as_path_len, as_path_origin_as, as_path_prepend,
    color_community, encode_ext_comm_as2, encode_ext_comm_as4, encode_ext_comm_ipv4,
    ext_comm_validation_state, link_bandwidth_community,
};
use thiserror::Error;

use crate::{FilterAction, Memo, RouteFilter};

#[derive(Debug, Error)]
pub enum DslError {
    #[error("lexer error at byte {pos}: {msg}")]
    Lex { pos: usize, msg: String },
    #[error("{0}")]
    Parse(String),
    /// An error with its 1-based line in the script; what [`DslFilter::compile`] returns
    /// whenever the position is known.
    #[error("line {line}: {msg}")]
    At { line: usize, msg: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixMatcher {
    pub net: NetAddr,
    pub min_len: u8,
    pub max_len: u8,
}

impl PrefixMatcher {
    pub fn matches(&self, candidate: &NetAddr) -> bool {
        let plen = candidate.prefix_len();
        if plen < self.min_len || plen > self.max_len {
            return false;
        }
        match (&self.net, candidate) {
            (NetAddr::V4(pat), NetAddr::V4(cand)) => {
                let common = plen.min(pat.prefix_len());
                if common == 0 {
                    true
                } else {
                    let mask = !0u32 << (32 - common);
                    (u32::from(pat.network()) & mask) == (u32::from(cand.network()) & mask)
                }
            }
            (NetAddr::V6(pat), NetAddr::V6(cand) | NetAddr::V6From(cand, _)) => {
                let common = plen.min(pat.prefix_len());
                if common == 0 {
                    true
                } else {
                    let mask = !0u128 << (128 - common);
                    (u128::from(pat.network()) & mask) == (u128::from(cand.network()) & mask)
                }
            }
            _ => false,
        }
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Pattern for standard BGP community `(hi, lo)` where `None` is a `*` wildcard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommPattern {
    pub hi: Option<u16>,
    pub lo: Option<u16>,
}

impl CommPattern {
    fn matches(&self, c: (u16, u16)) -> bool {
        self.hi.is_none_or(|h| h == c.0) && self.lo.is_none_or(|l| l == c.1)
    }
}

/// Pattern for BGP Large Community `(ga, ld1, ld2)` where `None` is a `*` wildcard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LargeCommPattern {
    pub ga: Option<u32>,
    pub ld1: Option<u32>,
    pub ld2: Option<u32>,
}

impl LargeCommPattern {
    fn matches(&self, c: (u32, u32, u32)) -> bool {
        self.ga.is_none_or(|g| g == c.0)
            && self.ld1.is_none_or(|l1| l1 == c.1)
            && self.ld2.is_none_or(|l2| l2 == c.2)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DestKind {
    Unicast,
    Blackhole,
    Unreachable,
    Prohibit,
}

impl DestKind {
    fn from_dest(dest: &RouteDest) -> Self {
        match dest {
            RouteDest::Unicast(_) => Self::Unicast,
            RouteDest::Blackhole => Self::Blackhole,
            RouteDest::Unreachable => Self::Unreachable,
            RouteDest::Prohibit => Self::Prohibit,
        }
    }
}

#[derive(Debug, Clone)]
enum Expr {
    Bool(bool),
    Int(i64),
    Str(String),
    Ip(IpAddr),
    Net(NetAddr),
    RoaStatus(RoaStatus),
    /// Whether the signatures of the path are right (RFC 8205)
    BgpsecCheck,
    /// Without a direction, that depends on the role of the neighbor.
    AspaCheck(Option<Direction>),
    Source(RouteSource),
    DestKind(DestKind),
    CommPair(CommPattern),
    LargeCommTriple(LargeCommPattern),
    ExtComm(Arc<[ExtCommunityPattern]>),
    PrefixSet(Arc<[PrefixMatcher]>),
    IntSet(Arc<[(i64, i64)]>),
    IpSet(Arc<[IpAddr]>),
    SourceSet(Arc<[RouteSource]>),
    CommSet(Arc<[CommPattern]>),
    LargeCommSet(Arc<[LargeCommPattern]>),
    ExtCommSet(Arc<[ExtCommunityPattern]>),
    Var(VarRef),
    LocalVar(String),
    Call {
        name: String,
        args: Vec<Expr>,
    },
    Defined(VarRef),
    /// The table (else all) with the prefix and the AS (else those of the route)
    RoaCheck(Option<String>, Option<(Box<Expr>, Box<Expr>)>),
    Not(Box<Expr>),
    /// Conditions with `&&` or `||` before each but the first, from left to right
    Logic(Box<Expr>, Vec<(Logic, Expr)>),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
    Div(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Ne(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Le(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Ge(Box<Expr>, Box<Expr>),
    Match(Box<Expr>, Box<Expr>),
    NotMatch(Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VarRef {
    Net,
    NetLen,
    Preference,
    Source,
    Proto,
    Gw,
    IfName,
    From,
    Dest,
    IgpMetric,
    OspfMetric1,
    OspfMetric2,
    OspfTag,
    RipMetric,
    RipTag,
    IsisMetric,
    IsisLevel,
    IsisTag,
    RiftMetric,
    RiftTag,
    BgpLocalPref,
    BgpMed,
    BgpAigp,
    BgpOrigin,
    BgpNextHop,
    BgpOtc,
    BgpPath,
    BgpPathLen,
    BgpPathFirst,
    BgpPathLast,
    BgpPathEmpty,
    BgpCommunity,
    BgpCommunityLen,
    BgpCommunityEmpty,
    BgpLargeCommunity,
    BgpLargeCommunityLen,
    BgpLargeCommunityEmpty,
    BgpExtCommunity,
    BgpExtCommunityLen,
    BgpExtCommunityEmpty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Logic {
    And,
    Or,
}

#[derive(Debug, Clone)]
enum Stmt {
    Accept(Option<String>),
    Reject(Option<String>),
    SetPref(Expr),
    SetIgpMetric(Expr),
    SetOspfMetric1(Expr),
    SetOspfMetric2(Expr),
    SetOspfTag(Expr),
    SetRipMetric(Expr),
    SetRipTag(Expr),
    SetIsisMetric(Expr),
    SetIsisLevel(Expr),
    SetIsisTag(Expr),
    SetRiftMetric(Expr),
    SetRiftTag(Expr),
    SetGw(IpAddr),
    SetDest(DestKind),
    SetBgpLocalPref(Expr),
    SetBgpMed(Expr),
    SetBgpAigp(Expr),
    SetBgpOrigin(Expr),
    SetBgpNextHop(IpAddr),
    BgpPathPrepend(Expr),
    BgpPathDelete(Expr),
    BgpPathEmpty,
    BgpCommunityAdd(u16, u16),
    BgpCommunityDelete(CommPattern),
    BgpCommunityEmpty,
    BgpLargeCommunityAdd(u32, u32, u32),
    BgpLargeCommunityDelete(LargeCommPattern),
    BgpLargeCommunityEmpty,
    BgpExtCommunityAdd(ExtCommunity),
    BgpExtCommunityDelete(Arc<[ExtCommunityPattern]>),
    BgpExtCommunityEmpty,
    If {
        /// The first one, and those after `else if`
        arms: Vec<(Expr, Vec<Stmt>)>,
        else_body: Vec<Stmt>,
    },
    Case {
        expr: Expr,
        arms: Vec<(Vec<Expr>, Vec<Stmt>)>,
        else_body: Vec<Stmt>,
    },
    SetLocal(String, Expr),
    Call {
        name: String,
        args: Vec<Expr>,
    },
    Return(Option<Expr>),
    Print(Vec<Expr>),
}

/// Tells the statements of a filter apart.
fn step_of(stmt: &Stmt) -> usize {
    std::ptr::from_ref(stmt).addr()
}

impl Stmt {
    /// If all it does is to change the attributes of the route: whether the outcome depends on
    /// nothing but these attributes
    fn is_plain_change(&self) -> Option<bool> {
        match self {
            Self::SetPref(expr)
            | Self::SetIgpMetric(expr)
            | Self::SetOspfMetric1(expr)
            | Self::SetOspfMetric2(expr)
            | Self::SetOspfTag(expr)
            | Self::SetRipMetric(expr)
            | Self::SetRipTag(expr)
            | Self::SetIsisMetric(expr)
            | Self::SetIsisLevel(expr)
            | Self::SetIsisTag(expr)
            | Self::SetRiftMetric(expr)
            | Self::SetRiftTag(expr)
            | Self::SetBgpLocalPref(expr)
            | Self::SetBgpMed(expr)
            | Self::SetBgpAigp(expr)
            | Self::SetBgpOrigin(expr)
            | Self::BgpPathPrepend(expr)
            | Self::BgpPathDelete(expr) => Some(expr.only_needs_attributes()),
            Self::SetGw(_)
            | Self::SetDest(_)
            | Self::SetBgpNextHop(_)
            | Self::BgpPathEmpty
            | Self::BgpCommunityAdd(..)
            | Self::BgpCommunityDelete(_)
            | Self::BgpCommunityEmpty
            | Self::BgpLargeCommunityAdd(..)
            | Self::BgpLargeCommunityDelete(_)
            | Self::BgpLargeCommunityEmpty
            | Self::BgpExtCommunityAdd(_)
            | Self::BgpExtCommunityDelete(_)
            | Self::BgpExtCommunityEmpty => Some(true),
            Self::Accept(_)
            | Self::Reject(_)
            | Self::If { .. }
            | Self::Case { .. }
            | Self::SetLocal(..)
            | Self::Call { .. }
            | Self::Return(_)
            | Self::Print(_) => None,
        }
    }
}

impl Expr {
    /// `false` also if it only might need something else.
    fn only_needs_attributes(&self) -> bool {
        match self {
            Self::Int(_) | Self::IntSet(_) => true,
            Self::Var(var) => !matches!(var, VarRef::Net | VarRef::NetLen | VarRef::Proto),
            Self::Add(a, b) | Self::Sub(a, b) | Self::Mul(a, b) | Self::Div(a, b) => {
                a.only_needs_attributes() && b.only_needs_attributes()
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
struct FunctionDef {
    params: Vec<String>,
    body: Vec<Stmt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Int(i64),
    Str(String),
    Ip(IpAddr),
    Prefix(NetAddr),
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    LParen,
    RParen,
    Comma,
    Colon,
    Semi,
    Dot,
    DotDot,
    Arrow,
    Plus,
    Minus,
    Star,
    Slash,
    Tilde,
    BangTilde,
    Bang,
    Eq,
    EqEq,
    BangEq,
    Lt,
    Le,
    Gt,
    Ge,
    AndAnd,
    OrOr,
}

/// Returns the tokens and, in parallel, the byte offset each one starts at.
fn tokenize(input: &str) -> Result<(Vec<Token>, Vec<usize>), DslError> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();
    let mut offsets = Vec::new();
    let mut start_of_last = 0;

    while i < bytes.len() {
        // Each pass adds at most one token, so the previous pass's start is that token's offset.
        if offsets.len() < tokens.len() {
            offsets.push(start_of_last);
        }
        start_of_last = i;
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Single-line comments: # ... or // ...
        if b == b'#' || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Multi-line comments: /* ... */
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(DslError::Lex {
                    pos: start,
                    msg: "unterminated block comment".into(),
                });
            }
            continue;
        }

        // String literal ("..." or '...') — preserve valid UTF-8 characters
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start = i;
            i += 1;
            let str_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(DslError::Lex {
                    pos: start,
                    msg: "unterminated string literal".into(),
                });
            }
            let s = input[str_start..i].to_string();
            i += 1;
            tokens.push(Token::Str(s));
            continue;
        }

        // Two-char operators
        if i + 1 < bytes.len() {
            let two = &bytes[i..i + 2];
            let tok = match two {
                b"==" => Some(Token::EqEq),
                b"!=" => Some(Token::BangEq),
                b"!~" => Some(Token::BangTilde),
                b"<=" => Some(Token::Le),
                b">=" => Some(Token::Ge),
                b"&&" => Some(Token::AndAnd),
                b"||" => Some(Token::OrOr),
                b"->" => Some(Token::Arrow),
                b".." => Some(Token::DotDot),
                _ => None,
            };
            if let Some(t) = tok {
                tokens.push(t);
                i += 2;
                continue;
            }
        }

        // Single-char punctuation
        let single = match b {
            b'{' => Some(Token::LBrace),
            b'}' => Some(Token::RBrace),
            b'[' => Some(Token::LBracket),
            b']' => Some(Token::RBracket),
            b'(' => Some(Token::LParen),
            b')' => Some(Token::RParen),
            b',' => Some(Token::Comma),
            b';' => Some(Token::Semi),
            b'+' => Some(Token::Plus),
            b'-' => Some(Token::Minus),
            b'*' => Some(Token::Star),
            b'/' => Some(Token::Slash),
            b'~' => Some(Token::Tilde),
            b'!' => Some(Token::Bang),
            b'=' => Some(Token::Eq),
            b'<' => Some(Token::Lt),
            b'>' => Some(Token::Gt),
            _ => None,
        };
        if let Some(t) = single {
            tokens.push(t);
            i += 1;
            continue;
        }

        // Standalone `:` (not `::` IPv6 prefix/address)
        if b == b':' && bytes.get(i + 1) != Some(&b':') {
            tokens.push(Token::Colon);
            i += 1;
            continue;
        }

        // Prefix, bare IP address, or integer
        if b.is_ascii_hexdigit() || b == b':' {
            let start = i;
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || (bytes[j] == b'.' && bytes.get(j + 1) != Some(&b'.'))
                    || bytes[j] == b':'
                    || bytes[j] == b'/'
                    || bytes[j] == b'_')
            {
                j += 1;
            }
            // If trailing `:` is a `case` arm delimiter (e.g. `100:` or `10.0.0.1:` or `2001:db8::1:`),
            // strip a single trailing `:` when the raw word is not itself a valid IPv6 literal/prefix.
            let mut word = &input[start..j];
            if word.ends_with(':')
                && !word.ends_with("::")
                && IpAddr::from_str(word).is_err()
                && NetAddr::from_str(word).is_err()
            {
                j -= 1;
                word = &input[start..j];
            }
            if word.contains('/') {
                let net = NetAddr::from_str(word).map_err(|e| DslError::Lex {
                    pos: start,
                    msg: format!("invalid prefix '{word}': {e}"),
                })?;
                tokens.push(Token::Prefix(net));
                i = j;
                continue;
            }
            if (word.contains('.') || word.contains(':'))
                && let Ok(ip) = IpAddr::from_str(word)
            {
                tokens.push(Token::Ip(ip));
                i = j;
                continue;
            }
            if !word.is_empty() && word.chars().all(|c| c.is_ascii_digit()) {
                let n: i64 = word.parse().map_err(|e| DslError::Lex {
                    pos: start,
                    msg: format!("invalid integer '{word}': {e}"),
                })?;
                tokens.push(Token::Int(n));
                i = j;
                continue;
            }
        }

        if b == b'.' {
            tokens.push(Token::Dot);
            i += 1;
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(Token::Ident(input[start..i].to_string()));
            continue;
        }

        return Err(DslError::Lex {
            pos: i,
            msg: format!("unexpected character '{}'", b as char),
        });
    }
    if offsets.len() < tokens.len() {
        offsets.push(start_of_last);
    }

    Ok((tokens, offsets))
}

/// How many statements or expressions can be in each other. Each needs some of the stack, both
/// here and when the filter runs.
const MAX_NESTING: usize = 100;

/// The stack that threads need to run any filter that compiles, with functions that call
/// themselves until the limit: up to 4 MiB, and ten times as much without optimizations. Only what
/// is used of it takes memory.
pub const STACK_SIZE: usize = if cfg!(debug_assertions) {
    64 << 20
} else {
    8 << 20
};

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    functions: HashMap<String, FunctionDef>,
    locals: Vec<HashMap<String, ()>>,
    roa_tables: Vec<String>,
    /// Whether something depends on ROAs or ASPAs
    uses_records: bool,
    /// How many statements and expressions the parser is in
    depth: usize,
    /// How many expressions are in each other in the last one that was read
    height: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            functions: HashMap::new(),
            locals: vec![HashMap::new()],
            roa_tables: Vec::new(),
            uses_records: false,
            depth: 0,
            height: 0,
        }
    }

    fn is_local(&self, name: &str) -> bool {
        self.locals
            .iter()
            .rev()
            .any(|scope| scope.contains_key(name))
    }

    fn declare_local(&mut self, name: String) {
        if let Some(scope) = self.locals.last_mut() {
            scope.insert(name, ());
        }
    }

    /// Reads something that can have more of the same kind in it.
    fn nested<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, DslError>,
    ) -> Result<T, DslError> {
        self.check_nesting(self.depth)?;
        self.depth += 1;
        let result = read(self);
        self.depth -= 1;
        result
    }

    fn check_nesting(&self, depth: usize) -> Result<(), DslError> {
        if depth >= MAX_NESTING {
            return Err(DslError::Parse(format!(
                "more than {MAX_NESTING} statements or expressions in each other"
            )));
        }
        Ok(())
    }

    /// The last expression becomes part of a new one, next to another with this height.
    fn join(&mut self, height: usize) -> Result<(), DslError> {
        self.height = self.height.max(height) + 1;
        self.check_nesting(self.height)
    }

    fn is_type_keyword(word: &str) -> bool {
        matches!(
            word,
            "int"
                | "bool"
                | "string"
                | "ip"
                | "prefix"
                | "pair"
                | "lclist"
                | "clist"
                | "eclist"
                | "bgppath"
                | "void"
        )
    }
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_at(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.pos + offset)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn expect(&mut self, expected: Token) -> Result<(), DslError> {
        match self.next() {
            Some(ref t) if *t == expected => Ok(()),
            other => Err(DslError::Parse(format!(
                "expected {expected:?}, got {other:?}"
            ))),
        }
    }

    fn expect_ident(&mut self) -> Result<String, DslError> {
        match self.next() {
            Some(Token::Ident(s)) => Ok(s),
            other => Err(DslError::Parse(format!(
                "expected identifier, got {other:?}"
            ))),
        }
    }

    fn expect_u32(&mut self) -> Result<u32, DslError> {
        match self.next() {
            Some(Token::Int(n)) if n >= 0 && n <= i64::from(u32::MAX) => Ok(n as u32),
            other => Err(DslError::Parse(format!("expected u32, got {other:?}"))),
        }
    }

    fn expect_u16(&mut self) -> Result<u16, DslError> {
        match self.next() {
            Some(Token::Int(n)) if n >= 0 && n <= i64::from(u16::MAX) => Ok(n as u16),
            other => Err(DslError::Parse(format!("expected u16, got {other:?}"))),
        }
    }

    fn expect_ip(&mut self) -> Result<IpAddr, DslError> {
        match self.next() {
            Some(Token::Ip(ip)) => Ok(ip),
            other => Err(DslError::Parse(format!(
                "expected IP address, got {other:?}"
            ))),
        }
    }

    fn parse_opt_u16(&mut self) -> Result<Option<u16>, DslError> {
        if self.peek() == Some(&Token::Star) {
            self.next();
            Ok(None)
        } else {
            Ok(Some(self.expect_u16()?))
        }
    }

    fn parse_opt_u32(&mut self) -> Result<Option<u32>, DslError> {
        if self.peek() == Some(&Token::Star) {
            self.next();
            Ok(None)
        } else {
            Ok(Some(self.expect_u32()?))
        }
    }

    /// The part of `(<kind>, …)` after the parenthesis
    fn parse_ext_comm_inner(&mut self) -> Result<Vec<ExtCommunityPattern>, DslError> {
        let kind = self.expect_ident()?;
        let one = |c| vec![ExtCommunityPattern::exactly(ExtCommunity::Plain(c))];
        if kind == "ovs" {
            // RFC 8097 origin validation state
            self.expect(Token::Comma)?;
            return match self.expect_ident()?.as_str() {
                "ROA_VALID" => Ok(one(ext_comm_validation_state(RoaStatus::Valid))),
                "ROA_UNKNOWN" => Ok(one(ext_comm_validation_state(RoaStatus::Unknown))),
                "ROA_INVALID" => Ok(one(ext_comm_validation_state(RoaStatus::Invalid))),
                other => Err(DslError::Parse(format!(
                    "expected ROA_VALID, ROA_UNKNOWN or ROA_INVALID, got '{other}'"
                ))),
            };
        }
        let is_wildcard = self.peek_at(1) == Some(&Token::Star);
        if is_wildcard {
            self.expect(Token::Comma)?;
            self.expect(Token::Star)?;
            self.expect(Token::Comma)?;
            self.expect(Token::Star)?;
        }
        if let "link_bandwidth" | "link_bandwidth_transitive" = kind.as_str() {
            // RFC 10005, in bytes per second
            if is_wildcard {
                return Ok(vec![ExtCommunityPattern::any_link_bandwidth()]);
            }
            self.expect(Token::Comma)?;
            let asn = self.expect_u16()?;
            self.expect(Token::Comma)?;
            let bytes = match self.next() {
                Some(Token::Int(n)) if n >= 0 => n as f32,
                other => {
                    let what = "a number of bytes per second";
                    return Err(DslError::Parse(format!("expected {what}, got {other:?}")));
                }
            };
            let is_transitive = kind == "link_bandwidth_transitive";
            return Ok(one(link_bandwidth_community(asn, bytes, is_transitive)));
        }
        if kind == "color" {
            if is_wildcard {
                return Ok(vec![ExtCommunityPattern::any_color()]);
            }
            self.expect(Token::Comma)?;
            let scope = self.expect_u16()?;
            self.expect(Token::Comma)?;
            let color = match self.next() {
                Some(Token::Int(n)) => u32::try_from(n).ok(),
                _ => None,
            };
            return match color {
                Some(color) if scope < 3 => Ok(one(color_community(scope as u8, color))),
                _ => Err(DslError::Parse(
                    "expected (color, <0, 1 or 2>, <number>)".into(),
                )),
            };
        }
        let sub_type: u8 = match kind.as_str() {
            "rt" => 0x02,
            "ro" => 0x03,
            other => {
                return Err(DslError::Parse(format!(
                    "unsupported extended community kind '{other}' (expected 'rt', 'ro', 'ovs', 'color', 'link_bandwidth' or 'link_bandwidth_transitive')"
                )));
            }
        };
        if is_wildcard {
            return Ok(ExtCommunityPattern::any_of(sub_type).to_vec());
        }
        self.expect(Token::Comma)?;
        match self.next() {
            Some(Token::Ip(IpAddr::V4(v4))) => {
                self.expect(Token::Comma)?;
                let val = self.expect_u16()?;
                Ok(one(encode_ext_comm_ipv4(sub_type, v4, val)))
            }
            Some(Token::Ip(IpAddr::V6(v6))) => {
                self.expect(Token::Comma)?;
                let community = Ipv6ExtCommunity::new(sub_type, v6, self.expect_u16()?);
                let community = ExtCommunity::Ipv6(community);
                Ok(vec![ExtCommunityPattern::exactly(community)])
            }
            Some(Token::Int(asn)) if asn >= 0 && asn <= i64::from(u32::MAX) => {
                self.expect(Token::Comma)?;
                let val = self.expect_u32()?;
                if asn <= i64::from(u16::MAX) {
                    Ok(one(encode_ext_comm_as2(sub_type, asn as u16, val)))
                } else if val <= u32::from(u16::MAX) {
                    Ok(one(encode_ext_comm_as4(sub_type, asn as u32, val as u16)))
                } else {
                    Err(DslError::Parse(format!(
                        "4-byte ASN extended community local admin {val} exceeds u16::MAX"
                    )))
                }
            }
            other => Err(DslError::Parse(format!(
                "expected ASN or IPv4 address in extended community, got {other:?}"
            ))),
        }
    }

    fn parse_program(&mut self) -> Result<Vec<Stmt>, DslError> {
        let mut stmts = Vec::new();
        while self.peek().is_some() {
            // Skip stray semicolons
            while self.peek() == Some(&Token::Semi) {
                self.next();
            }
            if self.peek().is_none() {
                break;
            }
            if matches!(self.peek(), Some(Token::Ident(s)) if s == "function") {
                self.parse_function_def()?;
                continue;
            }
            stmts.push(self.parse_stmt()?);
        }
        Ok(stmts)
    }

    fn parse_function_def(&mut self) -> Result<(), DslError> {
        let kw = self.expect_ident()?;
        debug_assert_eq!(kw, "function");
        let name = self.expect_ident()?;
        let mut params = Vec::new();
        if self.peek() == Some(&Token::LParen) {
            self.next();
            while self.peek().is_some() && self.peek() != Some(&Token::RParen) {
                let first = self.expect_ident()?;
                let pname = if Self::is_type_keyword(&first) {
                    // Optional `set` qualifier, e.g. `prefix set p`
                    if matches!(self.peek(), Some(Token::Ident(s)) if s == "set") {
                        self.next();
                    }
                    self.expect_ident()?
                } else {
                    first
                };
                params.push(pname);
                if matches!(self.peek(), Some(Token::Comma) | Some(Token::Semi)) {
                    self.next();
                }
            }
            self.expect(Token::RParen)?;
        }
        // Optional `-> <ret_type>`
        if self.peek() == Some(&Token::Arrow) {
            self.next();
            let _ = self.expect_ident()?;
            if matches!(self.peek(), Some(Token::Ident(s)) if s == "set") {
                self.next();
            }
        }
        self.locals.push(HashMap::new());
        for p in &params {
            self.declare_local(p.clone());
        }
        let body = self.parse_block_or_single()?;
        self.locals.pop();
        self.functions.insert(name, FunctionDef { params, body });
        Ok(())
    }

    fn parse_call_args(&mut self) -> Result<Vec<Expr>, DslError> {
        self.expect(Token::LParen)?;
        let mut args = Vec::new();
        let mut height = 0;
        while self.peek().is_some() && self.peek() != Some(&Token::RParen) {
            args.push(self.parse_expr()?);
            height = height.max(self.height);
            if self.peek() == Some(&Token::Comma) {
                self.next();
            } else {
                break;
            }
        }
        self.expect(Token::RParen)?;
        self.join(height)?;
        Ok(args)
    }

    fn parse_block_or_single(&mut self) -> Result<Vec<Stmt>, DslError> {
        if self.peek() == Some(&Token::LBrace) {
            self.next();
            let mut stmts = Vec::new();
            while self.peek().is_some() && self.peek() != Some(&Token::RBrace) {
                if self.peek() == Some(&Token::Semi) {
                    self.next();
                    continue;
                }
                stmts.push(self.parse_stmt()?);
            }
            self.expect(Token::RBrace)?;
            if self.peek() == Some(&Token::Semi) {
                self.next();
            }
            Ok(stmts)
        } else {
            Ok(vec![self.parse_stmt()?])
        }
    }

    fn parse_stmt(&mut self) -> Result<Stmt, DslError> {
        self.nested(Self::parse_any_stmt)
    }

    fn parse_any_stmt(&mut self) -> Result<Stmt, DslError> {
        let ident = self.expect_ident()?;
        match ident.as_str() {
            "accept" => {
                let msg = if let Some(Token::Str(s)) = self.peek().cloned() {
                    self.next();
                    Some(s)
                } else {
                    None
                };
                self.expect(Token::Semi)?;
                Ok(Stmt::Accept(msg))
            }
            "reject" => {
                let msg = if let Some(Token::Str(s)) = self.peek().cloned() {
                    self.next();
                    Some(s)
                } else {
                    None
                };
                self.expect(Token::Semi)?;
                Ok(Stmt::Reject(msg))
            }
            "if" => {
                let mut arms = Vec::new();
                let mut else_body = Vec::new();
                loop {
                    let cond = self.parse_expr()?;
                    let kw = self.expect_ident()?;
                    if kw != "then" {
                        return Err(DslError::Parse(format!("expected 'then', got '{kw}'")));
                    }
                    arms.push((cond, self.parse_block_or_single()?));
                    // REV-23: Do not consume `else:` (a `case` default arm label) as an `if` else-branch!
                    if !matches!(self.peek(), Some(Token::Ident(s)) if s == "else")
                        || self.peek_at(1) == Some(&Token::Colon)
                    {
                        break;
                    }
                    self.next();
                    if !matches!(self.peek(), Some(Token::Ident(s)) if s == "if") {
                        else_body = self.parse_block_or_single()?;
                        break;
                    }
                    self.next();
                }
                Ok(Stmt::If { arms, else_body })
            }
            "case" => {
                let expr = self.parse_expr()?;
                self.expect(Token::LBrace)?;
                let mut arms = Vec::new();
                let mut else_body = Vec::new();
                while self.peek().is_some() && self.peek() != Some(&Token::RBrace) {
                    if self.peek() == Some(&Token::Semi) {
                        self.next();
                        continue;
                    }
                    if matches!(self.peek(), Some(Token::Ident(s)) if s == "else")
                        && self.peek_at(1) == Some(&Token::Colon)
                    {
                        self.next();
                        self.expect(Token::Colon)?;
                        else_body = self.parse_case_arm_body()?;
                        continue;
                    }
                    let mut keys = Vec::new();
                    loop {
                        keys.push(self.parse_expr()?);
                        if self.peek() == Some(&Token::Comma) {
                            self.next();
                        } else {
                            break;
                        }
                    }
                    self.expect(Token::Colon)?;
                    let body = self.parse_case_arm_body()?;
                    arms.push((keys, body));
                }
                self.expect(Token::RBrace)?;
                if self.peek() == Some(&Token::Semi) {
                    self.next();
                }
                Ok(Stmt::Case {
                    expr,
                    arms,
                    else_body,
                })
            }
            "return" => {
                if self.peek() == Some(&Token::Semi) {
                    self.next();
                    Ok(Stmt::Return(None))
                } else {
                    let expr = self.parse_expr()?;
                    self.expect(Token::Semi)?;
                    Ok(Stmt::Return(Some(expr)))
                }
            }
            "print" | "printn" => {
                let mut exprs = Vec::new();
                while self.peek().is_some() && self.peek() != Some(&Token::Semi) {
                    exprs.push(self.parse_expr()?);
                    if self.peek() == Some(&Token::Comma) {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect(Token::Semi)?;
                Ok(Stmt::Print(exprs))
            }
            kw if Self::is_type_keyword(kw) => {
                if matches!(self.peek(), Some(Token::Ident(s)) if s == "set") {
                    self.next();
                }
                let vname = self.expect_ident()?;
                self.declare_local(vname.clone());
                if self.peek() == Some(&Token::Eq) {
                    self.next();
                    let expr = self.parse_expr()?;
                    self.expect(Token::Semi)?;
                    Ok(Stmt::SetLocal(vname, expr))
                } else {
                    self.expect(Token::Semi)?;
                    Ok(Stmt::SetLocal(vname, Expr::Int(0)))
                }
            }
            "preference" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetPref(expr))
            }
            "igp_metric" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetIgpMetric(expr))
            }
            "ospf_metric1" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetOspfMetric1(expr))
            }
            "ospf_metric2" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetOspfMetric2(expr))
            }
            "ospf_tag" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetOspfTag(expr))
            }
            "rip_metric" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetRipMetric(expr))
            }
            "rip_tag" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetRipTag(expr))
            }
            "isis_metric" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetIsisMetric(expr))
            }
            "isis_level" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetIsisLevel(expr))
            }
            "isis_tag" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetIsisTag(expr))
            }
            "rift_metric" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetRiftMetric(expr))
            }
            "rift_tag" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetRiftTag(expr))
            }
            "gw" => {
                self.expect(Token::Eq)?;
                let ip = self.expect_ip()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetGw(ip))
            }
            "dest" => {
                self.expect(Token::Eq)?;
                let kind = self.parse_dest_kind()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetDest(kind))
            }
            "bgp_local_pref" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetBgpLocalPref(expr))
            }
            "bgp_med" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetBgpMed(expr))
            }
            "bgp_aigp" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetBgpAigp(expr))
            }
            "bgp_origin" => {
                self.expect(Token::Eq)?;
                let expr = self.parse_expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetBgpOrigin(expr))
            }
            "bgp_next_hop" => {
                self.expect(Token::Eq)?;
                let ip = self.expect_ip()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetBgpNextHop(ip))
            }
            "bgp_path" => {
                self.expect(Token::Dot)?;
                let method = self.expect_ident()?;
                match method.as_str() {
                    "prepend" => {
                        self.expect(Token::LParen)?;
                        let expr = self.parse_expr()?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::Semi)?;
                        Ok(Stmt::BgpPathPrepend(expr))
                    }
                    "delete" => {
                        self.expect(Token::LParen)?;
                        let expr = self.parse_expr()?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::Semi)?;
                        Ok(Stmt::BgpPathDelete(expr))
                    }
                    "empty" => {
                        self.expect(Token::Semi)?;
                        Ok(Stmt::BgpPathEmpty)
                    }
                    _ => Err(DslError::Parse(format!(
                        "unsupported bgp_path method '{method}'"
                    ))),
                }
            }
            "bgp_community" => {
                self.expect(Token::Dot)?;
                let method = self.expect_ident()?;
                match method.as_str() {
                    "add" => {
                        self.expect(Token::LParen)?;
                        self.expect(Token::LParen)?;
                        let hi = self.expect_u16()?;
                        self.expect(Token::Comma)?;
                        let lo = self.expect_u16()?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::Semi)?;
                        Ok(Stmt::BgpCommunityAdd(hi, lo))
                    }
                    "delete" => {
                        self.expect(Token::LParen)?;
                        self.expect(Token::LParen)?;
                        let hi = self.parse_opt_u16()?;
                        self.expect(Token::Comma)?;
                        let lo = self.parse_opt_u16()?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::Semi)?;
                        Ok(Stmt::BgpCommunityDelete(CommPattern { hi, lo }))
                    }
                    "empty" => {
                        self.expect(Token::Semi)?;
                        Ok(Stmt::BgpCommunityEmpty)
                    }
                    _ => Err(DslError::Parse(format!(
                        "unsupported bgp_community method '{method}'"
                    ))),
                }
            }
            "bgp_large_community" => {
                self.expect(Token::Dot)?;
                let method = self.expect_ident()?;
                match method.as_str() {
                    "add" => {
                        self.expect(Token::LParen)?;
                        self.expect(Token::LParen)?;
                        let ga = self.expect_u32()?;
                        self.expect(Token::Comma)?;
                        let ld1 = self.expect_u32()?;
                        self.expect(Token::Comma)?;
                        let ld2 = self.expect_u32()?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::Semi)?;
                        Ok(Stmt::BgpLargeCommunityAdd(ga, ld1, ld2))
                    }
                    "delete" => {
                        self.expect(Token::LParen)?;
                        self.expect(Token::LParen)?;
                        let ga = self.parse_opt_u32()?;
                        self.expect(Token::Comma)?;
                        let ld1 = self.parse_opt_u32()?;
                        self.expect(Token::Comma)?;
                        let ld2 = self.parse_opt_u32()?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::Semi)?;
                        Ok(Stmt::BgpLargeCommunityDelete(LargeCommPattern {
                            ga,
                            ld1,
                            ld2,
                        }))
                    }
                    "empty" => {
                        self.expect(Token::Semi)?;
                        Ok(Stmt::BgpLargeCommunityEmpty)
                    }
                    _ => Err(DslError::Parse(format!(
                        "unsupported bgp_large_community method '{method}'"
                    ))),
                }
            }
            "bgp_ext_community" => {
                self.expect(Token::Dot)?;
                let method = self.expect_ident()?;
                match method.as_str() {
                    "add" => {
                        self.expect(Token::LParen)?;
                        self.expect(Token::LParen)?;
                        let ec = self.parse_ext_comm_inner()?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::Semi)?;
                        match ec.iter().find_map(ExtCommunityPattern::single) {
                            Some(community) => Ok(Stmt::BgpExtCommunityAdd(community)),
                            None => Err(DslError::Parse("cannot add a community with '*'".into())),
                        }
                    }
                    "delete" => {
                        self.expect(Token::LParen)?;
                        self.expect(Token::LParen)?;
                        let ec = self.parse_ext_comm_inner()?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::RParen)?;
                        self.expect(Token::Semi)?;
                        Ok(Stmt::BgpExtCommunityDelete(ec.into()))
                    }
                    "empty" => {
                        self.expect(Token::Semi)?;
                        Ok(Stmt::BgpExtCommunityEmpty)
                    }
                    _ => Err(DslError::Parse(format!(
                        "unsupported bgp_ext_community method '{method}'"
                    ))),
                }
            }
            other => {
                if self.peek() == Some(&Token::LParen) {
                    let args = self.parse_call_args()?;
                    self.expect(Token::Semi)?;
                    Ok(Stmt::Call {
                        name: other.to_string(),
                        args,
                    })
                } else if self.peek() == Some(&Token::Eq) && self.is_local(other) {
                    self.next();
                    let expr = self.parse_expr()?;
                    self.expect(Token::Semi)?;
                    Ok(Stmt::SetLocal(other.to_string(), expr))
                } else {
                    Err(DslError::Parse(format!("unknown statement '{other}'")))
                }
            }
        }
    }

    fn parse_dest_kind(&mut self) -> Result<DestKind, DslError> {
        let id = self.expect_ident()?;
        match id.as_str() {
            "RTD_UNICAST" | "RTD_ROUTER" => Ok(DestKind::Unicast),
            "RTD_BLACKHOLE" => Ok(DestKind::Blackhole),
            "RTD_UNREACHABLE" => Ok(DestKind::Unreachable),
            "RTD_PROHIBIT" => Ok(DestKind::Prohibit),
            other => Err(DslError::Parse(format!("unknown route dest '{other}'"))),
        }
    }

    /// Parses a `case` arm body: either `{ ... }` or one or more statements up to the next
    /// case label (`<label>:`, `else:`) or closing `}`.
    fn parse_case_arm_body(&mut self) -> Result<Vec<Stmt>, DslError> {
        if self.peek() == Some(&Token::LBrace) {
            return self.parse_block_or_single();
        }
        let mut stmts = Vec::new();
        while self.peek().is_some() && self.peek() != Some(&Token::RBrace) {
            if self.peek() == Some(&Token::Semi) {
                self.next();
                continue;
            }
            if self.is_case_label_ahead() {
                break;
            }
            stmts.push(self.parse_stmt()?);
        }
        Ok(stmts)
    }

    /// Lookahead check for whether the current position starts a new `case` arm label (`else:` or `<expr>, ...:`).
    fn is_case_label_ahead(&self) -> bool {
        if matches!(self.peek(), Some(Token::Ident(s)) if s == "else")
            && self.peek_at(1) == Some(&Token::Colon)
        {
            return true;
        }
        // REV-23: Statement keywords can never start a `case` arm label; without this guard,
        // `if cond then { ... }` (which has no trailing `;`) would scan past `{ ... }` into
        // the `:` of the next case arm!
        if matches!(
            self.peek(),
            Some(Token::Ident(s))
                if matches!(
                    s.as_str(),
                    "if" | "case" | "accept" | "reject" | "return" | "print" | "printn"
                )
        ) {
            return false;
        }
        let mut depth = 0usize;
        let mut offset = 0usize;
        while let Some(tok) = self.peek_at(offset) {
            match tok {
                // `{` at top level begins a statement block (e.g. `if ... then {`), never a case label
                Token::LBrace if depth == 0 => return false,
                Token::LParen | Token::LBracket | Token::LBrace => depth += 1,
                Token::RParen | Token::RBracket | Token::RBrace => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                }
                Token::Colon if depth == 0 => return true,
                Token::Semi if depth == 0 => return false,
                _ => {}
            }
            offset += 1;
        }
        false
    }

    fn parse_expr(&mut self) -> Result<Expr, DslError> {
        self.parse_logical()
    }

    /// `&&` and `||` have equal precedence and are left-associative.
    fn parse_logical(&mut self) -> Result<Expr, DslError> {
        let first = self.parse_unary()?;
        let mut height = self.height;
        let mut rest = Vec::new();
        loop {
            let operator = match self.peek() {
                Some(Token::AndAnd) => Logic::And,
                Some(Token::OrOr) => Logic::Or,
                _ => break,
            };
            self.next();
            rest.push((operator, self.parse_unary()?));
            height = height.max(self.height);
        }
        if rest.is_empty() {
            return Ok(first);
        }
        self.join(height)?;
        Ok(Expr::Logic(Box::new(first), rest))
    }

    fn parse_unary(&mut self) -> Result<Expr, DslError> {
        self.nested(|parser| {
            if parser.peek() != Some(&Token::Bang) {
                return parser.parse_comparison();
            }
            parser.next();
            let inner = parser.parse_unary()?;
            parser.join(0)?;
            Ok(Expr::Not(Box::new(inner)))
        })
    }

    fn parse_comparison(&mut self) -> Result<Expr, DslError> {
        let left = self.parse_additive()?;
        let op = match self.peek() {
            Some(Token::EqEq) | Some(Token::Eq) => {
                self.next();
                "=="
            }
            Some(Token::BangEq) => {
                self.next();
                "!="
            }
            Some(Token::Lt) => {
                self.next();
                "<"
            }
            Some(Token::Le) => {
                self.next();
                "<="
            }
            Some(Token::Gt) => {
                self.next();
                ">"
            }
            Some(Token::Ge) => {
                self.next();
                ">="
            }
            Some(Token::Tilde) => {
                self.next();
                "~"
            }
            Some(Token::BangTilde) => {
                self.next();
                "!~"
            }
            _ => return Ok(left),
        };
        let height = self.height;
        let right = self.parse_unary()?;
        self.join(height)?;
        Ok(match op {
            "==" => Expr::Eq(Box::new(left), Box::new(right)),
            "!=" => Expr::Ne(Box::new(left), Box::new(right)),
            "<" => Expr::Lt(Box::new(left), Box::new(right)),
            "<=" => Expr::Le(Box::new(left), Box::new(right)),
            ">" => Expr::Gt(Box::new(left), Box::new(right)),
            ">=" => Expr::Ge(Box::new(left), Box::new(right)),
            "~" => Expr::Match(Box::new(left), Box::new(right)),
            "!~" => Expr::NotMatch(Box::new(left), Box::new(right)),
            _ => unreachable!(),
        })
    }

    fn parse_additive(&mut self) -> Result<Expr, DslError> {
        let mut left = self.parse_multiplicative()?;
        loop {
            match self.peek() {
                Some(Token::Plus) => {
                    self.next();
                    let height = self.height;
                    let right = self.parse_multiplicative()?;
                    self.join(height)?;
                    left = Expr::Add(Box::new(left), Box::new(right));
                }
                Some(Token::Minus) => {
                    self.next();
                    let height = self.height;
                    let right = self.parse_multiplicative()?;
                    self.join(height)?;
                    left = Expr::Sub(Box::new(left), Box::new(right));
                }
                _ => break,
            }
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, DslError> {
        let mut left = self.parse_primary()?;
        loop {
            let operator = match self.peek() {
                Some(Token::Star) => Expr::Mul,
                Some(Token::Slash) => Expr::Div,
                _ => return Ok(left),
            };
            self.next();
            let height = self.height;
            let right = self.parse_primary()?;
            self.join(height)?;
            left = operator(Box::new(left), Box::new(right));
        }
    }

    /// Parses a parenthesized tuple literal `(a, b)`, `(a, b, c)`, `(rt, a, b)` or grouped expr `(expr)`.
    fn parse_paren_expr_or_tuple(&mut self) -> Result<Expr, DslError> {
        // Extended community literal: `(rt, ...)`, `(ro, ...)` or `(ovs, ...)`
        if matches!(self.peek(), Some(Token::Ident(s)) if matches!(s.as_str(), "rt" | "ro" | "ovs" | "color" | "link_bandwidth" | "link_bandwidth_transitive"))
            && self.peek_at(1) == Some(&Token::Comma)
        {
            let ec = self.parse_ext_comm_inner()?;
            self.expect(Token::RParen)?;
            return Ok(Expr::ExtComm(ec.into()));
        }

        // Standard or Large community literal: `(int|*, int|*)` or `(int|*, int|*, int|*)`
        if matches!(self.peek(), Some(Token::Int(_)) | Some(Token::Star))
            && self.peek_at(1) == Some(&Token::Comma)
        {
            let first = self.parse_opt_u32()?;
            self.expect(Token::Comma)?;
            let second = self.parse_opt_u32()?;
            if self.peek() == Some(&Token::Comma) {
                self.next();
                let third = self.parse_opt_u32()?;
                self.expect(Token::RParen)?;
                return Ok(Expr::LargeCommTriple(LargeCommPattern {
                    ga: first,
                    ld1: second,
                    ld2: third,
                }));
            }
            self.expect(Token::RParen)?;
            let hi = match first {
                None => None,
                Some(v) if v <= u32::from(u16::MAX) => Some(v as u16),
                Some(v) => {
                    return Err(DslError::Parse(format!(
                        "standard community upper value {v} exceeds u16::MAX"
                    )));
                }
            };
            let lo = match second {
                None => None,
                Some(v) if v <= u32::from(u16::MAX) => Some(v as u16),
                Some(v) => {
                    return Err(DslError::Parse(format!(
                        "standard community lower value {v} exceeds u16::MAX"
                    )));
                }
            };
            return Ok(Expr::CommPair(CommPattern { hi, lo }));
        }

        let expr = self.parse_expr()?;
        self.expect(Token::RParen)?;
        Ok(expr)
    }

    fn parse_bracket_set(&mut self) -> Result<Expr, DslError> {
        if self.peek() == Some(&Token::RBracket) {
            self.next();
            return Ok(Expr::PrefixSet(Arc::from([])));
        }

        match self.peek() {
            Some(Token::Prefix(_)) => {
                let mut matchers = Vec::new();
                while self.peek().is_some() && self.peek() != Some(&Token::RBracket) {
                    let net = match self.next() {
                        Some(Token::Prefix(n)) => n,
                        other => {
                            return Err(DslError::Parse(format!(
                                "expected prefix inside [...], got {other:?}"
                            )));
                        }
                    };
                    let max_bits = match net {
                        NetAddr::V4(_) => 32,
                        NetAddr::V6(_) | NetAddr::V6From(..) => 128,
                    };
                    let plen = net.prefix_len();
                    // Prefix lengths that a modifier allows:
                    //   px/len+        => {len, max}
                    //   px/len-        => {0, len}
                    //   px/len{lo, hi} => 0 <= lo <= hi <= max
                    let (min_len, max_len) = match self.peek() {
                        Some(Token::Plus) => {
                            self.next();
                            (plen, max_bits)
                        }
                        Some(Token::Minus) => {
                            self.next();
                            (0, plen)
                        }
                        Some(Token::LBrace) => {
                            self.next();
                            let lo = self.expect_u16()?;
                            self.expect(Token::Comma)?;
                            let hi = self.expect_u16()?;
                            self.expect(Token::RBrace)?;
                            if lo > hi || hi > u16::from(max_bits) {
                                return Err(DslError::Parse(format!(
                                    "invalid prefix length range {{{lo},{hi}}} for {net} (must satisfy 0 <= lo <= hi <= {max_bits})"
                                )));
                            }
                            (lo as u8, hi as u8)
                        }
                        _ => (plen, plen),
                    };
                    matchers.push(PrefixMatcher {
                        net,
                        min_len,
                        max_len,
                    });
                    if self.peek() == Some(&Token::Comma) {
                        self.next();
                    }
                }
                self.expect(Token::RBracket)?;
                Ok(Expr::PrefixSet(Arc::from(matchers)))
            }
            Some(Token::Ip(_)) => {
                let mut ips = Vec::new();
                while self.peek().is_some() && self.peek() != Some(&Token::RBracket) {
                    let ip = self.expect_ip()?;
                    ips.push(ip);
                    if self.peek() == Some(&Token::Comma) {
                        self.next();
                    }
                }
                self.expect(Token::RBracket)?;
                Ok(Expr::IpSet(Arc::from(ips)))
            }
            Some(Token::Ident(s)) if s.starts_with("RTS_") => {
                let mut sources = Vec::new();
                while self.peek().is_some() && self.peek() != Some(&Token::RBracket) {
                    let id = self.expect_ident()?;
                    let src = match id.as_str() {
                        "RTS_STATIC" => RouteSource::Static,
                        "RTS_DIRECT" | "RTS_DEVICE" => RouteSource::Direct,
                        "RTS_KERNEL" => RouteSource::Kernel,
                        "RTS_BGP" => RouteSource::Bgp,
                        "RTS_OSPF" => RouteSource::Ospf,
                        "RTS_PIPE" => RouteSource::Pipe,
                        "RTS_BABEL" => RouteSource::Babel,
                        "RTS_AGGREGATED" => RouteSource::Aggregated,
                        "RTS_RSVP" => RouteSource::Rsvp,
                        "RTS_RIP" => RouteSource::Rip,
                        "RTS_ISIS" => RouteSource::Isis,
                        "RTS_NHRP" => RouteSource::Nhrp,
                        "RTS_RIFT" => RouteSource::Rift,
                        other => {
                            return Err(DslError::Parse(format!(
                                "unknown route source '{other}' in set"
                            )));
                        }
                    };
                    sources.push(src);
                    if self.peek() == Some(&Token::Comma) {
                        self.next();
                    }
                }
                self.expect(Token::RBracket)?;
                Ok(Expr::SourceSet(Arc::from(sources)))
            }
            Some(Token::Int(_)) | Some(Token::Minus) => {
                let mut ranges = Vec::new();
                while self.peek().is_some() && self.peek() != Some(&Token::RBracket) {
                    let lo = self.parse_signed_int()?;
                    let hi = if self.peek() == Some(&Token::DotDot) {
                        self.next();
                        let end = self.parse_signed_int()?;
                        if lo > end {
                            return Err(DslError::Parse(format!(
                                "invalid integer range {lo}..{end} (lo > hi)"
                            )));
                        }
                        end
                    } else {
                        lo
                    };
                    ranges.push((lo, hi));
                    if self.peek() == Some(&Token::Comma) {
                        self.next();
                    }
                }
                self.expect(Token::RBracket)?;
                Ok(Expr::IntSet(Arc::from(ranges)))
            }
            Some(Token::LParen) => {
                // Determine community tuple kind from first element
                let mut pairs = Vec::new();
                let mut larges = Vec::new();
                let mut exts = Vec::new();
                while self.peek().is_some() && self.peek() != Some(&Token::RBracket) {
                    self.expect(Token::LParen)?;
                    match self.parse_paren_expr_or_tuple()? {
                        Expr::CommPair(p) => pairs.push(p),
                        Expr::LargeCommTriple(l) => larges.push(l),
                        Expr::ExtComm(e) => exts.extend_from_slice(&e),
                        other => {
                            return Err(DslError::Parse(format!(
                                "expected community tuple inside [...], got {other:?}"
                            )));
                        }
                    }
                    if self.peek() == Some(&Token::Comma) {
                        self.next();
                    }
                }
                self.expect(Token::RBracket)?;
                let kinds = usize::from(!pairs.is_empty())
                    + usize::from(!larges.is_empty())
                    + usize::from(!exts.is_empty());
                if kinds > 1 {
                    return Err(DslError::Parse(
                        "cannot mix standard, large, and extended communities in the same set"
                            .into(),
                    ));
                }
                if !exts.is_empty() {
                    Ok(Expr::ExtCommSet(Arc::from(exts)))
                } else if !larges.is_empty() {
                    Ok(Expr::LargeCommSet(Arc::from(larges)))
                } else {
                    Ok(Expr::CommSet(Arc::from(pairs)))
                }
            }
            other => Err(DslError::Parse(format!(
                "unexpected token inside [...]: {other:?}"
            ))),
        }
    }

    fn parse_signed_int(&mut self) -> Result<i64, DslError> {
        let neg = if self.peek() == Some(&Token::Minus) {
            self.next();
            true
        } else {
            false
        };
        match self.next() {
            Some(Token::Int(v)) => Ok(if neg { -v } else { v }),
            other => Err(DslError::Parse(format!("expected integer, got {other:?}"))),
        }
    }

    fn parse_var_ref(&mut self, id: &str) -> Result<VarRef, DslError> {
        match id {
            "net" => {
                if self.peek() == Some(&Token::Dot) {
                    self.next();
                    let field = self.expect_ident()?;
                    if field == "len" {
                        Ok(VarRef::NetLen)
                    } else {
                        Err(DslError::Parse(format!("unknown net field '{field}'")))
                    }
                } else {
                    Ok(VarRef::Net)
                }
            }
            "bgp_path" => {
                if self.peek() == Some(&Token::Dot) {
                    self.next();
                    let field = self.expect_ident()?;
                    match field.as_str() {
                        "len" => Ok(VarRef::BgpPathLen),
                        "first" => Ok(VarRef::BgpPathFirst),
                        "last" => Ok(VarRef::BgpPathLast),
                        "empty" => Ok(VarRef::BgpPathEmpty),
                        _ => Err(DslError::Parse(format!("unknown bgp_path field '{field}'"))),
                    }
                } else {
                    Ok(VarRef::BgpPath)
                }
            }
            "bgp_community" => {
                if self.peek() == Some(&Token::Dot) {
                    self.next();
                    let field = self.expect_ident()?;
                    match field.as_str() {
                        "len" => Ok(VarRef::BgpCommunityLen),
                        "empty" => Ok(VarRef::BgpCommunityEmpty),
                        _ => Err(DslError::Parse(format!(
                            "unknown bgp_community field '{field}'"
                        ))),
                    }
                } else {
                    Ok(VarRef::BgpCommunity)
                }
            }
            "bgp_large_community" => {
                if self.peek() == Some(&Token::Dot) {
                    self.next();
                    let field = self.expect_ident()?;
                    match field.as_str() {
                        "len" => Ok(VarRef::BgpLargeCommunityLen),
                        "empty" => Ok(VarRef::BgpLargeCommunityEmpty),
                        _ => Err(DslError::Parse(format!(
                            "unknown bgp_large_community field '{field}'"
                        ))),
                    }
                } else {
                    Ok(VarRef::BgpLargeCommunity)
                }
            }
            "bgp_ext_community" => {
                if self.peek() == Some(&Token::Dot) {
                    self.next();
                    let field = self.expect_ident()?;
                    match field.as_str() {
                        "len" => Ok(VarRef::BgpExtCommunityLen),
                        "empty" => Ok(VarRef::BgpExtCommunityEmpty),
                        _ => Err(DslError::Parse(format!(
                            "unknown bgp_ext_community field '{field}'"
                        ))),
                    }
                } else {
                    Ok(VarRef::BgpExtCommunity)
                }
            }
            "preference" => Ok(VarRef::Preference),
            "source" => Ok(VarRef::Source),
            "proto" => Ok(VarRef::Proto),
            "gw" => Ok(VarRef::Gw),
            "ifname" => Ok(VarRef::IfName),
            "from" => Ok(VarRef::From),
            "dest" => Ok(VarRef::Dest),
            "igp_metric" => Ok(VarRef::IgpMetric),
            "ospf_metric1" => Ok(VarRef::OspfMetric1),
            "ospf_metric2" => Ok(VarRef::OspfMetric2),
            "ospf_tag" => Ok(VarRef::OspfTag),
            "rip_metric" => Ok(VarRef::RipMetric),
            "rip_tag" => Ok(VarRef::RipTag),
            "isis_metric" => Ok(VarRef::IsisMetric),
            "isis_level" => Ok(VarRef::IsisLevel),
            "isis_tag" => Ok(VarRef::IsisTag),
            "rift_metric" => Ok(VarRef::RiftMetric),
            "rift_tag" => Ok(VarRef::RiftTag),
            "bgp_local_pref" => Ok(VarRef::BgpLocalPref),
            "bgp_med" => Ok(VarRef::BgpMed),
            "bgp_aigp" => Ok(VarRef::BgpAigp),
            "bgp_origin" => Ok(VarRef::BgpOrigin),
            "bgp_next_hop" => Ok(VarRef::BgpNextHop),
            "bgp_otc" => Ok(VarRef::BgpOtc),
            other => Err(DslError::Parse(format!("unknown identifier '{other}'"))),
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, DslError> {
        self.height = 0;
        match self.next() {
            Some(Token::LParen) => self.parse_paren_expr_or_tuple(),
            Some(Token::LBracket) => self.parse_bracket_set(),
            Some(Token::Minus) => match self.next() {
                Some(Token::Int(n)) => Ok(Expr::Int(-n)),
                other => Err(DslError::Parse(format!(
                    "expected integer after '-', got {other:?}"
                ))),
            },
            Some(Token::Int(n)) => Ok(Expr::Int(n)),
            Some(Token::Str(s)) => Ok(Expr::Str(s)),
            Some(Token::Ip(ip)) => Ok(Expr::Ip(ip)),
            Some(Token::Prefix(net)) => Ok(Expr::Net(net)),
            Some(Token::Ident(id)) => match id.as_str() {
                "true" => Ok(Expr::Bool(true)),
                "false" => Ok(Expr::Bool(false)),
                "ROA_VALID" | "BGPSEC_VALID" | "ASPA_VALID" => {
                    Ok(Expr::RoaStatus(RoaStatus::Valid))
                }
                "ROA_INVALID" | "BGPSEC_INVALID" | "ASPA_INVALID" => {
                    Ok(Expr::RoaStatus(RoaStatus::Invalid))
                }
                "ROA_UNKNOWN" | "BGPSEC_UNSIGNED" | "ASPA_UNKNOWN" => {
                    Ok(Expr::RoaStatus(RoaStatus::Unknown))
                }
                "RTS_STATIC" => Ok(Expr::Source(RouteSource::Static)),
                "RTS_DIRECT" | "RTS_DEVICE" => Ok(Expr::Source(RouteSource::Direct)),
                "RTS_KERNEL" => Ok(Expr::Source(RouteSource::Kernel)),
                "RTS_BGP" => Ok(Expr::Source(RouteSource::Bgp)),
                "RTS_OSPF" => Ok(Expr::Source(RouteSource::Ospf)),
                "RTS_PIPE" => Ok(Expr::Source(RouteSource::Pipe)),
                "RTS_BABEL" => Ok(Expr::Source(RouteSource::Babel)),
                "RTS_AGGREGATED" => Ok(Expr::Source(RouteSource::Aggregated)),
                "RTS_RSVP" => Ok(Expr::Source(RouteSource::Rsvp)),
                "RTS_RIP" => Ok(Expr::Source(RouteSource::Rip)),
                "RTS_ISIS" => Ok(Expr::Source(RouteSource::Isis)),
                "RTS_NHRP" => Ok(Expr::Source(RouteSource::Nhrp)),
                "RTS_RIFT" => Ok(Expr::Source(RouteSource::Rift)),
                "RTD_UNICAST" | "RTD_ROUTER" => Ok(Expr::DestKind(DestKind::Unicast)),
                "RTD_BLACKHOLE" => Ok(Expr::DestKind(DestKind::Blackhole)),
                "RTD_UNREACHABLE" => Ok(Expr::DestKind(DestKind::Unreachable)),
                "RTD_PROHIBIT" => Ok(Expr::DestKind(DestKind::Prohibit)),
                "ORIGIN_IGP" => Ok(Expr::Int(0)),
                "ORIGIN_EGP" => Ok(Expr::Int(1)),
                "ORIGIN_INCOMPLETE" => Ok(Expr::Int(2)),
                "bgpsec_check" => {
                    self.expect(Token::LParen)?;
                    self.expect(Token::RParen)?;
                    Ok(Expr::BgpsecCheck)
                }
                "aspa_check" | "aspa_check_upstream" | "aspa_check_downstream" => {
                    self.uses_records = true;
                    self.expect(Token::LParen)?;
                    self.expect(Token::RParen)?;
                    Ok(Expr::AspaCheck(match id.as_str() {
                        "aspa_check_upstream" => Some(Direction::Upstream),
                        "aspa_check_downstream" => Some(Direction::Downstream),
                        _ => None,
                    }))
                }
                "roa_check" => {
                    self.uses_records = true;
                    self.expect(Token::LParen)?;
                    if self.peek() == Some(&Token::RParen) {
                        self.next();
                        Ok(Expr::RoaCheck(None, None))
                    } else {
                        // `roa_check(table)` or `roa_check(table, net, asn)`
                        let table = self.expect_ident()?;
                        self.roa_tables.push(table.clone());
                        if self.peek() == Some(&Token::RParen) {
                            self.next();
                            return Ok(Expr::RoaCheck(Some(table), None));
                        }
                        self.expect(Token::Comma)?;
                        let net_expr = self.parse_expr()?;
                        self.expect(Token::Comma)?;
                        let height = self.height;
                        let asn_expr = self.parse_expr()?;
                        self.join(height)?;
                        self.expect(Token::RParen)?;
                        let route = (Box::new(net_expr), Box::new(asn_expr));
                        Ok(Expr::RoaCheck(Some(table), Some(route)))
                    }
                }
                "defined" => {
                    self.expect(Token::LParen)?;
                    let inner_id = self.expect_ident()?;
                    let var = self.parse_var_ref(&inner_id)?;
                    self.expect(Token::RParen)?;
                    Ok(Expr::Defined(var))
                }
                other => {
                    if self.peek() == Some(&Token::LParen) {
                        let args = self.parse_call_args()?;
                        Ok(Expr::Call {
                            name: other.to_string(),
                            args,
                        })
                    } else if self.is_local(other) {
                        Ok(Expr::LocalVar(other.to_string()))
                    } else {
                        Ok(Expr::Var(self.parse_var_ref(other)?))
                    }
                }
            },
            other => Err(DslError::Parse(format!(
                "unexpected token in expression: {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Void,
    Bool(bool),
    Int(i64),
    Str(String),
    Ip(IpAddr),
    Net(NetAddr),
    AsPath(Vec<AsPathSegment>),
    Communities(Vec<(u16, u16)>),
    LargeCommunities(Vec<(u32, u32, u32)>),
    ExtCommunities(Vec<ExtCommunity>),
    CommPattern(CommPattern),
    LargeCommPattern(LargeCommPattern),
    Source(RouteSource),
    DestKind(DestKind),
    Roa(RoaStatus),
    PrefixSet(Arc<[PrefixMatcher]>),
    IntSet(Arc<[(i64, i64)]>),
    IpSet(Arc<[IpAddr]>),
    SourceSet(Arc<[RouteSource]>),
    CommSet(Arc<[CommPattern]>),
    LargeCommSet(Arc<[LargeCommPattern]>),
    ExtCommSet(Arc<[ExtCommunityPattern]>),
}

fn validate_expr_calls(
    expr: &Expr,
    functions: &HashMap<String, FunctionDef>,
) -> Result<(), DslError> {
    match expr {
        Expr::Call { name, args } => {
            let Some(fdef) = functions.get(name) else {
                return Err(DslError::Parse(format!(
                    "call to undefined filter function '{name}'"
                )));
            };
            if args.len() != fdef.params.len() {
                return Err(DslError::Parse(format!(
                    "function '{name}' expects {} argument(s), got {}",
                    fdef.params.len(),
                    args.len()
                )));
            }
            for a in args {
                validate_expr_calls(a, functions)?;
            }
            Ok(())
        }
        Expr::RoaCheck(_, Some((n, a))) => {
            validate_expr_calls(n, functions)?;
            validate_expr_calls(a, functions)
        }
        Expr::Not(e) => validate_expr_calls(e, functions),
        Expr::Logic(first, rest) => {
            validate_expr_calls(first, functions)?;
            for (_, next) in rest {
                validate_expr_calls(next, functions)?;
            }
            Ok(())
        }
        Expr::Add(a, b)
        | Expr::Sub(a, b)
        | Expr::Mul(a, b)
        | Expr::Div(a, b)
        | Expr::Eq(a, b)
        | Expr::Ne(a, b)
        | Expr::Lt(a, b)
        | Expr::Le(a, b)
        | Expr::Gt(a, b)
        | Expr::Ge(a, b)
        | Expr::Match(a, b)
        | Expr::NotMatch(a, b) => {
            validate_expr_calls(a, functions)?;
            validate_expr_calls(b, functions)
        }
        _ => Ok(()),
    }
}

fn validate_stmts_calls(
    stmts: &[Stmt],
    functions: &HashMap<String, FunctionDef>,
) -> Result<(), DslError> {
    for stmt in stmts {
        match stmt {
            Stmt::Call { name, args } => {
                let Some(fdef) = functions.get(name) else {
                    return Err(DslError::Parse(format!(
                        "call to undefined filter function '{name}'"
                    )));
                };
                if args.len() != fdef.params.len() {
                    return Err(DslError::Parse(format!(
                        "function '{name}' expects {} argument(s), got {}",
                        fdef.params.len(),
                        args.len()
                    )));
                }
                for a in args {
                    validate_expr_calls(a, functions)?;
                }
            }
            Stmt::SetLocal(_, e)
            | Stmt::SetPref(e)
            | Stmt::SetIgpMetric(e)
            | Stmt::SetOspfMetric1(e)
            | Stmt::SetOspfMetric2(e)
            | Stmt::SetOspfTag(e)
            | Stmt::SetRipMetric(e)
            | Stmt::SetRipTag(e)
            | Stmt::SetIsisMetric(e)
            | Stmt::SetIsisLevel(e)
            | Stmt::SetIsisTag(e)
            | Stmt::SetRiftMetric(e)
            | Stmt::SetRiftTag(e)
            | Stmt::SetBgpLocalPref(e)
            | Stmt::SetBgpMed(e)
            | Stmt::SetBgpAigp(e)
            | Stmt::SetBgpOrigin(e)
            | Stmt::BgpPathPrepend(e)
            | Stmt::BgpPathDelete(e)
            | Stmt::Return(Some(e)) => validate_expr_calls(e, functions)?,
            Stmt::Print(exprs) => {
                for e in exprs {
                    validate_expr_calls(e, functions)?;
                }
            }
            Stmt::If { arms, else_body } => {
                for (cond, body) in arms {
                    validate_expr_calls(cond, functions)?;
                    validate_stmts_calls(body, functions)?;
                }
                validate_stmts_calls(else_body, functions)?;
            }
            Stmt::Case {
                expr,
                arms,
                else_body,
            } => {
                validate_expr_calls(expr, functions)?;
                for (keys, body) in arms {
                    for k in keys {
                        validate_expr_calls(k, functions)?;
                    }
                    validate_stmts_calls(body, functions)?;
                }
                validate_stmts_calls(else_body, functions)?;
            }
            _ => {}
        }
    }
    Ok(())
}

const MAX_CALL_DEPTH: usize = 32;

struct ExecCtx<'a> {
    route: &'a mut RouteEntry,
    /// Only if the last route had the same attributes
    memo: Option<&'a mut Memo>,
    action: Option<FilterAction>,
    depth: usize,
}

enum StmtOutcome {
    Continue,
    Return(Value),
    Terminated(FilterAction),
}

/// Compiled filter ready for fast execution on every route.
pub struct DslFilter {
    name: String,
    functions: HashMap<String, FunctionDef>,
    stmts: Vec<Stmt>,
    default_action: FilterAction,
    roa_table: Option<RoaTable>,
    roa_tables: Vec<String>,
    uses_records: bool,
}

impl DslFilter {
    /// The ROA tables that the filter and the functions that come with it name
    pub fn roa_tables(&self) -> &[String] {
        &self.roa_tables
    }

    pub fn compile(
        name: impl Into<String>,
        script: &str,
        default_action: FilterAction,
        roa_table: Option<RoaTable>,
    ) -> Result<Self, DslError> {
        let at = |offset: usize, msg: String| DslError::At {
            line: script.as_bytes()[..offset]
                .iter()
                .filter(|b| **b == b'\n')
                .count()
                + 1,
            msg,
        };
        let (tokens, offsets) = tokenize(script).map_err(|e| match e {
            DslError::Lex { pos, msg } => at(pos, msg),
            other => other,
        })?;
        let mut parser = Parser::new(tokens);
        let stmts = parser.parse_program().map_err(|e| {
            // The parser has usually just consumed the offending token.
            let last = parser
                .pos
                .saturating_sub(1)
                .min(offsets.len().saturating_sub(1));
            match (e, offsets.get(last)) {
                (DslError::Parse(msg), Some(&offset)) => at(offset, msg),
                (other, _) => other,
            }
        })?;
        // P0-7: Validate all function calls and argument arities at compile time
        for fdef in parser.functions.values() {
            validate_stmts_calls(&fdef.body, &parser.functions)?;
        }
        validate_stmts_calls(&stmts, &parser.functions)?;
        Ok(Self {
            name: name.into(),
            functions: parser.functions,
            stmts,
            default_action,
            roa_table,
            roa_tables: parser.roa_tables,
            uses_records: parser.uses_records,
        })
    }

    pub fn into_arc(self) -> Arc<dyn RouteFilter> {
        Arc::new(self)
    }

    /// Only routes from other ASes can be checked.
    fn check_path(&self, route: &RouteEntry, direction: Option<Direction>) -> RoaStatus {
        let attrs = &route.attrs.ext_attrs;
        let is_external = attrs.get(&ExtAttrKey::BgpIsEbgp) == Some(&ExtAttrValue::Bool(true));
        let (Some(roas), Some(ExtAttrValue::AsPath(path)), true) = (
            &self.roa_table,
            attrs.get(&ExtAttrKey::BgpAsPath),
            is_external,
        ) else {
            return RoaStatus::Unknown;
        };
        let number = |key| match attrs.get(&key) {
            Some(ExtAttrValue::U32(n)) => Some(*n),
            _ => None,
        };
        let role = number(ExtAttrKey::BgpOwnRole).and_then(|role| BgpRole::from_u8(role as u8));
        // Without a role, the neighbor may do whatever a provider may.
        let direction = direction.unwrap_or(match role {
            None | Some(BgpRole::Customer) => Direction::Downstream,
            Some(_) => Direction::Upstream,
        });
        // Route servers do not add their own AS.
        let neighbor = number(ExtAttrKey::BgpPeerAs).filter(|_| role != Some(BgpRole::RsClient));
        roas.check_path(path, neighbor, direction)
    }

    fn runtime_error(&self, ctx: &mut ExecCtx<'_>, msg: impl std::fmt::Display) {
        if ctx.action.is_none() {
            tracing::warn!(filter = %self.name, prefix = %ctx.route.prefix, "filter runtime error: {msg}");
            ctx.action = Some(FilterAction::Reject);
        }
    }

    fn eval_u32_checked(
        &self,
        attr: &str,
        max: u32,
        expr: &Expr,
        ctx: &mut ExecCtx<'_>,
        env: &mut HashMap<String, Value>,
    ) -> Option<u32> {
        let v = self.eval_expr(expr, ctx, env);
        if ctx.action.is_some() {
            return None;
        }
        match v {
            Value::Int(n) if n >= 0 && n <= i64::from(max) => Some(n as u32),
            Value::Int(n) => {
                self.runtime_error(ctx, format!("{attr} value {n} out of range 0..={max}"));
                None
            }
            other => {
                self.runtime_error(ctx, format!("{attr} expects integer, got {other:?}"));
                None
            }
        }
    }

    fn call_function(
        &self,
        name: &str,
        args: &[Expr],
        ctx: &mut ExecCtx<'_>,
        caller_env: &mut HashMap<String, Value>,
    ) -> Value {
        if ctx.depth >= MAX_CALL_DEPTH {
            self.runtime_error(
                ctx,
                format!("call recursion depth limit ({MAX_CALL_DEPTH}) exceeded calling '{name}'"),
            );
            return Value::Void;
        }
        let Some(fdef) = self.functions.get(name) else {
            self.runtime_error(ctx, format!("undefined filter function '{name}'"));
            return Value::Void;
        };
        if args.len() != fdef.params.len() {
            self.runtime_error(
                ctx,
                format!(
                    "function '{name}' expects {} arguments, got {}",
                    fdef.params.len(),
                    args.len()
                ),
            );
            return Value::Void;
        }
        let mut fn_env = HashMap::with_capacity(fdef.params.len());
        for (param, arg_expr) in fdef.params.iter().zip(args.iter()) {
            let val = self.eval_expr(arg_expr, ctx, caller_env);
            if ctx.action.is_some() {
                return Value::Void;
            }
            fn_env.insert(param.clone(), val);
        }
        ctx.depth += 1;
        let outcome = self.exec_stmts(&fdef.body, ctx, &mut fn_env);
        ctx.depth -= 1;
        match outcome {
            StmtOutcome::Return(v) => v,
            StmtOutcome::Terminated(act) => {
                ctx.action = Some(act);
                Value::Void
            }
            StmtOutcome::Continue => Value::Void,
        }
    }

    fn exec_stmts(
        &self,
        stmts: &[Stmt],
        ctx: &mut ExecCtx<'_>,
        env: &mut HashMap<String, Value>,
    ) -> StmtOutcome {
        // Changes that follow each other count as one step for the memo. `end` is after the last.
        let mut end = 0;
        let mut before = None;
        for (i, stmt) in stmts.iter().enumerate() {
            if let Some(act) = ctx.action {
                return StmtOutcome::Terminated(act);
            }
            if i >= end
                && let Some(memo) = &ctx.memo
                && let Some(is_plain) = stmt.is_plain_change()
            {
                let is_next = |stmt: &&Stmt| stmt.is_plain_change() == Some(true);
                end = i + stmts[i..].iter().take_while(is_next).count();
                if !is_plain {
                    // From here on, the attributes are other ones each time.
                    ctx.memo = None;
                } else if let Some(after) = memo.find(step_of(stmt), &ctx.route.attrs) {
                    ctx.route.attrs = Arc::clone(after);
                } else {
                    before = Some((step_of(stmt), Arc::clone(&ctx.route.attrs)));
                }
            }
            if i < end && before.is_none() {
                continue;
            }
            match stmt {
                Stmt::Accept(msg) => {
                    if let Some(m) = msg {
                        tracing::info!(filter = %self.name, prefix = %ctx.route.prefix, "{m}");
                    }
                    ctx.action = Some(FilterAction::Accept);
                    return StmtOutcome::Terminated(FilterAction::Accept);
                }
                Stmt::Reject(msg) => {
                    if let Some(m) = msg {
                        tracing::info!(filter = %self.name, prefix = %ctx.route.prefix, "{m}");
                    }
                    ctx.action = Some(FilterAction::Reject);
                    return StmtOutcome::Terminated(FilterAction::Reject);
                }
                Stmt::Return(opt_expr) => {
                    let v = match opt_expr {
                        Some(e) => self.eval_expr(e, ctx, env),
                        None => Value::Void,
                    };
                    if let Some(act) = ctx.action {
                        return StmtOutcome::Terminated(act);
                    }
                    return StmtOutcome::Return(v);
                }
                Stmt::SetLocal(name, expr) => {
                    let v = self.eval_expr(expr, ctx, env);
                    if let Some(act) = ctx.action {
                        return StmtOutcome::Terminated(act);
                    }
                    env.insert(name.clone(), v);
                }
                Stmt::Call { name, args } => {
                    let _ = self.call_function(name, args, ctx, env);
                    if let Some(act) = ctx.action {
                        return StmtOutcome::Terminated(act);
                    }
                }
                Stmt::Print(exprs) => {
                    let mut parts = Vec::with_capacity(exprs.len());
                    for e in exprs {
                        let v = self.eval_expr(e, ctx, env);
                        if let Some(act) = ctx.action {
                            return StmtOutcome::Terminated(act);
                        }
                        parts.push(format_dsl_value(&v));
                    }
                    tracing::info!(filter = %self.name, prefix = %ctx.route.prefix, "{}", parts.join(" "));
                }
                Stmt::SetPref(expr) => {
                    if let Some(v) =
                        self.eval_u32_checked("preference", u32::from(u16::MAX), expr, ctx, env)
                    {
                        ctx.route.attrs_mut().preference = v as u16;
                    }
                }
                Stmt::SetIgpMetric(expr) => {
                    if let Some(v) = self.eval_u32_checked("igp_metric", u32::MAX, expr, ctx, env) {
                        ctx.route.attrs_mut().igp_metric = Some(v);
                    }
                }
                Stmt::SetOspfMetric1(expr) => {
                    if let Some(v) =
                        self.eval_u32_checked("ospf_metric1", 0x00FF_FFFF, expr, ctx, env)
                    {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::OspfMetric1, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetOspfMetric2(expr) => {
                    if let Some(v) =
                        self.eval_u32_checked("ospf_metric2", 0x00FF_FFFF, expr, ctx, env)
                    {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::OspfMetric2, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetOspfTag(expr) => {
                    if let Some(v) = self.eval_u32_checked("ospf_tag", u32::MAX, expr, ctx, env) {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::OspfTag, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetRipMetric(expr) => {
                    if let Some(v) = self.eval_u32_checked("rip_metric", 16, expr, ctx, env) {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::RipMetric, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetRipTag(expr) => {
                    if let Some(v) =
                        self.eval_u32_checked("rip_tag", u32::from(u16::MAX), expr, ctx, env)
                    {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::RipTag, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetIsisMetric(expr) => {
                    if let Some(v) = self.eval_u32_checked("isis_metric", u32::MAX, expr, ctx, env)
                    {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::IsisMetric, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetIsisLevel(expr) => {
                    if let Some(v) = self.eval_u32_checked("isis_level", 2, expr, ctx, env) {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::IsisLevel, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetIsisTag(expr) => {
                    if let Some(v) = self.eval_u32_checked("isis_tag", u32::MAX, expr, ctx, env) {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::IsisTag, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetRiftMetric(expr) => {
                    if let Some(v) = self.eval_u32_checked("rift_metric", u32::MAX, expr, ctx, env)
                    {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::RiftMetric, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetRiftTag(expr) => {
                    if let Some(v) = self.eval_u32_checked("rift_tag", u32::MAX, expr, ctx, env) {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::RiftTag, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetGw(ip) => {
                    ctx.route.attrs_mut().dest = RouteDest::Unicast(vec![Nexthop::via(*ip)].into());
                }
                Stmt::SetDest(kind) => {
                    let attrs = ctx.route.attrs_mut();
                    match kind {
                        DestKind::Blackhole => attrs.dest = RouteDest::Blackhole,
                        DestKind::Unreachable => attrs.dest = RouteDest::Unreachable,
                        DestKind::Prohibit => attrs.dest = RouteDest::Prohibit,
                        DestKind::Unicast => {}
                    }
                }
                Stmt::SetBgpLocalPref(expr) => {
                    if let Some(v) =
                        self.eval_u32_checked("bgp_local_pref", u32::MAX, expr, ctx, env)
                    {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::BgpLocalPref, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetBgpMed(expr) => {
                    if let Some(v) = self.eval_u32_checked("bgp_med", u32::MAX, expr, ctx, env) {
                        let ext = &mut ctx.route.attrs_mut().ext_attrs;
                        // REV-10 / REV-29: Mark MED as explicitly set by filter; cleared on RIB
                        // import so only export-filter assignments propagate MED on regular eBGP.
                        ext.remove(&ExtAttrKey::BgpMedExternal);
                        ext.insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(v));
                        ext.insert(ExtAttrKey::BgpMedExplicit, ExtAttrValue::Bool(true));
                    }
                }
                Stmt::SetBgpAigp(expr) => {
                    if let Some(v) = self.eval_u32_checked("bgp_aigp", u32::MAX, expr, ctx, env) {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::BgpAigp, ExtAttrValue::U64(v.into()));
                    }
                }
                Stmt::SetBgpOrigin(expr) => {
                    if let Some(v) = self.eval_u32_checked("bgp_origin", 2, expr, ctx, env) {
                        ctx.route
                            .attrs_mut()
                            .ext_attrs
                            .insert(ExtAttrKey::BgpOrigin, ExtAttrValue::U32(v));
                    }
                }
                Stmt::SetBgpNextHop(ip) => {
                    let ext = &mut ctx.route.attrs_mut().ext_attrs;
                    ext.insert(ExtAttrKey::BgpNextHop, ExtAttrValue::Ip(*ip));
                    ext.insert(ExtAttrKey::BgpNextHopExplicit, ExtAttrValue::Bool(true));
                }
                Stmt::BgpPathPrepend(expr) => {
                    if let Some(asn) =
                        self.eval_u32_checked("bgp_path.prepend", u32::MAX, expr, ctx, env)
                    {
                        let attrs = ctx.route.attrs_mut();
                        match attrs.ext_attrs.get_mut(&ExtAttrKey::BgpAsPath) {
                            Some(ExtAttrValue::AsPath(path)) => as_path_prepend(path, asn),
                            _ => {
                                attrs.ext_attrs.insert(
                                    ExtAttrKey::BgpAsPath,
                                    ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![
                                        asn,
                                    ])]),
                                );
                            }
                        }
                    }
                }
                Stmt::BgpPathDelete(expr) => {
                    let arg = self.eval_expr(expr, ctx, env);
                    if let Some(act) = ctx.action {
                        return StmtOutcome::Terminated(act);
                    }
                    match arg {
                        Value::Int(n) if n >= 0 && n <= i64::from(u32::MAX) => {
                            let asn = n as u32;
                            let attrs = ctx.route.attrs_mut();
                            if let Some(ExtAttrValue::AsPath(path)) =
                                attrs.ext_attrs.get_mut(&ExtAttrKey::BgpAsPath)
                            {
                                for seg in path.iter_mut() {
                                    seg.asns_mut().retain(|&a| a != asn);
                                }
                                path.retain(|s| !s.asns().is_empty());
                            }
                        }
                        Value::IntSet(ranges) => {
                            let attrs = ctx.route.attrs_mut();
                            if let Some(ExtAttrValue::AsPath(path)) =
                                attrs.ext_attrs.get_mut(&ExtAttrKey::BgpAsPath)
                            {
                                for seg in path.iter_mut() {
                                    seg.asns_mut().retain(|&a| {
                                        let ai = i64::from(a);
                                        !ranges.iter().any(|&(lo, hi)| ai >= lo && ai <= hi)
                                    });
                                }
                                path.retain(|s| !s.asns().is_empty());
                            }
                        }
                        other => {
                            self.runtime_error(
                                ctx,
                                format!("bgp_path.delete expects ASN or int set, got {other:?}"),
                            );
                        }
                    }
                }
                Stmt::BgpPathEmpty => {
                    ctx.route
                        .attrs_mut()
                        .ext_attrs
                        .insert(ExtAttrKey::BgpAsPath, ExtAttrValue::AsPath(Vec::new()));
                }
                Stmt::BgpCommunityAdd(hi, lo) => {
                    let attrs = ctx.route.attrs_mut();
                    match attrs.ext_attrs.get_mut(&ExtAttrKey::BgpCommunity) {
                        Some(ExtAttrValue::Communities(comms)) => {
                            if !comms.contains(&(*hi, *lo)) {
                                comms.push((*hi, *lo));
                            }
                        }
                        _ => {
                            attrs.ext_attrs.insert(
                                ExtAttrKey::BgpCommunity,
                                ExtAttrValue::Communities(vec![(*hi, *lo)]),
                            );
                        }
                    }
                }
                Stmt::BgpCommunityDelete(pat) => {
                    if let Some(ExtAttrValue::Communities(comms)) = ctx
                        .route
                        .attrs_mut()
                        .ext_attrs
                        .get_mut(&ExtAttrKey::BgpCommunity)
                    {
                        comms.retain(|c| !pat.matches(*c));
                    }
                }
                Stmt::BgpCommunityEmpty => {
                    ctx.route
                        .attrs_mut()
                        .ext_attrs
                        .remove(&ExtAttrKey::BgpCommunity);
                }
                Stmt::BgpLargeCommunityAdd(ga, ld1, ld2) => {
                    let attrs = ctx.route.attrs_mut();
                    match attrs.ext_attrs.get_mut(&ExtAttrKey::BgpLargeCommunity) {
                        Some(ExtAttrValue::LargeCommunities(comms)) => {
                            if !comms.contains(&(*ga, *ld1, *ld2)) {
                                comms.push((*ga, *ld1, *ld2));
                            }
                        }
                        _ => {
                            attrs.ext_attrs.insert(
                                ExtAttrKey::BgpLargeCommunity,
                                ExtAttrValue::LargeCommunities(vec![(*ga, *ld1, *ld2)]),
                            );
                        }
                    }
                }
                Stmt::BgpLargeCommunityDelete(pat) => {
                    if let Some(ExtAttrValue::LargeCommunities(comms)) = ctx
                        .route
                        .attrs_mut()
                        .ext_attrs
                        .get_mut(&ExtAttrKey::BgpLargeCommunity)
                    {
                        comms.retain(|c| !pat.matches(*c));
                    }
                }
                Stmt::BgpLargeCommunityEmpty => {
                    ctx.route
                        .attrs_mut()
                        .ext_attrs
                        .remove(&ExtAttrKey::BgpLargeCommunity);
                }
                Stmt::BgpExtCommunityAdd(community) => {
                    let attrs = ctx.route.attrs_mut();
                    let mut all = attrs.ext_communities();
                    if !all.contains(community) {
                        all.push(*community);
                        attrs.set_ext_communities(all);
                    }
                }
                Stmt::BgpExtCommunityDelete(patterns) => {
                    let attrs = ctx.route.attrs_mut();
                    let mut all = attrs.ext_communities();
                    all.retain(|c| !patterns.iter().any(|p| p.matches(c)));
                    attrs.set_ext_communities(all);
                }
                Stmt::BgpExtCommunityEmpty => {
                    ctx.route.attrs_mut().set_ext_communities([]);
                }
                Stmt::If { arms, else_body } => {
                    let mut branch = else_body;
                    for (cond, body) in arms {
                        let is_met = self.eval_bool(cond, ctx, env);
                        if let Some(act) = ctx.action {
                            return StmtOutcome::Terminated(act);
                        }
                        if is_met {
                            branch = body;
                            break;
                        }
                    }
                    match self.exec_stmts(branch, ctx, env) {
                        StmtOutcome::Continue => {}
                        other => return other,
                    }
                }
                Stmt::Case {
                    expr,
                    arms,
                    else_body,
                } => {
                    let val = self.eval_expr(expr, ctx, env);
                    if let Some(act) = ctx.action {
                        return StmtOutcome::Terminated(act);
                    }
                    let mut matched = false;
                    for (keys, body) in arms {
                        let mut arm_hit = false;
                        for k in keys {
                            let kv = self.eval_expr(k, ctx, env);
                            if let Some(act) = ctx.action {
                                return StmtOutcome::Terminated(act);
                            }
                            if val == kv || self.eval_match(&val, &kv).unwrap_or(false) {
                                arm_hit = true;
                                break;
                            }
                        }
                        if arm_hit {
                            matched = true;
                            match self.exec_stmts(body, ctx, env) {
                                StmtOutcome::Continue => {}
                                other => return other,
                            }
                            break;
                        }
                    }
                    if !matched {
                        match self.exec_stmts(else_body, ctx, env) {
                            StmtOutcome::Continue => {}
                            other => return other,
                        }
                    }
                }
            }
            if i + 1 == end
                && let Some((step, before)) = before.take()
                && let (Some(memo), None) = (&mut ctx.memo, ctx.action)
            {
                memo.add(step, before, &mut ctx.route.attrs);
            }
        }
        StmtOutcome::Continue
    }

    fn eval_bool(
        &self,
        expr: &Expr,
        ctx: &mut ExecCtx<'_>,
        env: &mut HashMap<String, Value>,
    ) -> bool {
        matches!(self.eval_expr(expr, ctx, env), Value::Bool(true))
    }

    fn is_var_defined(&self, var: VarRef, route: &RouteEntry) -> bool {
        match var {
            VarRef::Net
            | VarRef::NetLen
            | VarRef::Preference
            | VarRef::Source
            | VarRef::Proto
            | VarRef::Dest => true,
            VarRef::Gw => first_unicast_gw(route).is_some(),
            VarRef::IfName => first_unicast_ifname(route).is_some(),
            VarRef::From => route.attrs.from.is_some(),
            VarRef::IgpMetric => route.attrs.igp_metric.is_some(),
            VarRef::OspfMetric1 => route.attrs.ext_attrs.contains_key(&ExtAttrKey::OspfMetric1),
            VarRef::OspfMetric2 => route.attrs.ext_attrs.contains_key(&ExtAttrKey::OspfMetric2),
            VarRef::OspfTag => route.attrs.ext_attrs.contains_key(&ExtAttrKey::OspfTag),
            VarRef::RipMetric => route.attrs.ext_attrs.contains_key(&ExtAttrKey::RipMetric),
            VarRef::RipTag => route.attrs.ext_attrs.contains_key(&ExtAttrKey::RipTag),
            VarRef::IsisMetric => route.attrs.ext_attrs.contains_key(&ExtAttrKey::IsisMetric),
            VarRef::IsisLevel => route.attrs.ext_attrs.contains_key(&ExtAttrKey::IsisLevel),
            VarRef::IsisTag => route.attrs.ext_attrs.contains_key(&ExtAttrKey::IsisTag),
            VarRef::RiftMetric => route.attrs.ext_attrs.contains_key(&ExtAttrKey::RiftMetric),
            VarRef::RiftTag => route.attrs.ext_attrs.contains_key(&ExtAttrKey::RiftTag),
            VarRef::BgpLocalPref => route
                .attrs
                .ext_attrs
                .contains_key(&ExtAttrKey::BgpLocalPref),
            VarRef::BgpMed => route.attrs.ext_attrs.contains_key(&ExtAttrKey::BgpMed),
            VarRef::BgpAigp => route.attrs.ext_attrs.contains_key(&ExtAttrKey::BgpAigp),
            VarRef::BgpOrigin => route.attrs.ext_attrs.contains_key(&ExtAttrKey::BgpOrigin),
            VarRef::BgpNextHop => {
                route.attrs.ext_attrs.contains_key(&ExtAttrKey::BgpNextHop)
                    || first_unicast_gw(route).is_some()
            }
            VarRef::BgpOtc => route.attrs.ext_attrs.contains_key(&ExtAttrKey::BgpOtc),
            VarRef::BgpPath
            | VarRef::BgpPathLen
            | VarRef::BgpPathFirst
            | VarRef::BgpPathLast
            | VarRef::BgpPathEmpty => route.attrs.ext_attrs.contains_key(&ExtAttrKey::BgpAsPath),
            VarRef::BgpCommunity | VarRef::BgpCommunityLen | VarRef::BgpCommunityEmpty => route
                .attrs
                .ext_attrs
                .contains_key(&ExtAttrKey::BgpCommunity),
            VarRef::BgpLargeCommunity
            | VarRef::BgpLargeCommunityLen
            | VarRef::BgpLargeCommunityEmpty => route
                .attrs
                .ext_attrs
                .contains_key(&ExtAttrKey::BgpLargeCommunity),
            VarRef::BgpExtCommunity | VarRef::BgpExtCommunityLen | VarRef::BgpExtCommunityEmpty => {
                !route.attrs.ext_communities().is_empty()
            }
        }
    }

    fn eval_match(&self, lhs: &Value, rhs: &Value) -> Result<bool, String> {
        match (lhs, rhs) {
            (Value::Net(net), Value::PrefixSet(set)) => Ok(set.iter().any(|m| m.matches(net))),
            (Value::Net(cand), Value::Net(supernet)) => Ok(supernet.contains_net(cand)),
            (Value::Ip(ip), Value::Net(net)) => Ok(net.contains_ip(*ip)),
            (Value::Ip(ip), Value::IpSet(set)) => Ok(set.contains(ip)),
            (Value::Source(s), Value::SourceSet(set)) => Ok(set.contains(s)),
            (Value::Str(text), Value::Str(pattern)) => Ok(glob_match(pattern, text)),
            (Value::Int(n), Value::IntSet(ranges)) => {
                Ok(ranges.iter().any(|&(lo, hi)| *n >= lo && *n <= hi))
            }
            (Value::Int(asn), Value::AsPath(path)) => {
                Ok(*asn >= 0 && as_path_contains(path, *asn as u32))
            }
            (Value::AsPath(path), Value::IntSet(ranges)) => Ok(path.iter().any(|seg| {
                seg.asns().iter().any(|&a| {
                    let ai = i64::from(a);
                    ranges.iter().any(|&(lo, hi)| ai >= lo && ai <= hi)
                })
            })),
            (Value::CommPattern(pat), Value::Communities(comms)) => {
                Ok(comms.iter().any(|c| pat.matches(*c)))
            }
            (Value::Communities(comms), Value::CommSet(pats)) => {
                Ok(comms.iter().any(|c| pats.iter().any(|pat| pat.matches(*c))))
            }
            (Value::LargeCommPattern(pat), Value::LargeCommunities(comms)) => {
                Ok(comms.iter().any(|c| pat.matches(*c)))
            }
            (Value::LargeCommunities(comms), Value::LargeCommSet(pats)) => {
                Ok(comms.iter().any(|c| pats.iter().any(|pat| pat.matches(*c))))
            }
            (Value::ExtCommSet(set), Value::ExtCommunities(comms))
            | (Value::ExtCommunities(comms), Value::ExtCommSet(set)) => {
                Ok(comms.iter().any(|c| set.iter().any(|p| p.matches(c))))
            }
            // Empty set `[]` parses as empty PrefixSet; accept against any collection/scalar
            (_, Value::PrefixSet(set)) if set.is_empty() => Ok(false),
            (l, r) => Err(format!(
                "incompatible types for '~' operator: {l:?} ~ {r:?}"
            )),
        }
    }

    fn eval_expr(
        &self,
        expr: &Expr,
        ctx: &mut ExecCtx<'_>,
        env: &mut HashMap<String, Value>,
    ) -> Value {
        match expr {
            Expr::Bool(b) => Value::Bool(*b),
            Expr::Int(n) => Value::Int(*n),
            Expr::Str(s) => Value::Str(s.clone()),
            Expr::Ip(ip) => Value::Ip(*ip),
            Expr::Net(net) => Value::Net(*net),
            Expr::RoaStatus(st) => Value::Roa(*st),
            Expr::AspaCheck(direction) => Value::Roa(self.check_path(ctx.route, *direction)),
            Expr::BgpsecCheck => Value::Roa(
                match ctx.route.attrs.ext_attrs.get(&ExtAttrKey::BgpsecValid) {
                    Some(ExtAttrValue::Bool(true)) => RoaStatus::Valid,
                    Some(_) => RoaStatus::Invalid,
                    None => RoaStatus::Unknown,
                },
            ),
            Expr::Source(s) => Value::Source(*s),
            Expr::DestKind(d) => Value::DestKind(*d),
            Expr::CommPair(p) => Value::CommPattern(*p),
            Expr::LargeCommTriple(l) => Value::LargeCommPattern(*l),
            Expr::PrefixSet(set) => Value::PrefixSet(Arc::clone(set)),
            Expr::IntSet(set) => Value::IntSet(Arc::clone(set)),
            Expr::IpSet(set) => Value::IpSet(Arc::clone(set)),
            Expr::SourceSet(set) => Value::SourceSet(Arc::clone(set)),
            Expr::CommSet(set) => Value::CommSet(Arc::clone(set)),
            Expr::LargeCommSet(set) => Value::LargeCommSet(Arc::clone(set)),
            Expr::ExtComm(set) | Expr::ExtCommSet(set) => Value::ExtCommSet(Arc::clone(set)),
            Expr::LocalVar(name) => env.get(name).cloned().unwrap_or(Value::Void),
            Expr::Call { name, args } => self.call_function(name, args, ctx, env),
            Expr::Defined(var) => Value::Bool(self.is_var_defined(*var, ctx.route)),
            Expr::Var(var) => {
                let route: &RouteEntry = ctx.route;
                match var {
                    VarRef::Net => Value::Net(route.prefix),
                    VarRef::NetLen => Value::Int(i64::from(route.prefix.prefix_len())),
                    VarRef::Preference => Value::Int(i64::from(route.attrs.preference)),
                    VarRef::Source => Value::Source(route.attrs.source),
                    VarRef::Proto => Value::Str(route.source.proto_name.to_string()),
                    VarRef::Gw => first_unicast_gw(route).map_or(Value::Void, Value::Ip),
                    VarRef::IfName => first_unicast_ifname(route).map_or(Value::Void, Value::Str),
                    VarRef::From => route.attrs.from.map_or(Value::Void, Value::Ip),
                    VarRef::Dest => Value::DestKind(DestKind::from_dest(&route.attrs.dest)),
                    VarRef::IgpMetric => route
                        .attrs
                        .igp_metric
                        .map_or(Value::Void, |m| Value::Int(i64::from(m))),
                    VarRef::OspfMetric1 => ext_u32_val(route, &ExtAttrKey::OspfMetric1),
                    VarRef::OspfMetric2 => ext_u32_val(route, &ExtAttrKey::OspfMetric2),
                    VarRef::OspfTag => ext_u32_val(route, &ExtAttrKey::OspfTag),
                    VarRef::RipMetric => ext_u32_val(route, &ExtAttrKey::RipMetric),
                    VarRef::RipTag => ext_u32_val(route, &ExtAttrKey::RipTag),
                    VarRef::IsisMetric => ext_u32_val(route, &ExtAttrKey::IsisMetric),
                    VarRef::IsisLevel => ext_u32_val(route, &ExtAttrKey::IsisLevel),
                    VarRef::IsisTag => ext_u32_val(route, &ExtAttrKey::IsisTag),
                    VarRef::RiftMetric => ext_u32_val(route, &ExtAttrKey::RiftMetric),
                    VarRef::RiftTag => ext_u32_val(route, &ExtAttrKey::RiftTag),
                    VarRef::BgpLocalPref => ext_u32_val(route, &ExtAttrKey::BgpLocalPref),
                    VarRef::BgpMed => ext_u32_val(route, &ExtAttrKey::BgpMed),
                    VarRef::BgpAigp => match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAigp) {
                        Some(ExtAttrValue::U64(n)) => {
                            Value::Int(i64::try_from(*n).unwrap_or(i64::MAX))
                        }
                        _ => Value::Void,
                    },
                    VarRef::BgpOrigin => ext_u32_val(route, &ExtAttrKey::BgpOrigin),
                    VarRef::BgpNextHop => {
                        match route.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHop) {
                            Some(ExtAttrValue::Ip(ip)) => Value::Ip(*ip),
                            Some(ExtAttrValue::Ipv4(v4)) => Value::Ip(IpAddr::V4(*v4)),
                            _ => first_unicast_gw(route).map_or(Value::Void, Value::Ip),
                        }
                    }
                    VarRef::BgpOtc => ext_u32_val(route, &ExtAttrKey::BgpOtc),
                    VarRef::BgpPath => {
                        let path = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
                            Some(ExtAttrValue::AsPath(p)) => p.clone(),
                            _ => Vec::new(),
                        };
                        Value::AsPath(path)
                    }
                    VarRef::BgpPathLen => {
                        let len = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
                            Some(ExtAttrValue::AsPath(p)) => as_path_len(p) as i64,
                            _ => 0,
                        };
                        Value::Int(len)
                    }
                    VarRef::BgpPathFirst => match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath)
                    {
                        Some(ExtAttrValue::AsPath(p)) => {
                            Value::Int(i64::from(as_path_first_as(p).unwrap_or(0)))
                        }
                        _ => Value::Int(0),
                    },
                    VarRef::BgpPathLast => {
                        match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
                            Some(ExtAttrValue::AsPath(p)) => {
                                Value::Int(i64::from(as_path_origin_as(p).unwrap_or(0)))
                            }
                            _ => Value::Int(0),
                        }
                    }
                    VarRef::BgpPathEmpty => {
                        let empty = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
                            Some(ExtAttrValue::AsPath(p)) => as_path_len(p) == 0,
                            _ => true,
                        };
                        Value::Bool(empty)
                    }
                    VarRef::BgpCommunity => {
                        let comms = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity) {
                            Some(ExtAttrValue::Communities(c)) => c.clone(),
                            _ => Vec::new(),
                        };
                        Value::Communities(comms)
                    }
                    VarRef::BgpCommunityLen => {
                        let len = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity) {
                            Some(ExtAttrValue::Communities(c)) => c.len() as i64,
                            _ => 0,
                        };
                        Value::Int(len)
                    }
                    VarRef::BgpCommunityEmpty => {
                        let empty = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity) {
                            Some(ExtAttrValue::Communities(c)) => c.is_empty(),
                            _ => true,
                        };
                        Value::Bool(empty)
                    }
                    VarRef::BgpLargeCommunity => {
                        let comms = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpLargeCommunity)
                        {
                            Some(ExtAttrValue::LargeCommunities(c)) => c.clone(),
                            _ => Vec::new(),
                        };
                        Value::LargeCommunities(comms)
                    }
                    VarRef::BgpLargeCommunityLen => {
                        let len = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpLargeCommunity) {
                            Some(ExtAttrValue::LargeCommunities(c)) => c.len() as i64,
                            _ => 0,
                        };
                        Value::Int(len)
                    }
                    VarRef::BgpLargeCommunityEmpty => {
                        let empty = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpLargeCommunity)
                        {
                            Some(ExtAttrValue::LargeCommunities(c)) => c.is_empty(),
                            _ => true,
                        };
                        Value::Bool(empty)
                    }
                    VarRef::BgpExtCommunity => Value::ExtCommunities(route.attrs.ext_communities()),
                    VarRef::BgpExtCommunityLen => {
                        Value::Int(route.attrs.ext_communities().len() as i64)
                    }
                    VarRef::BgpExtCommunityEmpty => {
                        Value::Bool(route.attrs.ext_communities().is_empty())
                    }
                }
            }
            Expr::RoaCheck(table, args_opt) => {
                // RFC 6811/6907/7607: indeterminate origin AS (empty AS_PATH or trailing AS_SET)
                // validates with origin_asn = 0, returning ROA_INVALID whenever a covering VRP exists.
                let (pfx, origin_asn) = if let Some((net_expr, asn_expr)) = args_opt {
                    let nv = self.eval_expr(net_expr, ctx, env);
                    let av = self.eval_expr(asn_expr, ctx, env);
                    if ctx.action.is_some() {
                        return Value::Void;
                    }
                    let pfx = match nv {
                        Value::Net(n) => n,
                        other => {
                            self.runtime_error(
                                ctx,
                                format!("roa_check prefix argument expects net, got {other:?}"),
                            );
                            return Value::Void;
                        }
                    };
                    let asn = match av {
                        Value::Int(a) if a >= 0 && a <= i64::from(u32::MAX) => a as u32,
                        other => {
                            self.runtime_error(
                                ctx,
                                format!("roa_check ASN argument expects u32, got {other:?}"),
                            );
                            return Value::Void;
                        }
                    };
                    (pfx, asn)
                } else {
                    let origin = match ctx.route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
                        Some(ExtAttrValue::AsPath(p)) => as_path_origin_as(p).unwrap_or(0),
                        _ => 0,
                    };
                    (ctx.route.prefix, origin)
                };
                let status = match &self.roa_table {
                    Some(roa) => roa.validate_in(table.as_deref(), pfx, origin_asn),
                    None => RoaStatus::Unknown,
                };
                Value::Roa(status)
            }
            Expr::Not(inner) => Value::Bool(!self.eval_bool(inner, ctx, env)),
            Expr::Logic(first, rest) => {
                let mut value = self.eval_bool(first, ctx, env);
                for (operator, next) in rest {
                    if value == (*operator == Logic::And) {
                        value = self.eval_bool(next, ctx, env);
                    }
                }
                Value::Bool(value)
            }
            Expr::Add(a, b) => match (self.eval_expr(a, ctx, env), self.eval_expr(b, ctx, env)) {
                (Value::Int(x), Value::Int(y)) => Value::Int(x.saturating_add(y)),
                _ => Value::Void,
            },
            Expr::Sub(a, b) => match (self.eval_expr(a, ctx, env), self.eval_expr(b, ctx, env)) {
                (Value::Int(x), Value::Int(y)) => Value::Int(x.saturating_sub(y)),
                _ => Value::Void,
            },
            Expr::Mul(a, b) => match (self.eval_expr(a, ctx, env), self.eval_expr(b, ctx, env)) {
                (Value::Int(x), Value::Int(y)) => Value::Int(x.saturating_mul(y)),
                _ => Value::Void,
            },
            Expr::Div(a, b) => match (self.eval_expr(a, ctx, env), self.eval_expr(b, ctx, env)) {
                (Value::Int(x), Value::Int(y)) => x.checked_div(y).map_or(Value::Void, Value::Int),
                _ => Value::Void,
            },
            Expr::Eq(a, b) => {
                let l = self.eval_expr(a, ctx, env);
                let r = self.eval_expr(b, ctx, env);
                Value::Bool(l == r)
            }
            Expr::Ne(a, b) => {
                let l = self.eval_expr(a, ctx, env);
                let r = self.eval_expr(b, ctx, env);
                Value::Bool(l != r)
            }
            Expr::Lt(a, b) => {
                let l = self.eval_expr(a, ctx, env);
                let r = self.eval_expr(b, ctx, env);
                self.compare_ints(ctx, l, r, |x, y| x < y)
            }
            Expr::Le(a, b) => {
                let l = self.eval_expr(a, ctx, env);
                let r = self.eval_expr(b, ctx, env);
                self.compare_ints(ctx, l, r, |x, y| x <= y)
            }
            Expr::Gt(a, b) => {
                let l = self.eval_expr(a, ctx, env);
                let r = self.eval_expr(b, ctx, env);
                self.compare_ints(ctx, l, r, |x, y| x > y)
            }
            Expr::Ge(a, b) => {
                let l = self.eval_expr(a, ctx, env);
                let r = self.eval_expr(b, ctx, env);
                self.compare_ints(ctx, l, r, |x, y| x >= y)
            }
            Expr::Match(lhs, rhs) => {
                let l = self.eval_expr(lhs, ctx, env);
                let r = self.eval_expr(rhs, ctx, env);
                if ctx.action.is_some() {
                    return Value::Bool(false);
                }
                match self.eval_match(&l, &r) {
                    Ok(matched) => Value::Bool(matched),
                    Err(msg) => {
                        self.runtime_error(ctx, msg);
                        Value::Bool(false)
                    }
                }
            }
            Expr::NotMatch(lhs, rhs) => {
                let l = self.eval_expr(lhs, ctx, env);
                let r = self.eval_expr(rhs, ctx, env);
                if ctx.action.is_some() {
                    return Value::Bool(false);
                }
                match self.eval_match(&l, &r) {
                    Ok(matched) => Value::Bool(!matched),
                    Err(msg) => {
                        self.runtime_error(ctx, msg);
                        Value::Bool(false)
                    }
                }
            }
        }
    }

    fn compare_ints<F: FnOnce(i64, i64) -> bool>(
        &self,
        ctx: &mut ExecCtx<'_>,
        a: Value,
        b: Value,
        f: F,
    ) -> Value {
        if ctx.action.is_some() {
            return Value::Bool(false);
        }
        match (a, b) {
            (Value::Int(x), Value::Int(y)) => Value::Bool(f(x, y)),
            (l, r) => {
                self.runtime_error(
                    ctx,
                    format!("ordered comparison expects two integers, got {l:?} and {r:?}"),
                );
                Value::Bool(false)
            }
        }
    }
}

fn format_dsl_value(v: &Value) -> String {
    match v {
        Value::Void => "<void>".into(),
        Value::Bool(b) => b.to_string(),
        Value::Int(n) => n.to_string(),
        Value::Str(s) => s.clone(),
        Value::Ip(ip) => ip.to_string(),
        Value::Net(n) => n.to_string(),
        other => format!("{other:?}"),
    }
}

fn first_unicast_gw(route: &RouteEntry) -> Option<IpAddr> {
    match &route.attrs.dest {
        RouteDest::Unicast(nhs) => nhs.iter().find_map(|nh| nh.gateway),
        _ => None,
    }
}

fn first_unicast_ifname(route: &RouteEntry) -> Option<String> {
    match &route.attrs.dest {
        RouteDest::Unicast(nhs) => nhs.iter().find_map(|nh| nh.interface.clone()),
        _ => None,
    }
}

fn ext_u32_val(route: &RouteEntry, key: &ExtAttrKey) -> Value {
    match route.attrs.ext_attrs.get(key) {
        Some(ExtAttrValue::U32(n)) => Value::Int(i64::from(*n)),
        _ => Value::Void,
    }
}

impl RouteFilter for DslFilter {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_constant(&self) -> bool {
        !self.uses_records
    }

    fn evaluate(&self, route: &mut RouteEntry) -> FilterAction {
        self.run(route, None)
    }

    fn evaluate_next(&self, route: &mut RouteEntry, memo: &mut Memo) -> FilterAction {
        let is_same = memo.is_same(&route.attrs);
        self.run(route, is_same.then_some(memo))
    }
}

impl DslFilter {
    fn run(&self, route: &mut RouteEntry, memo: Option<&mut Memo>) -> FilterAction {
        let mut ctx = ExecCtx {
            route,
            memo,
            action: None,
            depth: 0,
        };
        let mut env = HashMap::new();
        match self.exec_stmts(&self.stmts, &mut ctx, &mut env) {
            StmtOutcome::Terminated(act) => act,
            _ => {
                if let Some(act) = ctx.action {
                    act
                } else {
                    tracing::warn!(
                        filter = %self.name,
                        prefix = %ctx.route.prefix,
                        action = ?self.default_action,
                        "filter reached end without explicit accept/reject"
                    );
                    self.default_action
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever the routes before were
    #[test]
    fn a_memo_makes_no_difference() {
        let script = r#"
            function more(int x) { bgp_med = x; bgp_local_pref = bgp_local_pref + 1; }
            if net.len > 25 then reject;
            bgp_community.add((65000, 1));
            if net.len = 24 then { bgp_local_pref = net.len; preference = 120; }
            else bgp_local_pref = bgp_local_pref + preference;
            more(net.len);
            if bgp_local_pref > 130 then bgp_path.prepend(65001);
            if net ~ [ 10.0.3.0/24 ] then bgp_med = 1 / 0;
            accept;
        "#;
        let filter = DslFilter::compile("f", script, FilterAction::Reject, None).unwrap();
        let attributes = [1, 2].map(|preference| {
            let mut attrs = RouteAttrs::new(preference, RouteSource::Bgp, RouteDest::Blackhole);
            let pref = ExtAttrValue::U32(100 * u32::from(preference));
            attrs.ext_attrs.insert(ExtAttrKey::BgpLocalPref, pref);
            Arc::new(attrs)
        });
        let mut memo = Memo::default();
        let mut accepted = 0;
        for i in 0..200u32 {
            let len = [24, 24, 24, 23, 26, 25, 22][i as usize % 7];
            let net: NetAddr = format!("10.0.{}.0/{len}", i % 5).parse().unwrap();
            let attrs = Arc::clone(&attributes[(i / 20) as usize % 2]);
            let source = RouteSourceId::new("bgp", 0);
            let mut routes = [(); 2].map(|()| RouteEntry::new(net, source, Arc::clone(&attrs)));
            let [with, without] = &mut routes;
            let actions = (
                filter.evaluate_next(with, &mut memo),
                filter.evaluate(without),
            );
            assert_eq!(actions.0, actions.1, "{net}");
            if actions.0 == FilterAction::Accept {
                assert_eq!(with.attrs, without.attrs, "{net}");
                accepted += 1;
            }
        }
        assert!(accepted > 100);
        assert!(!memo.steps.is_empty() && memo.steps.len() < 20);
    }

    use iris_types::{RoaRecord, RouteAttrs, RouteDest, RouteSourceId};
    use std::net::Ipv4Addr;

    #[test]
    fn dsl_evaluates_prefix_sets_roa_check_and_cow_mutations() {
        let roa = RoaTable::new();
        roa.insert(RoaRecord {
            prefix: NetAddr::from_str("203.0.113.0/24").unwrap(),
            max_len: 24,
            asn: 65001,
        });

        let script = r#"
            # Drop RPKI invalid routes immediately
            if roa_check() == ROA_INVALID then reject;
            if net ~ [ 203.0.113.0/24+, 10.0.0.0/8{16,24} ] && source == RTS_BGP then {
                preference = 180;
                bgp_local_pref = 220;
                bgp_med = 15;
                bgp_path.prepend(65099);
                bgp_community.add((65099, 100));
                accept;
            }
            reject;
        "#;

        let filter = DslFilter::compile("bgp_in", script, FilterAction::Reject, Some(roa)).unwrap();

        // Valid ROA route (origin AS 65001)
        let mut attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![65002, 65001])]),
        );
        let mut valid_rt = RouteEntry::new(
            NetAddr::from_str("203.0.113.0/24").unwrap(),
            RouteSourceId::new("bgp1", 0),
            Arc::new(attrs),
        );

        assert_eq!(filter.evaluate(&mut valid_rt), FilterAction::Accept);
        assert_eq!(valid_rt.attrs.preference, 180);
        assert_eq!(
            valid_rt.attrs.ext_attrs.get(&ExtAttrKey::BgpLocalPref),
            Some(&ExtAttrValue::U32(220))
        );
        assert_eq!(
            valid_rt.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath),
            Some(&ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(
                vec![65099, 65002, 65001]
            )]))
        );
        assert_eq!(
            valid_rt.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity),
            Some(&ExtAttrValue::Communities(vec![(65099, 100)]))
        );

        // Hijacked route (wrong origin AS 65500 -> ROA_INVALID)
        let mut bad_attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        bad_attrs.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![65500])]),
        );
        let mut invalid_rt = RouteEntry::new(
            NetAddr::from_str("203.0.113.0/24").unwrap(),
            RouteSourceId::new("bgp1", 0),
            Arc::new(bad_attrs),
        );
        assert_eq!(filter.evaluate(&mut invalid_rt), FilterAction::Reject);

        // Indeterminate origin AS (trailing AS_SET) on covered prefix -> MUST be ROA_INVALID!
        let mut set_attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        set_attrs.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![AsPathSegment::AsSet(vec![65001, 65002])]),
        );
        let mut set_rt = RouteEntry::new(
            NetAddr::from_str("203.0.113.0/24").unwrap(),
            RouteSourceId::new("bgp1", 0),
            Arc::new(set_attrs),
        );
        assert_eq!(filter.evaluate(&mut set_rt), FilterAction::Reject);

        // `/32-` (`{0,32}`) is allowed; reject inverted/out-of-range `{lo,hi}` modifiers
        assert!(
            DslFilter::compile(
                "ok_host_minus",
                "if net ~ [ 10.0.0.1/32- ] then accept;",
                FilterAction::Reject,
                None
            )
            .is_ok()
        );
        assert!(
            DslFilter::compile(
                "bad2",
                "if net ~ [ 10.0.0.0/8{24,16} ] then accept;",
                FilterAction::Reject,
                None
            )
            .is_err()
        );
        assert!(
            DslFilter::compile(
                "bad3",
                "if net ~ [ 10.0.0.0/8{8,300} ] then accept;",
                FilterAction::Reject,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn dsl_v2_communities_ext_communities_ips_wildcards_and_path_ops() {
        let script = r#"
            /* Scrub transit communities, match RTBL / ext communities, inspect gw & path */
            if bgp_path ~ [ 65500, 65501 ] then reject;
            if (65001, 666) ~ bgp_community then {
                dest = RTD_BLACKHOLE;
                accept;
            };
            if bgp_community ~ [ (65001, *) ] && gw == 192.0.2.1 && dest != RTD_BLACKHOLE then {
                bgp_community.delete((65001, *));
                bgp_community.add((65000, 10));
                bgp_large_community.add((65000, 1, 2));
                bgp_large_community.delete((65000, 99, *));
                bgp_ext_community.add((rt, 65000, 100));
                if (ovs, ROA_VALID) ~ bgp_ext_community then reject;
                bgp_ext_community.add((ovs, ROA_VALID));
                if !(bgp_ext_community ~ [ (ovs, ROA_VALID) ]) then reject;
                if (ovs, ROA_INVALID) ~ bgp_ext_community then reject;
                bgp_ext_community.delete((ovs, ROA_VALID));
                bgp_path.prepend(bgp_path.first);
                bgp_origin = ORIGIN_IGP;
                bgp_next_hop = 198.51.100.1;
                accept;
            }
            reject;
        "#;

        let filter = DslFilter::compile("edge_in", script, FilterAction::Reject, None).unwrap();

        let mut attrs = RouteAttrs::new(
            100,
            RouteSource::Bgp,
            RouteDest::Unicast(vec![Nexthop::via("192.0.2.1".parse().unwrap())].into()),
        );
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![65001, 65010])]),
        );
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpCommunity,
            ExtAttrValue::Communities(vec![(65001, 200), (65002, 300)]),
        );
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpLargeCommunity,
            ExtAttrValue::LargeCommunities(vec![(65000, 99, 5)]),
        );

        let mut rt = RouteEntry::new(
            NetAddr::from_str("198.51.100.0/24").unwrap(),
            RouteSourceId::new("bgp1", 0),
            Arc::new(attrs),
        );

        assert_eq!(filter.evaluate(&mut rt), FilterAction::Accept);
        assert_eq!(
            rt.attrs.ext_attrs.get(&ExtAttrKey::BgpCommunity),
            Some(&ExtAttrValue::Communities(vec![(65002, 300), (65000, 10)]))
        );
        assert_eq!(
            rt.attrs.ext_attrs.get(&ExtAttrKey::BgpLargeCommunity),
            Some(&ExtAttrValue::LargeCommunities(vec![(65000, 1, 2)]))
        );
        assert_eq!(
            rt.attrs.ext_attrs.get(&ExtAttrKey::BgpExtCommunity),
            Some(&ExtAttrValue::ExtCommunities(vec![encode_ext_comm_as2(
                0x02, 65000, 100
            )]))
        );
        assert_eq!(
            rt.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath),
            Some(&ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(
                vec![65001, 65001, 65010]
            )]))
        );
        assert_eq!(
            rt.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHop),
            Some(&ExtAttrValue::Ip(IpAddr::V4(Ipv4Addr::new(
                198, 51, 100, 1
            ))))
        );
    }

    #[test]
    fn dsl_v3_functions_locals_case_and_arithmetic() {
        let script = r#"
function is_bogon() -> bool {
    prefix set bogons = [ 10.0.0.0/8+, 192.168.0.0/16+ ];
    if net ~ bogons then return true;
    return false;
}

function boost_lp(int base; int bonus) {
    int total = base + bonus;
    bgp_local_pref = total;
}

if is_bogon() then reject;
case bgp_origin {
    ORIGIN_IGP: boost_lp(100, 50);
    ORIGIN_EGP, ORIGIN_INCOMPLETE: bgp_local_pref = bgp_local_pref - 20;
    else: reject;
}
accept;
"#;
        let filter = DslFilter::compile("v3_test", script, FilterAction::Reject, None).unwrap();

        // Bogon prefix rejected via function call
        let mut bogon = RouteEntry::new(
            NetAddr::from_str("10.1.2.0/24").unwrap(),
            RouteSourceId::new("bgp1", 0),
            Arc::new(RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole)),
        );
        assert_eq!(filter.evaluate(&mut bogon), FilterAction::Reject);

        // Public prefix with ORIGIN_IGP hits first case arm -> calls boost_lp(100, 50) -> LP=150
        let mut pub_attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        pub_attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpOrigin, ExtAttrValue::U32(0));
        let mut pub_rt = RouteEntry::new(
            NetAddr::from_str("203.0.113.0/24").unwrap(),
            RouteSourceId::new("bgp1", 0),
            Arc::new(pub_attrs),
        );
        assert_eq!(filter.evaluate(&mut pub_rt), FilterAction::Accept);
        assert_eq!(
            pub_rt.attrs.ext_attrs.get(&ExtAttrKey::BgpLocalPref),
            Some(&ExtAttrValue::U32(150))
        );

        // Public prefix with ORIGIN_INCOMPLETE hits second case arm -> LP = 100 - 20 = 80
        let mut inc_attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        inc_attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpOrigin, ExtAttrValue::U32(2));
        inc_attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpLocalPref, ExtAttrValue::U32(100));
        let mut inc_rt = RouteEntry::new(
            NetAddr::from_str("198.51.100.0/24").unwrap(),
            RouteSourceId::new("bgp1", 0),
            Arc::new(inc_attrs),
        );
        assert_eq!(filter.evaluate(&mut inc_rt), FilterAction::Accept);
        assert_eq!(
            inc_rt.attrs.ext_attrs.get(&ExtAttrKey::BgpLocalPref),
            Some(&ExtAttrValue::U32(80))
        );
    }

    #[test]
    fn audit_p0_6_p0_7_and_flt_1_to_6_semantics() {
        // P0-6: `10.50.0.0/16-` matches self (/16) and shorter (/8, /0), NOT longer (/24)
        let minus_filter = DslFilter::compile(
            "p0_6",
            "if net ~ [ 10.50.0.0/16- ] then accept; reject;",
            FilterAction::Reject,
            None,
        )
        .unwrap();
        let make_rt = |pfx: &str| {
            RouteEntry::new(
                NetAddr::from_str(pfx).unwrap(),
                RouteSourceId::new("bgp1", 0),
                Arc::new(RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole)),
            )
        };
        assert_eq!(
            minus_filter.evaluate(&mut make_rt("10.50.0.0/16")),
            FilterAction::Accept
        );
        assert_eq!(
            minus_filter.evaluate(&mut make_rt("10.0.0.0/8")),
            FilterAction::Accept
        );
        assert_eq!(
            minus_filter.evaluate(&mut make_rt("0.0.0.0/0")),
            FilterAction::Accept
        );
        assert_eq!(
            minus_filter.evaluate(&mut make_rt("10.50.1.0/24")),
            FilterAction::Reject
        );
        assert_eq!(
            minus_filter.evaluate(&mut make_rt("11.0.0.0/8")),
            FilterAction::Reject
        );

        // P0-6: `{lo, hi}` with lo < plen is allowed
        let range_filter = DslFilter::compile(
            "p0_6_range",
            "if net ~ [ 10.50.0.0/16{8,24} ] then accept; reject;",
            FilterAction::Reject,
            None,
        )
        .unwrap();
        assert_eq!(
            range_filter.evaluate(&mut make_rt("10.0.0.0/8")),
            FilterAction::Accept
        );
        assert_eq!(
            range_filter.evaluate(&mut make_rt("10.50.1.0/24")),
            FilterAction::Accept
        );
        assert_eq!(
            range_filter.evaluate(&mut make_rt("10.50.1.0/25")),
            FilterAction::Reject
        );

        // P0-7: undefined function & wrong argument count fail at compile time
        assert!(
            DslFilter::compile(
                "u",
                "if is_bogon_typo() then reject; accept;",
                FilterAction::Reject,
                None
            )
            .is_err()
        );
        assert!(
            DslFilter::compile(
                "arity",
                "function f(int x) -> bool { return x == 1; } if f() then accept; reject;",
                FilterAction::Reject,
                None
            )
            .is_err()
        );
        // Recursion overflow rejects at runtime
        let rec = DslFilter::compile(
            "rec",
            "function loopf() -> bool { return loopf(); } if loopf() then accept; accept;",
            FilterAction::Accept,
            None,
        )
        .unwrap();
        assert_eq!(
            rec.evaluate(&mut make_rt("198.51.100.0/24")),
            FilterAction::Reject
        );

        // FLT-1: glob match (`proto ~ "bgp*"`), `gw ~ 10.0.0.0/24`, type mismatch rejects
        let glob_f = DslFilter::compile(
            "glob",
            r#"if proto ~ "bgp*" && gw ~ 192.0.2.0/24 && source ~ [ RTS_BGP, RTS_STATIC ] then accept; reject;"#,
            FilterAction::Reject,
            None,
        )
        .unwrap();
        let mut gw_rt = RouteEntry::new(
            NetAddr::from_str("203.0.113.0/24").unwrap(),
            RouteSourceId::new("bgp_peer1", 0),
            Arc::new(RouteAttrs::new(
                100,
                RouteSource::Bgp,
                RouteDest::Unicast(vec![Nexthop::via("192.0.2.5".parse().unwrap())].into()),
            )),
        );
        assert_eq!(glob_f.evaluate(&mut gw_rt), FilterAction::Accept);

        let bad_type = DslFilter::compile(
            "bad_type",
            "if gw !~ [ 10.0.0.0/24+ ] then accept; accept;",
            FilterAction::Accept,
            None,
        )
        .unwrap();
        assert_eq!(bad_type.evaluate(&mut gw_rt), FilterAction::Reject);

        // FLT-2: `&&` and `||` equal precedence left-associative: `true || false && false` == `(true || false) && false` == false
        let prec = DslFilter::compile(
            "prec",
            "if true || false && false then accept; reject;",
            FilterAction::Reject,
            None,
        )
        .unwrap();
        assert_eq!(
            prec.evaluate(&mut make_rt("198.51.100.0/24")),
            FilterAction::Reject
        );

        // FLT-4: `bgp_path.delete([64999, 64998])` and int range `64512..65534`
        let del_f = DslFilter::compile(
            "del_set",
            "bgp_path.delete([64999, 64998]); accept;",
            FilterAction::Reject,
            None,
        )
        .unwrap();
        let mut attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        attrs.ext_attrs.insert(
            ExtAttrKey::BgpAsPath,
            ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![
                65001, 64999, 64998, 65002,
            ])]),
        );
        let mut path_rt = RouteEntry::new(
            NetAddr::from_str("198.51.100.0/24").unwrap(),
            RouteSourceId::new("bgp1", 0),
            Arc::new(attrs),
        );
        assert_eq!(del_f.evaluate(&mut path_rt), FilterAction::Accept);
        assert_eq!(
            path_rt.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath),
            Some(&ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(
                vec![65001, 65002]
            )]))
        );

        // FLT-5: missing bgp_med is Void -> `bgp_med < 10` causes runtime error -> Reject
        let med_f = DslFilter::compile(
            "med_void",
            "if bgp_med < 10 then accept; accept;",
            FilterAction::Accept,
            None,
        )
        .unwrap();
        assert_eq!(
            med_f.evaluate(&mut make_rt("198.51.100.0/24")),
            FilterAction::Reject
        );

        // FLT-6: UTF-8 string literal & multi-stmt case arm & 3-arg roa_check
        let roa = RoaTable::new();
        roa.insert(RoaRecord {
            prefix: NetAddr::from_str("203.0.113.0/24").unwrap(),
            max_len: 24,
            asn: 65001,
        });
        roa.set_tables("default", vec!["r4".into()]);
        let utf8_case = DslFilter::compile(
            "utf8",
            r#"
            if roa_check(r4, net, 65001) == ROA_VALID then {
                case preference {
                    100:
                        preference = 150;
                        accept "放行中文日志";
                    else:
                        reject;
                }
            }
            reject;
            "#,
            FilterAction::Reject,
            Some(roa),
        )
        .unwrap();
        let mut utf8_rt = make_rt("203.0.113.0/24");
        assert_eq!(utf8_case.evaluate(&mut utf8_rt), FilterAction::Accept);
        assert_eq!(utf8_rt.attrs.preference, 150);
    }

    #[test]
    fn nesting_has_a_limit() {
        let thread = std::thread::Builder::new().stack_size(STACK_SIZE);
        thread.spawn(check_nesting).unwrap().join().unwrap();
    }

    fn check_nesting() {
        let compile = |script: &str| DslFilter::compile("f", script, FilterAction::Reject, None);
        let deep = |open: &str, inner: &str, close: &str, count: usize| {
            format!("{}{inner}{}", open.repeat(count), close.repeat(count))
        };
        let is = |condition: String| format!("if {condition} then accept;");
        let scripts = |count: usize| {
            [
                is(deep("(", "true", ")", count)),
                is(deep("!", "true", "", count)),
                is(deep("f(", "true", ")", count)) + " function f(bool x) { return x; }",
                is(format!("1{} > 0", " + 1".repeat(count))),
                deep("if true then { ", "accept;", " }", count),
            ]
        };
        for script in scripts(100_000) {
            let error = compile(&script).err().unwrap().to_string();
            assert!(error.contains("in each other"), "{error}");
        }
        let attrs = RouteAttrs::new(1, RouteSource::Static, RouteDest::Blackhole);
        let prefix = "192.0.2.0/24".parse().unwrap();
        let source = iris_types::RouteSourceId::new("s", 0);
        let mut route = RouteEntry::new(prefix, source, attrs.into());
        for script in scripts(90) {
            let filter = compile(&script).unwrap();
            assert_eq!(filter.evaluate(&mut route), FilterAction::Accept);
        }
        // Chains can be long. They stop where they did before.
        for script in [
            is("proto = \"x\" || ".repeat(5000) + "proto = \"s\" || 1 / 0 = 1"),
            is(format!("true{}", " && true || 1 / 0 = 1".repeat(5000))),
            "if false then reject; else ".repeat(5000) + "accept;",
            "if false then reject; else ".repeat(5000) + "if true then accept; else reject;",
        ] {
            let filter = compile(&script).unwrap();
            assert_eq!(filter.evaluate(&mut route), FilterAction::Accept);
        }
    }

    #[test]
    fn chains_of_conditions_go_from_left_to_right() {
        let attrs = RouteAttrs::new(1, RouteSource::Static, RouteDest::Blackhole);
        let source = iris_types::RouteSourceId::new("s", 0);
        let mut route = RouteEntry::new("192.0.2.0/24".parse().unwrap(), source, attrs.into());
        for bits in 0..64 {
            let bit = |at: u32| bits >> at & 1 == 1;
            let (a, b, c) = (bit(0), bit(1), bit(2));
            let mut want = a;
            let mut text = a.to_string();
            for (value, is_and) in [(b, bit(3)), (c, bit(4)), (bit(5), !bit(3))] {
                want = if is_and { want && value } else { want || value };
                text += &format!(" {} {value}", if is_and { "&&" } else { "||" });
            }
            let script = format!("if {text} then accept; reject;");
            let filter = DslFilter::compile("f", &script, FilterAction::Reject, None).unwrap();
            assert_eq!(
                filter.evaluate(&mut route) == FilterAction::Accept,
                want,
                "{text}"
            );
        }
    }

    #[test]
    fn products_come_before_sums() {
        let accepts = |condition: &str| {
            let script = format!("if {condition} then accept; reject;");
            let filter = DslFilter::compile("f", &script, FilterAction::Reject, None).unwrap();
            let attrs = RouteAttrs::new(100, RouteSource::Static, RouteDest::Blackhole);
            let mut route = RouteEntry::new(
                "10.0.0.0/24".parse().unwrap(),
                RouteSourceId::new("s", 0),
                Arc::new(attrs),
            );
            filter.evaluate(&mut route) == FilterAction::Accept
        };
        assert!(accepts("1 + 2 * 3 - 8 / 2 = 3"));
        assert!(accepts("(1 + 2) * net.len = 72"));
        assert!(!accepts("1 / 0 = 0"));
    }

    #[test]
    fn rev10_rev16_rev23_rev24_filter_dsl_regressions() {
        // REV-10: setting bgp_med clears BgpMedExternal; setting bgp_next_hop sets BgpNextHopExplicit
        let mut attrs = RouteAttrs::new(100, RouteSource::Bgp, RouteDest::Blackhole);
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(99));
        attrs
            .ext_attrs
            .insert(ExtAttrKey::BgpMedExternal, ExtAttrValue::Bool(true));
        let mut rt = RouteEntry::new(
            NetAddr::from_str("203.0.113.0/24").unwrap(),
            RouteSourceId::new("bgp1", 0),
            Arc::new(attrs),
        );
        let f10 = DslFilter::compile(
            "rev10",
            "bgp_med = 50; bgp_next_hop = 192.0.2.9; accept;",
            FilterAction::Reject,
            None,
        )
        .unwrap();
        assert_eq!(f10.evaluate(&mut rt), FilterAction::Accept);
        assert_eq!(
            rt.attrs.ext_attrs.get(&ExtAttrKey::BgpMed),
            Some(&ExtAttrValue::U32(50))
        );
        assert!(!rt.attrs.ext_attrs.contains_key(&ExtAttrKey::BgpMedExternal));
        assert_eq!(
            rt.attrs.ext_attrs.get(&ExtAttrKey::BgpNextHopExplicit),
            Some(&ExtAttrValue::Bool(true))
        );

        // REV-16: ospf_metric1 and ospf_metric2 are writable
        let f16 = DslFilter::compile(
            "rev16",
            "ospf_metric1 = 25; ospf_metric2 = 100; accept;",
            FilterAction::Reject,
            None,
        )
        .unwrap();
        assert_eq!(f16.evaluate(&mut rt), FilterAction::Accept);
        assert_eq!(
            rt.attrs.ext_attrs.get(&ExtAttrKey::OspfMetric1),
            Some(&ExtAttrValue::U32(25))
        );
        assert_eq!(
            rt.attrs.ext_attrs.get(&ExtAttrKey::OspfMetric2),
            Some(&ExtAttrValue::U32(100))
        );

        // REV-23 + REV-24: `case` arm ending with `if ... then { ... }` and `RTS_DEVICE`
        let f23 = DslFilter::compile(
            "rev23_24",
            r#"
            case source {
                RTS_STATIC:
                    if net.len > 24 then {
                        reject;
                    }
                    accept;
                RTS_DEVICE:
                    if source ~ [RTS_DEVICE, RTS_STATIC] then {
                        preference = 245;
                        accept;
                    }
                else:
                    reject;
            }
            "#,
            FilterAction::Reject,
            None,
        )
        .unwrap();
        let mut dev_rt = RouteEntry::new(
            NetAddr::from_str("10.0.0.0/24").unwrap(),
            RouteSourceId::new("direct1", 0),
            Arc::new(RouteAttrs::new(
                240,
                RouteSource::Direct,
                RouteDest::Blackhole,
            )),
        );
        assert_eq!(f23.evaluate(&mut dev_rt), FilterAction::Accept);
        assert_eq!(dev_rt.attrs.preference, 245);
    }

    #[test]
    fn extended_communities_with_addresses_bandwidths_and_wildcards() {
        let run = |script: &str| {
            let filter = DslFilter::compile("t", script, FilterAction::Reject, None).unwrap();
            let attrs = RouteAttrs::new(100, RouteSource::Static, RouteDest::Blackhole);
            let net = NetAddr::from_str("192.0.2.0/24").unwrap();
            let mut route = RouteEntry::new(net, RouteSourceId::new("s", 0), Arc::new(attrs));
            assert_eq!(
                filter.evaluate(&mut route),
                FilterAction::Accept,
                "{script}"
            );
            route
                .attrs
                .ext_communities()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        let left = run("bgp_ext_community.add((rt, 2001:db8::1, 5));
            bgp_ext_community.add((rt, 65000, 1));
            bgp_ext_community.add((ro, 65000, 1));
            bgp_ext_community.add((link_bandwidth, 65000, 125000000));
            if bgp_ext_community.len != 4 then reject;
            if !((rt, 2001:db8::1, 5) ~ bgp_ext_community) then reject;
            if !(bgp_ext_community ~ [ (rt, *, *) ]) then reject;
            bgp_ext_community.delete((rt, *, *));
            if (rt, *, *) ~ bgp_ext_community then reject;
            accept;");
        assert_eq!(
            left,
            ["(ro, 65000, 1)", "(link_bandwidth, 65000, 125000000)"]
        );
        let left = run(
            "bgp_ext_community.add((link_bandwidth_transitive, 65000, 10));
            bgp_ext_community.delete((link_bandwidth, *, *));
            accept;",
        );
        assert!(left.is_empty());
        let left = run("bgp_ext_community.add((color, 1, 100));
            if !((color, *, *) ~ bgp_ext_community) then reject;
            if (color, 0, 100) ~ bgp_ext_community then reject;
            accept;");
        assert_eq!(left, ["(color, 1, 100)"]);
        let add_any = "bgp_ext_community.add((rt, *, *)); accept;";
        assert!(DslFilter::compile("t", add_any, FilterAction::Reject, None).is_err());
    }
}
