//! BIRD-inspired Filter DSL lexer, parser, and evaluator.
//!
//! Analogous to BIRD's `filter/config.Y` + `filter/f-inst.c`.
//!
//! Example script:
//! ```text
//! if roa_check() == ROA_INVALID then reject;
//! if net ~ [ 10.0.0.0/8+, 192.168.0.0/16{16,24} ] then {
//!     preference = 250;
//!     bgp_local_pref = 150;
//!     bgp_path.prepend(65001);
//!     bgp_community.add((65001, 100));
//!     accept;
//! }
//! reject;
//! ```

use std::str::FromStr;
use std::sync::Arc;

use iris_types::{
    AsPathSegment, ExtAttrKey, ExtAttrValue, NetAddr, RoaStatus, RoaTable, RouteEntry, RouteSource,
    as_path_contains, as_path_len, as_path_origin_as, as_path_prepend,
};
use thiserror::Error;

use crate::{FilterAction, RouteFilter};

#[derive(Debug, Error)]
pub enum DslError {
    #[error("lexer error at byte {pos}: {msg}")]
    Lex { pos: usize, msg: String },
    #[error("parse error: {0}")]
    Parse(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixMatcher {
    pub net: NetAddr,
    pub min_len: u8,
    pub max_len: u8,
}

impl PrefixMatcher {
    pub fn matches(&self, candidate: &NetAddr) -> bool {
        if !self.net.contains_net(candidate) {
            return false;
        }
        let plen = candidate.prefix_len();
        plen >= self.min_len && plen <= self.max_len
    }
}

#[derive(Debug, Clone)]
enum Expr {
    Bool(bool),
    Int(i64),
    Str(String),
    RoaStatus(RoaStatus),
    Source(RouteSource),
    PrefixSet(Vec<PrefixMatcher>),
    Var(VarRef),
    RoaCheck,
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Ne(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Le(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Ge(Box<Expr>, Box<Expr>),
    Match(Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VarRef {
    Net,
    NetLen,
    Preference,
    Source,
    Proto,
    BgpLocalPref,
    BgpMed,
    BgpPath,
    BgpPathLen,
}

#[derive(Debug, Clone)]
enum Stmt {
    Accept,
    Reject,
    SetPref(u16),
    SetBgpLocalPref(u32),
    SetBgpMed(u32),
    BgpPathPrepend(u32),
    BgpCommunityAdd(u16, u16),
    BgpLargeCommunityAdd(u32, u32, u32),
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Int(i64),
    Str(String),
    Prefix(NetAddr),
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    LParen,
    RParen,
    Comma,
    Semi,
    Dot,
    Plus,
    Minus,
    Tilde,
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

fn tokenize(input: &str) -> Result<Vec<Token>, DslError> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comments: # ... or // ...
        if b == b'#' || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // String literal
        if b == b'"' {
            let start = i;
            i += 1;
            let mut s = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                s.push(bytes[i] as char);
                i += 1;
            }
            if i >= bytes.len() {
                return Err(DslError::Lex {
                    pos: start,
                    msg: "unterminated string literal".into(),
                });
            }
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
                b"<=" => Some(Token::Le),
                b">=" => Some(Token::Ge),
                b"&&" => Some(Token::AndAnd),
                b"||" => Some(Token::OrOr),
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

        // Prefix or integer or identifier
        if b.is_ascii_hexdigit() || b == b':' {
            let start = i;
            // Scan candidate prefix or number (stop before '.', unless part of IPv4/CIDR)
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || bytes[j] == b'.'
                    || bytes[j] == b':'
                    || bytes[j] == b'/'
                    || bytes[j] == b'_')
            {
                j += 1;
            }
            let word = &input[start..j];
            if word.contains('/') {
                let net = NetAddr::from_str(word).map_err(|e| DslError::Lex {
                    pos: start,
                    msg: format!("invalid prefix '{word}': {e}"),
                })?;
                tokens.push(Token::Prefix(net));
                i = j;
                continue;
            }
            if word.chars().all(|c| c.is_ascii_digit()) {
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

    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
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

    fn parse_program(&mut self) -> Result<Vec<Stmt>, DslError> {
        let mut stmts = Vec::new();
        while self.peek().is_some() {
            stmts.push(self.parse_stmt()?);
        }
        Ok(stmts)
    }

    fn parse_block_or_single(&mut self) -> Result<Vec<Stmt>, DslError> {
        if self.peek() == Some(&Token::LBrace) {
            self.next();
            let mut stmts = Vec::new();
            while self.peek().is_some() && self.peek() != Some(&Token::RBrace) {
                stmts.push(self.parse_stmt()?);
            }
            self.expect(Token::RBrace)?;
            Ok(stmts)
        } else {
            Ok(vec![self.parse_stmt()?])
        }
    }

    fn parse_stmt(&mut self) -> Result<Stmt, DslError> {
        let ident = self.expect_ident()?;
        match ident.as_str() {
            "accept" => {
                self.expect(Token::Semi)?;
                Ok(Stmt::Accept)
            }
            "reject" => {
                self.expect(Token::Semi)?;
                Ok(Stmt::Reject)
            }
            "if" => {
                let cond = self.parse_expr()?;
                let kw = self.expect_ident()?;
                if kw != "then" {
                    return Err(DslError::Parse(format!("expected 'then', got '{kw}'")));
                }
                let then_body = self.parse_block_or_single()?;
                let else_body = if matches!(self.peek(), Some(Token::Ident(s)) if s == "else") {
                    self.next();
                    self.parse_block_or_single()?
                } else {
                    Vec::new()
                };
                Ok(Stmt::If {
                    cond,
                    then_body,
                    else_body,
                })
            }
            "preference" => {
                self.expect(Token::Eq)?;
                let v = self.expect_u16()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetPref(v))
            }
            "bgp_local_pref" => {
                self.expect(Token::Eq)?;
                let v = self.expect_u32()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetBgpLocalPref(v))
            }
            "bgp_med" => {
                self.expect(Token::Eq)?;
                let v = self.expect_u32()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::SetBgpMed(v))
            }
            "bgp_path" => {
                self.expect(Token::Dot)?;
                let method = self.expect_ident()?;
                if method != "prepend" {
                    return Err(DslError::Parse(format!(
                        "unsupported bgp_path method '{method}'"
                    )));
                }
                self.expect(Token::LParen)?;
                let asn = self.expect_u32()?;
                self.expect(Token::RParen)?;
                self.expect(Token::Semi)?;
                Ok(Stmt::BgpPathPrepend(asn))
            }
            "bgp_community" => {
                self.expect(Token::Dot)?;
                let method = self.expect_ident()?;
                if method != "add" {
                    return Err(DslError::Parse(format!(
                        "unsupported bgp_community method '{method}'"
                    )));
                }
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
            "bgp_large_community" => {
                self.expect(Token::Dot)?;
                let method = self.expect_ident()?;
                if method != "add" {
                    return Err(DslError::Parse(format!(
                        "unsupported bgp_large_community method '{method}'"
                    )));
                }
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
            other => Err(DslError::Parse(format!("unknown statement '{other}'"))),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, DslError> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr, DslError> {
        let mut left = self.parse_and()?;
        while self.peek() == Some(&Token::OrOr) {
            self.next();
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, DslError> {
        let mut left = self.parse_unary()?;
        while self.peek() == Some(&Token::AndAnd) {
            self.next();
            let right = self.parse_unary()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, DslError> {
        if self.peek() == Some(&Token::Bang) {
            self.next();
            let inner = self.parse_unary()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_comparison()
    }

    fn parse_comparison(&mut self) -> Result<Expr, DslError> {
        let left = self.parse_primary()?;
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
            _ => return Ok(left),
        };
        let right = self.parse_primary()?;
        Ok(match op {
            "==" => Expr::Eq(Box::new(left), Box::new(right)),
            "!=" => Expr::Ne(Box::new(left), Box::new(right)),
            "<" => Expr::Lt(Box::new(left), Box::new(right)),
            "<=" => Expr::Le(Box::new(left), Box::new(right)),
            ">" => Expr::Gt(Box::new(left), Box::new(right)),
            ">=" => Expr::Ge(Box::new(left), Box::new(right)),
            "~" => Expr::Match(Box::new(left), Box::new(right)),
            _ => unreachable!(),
        })
    }

    fn parse_primary(&mut self) -> Result<Expr, DslError> {
        match self.next() {
            Some(Token::LParen) => {
                let expr = self.parse_expr()?;
                self.expect(Token::RParen)?;
                Ok(expr)
            }
            Some(Token::LBracket) => {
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
                        NetAddr::V6(_) => 128,
                    };
                    let plen = net.prefix_len();
                    let (min_len, max_len) = match self.peek() {
                        Some(Token::Plus) => {
                            self.next();
                            (plen, max_bits)
                        }
                        Some(Token::Minus) => {
                            self.next();
                            if plen >= max_bits {
                                return Err(DslError::Parse(format!(
                                    "cannot apply '-' strict subnet modifier to host prefix {net}"
                                )));
                            }
                            (plen + 1, max_bits)
                        }
                        Some(Token::LBrace) => {
                            self.next();
                            let lo = self.expect_u16()?;
                            self.expect(Token::Comma)?;
                            let hi = self.expect_u16()?;
                            self.expect(Token::RBrace)?;
                            if lo > hi || hi > u16::from(max_bits) || lo < u16::from(plen) {
                                return Err(DslError::Parse(format!(
                                    "invalid prefix length range {{{lo},{hi}}} for {net} (must satisfy {plen} <= lo <= hi <= {max_bits})"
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
                Ok(Expr::PrefixSet(matchers))
            }
            Some(Token::Int(n)) => Ok(Expr::Int(n)),
            Some(Token::Str(s)) => Ok(Expr::Str(s)),
            Some(Token::Ident(id)) => match id.as_str() {
                "true" => Ok(Expr::Bool(true)),
                "false" => Ok(Expr::Bool(false)),
                "ROA_VALID" => Ok(Expr::RoaStatus(RoaStatus::Valid)),
                "ROA_INVALID" => Ok(Expr::RoaStatus(RoaStatus::Invalid)),
                "ROA_UNKNOWN" => Ok(Expr::RoaStatus(RoaStatus::Unknown)),
                "RTS_STATIC" => Ok(Expr::Source(RouteSource::Static)),
                "RTS_DIRECT" => Ok(Expr::Source(RouteSource::Direct)),
                "RTS_KERNEL" => Ok(Expr::Source(RouteSource::Kernel)),
                "RTS_BGP" => Ok(Expr::Source(RouteSource::Bgp)),
                "RTS_OSPF" => Ok(Expr::Source(RouteSource::Ospf)),
                "RTS_PIPE" => Ok(Expr::Source(RouteSource::Pipe)),
                "RTS_BABEL" => Ok(Expr::Source(RouteSource::Babel)),
                "RTS_AGGREGATED" => Ok(Expr::Source(RouteSource::Aggregated)),
                "roa_check" => {
                    self.expect(Token::LParen)?;
                    self.expect(Token::RParen)?;
                    Ok(Expr::RoaCheck)
                }
                "net" => {
                    if self.peek() == Some(&Token::Dot) {
                        self.next();
                        let field = self.expect_ident()?;
                        if field == "len" {
                            Ok(Expr::Var(VarRef::NetLen))
                        } else {
                            Err(DslError::Parse(format!("unknown net field '{field}'")))
                        }
                    } else {
                        Ok(Expr::Var(VarRef::Net))
                    }
                }
                "bgp_path" => {
                    if self.peek() == Some(&Token::Dot) {
                        self.next();
                        let field = self.expect_ident()?;
                        if field == "len" {
                            Ok(Expr::Var(VarRef::BgpPathLen))
                        } else {
                            Err(DslError::Parse(format!("unknown bgp_path field '{field}'")))
                        }
                    } else {
                        Ok(Expr::Var(VarRef::BgpPath))
                    }
                }
                "preference" => Ok(Expr::Var(VarRef::Preference)),
                "source" => Ok(Expr::Var(VarRef::Source)),
                "proto" => Ok(Expr::Var(VarRef::Proto)),
                "bgp_local_pref" => Ok(Expr::Var(VarRef::BgpLocalPref)),
                "bgp_med" => Ok(Expr::Var(VarRef::BgpMed)),
                other => Err(DslError::Parse(format!("unknown identifier '{other}'"))),
            },
            other => Err(DslError::Parse(format!(
                "unexpected token in expression: {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Bool(bool),
    Int(i64),
    Str(String),
    Net(NetAddr),
    AsPath(Vec<AsPathSegment>),
    Source(RouteSource),
    Roa(RoaStatus),
    PrefixSet(Vec<PrefixMatcher>),
}

/// Compiled BIRD-like DSL filter ready for fast execution on every route.
pub struct DslFilter {
    name: String,
    stmts: Vec<Stmt>,
    default_action: FilterAction,
    roa_table: Option<RoaTable>,
}

impl DslFilter {
    pub fn compile(
        name: impl Into<String>,
        script: &str,
        default_action: FilterAction,
        roa_table: Option<RoaTable>,
    ) -> Result<Self, DslError> {
        let tokens = tokenize(script)?;
        let mut parser = Parser { tokens, pos: 0 };
        let stmts = parser.parse_program()?;
        Ok(Self {
            name: name.into(),
            stmts,
            default_action,
            roa_table,
        })
    }

    pub fn into_arc(self) -> Arc<dyn RouteFilter> {
        Arc::new(self)
    }

    fn exec_stmts(&self, stmts: &[Stmt], route: &mut RouteEntry) -> Option<FilterAction> {
        for stmt in stmts {
            match stmt {
                Stmt::Accept => return Some(FilterAction::Accept),
                Stmt::Reject => return Some(FilterAction::Reject),
                Stmt::SetPref(v) => {
                    route.attrs_mut().preference = *v;
                }
                Stmt::SetBgpLocalPref(v) => {
                    route
                        .attrs_mut()
                        .ext_attrs
                        .insert(ExtAttrKey::BgpLocalPref, ExtAttrValue::U32(*v));
                }
                Stmt::SetBgpMed(v) => {
                    route
                        .attrs_mut()
                        .ext_attrs
                        .insert(ExtAttrKey::BgpMed, ExtAttrValue::U32(*v));
                }
                Stmt::BgpPathPrepend(asn) => {
                    let attrs = route.attrs_mut();
                    match attrs.ext_attrs.get_mut(&ExtAttrKey::BgpAsPath) {
                        Some(ExtAttrValue::AsPath(path)) => as_path_prepend(path, *asn),
                        _ => {
                            attrs.ext_attrs.insert(
                                ExtAttrKey::BgpAsPath,
                                ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![*asn])]),
                            );
                        }
                    }
                }
                Stmt::BgpCommunityAdd(hi, lo) => {
                    let attrs = route.attrs_mut();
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
                Stmt::BgpLargeCommunityAdd(ga, ld1, ld2) => {
                    let attrs = route.attrs_mut();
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
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                } => {
                    let branch = if self.eval_bool(cond, route) {
                        then_body
                    } else {
                        else_body
                    };
                    if let Some(action) = self.exec_stmts(branch, route) {
                        return Some(action);
                    }
                }
            }
        }
        None
    }

    fn eval_bool(&self, expr: &Expr, route: &RouteEntry) -> bool {
        matches!(self.eval_expr(expr, route), Value::Bool(true))
    }

    fn eval_expr(&self, expr: &Expr, route: &RouteEntry) -> Value {
        match expr {
            Expr::Bool(b) => Value::Bool(*b),
            Expr::Int(n) => Value::Int(*n),
            Expr::Str(s) => Value::Str(s.clone()),
            Expr::RoaStatus(st) => Value::Roa(*st),
            Expr::Source(s) => Value::Source(*s),
            Expr::PrefixSet(set) => Value::PrefixSet(set.clone()),
            Expr::Var(var) => match var {
                VarRef::Net => Value::Net(route.prefix),
                VarRef::NetLen => Value::Int(i64::from(route.prefix.prefix_len())),
                VarRef::Preference => Value::Int(i64::from(route.attrs.preference)),
                VarRef::Source => Value::Source(route.attrs.source),
                VarRef::Proto => Value::Str(route.source.proto_name.clone()),
                VarRef::BgpLocalPref => {
                    let v = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpLocalPref) {
                        Some(ExtAttrValue::U32(n)) => i64::from(*n),
                        _ => 100,
                    };
                    Value::Int(v)
                }
                VarRef::BgpMed => {
                    let v = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpMed) {
                        Some(ExtAttrValue::U32(n)) => i64::from(*n),
                        _ => 0,
                    };
                    Value::Int(v)
                }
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
            },
            Expr::RoaCheck => {
                let status = match &self.roa_table {
                    Some(roa) => {
                        let origin_asn = match route.attrs.ext_attrs.get(&ExtAttrKey::BgpAsPath) {
                            Some(ExtAttrValue::AsPath(p)) => as_path_origin_as(p),
                            _ => None,
                        };
                        match origin_asn {
                            Some(asn) => roa.validate(route.prefix, asn),
                            None => RoaStatus::Unknown,
                        }
                    }
                    None => RoaStatus::Unknown,
                };
                Value::Roa(status)
            }
            Expr::Not(inner) => Value::Bool(!self.eval_bool(inner, route)),
            Expr::And(a, b) => Value::Bool(self.eval_bool(a, route) && self.eval_bool(b, route)),
            Expr::Or(a, b) => Value::Bool(self.eval_bool(a, route) || self.eval_bool(b, route)),
            Expr::Eq(a, b) => Value::Bool(self.eval_expr(a, route) == self.eval_expr(b, route)),
            Expr::Ne(a, b) => Value::Bool(self.eval_expr(a, route) != self.eval_expr(b, route)),
            Expr::Lt(a, b) => compare_ints(self.eval_expr(a, route), self.eval_expr(b, route), |x, y| x < y),
            Expr::Le(a, b) => compare_ints(self.eval_expr(a, route), self.eval_expr(b, route), |x, y| x <= y),
            Expr::Gt(a, b) => compare_ints(self.eval_expr(a, route), self.eval_expr(b, route), |x, y| x > y),
            Expr::Ge(a, b) => compare_ints(self.eval_expr(a, route), self.eval_expr(b, route), |x, y| x >= y),
            Expr::Match(lhs, rhs) => match (self.eval_expr(lhs, route), self.eval_expr(rhs, route)) {
                (Value::Net(net), Value::PrefixSet(set)) => {
                    Value::Bool(set.iter().any(|m| m.matches(&net)))
                }
                (Value::Int(asn), Value::AsPath(path)) => {
                    Value::Bool(asn >= 0 && as_path_contains(&path, asn as u32))
                }
                _ => Value::Bool(false),
            },
        }
    }
}

fn compare_ints<F: FnOnce(i64, i64) -> bool>(a: Value, b: Value, f: F) -> Value {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => Value::Bool(f(x, y)),
        _ => Value::Bool(false),
    }
}

impl RouteFilter for DslFilter {
    fn name(&self) -> &str {
        &self.name
    }

    fn evaluate(&self, route: &mut RouteEntry) -> FilterAction {
        self.exec_stmts(&self.stmts, route)
            .unwrap_or(self.default_action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_types::{RoaRecord, RouteAttrs, RouteDest, RouteSourceId};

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
            Some(&ExtAttrValue::AsPath(vec![AsPathSegment::AsSequence(vec![
                65099, 65002, 65001
            ])]))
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

        // Reject invalid host '-' and out-of-range '{lo,hi}' modifiers
        assert!(DslFilter::compile("bad1", "if net ~ [ 10.0.0.1/32- ] then accept;", FilterAction::Reject, None).is_err());
        assert!(DslFilter::compile("bad2", "if net ~ [ 10.0.0.0/8{24,16} ] then accept;", FilterAction::Reject, None).is_err());
        assert!(DslFilter::compile("bad3", "if net ~ [ 10.0.0.0/8{8,300} ] then accept;", FilterAction::Reject, None).is_err());
    }
}
