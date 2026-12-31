//! Scanner for the native format: turns text into a tree of statements.
//!
//! A statement is a list of words that ends in `;` or in a `{ ... }` block. Filter and function
//! bodies are written in the filter language, so they are kept as raw text. `let` and
//! `include` are resolved here; which statements are allowed where is up to [`crate::native`].

use std::cell::Cell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::ConfigError;
use crate::include::resolve_include_paths;

#[derive(Debug, Clone)]
pub(crate) struct Loc {
    file: Rc<str>,
    line: usize,
}

impl Loc {
    pub(crate) fn new(path: &Path, line: usize) -> Self {
        Self {
            file: path.display().to_string().into(),
            line,
        }
    }

    /// Another line of the same file.
    pub(crate) fn at(&self, line: usize) -> Self {
        Self {
            file: Rc::clone(&self.file),
            line,
        }
    }

    pub(crate) fn line(&self) -> usize {
        self.line
    }

    pub(crate) fn err(&self, msg: impl Into<String>) -> ConfigError {
        ConfigError::Syntax {
            file: self.file.to_string(),
            line: self.line,
            msg: msg.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Word {
    pub(crate) text: String,
    pub(crate) quoted: bool,
    pub(crate) line: usize,
}

#[derive(Debug, Clone)]
pub(crate) enum Body {
    None,
    Block(Vec<Stmt>),
    /// Filter language source, and the line it starts on.
    Raw(String, usize),
}

#[derive(Debug, Clone)]
pub(crate) struct Stmt {
    pub(crate) loc: Loc,
    pub(crate) words: Vec<Word>,
    pub(crate) body: Body,
}

impl Stmt {
    pub(crate) fn key(&self) -> &str {
        &self.words[0].text
    }
}

/// How deep blocks can be in each other
const MAX_DEPTH: usize = 32;

/// How long all that `$NAME` stands for can be together. Constants that are made of others could
/// otherwise use up all memory.
const MAX_EXPANDED: usize = 32 << 20;

/// Scans `text` and everything it includes. Also returns whether there was any `include`.
pub(crate) fn load(text: &str, path: &Path) -> Result<(Vec<Stmt>, bool), ConfigError> {
    let mut loader = Loader {
        constants: Constants::default(),
        open_files: Vec::new(),
        stmts: Vec::new(),
        has_includes: false,
    };
    loader.file(text, path)?;
    Ok((loader.stmts, loader.has_includes))
}

struct Loader {
    constants: Constants,
    open_files: Vec<PathBuf>,
    stmts: Vec<Stmt>,
    has_includes: bool,
}

impl Loader {
    fn file(&mut self, text: &str, path: &Path) -> Result<(), ConfigError> {
        self.open_files
            .push(std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
        let mut scan = Scanner {
            src: text,
            pos: 0,
            line: 1,
            loc: Loc::new(path, 1),
        };
        while let Some(stmt) = scan.next_stmt(&self.constants, &[])? {
            match stmt.key() {
                "let" => self.constant(&stmt)?,
                "include" => self.include(&stmt, path)?,
                _ => self.stmts.push(stmt),
            }
        }
        self.open_files.pop();
        Ok(())
    }

    fn constant(&mut self, stmt: &Stmt) -> Result<(), ConfigError> {
        let (Some(name), Body::Raw(value, _)) = (stmt.words.get(1), &stmt.body) else {
            return Err(stmt.loc.err("expected `let NAME = value;`"));
        };
        if self
            .constants
            .values
            .insert(name.text.clone(), value.clone())
            .is_some()
        {
            return Err(stmt.loc.err(format!("`{}` is already defined", name.text)));
        }
        Ok(())
    }

    fn include(&mut self, stmt: &Stmt, from: &Path) -> Result<(), ConfigError> {
        let ([_, pattern], Body::None) = (stmt.words.as_slice(), &stmt.body) else {
            return Err(stmt.loc.err("expected `include \"path\";`"));
        };
        self.has_includes = true;
        let fail = |what: &str, e: std::io::Error| stmt.loc.err(format!("cannot read {what}: {e}"));
        let paths = resolve_include_paths(&pattern.text, from.parent())
            .map_err(|e| fail(&pattern.text, e))?;
        for path in paths {
            let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if self.open_files.contains(&canonical) {
                let msg = format!("{} includes itself", path.display());
                return Err(stmt.loc.err(msg));
            }
            let text =
                std::fs::read_to_string(&path).map_err(|e| fail(&path.display().to_string(), e))?;
            self.file(&text, &path)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Constants {
    values: HashMap<String, String>,
    /// The length of what they were replaced with
    expanded: Cell<usize>,
}

struct Scanner<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
    loc: Loc,
}

impl Scanner<'_> {
    fn err(&self, line: usize, msg: impl Into<String>) -> ConfigError {
        self.loc.at(line).err(msg)
    }

    fn rest(&self) -> &str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        if c == '\n' {
            self.line += 1;
        }
        Some(c)
    }

    /// Consumes one comment, if there is one here.
    fn comment(&mut self) -> Result<bool, ConfigError> {
        if self.rest().starts_with('#') || self.rest().starts_with("//") {
            while self.peek().is_some_and(|c| c != '\n') {
                self.bump();
            }
            return Ok(true);
        }
        if self.rest().starts_with("/*") {
            let start = self.line;
            let Some(len) = self.rest()[2..].find("*/") else {
                return Err(self.err(start, "comment is never closed with `*/`"));
            };
            let end = self.pos + len + 4;
            while self.pos < end {
                self.bump();
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn skip_space(&mut self) -> Result<(), ConfigError> {
        loop {
            if self.peek().is_some_and(char::is_whitespace) {
                self.bump();
            } else if !self.comment()? {
                return Ok(());
            }
        }
    }

    /// Reads the next statement, or `None` at the end of the file or enclosing block.
    /// `blocks` has the lines that the enclosing `{` are on.
    fn next_stmt(
        &mut self,
        constants: &Constants,
        blocks: &[usize],
    ) -> Result<Option<Stmt>, ConfigError> {
        let block = blocks.last().copied();
        self.skip_space()?;
        while self.peek() == Some(';') {
            self.bump();
            self.skip_space()?;
        }
        match (self.peek(), block) {
            (None, None) => return Ok(None),
            (None, Some(open)) => return Err(self.err(open, "`{` is never closed")),
            (Some('}'), Some(_)) => {
                self.bump();
                return Ok(None);
            }
            (Some('}'), None) => return Err(self.err(self.line, "unexpected `}`")),
            (Some('{'), _) => return Err(self.err(self.line, "unexpected `{`")),
            _ => {}
        }

        let start = self.pos;
        let line = self.line;
        let top = block.is_none();
        let mut words: Vec<Word> = Vec::new();
        let body = loop {
            self.skip_space()?;
            let unfinished = |s: &Self, before: &str| {
                let last = words.last().map_or(line, |w| w.line);
                s.err(last, format!("missing `;` before {before}"))
            };
            match self.peek() {
                None => return Err(unfinished(self, "the end of the file")),
                Some('}') => return Err(unfinished(self, "`}`")),
                Some(';') => {
                    self.bump();
                    break Body::None;
                }
                Some('{') => {
                    let open = self.line;
                    self.bump();
                    let is_filter =
                        is_policy(&words, "filter") || (top && words[0].text == "filter");
                    if is_filter {
                        let body_line = self.line;
                        let text = self.raw(constants, '}', open)?;
                        break Body::Raw(text, body_line);
                    }
                    if blocks.len() >= MAX_DEPTH {
                        return Err(self.err(open, "too many blocks in each other"));
                    }
                    let blocks = [blocks, &[open]].concat();
                    let mut stmts = Vec::new();
                    while let Some(stmt) = self.next_stmt(constants, &blocks)? {
                        stmts.push(stmt);
                    }
                    break Body::Block(stmts);
                }
                Some('"') => {
                    let text = self.quoted()?;
                    words.push(Word {
                        text,
                        quoted: true,
                        line: self.line,
                    });
                }
                Some(_) => {
                    let word = self.word(constants)?;
                    words.push(word);
                }
            }
            match words.as_slice() {
                // The whole definition, header included, is filter language.
                [w] if top && w.text == "function" => {
                    while !matches!(self.peek(), None | Some('{' | ';')) {
                        self.bump();
                    }
                    if self.peek() != Some('{') {
                        return Err(self.err(line, "expected `function name(...) { ... }`"));
                    }
                    self.bump();
                    let header = self.src[start..self.pos].to_string();
                    let text = self.raw(constants, '}', line)?;
                    break Body::Raw(format!("{header}{text}}}"), line);
                }
                [_, _] if top && words[0].text == "define" => {
                    let msg = "`define` is now written `let`, such as `let MY_AS = 65001;`";
                    return Err(self.err(line, msg));
                }
                [_, w] if top && words[0].text == "let" => {
                    let name = w.text.clone();
                    let valid = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                        && name.chars().all(is_name_char);
                    self.skip_space()?;
                    if !valid || self.bump() != Some('=') {
                        return Err(self.err(line, "expected `let NAME = value;`"));
                    }
                    let value = self.raw(constants, ';', line)?;
                    let value = flatten(&value);
                    if value.is_empty() {
                        return Err(self.err(line, format!("`{name}` has no value")));
                    }
                    break Body::Raw(value, line);
                }
                words if is_policy(words, "where") => {
                    self.skip_space()?;
                    let expr_line = self.line;
                    let text = self.raw(constants, ';', line)?;
                    break Body::Raw(text.trim_end().to_string(), expr_line);
                }
                _ => {}
            }
        };
        if words.first().is_none_or(|w| w.quoted) {
            return Err(self.err(line, "a statement cannot start with a quoted string"));
        }
        Ok(Some(Stmt {
            loc: self.loc.at(line),
            words,
            body,
        }))
    }

    fn lookup<'c>(
        &self,
        constants: &'c Constants,
        name: &str,
        line: usize,
    ) -> Result<&'c str, ConfigError> {
        let value = constants.values.get(name).ok_or_else(|| {
            let msg = format!("`${name}` is not defined (a `let` must come before its first use)");
            self.err(line, msg)
        })?;
        let expanded = constants.expanded.get() + value.len();
        constants.expanded.set(expanded);
        if expanded > MAX_EXPANDED {
            let most = MAX_EXPANDED >> 20;
            let msg = format!("with `${name}`, all constants together are longer than {most} MiB");
            return Err(self.err(line, msg));
        }
        Ok(value)
    }

    fn quoted(&mut self) -> Result<String, ConfigError> {
        let line = self.line;
        self.bump();
        let mut text = String::new();
        loop {
            match self.bump() {
                None | Some('\n') => return Err(self.err(line, "string is never closed with `\"`")),
                Some('"') => return Ok(text),
                Some('\\') => match self.bump() {
                    Some(c @ ('"' | '\\')) => text.push(c),
                    _ => return Err(self.err(line, "only `\\\"` and `\\\\` can be escaped")),
                },
                Some(c) => text.push(c),
            }
        }
    }

    fn word(&mut self, constants: &Constants) -> Result<Word, ConfigError> {
        let line = self.line;
        let start = self.pos;
        // `let X=1;` works without spaces; other words only have `=` in comparisons.
        while self
            .peek()
            .is_some_and(|c| !c.is_whitespace() && !matches!(c, '{' | '}' | ';' | '"' | '#'))
            && (self.peek() != Some('=') || self.src[start..self.pos].ends_with(['<', '>', '!']))
            && !self.rest().starts_with("/*")
            && !self.rest().starts_with("//")
        {
            self.bump();
        }
        if self.pos == start {
            return Err(self.err(line, "unexpected `=`"));
        }
        let text = &self.src[start..self.pos];
        let Some(name) = text.strip_prefix('$') else {
            if text.contains('$') {
                return Err(self.err(line, format!("`{text}`: `$` only works at the start")));
            }
            return Ok(Word {
                text: text.to_string(),
                quoted: false,
                line,
            });
        };
        let value = self.lookup(constants, name, line)?;
        // A constant may hold a quoted string.
        if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"'))
            && !inner.contains(['"', '\\'])
        {
            return Ok(Word {
                text: inner.to_string(),
                quoted: true,
                line,
            });
        }
        if value.contains(|c: char| c.is_whitespace() || matches!(c, '{' | '}' | '"')) {
            let msg = format!("`${name}` is not a single value, so it only works in filters");
            return Err(self.err(line, msg));
        }
        Ok(Word {
            text: value.to_string(),
            quoted: false,
            line,
        })
    }

    /// Reads filter language up to and including `end`, expanding `$NAME`. Comments are kept, and
    /// nothing inside comments or strings is interpreted.
    fn raw(
        &mut self,
        constants: &Constants,
        end: char,
        open: usize,
    ) -> Result<String, ConfigError> {
        let mut out = String::new();
        let mut depth = 0usize;
        loop {
            let from = self.pos;
            if self.comment()? {
                out.push_str(&self.src[from..self.pos]);
                continue;
            }
            let line = self.line;
            let Some(c) = self.bump() else {
                let msg = if end == ';' {
                    "missing `;`"
                } else {
                    "`{` is never closed"
                };
                return Err(self.err(open, msg));
            };
            match c {
                _ if c == end && depth == 0 => return Ok(out),
                '{' => depth += 1,
                '}' if depth == 0 => return Err(self.err(line, "missing `;` before `}`")),
                '}' => depth -= 1,
                '"' | '\'' => {
                    while let Some(s) = self.bump() {
                        if s == c {
                            break;
                        }
                    }
                    if !self.src[from + 1..self.pos].ends_with(c) {
                        return Err(self.err(line, format!("string is never closed with `{c}`")));
                    }
                    out.push_str(&self.src[from..self.pos]);
                    continue;
                }
                '$' => {
                    let len = self
                        .rest()
                        .find(|c| !is_name_char(c))
                        .unwrap_or(self.rest().len());
                    let name = self.rest()[..len].to_string();
                    self.pos += len;
                    let value = self.lookup(constants, &name, line)?;
                    out.push_str(value);
                    continue;
                }
                _ => {}
            }
            out.push(c);
        }
    }
}

/// Whether the words are the begin of `receive from a filter`, `send to a filter` or
/// `from a to b filter`, or the same with another keyword at the end. `receive filter` is how it
/// was before, and only read to say so.
fn is_policy(words: &[Word], keyword: &str) -> bool {
    let words: Vec<_> = words.iter().map(|w| w.text.as_str()).collect();
    match words[..] {
        ["receive", "from", _, last]
        | ["send", "to", _, last]
        | ["from", _, "to", _, last]
        | ["receive" | "send", last] => last == keyword,
        _ => false,
    }
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Puts a `let` value on one line without its comments, so expanding it moves no other line.
fn flatten(value: &str) -> String {
    let mut scan = Scanner {
        src: value,
        pos: 0,
        line: 1,
        loc: Loc::new(Path::new(""), 1),
    };
    let mut out = String::new();
    while let Some(c) = scan.peek() {
        if scan.comment().unwrap_or(false) || c.is_whitespace() {
            if c.is_whitespace() {
                scan.bump();
            }
            if !out.ends_with(' ') {
                out.push(' ');
            }
            continue;
        }
        scan.bump();
        out.push(c);
        if c == '"' || c == '\'' {
            while let Some(s) = scan.bump() {
                out.push(s);
                if s == c {
                    break;
                }
            }
        }
    }
    out.trim().to_string()
}
