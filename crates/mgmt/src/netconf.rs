//! A NETCONF session (RFC 6241) over standard input and output, for the SSH server to start
//! (RFC 6242).

use std::collections::BTreeMap;
use std::io::ErrorKind;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::filter;
use crate::model::{self, CONFIG};
use crate::store::{Lock, LockError, Store, config_data};
use crate::xml::Element;

const NC: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const BASE_1_1: &str = "urn:ietf:params:netconf:base:1.1";
const CAPABILITIES: &[&str] = &[
    "urn:ietf:params:netconf:base:1.0",
    BASE_1_1,
    "urn:ietf:params:netconf:capability:writable-running:1.0",
    "urn:ietf:params:netconf:capability:candidate:1.0",
    "urn:ietf:params:netconf:capability:confirmed-commit:1.1",
    "urn:ietf:params:netconf:capability:rollback-on-error:1.0",
    "urn:ietf:params:netconf:capability:validate:1.1",
    "urn:ietf:params:netconf:capability:startup:1.0",
];
/// Marks the end of a message of base:1.0.
const END: &[u8] = b"]]>]]>";
const MAX_MESSAGE: usize = 64 << 20;
const CONFIRM_TIMEOUT: u32 = 600;

/// Splits the input into messages (RFC 6242, section 4).
struct Framer<R> {
    input: R,
    buffer: Vec<u8>,
    chunked: bool,
}

impl<R: AsyncRead + Unpin> Framer<R> {
    /// Returns whether there was more.
    async fn fill(&mut self) -> Result<bool> {
        let mut part = [0; 16 << 10];
        let n = match self.input.read(&mut part).await {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::ConnectionReset => 0,
            Err(e) => return Err(e.into()),
        };
        self.buffer.extend_from_slice(&part[..n]);
        Ok(n > 0)
    }

    /// `None` at the end
    async fn next(&mut self) -> Result<Option<String>> {
        let bytes = if self.chunked {
            self.next_chunked().await?
        } else {
            self.next_marked().await?
        };
        let text = bytes.map(String::from_utf8).transpose();
        text.context("a message is not in UTF-8")
    }

    async fn next_marked(&mut self) -> Result<Option<Vec<u8>>> {
        let mut seen = 0;
        loop {
            let rest = &self.buffer[seen..];
            if let Some(at) = rest.windows(END.len()).position(|w| w == END) {
                let mut message: Vec<u8> = self.buffer.drain(..seen + at + END.len()).collect();
                message.truncate(seen + at);
                return Ok(Some(message));
            }
            seen = self.buffer.len().saturating_sub(END.len() - 1);
            if self.buffer.len() > MAX_MESSAGE {
                bail!("a message is too long");
            }
            if !self.fill().await? {
                return Ok(None);
            }
        }
    }

    /// The next line, which follows an empty one
    async fn header(&mut self) -> Result<Option<String>> {
        const LONGEST: usize = 13;
        loop {
            if let Some(end) = self.buffer.iter().skip(1).position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..end + 2).collect();
                let line = line.strip_prefix(b"\n").context("chunks must follow LF")?;
                let line = String::from_utf8(line[..line.len() - 1].to_vec())?;
                return Ok(Some(line));
            }
            if self.buffer.len() > LONGEST {
                bail!("not a chunk");
            }
            if !self.fill().await? {
                return Ok(None);
            }
        }
    }

    async fn next_chunked(&mut self) -> Result<Option<Vec<u8>>> {
        let mut message = Vec::new();
        loop {
            let Some(line) = self.header().await? else {
                return Ok(None);
            };
            let size = line.strip_prefix('#').context("not a chunk")?;
            if size == "#" && !message.is_empty() {
                return Ok(Some(message));
            }
            if !size.starts_with(|c: char| matches!(c, '1'..='9')) {
                bail!("not the size of a chunk");
            }
            let size: usize = size.parse().context("not the size of a chunk")?;
            if message.len().saturating_add(size) > MAX_MESSAGE {
                bail!("a message is too long");
            }
            while self.buffer.len() < size {
                if !self.fill().await? {
                    return Ok(None);
                }
            }
            message.extend(self.buffer.drain(..size));
        }
    }
}

async fn send<W: AsyncWrite + Unpin>(
    output: &mut W,
    message: &Element,
    chunked: bool,
) -> Result<()> {
    let text = message.to_text();
    if chunked {
        let head = format!("\n#{}\n", text.len());
        output.write_all(head.as_bytes()).await?;
        output.write_all(text.as_bytes()).await?;
        output.write_all(b"\n##\n").await?;
    } else {
        output.write_all(text.as_bytes()).await?;
        output.write_all(END).await?;
    }
    output.flush().await?;
    Ok(())
}

struct Error {
    kind: &'static str,
    tag: &'static str,
    message: String,
    info: Vec<(&'static str, String)>,
}

impl Error {
    fn new(kind: &'static str, tag: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            tag,
            message: message.into(),
            info: Vec::new(),
        }
    }

    fn failed(message: impl Into<String>) -> Self {
        Self::new("application", "operation-failed", message)
    }

    fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.info.push((name, value.into()));
        self
    }

    fn to_xml(&self) -> Element {
        let leaf = |name: &str, text: &str| Element::with_text(NC, name, text);
        let mut children = vec![
            leaf("error-type", self.kind),
            leaf("error-tag", self.tag),
            leaf("error-severity", "error"),
        ];
        if !self.message.is_empty() {
            let mut message = leaf("error-message", &self.message);
            let xml = "http://www.w3.org/XML/1998/namespace";
            message
                .attributes
                .push((xml.into(), "lang".into(), "en".into()));
            children.push(message);
        }
        if !self.info.is_empty() {
            let info = self.info.iter().map(|(name, value)| leaf(name, value));
            children.push(Element::with_children(NC, "error-info", info.collect()));
        }
        Element::with_children(NC, "rpc-error", children)
    }
}

impl From<LockError> for Error {
    fn from(error: LockError) -> Self {
        match error {
            LockError::HeldBy(session) => {
                let message = format!("locked by session {session}");
                Self::new("protocol", "lock-denied", message)
                    .with("session-id", session.to_string())
            }
            LockError::Other(message) => Self::failed(message),
        }
    }
}

type Answer = Result<Vec<Element>, Error>;

/// Rejects all parameters but these.
fn allow(operation: &Element, names: &[&str]) -> Result<(), Error> {
    let unknown = operation.children.iter();
    let mut unknown = unknown.filter(|c| c.namespace != NC || !names.contains(&c.name.as_str()));
    match unknown.next() {
        None => Ok(()),
        Some(element) => {
            let message = format!("`{}` has no parameter like that", operation.name);
            Err(Error::new("protocol", "unknown-element", message)
                .with("bad-element", element.name.as_str()))
        }
    }
}

fn missing(name: &str) -> Error {
    let message = format!("`{name}` is missing");
    Error::new("protocol", "missing-element", message).with("bad-element", name)
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new("application", "invalid-value", message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Datastore {
    Running,
    Candidate,
    Startup,
}

impl Datastore {
    fn name(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Candidate => "candidate",
            Self::Startup => "startup",
        }
    }
}

/// What a `<source>` or `<target>` names
enum Place<'a> {
    Datastore(Datastore),
    Inline(&'a Element),
}

fn place<'a>(operation: &'a Element, parameter: &str) -> Result<Place<'a>, Error> {
    let element = operation.child(parameter);
    let element = element.ok_or_else(|| missing(parameter))?;
    let [inner] = &element.children[..] else {
        return Err(missing(parameter));
    };
    let all = [Datastore::Running, Datastore::Candidate, Datastore::Startup];
    if inner.is(NC, "config") {
        return Ok(Place::Inline(inner));
    }
    match all.into_iter().find(|d| inner.is(NC, d.name())) {
        Some(datastore) => Ok(Place::Datastore(datastore)),
        None if inner.is(NC, "url") => {
            let message = "there is no `:url` capability";
            Err(Error::new("protocol", "operation-not-supported", message))
        }
        None => {
            let message = format!("not a {parameter}");
            let error = Error::new("protocol", "bad-element", message);
            Err(error.with("bad-element", inner.name.as_str()))
        }
    }
}

fn target(operation: &Element) -> Result<Datastore, Error> {
    match place(operation, "target")? {
        Place::Datastore(datastore) => Ok(datastore),
        Place::Inline(_) => {
            Err(Error::new("protocol", "bad-element", "not a target").with("bad-element", "config"))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edit {
    Merge,
    Replace,
    Create,
    Delete,
    Remove,
    None,
}

fn edit_of(element: &Element, outer: Edit) -> Result<Edit, Error> {
    Ok(match element.attribute(NC, "operation") {
        None => outer,
        Some("merge") => Edit::Merge,
        Some("replace") => Edit::Replace,
        Some("create") => Edit::Create,
        Some("delete") => Edit::Delete,
        Some("remove") => Edit::Remove,
        Some(_) => {
            let error = Error::new("protocol", "bad-attribute", "not an operation");
            return Err(error
                .with("bad-attribute", "operation")
                .with("bad-element", element.name.as_str()));
        }
    })
}

/// Applies `<config>` to a configuration, of which there may be none.
fn edit(config: &Element, old: Option<&str>, default: Edit) -> Result<Option<String>, Error> {
    let ours = model::namespace(CONFIG).unwrap_or_default();
    let mut new = old.map(ToString::to_string);
    for root in &config.children {
        if root.namespace != ours {
            let message = "only the module `iris-config` can be edited";
            return Err(Error::new("application", "unknown-namespace", message)
                .with("bad-element", root.name.as_str())
                .with("bad-namespace", root.namespace.as_str()));
        }
        let unknown = |element: &Element| {
            Error::new("application", "unknown-element", "there is no such node")
                .with("bad-element", element.name.as_str())
        };
        if root.name != "config" {
            return Err(unknown(root));
        }
        let of_root = edit_of(root, default)?;
        let exists = |name: &str| {
            Error::new(
                "application",
                "data-exists",
                format!("`{name}` exists already"),
            )
        };
        let nothing =
            |name: &str| Error::new("application", "data-missing", format!("no `{name}` there"));
        match of_root {
            Edit::Create if new.is_some() => return Err(exists("config")),
            Edit::Delete if new.is_none() => return Err(nothing("config")),
            Edit::Delete | Edit::Remove => {
                new = None;
                continue;
            }
            Edit::Replace => new = None,
            Edit::Merge | Edit::Create | Edit::None => {}
        }
        for leaf in &root.children {
            if !leaf.is(&ours, "text") || !leaf.children.is_empty() {
                return Err(unknown(leaf));
            }
            match edit_of(leaf, of_root)? {
                Edit::Create if of_root != Edit::Create && new.is_some() => {
                    return Err(exists("text"));
                }
                Edit::Delete if new.is_none() => return Err(nothing("text")),
                Edit::Delete | Edit::Remove => new = None,
                Edit::Merge | Edit::Replace | Edit::Create => new = Some(leaf.text.clone()),
                Edit::None if new.is_none() => return Err(nothing("text")),
                Edit::None => {}
            }
        }
    }
    Ok(new)
}

struct Session {
    store: Store,
    /// Also that of the process
    id: u32,
    /// Changes that are not committed, or that there are to be none left
    candidate: Option<Option<String>>,
    locks: BTreeMap<Datastore, Lock>,
    /// This session ends a commit that is not confirmed when it ends.
    has_unconfirmed: bool,
}

impl Session {
    async fn read(&self, datastore: Datastore) -> Result<Option<String>, Error> {
        let running = async || self.store.config().await.map(|c| Some(c.text));
        let text = match (datastore, &self.candidate) {
            (Datastore::Candidate, Some(text)) => return Ok(text.clone()),
            (Datastore::Startup, _) => self.store.read_startup().await.map(Some),
            _ => running().await,
        };
        text.map_err(Error::failed)
    }

    /// Fails if another session has a lock. Holds one until the result is dropped.
    fn guard(&self, datastore: Datastore) -> Result<Option<Lock>, Error> {
        if self.locks.contains_key(&datastore) || datastore == Datastore::Candidate {
            return Ok(None);
        }
        match self.store.lock(datastore.name()) {
            Ok(lock) => Ok(Some(lock)),
            Err(LockError::HeldBy(session)) => {
                let message = format!("locked by session {session}");
                Err(Error::new("protocol", "in-use", message))
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn write(&mut self, datastore: Datastore, text: Option<String>) -> Result<(), Error> {
        if datastore == Datastore::Candidate {
            self.candidate = Some(text);
            return Ok(());
        }
        let text = text.ok_or_else(|| invalid("Iris needs a configuration"))?;
        let _guard = self.guard(datastore)?;
        if datastore == Datastore::Startup {
            // It would only fail at the next start.
            self.store.check(&text).await.map_err(invalid)?;
            return self.store.write_startup(&text).await.map_err(Error::failed);
        }
        self.refuse_unconfirmed().await?;
        self.store.apply(&text, None, None).await.map_err(invalid)?;
        Ok(())
    }

    /// Nobody may change what may be taken back.
    async fn refuse_unconfirmed(&self) -> Result<(), Error> {
        let config = self.store.config().await.map_err(Error::failed)?;
        if config.confirm_within.is_some() {
            let message = "a commit has not been confirmed yet";
            return Err(Error::new("protocol", "in-use", message));
        }
        Ok(())
    }

    async fn get(&self, operation: &Element, with_state: bool) -> Answer {
        let filter = operation.child("filter");
        if let Some(kind) = filter.and_then(|f| f.attribute("", "type").or(f.attribute(NC, "type")))
            && kind != "subtree"
        {
            let message = "only subtree filters are supported";
            return Err(Error::new("protocol", "bad-attribute", message)
                .with("bad-attribute", "type")
                .with("bad-element", "filter"));
        }
        let config = if with_state {
            Some(Datastore::Running)
        } else {
            match place(operation, "source")? {
                Place::Datastore(datastore) => Some(datastore),
                Place::Inline(_) => return Err(invalid("not a datastore")),
            }
        };
        let mut data = Vec::new();
        if let Some(datastore) = config
            && let Some(text) = self.read(datastore).await?
        {
            let (name, value) = config_data(&text);
            data.extend(model::to_xml(&name, &value, ""));
        }
        if with_state {
            let wants_routes = filter.is_none_or(|f| f.children.iter().any(may_select_routes));
            let state = self.store.state(None, !wants_routes).await;
            let state = state.map_err(Error::failed)?;
            for (name, value) in &state {
                data.extend(model::to_xml(name, value, ""));
            }
        }
        if let Some(filter) = filter {
            data = filter::select(&filter.children, data);
        }
        Ok(vec![Element::with_children(NC, "data", data)])
    }

    async fn edit_config(&mut self, operation: &Element) -> Answer {
        allow(
            operation,
            &[
                "target",
                "default-operation",
                "test-option",
                "error-option",
                "config",
            ],
        )?;
        let datastore = target(operation)?;
        let choice = |name: &str| operation.child(name).map(|e| e.text.trim());
        let default = match choice("default-operation") {
            None | Some("merge") => Edit::Merge,
            Some("replace") => Edit::Replace,
            Some("none") => Edit::None,
            Some(_) => return Err(invalid("not a default operation")),
        };
        let test = choice("test-option").unwrap_or("test-then-set");
        if !["test-then-set", "set", "test-only"].contains(&test) {
            return Err(invalid("not a test option"));
        }
        // Nothing is ever changed only in part.
        let on_error = choice("error-option").unwrap_or("stop-on-error");
        if !["stop-on-error", "continue-on-error", "rollback-on-error"].contains(&on_error) {
            return Err(invalid("not an error option"));
        }
        let config = operation.child("config").ok_or_else(|| missing("config"))?;
        let old = self.read(datastore).await?;
        let base = if default == Edit::Replace {
            None
        } else {
            old.as_deref()
        };
        let new = edit(config, base, default)?;
        if test != "set"
            && let Some(text) = &new
        {
            self.store.check(text).await.map_err(invalid)?;
        }
        if test != "test-only" && new != old {
            self.write(datastore, new).await?;
        }
        Ok(ok())
    }

    async fn source(&self, operation: &Element) -> Result<Option<String>, Error> {
        match place(operation, "source")? {
            Place::Datastore(datastore) => self.read(datastore).await,
            Place::Inline(config) => edit(config, None, Edit::Merge),
        }
    }

    async fn lock(&mut self, operation: &Element) -> Answer {
        allow(operation, &["target"])?;
        let datastore = target(operation)?;
        let denied =
            |message: &str| Error::new("protocol", "lock-denied", message).with("session-id", "0");
        if self.locks.contains_key(&datastore) {
            let error = Error::new("protocol", "lock-denied", "this session has it already");
            return Err(error.with("session-id", self.id.to_string()));
        }
        if datastore == Datastore::Candidate && self.candidate.is_some() {
            return Err(denied("there are changes that are not committed"));
        }
        if datastore == Datastore::Running && !self.has_unconfirmed {
            let unconfirmed = self.refuse_unconfirmed().await;
            unconfirmed.map_err(|e| denied(&e.message))?;
        }
        let lock = self.store.lock(datastore.name())?;
        self.locks.insert(datastore, lock);
        Ok(ok())
    }

    fn unlock(&mut self, operation: &Element) -> Answer {
        allow(operation, &["target"])?;
        let datastore = target(operation)?;
        if self.locks.remove(&datastore).is_none() {
            let message = "this session has not locked it";
            return Err(Error::new("protocol", "operation-failed", message));
        }
        if datastore == Datastore::Candidate {
            self.candidate = None;
        }
        Ok(ok())
    }

    /// Whether a commit waits for a confirmation, which this one may give
    async fn unconfirmed(&self, operation: &Element) -> Result<bool, Error> {
        let config = self.store.config().await.map_err(Error::failed)?;
        let id = operation.child("persist-id").map(|e| e.text.as_str());
        match (config.confirm_within, config.token.as_deref(), id) {
            (None, _, None) => Ok(false),
            (None, _, Some(_)) => Err(invalid("no commit waits for a confirmation")),
            (Some(_), Some(token), Some(id)) if token == id => Ok(true),
            (Some(_), None, None) if self.has_unconfirmed => Ok(true),
            (Some(_), _, Some(_)) => Err(invalid("not the `persist-id` of the last commit")),
            (Some(_), _, None) => {
                let message = "another session has a commit that is not confirmed yet";
                Err(Error::new("protocol", "in-use", message))
            }
        }
    }

    async fn commit(&mut self, operation: &Element) -> Answer {
        allow(
            operation,
            &["confirmed", "confirm-timeout", "persist", "persist-id"],
        )?;
        let _guard = self.guard(Datastore::Running)?;
        let unconfirmed = self.unconfirmed(operation).await?;
        let confirmed = operation.child("confirmed").is_some();
        let timeout = match operation.child("confirm-timeout") {
            None => CONFIRM_TIMEOUT,
            Some(timeout) => match timeout.text.trim().parse() {
                Ok(timeout) if timeout > 0 => timeout,
                _ => return Err(invalid("not a timeout")),
            },
        };
        let persist = operation.child("persist").map(|e| e.text.clone());
        if !confirmed && (persist.is_some() || operation.child("confirm-timeout").is_some()) {
            return Err(missing("confirmed"));
        }
        let text = match self.candidate.clone() {
            Some(Some(text)) => Some(text),
            Some(None) => return Err(invalid("Iris needs a configuration")),
            None if confirmed => self.read(Datastore::Running).await?,
            None => None,
        };
        let is_persistent = persist.is_some();
        match text {
            Some(text) => {
                let timeout = confirmed.then_some(timeout);
                let done = self.store.apply(&text, timeout, persist).await;
                done.map_err(invalid)?;
            }
            None if unconfirmed => {
                self.store.confirm().await.map_err(Error::failed)?;
            }
            None => {}
        }
        self.candidate = None;
        self.has_unconfirmed = confirmed && !is_persistent;
        Ok(ok())
    }

    async fn cancel_commit(&mut self, operation: &Element) -> Answer {
        allow(operation, &["persist-id"])?;
        if !self.unconfirmed(operation).await? {
            return Err(Error::failed("no commit waits for a confirmation"));
        }
        self.store.rollback().await.map_err(Error::failed)?;
        self.has_unconfirmed = false;
        Ok(ok())
    }

    fn kill_session(&self, operation: &Element) -> Answer {
        allow(operation, &["session-id"])?;
        let id = operation.child("session-id");
        let id = id.ok_or_else(|| missing("session-id"))?.text.trim();
        let id: u32 = id.parse().map_err(|_| invalid("not a session"))?;
        if id == self.id {
            return Err(invalid("this is the session itself"));
        }
        // Processes other than sessions must be out of reach.
        let own = |id: u32, file: &str| std::fs::read(format!("/proc/{id}/{file}")).ok();
        let program = |id: u32| std::fs::read_link(format!("/proc/{id}/exe")).ok();
        let arguments = own(id, "cmdline").unwrap_or_default();
        let is_session = program(id).is_some()
            && program(id) == program(std::process::id())
            && arguments.split(|b| *b == 0).any(|a| a == b"netconf");
        if !is_session {
            return Err(invalid("there is no such session"));
        }
        let done = std::process::Command::new("kill")
            .arg(id.to_string())
            .output();
        match done {
            Ok(output) if output.status.success() => Ok(ok()),
            _ => Err(Error::failed("cannot stop the session")),
        }
    }

    /// Returns what to put into the reply, and whether the session ends.
    async fn handle(&mut self, rpc: &Element) -> (Answer, bool) {
        let [operation] = &rpc.children[..] else {
            let message = "a request must have one operation";
            return (Err(Error::new("rpc", "missing-element", message)), false);
        };
        let answer = if operation.namespace == NC {
            match operation.name.as_str() {
                "get" => match allow(operation, &["filter"]) {
                    Ok(()) => self.get(operation, true).await,
                    Err(e) => Err(e),
                },
                "get-config" => match allow(operation, &["source", "filter"]) {
                    Ok(()) => self.get(operation, false).await,
                    Err(e) => Err(e),
                },
                "edit-config" => self.edit_config(operation).await,
                "copy-config" => self.copy_config(operation).await,
                "lock" => self.lock(operation).await,
                "unlock" => self.unlock(operation),
                "commit" => self.commit(operation).await,
                "cancel-commit" => self.cancel_commit(operation).await,
                "discard-changes" => {
                    self.candidate = None;
                    Ok(ok())
                }
                "validate" => self.validate(operation).await,
                "kill-session" => self.kill_session(operation),
                "close-session" => return (Ok(ok()), true),
                "delete-config" => {
                    let message = "Iris could not start again without a configuration";
                    Err(Error::new("protocol", "operation-not-supported", message))
                }
                _ => Err(unknown_operation(operation)),
            }
        } else {
            Err(unknown_operation(operation))
        };
        (answer, false)
    }

    async fn copy_config(&mut self, operation: &Element) -> Answer {
        allow(operation, &["source", "target"])?;
        let datastore = target(operation)?;
        if let Place::Datastore(source) = place(operation, "source")?
            && source == datastore
        {
            return Err(invalid("source and target are the same"));
        }
        let text = self.source(operation).await?;
        self.write(datastore, text).await?;
        Ok(ok())
    }

    async fn validate(&self, operation: &Element) -> Answer {
        allow(operation, &["source"])?;
        let text = self.source(operation).await?;
        let text = text.ok_or_else(|| invalid("Iris needs a configuration"))?;
        self.store.check(&text).await.map_err(invalid)?;
        Ok(ok())
    }

    async fn end(&mut self) {
        if std::mem::take(&mut self.has_unconfirmed) {
            let _ = self.store.rollback().await;
        }
    }
}

fn unknown_operation(operation: &Element) -> Error {
    let message = format!("there is no operation `{}`", operation.name);
    Error::new("protocol", "operation-not-supported", message)
}

fn ok() -> Vec<Element> {
    vec![Element::new(NC, "ok")]
}

/// Whether part of a filter could select routes, which are only fetched then
fn may_select_routes(filter: &Element) -> bool {
    let mut path = filter;
    for name in ["routing", "ribs"] {
        if path.name != name {
            return false;
        }
        if path.children.is_empty() {
            return true;
        }
        let next = path.children.iter().find(|c| c.name == "ribs");
        match next {
            Some(next) if name == "routing" => path = next,
            _ => return name == "ribs",
        }
    }
    true
}

fn hello(id: u32) -> Element {
    let library = "urn:ietf:params:netconf:capability:yang-library:1.0";
    let content = model::content_id();
    let library = format!("{library}?revision=2019-01-04&module-set-id={content}");
    let all = CAPABILITIES.iter().map(ToString::to_string);
    let all = all.chain([library]);
    let all = all.map(|c| Element::with_text(NC, "capability", c));
    let children = vec![
        Element::with_children(NC, "capabilities", all.collect()),
        Element::with_text(NC, "session-id", id.to_string()),
    ];
    Element::with_children(NC, "hello", children)
}

/// Talks to a client until it leaves.
pub async fn serve<R, W>(store: Store, input: R, output: W) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut session = Session {
        store,
        id: std::process::id(),
        candidate: None,
        locks: BTreeMap::new(),
        has_unconfirmed: false,
    };
    let stopped = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            if let (Ok(mut a), Ok(mut b)) = (
                signal(SignalKind::terminate()),
                signal(SignalKind::hangup()),
            ) {
                tokio::select! {
                    _ = a.recv() => {}
                    _ = b.recv() => {}
                }
                return;
            }
        }
        std::future::pending().await
    };
    let result = tokio::select! {
        result = talk(&mut session, input, output) => result,
        () = stopped => Ok(()),
    };
    session.end().await;
    result
}

async fn talk<R, W>(session: &mut Session, input: R, mut output: W) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut framer = Framer {
        input,
        buffer: Vec::new(),
        chunked: false,
    };
    send(&mut output, &hello(session.id), false).await?;
    let Some(first) = framer.next().await? else {
        return Ok(());
    };
    let first = Element::parse(&first).context("not a <hello>")?;
    let capabilities = first.child("capabilities");
    let capabilities =
        capabilities.filter(|_| first.is(NC, "hello") && first.child("session-id").is_none());
    let capabilities = &capabilities.context("not a <hello> of a client")?.children;
    let has = |name: &str| capabilities.iter().any(|c| c.text.trim() == name);
    let chunked = has(BASE_1_1);
    if !chunked && !has(CAPABILITIES[0]) {
        bail!("no common version of NETCONF");
    }
    framer.chunked = chunked;
    while let Some(message) = framer.next().await? {
        let mut reply = Element::new(NC, "rpc-reply");
        let rpc = match Element::parse(&message) {
            Ok(rpc) => rpc,
            Err(e) => {
                // Without its number nobody could tell what an answer is for.
                let error = Error::new("rpc", "malformed-message", format!("{e:#}"));
                reply.children.push(error.to_xml());
                send(&mut output, &reply, chunked).await?;
                if chunked {
                    continue;
                }
                bail!("malformed message: {e:#}");
            }
        };
        reply.attributes.clone_from(&rpc.attributes);
        let (answer, ends) = if !rpc.is(NC, "rpc") {
            let error = Error::new("rpc", "unknown-element", "expected <rpc>");
            (Err(error.with("bad-element", rpc.name.as_str())), false)
        } else if rpc.attribute("", "message-id").is_none() {
            let error = Error::new("rpc", "missing-attribute", "`message-id` is missing");
            let error = error.with("bad-attribute", "message-id");
            (Err(error.with("bad-element", "rpc")), false)
        } else {
            session.handle(&rpc).await
        };
        match answer {
            Ok(children) => reply.children = children,
            Err(error) => reply.children.push(error.to_xml()),
        }
        send(&mut output, &reply, chunked).await?;
        if ends {
            break;
        }
    }
    Ok(())
}
