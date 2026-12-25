//! A RESTCONF server (RFC 8040) on a Unix socket, for a web server that takes care of encryption
//! and passwords.

use std::convert::Infallible;
use std::path::Path;

use anyhow::{Context, Result};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Map, Value, json};
use tokio::net::UnixListener;

use crate::model::{self, CONFIG, split_name};
use crate::store::{LockError, Store, config_data};
use crate::xml::Element;

const MAX_BODY: usize = 64 << 20;
const JSON: &str = "application/yang-data+json";
const XML: &str = "application/yang-data+xml";
const RESTCONF: &str = "ietf-restconf";
const CAPABILITIES: [&str; 3] = [
    "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit",
    "urn:ietf:params:restconf:capability:depth:1.0",
    "urn:ietf:params:restconf:capability:fields:1.0",
];

type Reply = Response<Full<Bytes>>;

struct Error {
    status: StatusCode,
    kind: &'static str,
    tag: &'static str,
    message: String,
}

impl Error {
    fn new(status: StatusCode, tag: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            kind: "protocol",
            tag,
            message: message.into(),
        }
    }

    fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid-value", message)
    }

    fn missing() -> Self {
        let message = "there is nothing like that";
        Self::new(StatusCode::NOT_FOUND, "invalid-value", message)
    }

    fn failed(message: impl Into<String>) -> Self {
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        Self {
            kind: "application",
            ..Self::new(status, "operation-failed", message)
        }
    }

    fn not_allowed() -> Self {
        let message = "this cannot be done here";
        let status = StatusCode::METHOD_NOT_ALLOWED;
        Self::new(status, "operation-not-supported", message)
    }

    fn reply(&self, encoding: Encoding) -> Reply {
        let error = json!({
            "error-type": self.kind,
            "error-tag": self.tag,
            "error-message": self.message,
        });
        let body = json!({ "error": [error] });
        let body = encoding.write("ietf-restconf:errors", &body);
        reply(self.status, encoding.media_type(), body)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Json,
    Xml,
}

impl Encoding {
    fn media_type(self) -> &'static str {
        match self {
            Self::Json => JSON,
            Self::Xml => XML,
        }
    }

    fn suffix(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Xml => "xml",
        }
    }

    /// The one that the client likes best
    fn accepted(headers: &HeaderMap) -> Option<Self> {
        let mut best: Option<(f32, Self)> = None;
        let mut any = false;
        for value in headers.get_all(header::ACCEPT) {
            for part in value.to_str().unwrap_or_default().split(',') {
                any = true;
                let mut parts = part.split(';').map(str::trim);
                let encodings: &[Self] = match parts.next().unwrap_or_default() {
                    JSON => &[Self::Json],
                    XML => &[Self::Xml],
                    "*/*" | "application/*" => &[Self::Json, Self::Xml],
                    _ => continue,
                };
                let quality = parts.find_map(|p| p.strip_prefix("q="));
                let quality = quality.map_or(1.0, |q| q.parse().unwrap_or(0.0));
                for encoding in encodings {
                    if quality > best.map_or(0.0, |b| b.0) {
                        best = Some((quality, *encoding));
                    }
                }
            }
        }
        if any {
            best.map(|b| b.1)
        } else {
            Some(Self::Json)
        }
    }

    fn of_body(headers: &HeaderMap) -> Result<Self, Error> {
        let kind = headers.get(header::CONTENT_TYPE);
        let kind = kind.and_then(|v| v.to_str().ok()).unwrap_or_default();
        match kind.split(';').next().unwrap_or_default().trim() {
            JSON => Ok(Self::Json),
            XML => Ok(Self::Xml),
            _ => Err(Error::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "invalid-value",
                format!("expected {JSON} or {XML}"),
            )),
        }
    }

    fn write(self, name: &str, value: &Value) -> String {
        match self {
            Self::Json => {
                let mut body = Map::new();
                body.insert(name.into(), value.clone());
                Value::Object(body).to_string()
            }
            Self::Xml => {
                let elements = model::to_xml(name, value, "");
                elements.iter().map(Element::to_text).collect()
            }
        }
    }
}

fn reply(status: StatusCode, media_type: &'static str, body: String) -> Reply {
    let mut reply = Response::new(Full::new(Bytes::from(body)));
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    reply
}

fn empty(status: StatusCode) -> Reply {
    let mut reply = Response::new(Full::default());
    *reply.status_mut() = status;
    reply
}

fn with(mut reply: Reply, name: HeaderName, value: &str) -> Reply {
    if let Ok(value) = HeaderValue::from_str(value) {
        reply.headers_mut().insert(name, value);
    }
    reply
}

fn decode(text: &str) -> Result<String, Error> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let digits = [bytes.next(), bytes.next()].map(|d| {
            let digit = d.and_then(|d| char::from(d).to_digit(16));
            digit.ok_or_else(|| Error::bad("not a percent-encoded byte"))
        });
        let [high, low] = digits;
        out.push((high? << 4 | low?) as u8);
    }
    String::from_utf8(out).map_err(|_| Error::bad("not in UTF-8"))
}

/// A part of the path to a resource: a node, and the keys of an entry if it is a list
struct Step {
    name: String,
    keys: Vec<String>,
}

fn steps(path: &str) -> Result<Vec<Step>, Error> {
    let path = path.trim_matches('/');
    if path.is_empty() {
        return Ok(Vec::new());
    }
    let step = |part: &str| {
        let (name, keys) = match part.split_once('=') {
            Some((name, keys)) => (name, keys.split(',').map(decode).collect()),
            None => (part, Ok(Vec::new())),
        };
        let name = decode(name)?;
        Ok(Step { name, keys: keys? })
    };
    path.split('/').map(step).collect()
}

fn has_value(value: &Value, wanted: &str) -> bool {
    match value {
        // Names from the module itself come without it.
        Value::String(text) => {
            text == wanted || (text.split_once(':').is_some_and(|(_, name)| name == wanted))
        }
        Value::Number(number) => wanted
            .parse()
            .is_ok_and(|n: serde_json::Number| n == *number),
        Value::Bool(value) => wanted.parse().is_ok_and(|b: bool| b == *value),
        _ => false,
    }
}

/// Follows a path. Returns the qualified name of the last node and its value.
fn find(data: Value, path: &[Step]) -> Result<(String, Value), Error> {
    let (mut module, mut value) = (String::new(), data);
    let mut full_name = format!("{RESTCONF}:data");
    for step in path {
        let Value::Object(mut object) = value else {
            return Err(Error::missing());
        };
        let outer = module.clone();
        let (of_step, name) = split_name(&step.name, &outer);
        if of_step.is_empty() {
            return Err(Error::bad("the first node needs the name of its module"));
        }
        let local = (of_step == outer).then_some(name);
        let qualified = format!("{of_step}:{name}");
        let found = object.remove(&qualified);
        let found = found.or_else(|| object.remove(local?));
        value = found.ok_or_else(Error::missing)?;
        module = of_step.to_string();
        if !step.keys.is_empty() {
            let Value::Array(all) = value else {
                return Err(Error::bad(format!("`{name}` is not a list")));
            };
            let is_it = |entry: &Value| match entry {
                Value::Object(object) => {
                    let keys = model::keys(name, |key| object.contains_key(key));
                    keys.len() == step.keys.len()
                        && keys
                            .iter()
                            .zip(&step.keys)
                            .all(|(key, wanted)| has_value(&object[*key], wanted))
                }
                leaf => step.keys.len() == 1 && has_value(leaf, &step.keys[0]),
            };
            let entry = all.into_iter().find(is_it).ok_or_else(Error::missing)?;
            value = Value::Array(vec![entry]);
            full_name = qualified;
            // What follows is in this entry.
            if !std::ptr::eq(step, &path[path.len() - 1])
                && let Value::Array(mut one) = value
            {
                value = one.pop().unwrap_or_default();
            }
            continue;
        }
        full_name = qualified;
    }
    Ok((full_name, value))
}

/// `a;b/c;d(e;f)` (RFC 8040, 4.8.3)
#[derive(Debug, PartialEq)]
struct Field {
    name: String,
    inside: Vec<Field>,
}

fn fields(text: &str) -> Result<Vec<Field>, Error> {
    fn list(mut rest: &str, depth: u8) -> Option<(Vec<Field>, &str)> {
        let mut out = Vec::new();
        loop {
            let (field, after) = path(rest, depth.checked_sub(1)?)?;
            out.push(field);
            match after.strip_prefix(';') {
                Some(next) => rest = next,
                None => return Some((out, after)),
            }
        }
    }
    fn path(text: &str, depth: u8) -> Option<(Field, &str)> {
        let end = text.find(['/', '(', ')', ';']).unwrap_or(text.len());
        let (name, rest) = text.split_at(end);
        if name.is_empty() {
            return None;
        }
        let depth = depth.checked_sub(1)?;
        let (inside, rest) = if let Some(rest) = rest.strip_prefix('/') {
            let (field, rest) = path(rest, depth)?;
            (vec![field], rest)
        } else if let Some(rest) = rest.strip_prefix('(') {
            let (fields, rest) = list(rest, depth)?;
            (fields, rest.strip_prefix(')')?)
        } else {
            (Vec::new(), rest)
        };
        let name = name.into();
        Some((Field { name, inside }, rest))
    }
    match list(text, 64) {
        Some((fields, "")) => Ok(fields),
        _ => Err(Error::bad("cannot read `fields`")),
    }
}

/// Keeps only these fields, and those down to a depth.
fn select(value: Value, fields: &[Field], module: &str, depth: usize) -> Value {
    if fields.is_empty() {
        return prune(value, depth);
    }
    match value {
        Value::Array(all) => {
            let all = all.into_iter();
            all.map(|v| select(v, fields, module, depth)).collect()
        }
        Value::Object(object) => {
            let mut out = Map::new();
            for (key, value) in object {
                let (of_key, name) = split_name(&key, module);
                let is_it = |f: &&Field| {
                    let (of_field, wanted) = split_name(&f.name, module);
                    wanted == name && of_field == of_key
                };
                if let Some(field) = fields.iter().find(is_it) {
                    let value = select(value, &field.inside, of_key, depth);
                    out.insert(key.clone(), value);
                }
            }
            Value::Object(out)
        }
        leaf => leaf,
    }
}

fn prune(value: Value, depth: usize) -> Value {
    match value {
        Value::Object(_) if depth <= 1 => json!({}),
        Value::Object(object) => {
            let all = object.into_iter();
            all.map(|(k, v)| (k, prune(v, depth - 1))).collect()
        }
        Value::Array(all) => all.into_iter().map(|v| prune(v, depth)).collect(),
        leaf => leaf,
    }
}

#[derive(Default)]
struct Query {
    fields: Vec<Field>,
    depth: Option<usize>,
    content: Option<String>,
}

fn query(text: Option<&str>) -> Result<Query, Error> {
    let mut query = Query::default();
    let mut seen = Vec::new();
    for pair in text
        .unwrap_or_default()
        .split('&')
        .filter(|p| !p.is_empty())
    {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = decode(value)?;
        if seen.contains(&name) {
            return Err(Error::bad(format!("`{name}` is there twice")));
        }
        seen.push(name);
        match name {
            "fields" => query.fields = fields(&value)?,
            "depth" if value == "unbounded" => {}
            "depth" => match value.parse() {
                Ok(depth @ 1..=65535) => query.depth = Some(depth),
                _ => return Err(Error::bad("not a depth")),
            },
            "content" if ["all", "config", "nonconfig"].contains(&value.as_str()) => {
                query.content = Some(value);
            }
            _ => return Err(Error::bad(format!("`{pair}` is not supported"))),
        }
    }
    Ok(query)
}

/// Whose entity tag it is changes with the configuration.
fn etag(text: &str) -> String {
    model::fingerprint([text])
}

/// Whether one of the tags in a header is this one, for whatever encoding
fn has_tag(headers: &HeaderMap, name: HeaderName, tag: &str) -> Option<bool> {
    let mut found = None;
    for value in headers.get_all(name) {
        let value = value.to_str().unwrap_or_default();
        let mut tags = value.split(',').map(str::trim);
        let is_it = tags.any(|t| {
            let t = t.strip_prefix("W/").unwrap_or(t).trim_matches('"');
            t == "*" || t.split('-').next() == Some(tag)
        });
        found = Some(found.unwrap_or(false) || is_it);
    }
    found
}

/// Answers one request.
pub(crate) async fn handle(store: &Store, request: Request<Bytes>) -> Reply {
    let accepted = Encoding::accepted(request.headers());
    let encoding = accepted.unwrap_or(Encoding::Json);
    let result = if accepted.is_none() {
        let message = format!("only {JSON} and {XML} are available");
        let status = StatusCode::NOT_ACCEPTABLE;
        Err(Error::new(status, "invalid-value", message))
    } else {
        route(store, &request, encoding).await
    };
    result.unwrap_or_else(|error| {
        let reply = error.reply(encoding);
        if error.status == StatusCode::METHOD_NOT_ALLOWED {
            return with(reply, header::ALLOW, "GET, HEAD, OPTIONS");
        }
        reply
    })
}

async fn route(
    store: &Store,
    request: &Request<Bytes>,
    encoding: Encoding,
) -> Result<Reply, Error> {
    let path = request.uri().path();
    let is_get = [Method::GET, Method::HEAD].contains(request.method());
    let Some(rest) = path.strip_prefix("/restconf") else {
        if path == "/.well-known/host-meta" && is_get {
            let xrd = "<XRD xmlns=\"http://docs.oasis-open.org/ns/xri/xrd-1.0\">\
                       <Link rel=\"restconf\" href=\"/restconf\"/></XRD>";
            return Ok(reply(StatusCode::OK, "application/xrd+xml", xrd.into()));
        }
        return Err(Error::missing());
    };
    let show = |name: &str, value: Value| -> Result<Reply, Error> {
        if request.method() == Method::OPTIONS {
            let options = empty(StatusCode::OK);
            return Ok(with(options, header::ALLOW, "GET, HEAD, OPTIONS"));
        }
        if !is_get {
            return Err(Error::not_allowed());
        }
        let body = encoding.write(name, &value);
        Ok(reply(StatusCode::OK, encoding.media_type(), body))
    };
    match rest.trim_end_matches('/') {
        "" => {
            let root = json!({
                "data": {},
                "operations": {},
                "yang-library-version": "2019-01-04",
            });
            show("ietf-restconf:restconf", root)
        }
        "/yang-library-version" => show("ietf-restconf:yang-library-version", "2019-01-04".into()),
        "/operations" => show("ietf-restconf:operations", json!({})),
        rest => {
            let path = rest.strip_prefix("/data").ok_or_else(Error::missing)?;
            if !path.is_empty() && !path.starts_with('/') {
                return Err(Error::missing());
            }
            let path = steps(path)?;
            data(store, request, &path, encoding).await
        }
    }
}

/// How deep a path leads into the configuration: 0 for all data, 1 for the container, 2 for the
/// text in it
fn config_level(path: &[Step]) -> Option<usize> {
    let names = [format!("{CONFIG}:config"), format!("{CONFIG}:text")];
    let is_it = |(step, name): (&Step, &String)| {
        let local = (name != &names[0]).then_some("text");
        step.keys.is_empty() && (step.name == *name || Some(step.name.as_str()) == local)
    };
    (path.len() <= 2 && path.iter().zip(&names).all(is_it)).then_some(path.len())
}

async fn data(
    store: &Store,
    request: &Request<Bytes>,
    path: &[Step],
    encoding: Encoding,
) -> Result<Reply, Error> {
    let level = config_level(path);
    let method = request.method();
    if method == Method::OPTIONS {
        let methods = match level {
            Some(2) => "GET, HEAD, OPTIONS, PUT, PATCH, DELETE",
            Some(_) => "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE",
            None => "GET, HEAD, OPTIONS",
        };
        let reply = with(empty(StatusCode::OK), header::ALLOW, methods);
        if level.is_none() {
            return Ok(reply);
        }
        let patches = format!("{JSON}, {XML}");
        return Ok(with(
            reply,
            HeaderName::from_static("accept-patch"),
            &patches,
        ));
    }
    if method == Method::GET || method == Method::HEAD {
        return get(store, request, path, level, encoding).await;
    }
    let level = level.ok_or_else(Error::not_allowed)?;
    if request.uri().query().is_some_and(|q| !q.is_empty()) {
        return Err(Error::bad("there are no parameters for this method"));
    }
    change(store, request, level, encoding).await
}

async fn get(
    store: &Store,
    request: &Request<Bytes>,
    path: &[Step],
    level: Option<usize>,
    encoding: Encoding,
) -> Result<Reply, Error> {
    let query = query(request.uri().query())?;
    let content = query.content.as_deref().unwrap_or("all");
    let mut data = Map::new();
    let mut tag = None;
    if level.is_some() {
        let config = store.config().await.map_err(Error::failed)?;
        tag = Some(etag(&config.text));
        if content != "nonconfig" {
            let (name, value) = config_data(&config.text);
            data.insert(name, value);
        }
    }
    let only_config = content == "config" || level.is_some_and(|l| l > 0);
    if !only_config {
        let name = |i: usize| {
            path.get(i)
                .map(|s| s.name.rsplit(':').next().unwrap_or_default())
        };
        let without_routes = name(0).is_some_and(|n| n != "routing")
            || name(1).is_some_and(|n| n != "ribs")
            // Only what is on the way to them
            || query.depth.is_some_and(|d| d + path.len() < 5) && query.fields.is_empty();
        let table = path.get(2).filter(|_| !without_routes);
        let table = table.and_then(|s| s.keys.first().cloned());
        let state = store.state(table, without_routes).await;
        let state = state.map_err(|e| match path.len() {
            // There may be no table like that.
            3.. => Error::new(StatusCode::NOT_FOUND, "invalid-value", e),
            _ => Error::failed(e),
        })?;
        data.extend(state);
        let monitoring = json!({ "capabilities": { "capability": CAPABILITIES } });
        data.insert("ietf-restconf-monitoring:restconf-state".into(), monitoring);
    }
    if let Some(tag) = &tag
        && only_config
        && has_tag(request.headers(), header::IF_NONE_MATCH, tag) == Some(true)
    {
        return Ok(empty(StatusCode::NOT_MODIFIED));
    }
    let (name, value) = find(Value::Object(data), path)?;
    if encoding == Encoding::Xml && value.as_array().is_some_and(|all| all.len() != 1) {
        return Err(Error::bad("XML has no way to show several entries at once"));
    }
    let (module, _) = split_name(&name, "");
    let depth = query.depth.unwrap_or(usize::MAX);
    let value = select(value, &query.fields, module, depth);
    let body = encoding.write(&name, &value);
    let mut reply = reply(StatusCode::OK, encoding.media_type(), body);
    if let Some(tag) = tag {
        let tag = format!("\"{tag}-{}\"", encoding.suffix());
        reply = with(reply, header::ETAG, &tag);
    }
    Ok(reply)
}

/// The configuration in a request, which has the node at `level`
fn read_body(request: &Request<Bytes>, level: usize) -> Result<Option<String>, Error> {
    let nodes = [(RESTCONF, "data"), (CONFIG, "config"), (CONFIG, "text")];
    let wrong = || {
        let message = format!("expected `{}:{}`", nodes[level].0, nodes[level].1);
        Error::new(StatusCode::BAD_REQUEST, "malformed-message", message)
    };
    let broken = |e: anyhow::Error| {
        let status = StatusCode::BAD_REQUEST;
        Error::new(status, "malformed-message", format!("{e:#}"))
    };
    let encoding = Encoding::of_body(request.headers())?;
    let body = std::str::from_utf8(request.body()).map_err(|_| Error::bad("not in UTF-8"))?;
    if encoding == Encoding::Json {
        let mut value: Value = serde_json::from_str(body).map_err(|e| broken(e.into()))?;
        let mut outer = "";
        for (module, name) in &nodes[level..] {
            let Value::Object(object) = value else {
                return Err(wrong());
            };
            let mut all = object.into_iter();
            let Some((key, inner)) = all.next() else {
                return if outer.is_empty() {
                    Err(wrong())
                } else {
                    Ok(None)
                };
            };
            if split_name(&key, outer) != (module, name) || all.next().is_some() {
                return Err(wrong());
            }
            (value, outer) = (inner, module);
        }
        return match value {
            Value::String(text) => Ok(Some(text)),
            _ => Err(wrong()),
        };
    }
    let root = Element::parse(body).map_err(broken)?;
    let mut element = &root;
    for (i, (module, name)) in nodes.iter().enumerate().skip(level) {
        if i > level {
            match &element.children[..] {
                [] if element.text.is_empty() => return Ok(None),
                [one] => element = one,
                _ => return Err(wrong()),
            }
        }
        if !element.is(&model::namespace(module).unwrap_or_default(), name) {
            return Err(wrong());
        }
    }
    Ok(Some(element.text.clone()))
}

async fn change(
    store: &Store,
    request: &Request<Bytes>,
    level: usize,
    encoding: Encoding,
) -> Result<Reply, Error> {
    let conflict = |tag, message: String| Error::new(StatusCode::CONFLICT, tag, message);
    let _lock = store.lock("running").map_err(|e| match e {
        LockError::HeldBy(session) => {
            conflict("in-use", format!("locked by NETCONF session {session}"))
        }
        LockError::Other(message) => Error::failed(message),
    })?;
    let old = store.config().await.map_err(Error::failed)?;
    let tag = etag(&old.text);
    if has_tag(request.headers(), header::IF_MATCH, &tag) == Some(false)
        || has_tag(request.headers(), header::IF_NONE_MATCH, &tag) == Some(true)
    {
        let status = StatusCode::PRECONDITION_FAILED;
        let message = "the configuration is not the one that you know";
        return Err(Error::new(status, "operation-failed", message));
    }
    if old.confirm_within.is_some() {
        let message = "a commit has not been confirmed yet";
        return Err(conflict("in-use", message.into()));
    }
    let needed = || Error::bad("Iris needs a configuration");
    let new = match *request.method() {
        Method::PUT => read_body(request, level)?.ok_or_else(needed)?,
        // Nothing to merge changes nothing.
        Method::PATCH => read_body(request, level)?.unwrap_or_else(|| old.text.clone()),
        Method::POST if level < 2 => {
            read_body(request, level + 1)?;
            let message = "it exists already";
            return Err(conflict("resource-denied", message.into()));
        }
        Method::DELETE => return Err(needed()),
        _ => return Err(Error::not_allowed()),
    };
    if new != old.text {
        let done = store.apply(&new, None, None).await;
        done.map_err(|e| Error {
            kind: "application",
            ..Error::bad(e)
        })?;
    }
    // There is no other way to keep it here (RFC 8040, 1.4).
    let saved = store.write_startup(&new).await;
    saved.map_err(|e| Error::failed(format!("it is in use now, but not saved: {e}")))?;
    let tag = format!("\"{}-{}\"", etag(&new), encoding.suffix());
    Ok(with(empty(StatusCode::NO_CONTENT), header::ETAG, &tag))
}

/// Opens the socket. `group` may use it too, such as that of a web server.
#[cfg(unix)]
pub async fn listen(path: &Path, group: Option<&str>) -> Result<UnixListener> {
    use std::os::unix::fs::{PermissionsExt, chown};
    let id = match group {
        Some(group) => {
            let all = std::fs::read_to_string("/etc/group").context("cannot read /etc/group")?;
            let mut found = all.lines().map(|l| l.split(':'));
            let id = found.find_map(|mut l| {
                (l.next() == Some(group)).then(|| l.nth(1)?.parse::<u32>().ok())?
            });
            Some(id.with_context(|| format!("there is no group `{group}`"))?)
        }
        None => None,
    };
    let listener = iris_rpc::bind_unix_socket(path).await?;
    if id.is_some() {
        let show = || format!("cannot open {} for others", path.display());
        chown(path, None, id).with_context(show)?;
        let mode = std::fs::Permissions::from_mode(0o660);
        std::fs::set_permissions(path, mode).with_context(show)?;
    }
    Ok(listener)
}

/// Serves all that connect, without an end.
pub async fn serve(store: Store, listener: UnixListener) -> Result<()> {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(connection) => connection,
            Err(e) => {
                eprintln!("cannot accept a connection: {e}");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
        };
        let store = store.clone();
        tokio::spawn(async move {
            let answer = service_fn(move |request: Request<Incoming>| {
                let store = store.clone();
                async move { Ok::<_, Infallible>(receive(&store, request).await) }
            });
            let server = hyper::server::conn::http1::Builder::new();
            let _ = server.serve_connection(TokioIo::new(stream), answer).await;
        });
    }
}

async fn receive(store: &Store, request: Request<Incoming>) -> Reply {
    let (parts, body) = request.into_parts();
    match Limited::new(body, MAX_BODY).collect().await {
        Ok(body) => handle(store, Request::from_parts(parts, body.to_bytes())).await,
        Err(_) => {
            let status = StatusCode::PAYLOAD_TOO_LARGE;
            let error = Error::new(status, "too-big", "the request is too big");
            error.reply(Encoding::Json)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8040_fields_and_depth() {
        let data = json!({
            "a": 1,
            "m:b": { "c": [{ "d": 1, "e": { "f": 2 } }, { "d": 3 }], "x": 4 },
        });
        let run = |text: &str, depth| select(data.clone(), &fields(text).ok().unwrap(), "r", depth);
        assert_eq!(run("a", 9), json!({ "a": 1 }));
        assert_eq!(
            run("m:b/c/d;a", 9),
            json!({ "a": 1, "m:b": { "c": [{ "d": 1 }, { "d": 3 }] } })
        );
        assert_eq!(
            run("m:b(x;c(e))", 1),
            json!({ "m:b": { "x": 4, "c": [{ "e": {} }, {}] } })
        );
        assert_eq!(prune(data.clone(), 1), json!({}));
        assert_eq!(prune(data, 2), json!({ "a": 1, "m:b": {} }));
        for wrong in ["", "a;", "a(b", "a)b", "/a", "a//b", &"a(".repeat(500)] {
            assert!(fields(wrong).is_err(), "{wrong}");
        }
    }
}
