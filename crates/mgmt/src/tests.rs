//! Both protocols with an `irisd` that keeps its configuration as mere text.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use http_body_util::BodyExt;
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use iris_core::IrisDaemon;
use iris_rpc::{ActiveConfig, Change, ReconfigureHandler};
use iris_sys::memory::MemoryKernelBackend;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use crate::xml::Element;
use crate::{Store, netconf, restconf};

#[derive(Default)]
struct Texts {
    active: ActiveConfig,
    previous: String,
}

struct Handler(Mutex<Texts>);

#[async_trait]
impl ReconfigureHandler for Handler {
    async fn reconfigure(&self, change: Change) -> Result<String, String> {
        self.check(change.clone()).await?;
        let mut texts = self.0.lock().unwrap();
        let text = change.text.unwrap();
        texts.previous = std::mem::replace(&mut texts.active.text, text);
        texts.active.confirm_within = change.confirm_within;
        texts.active.token = change.token;
        Ok(String::new())
    }

    async fn check(&self, change: Change) -> Result<String, String> {
        match change.text.unwrap() {
            text if text.starts_with("wrong") => Err("this is wrong".into()),
            _ => Ok(String::new()),
        }
    }

    async fn active_config(&self) -> Result<ActiveConfig, String> {
        Ok(self.0.lock().unwrap().active.clone())
    }

    async fn confirm(&self) -> Result<String, String> {
        self.0.lock().unwrap().active.confirm_within = None;
        Ok(String::new())
    }

    async fn rollback(&self) -> Result<String, String> {
        let mut texts = self.0.lock().unwrap();
        texts.active.text = texts.previous.clone();
        texts.active.confirm_within = None;
        Ok(String::new())
    }
}

struct Lab {
    dir: PathBuf,
    store: Store,
    handler: Arc<Handler>,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Lab {
    async fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("iris-mgmt-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (file, socket) = (dir.join("iris.conf"), dir.join("socket"));
        std::fs::write(&file, "saved").unwrap();
        let active = ActiveConfig {
            text: "old & <new>".into(),
            path: file.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let texts = Texts {
            active,
            ..Default::default()
        };
        let handler = Arc::new(Handler(Mutex::new(texts)));
        let kernel = Arc::new(MemoryKernelBackend::new());
        let daemon = Arc::new(IrisDaemon::new("10.0.0.1".parse().unwrap(), kernel));
        daemon
            .create_table("master4", iris_types::AddrFamily::Ipv4)
            .await
            .unwrap();
        let listener = iris_rpc::bind_unix_socket(&socket).await.unwrap();
        let (path, reconf) = (socket.clone(), Arc::clone(&handler));
        tokio::spawn(async move {
            iris_rpc::serve_unix_listener(daemon, Some(reconf), listener, &path).await
        });
        let store = Store::new(socket);
        Self {
            dir,
            store,
            handler,
        }
    }

    fn active(&self) -> ActiveConfig {
        self.handler.0.lock().unwrap().active.clone()
    }

    fn saved(&self) -> String {
        std::fs::read_to_string(self.dir.join("iris.conf")).unwrap()
    }

    async fn ask(&self, method: &str, uri: &str, headers: &[(&str, &str)], body: &str) -> Answer {
        let mut request = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Bytes::from(body.to_string())).unwrap();
        let reply = restconf::handle(&self.store, request).await;
        let (parts, body) = reply.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        let tag = parts.headers.get("etag");
        Answer {
            status: parts.status.as_u16(),
            tag: tag.map(|t| t.to_str().unwrap().to_string()),
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }
}

#[derive(Debug)]
struct Answer {
    status: u16,
    tag: Option<String>,
    body: String,
}

struct Client {
    stream: DuplexStream,
    chunked: bool,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

const NC: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

impl Client {
    async fn new(lab: &Lab, chunked: bool) -> Self {
        let (stream, other) = tokio::io::duplex(1000);
        let (input, output) = tokio::io::split(other);
        let task = tokio::spawn(netconf::serve(lab.store.clone(), input, output));
        let mut client = Self {
            stream,
            chunked: false,
            task,
        };
        let hello = client.receive().await;
        assert!(hello.child("session-id").is_some());
        let version = if chunked { "1.1" } else { "1.0" };
        let hello = format!(
            "<hello xmlns=\"{NC}\"><capabilities><capability>urn:ietf:params:netconf:base:{version}\
             </capability></capabilities></hello>"
        );
        client.send(&hello).await;
        client.chunked = chunked;
        client
    }

    async fn send(&mut self, text: &str) {
        if !self.chunked {
            let text = format!("{text}]]>]]>");
            return self.stream.write_all(text.as_bytes()).await.unwrap();
        }
        // In chunks, and those in parts
        for part in text.as_bytes().chunks(77) {
            let head = format!("\n#{}\n", part.len());
            self.stream.write_all(head.as_bytes()).await.unwrap();
            self.stream
                .write_all(&part[..part.len() / 2])
                .await
                .unwrap();
            tokio::task::yield_now().await;
            self.stream
                .write_all(&part[part.len() / 2..])
                .await
                .unwrap();
        }
        self.stream.write_all(b"\n##\n").await.unwrap();
    }

    async fn receive(&mut self) -> Element {
        let end: &[u8] = if self.chunked { b"\n##\n" } else { b"]]>]]>" };
        let mut all = Vec::new();
        while !all.ends_with(end) {
            all.push(self.stream.read_u8().await.unwrap());
        }
        all.truncate(all.len() - end.len());
        let text = String::from_utf8(all).unwrap();
        let text = text.strip_prefix("\n#").map_or(text.as_str(), |t| {
            let (length, text) = t.split_once('\n').unwrap();
            assert_eq!(length.parse::<usize>().unwrap(), text.len());
            text
        });
        Element::parse(text).unwrap()
    }

    /// What is in the answer: `ok`, the tag of the error, or the data
    async fn ask(&mut self, operation: &str) -> String {
        let rpc = format!("<rpc message-id=\"7\" xmlns=\"{NC}\" x=\"y\">{operation}</rpc>");
        self.send(&rpc).await;
        let reply = self.receive().await;
        assert_eq!(reply.attribute("", "message-id"), Some("7"));
        assert_eq!(reply.attribute("", "x"), Some("y"));
        let [answer] = &reply.children[..] else {
            panic!("{reply:?}");
        };
        match answer.name.as_str() {
            "rpc-error" => answer.child("error-tag").unwrap().text.clone(),
            "data" => answer.children.iter().map(Element::to_text).collect(),
            name => name.into(),
        }
    }
}

fn config(text: &str) -> String {
    let ns = "https://github.com/BitrateLLC/Iris/yang/iris-config";
    format!("<config xmlns=\"{ns}\"><text>{text}</text></config>")
}

fn edit(target: &str, text: &str) -> String {
    let config = config(text);
    format!("<edit-config><target><{target}/></target><config>{config}</config></edit-config>")
}

#[tokio::test]
async fn rfc6241_a_session_changes_the_configuration() {
    let lab = Lab::new("netconf").await;
    let mut c = Client::new(&lab, true).await;
    let get = |from: &str| format!("<get-config><source><{from}/></source></get-config>");
    assert_eq!(
        c.ask(&get("running")).await,
        config("old &amp; &lt;new&gt;")
    );
    assert_eq!(c.ask(&get("startup")).await, config("saved"));

    // Changes take effect with the commit, and nobody else may change something before it.
    let lock = "<lock><target><running/></target></lock>";
    assert_eq!(c.ask(lock).await, "ok");
    assert_eq!(c.ask(lock).await, "lock-denied");
    assert!(lab.store.lock("running").is_err());
    let unlock = lock.replace("lock", "unlock");
    assert_eq!(c.ask(&edit("candidate", "a new one")).await, "ok");
    assert_eq!(c.ask(&get("candidate")).await, config("a new one"));
    assert_eq!(lab.active().text, "old & <new>");
    assert_eq!(c.ask("<commit/>").await, "ok");
    assert_eq!(lab.active().text, "a new one");
    assert_eq!(c.ask(&unlock).await, "ok");
    assert_eq!(c.ask(&unlock).await, "operation-failed");
    assert_eq!(lab.saved(), "saved");
    let copy = "<copy-config><target><startup/></target><source><running/></source></copy-config>";
    assert_eq!(c.ask(copy).await, "ok");
    assert_eq!(lab.saved(), "a new one");

    // Mistakes change nothing.
    assert_eq!(c.ask(&edit("candidate", "wrong")).await, "invalid-value");
    assert_eq!(c.ask(&edit("running", "wrong")).await, "invalid-value");
    let other = edit("running", "x").replace("Iris/yang/iris-config", "x");
    assert_eq!(c.ask(&other).await, "unknown-namespace");
    let mut create = edit("running", "x");
    create = create.replace(
        "<text",
        "<text nc:operation=\"create\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\"",
    );
    assert_eq!(c.ask(&create).await, "data-exists");
    let delete = create.replace("create", "delete");
    assert_eq!(c.ask(&delete).await, "invalid-value");
    assert_eq!(c.ask("<delete-config/>").await, "operation-not-supported");
    assert_eq!(c.ask("<get><what/></get>").await, "unknown-element");
    assert_eq!(
        c.ask("<kill-session><session-id>1</session-id></kill-session>")
            .await,
        "invalid-value"
    );
    assert_eq!(lab.active().text, "a new one");

    c.send("<rpc><nothing/>").await;
    let reply = c.receive().await;
    let tag = &reply.children[0].child("error-tag").unwrap().text;
    assert_eq!(tag, "malformed-message");
    assert_eq!(c.ask("<close-session/>").await, "ok");
    c.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn rfc6241_a_commit_has_to_be_confirmed() {
    let lab = Lab::new("confirm").await;
    let mut a = Client::new(&lab, false).await;
    let mut b = Client::new(&lab, true).await;
    let confirmed = "<commit><confirmed/><confirm-timeout>9</confirm-timeout></commit>";
    let pending = || (lab.active().text, lab.active().confirm_within);
    a.ask(&edit("candidate", "1")).await;
    assert_eq!(a.ask(confirmed).await, "ok");
    assert_eq!(pending(), ("1".into(), Some(9)));
    assert_eq!(b.ask("<commit/>").await, "in-use");
    assert_eq!(b.ask(&edit("running", "3")).await, "in-use");
    assert_eq!(a.ask("<commit/>").await, "ok");
    assert_eq!(pending(), ("1".into(), None));

    // It ends with its session, unless it has a name.
    a.ask(&edit("candidate", "2")).await;
    assert_eq!(a.ask(confirmed).await, "ok");
    assert_eq!(a.ask("<close-session/>").await, "ok");
    a.task.await.unwrap().unwrap();
    assert_eq!(pending(), ("1".into(), None));

    let mut a = Client::new(&lab, true).await;
    a.ask(&edit("candidate", "4")).await;
    let named = "<commit><confirmed/><persist>me</persist></commit>";
    assert_eq!(a.ask(named).await, "ok");
    a.ask("<close-session/>").await;
    a.task.await.unwrap().unwrap();
    assert_eq!(pending(), ("4".into(), Some(600)));
    let by = |id: &str| format!("<commit><persist-id>{id}</persist-id></commit>");
    assert_eq!(b.ask(&by("you")).await, "invalid-value");
    assert_eq!(b.ask(&by("me")).await, "ok");
    assert_eq!(pending(), ("4".into(), None));
    assert_eq!(b.ask(&by("me")).await, "invalid-value");
}

#[tokio::test]
async fn rfc6241_state_with_a_filter() {
    let lab = Lab::new("state").await;
    let mut c = Client::new(&lab, true).await;
    let routing = |inside: &str| {
        let ns = "urn:ietf:params:xml:ns:yang:ietf-routing";
        format!("<get><filter><routing xmlns=\"{ns}\">{inside}</routing></filter></get>")
    };
    let found = c.ask(&routing("<router-id/>")).await;
    let ns = "urn:ietf:params:xml:ns:yang:ietf-routing";
    assert_eq!(
        found,
        format!("<routing xmlns=\"{ns}\"><router-id>10.0.0.1</router-id></routing>")
    );
    let v4 = "urn:ietf:params:xml:ns:yang:ietf-ipv4-unicast-routing";
    let rib = format!(
        "<ribs><rib><address-family xmlns:v=\"{v4}\">v:ipv4-unicast</address-family><name/></rib></ribs>"
    );
    let found = c.ask(&routing(&rib)).await;
    assert!(found.contains("<name>master4</name>"), "{found}");
    let rib = rib.replace("ipv4", "ipv6");
    assert_eq!(c.ask(&routing(&rib)).await, "");
    assert!(c.ask("<get/>").await.contains("<module-set-id"));
}

#[tokio::test]
async fn rfc8040_state_and_configuration() {
    let lab = Lab::new("restconf").await;
    let get = async |uri: &str| lab.ask("GET", uri, &[], "").await;
    let root = get("/.well-known/host-meta").await;
    assert!(root.body.contains("rel=\"restconf\" href=\"/restconf\""));
    assert_eq!(get("/restconf/yang-library-version").await.status, 200);
    let id = "/restconf/data/ietf-routing:routing/router-id";
    let answer = get(id).await;
    assert_eq!(answer.body, "{\"ietf-routing:router-id\":\"10.0.0.1\"}");
    let xml = [("accept", "text/html, application/yang-data+xml;q=0.5")];
    let answer = lab.ask("GET", id, &xml, "").await;
    assert_eq!(
        answer.body,
        "<router-id xmlns=\"urn:ietf:params:xml:ns:yang:ietf-routing\">10.0.0.1</router-id>"
    );
    let rib = "/restconf/data/ietf-routing:routing/ribs/rib=master%34";
    let answer = get(&format!("{rib}?fields=name;default-rib")).await;
    let expected = "{\"ietf-routing:rib\":[{\"default-rib\":true,\"name\":\"master4\"}]}";
    assert_eq!(answer.body, expected);
    let depth = get("/restconf/data?depth=1").await;
    assert_eq!(depth.body, "{\"ietf-restconf:data\":{}}");
    for (status, uri) in [
        (404, "/restconf/data/ietf-routing:routing/ribs/rib=nothing"),
        (404, "/restconf/data/ietf-routing:nothing"),
        (404, "/else"),
        (400, "/restconf/data/routing"),
        (400, "/restconf/data/ietf-routing:routing?depth=0"),
        (400, "/restconf/data/ietf-routing:routing?what=1"),
        (400, "/restconf/data/ietf-routing:routing%zz"),
    ] {
        assert_eq!(get(uri).await.status, status, "{uri}");
    }

    let uri = "/restconf/data/iris-config:config";
    let old = get(uri).await;
    let tag = old.tag.unwrap();
    let expected = "{\"iris-config:config\":{\"text\":\"old & <new>\"}}";
    assert_eq!(old.body, expected);
    let same = lab.ask("GET", uri, &[("if-none-match", &tag)], "").await;
    assert_eq!(same.status, StatusCode::NOT_MODIFIED);
    let json = ("content-type", "application/yang-data+json");
    let body = "{\"iris-config:config\":{\"text\":\"new\"}}";
    let put = lab.ask("PUT", uri, &[json, ("if-match", &tag)], body).await;
    assert_eq!((put.status, put.body.as_str()), (204, ""));
    assert_ne!(put.tag, Some(tag.clone()));
    assert_eq!(
        (lab.active().text, lab.saved()),
        ("new".into(), "new".into())
    );
    let xml = ("content-type", "application/yang-data+xml");
    let patch = config("newer");
    assert_eq!(lab.ask("PATCH", uri, &[xml], &patch).await.status, 204);
    assert_eq!(lab.saved(), "newer");

    let wrong = body.replace("new", "wrong");
    let lock = lab.store.lock("running").ok().unwrap();
    assert_eq!(lab.ask("PUT", uri, &[json], body).await.status, 409);
    drop(lock);
    for (status, method, uri, headers, body) in [
        (412, "PUT", uri, vec![json, ("if-match", &tag)], body),
        (415, "PUT", uri, vec![], body),
        (400, "PUT", uri, vec![json], &wrong),
        (400, "PUT", uri, vec![json], "{}"),
        (400, "PUT", uri, vec![xml], body),
        (400, "DELETE", uri, vec![], ""),
        (409, "POST", "/restconf/data", vec![json], body),
        (405, "PUT", id, vec![json], body),
        (406, "GET", id, vec![("accept", "text/html")], ""),
    ] {
        let answer = lab.ask(method, uri, &headers, body).await;
        assert_eq!(answer.status, status, "{method} {uri} {body}: {answer:?}");
        assert!(answer.body.contains("ietf-restconf:errors"));
    }
    assert_eq!(
        (lab.active().text, lab.saved()),
        ("newer".into(), "newer".into())
    );
}
