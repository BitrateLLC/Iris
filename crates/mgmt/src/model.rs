//! What is known about the YANG modules that describe the data: names, keys, and how the data
//! looks in XML.

use serde_json::{Map, Value, json};

use crate::xml::Element;

const IETF: &str = "urn:ietf:params:xml:ns:yang:";
const OWN: &str = "https://github.com/BitrateLLC/Iris/yang/";
pub(crate) const CONFIG: &str = "iris-config";

struct Module {
    name: &'static str,
    revision: &'static str,
    features: &'static [&'static str],
    /// Only its types are used.
    is_import: bool,
}

const fn module(name: &'static str, revision: &'static str) -> Module {
    Module {
        name,
        revision,
        features: &[],
        is_import: false,
    }
}

const fn types(name: &'static str, revision: &'static str) -> Module {
    Module {
        is_import: true,
        ..module(name, revision)
    }
}

const MODULES: &[Module] = &[
    module(CONFIG, "2026-12-25"),
    module("iris-routing", "2026-12-24"),
    module("iana-if-type", "2014-05-08"),
    module("ietf-interfaces", "2018-02-20"),
    module("ietf-ip", "2018-02-22"),
    Module {
        features: &["multiple-ribs", "router-id"],
        ..module("ietf-routing", "2018-03-13")
    },
    module("ietf-ipv4-unicast-routing", "2018-03-13"),
    module("ietf-ipv6-unicast-routing", "2018-03-13"),
    Module {
        features: &["etx-supported"],
        ..module("ietf-babel", "2024-10-10")
    },
    Module {
        features: &["bfd", "fast-reroute", "ldp-igp-sync", "lfa", "remote-lfa"],
        ..module("ietf-ospf", "2022-10-19")
    },
    module("ietf-bfd-types", "2022-09-22"),
    module("ietf-bfd", "2022-09-22"),
    module("ietf-bfd-ip-sh", "2022-09-22"),
    module("ietf-bfd-ip-mh", "2022-09-22"),
    module("ietf-yang-library", "2019-01-04"),
    module("ietf-restconf-monitoring", "2017-01-26"),
    types("iana-bfd-types", "2021-10-21"),
    types("iana-routing-types", "2017-12-04"),
    types("ietf-crypto-types", "2024-10-10"),
    types("ietf-datastores", "2018-02-14"),
    types("ietf-inet-types", "2013-07-15"),
    types("ietf-key-chain", "2017-06-15"),
    types("ietf-restconf", "2017-01-26"),
    types("ietf-routing-types", "2017-12-04"),
    types("ietf-yang-types", "2013-07-15"),
];

pub(crate) fn namespace(module: &str) -> Option<String> {
    MODULES.iter().find(|m| m.name == module)?;
    let base = if module.starts_with("iris-") {
        OWN
    } else {
        IETF
    };
    Some(format!("{base}{module}"))
}

/// The names of lists and of their keys. Where lists share a name, the first one with keys that
/// are there counts.
const KEYS: &[(&str, &[&str])] = &[
    ("interface", &["name"]),
    ("interfaces", &["reference"]),
    ("address", &["ip"]),
    ("control-plane-protocol", &["type", "name"]),
    ("rib", &["name"]),
    ("neighbor-objects", &["neighbor-address"]),
    ("mac-key-set", &["name"]),
    ("dtls", &["name"]),
    ("routes", &["prefix"]),
    ("area", &["area-id"]),
    ("neighbor", &["neighbor-router-id"]),
    ("area-scope-lsa-type", &["lsa-type"]),
    ("as-scope-lsa-type", &["lsa-type"]),
    ("link-scope-lsa-type", &["lsa-type"]),
    ("area-scope-lsa", &["lsa-id", "adv-router"]),
    ("as-scope-lsa", &["lsa-id", "adv-router"]),
    ("link-scope-lsa", &["lsa-id", "adv-router"]),
    ("route", &["prefix"]),
    ("protection-statistics", &["frr-protection-method"]),
    ("address-family-stats", &["address-family"]),
    ("session", &["interface", "dest-addr"]),
    ("session-group", &["source-addr", "dest-addr"]),
    ("module-set", &["name"]),
    ("module", &["name", "revision"]),
    ("module", &["name"]),
    ("import-only-module", &["name", "revision"]),
    ("schema", &["name"]),
    ("datastore", &["name"]),
];

pub(crate) fn keys(list: &str, has: impl Fn(&str) -> bool) -> &'static [&'static str] {
    let mut found = KEYS.iter().filter(|(name, _)| *name == list);
    let keys = found.find(|(_, keys)| keys.iter().all(|k| has(k)));
    keys.map_or(&[], |(_, keys)| keys)
}

/// `module:name`, or `name` in the module of the parent
pub(crate) fn split_name<'a>(name: &'a str, module: &'a str) -> (&'a str, &'a str) {
    name.split_once(':').unwrap_or((module, name))
}

/// Members of an object: keys of a list come first in XML.
pub(crate) fn members<'a>(
    list: &str,
    object: &'a Map<String, Value>,
) -> impl Iterator<Item = (&'a String, &'a Value)> {
    let keys = keys(list, |key| object.contains_key(key));
    let first = keys.iter().filter_map(|key| object.get_key_value(*key));
    let others = object.iter().filter(|(k, _)| !keys.contains(&k.as_str()));
    first.chain(others)
}

/// The elements for a member of an object in JSON
pub(crate) fn to_xml(name: &str, value: &Value, module: &str) -> Vec<Element> {
    let (module, name) = split_name(name, module);
    let namespace = namespace(module).unwrap_or_default();
    let element = |value: &Value| {
        let mut element = Element::new(&namespace, name);
        match value {
            Value::Object(object) => {
                let members = members(name, object);
                element.children = members.flat_map(|(k, v)| to_xml(k, v, module)).collect();
            }
            Value::Null | Value::Array(_) => {}
            Value::String(text) => {
                if let Some((prefix, _)) = text.split_once(':') {
                    element.text_namespace = self::namespace(prefix);
                }
                element.text.clone_from(text);
            }
            Value::Bool(_) | Value::Number(_) => element.text = value.to_string(),
        }
        element
    };
    match value {
        Value::Array(all) => all.iter().map(element).collect(),
        _ => vec![element(value)],
    }
}

/// RFC 8525, with the parts of RFC 7895 that older clients need
pub(crate) fn yang_library() -> Value {
    let describe = |module: &Module| {
        let mut out = json!({
            "name": module.name,
            "revision": module.revision,
            "namespace": namespace(module.name),
        });
        if !module.features.is_empty() {
            out["feature"] = json!(module.features);
        }
        out
    };
    let old = |module: &Module| {
        let mut out = describe(module);
        let kind = if module.is_import {
            "import"
        } else {
            "implement"
        };
        out["conformance-type"] = kind.into();
        out
    };
    let set = |name: &str, all: &[&Module]| {
        let (imports, modules): (Vec<_>, Vec<_>) = all.iter().partition(|m| m.is_import);
        json!({
            "name": name,
            "module": modules.into_iter().map(&describe).collect::<Vec<_>>(),
            "import-only-module": imports.into_iter().map(&describe).collect::<Vec<_>>(),
        })
    };
    let all: Vec<&Module> = MODULES.iter().collect();
    let config: Vec<&Module> = MODULES.iter().filter(|m| m.name == CONFIG).collect();
    json!({
        "ietf-yang-library:yang-library": {
            "module-set": [set("config", &config), set("state", &all)],
            "schema": [
                { "name": "config", "module-set": ["config"] },
                { "name": "state", "module-set": ["state"] },
            ],
            "datastore": [
                { "name": "ietf-datastores:startup", "schema": "config" },
                { "name": "ietf-datastores:candidate", "schema": "config" },
                { "name": "ietf-datastores:running", "schema": "config" },
                { "name": "ietf-datastores:operational", "schema": "state" },
            ],
            "content-id": content_id(),
        },
        "ietf-yang-library:modules-state": {
            "module-set-id": content_id(),
            "module": MODULES.iter().map(old).collect::<Vec<_>>(),
        },
    })
}

/// Changes with the modules.
pub(crate) fn content_id() -> String {
    let text = MODULES.iter().flat_map(|m| [m.name, m.revision]);
    fingerprint(text)
}

/// FNV-1a: it only has to tell texts apart that nobody chose to be alike.
pub(crate) fn fingerprint<'a>(parts: impl IntoIterator<Item = &'a str>) -> String {
    let bytes = parts.into_iter().flat_map(|part| part.bytes().chain([0]));
    let hash = bytes.fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{hash:016x}")
}
