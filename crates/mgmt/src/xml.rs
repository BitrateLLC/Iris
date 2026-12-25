//! XML as NETCONF and RESTCONF use it: elements with namespaces, and either text or children.

use anyhow::{Context, Result, bail};
use quick_xml::NsReader;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{QName, ResolveResult};

const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Element {
    pub namespace: String,
    pub name: String,
    /// Namespace, name and value
    pub attributes: Vec<(String, String, String)>,
    pub children: Vec<Self>,
    pub text: String,
    /// If the text may be a name with a prefix: what that stands for
    pub text_namespace: Option<String>,
}

fn namespace(result: &ResolveResult<'_>) -> Result<String> {
    match result {
        ResolveResult::Bound(namespace) => Ok(namespace.as_ref().to_string()),
        ResolveResult::Unbound => Ok(String::new()),
        ResolveResult::Unknown(prefix) => bail!("the prefix `{prefix}` is not declared"),
    }
}

impl Element {
    pub fn new(namespace: &str, name: &str) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
            ..Self::default()
        }
    }

    pub fn with_text(namespace: &str, name: &str, text: impl Into<String>) -> Self {
        let text = text.into();
        Self {
            text,
            ..Self::new(namespace, name)
        }
    }

    pub fn with_children(namespace: &str, name: &str, children: Vec<Self>) -> Self {
        Self {
            children,
            ..Self::new(namespace, name)
        }
    }

    pub fn is(&self, namespace: &str, name: &str) -> bool {
        self.namespace == namespace && self.name == name
    }

    /// The child with this name in the same namespace
    pub fn child(&self, name: &str) -> Option<&Self> {
        self.children.iter().find(|c| c.is(&self.namespace, name))
    }

    pub fn attribute(&self, namespace: &str, name: &str) -> Option<&str> {
        let found = |a: &&(String, String, String)| a.0 == namespace && a.1 == name;
        self.attributes.iter().find(found).map(|a| a.2.as_str())
    }

    /// Reads a document. There are no document types in these protocols.
    pub fn parse(text: &str) -> Result<Self> {
        let mut reader = NsReader::from_str(text);
        let mut open: Vec<Self> = Vec::new();
        loop {
            match reader.read_event()? {
                Event::Start(start) => {
                    if open.len() >= MAX_DEPTH {
                        bail!("elements are nested too deeply");
                    }
                    open.push(Self::start(&reader, &start)?);
                }
                Event::Empty(start) => {
                    let element = Self::start(&reader, &start)?;
                    match open.last_mut() {
                        Some(parent) => parent.children.push(element),
                        None => return Self::finish(reader, element),
                    }
                }
                Event::End(_) => {
                    let mut element = open.pop().context("an element ends that did not begin")?;
                    if element.children.is_empty() {
                        element.find_text_namespace(&reader);
                    } else if element.text.trim().is_empty() {
                        element.text.clear();
                    } else {
                        bail!("`{}` has both text and elements", element.name);
                    }
                    match open.last_mut() {
                        Some(parent) => parent.children.push(element),
                        None => return Self::finish(reader, element),
                    }
                }
                Event::Text(text) => Self::add_text(&mut open, &text.xml10_content())?,
                Event::CData(text) => Self::add_text(&mut open, &text.xml10_content())?,
                Event::GeneralRef(reference) => {
                    let name: &str = &reference;
                    let resolved = match reference.resolve_char_ref()? {
                        Some(c) => c.to_string(),
                        None => quick_xml::escape::resolve_predefined_entity(name)
                            .with_context(|| format!("unknown entity `{name}`"))?
                            .to_string(),
                    };
                    Self::add_text(&mut open, &resolved)?;
                }
                Event::DocType(_) => bail!("document types are not allowed"),
                Event::Comment(_) | Event::Decl(_) | Event::PI(_) => {}
                Event::Eof => bail!("the document ends too early"),
            }
        }
    }

    fn add_text(open: &mut [Self], text: &str) -> Result<()> {
        match open.last_mut() {
            Some(element) => element.text.push_str(text),
            None if text.trim().is_empty() => {}
            None => bail!("text outside of the document"),
        }
        Ok(())
    }

    fn finish(mut reader: NsReader<&[u8]>, element: Self) -> Result<Self> {
        loop {
            match reader.read_event()? {
                Event::Eof => return Ok(element),
                Event::Comment(_) | Event::PI(_) => {}
                Event::Text(text) if text.xml10_content().trim().is_empty() => {}
                _ => bail!("something follows after the document"),
            }
        }
    }

    fn start(reader: &NsReader<&[u8]>, start: &BytesStart<'_>) -> Result<Self> {
        let (found, name) = reader.resolver().resolve_element(start.name());
        let mut element = Self::new(&namespace(&found)?, name.as_ref());
        for attribute in start.attributes() {
            let attribute = attribute?;
            if attribute.key.as_namespace_binding().is_some() {
                continue;
            }
            let (found, name) = reader.resolver().resolve_attribute(attribute.key);
            let value = attribute.normalized_value(XmlVersion::Explicit1_0)?;
            let name = name.as_ref().to_string();
            let attribute = (namespace(&found)?, name, value.into_owned());
            element.attributes.push(attribute);
        }
        Ok(element)
    }

    fn find_text_namespace(&mut self, reader: &NsReader<&[u8]>) {
        let text = self.text.trim();
        if text.contains(char::is_whitespace) {
            return;
        }
        let prefix = QName(text).prefix();
        if prefix.is_none() {
            return;
        }
        let found = reader.resolver().resolve_prefix(prefix, false);
        if let ResolveResult::Bound(namespace) = found {
            self.text_namespace = Some(namespace.as_ref().to_string());
        }
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, "");
        out
    }

    fn write(&self, out: &mut String, outer: &str) {
        out.push('<');
        out.push_str(&self.name);
        if self.namespace != outer {
            out.push_str(" xmlns=\"");
            escape(out, &self.namespace);
            out.push('"');
        }
        for (i, (namespace, name, value)) in self.attributes.iter().enumerate() {
            if namespace.is_empty() {
                out.push_str(&format!(" {name}=\""));
            } else if namespace == "http://www.w3.org/XML/1998/namespace" {
                out.push_str(&format!(" xml:{name}=\""));
            } else {
                out.push_str(&format!(" xmlns:a{i}=\""));
                escape(out, namespace);
                out.push_str(&format!("\" a{i}:{name}=\""));
            }
            escape(out, value);
            out.push('"');
        }
        if let (Some(namespace), Some((prefix, _))) =
            (&self.text_namespace, self.text.trim().split_once(':'))
        {
            out.push_str(&format!(" xmlns:{prefix}=\""));
            escape(out, namespace);
            out.push('"');
        }
        if self.children.is_empty() && self.text.is_empty() {
            out.push_str("/>");
            return;
        }
        out.push('>');
        escape(out, &self.text);
        for child in &self.children {
            child.write(out, &self.namespace);
        }
        out.push_str("</");
        out.push_str(&self.name);
        out.push('>');
    }
}

fn escape(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            // Would become a space or a line feed otherwise
            '\r' => out.push_str("&#13;"),
            // Not allowed in XML in any form
            '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\u{fffe}' | '\u{ffff}' => {
                out.push('\u{fffd}');
            }
            _ => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents_stay_the_same() {
        let text = "<?xml version=\"1.0\"?>\n<a:x xmlns:a=\"urn:a\" b=\"1 &lt; 2\" a:c=\"&#x41;\">\
                    <!-- no --><y xmlns=\"urn:b\" xmlns:p=\"urn:p\">p:name</y>\n\
                    <a:z><![CDATA[1 < 2]]> &amp;&#13;</a:z><empty/></a:x>\n";
        let x = Element::parse(text).unwrap();
        assert!(x.is("urn:a", "x"));
        assert_eq!(x.attribute("", "b"), Some("1 < 2"));
        assert_eq!(x.attribute("urn:a", "c"), Some("A"));
        assert_eq!(x.children[0].text_namespace.as_deref(), Some("urn:p"));
        assert_eq!(x.child("z").unwrap().text, "1 < 2 &\r");
        assert!(x.children[2].is("", "empty"));
        let again = Element::parse(&x.to_text()).unwrap();
        assert_eq!(x, again);
    }

    #[test]
    fn broken_documents_are_rejected() {
        let deep = "<a>".repeat(100_000);
        for text in [
            "",
            "<a>",
            "<a></b>",
            "<a/><b/>",
            "<p:a/>",
            "<a>1<b/></a>",
            "<!DOCTYPE a [<!ENTITY e \"e\">]><a>&e;</a>",
            "<a>&e;</a>",
            "x<a/>",
            &deep,
        ] {
            assert!(Element::parse(text).is_err(), "{text:.40}");
        }
    }
}
