//! Subtree filters (RFC 6241, section 6).

use crate::model;
use crate::xml::Element;

/// Which parts of an element are selected
#[derive(Clone)]
enum Selection {
    Nothing,
    Everything,
    /// For each child
    Some(Vec<Selection>),
}

impl Selection {
    fn is_empty(&self) -> bool {
        match self {
            Self::Nothing => true,
            Self::Everything => false,
            Self::Some(all) => all.iter().all(Self::is_empty),
        }
    }

    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Everything, _) | (_, Self::Everything) => Self::Everything,
            (Self::Nothing, other) | (other, Self::Nothing) => other,
            (Self::Some(a), Self::Some(b)) => {
                Self::Some(a.into_iter().zip(b).map(|(a, b)| a.merge(b)).collect())
            }
        }
    }

    fn apply(&self, element: Element) -> Option<Element> {
        match self {
            Self::Nothing => None,
            Self::Everything => Some(element),
            Self::Some(all) => Some(Element {
                children: all
                    .iter()
                    .zip(element.children)
                    .filter_map(|(selection, child)| selection.apply(child))
                    .collect(),
                ..element
            }),
        }
    }
}

/// What the children of `<filter>` select from the children of `<data>`
pub(crate) fn select(filter: &[Element], data: Vec<Element>) -> Vec<Element> {
    let root = Element::with_children("", "", data);
    // At the top, there are no siblings that have to match.
    let selections = filter
        .iter()
        .map(|f| siblings(std::slice::from_ref(f), &root));
    let all = selections.fold(Selection::Nothing, Selection::merge);
    all.apply(root).map(|r| r.children).unwrap_or_default()
}

fn is_same_node(filter: &Element, element: &Element) -> bool {
    // The data has no attributes to match.
    filter.name == element.name
        && (filter.namespace.is_empty() || filter.namespace == element.namespace)
        && filter.attributes.is_empty()
}

fn is_content(filter: &Element) -> bool {
    filter.children.is_empty() && !filter.text.trim().is_empty()
}

fn has_content(filter: &Element, element: &Element) -> bool {
    let (wanted, text) = (filter.text.trim(), element.text.trim());
    let local = |text: &str| text.split_once(':').map(|(_, name)| name.to_string());
    match (&filter.text_namespace, &element.text_namespace) {
        (Some(a), Some(b)) => a == b && local(wanted) == local(text),
        (None, Some(_)) => wanted == text || local(text).as_deref() == Some(wanted),
        _ => wanted == text,
    }
}

/// What a set of siblings in a filter selects from the children of an element
fn siblings(filter: &[Element], element: &Element) -> Selection {
    let children = &element.children;
    let (contents, others): (Vec<_>, Vec<_>) = filter.iter().partition(|f| is_content(f));
    let matches = |f: &&Element| {
        let mut found = children.iter().filter(|c| is_same_node(f, c));
        found.any(|c| has_content(f, c))
    };
    if !contents.iter().all(matches) {
        return Selection::Nothing;
    }
    if others.is_empty() {
        return if contents.is_empty() {
            Selection::Nothing
        } else {
            Selection::Everything
        };
    }
    let mut selected = vec![Selection::Nothing; children.len()];
    for f in others {
        for (child, selection) in children.iter().zip(&mut selected) {
            if !is_same_node(f, child) {
                continue;
            }
            let new = if f.children.is_empty() {
                Selection::Everything
            } else {
                siblings(&f.children, child)
            };
            *selection = std::mem::replace(selection, Selection::Nothing).merge(new);
        }
    }
    if selected.iter().all(Selection::is_empty) && contents.is_empty() {
        return Selection::Nothing;
    }
    // Tell which entries of lists these are.
    let has = |key: &str| children.iter().any(|c| c.name == key);
    let keys = model::keys(&element.name, has);
    for (child, selection) in children.iter().zip(&mut selected) {
        let is_wanted = |f: &&Element| is_same_node(f, child) && has_content(f, child);
        if keys.contains(&child.name.as_str()) || contents.iter().any(is_wanted) {
            *selection = Selection::Everything;
        }
    }
    Selection::Some(selected)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of RFC 6241, 6.4
    #[test]
    fn rfc6241_subtree_filters() {
        const TOP: &str = "<top xmlns=\"urn:x\"><users>\
            <user><name>root</name><type>superuser</type><info><dept>1</dept><id>1</id></info></user>\
            <user><name>fred</name><type>admin</type><info><dept>2</dept><id>2</id></info></user>\
            <user><name>barney</name><type>admin</type><info><dept>2</dept><id>3</id></info></user>\
            </users></top>";
        let data = Element::parse(TOP).unwrap();
        let run = |filter: &str| {
            let filter = format!("<filter>{filter}</filter>");
            let filter = Element::parse(&filter).unwrap();
            let found = select(&filter.children, vec![data.clone()]);
            let found: Vec<String> = found.iter().map(Element::to_text).collect();
            found.concat()
        };
        let top = |inside: &str| run(&format!("<top xmlns=\"urn:x\">{inside}</top>"));
        let users = |inside: &str| format!("<top xmlns=\"urn:x\"><users>{inside}</users></top>");
        assert_eq!(run(""), "");
        assert_eq!(top("<users/>"), TOP);
        assert_eq!(top("<users><user/></users>"), TOP);
        assert_eq!(top("<nobody/>"), "");
        assert_eq!(run("<top xmlns=\"urn:y\"/>"), "");
        assert_eq!(run("<top/>"), TOP, "without a namespace, any will do");
        let names = users(
            "<user><name>root</name></user><user><name>fred</name></user>\
             <user><name>barney</name></user>",
        );
        assert_eq!(top("<users><user><name/></user></users>"), names);
        let fred = users(
            "<user><name>fred</name><type>admin</type><info><dept>2</dept><id>2</id></info></user>",
        );
        assert_eq!(top("<users><user><name>fred</name></user></users>"), fred);
        assert_eq!(
            top("<users><user><name> fred </name><type/><info><id/></info></user></users>"),
            users("<user><name>fred</name><type>admin</type><info><id>2</id></info></user>")
        );
        assert_eq!(
            top("<users><user><name>root</name><info/></user>\
                 <user><name>barney</name><type>admin</type><info><dept/></info></user></users>"),
            users(
                "<user><name>root</name><info><dept>1</dept><id>1</id></info></user>\
                 <user><name>barney</name><type>admin</type><info><dept>2</dept></info></user>"
            )
        );
        assert_eq!(top("<users><user><name>nobody</name></user></users>"), "");
    }
}
