//! What links are like beyond their cost, and algorithms that go by that

use std::fmt::Display;

use iris_types::te::{AlgorithmDefinition, LinkTe, Metric};

use super::Writer;

pub(super) fn list<T: Display>(w: &mut Writer, key: &str, all: impl IntoIterator<Item = T>) {
    let all: Vec<String> = all.into_iter().map(|n| n.to_string()).collect();
    if !all.is_empty() {
        w.line(format!("{key} {}", all.join(" ")));
    }
}

pub(super) fn link(w: &mut Writer, te: &LinkTe) {
    if te.is_empty() {
        return;
    }
    w.block("te", |w| {
        w.some("metric", te.metric);
        list(w, "groups", &te.groups);
        list(w, "srlg", &te.risks);
        match te.delay {
            Some((least, most)) if least == most => w.line(format!("delay {least}")),
            Some((least, most)) => w.line(format!("delay {least} {most}")),
            None => {}
        }
        w.some("bandwidth", te.bandwidth.map(|b| b / 125_000));
        w.some("reservable", te.reservable.map(|b| b / 125_000));
    });
}

pub(super) fn algorithms(w: &mut Writer, all: &[(u8, Option<AlgorithmDefinition>)]) {
    for (number, definition) in all {
        let head = format!("flex-algorithm {number}");
        let Some(d) = definition else {
            w.line(head);
            continue;
        };
        w.block(&head, |w| {
            w.opt(
                "priority",
                d.priority,
                AlgorithmDefinition::DEFAULT_PRIORITY,
            );
            let metric = Metric::ALL.iter().find(|m| m.1 == d.metric);
            // Always there, so that the block is not empty
            w.some("metric", metric.map(|m| m.0));
            list(w, "exclude", &d.exclude);
            list(w, "include-any", &d.include_any);
            list(w, "include-all", &d.include_all);
            list(w, "exclude-srlg", &d.exclude_risks);
            w.flag("prefix-metric", d.prefix_metric);
        });
    }
}

/// What comes behind something that belongs to an algorithm
pub(super) fn algorithm(number: u8) -> String {
    match number {
        0 => String::new(),
        number => format!(" algorithm {number}"),
    }
}
