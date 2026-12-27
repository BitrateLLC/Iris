//! What a new configuration changes, in the terms of the configuration file.

use std::fmt::Write;

use crate::{IrisConfig, emit};

/// The differences between two configurations like those that `diff` prints; empty if both mean
/// the same. The order of blocks, comments and options at their default do not count, and
/// passwords are not shown.
pub fn differences(old: &IrisConfig, new: &IrisConfig) -> String {
    let (old, new) = (emit::emit(old), emit::emit(new));
    let (old, new) = (blocks(&old), blocks(&new));
    let mut out = String::new();
    for block in &old {
        match new.iter().find(|b| head(b) == head(block)) {
            Some(other) if other != block => {
                for (sign, line) in compare(block, other) {
                    push(&mut out, sign, line);
                }
            }
            Some(_) => {}
            None => block.iter().for_each(|line| push(&mut out, '-', line)),
        }
    }
    let added = new
        .iter()
        .filter(|b| old.iter().all(|o| head(o) != head(b)));
    for line in added.flatten() {
        push(&mut out, '+', line);
    }
    out
}

/// The kind and name of a block; tables may have nothing inside.
fn head<'a>(block: &[&'a str]) -> &'a str {
    block[0].trim_end_matches([' ', '{', ';'])
}

/// Splits a file into its outermost blocks and statements.
fn blocks(text: &str) -> Vec<Vec<&str>> {
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        match blocks.last_mut() {
            Some(block) if line.starts_with([' ', '}']) => block.push(line),
            _ => blocks.push(vec![line]),
        }
    }
    blocks
}

fn push(out: &mut String, sign: char, line: &str) {
    let words = line.trim_start();
    let has_secret = ["password", "tcp-ao", "authentication", "key"]
        .iter()
        .any(|k| words.starts_with(k));
    let _ = match line.split_once('"') {
        Some((before, _)) if has_secret => writeln!(out, "{sign} {before}\"***\";"),
        _ => writeln!(out, "{sign} {line}"),
    };
}

/// The lines of two versions of a block. Lines that both have are only shown if they lead to
/// changed ones.
fn compare<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<(char, &'a str)> {
    /// More lines are compared without regard to their order.
    const MAX_CELLS: usize = 4_000_000;
    let same = |(a, b): &(&&str, &&str)| a == b;
    let start = old.iter().zip(new).take_while(same).count();
    let rest = old.iter().rev().zip(new.iter().rev());
    let end = rest.take_while(same).count();
    let end = end.min(old.len().min(new.len()) - start);
    let (a, b) = (&old[start..old.len() - end], &new[start..new.len() - end]);

    let mut middle = Vec::new();
    if a.len() * b.len() > MAX_CELLS {
        let (in_a, in_b): (std::collections::HashSet<_>, std::collections::HashSet<_>) =
            (a.iter().collect(), b.iter().collect());
        middle.extend(a.iter().filter(|l| !in_b.contains(l)).map(|l| ('-', *l)));
        middle.extend(b.iter().filter(|l| !in_a.contains(l)).map(|l| ('+', *l)));
    } else {
        // The length of the longest common subsequence of what is left from each position on
        let width = b.len() + 1;
        let mut common = vec![0u32; (a.len() + 1) * width];
        for i in (0..a.len()).rev() {
            for j in (0..b.len()).rev() {
                common[i * width + j] = if a[i] == b[j] {
                    common[(i + 1) * width + j + 1] + 1
                } else {
                    common[(i + 1) * width + j].max(common[i * width + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < a.len() || j < b.len() {
            if i < a.len() && j < b.len() && a[i] == b[j] {
                middle.push((' ', a[i]));
                (i, j) = (i + 1, j + 1);
            } else if j == b.len()
                || i < a.len() && common[(i + 1) * width + j] >= common[i * width + j + 1]
            {
                middle.push(('-', a[i]));
                i += 1;
            } else {
                middle.push(('+', b[j]));
                j += 1;
            }
        }
    }

    let all = old[..start].iter().map(|l| (' ', *l)).chain(middle);
    let all: Vec<_> = all
        .chain(old[old.len() - end..].iter().map(|l| (' ', *l)))
        .collect();
    let depth = |line: &str| line.len() - line.trim_start().len();
    // Of the unchanged lines, keep those that open or close a block around a change.
    let mut keep = vec![false; all.len()];
    for (at, (sign, line)) in all.iter().enumerate() {
        if *sign == ' ' {
            continue;
        }
        keep[at] = true;
        let mut inner = depth(line);
        for k in (0..at).rev() {
            if depth(all[k].1) < inner {
                inner = depth(all[k].1);
                keep[k] = true;
            }
        }
        let mut inner = depth(line);
        for k in at + 1..all.len() {
            if depth(all[k].1) < inner {
                inner = depth(all[k].1);
                keep[k] = true;
            }
        }
    }
    let kept = all.into_iter().zip(keep).filter(|(_, keep)| *keep);
    kept.map(|(line, _)| line).collect()
}
