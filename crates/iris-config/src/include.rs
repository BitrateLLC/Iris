//! `include` path expansion, shared by the native parser and the BIRD converter.

use std::path::{Path, PathBuf};

/// Expands an `include` path. `*` and `?` work in the file name, and matches come back sorted.
pub(crate) fn resolve_include_paths(
    pattern: &str,
    base_dir: Option<&Path>,
) -> std::io::Result<Vec<PathBuf>> {
    let raw_path = Path::new(pattern);
    let full = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else if let Some(dir) = base_dir {
        dir.join(raw_path)
    } else {
        raw_path.to_path_buf()
    };

    let full_str = full.to_string_lossy();
    if !full_str.contains(['*', '?']) {
        return Ok(vec![full]);
    }

    let parent = full.parent().unwrap_or_else(|| Path::new("."));
    let file_pat = full.file_name().and_then(|s| s.to_str()).unwrap_or("*");
    let mut matches = Vec::new();
    if parent.exists() {
        for entry in std::fs::read_dir(parent)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file()
                && let Some(name) = path.file_name().and_then(|s| s.to_str())
                && wildcard_match(file_pat, name)
            {
                matches.push(path);
            }
        }
    }
    matches.sort();
    Ok(matches)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut match_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            match_ti = ti;
        } else if let Some(sp) = star {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
