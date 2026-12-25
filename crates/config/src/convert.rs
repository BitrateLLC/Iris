//! `irisd convert`: turns a BIRD2 configuration into Iris's native format, once.

use std::path::Path;

use crate::{ConfigError, IrisConfig, bird_conf, emit, native};

/// Something the conversion left out or changed.
#[derive(Debug, Clone)]
pub struct Note {
    /// `file:line` in the BIRD configuration.
    pub at: String,
    pub text: String,
    /// Iris will not behave the way BIRD did until someone deals with this.
    pub lossy: bool,
}

#[derive(Debug)]
pub struct Conversion {
    /// The native configuration, starting with a comment that lists the lossy notes.
    pub text: String,
    pub notes: Vec<Note>,
}

/// Converts the BIRD2 configuration at `path`, following its includes.
pub fn convert_bird_file(path: impl AsRef<Path>) -> Result<Conversion, ConfigError> {
    let path = path.as_ref();
    let (cfg, mut notes) = bird_conf::read(path)?;
    let body = emit::emit(&cfg);
    // Load the result the way irisd will, so that nothing this converter gets wrong stays hidden.
    match native::parse(&body, Path::new("converted")) {
        Ok(loaded) => {
            for name in differences(&cfg, &loaded) {
                notes.push(Note {
                    at: path.display().to_string(),
                    text: format!("{name} did not survive the conversion intact; check it by hand"),
                    lossy: true,
                });
            }
        }
        Err(e) => {
            // The body moves down by the header, one line per note (this one too) and a blank line.
            let lossy = notes.iter().filter(|n| n.lossy).count() + 1;
            let above = header(path, lossy).lines().count() + lossy + 1;
            let (at, text) = match e {
                ConfigError::Syntax { line, msg, .. } => {
                    (format!("output line {}", line + above), msg)
                }
                other => ("output".to_string(), other.to_string()),
            };
            let text = format!("needs fixing before Iris can load it: {text}");
            notes.push(Note {
                at,
                text,
                lossy: true,
            });
        }
    }

    let lossy: Vec<&Note> = notes.iter().filter(|n| n.lossy).collect();
    let mut text = header(path, lossy.len());
    for note in lossy {
        // One line each: the line number computed above depends on it.
        let line = format!("#   {}: {}", note.at, note.text).replace('\n', " ");
        text.push_str(&line);
        text.push('\n');
    }
    text.push('\n');
    text.push_str(&body);
    Ok(Conversion { text, notes })
}

fn header(path: &Path, lossy: usize) -> String {
    let source = format!("# Converted from {} by `irisd convert`.\n", path.display());
    if lossy == 0 {
        return source;
    }
    format!("{source}#\n# NOT CONVERTED, check each of these before using this file:\n")
}

/// Names what `loaded` does differently from `wanted`.
pub(crate) fn differences(wanted: &IrisConfig, loaded: &IrisConfig) -> Vec<String> {
    let mut out = Vec::new();
    let globals = |c: &IrisConfig| {
        let mut tables: Vec<String> = c.tables.iter().map(|t| format!("{t:?}")).collect();
        tables.sort();
        let functions: Vec<String> = c.functions.iter().map(|f| words(f)).collect();
        format!(
            "{} {} {:?} {:?} {tables:?} {functions:?}",
            c.router_id, c.control_socket, c.mpls, c.srv6
        )
    };
    if globals(wanted) != globals(loaded) {
        out.push("a global setting".to_string());
    }
    if wanted.protocols.len() != loaded.protocols.len() {
        out.push("the list of protocols".to_string());
    }
    for (a, b) in wanted.protocols.iter().zip(&loaded.protocols) {
        if with_scripts(wanted, a) != with_scripts(loaded, b) {
            out.push(format!("'{}'", a.name()));
        }
    }
    out
}

/// A protocol with its filters written out, since inline filters are named differently.
fn with_scripts(cfg: &IrisConfig, protocol: &crate::ProtocolConfig) -> String {
    let mut protocol = protocol.clone();
    for filter in protocol.filter_refs_mut() {
        if let Some(f) = filter.as_ref().and_then(|name| cfg.filters.get(name)) {
            *filter = Some(words(&f.script));
        }
    }
    format!("{protocol:?}")
}

fn words(script: &str) -> String {
    script.split_whitespace().collect::<Vec<_>>().join(" ")
}
