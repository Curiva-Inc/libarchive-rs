//! Charset name resolution, mirroring what glibc `iconv_open` accepts for the
//! charsets this crate implements.

use crate::tables::catalog::ALIASES;

fn lookup(key: &str) -> Option<&'static str> {
    ALIASES
        .binary_search_by(|(a, _)| (*a).cmp(key))
        .ok()
        .map(|i| ALIASES[i].1)
}

/// Resolve a charset name (any case, optional `//` suffix) to the canonical
/// name of an implemented charset. `None` when the charset is not
/// implemented (or glibc would be asked for `//TRANSLIT` / `//IGNORE`
/// semantics, which libarchive never requests and this crate does not model).
pub fn resolve(name: &str) -> Option<&'static str> {
    // Split off "//suffix[,suffix]".
    let (base, suffix) = match name.find("//") {
        Some(i) => (&name[..i], &name[i + 2..]),
        None => (name, ""),
    };
    if suffix
        .split(|c: char| c == '/' || c == ',' || c.is_whitespace())
        .any(|t| {
            let t = t.to_ascii_uppercase();
            t == "TRANSLIT" || t == "IGNORE"
        })
    {
        return None;
    }
    // A single trailing '/' (as in "ISO-10646/UTF8/") is part of some glibc
    // names, so try the name with and without trailing separators.
    let up = base.trim().to_ascii_uppercase();
    if let Some(r) = lookup(&up) {
        return Some(r);
    }
    let trimmed = up.trim_end_matches(|c: char| c == '/' || c == ',' || c.is_whitespace());
    if let Some(r) = lookup(trimmed) {
        return Some(r);
    }
    let with_slash = format!("{trimmed}/");
    if let Some(r) = lookup(&with_slash) {
        return Some(r);
    }
    // glibc drops characters outside [A-Za-z0-9_.,:-] before matching.
    let stripped: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ',' | ':' | '-'))
        .collect();
    if stripped.is_empty() {
        return None;
    }
    lookup(&stripped)
}
