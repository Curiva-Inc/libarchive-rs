//! Alias discovery: parses glibc's `gconv-modules*` files.

use std::collections::BTreeMap;

fn norm(n: &str) -> String {
    let n = n.trim().to_ascii_uppercase();
    n.strip_suffix("//").unwrap_or(&n).to_string()
}

/// alias (upper-case, no trailing "//") -> target.
pub fn gconv_aliases(dir: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let mut files = vec![format!("{dir}/gconv-modules")];
    if let Ok(rd) = std::fs::read_dir(format!("{dir}/gconv-modules.d")) {
        let mut v: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        v.sort();
        files.extend(v.into_iter().map(|p| p.to_string_lossy().into_owned()));
    }
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        for line in text.lines() {
            let mut it = line.split_whitespace();
            if it.next() == Some("alias") {
                if let (Some(a), Some(b)) = (it.next(), it.next()) {
                    m.insert(norm(a), norm(b));
                }
            }
        }
    }
    m
}

/// Resolve an alias chain to its final name.
pub fn resolve(m: &BTreeMap<String, String>, n: &str) -> String {
    let mut n = norm(n);
    for _ in 0..8 {
        match m.get(&n) {
            Some(t) => n = t.clone(),
            None => break,
        }
    }
    n
}
