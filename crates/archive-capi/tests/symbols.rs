//! The exported symbol set of the shared library must equal the public API of archive.h /
//! archive_entry.h (`symbols.txt`, generated from the preprocessed headers; it is the `nm -D`
//! symbol set of the C library).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

#[test]
fn exported_symbols_equal_public_headers() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let want: BTreeSet<String> = fs::read_to_string(manifest.join("symbols.txt"))
        .unwrap()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(want.len(), 453);

    // Build the cdylib in a private target dir (without `test-internals`) and read its dynamic
    // symbol table.
    let target = std::env::temp_dir().join(format!("archive-capi-symtest-{}", std::process::id()));
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let st = Command::new(cargo)
        .args(["build", "-p", "archive-capi", "--lib"])
        .arg("--manifest-path")
        .arg(manifest.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target)
        .status()
        .unwrap();
    assert!(st.success());
    let so = target.join("debug").join("libarchive_capi.so");
    let out = Command::new("nm")
        .args(["-D", "--defined-only"])
        .arg(&so)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let have: BTreeSet<String> = text
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (_, kind, name) = (it.next()?, it.next()?, it.next()?);
            (matches!(kind, "T" | "D" | "B" | "R") && name.starts_with("archive_"))
                .then(|| name.to_string())
        })
        .collect();
    let _ = fs::remove_dir_all(&target);
    let missing: Vec<_> = want.difference(&have).collect();
    let extra: Vec<_> = have.difference(&want).collect();
    assert!(missing.is_empty(), "missing: {missing:?}");
    assert!(extra.is_empty(), "extra: {extra:?}");
}
