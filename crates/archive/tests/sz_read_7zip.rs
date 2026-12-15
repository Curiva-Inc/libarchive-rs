//! Differential tests of the 7zip reader against the C oracle.
mod sz_common;
use archive_oracle::{DataMode, ReadOptions};
use sz_common::*;

fn refs() -> Vec<(String, Vec<u8>)> {
    list_uu("7zip")
        .into_iter()
        .map(|n| {
            let d = load_uu(&n);
            (n, d)
        })
        .collect()
}

fn opts_7zip() -> ReadOptions {
    ReadOptions {
        formats: vec!["7zip".into()],
        ..Default::default()
    }
}

#[test]
fn reference_files_identical_to_c() {
    let mut bad = Vec::new();
    let r = refs();
    assert!(r.len() > 40, "reference files not found: {}", r.len());
    for (name, data) in &r {
        for (label, o) in [
            ("7zip-only", opts_7zip()),
            ("all", ReadOptions::default()),
            (
                "chunk7",
                ReadOptions {
                    formats: vec!["7zip".into()],
                    chunk_size: Some(7),
                    ..Default::default()
                },
            ),
            (
                "chunk4096",
                ReadOptions {
                    formats: vec!["7zip".into()],
                    chunk_size: Some(4096),
                    data_mode: DataMode::Read(100),
                    ..Default::default()
                },
            ),
            (
                "header2",
                ReadOptions {
                    formats: vec!["7zip".into()],
                    header2: true,
                    data_mode: DataMode::None,
                    ..Default::default()
                },
            ),
        ] {
            if let Some(d) = diff_read(data, &o) {
                bad.push(format!("{name} [{label}]: {d}"));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "{} diffs:\n{}",
        bad.len(),
        bad.iter()
            .take(8)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n---\n")
    );
}

#[test]
fn mutations_identical_to_c() {
    let r = refs();
    let mut rng = Rng(0x7a1b_2c3d_4e5f_6071);
    let mut bad = Vec::new();
    let mut n = 0usize;
    let per = 2400 / r.len() + 1;
    for (name, data) in &r {
        if data.len() > 2_000_000 {
            continue;
        }
        for k in 0..per {
            let m = mutate(data, &mut rng);
            n += 1;
            let o = if k % 3 == 0 {
                ReadOptions::default()
            } else {
                opts_7zip()
            };
            if let Some(d) = diff_read(&m, &o) {
                bad.push(format!("{name} mutation #{k}: {d}"));
                if bad.len() > 6 {
                    break;
                }
            }
        }
    }
    assert!(n >= 2000, "only {n} mutations");
    assert!(
        bad.is_empty(),
        "{} diffs of {n}:\n{}",
        bad.len(),
        bad.join("\n---\n")
    );
}
