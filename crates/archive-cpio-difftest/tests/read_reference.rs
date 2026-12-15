//! Read every upstream `.uu` reference file with the C oracle and the port (one format
//! enabled at a time, no filters) and compare the full reports.

use archive_cpio_difftest::{port_read_archive, upstream_test_dir, uu};
use archive_difftest::assert_reports_equal;
use archive_oracle::{read_archive, DataMode, ReadOptions};

fn opts(format: &str, chunk: Option<usize>, header2: bool) -> ReadOptions {
    ReadOptions {
        formats: vec![format.to_string()],
        filters: vec!["none".to_string()],
        chunk_size: chunk,
        data_mode: DataMode::Blocks,
        header2,
        ..Default::default()
    }
}

#[test]
fn reference_files_all_formats() {
    let dir = upstream_test_dir();
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "uu"))
        .collect();
    files.sort();
    let mut cases = 0usize;
    let mut recognised = std::collections::BTreeMap::<&str, usize>::new();
    for f in &files {
        let text = std::fs::read(f).unwrap();
        let Some((_name, _mode, data)) = uu::uudecode(&text) else {
            continue;
        };
        for fmt in ["cpio", "ar", "warc"] {
            for (chunk, h2) in [
                (None, false),
                (Some(1usize), false),
                (Some(7), true),
                (Some(512), false),
            ] {
                let o = opts(fmt, chunk, h2);
                let c = read_archive(&data, &o);
                let r = port_read_archive(&data, &o);
                assert_reports_equal(&format!("{} [{fmt}, chunk {chunk:?}]", f.display()), &c, &r);
                cases += 1;
                if chunk.is_none() && !c.entries.is_empty() {
                    *recognised.entry(fmt).or_default() += 1;
                }
            }
        }
    }
    println!(
        "reference files: {} files, {cases} comparisons, recognised {recognised:?}",
        files.len()
    );
    assert!(recognised.get("cpio").copied().unwrap_or(0) >= 5);
    assert!(recognised.get("ar").copied().unwrap_or(0) >= 1);
    assert!(recognised.get("warc").copied().unwrap_or(0) >= 1);
}
