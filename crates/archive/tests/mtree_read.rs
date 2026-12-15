//! Differential tests of the mtree reader against the C oracle.
mod xm_common;
use archive_oracle::{DataMode, ReadOptions};
use xm_common::*;

fn opts_mtree() -> ReadOptions {
    ReadOptions { formats: vec!["mtree".into()], ..Default::default() }
}

fn check(name: &str, data: &[u8], o: &ReadOptions) {
    if let Some(d) = diff_read(data, o) {
        panic!("{name}: {d}");
    }
}

#[test]
fn uu_reference_files() {
    let names = list_uu("mtree");
    assert!(names.len() >= 6, "{names:?}");
    for n in names {
        let data = uudecode_file(&n);
        for o in [ReadOptions::default(), opts_mtree()] {
            check(&n, &data, &o);
            let mut o2 = o.clone();
            o2.chunk_size = Some(7);
            check(&format!("{n} chunk7"), &data, &o2);
            let mut o3 = o.clone();
            o3.data_mode = DataMode::Read(5);
            o3.header2 = true;
            check(&format!("{n} read5"), &data, &o3);
        }
    }
}
