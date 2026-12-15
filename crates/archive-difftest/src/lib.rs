//! Helpers shared by differential tests.
//!
//! The pattern (copy `tests/oracle_tar_example.rs`):
//! 1. describe the archive with [`archive_oracle::EntrySpec`] / [`archive_oracle::WriteOptions`];
//! 2. produce reference bytes with `archive_oracle::write_archive`;
//! 3. read them with the oracle (`archive_oracle::read_archive`) and, once `archive` exists, with the
//!    port through a sibling adapter that fills the same `ReadReport`;
//! 4. compare with [`assert_reports_equal`], which prints a field-level diff, never a bare `!=`.
//!
//! Important: a test binary must link only ONE libarchive-compatible library.  Differential tests
//! against the port therefore run the oracle and the port in the same binary only through the Rust
//! `archive` crate (never `archive-capi`); the oracle crate is the only C library in that binary.

use archive_oracle::{ReadReport, WriteReport};

/// Compare two reports field by field and panic with a readable diff on the first difference.
#[track_caller]
pub fn assert_reports_equal(what: &str, left: &ReadReport, right: &ReadReport) {
    if left == right {
        return;
    }
    let mut msgs = Vec::new();
    if left.entries.len() != right.entries.len() {
        msgs.push(format!(
            "entry count: {} vs {}",
            left.entries.len(),
            right.entries.len()
        ));
    }
    for (i, (l, r)) in left.entries.iter().zip(right.entries.iter()).enumerate() {
        if l != r {
            msgs.push(format!(
                "entry {i} differs:\n{}",
                first_diff(&format!("{l:#?}"), &format!("{r:#?}"))
            ));
            break;
        }
    }
    if left.end != right.end {
        msgs.push(format!("end status: {:?} vs {:?}", left.end, right.end));
    }
    if left.close != right.close {
        msgs.push(format!(
            "close status: {:?} vs {:?}",
            left.close, right.close
        ));
    }
    if left.format_name != right.format_name {
        msgs.push(format!(
            "format: {:?} vs {:?}",
            left.format_name, right.format_name
        ));
    }
    if left.filters != right.filters {
        msgs.push(format!(
            "filters: {:?} vs {:?}",
            left.filters, right.filters
        ));
    }
    if left.setup_errors != right.setup_errors {
        msgs.push(format!(
            "setup errors: {:?} vs {:?}",
            left.setup_errors, right.setup_errors
        ));
    }
    panic!("{what}: reports differ\n{}", msgs.join("\n"));
}

/// Compare produced archive bytes; on mismatch report the first differing offset and the lengths.
#[track_caller]
pub fn assert_bytes_equal(what: &str, left: &[u8], right: &[u8]) {
    if left == right {
        return;
    }
    let off = left
        .iter()
        .zip(right.iter())
        .position(|(a, b)| a != b)
        .unwrap_or(left.len().min(right.len()));
    panic!(
        "{what}: bytes differ: lens {} vs {}, first difference at offset {off} ({:#04x?} vs {:#04x?})",
        left.len(),
        right.len(),
        left.get(off),
        right.get(off)
    );
}

/// Assert that a write produced no error at all (every call `ARCHIVE_OK`).
#[track_caller]
pub fn assert_write_ok(what: &str, w: &WriteReport) {
    assert!(
        w.is_ok(),
        "{what}: oracle write failed: errors={:?} close={:?}",
        w.errors,
        w.close
    );
}

/// First differing line of two pretty-printed values, with a few lines of context from each side.
pub fn first_diff(left: &str, right: &str) -> String {
    let (l, r): (Vec<_>, Vec<_>) = (left.lines().collect(), right.lines().collect());
    let n = l
        .iter()
        .zip(r.iter())
        .position(|(a, b)| a != b)
        .unwrap_or(l.len().min(r.len()));
    let ctx = |v: &[&str]| v[n.saturating_sub(3)..(n + 4).min(v.len())].join("\n    ");
    format!(
        "  first difference at line {n}\n  left:\n    {}\n  right:\n    {}",
        ctx(&l),
        ctx(&r)
    )
}
