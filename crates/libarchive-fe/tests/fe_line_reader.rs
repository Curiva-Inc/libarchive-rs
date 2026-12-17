//! `LineReader` (C: libarchive_fe/line_reader.c): separators, empty lines, long lines, NUL mode.

use libarchive_fe::line_reader::LineReader;
use std::fs;

fn lines(content: &[u8], nul: bool) -> Vec<Vec<u8>> {
    // One directory per call: tests run in parallel, and one removing a shared directory broke another.
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fe-lr-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let p = dir.join(if nul { "n" } else { "t" });
    fs::write(&p, content).unwrap();
    let mut lr = LineReader::new(p.to_str().unwrap(), nul);
    let mut out = Vec::new();
    while let Some(l) = lr.next_line() {
        out.push(l);
    }
    let _ = fs::remove_dir_all(&dir);
    out
}

fn v(items: &[&str]) -> Vec<Vec<u8>> {
    items.iter().map(|s| s.as_bytes().to_vec()).collect()
}

#[test]
fn newline_mode() {
    assert_eq!(lines(b"", false), v(&[]));
    assert_eq!(lines(b"a", false), v(&["a"]));
    assert_eq!(lines(b"a\n", false), v(&["a"]));
    assert_eq!(lines(b"a\nb\n", false), v(&["a", "b"]));
    assert_eq!(lines(b"a\r\nb\r\n", false), v(&["a", "b"]));
    assert_eq!(lines(b"a\rb\nc", false), v(&["a", "b", "c"]));
    // empty lines are skipped
    assert_eq!(lines(b"\n\na\n\n\nb\n\n", false), v(&["a", "b"]));
    assert_eq!(lines(b"\n", false), v(&[]));
    assert_eq!(lines(b"a b\tc\n", false), v(&["a b\tc"]));
    // an embedded NUL ends the line like a C string terminator
    assert_eq!(lines(b"a\0b\nc\n", false), v(&["a", "b", "c"]));
}

#[test]
fn null_mode() {
    assert_eq!(lines(b"", true), v(&[]));
    assert_eq!(lines(b"a\0b\0", true), v(&["a", "b"]));
    assert_eq!(lines(b"a\0b", true), v(&["a", "b"]));
    assert_eq!(lines(b"a\nb\0c\n", true), v(&["a\nb", "c\n"]));
    // empty records are kept
    assert_eq!(lines(b"a\0\0b\0", true), v(&["a", "", "b"]));
}

#[test]
fn long_lines_and_many_lines() {
    let long = "x".repeat(100_000);
    let mut data = long.clone().into_bytes();
    data.extend_from_slice(b"\nshort\n");
    assert_eq!(lines(&data, false), v(&[&long, "short"]));
    let mut data = Vec::new();
    let mut want = Vec::new();
    for i in 0..5000 {
        let l = format!("line-{i}");
        data.extend_from_slice(l.as_bytes());
        data.push(b'\n');
        want.push(l.into_bytes());
    }
    assert_eq!(lines(&data, false), want);
}

#[test]
fn binary_names() {
    assert_eq!(
        lines(b"\xff\xfe\nok\n", false),
        vec![vec![0xff, 0xfe], b"ok".to_vec()]
    );
}
