//! API and robustness tests for `libarchive_fe::regex` (no glibc needed).

use libarchive_fe::regex::{Regex, REG_EXTENDED};
use std::time::{Duration, Instant};

#[test]
fn basic_match_and_submatches() {
    let re = Regex::compile(b"\\(a*\\)b\\(c\\)\\?", 0).unwrap();
    let m = re.exec(b"xaabcz", 3, 0).unwrap();
    assert_eq!(m, vec![Some((1, 5)), Some((1, 3)), Some((4, 5))]);
    let m = re.exec(b"ab", 3, 0).unwrap();
    assert_eq!(m, vec![Some((0, 2)), Some((0, 1)), None]);
    assert!(re.exec(b"xyz", 1, 0).is_none());
}

#[test]
fn error_messages() {
    let msg = |p: &[u8], f| Regex::compile(p, f).err().unwrap().message();
    assert_eq!(msg(b"\\(a", 0), "Unmatched ( or \\(");
    assert_eq!(msg(b"a\\", 0), "Trailing backslash");
    assert_eq!(msg(b"\\1", 0), "Invalid back reference");
    assert_eq!(msg(b"[a", 0), "Unmatched [, [^, [:, [., or [=");
    assert_eq!(msg(b"a\\{1", 0), "Unmatched \\{");
    assert_eq!(msg(b"a{2,1}", REG_EXTENDED), "Invalid content of \\{\\}");
    assert_eq!(
        msg(b"*a", REG_EXTENDED),
        "Invalid preceding regular expression"
    );
    assert_eq!(msg(b"[b-a]", 0), "Invalid range end");
}

#[test]
fn pathological_patterns_terminate() {
    let t = Instant::now();
    let text = vec![b'a'; 3000];
    let re = Regex::compile(b"(a*)*b", REG_EXTENDED).unwrap();
    assert!(re.exec(&text, 2, 0).is_none());
    let re = Regex::compile(b"(a|aa)+\\1c", REG_EXTENDED).unwrap();
    let _ = re.exec(&text[..200], 2, 0);
    let re = Regex::compile(
        b"((((a{1,100}){1,100}){1,100}){1,100}){1,100}",
        REG_EXTENDED,
    );
    let _ = re.map(|r| r.exec(b"aaaa", 1, 0));
    assert!(t.elapsed() < Duration::from_secs(30));
}
