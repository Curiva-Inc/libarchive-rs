mod common;
use archive::match_::ArchiveMatch;
use archive_oracle::ffi;
use common::*;
use std::ffi::{CStr, CString};

#[derive(Clone, Debug)]
enum Op {
    Exclude(&'static str),
    Include(&'static str),
    Recursion(bool),
    ExcludeFile(String, bool),
    IncludeFile(String, bool),
    Time(i32, i64, i64),
    Date(i32, &'static str),
    FileTime(i32, String),
    ExcludeEntry(i32, usize),
    Uid(i64),
    Gid(i64),
    Uname(&'static str),
    Gname(&'static str),
    NullPattern,
    BadFlag,
}

#[derive(Clone, Debug)]
struct E {
    path: &'static str,
    mtime: i64,
    ctime: i64,
    uid: i64,
    gid: i64,
    uname: Option<&'static str>,
    gname: Option<&'static str>,
}

const ENTRIES: &[E] = &[
    E {
        path: "a/b/c.txt",
        mtime: 1_000,
        ctime: 1_000,
        uid: 1,
        gid: 1,
        uname: Some("alice"),
        gname: Some("staff"),
    },
    E {
        path: "a/b",
        mtime: 2_000,
        ctime: 2_000,
        uid: 2,
        gid: 1,
        uname: Some("bob"),
        gname: Some("staff"),
    },
    E {
        path: "a/x.tmp",
        mtime: 3_000,
        ctime: 500,
        uid: 1,
        gid: 2,
        uname: None,
        gname: Some("wheel"),
    },
    E {
        path: "a",
        mtime: 4_000,
        ctime: 4_000,
        uid: 0,
        gid: 0,
        uname: Some("root"),
        gname: Some("root"),
    },
    E {
        path: "/abs/top",
        mtime: 1_500,
        ctime: 6_000,
        uid: 3,
        gid: 3,
        uname: None,
        gname: None,
    },
    E {
        path: "dir/",
        mtime: 100,
        ctime: 100,
        uid: 1,
        gid: 1,
        uname: Some("alice"),
        gname: Some("staff"),
    },
    E {
        path: "dir/file",
        mtime: 2_500,
        ctime: 2_500,
        uid: 1,
        gid: 1,
        uname: Some("alice"),
        gname: Some("staff"),
    },
    E {
        path: "doc.TXT",
        mtime: 2_500,
        ctime: 2_500,
        uid: 9,
        gid: 9,
        uname: Some("zed"),
        gname: Some("zeds"),
    },
];

type Res = Vec<String>;

fn run_c(ops: &[Op]) -> Res {
    let mut out = vec![];
    // SAFETY: plain FFI use of the C library with valid strings and entries.
    unsafe {
        let m = ffi::archive_match_new();
        let err = |m: *mut ffi::archive, r: i32| -> String {
            let es = ffi::archive_error_string(m);
            format!(
                "{} errno={} {}",
                r,
                ffi::archive_errno(m),
                if es.is_null() {
                    String::new()
                } else {
                    CStr::from_ptr(es).to_string_lossy().into_owned()
                }
            )
        };
        let mut ents = vec![];
        for e in ENTRIES {
            let en = ffi::archive_entry_new();
            ffi::archive_entry_set_pathname(en, CString::new(e.path).unwrap().as_ptr());
            ffi::archive_entry_set_mtime(en, e.mtime, 0);
            ffi::archive_entry_set_ctime(en, e.ctime, 0);
            ffi::archive_entry_set_uid(en, e.uid);
            ffi::archive_entry_set_gid(en, e.gid);
            if let Some(u) = e.uname {
                ffi::archive_entry_set_uname(en, CString::new(u).unwrap().as_ptr());
            }
            if let Some(g) = e.gname {
                ffi::archive_entry_set_gname(en, CString::new(g).unwrap().as_ptr());
            }
            ents.push(en);
        }
        for op in ops {
            let r = match op {
                Op::Exclude(p) => {
                    ffi::archive_match_exclude_pattern(m, CString::new(*p).unwrap().as_ptr())
                }
                Op::Include(p) => {
                    ffi::archive_match_include_pattern(m, CString::new(*p).unwrap().as_ptr())
                }
                Op::Recursion(b) => ffi::archive_match_set_inclusion_recursion(m, *b as i32),
                Op::ExcludeFile(p, z) => ffi::archive_match_exclude_pattern_from_file(
                    m,
                    CString::new(p.as_str()).unwrap().as_ptr(),
                    *z as i32,
                ),
                Op::IncludeFile(p, z) => ffi::archive_match_include_pattern_from_file(
                    m,
                    CString::new(p.as_str()).unwrap().as_ptr(),
                    *z as i32,
                ),
                Op::Time(f, s, n) => ffi::archive_match_include_time(m as *mut _, *f, *s, *n),
                Op::Date(f, d) => {
                    ffi::archive_match_include_date(m, *f, CString::new(*d).unwrap().as_ptr())
                }
                Op::FileTime(f, p) => ffi::archive_match_include_file_time(
                    m,
                    *f,
                    CString::new(p.as_str()).unwrap().as_ptr(),
                ),
                Op::ExcludeEntry(f, i) => ffi::archive_match_exclude_entry(m, *f, ents[*i]),
                Op::Uid(u) => ffi::archive_match_include_uid(m, *u),
                Op::Gid(g) => ffi::archive_match_include_gid(m, *g),
                Op::Uname(u) => {
                    ffi::archive_match_include_uname(m, CString::new(*u).unwrap().as_ptr())
                }
                Op::Gname(g) => {
                    ffi::archive_match_include_gname(m, CString::new(*g).unwrap().as_ptr())
                }
                Op::NullPattern => ffi::archive_match_exclude_pattern(m, std::ptr::null()),
                Op::BadFlag => ffi::archive_match_include_time(m as *mut _, 0, 1, 1),
            };
            out.push(format!("{:?} -> {}", op, err(m, r)));
        }
        for (i, en) in ents.iter().enumerate() {
            let p = ffi::archive_match_path_excluded(m, *en);
            let t = ffi::archive_match_time_excluded(m, *en);
            let o = ffi::archive_match_owner_excluded(m, *en);
            let x = ffi::archive_match_excluded(m, *en);
            out.push(format!("entry {i}: path={p} time={t} owner={o} all={x}"));
        }
        out.push(format!(
            "unmatched={}",
            ffi::archive_match_path_unmatched_inclusions(m)
        ));
        loop {
            let mut p: *const libc::c_char = std::ptr::null();
            let r = ffi::archive_match_path_unmatched_inclusions_next(m, &mut p);
            if r != 0 {
                out.push(format!("next end {r}"));
                break;
            }
            out.push(format!("next {}", CStr::from_ptr(p).to_string_lossy()));
        }
        out.push(format!("final {}", err(m, 0)));
        for en in ents {
            ffi::archive_entry_free(en);
        }
        ffi::archive_match_free(m);
    }
    out
}

fn run_rs(ops: &[Op]) -> Res {
    use archive::entry::Entry;
    let mut out = vec![];
    let mut m = ArchiveMatch::new();
    let err = |m: &ArchiveMatch, r: i32| -> String {
        format!(
            "{} errno={} {}",
            r,
            m.archive.errno(),
            m.archive.error_string().unwrap_or("")
        )
    };
    let mut ents = vec![];
    for e in ENTRIES {
        let mut en = Entry::new();
        en.set_pathname(e.path);
        en.set_mtime(e.mtime, 0);
        en.set_ctime(e.ctime, 0);
        en.set_uid(e.uid);
        en.set_gid(e.gid);
        if let Some(u) = e.uname {
            en.set_uname(u);
        }
        if let Some(g) = e.gname {
            en.set_gname(g);
        }
        ents.push(en);
    }
    for op in ops {
        let r = match op {
            Op::Exclude(p) => m.exclude_pattern(*p),
            Op::Include(p) => m.include_pattern(*p),
            Op::Recursion(b) => m.set_inclusion_recursion(*b),
            Op::ExcludeFile(p, z) => m.exclude_pattern_from_file(p.as_bytes(), *z),
            Op::IncludeFile(p, z) => m.include_pattern_from_file(p.as_bytes(), *z),
            Op::Time(f, s, n) => m.include_time(*f, *s, *n),
            Op::Date(f, d) => m.include_date(*f, *d),
            Op::FileTime(f, p) => m.include_file_time(*f, p.as_str()),
            Op::ExcludeEntry(f, i) => m.exclude_entry(*f, Some(&ents[*i])),
            Op::Uid(u) => m.include_uid(*u),
            Op::Gid(g) => m.include_gid(*g),
            Op::Uname(u) => m.include_uname(*u),
            Op::Gname(g) => m.include_gname(*g),
            Op::NullPattern => m.exclude_pattern(None::<&[u8]>),
            Op::BadFlag => m.include_time(0, 1, 1),
        }
        .code();
        out.push(format!("{:?} -> {}", op, err(&m, r)));
    }
    for (i, en) in ents.iter().enumerate() {
        let p = m.path_excluded(Some(en));
        let t = m.time_excluded(Some(en));
        let o = m.owner_excluded(Some(en));
        let x = m.excluded(Some(en));
        out.push(format!("entry {i}: path={p} time={t} owner={o} all={x}"));
    }
    out.push(format!("unmatched={}", m.path_unmatched_inclusions()));
    loop {
        let (r, p) = m.path_unmatched_inclusions_next();
        if r.code() != 0 {
            out.push(format!("next end {}", r.code()));
            break;
        }
        out.push(format!("next {}", String::from_utf8_lossy(&p.unwrap())));
    }
    out.push(format!("final {}", err(&m, 0)));
    m.free();
    out
}

fn check(name: &str, ops: Vec<Op>) {
    let _g = serial();
    let c = run_c(&ops);
    let r = run_rs(&ops);
    if std::env::var("SHOW").is_ok() {
        eprintln!("== {name}\n{}", r.join("\n"));
    }
    assert_eq!(c, r, "{name}: left = C, right = Rust");
}

const MTIME: i32 = 0x0100;
const CTIME: i32 = 0x0200;
const NEWER: i32 = 0x0001;
const OLDER: i32 = 0x0002;
const EQUAL: i32 = 0x0010;

#[test]
fn patterns() {
    check("excl", vec![Op::Exclude("*.tmp")]);
    check("excl2", vec![Op::Exclude("a/b*"), Op::Exclude("*.TXT")]);
    check("incl", vec![Op::Include("a/b"), Op::Include("dir")]);
    check(
        "incl-norec",
        vec![
            Op::Recursion(false),
            Op::Include("a/b"),
            Op::Include("dir/"),
        ],
    );
    check(
        "incl-and-excl",
        vec![Op::Include("a"), Op::Exclude("*.tmp")],
    );
    check("abs", vec![Op::Include("/abs/top"), Op::Include("nothere")]);
    check(
        "brackets",
        vec![
            Op::Exclude("[a-c]"),
            Op::Exclude("doc.[Tt]XT"),
            Op::Include("a/?"),
        ],
    );
    check(
        "null",
        vec![Op::NullPattern, Op::Exclude(""), Op::Include("")],
    );
}

#[test]
fn times() {
    check("newer", vec![Op::Time(MTIME | NEWER, 2_000, 0)]);
    check("older", vec![Op::Time(MTIME | OLDER, 2_000, 0)]);
    check("equal", vec![Op::Time(MTIME | EQUAL, 2_500, 0)]);
    check(
        "newer-equal",
        vec![Op::Time(MTIME | NEWER | EQUAL, 2_500, 0)],
    );
    check(
        "ctime",
        vec![
            Op::Time(CTIME | NEWER, 1_000, 0),
            Op::Time(MTIME | OLDER, 3_500, 0),
        ],
    );
    check("both", vec![Op::Time(MTIME | NEWER | CTIME, 1_600, 0)]);
    check(
        "badflag",
        vec![
            Op::BadFlag,
            Op::Time(NEWER, 1, 0),
            Op::Time(MTIME, 1, 0),
            Op::Time(MTIME | NEWER | OLDER, 1, 0),
        ],
    );
    check(
        "date",
        vec![
            Op::Date(MTIME | NEWER, "1970-01-01 00:30:00 UTC"),
            Op::Date(MTIME | OLDER, "garbage date ###"),
        ],
    );
    check(
        "date2",
        vec![Op::Date(
            MTIME | OLDER | EQUAL,
            "Thu, 01 Jan 1970 00:41:40 +0000",
        )],
    );
    check(
        "date-null",
        vec![Op::Date(MTIME | NEWER, ""), Op::Date(0, "now")],
    );
}

#[test]
fn owners() {
    check("uid", vec![Op::Uid(1), Op::Uid(3)]);
    check("gid", vec![Op::Gid(2), Op::Gid(0)]);
    check("uname", vec![Op::Uname("alice"), Op::Uname("zed")]);
    check("gname", vec![Op::Gname("wheel"), Op::Gname("staff")]);
    check(
        "mixed",
        vec![Op::Uid(9), Op::Uname("bob"), Op::Gid(2), Op::Gname("root")],
    );
}

#[test]
fn entries_and_files() {
    check(
        "excl-entry",
        vec![
            Op::ExcludeEntry(MTIME | NEWER, 0),
            Op::ExcludeEntry(CTIME | OLDER, 1),
            Op::ExcludeEntry(0, 2),
        ],
    );
    check(
        "excl-entry2",
        vec![
            Op::ExcludeEntry(MTIME | CTIME | NEWER | EQUAL, 3),
            Op::ExcludeEntry(MTIME | OLDER, 4),
        ],
    );
    let dir = tmpdir("match-files");
    let pats = dir.join("pats");
    std::fs::write(&pats, "a/b*\n*.tmp\n\n  spaced \n\nlast").unwrap();
    let pz = dir.join("patsz");
    std::fs::write(&pz, b"doc*\0dir\0\0trail\0").unwrap();
    let ft = dir.join("reftime");
    std::fs::write(&ft, "x").unwrap();
    let t = libc::timespec {
        tv_sec: 2_200,
        tv_nsec: 0,
    };
    let c = CString::new(ft.to_str().unwrap()).unwrap();
    // SAFETY: valid path and timespec array.
    unsafe {
        libc::utimensat(libc::AT_FDCWD, c.as_ptr(), [t, t].as_ptr(), 0);
    }
    let p = |x: &std::path::Path| x.to_str().unwrap().to_string();
    // The temp directory name differs between the two runs only through the pid, which is shared.
    check("excl-file", vec![Op::ExcludeFile(p(&pats), false)]);
    check("incl-file", vec![Op::IncludeFile(p(&pats), false)]);
    check("excl-file-z", vec![Op::ExcludeFile(p(&pz), true)]);
    check("incl-file-z", vec![Op::IncludeFile(p(&pz), true)]);
    check(
        "missing-file",
        vec![Op::ExcludeFile(p(&dir.join("nope")), false)],
    );
    check(
        "file-time",
        vec![
            Op::FileTime(MTIME | NEWER, p(&ft)),
            Op::FileTime(MTIME | NEWER, p(&dir.join("nope"))),
        ],
    );
    let _ = std::fs::remove_dir_all(&dir);
}
