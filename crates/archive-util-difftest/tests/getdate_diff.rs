#![cfg(have_c_oracle)]
//! Differential test of the date parser against `archive_parse_date`
//! (archive_parse_date.c compiled in build.rs), over a large generated corpus
//! of valid, near-valid and mutated date strings in several time zones.

mod common;
use archive_util_difftest::getdate::archive_parse_date_tz;
use archive_util_difftest::time::TimeZone;
use common::{set_c_tz, tz_lock, Rng};
use std::ffi::{c_char, CString};

extern "C" {
    fn shim_get_date(now: i64, p: *const c_char, out: *mut i64) -> i32;
}

const WEEKDAYS: &[&str] = &[
    "sunday",
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sun",
    "mon",
    "tue",
    "tues",
    "wed",
    "wednes",
    "thu",
    "thur",
    "thurs",
    "fri",
    "sat",
    "Sunday",
    "MONDAY",
    "Tues",
    "weds",
];
const MONTHS: &[&str] = &[
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
    "jan",
    "feb",
    "mar",
    "apr",
    "jun",
    "jul",
    "aug",
    "sep",
    "sept",
    "oct",
    "nov",
    "dec",
    "January",
    "SEPT",
    "Dec.",
    "Sept.",
];
const ZONES_TXT: &[&str] = &[
    "gmt", "ut", "utc", "wet", "bst", "wat", "at", "gst", "nft", "nst", "ndt", "ast", "adt", "est",
    "edt", "cst", "cdt", "mst", "mdt", "pst", "pdt", "yst", "ydt", "hst", "hdt", "cat", "ahst",
    "nt", "idlw", "cet", "met", "mewt", "mest", "swt", "sst", "fwt", "fst", "eet", "bt", "it",
    "zp4", "zp5", "ist", "zp6", "wast", "wadt", "jt", "cct", "jst", "cast", "cadt", "east", "eadt",
    "nzt", "nzst", "nzdt", "idle", "dst", "EST", "Z", "z", "a", "m", "n", "y", "j", "UTC", "gmt+1",
    "utc-5",
];
const UNITS: &[&str] = &[
    "year",
    "years",
    "month",
    "months",
    "fortnight",
    "fortnights",
    "week",
    "weeks",
    "day",
    "days",
    "hour",
    "hours",
    "minute",
    "minutes",
    "min",
    "mins",
    "second",
    "seconds",
    "sec",
    "secs",
];
const WORDS: &[&str] = &[
    "tomorrow",
    "yesterday",
    "today",
    "now",
    "last",
    "this",
    "next",
    "first",
    "1st",
    "second",
    "2nd",
    "third",
    "3rd",
    "fourth",
    "4th",
    "fifth",
    "5th",
    "sixth",
    "seventh",
    "eighth",
    "ninth",
    "tenth",
    "eleventh",
    "twelfth",
    "ago",
    "noon",
    "midnight",
    "am",
    "pm",
    "AM",
    "PM",
    "a.m.",
    "p.m.",
    "of",
    "at",
    "on",
    "the",
    "and",
    "T",
    "t",
];
const SEPS: &[&str] = &[
    " ", " ", " ", "  ", "\t", ", ", ",", " - ", "-", "/", ":", ".", " +", " -", "+", "(", ")",
];

fn num(r: &mut Rng, lo: u64, hi: u64) -> String {
    let v = lo + r.below(hi - lo + 1);
    match r.below(6) {
        0 => format!("{v:02}"),
        1 => format!("{v:03}"),
        _ => format!("{v}"),
    }
}

fn gen_time(r: &mut Rng) -> String {
    let h = r.below(26);
    let m = r.below(62);
    let s = r.below(62);
    let mut o = match r.below(7) {
        0 => format!("{h}:{m:02}"),
        1 => format!("{h:02}:{m:02}:{s:02}"),
        2 => format!("{h}{m:02}"),
        3 => format!("{}{}", 1 + r.below(12), r.pick(&["am", "pm", "AM", "P.M."])),
        4 => format!(
            "{}:{:02}{}",
            1 + r.below(12),
            m,
            r.pick(&["am", "pm", " am", " PM"])
        ),
        5 => format!("{h}:{m:02}:{s:02}.{}", r.below(1000)),
        _ => format!("{h:02}{m:02}{s:02}"),
    };
    match r.below(8) {
        0 => {
            o += &format!(
                "{}{:02}{:02}",
                r.pick(&["+", "-"]),
                r.below(15),
                r.below(60)
            )
        }
        1 => o += &format!("{}{}", r.pick(&["+", "-"]), r.below(15)),
        2 => o += &format!(" {}", r.pick(ZONES_TXT)),
        3 => o += r.pick(&["Z", "z", " UTC", "-0530", "+0100"]),
        _ => {}
    }
    o
}

fn gen_date(r: &mut Rng) -> String {
    let y = *r.pick(&[
        1970u64, 1983, 1999, 2000, 2004, 2009, 2020, 2024, 2038, 2100, 1901, 1600, 69, 70, 99, 0, 5,
    ]);
    let y = if r.chance(1, 3) { r.below(2200) } else { y };
    let mo = 1 + r.below(13);
    let d = 1 + r.below(32);
    match r.below(10) {
        0 => format!("{mo}/{d}"),
        1 => format!("{mo}/{d}/{y}"),
        2 => format!("{y}/{mo:02}/{d:02}"),
        3 => format!("{y}-{mo:02}-{d:02}"),
        4 => format!("{} {d}", r.pick(MONTHS)),
        5 => format!("{} {d}, {y}", r.pick(MONTHS)),
        6 => format!("{d} {} {y}", r.pick(MONTHS)),
        7 => format!("{d} {}", r.pick(MONTHS)),
        8 => format!("{d}-{}-{y}", r.pick(MONTHS)),
        _ => format!("{y}{mo:02}{d:02}"),
    }
}

fn gen_rel(r: &mut Rng) -> String {
    let n = match r.below(6) {
        0 => format!("+{}", r.below(100)),
        1 => format!("-{}", r.below(100)),
        2 => r.pick(WORDS).to_string(),
        3 => format!("{}", r.below(1_000_000)),
        _ => format!("{}", r.below(20)),
    };
    let sep = if r.chance(1, 8) { "" } else { " " };
    let mut o = format!("{n}{sep}{}", r.pick(UNITS));
    if r.chance(1, 4) {
        o += " ago";
    }
    o
}

fn gen(r: &mut Rng) -> String {
    let mut parts: Vec<String> = Vec::new();
    match r.below(12) {
        0 => return format!("@{}", r.next() as i64 >> r.below(60)),
        1 => {
            return format!(
                "@{}",
                r.pick(&[
                    "",
                    "-",
                    "+5",
                    "1e5",
                    "0x10",
                    "99999999999999999999",
                    "-0",
                    "12 ",
                    " 12"
                ])
            )
        }
        _ => {}
    }
    let n = 1 + r.below(5);
    for _ in 0..n {
        let p = match r.below(10) {
            0 | 1 => gen_time(r),
            2 | 3 => gen_date(r),
            4 => r.pick(WEEKDAYS).to_string(),
            5 => gen_rel(r),
            6 => r.pick(WORDS).to_string(),
            7 => r.pick(ZONES_TXT).to_string(),
            8 => format!("{} {}", r.pick(WORDS), r.pick(WEEKDAYS)),
            _ => num(r, 0, 3000),
        };
        parts.push(p);
    }
    let mut s = String::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            s += if r.chance(3, 4) { " " } else { r.pick(SEPS) };
        }
        s += p;
    }
    // Mutations: insert/delete/swap/replace characters.
    let mut b = s.into_bytes();
    let muts = match r.below(6) {
        0 => 1 + r.below(3),
        _ => 0,
    };
    for _ in 0..muts {
        if b.is_empty() {
            break;
        }
        let i = r.below(b.len() as u64) as usize;
        match r.below(4) {
            0 => {
                b.remove(i);
            }
            1 => b.insert(i, 0x20 + r.below(0x5f) as u8),
            2 => b[i] = 0x20 + r.below(0x5f) as u8,
            _ => {
                let j = r.below(b.len() as u64) as usize;
                b.swap(i, j);
            }
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

fn nows(r: &mut Rng) -> i64 {
    match r.below(6) {
        0 => 1_231_113_600,
        1 => 0,
        2 => r.range(0, 2_200_000_000),
        3 => r.range(-2_000_000_000, 0),
        4 => 1_700_000_000 + r.range(-90 * 86400, 90 * 86400),
        _ => r.range(-70_000_000_000, 70_000_000_000),
    }
}

const TZS: &[&str] = &[
    "UTC",
    "America/New_York",
    "Europe/Madrid",
    "Australia/Lord_Howe",
    "Asia/Kolkata",
    "PST8PDT,M3.2.0,M11.1.0",
];

static CRASHES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn compare(tzname: &str, tz: &TimeZone, now: i64, s: &str, mismatches: &mut Vec<String>) {
    let Ok(cs) = CString::new(s) else { return };
    let mut c = 0i64;
    // SAFETY: valid NUL-terminated string and out pointer.
    let st = unsafe { shim_get_date(now, cs.as_ptr(), &mut c) };
    let rr = archive_parse_date_tz(tz, now, s.as_bytes());
    // The C year loop uses an `int` counter, so a year beyond INT_MAX is
    // undefined behaviour there (the port computes it in closed form).
    let huge_year = s
        .split(|c: char| !c.is_ascii_digit())
        .any(|run| run.len() > 10 || run.parse::<u64>().is_ok_and(|v| v > i32::MAX as u64));
    if huge_year {
        return;
    }
    if st != 0 {
        // The C dereferences a NULL `struct tm *` (undefined behaviour) for
        // years outside `int` tm_year; there is nothing to compare against.
        CRASHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return;
    }
    if c != rr && mismatches.len() < 20 {
        mismatches.push(format!("tz={tzname} now={now} s={s:?}: C={c} Rust={rr}"));
    }
}

#[test]
fn getdate_directed() {
    let _g = tz_lock();
    let mut bad = Vec::new();
    let now = 1_231_113_600;
    let cases = [
        "Jan 1, 1970 UTC",
        "7:12:18-0530 4 May 1983",
        "2004/01/29 513 mest",
        "2038-06-01 00:01:02 UTC",
        "99/02/17 7pm utc",
        "02/17/99 7:11am est",
        "now - 2 hours",
        "2 hours ago",
        "Sun Feb 22 17:38:26 PST 2009",
        "tomorrow",
        "yesterday noon",
        "next monday",
        "last friday",
        "this thursday",
        "first monday",
        "3rd tuesday",
        "monday UTC",
        "1 fortnight ago",
        "12 Sept",
        "12 Sept 1997",
        "May 3",
        "June 17, 2001",
        "1/15",
        "7:14+0700",
        "19:14:12-0530",
        "12:20:13am",
        "7:12pm",
        "@0",
        "@1234567890",
        "@-1",
        "@",
        "@tenth",
        "",
        " ",
        "garbage",
        "12:",
        "25:00",
        "11 months ago",
        "+1 year",
        "2 years 3 months 4 days",
        "midnight",
        "noon tomorrow",
        "00:00:00",
        "23:59:60",
        "1 Jan 1900",
        "31 Feb 2001",
        "29 Feb 2000",
        "29 Feb 2001",
        "Feb 30",
        "99999 years",
        "-99999 days",
        "1 sec",
        "1 min ago",
        "dst",
        "Z",
    ];
    for tzn in TZS {
        set_c_tz(Some(tzn));
        let tz = TimeZone::from_tz(Some(tzn));
        for c in cases {
            compare(tzn, &tz, now, c, &mut bad);
        }
    }
    set_c_tz(None);
    assert!(bad.is_empty(), "mismatches:\n{}", bad.join("\n"));
}

#[test]
fn getdate_random_corpus() {
    let _g = tz_lock();
    let mut bad = Vec::new();
    let mut total = 0u64;
    let mut parsed = 0u64;
    let per_zone = 100_000;
    for (zi, tzn) in TZS.iter().enumerate() {
        set_c_tz(Some(tzn));
        let tz = TimeZone::from_tz(Some(tzn));
        let mut r = Rng::new(0xda7e + zi as u64);
        for _ in 0..per_zone {
            let s = gen(&mut r);
            let now = nows(&mut r);
            compare(tzn, &tz, now, &s, &mut bad);
            if archive_parse_date_tz(&tz, now, s.as_bytes()) != -1 {
                parsed += 1;
            }
            total += 1;
        }
    }
    set_c_tz(None);
    let crashes = CRASHES.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!("getdate: {total} strings compared, {parsed} parsed successfully, {crashes} skipped (C crashed)");
    assert!(crashes < total / 1000, "too many C crashes: {crashes}");
    assert!(bad.is_empty(), "mismatches:\n{}", bad.join("\n"));
    assert!(
        parsed > total / 10,
        "corpus too degenerate: only {parsed}/{total} parse"
    );
}
