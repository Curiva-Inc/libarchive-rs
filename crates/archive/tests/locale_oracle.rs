//! Differential test of the locale model (`archive::string::Locale::Charset`) against glibc and
//! the original C libarchive (`archive-oracle`): `mbrtowc` / `wcrtomb` of the locale charset
//! (exhaustive over every one- and two-byte sequence and the BMP), and the MBS <-> WCS <-> UTF-8
//! forms of an entry path name on random strings, in each of the locales the upstream tests use
//! (`ru_RU.KOI8-R`, `ru_RU.CP1251`, `ru_RU.CP866`, `ja_JP.eucJP`, `ja_JP.SJIS`).
//!
//! The locales are the ones `cargo xtask upstream-tests` compiles into `out-upstream/locales`
//! (found by walking up from the crate directory, or `$LOCPATH`).  Without them the test reports a
//! skip, unless `LIBARCHIVE_RS_REQUIRE_LOCALES` is set (then it fails).
//!
//! Test-side `unsafe` only (libc locale calls and the C oracle).
#![allow(clippy::unnecessary_cast)]

use archive::entry::Entry;
use archive::string::{locale_from_codeset, set_locale, Locale};
use archive_oracle::ffi as c;
use rs_charset::mb::{MbDecode, MbLocale};
use std::ffi::{CStr, CString};
use std::path::PathBuf;

const LOCALES: &[&str] = &[
    "ru_RU.KOI8-R",
    "ru_RU.CP1251",
    "ru_RU.CP866",
    "ja_JP.eucJP",
    "ja_JP.SJIS",
];

fn find_locpath() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("LOCPATH") {
        return Some(PathBuf::from(p));
    }
    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        let cand = d.join("out-upstream/locales");
        if cand.join("ru_RU.KOI8-R").is_dir() {
            return Some(cand);
        }
        // Sibling worktrees share the main checkout's output directory.
        let main = d.join("../libarchive-rs/out-upstream/locales");
        if main.join("ru_RU.KOI8-R").is_dir() {
            return Some(main);
        }
        if !d.pop() {
            return None;
        }
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// glibc `mbstate_t` (8 bytes, zero = initial state).
#[repr(C)]
struct MbState([u32; 2]);

extern "C" {
    fn mbrtowc(pwc: *mut u32, s: *const libc::c_char, n: usize, ps: *mut MbState) -> usize;
    fn wcrtomb(s: *mut libc::c_char, wc: u32, ps: *mut MbState) -> usize;
}

/// glibc `mbrtowc` on exactly `s` (non-empty, no NUL).
fn c_mbrtowc(s: &[u8]) -> MbDecode {
    // SAFETY: `s` is a valid buffer of `s.len()` bytes; `wc` and `st` are valid locals.
    unsafe {
        let mut st = MbState([0; 2]);
        let mut wc = 0u32;
        let r = mbrtowc(&mut wc, s.as_ptr() as *const libc::c_char, s.len(), &mut st);
        if r == usize::MAX || r == usize::MAX - 1 {
            MbDecode::Invalid
        } else {
            MbDecode::Ok(wc, r)
        }
    }
}

fn c_wcrtomb(wc: u32) -> Option<Vec<u8>> {
    // SAFETY: the output buffer is larger than MB_LEN_MAX.
    unsafe {
        let mut st = MbState([0; 2]);
        let mut out = [0 as libc::c_char; 16];
        let r = wcrtomb(out.as_mut_ptr(), wc, &mut st);
        if r == usize::MAX {
            None
        } else {
            Some(out[..r].iter().map(|&b| b as u8).collect())
        }
    }
}

fn check_tables(name: &str, mb: &MbLocale) {
    let mut bad = 0;
    let mut valid2 = 0usize;
    let mut report = |msg: String| {
        bad += 1;
        if bad <= 10 {
            eprintln!("{name}: {msg}");
        }
    };
    // Every single byte (NUL excluded) and every two-byte sequence.
    for b1 in 1..=255u8 {
        let one = [b1];
        let (c, r) = (c_mbrtowc(&one), mb.mbrtowc(&one));
        // One-byte input: an incomplete sequence is reported as Invalid on both sides.
        if c != r {
            report(format!("mbrtowc {one:02x?}: glibc {c:?}, port {r:?}"));
        }
        for b2 in 1..=255u8 {
            let two = [b1, b2];
            let (c, r) = (c_mbrtowc(&two), mb.mbrtowc(&two));
            if c != r {
                report(format!("mbrtowc {two:02x?}: glibc {c:?}, port {r:?}"));
            }
            if matches!(c, MbDecode::Ok(_, 2)) {
                valid2 += 1;
            }
        }
    }
    eprintln!("{name}: {valid2} valid two-byte sequences agree with glibc");
    // EUC-JP three-byte (JIS X 0212) forms and a GB18030-style four-byte probe.
    for b2 in 0xA0..=0xFFu8 {
        for b3 in 0xA0..=0xFFu8 {
            let s = [0x8F, b2, b3];
            let (c, r) = (c_mbrtowc(&s), mb.mbrtowc(&s));
            if c != r {
                report(format!("mbrtowc {s:02x?}: glibc {c:?}, port {r:?}"));
            }
        }
    }
    // wcrtomb over the BMP, plane 1 and a few specials.
    let mut out = [0u8; 8];
    for wc in (0..0x1_0000u32).chain([0x1F600, 0x10FFFF, 0x1_0000, 0x7FFF_FFFF]) {
        if (0xD800..0xE000).contains(&wc) {
            continue;
        }
        let c = c_wcrtomb(wc);
        let r = mb.wcrtomb(wc, &mut out).map(|n| out[..n].to_vec());
        if c != r {
            report(format!("wcrtomb {wc:#x}: glibc {c:02x?}, port {r:02x?}"));
        }
    }
    assert_eq!(bad, 0, "{name}: {bad} mismatches against glibc");
}

/// A random byte string in the locale: valid characters, stray high bytes and ASCII.
fn gen_mbs(rng: &mut Rng, mb: &MbLocale) -> Vec<u8> {
    let n = rng.below(10) as usize;
    let mut v = Vec::new();
    let mut out = [0u8; 8];
    for _ in 0..n {
        match rng.below(6) {
            0 | 1 => v.push(b' ' + rng.below(95) as u8),
            2 => v.push(1 + rng.below(255) as u8),
            _ => {
                let wc = match rng.below(3) {
                    0 => 0x400 + rng.below(0x60) as u32,
                    1 => 0x3040 + rng.below(0xC0) as u32,
                    _ => 0x4E00 + rng.below(0x2000) as u32,
                };
                if let Some(k) = mb.wcrtomb(wc, &mut out) {
                    v.extend_from_slice(&out[..k]);
                }
            }
        }
    }
    v
}

unsafe fn c_cstr(p: *const libc::c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        Some(CStr::from_ptr(p).to_bytes().to_vec())
    }
}

unsafe fn c_wstr(p: *const libc::wchar_t) -> Option<Vec<u32>> {
    if p.is_null() {
        return None;
    }
    let mut v = Vec::new();
    let mut i = 0;
    while *p.add(i) != 0 {
        v.push(*p.add(i) as u32);
        i += 1;
    }
    Some(v)
}

fn check_entries(name: &str, mb: &MbLocale, seed: u64, rounds: usize) {
    let mut rng = Rng(seed);
    let mut bad = 0;
    let (mut compared, mut non_ascii) = (0usize, 0usize);
    for it in 0..rounds {
        // MBS -> {WCS, UTF-8}
        let s = gen_mbs(&mut rng, mb);
        if s.is_empty() || s.contains(&0) {
            continue;
        }
        let cs = CString::new(s.clone()).unwrap();
        compared += 1;
        non_ascii += usize::from(s.iter().any(|&b| b >= 0x80));
        let mut e = Entry::new();
        e.copy_pathname(&s[..]);
        // SAFETY: the C entry is created and freed here; `cs` outlives the calls.
        let (cw, cu, cm) = unsafe {
            let ce = c::archive_entry_new();
            c::archive_entry_copy_pathname(ce, cs.as_ptr());
            let r = (
                c_wstr(c::archive_entry_pathname_w(ce) as *const libc::wchar_t),
                c_cstr(c::archive_entry_pathname_utf8(ce)),
                c_cstr(c::archive_entry_pathname(ce)),
            );
            c::archive_entry_free(ce);
            r
        };
        let (rw, ru, rm) = (
            e.pathname_w().map(|w| w.to_vec()),
            e.pathname_utf8().map(|u| u.to_vec()),
            e.pathname().map(|m| m.to_vec()),
        );
        if (cw.clone(), cu.clone(), cm.clone()) != (rw.clone(), ru.clone(), rm.clone()) {
            bad += 1;
            if bad <= 10 {
                eprintln!(
                    "{name} #{it} mbs {s:02x?}:\n  C    w={cw:x?} utf8={cu:02x?} mbs={cm:02x?}\n  port w={rw:x?} utf8={ru:02x?} mbs={rm:02x?}"
                );
            }
        }
        // WCS -> {MBS, UTF-8}
        let n = 1 + rng.below(6) as usize;
        let w: Vec<u32> = (0..n)
            .map(|_| match rng.below(4) {
                0 => 0x20 + rng.below(0x5F) as u32,
                1 => 0x400 + rng.below(0x60) as u32,
                2 => 0x3040 + rng.below(0xC0) as u32,
                _ => 0x4E00 + rng.below(0x5000) as u32,
            })
            .collect();
        let mut wz: Vec<libc::wchar_t> = w.iter().map(|&x| x as libc::wchar_t).collect();
        wz.push(0);
        let mut e = Entry::new();
        e.copy_pathname_w(&w[..]);
        // SAFETY: as above; `wz` is NUL terminated.
        let (cu, cm) = unsafe {
            let ce = c::archive_entry_new();
            c::archive_entry_copy_pathname_w(ce, wz.as_ptr());
            let r = (
                c_cstr(c::archive_entry_pathname_utf8(ce)),
                c_cstr(c::archive_entry_pathname(ce)),
            );
            c::archive_entry_free(ce);
            r
        };
        let (ru, rm) = (
            e.pathname_utf8().map(|u| u.to_vec()),
            e.pathname().map(|m| m.to_vec()),
        );
        if (cu.clone(), cm.clone()) != (ru.clone(), rm.clone()) {
            bad += 1;
            if bad <= 10 {
                eprintln!(
                    "{name} #{it} wcs {w:x?}:\n  C    utf8={cu:02x?} mbs={cm:02x?}\n  port utf8={ru:02x?} mbs={rm:02x?}"
                );
            }
        }
    }
    eprintln!("{name}: {compared} random paths ({non_ascii} non-ASCII) agree with C libarchive");
    assert_eq!(bad, 0, "{name}: {bad} entry-conversion mismatches");
}

#[test]
fn locale_charset_matches_glibc_and_c_libarchive() {
    let Some(loc) = find_locpath() else {
        if std::env::var_os("LIBARCHIVE_RS_REQUIRE_LOCALES").is_some() {
            panic!("compiled test locales not found (run `cargo xtask upstream-tests` once)");
        }
        eprintln!("SKIP: compiled test locales (out-upstream/locales) not found");
        return;
    };
    std::env::set_var("LOCPATH", &loc);
    let rounds: usize = std::env::var("LOCALE_ORACLE_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3000);
    for (i, name) in LOCALES.iter().enumerate() {
        let cname = CString::new(*name).unwrap();
        // SAFETY: valid NUL-terminated locale name; single-threaded use inside this one test.
        let codeset = unsafe {
            if libc::setlocale(libc::LC_ALL, cname.as_ptr()).is_null() {
                panic!("setlocale({name}) failed with LOCPATH={}", loc.display());
            }
            CStr::from_ptr(libc::nl_langinfo(libc::CODESET))
                .to_string_lossy()
                .into_owned()
        };
        let l = locale_from_codeset(&codeset);
        assert!(
            matches!(l, Locale::Charset(_)),
            "{name}: {codeset} -> {l:?}"
        );
        set_locale(l);
        assert_eq!(archive::string::locale_charset(), codeset);
        let mb = MbLocale::new(&codeset).unwrap_or_else(|| panic!("no tables for {codeset}"));
        check_tables(name, &mb);
        check_entries(name, &mb, 0x1234_5678 + i as u64, rounds);
    }
}
