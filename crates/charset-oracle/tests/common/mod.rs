#![allow(dead_code)]
//! Shared helpers for the differential tests: every comparison runs the pinned
//! C `archive_string.c` (via the shim) and `rs_charset::Converter` on the same
//! inputs and demands identical bytes and return codes.

use charset_oracle::{CArchive, CConv};
use rs_charset::{ConvStatus, Converter, SCONV_BEST_EFFORT, SCONV_FROM_CHARSET, SCONV_TO_CHARSET};
use std::sync::Once;

static INIT: Once = Once::new();

/// The C `mbrtowc` paths depend on the process locale; fix it once.
pub fn init_locale() {
    INIT.call_once(|| {
        assert!(
            charset_oracle::set_locale("C.UTF-8"),
            "C.UTF-8 locale missing"
        );
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// charset -> locale (reader).
    From,
    /// locale -> charset (writer).
    To,
}

/// A C converter and a Rust converter configured identically.
pub struct Pair {
    pub arch: CArchive,
    pub c: CConv,
    pub rs: Converter,
    pub label: String,
    pub history: Vec<Vec<u8>>,
    pub params: (String, String, Dir, bool),
}

/// Build both converters; `None` when the C side refuses (and then Rust must
/// refuse too).
pub fn make_pair(locale: &str, charset: &str, dir: Dir, best_effort: bool) -> Option<Pair> {
    init_locale();
    let mut arch = CArchive::new(locale);
    let (c, rs) = match dir {
        Dir::From => (
            arch.conv_from(charset, best_effort),
            Converter::new(
                charset,
                locale,
                SCONV_FROM_CHARSET | if best_effort { SCONV_BEST_EFFORT } else { 0 },
            ),
        ),
        Dir::To => (
            arch.conv_to(charset, best_effort),
            Converter::new(
                locale,
                charset,
                SCONV_TO_CHARSET | if best_effort { SCONV_BEST_EFFORT } else { 0 },
            ),
        ),
    };
    let label = format!("{dir:?} {charset} locale={locale} best_effort={best_effort}");
    match (c, rs) {
        (Some(c), Some(rs)) => Some(Pair {
            arch,
            c,
            rs,
            label,
            history: Vec::new(),
            params: (locale.to_string(), charset.to_string(), dir, best_effort),
        }),
        (None, None) => None,
        (c, rs) => panic!(
            "{label}: C conv {:?}, Rust conv {:?}",
            c.is_some(),
            rs.is_some()
        ),
    }
}

impl Pair {
    /// Run one input on both sides. `Err` carries a description of the mismatch.
    fn try_check(&mut self, input: &[u8]) -> Result<(i32, Vec<u8>), String> {
        if self.label.contains(" UHC ") && self.label.starts_with("From") && ub_uhc(input) {
            // glibc reports an error after consuming the last bytes; C then
            // underflows `remaining` and reads out of bounds. See deviations.
            return Ok((0, Vec::new()));
        }
        if let Ok(dir) = std::env::var("CHARSET_TRACE_DIR") {
            // Debug aid: remember the input about to run, so a crash in the C side can be attributed.
            let name: String = self
                .label
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            let _ = std::fs::write(
                format!("{dir}/{name}.last"),
                format!("{} {:02x?}\n", self.label, input),
            );
        }
        let (cr, cout) = self.c.strncat_l(input);
        let mut rout = Vec::new();
        let rr = self.rs.convert(input, &mut rout).expect("rust conversion");
        let rr = match rr {
            ConvStatus::Complete => 0,
            ConvStatus::Replaced => -1,
        };
        self.history.push(input.to_vec());
        if (cr, &cout) != (rr, &rout) {
            return Err(format!(
                "C   -> {cr:?} {cout:02x?}\n  Rust-> {rr:?} {rout:02x?}"
            ));
        }
        Ok((cr, cout))
    }

    /// `archive_string_conversion_set_opt` on both sides.
    pub fn set_opt(&mut self, opt: u32) {
        self.c.set_opt(opt as i32);
        self.rs.set_opt(opt);
    }

    /// Convert on both sides and compare. Returns the (shared) result. On a
    /// mismatch the earlier inputs are greedily shrunk to a minimal sequence.
    pub fn check(&mut self, input: &[u8]) -> (i32, Vec<u8>) {
        match self.try_check(input) {
            Ok(r) => r,
            Err(msg) => {
                let mut seq = self.history.clone();
                let mut i = 0;
                while i + 1 < seq.len() {
                    let mut t = seq.clone();
                    t.remove(i);
                    if self.replay_fails(&t) {
                        seq = t;
                    } else {
                        i += 1;
                    }
                }
                panic!(
                    "{}: mismatch\n  minimal input sequence (one convert call each, same converter) {:02x?}\n  {}\n  (last of full run: {})",
                    self.label, seq, self.replay_fails_msg(&seq), msg
                );
            }
        }
    }

    fn replay_fails_msg(&self, seq: &[Vec<u8>]) -> String {
        let (loc, cs, dir, be) = self.params.clone();
        let mut p = make_pair(&loc, &cs, dir, be).unwrap();
        for s in seq {
            if let Err(m) = p.try_check(s) {
                return m;
            }
        }
        String::new()
    }

    fn replay_fails(&self, seq: &[Vec<u8>]) -> bool {
        !self.replay_fails_msg(seq).is_empty()
    }
}

/// True when `input` makes the C loop run off the end of the buffer: the UHC
/// quirk sequence 0xA2 0xE8 with fewer than one byte after it.
pub fn ub_uhc(input: &[u8]) -> bool {
    input
        .windows(2)
        .enumerate()
        .any(|(i, w)| w == [0xA2, 0xE8] && i + 3 > input.len())
}

/// Deterministic xorshift generator.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Canonical names of every implemented charset (as glibc spells them).
pub const SBCS: &[&str] = &[
    "ANSI_X3.4-1968",
    "ISO-8859-1",
    "ISO-8859-2",
    "ISO-8859-3",
    "ISO-8859-4",
    "ISO-8859-5",
    "ISO-8859-6",
    "ISO-8859-7",
    "ISO-8859-8",
    "ISO-8859-9",
    "ISO-8859-10",
    "ISO-8859-11",
    "ISO-8859-13",
    "ISO-8859-14",
    "ISO-8859-15",
    "ISO-8859-16",
    "IBM437",
    "CP737",
    "CP775",
    "IBM850",
    "IBM852",
    "IBM855",
    "IBM857",
    "IBM858",
    "IBM860",
    "IBM861",
    "IBM862",
    "IBM863",
    "IBM864",
    "IBM865",
    "IBM866",
    "IBM869",
    "IBM874",
    "CP1250",
    "CP1251",
    "CP1252",
    "CP1253",
    "CP1254",
    "CP1255",
    "CP1256",
    "CP1257",
    "CP1258",
    "KOI8-R",
    "KOI8-U",
    "MACINTOSH",
    "TIS-620",
];
pub const MBCS: &[&str] = &[
    "SJIS",
    "CP932",
    "EUC-JP",
    "EUC-KR",
    "UHC",
    "EUC-CN",
    "GBK",
    "GB18030",
    "BIG5",
    "BIG5HKSCS",
];
pub const UNICODE_CS: &[&str] = &[
    "UTF-8", "UTF-16", "UTF-16LE", "UTF-16BE", "UTF-32", "UTF-32LE", "UTF-32BE", "UCS-2",
    "UCS-2BE", "UCS-4", "UCS-4LE",
];

pub fn all_charsets() -> Vec<&'static str> {
    let mut v: Vec<&str> = Vec::new();
    v.extend(SBCS);
    v.extend(MBCS);
    v.extend(UNICODE_CS);
    v
}

/// Encode a code point as UTF-8 (also surrogates / > 10FFFF as the generic
/// algorithm would, to feed invalid input).
pub fn utf8_of(cp: u32) -> Vec<u8> {
    let mut s = Vec::new();
    if cp < 0x80 {
        s.push(cp as u8);
    } else if cp < 0x800 {
        s.extend([0xC0 | (cp >> 6) as u8, 0x80 | (cp & 0x3F) as u8]);
    } else if cp < 0x10000 {
        s.extend([
            0xE0 | (cp >> 12) as u8,
            0x80 | ((cp >> 6) & 0x3F) as u8,
            0x80 | (cp & 0x3F) as u8,
        ]);
    } else {
        s.extend([
            0xF0 | (cp >> 18) as u8,
            0x80 | ((cp >> 12) & 0x3F) as u8,
            0x80 | ((cp >> 6) & 0x3F) as u8,
            0x80 | (cp & 0x3F) as u8,
        ]);
    }
    s
}
