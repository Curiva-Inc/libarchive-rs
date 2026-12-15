//! Charset-name resolution, NFC/NFD normalisation and chunk-split behaviour,
//! each compared against the pinned C `archive_string.c` over glibc iconv.

mod common;
use common::*;
use rs_charset::{SCONV_SET_OPT_NORMALIZATION_C, SCONV_SET_OPT_NORMALIZATION_D};

/// Names libarchive callers pass (hdrcharset=, zip/lha/cab/rar defaults, locale
/// names) and the aliases glibc accepts for the charsets in scope.
const NAMES: &[&str] = &[
    "UTF-8",
    "utf-8",
    "utf8",
    "UTF8",
    "Utf-8",
    "UTF-16",
    "utf16",
    "UTF-16LE",
    "utf-16le",
    "UTF16LE",
    "UTF-16BE",
    "utf-16be",
    "UTF16BE",
    "UTF-32",
    "UTF-32LE",
    "UTF-32BE",
    "UCS-2",
    "ucs2",
    "UCS-2LE",
    "UCS-2BE",
    "UCS-4",
    "UCS-4LE",
    "UCS-4BE",
    "UCS2",
    "UNICODE",
    "UNICODELITTLE",
    "UNICODEBIG",
    "US-ASCII",
    "ASCII",
    "ascii",
    "ANSI_X3.4-1968",
    "ANSI_X3.4-1986",
    "646",
    "ISO646-US",
    "us",
    "IBM367",
    "CP367",
    "ISO_646.IRV:1991",
    "ISO-8859-1",
    "ISO8859-1",
    "ISO_8859-1",
    "iso-8859-1",
    "latin1",
    "LATIN1",
    "l1",
    "IBM819",
    "CP819",
    "8859_1",
    "ISO-IR-100",
    "ISO-8859-2",
    "latin2",
    "ISO8859-2",
    "ISO-8859-3",
    "latin3",
    "ISO-8859-4",
    "latin4",
    "ISO-8859-5",
    "cyrillic",
    "ISO-8859-6",
    "arabic",
    "ISO-8859-7",
    "greek",
    "greek8",
    "ISO-8859-8",
    "hebrew",
    "ISO-8859-9",
    "latin5",
    "ISO-8859-10",
    "latin6",
    "ISO-8859-11",
    "ISO-8859-13",
    "latin7",
    "ISO-8859-14",
    "latin8",
    "ISO-8859-15",
    "latin-9",
    "latin9",
    "ISO-8859-16",
    "latin10",
    "ISO-8859-12",
    "CP437",
    "IBM437",
    "437",
    "cp-437",
    "CP737",
    "CP775",
    "IBM775",
    "CP850",
    "IBM850",
    "850",
    "CP852",
    "IBM852",
    "CP855",
    "IBM855",
    "CP857",
    "IBM857",
    "CP858",
    "IBM858",
    "CP860",
    "IBM860",
    "CP861",
    "IBM861",
    "CP862",
    "IBM862",
    "CP863",
    "IBM863",
    "CP864",
    "IBM864",
    "CP865",
    "IBM865",
    "CP866",
    "IBM866",
    "866",
    "CP869",
    "IBM869",
    "CP874",
    "IBM874",
    "WINDOWS-874",
    "TIS-620",
    "TIS620",
    "CP1250",
    "WINDOWS-1250",
    "MS-EE",
    "cp1250",
    "CP1251",
    "WINDOWS-1251",
    "MS-CYRL",
    "CP1252",
    "cp1252",
    "WINDOWS-1252",
    "MS-ANSI",
    "CP1253",
    "WINDOWS-1253",
    "MS-GREEK",
    "CP1254",
    "WINDOWS-1254",
    "MS-TURK",
    "CP1255",
    "WINDOWS-1255",
    "MS-HEBR",
    "CP1256",
    "WINDOWS-1256",
    "MS-ARAB",
    "CP1257",
    "WINDOWS-1257",
    "WINBALTRIM",
    "CP1258",
    "WINDOWS-1258",
    "KOI8-R",
    "koi8-r",
    "KOI8-U",
    "KOI8-RU",
    "MACINTOSH",
    "MAC",
    "MACROMAN",
    "MACINTOSH",
    "x-mac-roman",
    "SJIS",
    "SHIFT_JIS",
    "SHIFT-JIS",
    "sjis",
    "MS_KANJI",
    "CSSHIFTJIS",
    "CP932",
    "cp932",
    "MS932",
    "WINDOWS-31J",
    "IBM-943",
    "EUC-JP",
    "EUCJP",
    "eucJP",
    "UJIS",
    "EUC-KR",
    "EUCKR",
    "UHC",
    "CP949",
    "MSCP949",
    "EUC-CN",
    "EUCCN",
    "GB2312",
    "gb2312",
    "GBK",
    "CP936",
    "MS936",
    "WINDOWS-936",
    "GB18030",
    "BIG5",
    "Big5",
    "BIG-5",
    "CN-BIG5",
    "CP950",
    "BIG5-HKSCS",
    "BIG5HKSCS",
    "EUC-TW",
    "ISO-2022-JP",
    "KOI8-T",
    "CP1133",
    "NOSUCH",
    "",
    "UTF-7",
    "HZ",
    "JOHAB",
    "CP1361",
    "ARMSCII-8",
    "GEORGIAN-PS",
    "VISCII",
    "TCVN",
    "CP1046",
    "CP949//TRANSLIT",
    "UTF-8//IGNORE",
    "ISO_8859-15:1998",
    "ISO-10646/UTF8/",
    "WCHAR_T",
    "CP10000",
    "CP936",
    "L1",
    "ibm866",
];

/// Spellings glibc accepts for charsets outside the implemented set (or with
/// `//` suffix semantics this crate does not model): C accepts, Rust refuses.
const UNSUPPORTED: &[&str] = &[
    "ARMSCII-8",
    "CP1046",
    "CP1133",
    "CP1361",
    "CP949//TRANSLIT",
    "EUC-TW",
    "GEORGIAN-PS",
    "IBM-943",
    "ISO-2022-JP",
    "JOHAB",
    "KOI8-RU",
    "KOI8-T",
    "TCVN",
    "UNICODE",
    "UTF-7",
    "UTF-8//IGNORE",
    "VISCII",
    "WCHAR_T",
];

#[test]
fn name_resolution() {
    // Every spelling must be accepted or refused identically, and behave
    // identically on a string of all high bytes (read direction) and on a
    // Unicode sample (write direction), for UTF-8 and C locales.
    let high: Vec<u8> = (0x80..=0xFFu8).collect();
    let uni: Vec<u8> = "aé€あ中한Ωж\u{1F600}x".as_bytes().to_vec();
    let mut accepted = 0;
    for locale in ["UTF-8", "ANSI_X3.4-1968"] {
        for be in [false, true] {
            for name in NAMES {
                for dir in [Dir::From, Dir::To] {
                    if UNSUPPORTED.contains(name) {
                        let mut a = charset_oracle::CArchive::new(locale);
                        let c = if dir == Dir::From {
                            a.conv_from(name, be)
                        } else {
                            a.conv_to(name, be)
                        };
                        let r = if dir == Dir::From {
                            rs_charset::Converter::new(
                                name,
                                locale,
                                rs_charset::SCONV_FROM_CHARSET
                                    | if be { rs_charset::SCONV_BEST_EFFORT } else { 0 },
                            )
                        } else {
                            rs_charset::Converter::new(
                                locale,
                                name,
                                rs_charset::SCONV_TO_CHARSET
                                    | if be { rs_charset::SCONV_BEST_EFFORT } else { 0 },
                            )
                        };
                        // Best effort may still build a copy converter on both sides.
                        if !be {
                            assert!(c.is_some() && r.is_none(), "{name:?} {dir:?}");
                        }
                        continue;
                    }
                    let Some(mut p) = make_pair(locale, name, dir, be) else {
                        continue;
                    };
                    accepted += 1;
                    let input = if dir == Dir::From { &high } else { &uni };
                    p.check(input);
                    p.check(b"plain ascii");
                }
            }
        }
    }
    assert!(accepted > 1000, "too few names accepted: {accepted}");
}

/// Strings with decomposable and composable material.
fn norm_samples() -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = Vec::new();
    // Every code point alone, preceded by a base letter, and followed by a
    // combining mark.
    for cp in (1u32..0xD800).chain(0xE000..0x110000) {
        let u = utf8_of(cp);
        v.push(u.clone());
        let mut a = b"e".to_vec();
        a.extend(&u);
        v.push(a);
        let mut b = u.clone();
        b.extend(utf8_of(0x301));
        v.push(b);
    }
    // Hangul jamo sequences, combining chains, Mac-style NFD file names.
    v.push(
        "\u{1100}\u{1161}\u{11A8}\u{1112}\u{1175}"
            .as_bytes()
            .to_vec(),
    );
    v.push("a\u{323}\u{307}\u{301}b".as_bytes().to_vec());
    v.push("a\u{301}\u{323}".as_bytes().to_vec());
    v.push("\u{0041}\u{030A}\u{0301}".as_bytes().to_vec());
    v.push("e\u{0301}a\u{0300}o\u{0302}\u{0303}".as_bytes().to_vec());
    v.push(
        "\u{FB01}\u{2126}\u{212B}\u{1E9B}\u{0323}"
            .as_bytes()
            .to_vec(),
    );
    v.push("\u{AC00}\u{11A8}\u{D7A3}\u{11C2}".as_bytes().to_vec());
    v.push("\u{1D15E}\u{1D157}\u{1D165}".as_bytes().to_vec());
    v
}

fn utf16_of(utf8: &[u8], be: bool) -> Vec<u8> {
    let s = String::from_utf8_lossy(utf8).into_owned();
    let mut out = Vec::new();
    for u in s.encode_utf16() {
        out.extend(if be { u.to_be_bytes() } else { u.to_le_bytes() });
    }
    out
}

#[test]
fn normalisation_utf8_and_utf16_sources() {
    let samples = norm_samples();
    let opts: [Option<u32>; 3] = [
        None,
        Some(SCONV_SET_OPT_NORMALIZATION_C),
        Some(SCONV_SET_OPT_NORMALIZATION_D),
    ];
    std::thread::scope(|sc| {
        for opt in opts {
            let samples = &samples;
            sc.spawn(move || {
                // (source charset, locale, direction)
                for (cs, loc, dir) in [
                    ("UTF-8", "UTF-8", Dir::From),
                    ("UTF-8", "UTF-8", Dir::To),
                    ("UTF-16LE", "UTF-8", Dir::From),
                    ("UTF-16BE", "UTF-8", Dir::From),
                    ("UTF-8", "UTF-16LE", Dir::From),
                    ("UTF-16LE", "UTF-16BE", Dir::From),
                    ("UTF-8", "ISO-8859-1", Dir::From),
                    ("ISO-8859-1", "UTF-8", Dir::From),
                    ("UTF-8", "CP437", Dir::To),
                    ("UTF-16LE", "ISO-8859-1", Dir::From),
                    ("UTF-8", "EUC-JP", Dir::From),
                ] {
                    let Some(mut p) = make_pair(loc, cs, dir, true) else {
                        continue;
                    };
                    if let Some(o) = opt {
                        p.set_opt(o);
                    }
                    for s in samples {
                        let input = match cs {
                            "UTF-16LE" => utf16_of(s, false),
                            "UTF-16BE" => utf16_of(s, true),
                            _ => s.clone(),
                        };
                        p.check(&input);
                    }
                }
            });
        }
    });
}

/// Valid text of one charset as bytes: all code points the charset's own
/// encoder accepts, in a stable order.
fn charset_text(cs: &str) -> Vec<u8> {
    let mut enc = rs_charset::Converter::new(
        "UTF-8",
        cs,
        rs_charset::SCONV_TO_CHARSET | rs_charset::SCONV_BEST_EFFORT,
    )
    .unwrap();
    let mut utf8 = Vec::new();
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for _ in 0..600 {
        let cp = match rng.below(6) {
            0 | 1 => 0x20 + rng.below(0x5f) as u32,
            2 => 0xA0 + rng.below(0x100) as u32,
            3 => 0x3000 + rng.below(0x3000) as u32,
            4 => 0x4E00 + rng.below(0x5200) as u32,
            _ => 0x10000 + rng.below(0x1000) as u32,
        };
        utf8.extend(utf8_of(cp));
    }
    let mut out = Vec::new();
    let _ = enc.convert(&utf8, &mut out);
    out.retain(|b| {
        *b != 0 || cs.starts_with("UTF-16") || cs.starts_with("UTF-32") || cs.starts_with("UCS")
    });
    out
}

#[test]
fn chunk_splits_1_2_3() {
    let all = all_charsets();
    std::thread::scope(|sc| {
        for cs in all {
            sc.spawn(move || {
                let text = charset_text(cs);
                for locale in ["UTF-8", "ANSI_X3.4-1968"] {
                    for best in [false, true] {
                        for dir in [Dir::From, Dir::To] {
                            for chunk in [1usize, 2, 3] {
                                let Some(mut p) = make_pair(locale, cs, dir, best) else {
                                    continue;
                                };
                                // From: text is in charset; To: reuse the bytes as
                                // (mostly invalid) UTF-8 as well as proper UTF-8.
                                let src: Vec<u8> = if dir == Dir::From {
                                    text.clone()
                                } else {
                                    String::from_utf8_lossy(&text).into_owned().into_bytes()
                                };
                                for part in src.chunks(chunk) {
                                    // C stops at NUL; chunks of UTF-16 text may
                                    // contain a lone zero byte, which is fine.
                                    p.check(part);
                                }
                                if dir == Dir::To {
                                    for part in text.chunks(chunk) {
                                        p.check(part);
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }
    });
}
