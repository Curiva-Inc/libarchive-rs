//! Oracle-free API tests for rs-charset: code-page mappings taken from the published charset standards
//! (ISO 8859, KOI8-R, Windows/IBM code pages, Shift_JIS, EUC-JP, GBK, Big5, UTF-16), round trips through
//! UTF-8, Unicode normalization, and the replacement behaviour for invalid or unrepresentable input.

use rs_charset::{
    canonical_name, ConvStatus, Converter, SCONV_BEST_EFFORT, SCONV_FROM_CHARSET,
    SCONV_SET_OPT_NORMALIZATION_D, SCONV_TO_CHARSET,
};

/// Archive bytes in `charset` -> UTF-8 (the read side).
fn decode(charset: &str, input: &[u8]) -> (ConvStatus, String) {
    let mut c = Converter::new(charset, "UTF-8", SCONV_FROM_CHARSET)
        .unwrap_or_else(|| panic!("no converter from {charset}"));
    let mut out = Vec::new();
    let st = c.convert(input, &mut out).unwrap();
    (st, String::from_utf8(out).expect("UTF-8 output"))
}

/// UTF-8 -> archive bytes in `charset` (the write side).
fn encode(charset: &str, s: &str) -> (ConvStatus, Vec<u8>) {
    let mut c = Converter::new("UTF-8", charset, SCONV_TO_CHARSET)
        .unwrap_or_else(|| panic!("no converter to {charset}"));
    let mut out = Vec::new();
    let st = c.convert(s.as_bytes(), &mut out).unwrap();
    (st, out)
}

fn both_ways(charset: &str, bytes: &[u8], text: &str) {
    assert_eq!(
        decode(charset, bytes),
        (ConvStatus::Complete, text.to_string()),
        "decode {charset}"
    );
    assert_eq!(
        encode(charset, text),
        (ConvStatus::Complete, bytes.to_vec()),
        "encode {charset}"
    );
}

#[test]
fn ascii_is_identity_in_ascii_compatible_charsets() {
    // no '\' or '~': Shift_JIS uses the JIS X 0201 Roman set there (yen sign, overline)
    let s = "Hello, World! 0123456789 {|}";
    for cs in [
        "ISO-8859-1",
        "CP1252",
        "CP437",
        "KOI8-R",
        "CP1251",
        "SJIS",
        "EUC-JP",
        "GBK",
        "BIG5",
    ] {
        both_ways(cs, s.as_bytes(), s);
    }
    assert_eq!(decode("SJIS", b"~").1, "\u{203e}");
}

#[test]
fn iso_8859_1_and_15() {
    both_ways(
        "ISO-8859-1",
        b"caf\xe9 \xdf \xff",
        "caf\u{e9} \u{df} \u{ff}",
    );
    // ISO-8859-15 replaced the currency sign with the euro sign
    both_ways("ISO-8859-15", b"\xa4", "\u{20ac}");
    assert_eq!(decode("ISO-8859-1", b"\xa4").1, "\u{a4}");
}

#[test]
fn windows_1252() {
    both_ways(
        "CP1252",
        b"\x80 \x93q\x94 \xe9",
        "\u{20ac} \u{201c}q\u{201d} \u{e9}",
    );
    // 0x81 is unassigned in CP1252
    assert_eq!(decode("CP1252", b"a\x81b").0, ConvStatus::Replaced);
}

#[test]
fn cyrillic_code_pages() {
    // "Привет"
    let s = "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}";
    both_ways("CP1251", b"\xcf\xf0\xe8\xe2\xe5\xf2", s);
    both_ways("KOI8-R", b"\xf0\xd2\xc9\xd7\xc5\xd4", s);
    both_ways("ISO-8859-5", b"\xbf\xe0\xd8\xd2\xd5\xe2", s);
    both_ways("CP866", b"\x8f\xe0\xa8\xa2\xa5\xe2", s);
}

#[test]
fn ibm437() {
    both_ways("CP437", b"\x82\xe1", "\u{e9}\u{df}");
    // box drawing
    assert_eq!(
        decode("IBM437", b"\xc9\xcd\xbb").1,
        "\u{2554}\u{2550}\u{2557}"
    );
}

#[test]
fn japanese_multibyte() {
    // "日本あ"
    let s = "\u{65e5}\u{672c}\u{3042}";
    both_ways("SJIS", b"\x93\xfa\x96\x7b\x82\xa0", s);
    both_ways("SHIFT_JIS", b"\x93\xfa\x96\x7b\x82\xa0", s);
    both_ways("EUC-JP", b"\xc6\xfc\xcb\xdc\xa4\xa2", s);
    // half-width katakana "ｱ" is a single byte in Shift_JIS
    both_ways("SJIS", b"\xb1", "\u{ff71}");
}

#[test]
fn chinese_multibyte() {
    both_ways("GBK", b"\xd6\xd0", "\u{4e2d}");
    both_ways("BIG5", b"\xa4\xa4", "\u{4e2d}");
}

#[test]
fn utf16_both_endians() {
    // "A€😀": BMP, 3-byte UTF-8, and a surrogate pair
    let s = "A\u{20ac}\u{1f600}";
    both_ways(
        "UTF-16LE",
        &[0x41, 0x00, 0xac, 0x20, 0x3d, 0xd8, 0x00, 0xde],
        s,
    );
    both_ways(
        "UTF-16BE",
        &[0x00, 0x41, 0x20, 0xac, 0xd8, 0x3d, 0xde, 0x00],
        s,
    );
}

#[test]
fn utf16_unpaired_surrogate_is_replaced() {
    let (st, s) = decode("UTF-16LE", &[0x41, 0x00, 0x3d, 0xd8, 0x42, 0x00]);
    assert_eq!(st, ConvStatus::Replaced);
    assert!(s.starts_with('A') && s.ends_with('B'), "{s:?}");
}

#[test]
fn utf8_roundtrip_through_many_charsets() {
    let cases = [
        ("CP1251", "\u{416}\u{443}\u{440}\u{43d}\u{430}\u{43b}.txt"),
        ("KOI8-R", "\u{416}\u{443}\u{440}\u{43d}\u{430}\u{43b}.txt"),
        ("ISO-8859-1", "r\u{e9}sum\u{e9} na\u{ef}ve.txt"),
        ("SJIS", "\u{8cc7}\u{6599}/\u{30c6}\u{30b9}\u{30c8}.txt"),
        ("EUC-JP", "\u{8cc7}\u{6599}/\u{30c6}\u{30b9}\u{30c8}.txt"),
        ("GBK", "\u{6587}\u{4ef6}/\u{6d4b}\u{8bd5}.txt"),
        ("UTF-16LE", "mixed \u{e9}\u{4e2d}\u{1f600}"),
        ("UTF-16BE", "mixed \u{e9}\u{4e2d}\u{1f600}"),
    ];
    for (cs, s) in cases {
        let (st, bytes) = encode(cs, s);
        assert_eq!(st, ConvStatus::Complete, "{cs}");
        assert_eq!(
            decode(cs, &bytes),
            (ConvStatus::Complete, s.to_string()),
            "{cs}"
        );
    }
}

#[test]
fn invalid_input_is_replaced() {
    // lone lead bytes / truncated sequences
    assert_eq!(decode("SJIS", b"ab\x82").0, ConvStatus::Replaced);
    assert_eq!(decode("EUC-JP", b"ab\xa4").0, ConvStatus::Replaced);
    assert_eq!(decode("GBK", b"\xd6").0, ConvStatus::Replaced);
    // malformed UTF-8: the ASCII around it survives
    let (st, s) = decode("UTF-8", b"ok\xff\xfeok");
    assert_eq!(st, ConvStatus::Replaced);
    assert!(s.starts_with("ok") && s.ends_with("ok"), "{s:?}");
    // overlong encoding of '/' is not accepted as '/'
    let (st, s) = decode("UTF-8", b"\xc0\xaf");
    assert_eq!(st, ConvStatus::Replaced);
    assert!(!s.contains('/'));
}

#[test]
fn unrepresentable_characters_are_replaced() {
    let (st, out) = encode("ISO-8859-1", "a\u{20ac}b");
    assert_eq!(st, ConvStatus::Replaced);
    assert_eq!(out.first(), Some(&b'a'));
    assert_eq!(out.last(), Some(&b'b'));
    assert_eq!(encode("KOI8-R", "\u{4e2d}").0, ConvStatus::Replaced);
    assert_eq!(encode("CP437", "\u{1f600}").0, ConvStatus::Replaced);
}

#[test]
fn utf8_input_is_normalized_to_nfc_on_read() {
    // "e" + COMBINING ACUTE ACCENT -> U+00E9
    assert_eq!(
        decode("UTF-8", "e\u{301}".as_bytes()),
        (ConvStatus::Complete, "\u{e9}".to_string())
    );
    // Hangul jamo compose to a syllable
    assert_eq!(decode("UTF-8", "\u{1100}\u{1161}".as_bytes()).1, "\u{ac00}");
    // already composed text is unchanged
    assert_eq!(decode("UTF-8", "\u{e9}".as_bytes()).1, "\u{e9}");
}

#[test]
fn nfd_option_decomposes() {
    let mut c = Converter::new("UTF-8", "UTF-8", SCONV_FROM_CHARSET).unwrap();
    c.set_opt(SCONV_SET_OPT_NORMALIZATION_D);
    let mut out = Vec::new();
    assert_eq!(
        c.convert("\u{e9}".as_bytes(), &mut out),
        Ok(ConvStatus::Complete)
    );
    assert_eq!(out, "e\u{301}".as_bytes());
}

#[test]
fn conversion_stops_at_nul_and_appends() {
    let mut c = Converter::new("ISO-8859-1", "UTF-8", SCONV_FROM_CHARSET).unwrap();
    let mut out = b"prefix:".to_vec();
    assert_eq!(c.convert(b"ab\0cd", &mut out), Ok(ConvStatus::Complete));
    assert_eq!(out, b"prefix:ab");
    // empty input leaves the buffer alone
    assert_eq!(c.convert(b"", &mut out), Ok(ConvStatus::Complete));
    assert_eq!(out, b"prefix:ab");
    // UTF-16 input stops at the first zero code unit, not the first zero byte
    let mut u = Converter::new("UTF-16LE", "UTF-8", SCONV_FROM_CHARSET).unwrap();
    let mut out = Vec::new();
    u.convert(&[0x41, 0x00, 0x00, 0x00, 0x42, 0x00], &mut out)
        .unwrap();
    assert_eq!(out, b"A");
}

#[test]
fn names_resolve_and_unknown_charsets_fail() {
    assert_eq!(canonical_name("latin1"), Some("ISO-8859-1"));
    assert_eq!(canonical_name("utf8"), Some("UTF-8"));
    assert_eq!(canonical_name("windows-1252"), Some("CP1252"));
    assert_eq!(canonical_name("Shift_JIS"), Some("SJIS"));
    assert_eq!(canonical_name("no-such-charset"), None);
    assert!(Converter::new("no-such-charset", "UTF-8", SCONV_FROM_CHARSET).is_none());

    let c = Converter::new("KOI8-R", "UTF-8", SCONV_FROM_CHARSET).unwrap();
    assert_eq!(c.charset_name(), "KOI8-R");
    let c = Converter::new("utf8", "UTF-16le", SCONV_TO_CHARSET).unwrap();
    assert_eq!((c.from_charset(), c.to_charset()), ("UTF-8", "UTF-16LE"));
    assert_eq!(c.charset_name(), "UTF-16LE");
}

#[test]
fn best_effort_keeps_ascii_for_unknown_charsets() {
    let mut c = Converter::new(
        "no-such-charset",
        "UTF-8",
        SCONV_FROM_CHARSET | SCONV_BEST_EFFORT,
    )
    .expect("best effort always yields a converter");
    let mut out = Vec::new();
    assert_eq!(c.convert(b"plain.txt", &mut out), Ok(ConvStatus::Complete));
    assert_eq!(out, b"plain.txt");
    let mut out = Vec::new();
    assert_eq!(c.convert(b"x\xe9y", &mut out), Ok(ConvStatus::Replaced));
    assert_eq!(out.first(), Some(&b'x'));
    assert_eq!(out.last(), Some(&b'y'));
}
