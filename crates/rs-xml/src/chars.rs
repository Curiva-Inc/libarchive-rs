//! Character classes: UTF-8 decoding with XML `Char` validity, white space and name characters.

use crate::tables;
use crate::Mode;

/// One decoded input character.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Ch {
    /// A valid XML `Char`: code point and encoded length.
    C(u32, usize),
    /// End of the available input.
    Eof,
    /// A multi-byte sequence cut off by the end of the available input.
    Partial,
    /// Not well-formed UTF-8, or not an XML `Char` (control characters, U+FFFE, U+FFFF, ...).
    Bad,
}

#[inline]
pub(crate) fn is_xml_char(c: u32) -> bool {
    c == 0x9
        || c == 0xA
        || c == 0xD
        || (0x20..=0xD7FF).contains(&c)
        || (0xE000..=0xFFFD).contains(&c)
        || (0x10000..=0x10FFFF).contains(&c)
}

/// Decode the character at `p` in `d` (strict UTF-8: no overlong forms, no surrogates, nothing above U+10FFFF).
#[inline]
pub(crate) fn decode(d: &[u8], p: usize) -> Ch {
    let Some(&b0) = d.get(p) else {
        return Ch::Eof;
    };
    if b0 < 0x80 {
        return if b0 >= 0x20 || b0 == 9 || b0 == 10 || b0 == 13 { Ch::C(b0 as u32, 1) } else { Ch::Bad };
    }
    let (n, min, init) = match b0 {
        0xC2..=0xDF => (2, 0x80, (b0 & 0x1F) as u32),
        0xE0..=0xEF => (3, 0x800, (b0 & 0x0F) as u32),
        0xF0..=0xF4 => (4, 0x10000, (b0 & 0x07) as u32),
        _ => return Ch::Bad,
    };
    if d.len() - p < n {
        // Cut off: expat reports a partial character without looking at the bytes that are there.
        return Ch::Partial;
    }
    let mut c = init;
    for k in 1..n {
        let b = d[p + k];
        if b & 0xC0 != 0x80 {
            return Ch::Bad;
        }
        c = (c << 6) | (b & 0x3F) as u32;
    }
    if c < min || !is_xml_char(c) {
        return Ch::Bad;
    }
    Ch::C(c, n)
}

#[inline]
pub(crate) fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn in_ranges(t: &[(u32, u32)], c: u32) -> bool {
    t.binary_search_by(|&(lo, hi)| {
        if c < lo {
            std::cmp::Ordering::Greater
        } else if c > hi {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    })
    .is_ok()
}

/// `Name` start character (`:` included).
pub(crate) fn is_name_start(mode: Mode, c: u32) -> bool {
    if c < 0x80 {
        return matches!(c as u8, b'A'..=b'Z' | b'a'..=b'z' | b'_' | b':');
    }
    match mode {
        Mode::Expat => in_ranges(tables::EXPAT_NAME_START, c),
        Mode::Libxml2 => in_ranges(tables::XML2_NAME_START, c),
    }
}

/// `Name` character (`:` included).
pub(crate) fn is_name_char(mode: Mode, c: u32) -> bool {
    if c < 0x80 {
        return matches!(c as u8, b'A'..=b'Z' | b'a'..=b'z' | b'_' | b':' | b'0'..=b'9' | b'.' | b'-');
    }
    match mode {
        Mode::Expat => in_ranges(tables::EXPAT_NAME_CHAR, c),
        Mode::Libxml2 => in_ranges(tables::XML2_NAME_CHAR, c),
    }
}

pub(crate) fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}
