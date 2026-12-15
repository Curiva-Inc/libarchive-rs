//! libarchive's own Unicode helpers (`archive_string.c`): the UTF-8 / CESU-8 /
//! UTF-16 parsers and writers that do not go through iconv.
//!
//! Every parser returns `(n, uc)`: `n > 0` bytes used, `n < 0` when `uc` is a
//! U+FFFD replacement for `-n` bytes, `n == 0` at the end of the string.

pub(crate) const UNICODE_MAX: u32 = 0x10FFFF;
pub(crate) const UNICODE_R_CHAR: u32 = 0xFFFD;

#[inline]
pub(crate) fn is_high_surrogate(uc: u32) -> bool {
    (0xD800..=0xDBFF).contains(&uc)
}
#[inline]
pub(crate) fn is_low_surrogate(uc: u32) -> bool {
    (0xDC00..=0xDFFF).contains(&uc)
}
#[inline]
pub(crate) fn is_surrogate(uc: u32) -> bool {
    (0xD800..=0xDFFF).contains(&uc)
}

#[inline]
fn combine_surrogate_pair(uc: u32, uc2: u32) -> u32 {
    // C: combine_surrogate_pair (unsigned wrap-around arithmetic).
    uc.wrapping_sub(0xD800)
        .wrapping_mul(0x400)
        .wrapping_add(uc2.wrapping_sub(0xDC00))
        .wrapping_add(0x10000)
}

fn utf8_count(ch: u8) -> usize {
    match ch {
        0x00..=0x7F => 1,
        0x80..=0xC1 => 0,
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 0,
    }
}

/// C: `_utf8_to_unicode`.
pub(crate) fn utf8_to_unicode_raw(s: &[u8]) -> (i32, u32) {
    let n = s.len();
    if n == 0 {
        return (0, 0);
    }
    let ch = s[0] as u32;
    if ch == 0 {
        return (0, 0);
    }
    let mut cnt = utf8_count(s[0]);
    let invalid = |cnt: usize| (-(cnt as i32), UNICODE_R_CHAR);
    if n < cnt {
        cnt = n;
        for (i, &b) in s.iter().enumerate().take(cnt).skip(1) {
            if b & 0xc0 != 0x80 {
                cnt = i;
                break;
            }
        }
        return invalid(cnt);
    }
    let cont = |i: usize| s[i] & 0xc0 == 0x80;
    let wc;
    match cnt {
        1 => return (1, ch & 0x7f),
        2 => {
            if !cont(1) {
                return invalid(1);
            }
            return (2, ((ch & 0x1f) << 6) | (s[1] as u32 & 0x3f));
        }
        3 => {
            if !cont(1) {
                return invalid(1);
            }
            if !cont(2) {
                return invalid(2);
            }
            wc = ((ch & 0x0f) << 12) | ((s[1] as u32 & 0x3f) << 6) | (s[2] as u32 & 0x3f);
            if wc < 0x800 {
                return invalid(cnt);
            }
        }
        4 => {
            if !cont(1) {
                return invalid(1);
            }
            if !cont(2) {
                return invalid(2);
            }
            if !cont(3) {
                return invalid(3);
            }
            wc = ((ch & 0x07) << 18)
                | ((s[1] as u32 & 0x3f) << 12)
                | ((s[2] as u32 & 0x3f) << 6)
                | (s[3] as u32 & 0x3f);
            if wc < 0x10000 {
                return invalid(cnt);
            }
        }
        _ => {
            cnt = match ch {
                0xc0 | 0xc1 => 2,
                0xf5..=0xf7 => 4,
                0xf8..=0xfb => 5,
                0xfc | 0xfd => 6,
                _ => 1,
            };
            if n < cnt {
                cnt = n;
            }
            for (i, &b) in s.iter().enumerate().take(cnt).skip(1) {
                if b & 0xc0 != 0x80 {
                    cnt = i;
                    break;
                }
            }
            return invalid(cnt);
        }
    }
    if wc > UNICODE_MAX {
        return invalid(cnt);
    }
    (cnt as i32, wc)
}

/// C: `utf8_to_unicode` (rejects surrogate code points with -3).
pub(crate) fn utf8_to_unicode(s: &[u8]) -> (i32, u32) {
    let (cnt, uc) = utf8_to_unicode_raw(s);
    if cnt == 3 && is_surrogate(uc) {
        return (-3, uc);
    }
    (cnt, uc)
}

/// C: `cesu8_to_unicode`.
pub(crate) fn cesu8_to_unicode(s: &[u8]) -> (i32, u32) {
    let n = s.len();
    let (mut cnt, wc) = utf8_to_unicode_raw(s);
    if cnt == 3 && is_high_surrogate(wc) {
        if n.wrapping_sub(3) < 3 {
            // Invalid byte sequence.
            return (if cnt > 0 { -cnt } else { cnt }, UNICODE_R_CHAR);
        }
        let (cnt2, wc2) = utf8_to_unicode_raw(&s[3..]);
        cnt = cnt2;
        if cnt != 3 || !is_low_surrogate(wc2) {
            // C leaves `cnt` as the second parse's result here.
            return (if cnt > 0 { -cnt } else { cnt }, UNICODE_R_CHAR);
        }
        return (6, combine_surrogate_pair(wc, wc2));
    } else if cnt == 3 && is_low_surrogate(wc) {
        return (-cnt, UNICODE_R_CHAR);
    }
    (cnt, wc)
}

/// C: `unicode_to_utf8` (the destination is a growable vector, so the
/// "no room" return of the C version cannot happen).
pub(crate) fn unicode_to_utf8(out: &mut Vec<u8>, mut uc: u32) {
    if uc > UNICODE_MAX {
        uc = UNICODE_R_CHAR;
    }
    if uc <= 0x7f {
        out.push(uc as u8);
    } else if uc <= 0x7ff {
        out.push(0xc0 | ((uc >> 6) & 0x1f) as u8);
        out.push(0x80 | (uc & 0x3f) as u8);
    } else if uc <= 0xffff {
        out.push(0xe0 | ((uc >> 12) & 0x0f) as u8);
        out.push(0x80 | ((uc >> 6) & 0x3f) as u8);
        out.push(0x80 | (uc & 0x3f) as u8);
    } else {
        out.push(0xf0 | ((uc >> 18) & 0x07) as u8);
        out.push(0x80 | ((uc >> 12) & 0x3f) as u8);
        out.push(0x80 | ((uc >> 6) & 0x3f) as u8);
        out.push(0x80 | (uc & 0x3f) as u8);
    }
}

#[inline]
fn rd16(s: &[u8], be: bool) -> u32 {
    if be {
        u16::from_be_bytes([s[0], s[1]]) as u32
    } else {
        u16::from_le_bytes([s[0], s[1]]) as u32
    }
}

/// C: `utf16_to_unicode` (`be` selects the byte order).
pub(crate) fn utf16_to_unicode(s: &[u8], be: bool) -> (i32, u32) {
    let n = s.len();
    if n == 0 {
        return (0, 0);
    }
    if n == 1 {
        return (-1, UNICODE_R_CHAR);
    }
    let mut uc = rd16(s, be);
    let mut used = 2usize;
    if is_high_surrogate(uc) {
        let uc2 = if n >= 4 { rd16(&s[2..], be) } else { 0 };
        if is_low_surrogate(uc2) {
            uc = combine_surrogate_pair(uc, uc2);
            used += 2;
        } else {
            return (-2, UNICODE_R_CHAR);
        }
    }
    if is_surrogate(uc) || uc > UNICODE_MAX {
        return (-(used as i32), UNICODE_R_CHAR);
    }
    (used as i32, uc)
}

pub(crate) fn utf16be_to_unicode(s: &[u8]) -> (i32, u32) {
    utf16_to_unicode(s, true)
}
pub(crate) fn utf16le_to_unicode(s: &[u8]) -> (i32, u32) {
    utf16_to_unicode(s, false)
}

/// C: `unicode_to_utf16be` / `unicode_to_utf16le`.
pub(crate) fn unicode_to_utf16(out: &mut Vec<u8>, mut uc: u32, be: bool) {
    let mut put = |u: u32| {
        let b = (u as u16).to_be_bytes();
        if be {
            out.extend_from_slice(&b);
        } else {
            out.extend_from_slice(&[b[1], b[0]]);
        }
    };
    if uc > 0xffff {
        uc -= 0x10000;
        put(((uc >> 10) & 0x3ff) + 0xD800);
        put((uc & 0x3ff) + 0xDC00);
    } else {
        put(uc);
    }
}
pub(crate) fn unicode_to_utf16be(out: &mut Vec<u8>, uc: u32) {
    unicode_to_utf16(out, uc, true)
}
pub(crate) fn unicode_to_utf16le(out: &mut Vec<u8>, uc: u32) {
    unicode_to_utf16(out, uc, false)
}
