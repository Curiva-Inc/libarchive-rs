//! String conversion objects: the `archive_string_conv` half of `libarchive/archive_string.c`
//! (charset conversion between the current locale and a named charset, UTF-8 / UTF-16
//! handling, Unicode NFC/NFD normalization, "best effort" fallbacks).
//!
//! C: libarchive/archive_string.c (`archive_string_conversion_*`, `archive_strncat_l`, the
//! `*_strncat_*` converters, `archive_string_normalize_C/D`), libarchive/archive_string_composition.h.
//!
//! iconv is replaced by the [`Codec`] abstraction.  Built in: UTF-8, US-ASCII, ISO-8859-1,
//! UTF-16LE/BE; every other charset is resolved through [`lookup_codec`] (wired to `rs-charset`).
//!
//! DEVIATION: windows code-page paths (`SCONV_WIN_CP`) are not ported; `best_effort_strncat_in_locale`
//! never reads past the supplied slice (the C reads up to the next NUL).

#[path = "sconv/composition.rs"]
mod composition;

use crate::string::{locale, locale_charset, mbrtowc, wcrtomb, ArchiveString, Locale, Mbr};
use composition::*;
use std::sync::Arc;

pub const SCONV_TO_CHARSET: u32 = 1;
pub const SCONV_FROM_CHARSET: u32 = 1 << 1;
pub const SCONV_BEST_EFFORT: u32 = 1 << 2;
pub const SCONV_WIN_CP: u32 = 1 << 3;
pub const SCONV_UTF8_LIBARCHIVE_2: u32 = 1 << 4;
pub const SCONV_NORMALIZATION_C: u32 = 1 << 6;
pub const SCONV_NORMALIZATION_D: u32 = 1 << 7;
pub const SCONV_TO_UTF8: u32 = 1 << 8;
pub const SCONV_FROM_UTF8: u32 = 1 << 9;
pub const SCONV_TO_UTF16BE: u32 = 1 << 10;
pub const SCONV_FROM_UTF16BE: u32 = 1 << 11;
pub const SCONV_TO_UTF16LE: u32 = 1 << 12;
pub const SCONV_FROM_UTF16LE: u32 = 1 << 13;
pub const SCONV_TO_UTF16: u32 = SCONV_TO_UTF16BE | SCONV_TO_UTF16LE;
pub const SCONV_FROM_UTF16: u32 = SCONV_FROM_UTF16BE | SCONV_FROM_UTF16LE;

pub const SCONV_SET_OPT_UTF8_LIBARCHIVE2X: i32 = 1;
pub const SCONV_SET_OPT_NORMALIZATION_C: i32 = 2;
pub const SCONV_SET_OPT_NORMALIZATION_D: i32 = 4;

const UNICODE_MAX: u32 = 0x10FFFF;
const UNICODE_R_CHAR: u32 = 0xFFFD;
const UTF8_REPLACEMENT_CHAR: [u8; 3] = [0xef, 0xbf, 0xbd];

/// `ARCHIVE_ERRNO_MISC`.
pub const ARCHIVE_ERRNO_MISC: i32 = -1;

/// Failure to create a conversion object; callers do `archive_set_error(a, errno, message)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SconvError {
    pub errno: i32,
    pub message: String,
}

// ---------------------------------------------------------------------------------------------
// Codec layer (replacement for iconv)
// ---------------------------------------------------------------------------------------------

/// Result of decoding one character.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Decoded {
    /// A character (Unicode scalar value / code point) and the number of input bytes used.
    Char(u32, usize),
    /// Invalid sequence (`EILSEQ`).
    Invalid,
    /// Incomplete sequence at the end of the input (`EINVAL`).
    Incomplete,
}

/// A single-character charset codec.  `iconv(from -> to)` is `from.decode` followed by
/// `to.encode`.
pub trait Codec: Send + Sync {
    /// Decode the first character of the non-empty `input`.
    fn decode(&self, input: &[u8]) -> Decoded;
    /// Append the encoding of `cp`; `false` when `cp` cannot be represented (`EILSEQ`).
    fn encode(&self, cp: u32, out: &mut Vec<u8>) -> bool;
}

struct AsciiCodec;
struct Latin1Codec;
struct Utf8Codec;
struct Utf16Codec {
    be: bool,
}

impl Codec for AsciiCodec {
    fn decode(&self, input: &[u8]) -> Decoded {
        if input[0] < 0x80 {
            Decoded::Char(input[0] as u32, 1)
        } else {
            Decoded::Invalid
        }
    }
    fn encode(&self, cp: u32, out: &mut Vec<u8>) -> bool {
        if cp < 0x80 {
            out.push(cp as u8);
            true
        } else {
            false
        }
    }
}

impl Codec for Latin1Codec {
    fn decode(&self, input: &[u8]) -> Decoded {
        Decoded::Char(input[0] as u32, 1)
    }
    fn encode(&self, cp: u32, out: &mut Vec<u8>) -> bool {
        if cp < 0x100 {
            out.push(cp as u8);
            true
        } else {
            false
        }
    }
}

impl Codec for Utf8Codec {
    fn decode(&self, input: &[u8]) -> Decoded {
        // Same character classes as glibc's UTF-8 decoder.
        let saved = crate::string::locale();
        let _ = saved;
        match utf8_decode_glibc(input) {
            Mbr::Ok(wc, n) => Decoded::Char(wc, n.max(1)),
            Mbr::Invalid => Decoded::Invalid,
            Mbr::Incomplete => Decoded::Incomplete,
        }
    }
    fn encode(&self, cp: u32, out: &mut Vec<u8>) -> bool {
        if cp > 0x7FFF_FFFF || (0xD800..=0xDFFF).contains(&cp) {
            return false;
        }
        let mut b = [0u8; 8];
        let n = utf8_encode_any(cp, &mut b);
        out.extend_from_slice(&b[..n]);
        true
    }
}

impl Codec for Utf16Codec {
    fn decode(&self, input: &[u8]) -> Decoded {
        if input.len() < 2 {
            return Decoded::Incomplete;
        }
        let rd = |i: usize| -> u32 {
            if self.be {
                u16::from_be_bytes([input[i], input[i + 1]]) as u32
            } else {
                u16::from_le_bytes([input[i], input[i + 1]]) as u32
            }
        };
        let u = rd(0);
        if (0xD800..=0xDBFF).contains(&u) {
            if input.len() < 4 {
                return Decoded::Incomplete;
            }
            let u2 = rd(2);
            if (0xDC00..=0xDFFF).contains(&u2) {
                return Decoded::Char(combine_surrogate_pair(u, u2), 4);
            }
            return Decoded::Invalid;
        }
        if (0xDC00..=0xDFFF).contains(&u) {
            return Decoded::Invalid;
        }
        Decoded::Char(u, 2)
    }
    fn encode(&self, cp: u32, out: &mut Vec<u8>) -> bool {
        if cp > UNICODE_MAX || (0xD800..=0xDFFF).contains(&cp) {
            return false;
        }
        if self.be {
            unicode_to_utf16be(out, cp);
        } else {
            unicode_to_utf16le(out, cp);
        }
        true
    }
}

/// glibc-compatible UTF-8 decoding of the first character (6-byte forms, no overlongs, no
/// surrogates); independent of the locale model.
fn utf8_decode_glibc(s: &[u8]) -> Mbr {
    let b0 = s[0];
    if b0 < 0x80 {
        return Mbr::Ok(b0 as u32, 1);
    }
    let (cnt, mut wc) = match b0 {
        0xC2..=0xDF => (2usize, (b0 & 0x1F) as u32),
        0xE0..=0xEF => (3, (b0 & 0x0F) as u32),
        0xF0..=0xF7 => (4, (b0 & 0x07) as u32),
        0xF8..=0xFB => (5, (b0 & 0x03) as u32),
        0xFC..=0xFD => (6, (b0 & 0x01) as u32),
        _ => return Mbr::Invalid,
    };
    for i in 1..cnt {
        if i >= s.len() {
            return Mbr::Incomplete;
        }
        if s[i] & 0xC0 != 0x80 {
            return Mbr::Invalid;
        }
        wc = (wc << 6) | (s[i] & 0x3F) as u32;
    }
    let min = match cnt {
        2 => 0x80,
        3 => 0x800,
        4 => 0x1_0000,
        5 => 0x20_0000,
        _ => 0x400_0000,
    };
    if wc < min || (0xD800..=0xDFFF).contains(&wc) {
        return Mbr::Invalid;
    }
    Mbr::Ok(wc, cnt)
}

fn utf8_encode_any(wc: u32, out: &mut [u8; 8]) -> usize {
    if wc < 0x80 {
        out[0] = wc as u8;
        return 1;
    }
    let (n, lead): (usize, u8) = if wc < 0x800 {
        (2, 0xC0)
    } else if wc < 0x1_0000 {
        (3, 0xE0)
    } else if wc < 0x20_0000 {
        (4, 0xF0)
    } else if wc < 0x400_0000 {
        (5, 0xF8)
    } else {
        (6, 0xFC)
    };
    for i in 0..n {
        let shift = 6 * (n - 1 - i);
        out[i] = if i == 0 {
            lead | (wc >> shift) as u8
        } else {
            0x80 | ((wc >> shift) & 0x3F) as u8
        };
    }
    n
}

/// Uppercased charset name without any `//SUFFIX`.
fn norm_name(name: &str) -> String {
    let base = name.split("//").next().unwrap_or("");
    base.to_ascii_uppercase()
}

/// Resolve a charset name to a codec (iconv_open replacement).
///
/// TODO(charset): `rs-charset` is consulted here for every charset that is not built in.
pub fn lookup_codec(name: &str) -> Option<Arc<dyn Codec>> {
    let n = norm_name(name);
    let c: Arc<dyn Codec> = match n.as_str() {
        "UTF-8" | "UTF8" => Arc::new(Utf8Codec),
        "UTF-16LE" | "UTF16LE" => Arc::new(Utf16Codec { be: false }),
        "UTF-16BE" | "UTF16BE" => Arc::new(Utf16Codec { be: true }),
        "US-ASCII" | "ASCII" | "ANSI_X3.4-1968" | "ANSI_X3.4-1986" | "US" | "ISO646-US"
        | "ISO_646.IRV:1991" | "CP367" | "IBM367" | "ISO-IR-6" | "646" => Arc::new(AsciiCodec),
        "ISO-8859-1" | "ISO8859-1" | "ISO_8859-1" | "LATIN1" | "L1" | "IBM819" | "CP819"
        | "ISO-IR-100" | "ISO_8859-1:1987" | "8859_1" => Arc::new(Latin1Codec),
        _ => return charset_codec(&n),
    };
    Some(c)
}

/// Hook for the full charset set (`rs-charset`); `None` until wired.
fn charset_codec(_upper_name: &str) -> Option<Arc<dyn Codec>> {
    None
}

// ---------------------------------------------------------------------------------------------
// StringConv
// ---------------------------------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
enum Conv {
    FromUtf8Libarchive2,
    AppendUnicode,
    NormalizeC,
    NormalizeD,
    Utf8ToUtf8,
    Iconv,
    BestEffortFromUtf16Be,
    BestEffortFromUtf16Le,
    BestEffortToUtf16Be,
    BestEffortToUtf16Le,
    BestEffortInLocale,
}

/// A string conversion object (`struct archive_string_conv`).
#[derive(Clone)]
pub struct StringConv {
    from_charset: String,
    to_charset: String,
    from_cp: u32,
    to_cp: u32,
    /// Set if from_charset and to_charset are the same.
    same: bool,
    flag: u32,
    from_codec: Option<Arc<dyn Codec>>,
    to_codec: Option<Arc<dyn Codec>>,
    converter: Vec<Conv>,
}

impl std::fmt::Debug for StringConv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StringConv")
            .field("from_charset", &self.from_charset)
            .field("to_charset", &self.to_charset)
            .field("flag", &self.flag)
            .field("converters", &self.converter)
            .finish()
    }
}

/// Canonicalized charset name (only UTF-8, UTF-16BE/LE and CP932 are recognised).
fn canonical_charset_name(charset: &str) -> String {
    if charset.is_empty() || charset.len() > 15 {
        return charset.to_string();
    }
    let cs = charset.to_ascii_uppercase();
    match cs.as_str() {
        "UTF-8" | "UTF8" => "UTF-8".to_string(),
        "UTF-16BE" | "UTF16BE" => "UTF-16BE".to_string(),
        "UTF-16LE" | "UTF16LE" => "UTF-16LE".to_string(),
        "CP932" => "CP932".to_string(),
        _ => charset.to_string(),
    }
}

impl StringConv {
    /// C: `create_sconv_object`.
    fn create(fc: &str, tc: &str, mut flag: u32) -> StringConv {
        let (from_cp, to_cp) = (u32::MAX, u32::MAX); // POSIX: code pages unknown
        let same = fc == tc || (from_cp != u32::MAX && from_cp == to_cp);
        if tc == "UTF-8" {
            flag |= SCONV_TO_UTF8;
        } else if tc == "UTF-16BE" {
            flag |= SCONV_TO_UTF16BE;
        } else if tc == "UTF-16LE" {
            flag |= SCONV_TO_UTF16LE;
        }
        if fc == "UTF-8" {
            flag |= SCONV_FROM_UTF8;
        } else if fc == "UTF-16BE" {
            flag |= SCONV_FROM_UTF16BE;
        } else if fc == "UTF-16LE" {
            flag |= SCONV_FROM_UTF16LE;
        }
        // Reading: Unicode strings are normalized to NFC.
        if (flag & SCONV_FROM_CHARSET) != 0 && (flag & (SCONV_FROM_UTF16 | SCONV_FROM_UTF8)) != 0 {
            flag |= SCONV_NORMALIZATION_C;
        }
        // Create the "iconv" objects.
        let (mut from_codec, mut to_codec) = (None, None);
        let use_iconv = !((flag & (SCONV_TO_UTF8 | SCONV_TO_UTF16)) != 0
            && (flag & (SCONV_FROM_UTF8 | SCONV_FROM_UTF16)) != 0)
            && (flag & SCONV_WIN_CP) == 0;
        if use_iconv {
            from_codec = lookup_codec(fc);
            to_codec = lookup_codec(tc);
            if (from_codec.is_none() || to_codec.is_none()) && (flag & SCONV_BEST_EFFORT) != 0 {
                // all iconv implementations do not support "CP932", use "SJIS" instead.
                if tc == "CP932" {
                    to_codec = lookup_codec("SJIS");
                } else if fc == "CP932" {
                    from_codec = lookup_codec("SJIS");
                }
            }
            if from_codec.is_none() || to_codec.is_none() {
                from_codec = None;
                to_codec = None;
            }
        }
        let mut sc = StringConv {
            from_charset: fc.to_string(),
            to_charset: tc.to_string(),
            from_cp,
            to_cp,
            same,
            flag,
            from_codec,
            to_codec,
            converter: Vec::new(),
        };
        sc.setup_converter();
        sc
    }

    fn has_iconv(&self) -> bool {
        self.from_codec.is_some() && self.to_codec.is_some()
    }

    fn add_converter(&mut self, c: Conv) {
        assert!(self.converter.len() < 2, "Programming error");
        self.converter.push(c);
    }

    /// C: `setup_converter`.
    fn setup_converter(&mut self) {
        let flag = self.flag;
        self.converter.clear();
        // Perform special sequence for the incorrect UTF-8 filenames made by libarchive2.x.
        if flag & SCONV_UTF8_LIBARCHIVE_2 != 0 {
            self.add_converter(Conv::FromUtf8Libarchive2);
            return;
        }
        // Convert a string to UTF-16BE/LE.
        if flag & SCONV_TO_UTF16 != 0 {
            if flag & SCONV_FROM_UTF8 != 0 {
                self.add_converter(Conv::AppendUnicode);
                return;
            }
            if self.has_iconv() {
                self.add_converter(Conv::Iconv);
                return;
            }
            if flag & SCONV_BEST_EFFORT != 0 {
                if flag & SCONV_TO_UTF16BE != 0 {
                    self.add_converter(Conv::BestEffortToUtf16Be);
                } else {
                    self.add_converter(Conv::BestEffortToUtf16Le);
                }
            } else {
                self.converter.clear();
            }
            return;
        }
        // Convert a string from UTF-16BE/LE.
        if flag & SCONV_FROM_UTF16 != 0 {
            // At least we should normalize a UTF-16BE string.
            if flag & SCONV_NORMALIZATION_D != 0 {
                self.add_converter(Conv::NormalizeD);
            } else if flag & SCONV_NORMALIZATION_C != 0 {
                self.add_converter(Conv::NormalizeC);
            }
            if flag & SCONV_TO_UTF8 != 0 {
                if flag & (SCONV_NORMALIZATION_D | SCONV_NORMALIZATION_C) == 0 {
                    self.add_converter(Conv::AppendUnicode);
                }
                return;
            }
            if self.has_iconv() {
                self.add_converter(Conv::Iconv);
                return;
            }
            if flag & (SCONV_BEST_EFFORT | SCONV_FROM_UTF16BE)
                == (SCONV_BEST_EFFORT | SCONV_FROM_UTF16BE)
            {
                self.add_converter(Conv::BestEffortFromUtf16Be);
            } else if flag & (SCONV_BEST_EFFORT | SCONV_FROM_UTF16LE)
                == (SCONV_BEST_EFFORT | SCONV_FROM_UTF16LE)
            {
                self.add_converter(Conv::BestEffortFromUtf16Le);
            } else {
                self.converter.clear();
            }
            return;
        }
        if flag & SCONV_FROM_UTF8 != 0 {
            // At least we should normalize a UTF-8 string.
            if flag & SCONV_NORMALIZATION_D != 0 {
                self.add_converter(Conv::NormalizeD);
            } else if flag & SCONV_NORMALIZATION_C != 0 {
                self.add_converter(Conv::NormalizeC);
            }
            // Copy UTF-8 string with a check of CESU-8.
            if flag & SCONV_TO_UTF8 != 0 {
                if flag & (SCONV_NORMALIZATION_D | SCONV_NORMALIZATION_C) == 0 {
                    self.add_converter(Conv::Utf8ToUtf8);
                }
                return;
            }
        }
        if self.has_iconv() {
            self.add_converter(Conv::Iconv);
            // iconv generally does not support UTF-8-MAC and so we have to convert the output
            // of iconv from NFC to NFD if need.
            if flag & SCONV_FROM_CHARSET != 0
                && flag & SCONV_TO_UTF8 != 0
                && flag & SCONV_NORMALIZATION_D != 0
            {
                self.add_converter(Conv::NormalizeD);
            }
            return;
        }
        // Try conversion in the best effort or no conversion.
        if flag & SCONV_BEST_EFFORT != 0 || self.same {
            self.add_converter(Conv::BestEffortInLocale);
        } else {
            self.converter.clear();
        }
    }

    /// C: `get_sconv_object` minus the per-archive cache.
    fn get(fc: &str, tc: &str, flag: u32) -> Result<StringConv, SconvError> {
        let sc = StringConv::create(&canonical_charset_name(fc), &canonical_charset_name(tc), flag);
        // If there is no converter for current string conversion object, we cannot handle this
        // conversion.
        if sc.converter.is_empty() {
            let name = if flag & SCONV_TO_CHARSET != 0 { tc } else { fc };
            return Err(SconvError {
                errno: ARCHIVE_ERRNO_MISC,
                message: format!("iconv_open failed : Cannot handle ``{}''", name),
            });
        }
        Ok(sc)
    }

    /// `archive_string_conversion_to_charset`: current locale -> `charset`.
    pub fn to_charset(charset: &str, best_effort: bool) -> Result<StringConv, SconvError> {
        let mut flag = SCONV_TO_CHARSET;
        if best_effort {
            flag |= SCONV_BEST_EFFORT;
        }
        StringConv::get(locale_charset(), charset, flag)
    }

    /// `archive_string_conversion_from_charset`: `charset` -> current locale.
    pub fn from_charset(charset: &str, best_effort: bool) -> Result<StringConv, SconvError> {
        let mut flag = SCONV_FROM_CHARSET;
        if best_effort {
            flag |= SCONV_BEST_EFFORT;
        }
        StringConv::get(charset, locale_charset(), flag)
    }

    /// `archive_string_conversion_charset_name`.
    pub fn charset_name(&self) -> &str {
        if self.flag & SCONV_TO_CHARSET != 0 {
            &self.to_charset
        } else {
            &self.from_charset
        }
    }

    /// The `SCONV_*` flag word (for tests and diagnostics).
    pub fn flag(&self) -> u32 {
        self.flag
    }

    /// `archive_string_conversion_set_opt`.
    pub fn set_opt(&mut self, opt: i32) {
        match opt {
            SCONV_SET_OPT_UTF8_LIBARCHIVE2X => {
                // DEVIATION: the C skips this when `__STDC_ISO_10646__` is defined (glibc defines
                // it), i.e. it is a no-op on Linux.  Keep that behaviour.
            }
            SCONV_SET_OPT_NORMALIZATION_C => {
                if self.flag & SCONV_NORMALIZATION_C == 0 {
                    self.flag |= SCONV_NORMALIZATION_C;
                    self.flag &= !SCONV_NORMALIZATION_D;
                    self.setup_converter();
                }
            }
            SCONV_SET_OPT_NORMALIZATION_D => {
                // If iconv will take the string, do not change the setting of the normalization.
                if self.flag & SCONV_WIN_CP == 0
                    && self.flag & (SCONV_FROM_UTF16 | SCONV_FROM_UTF8) != 0
                    && self.flag & (SCONV_TO_UTF16 | SCONV_TO_UTF8) == 0
                {
                    return;
                }
                if self.flag & SCONV_NORMALIZATION_D == 0 {
                    self.flag |= SCONV_NORMALIZATION_D;
                    self.flag &= !SCONV_NORMALIZATION_C;
                    self.setup_converter();
                }
            }
            _ => {}
        }
    }

    /// Convenience: convert `src` (stopping at NUL like `archive_strncpy_l`) and return the
    /// result with the C status (0 / -1).
    pub fn convert(&self, src: &[u8]) -> (i32, Vec<u8>) {
        let mut out = ArchiveString::new();
        let r = archive_strncat_l(&mut out, src, src.len(), Some(self));
        (r, out.as_bytes().to_vec())
    }
}

/// Per-archive list of conversion objects (`a->sconv`), so that repeated requests for the same
/// charset reuse the object.  The framework embeds one in the archive object.
#[derive(Default, Debug)]
pub struct SconvCache {
    list: Vec<Arc<StringConv>>,
}

impl SconvCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn get(&mut self, fc: &str, tc: &str, flag: u32) -> Result<Arc<StringConv>, SconvError> {
        for sc in &self.list {
            if sc.from_charset == fc && sc.to_charset == tc {
                return Ok(sc.clone());
            }
        }
        let sc = Arc::new(StringConv::get(fc, tc, flag)?);
        self.list.push(sc.clone());
        Ok(sc)
    }

    /// `archive_string_conversion_to_charset(a, ...)`.
    pub fn to_charset(&mut self, charset: &str, best_effort: bool) -> Result<Arc<StringConv>, SconvError> {
        let mut flag = SCONV_TO_CHARSET;
        if best_effort {
            flag |= SCONV_BEST_EFFORT;
        }
        self.get(locale_charset(), charset, flag)
    }

    /// `archive_string_conversion_from_charset(a, ...)`.
    pub fn from_charset(&mut self, charset: &str, best_effort: bool) -> Result<Arc<StringConv>, SconvError> {
        let mut flag = SCONV_FROM_CHARSET;
        if best_effort {
            flag |= SCONV_BEST_EFFORT;
        }
        self.get(charset, locale_charset(), flag)
    }

    /// `archive_string_default_conversion_for_read/write`: always `None` outside Windows.
    pub fn default_conversion(&mut self) -> Option<Arc<StringConv>> {
        None
    }

    /// `archive_string_conversion_free`.
    pub fn free(&mut self) {
        self.list.clear();
    }
}

// ---------------------------------------------------------------------------------------------
// archive_strncat_l and converters
// ---------------------------------------------------------------------------------------------

fn mbsnbytes(p: &[u8], n: usize) -> usize {
    let lim = n.min(p.len());
    p[..lim].iter().position(|&c| c == 0).unwrap_or(lim)
}

fn utf16nbytes(p: &[u8], n: usize) -> usize {
    let n = n.min(p.len()) >> 1;
    let mut s = 0;
    while s < n && (p[2 * s] != 0 || p[2 * s + 1] != 0) {
        s += 1;
    }
    s << 1
}

/// C: `archive_strncat_l`.
pub fn archive_strncat_l(as_: &mut ArchiveString, p: &[u8], n: usize, sc: Option<&StringConv>) -> i32 {
    let mut length = 0;
    if !p.is_empty() && n > 0 {
        length = match sc {
            Some(sc) if sc.flag & SCONV_FROM_UTF16 != 0 => utf16nbytes(p, n),
            _ => mbsnbytes(p, n),
        };
    }
    // We must allocate memory even if there is no data for conversion or copy.
    if length == 0 {
        as_.ensure(1);
        return 0;
    }
    let sc = match sc {
        None => {
            as_.append(&p[..length]);
            return 0;
        }
        Some(sc) => sc,
    };
    let mut r = 0;
    let mut s: &[u8] = &p[..length];
    let mut tmp = ArchiveString::new();
    let mut i = 0;
    if sc.converter.len() > 1 {
        let r2 = run_converter(sc.converter[0], &mut tmp, s, sc);
        if r > r2 {
            r = r2;
        }
        s = tmp.as_bytes();
        i += 1;
    }
    let r2 = match sc.converter.get(i) {
        Some(&c) => run_converter(c, as_, s, sc),
        None => -1,
    };
    if r > r2 {
        r = r2;
    }
    r
}

fn run_converter(c: Conv, as_: &mut ArchiveString, p: &[u8], sc: &StringConv) -> i32 {
    match c {
        Conv::FromUtf8Libarchive2 => strncat_from_utf8_libarchive2(as_, p),
        Conv::AppendUnicode => archive_string_append_unicode(as_, p, sc),
        Conv::NormalizeC => archive_string_normalize_c(as_, p, sc),
        Conv::NormalizeD => archive_string_normalize_d(as_, p, sc),
        Conv::Utf8ToUtf8 => strncat_from_utf8_to_utf8(as_, p),
        Conv::Iconv => iconv_strncat_in_locale(as_, p, sc),
        Conv::BestEffortFromUtf16Be => best_effort_strncat_from_utf16(as_, p, true),
        Conv::BestEffortFromUtf16Le => best_effort_strncat_from_utf16(as_, p, false),
        Conv::BestEffortToUtf16Be => best_effort_strncat_to_utf16(as_, p, true),
        Conv::BestEffortToUtf16Le => best_effort_strncat_to_utf16(as_, p, false),
        Conv::BestEffortInLocale => best_effort_strncat_in_locale(as_, p, sc),
    }
}

/// C: `iconv_strncat_in_locale`.
fn iconv_strncat_in_locale(as_: &mut ArchiveString, p: &[u8], sc: &StringConv) -> i32 {
    let to_size = if sc.flag & SCONV_TO_UTF16 != 0 { 2 } else { 1 };
    let from_size = if sc.flag & SCONV_FROM_UTF16 != 0 { 2 } else { 1 };
    let (from, to) = match (&sc.from_codec, &sc.to_codec) {
        (Some(f), Some(t)) => (f, t),
        _ => return -1,
    };
    let _ = to_size;
    let mut ret = 0;
    let mut out: Vec<u8> = Vec::with_capacity(p.len() * 2);
    let mut pos = 0usize;
    let mut remaining = p.len();
    while remaining >= from_size {
        // One iconv() call: convert as much as possible.
        let mut err = false;
        while pos < p.len() {
            match from.decode(&p[pos..]) {
                Decoded::Char(cp, n) => {
                    let mark = out.len();
                    if !to.encode(cp, &mut out) {
                        out.truncate(mark);
                        err = true;
                        break;
                    }
                    pos += n;
                    remaining -= n;
                }
                Decoded::Invalid | Decoded::Incomplete => {
                    err = true;
                    break;
                }
            }
        }
        if !err {
            break; // Conversion completed.
        }
        // If an output charset is UTF-8 or UTF-16BE/LE, unknown character should be U+FFFD.
        if sc.flag & (SCONV_TO_UTF8 | SCONV_TO_UTF16) != 0 {
            if sc.flag & SCONV_TO_UTF8 != 0 {
                out.extend_from_slice(&UTF8_REPLACEMENT_CHAR);
            } else if sc.flag & SCONV_TO_UTF16BE != 0 {
                out.extend_from_slice(&(UNICODE_R_CHAR as u16).to_be_bytes());
            } else {
                out.extend_from_slice(&(UNICODE_R_CHAR as u16).to_le_bytes());
            }
        } else {
            // Skip the illegal input bytes.
            out.push(b'?');
        }
        pos += from_size;
        remaining = remaining.saturating_sub(from_size);
        ret = -1;
    }
    as_.append(&out);
    ret
}

/// C: `invalid_mbs` (non-Windows).
fn invalid_mbs(p: &[u8]) -> i32 {
    let mut i = 0;
    while i < p.len() {
        match mbrtowc(&p[i..]) {
            Mbr::Invalid | Mbr::Incomplete => return -1,
            Mbr::Ok(_, 0) => break,
            Mbr::Ok(_, n) => i += n,
        }
    }
    0
}

/// C: `best_effort_strncat_in_locale`.
fn best_effort_strncat_in_locale(as_: &mut ArchiveString, p: &[u8], sc: &StringConv) -> i32 {
    // If both from-locale and to-locale is the same, this makes a copy and then checks that all
    // copied MBS can be WCS.
    if sc.same {
        as_.append(p);
        return invalid_mbs(p);
    }
    // If a character is ASCII, this just copies it. If not, this assigns '?' (or U+FFFD in
    // UTF-8).
    let mut ret = 0;
    for &c in p {
        if c == 0 {
            break;
        }
        if c > 127 {
            if sc.flag & SCONV_TO_UTF8 != 0 {
                as_.append(&UTF8_REPLACEMENT_CHAR);
            } else {
                as_.strappend_char(b'?');
            }
            ret = -1;
        } else {
            as_.strappend_char(c);
        }
    }
    ret
}

// -- Unicode helpers -------------------------------------------------------------------------

const UTF8_COUNT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = if i < 0x80 {
            1
        } else if i < 0xC2 {
            0
        } else if i < 0xE0 {
            2
        } else if i < 0xF0 {
            3
        } else if i < 0xF5 {
            4
        } else {
            0
        };
        i += 1;
    }
    t
};

/// C: `_utf8_to_unicode`.  Returns (n, wc); `n` negative when the code point was replaced.
fn _utf8_to_unicode(s: &[u8]) -> (i32, u32) {
    let n = s.len();
    if n == 0 {
        return (0, 0);
    }
    let ch = s[0] as u32;
    if ch == 0 {
        return (0, 0);
    }
    let mut cnt = UTF8_COUNT[ch as usize] as usize;
    let cont = |i: usize| (s[i] & 0xc0) == 0x80;
    // Invalid sequence or there are not plenty bytes.
    if n < cnt {
        let mut c = n;
        for i in 1..c {
            if !cont(i) {
                c = i;
                break;
            }
        }
        return (-(c as i32), UNICODE_R_CHAR);
    }
    let wc: u32;
    match cnt {
        1 => return (1, ch & 0x7f),
        2 => {
            if !cont(1) {
                return (-1, UNICODE_R_CHAR);
            }
            return (2, ((ch & 0x1f) << 6) | (s[1] as u32 & 0x3f));
        }
        3 => {
            if !cont(1) {
                return (-1, UNICODE_R_CHAR);
            }
            if !cont(2) {
                return (-2, UNICODE_R_CHAR);
            }
            wc = ((ch & 0x0f) << 12) | ((s[1] as u32 & 0x3f) << 6) | (s[2] as u32 & 0x3f);
            if wc < 0x800 {
                return (-(cnt as i32), UNICODE_R_CHAR); // Overlong sequence.
            }
        }
        4 => {
            if !cont(1) {
                return (-1, UNICODE_R_CHAR);
            }
            if !cont(2) {
                return (-2, UNICODE_R_CHAR);
            }
            if !cont(3) {
                return (-3, UNICODE_R_CHAR);
            }
            wc = ((ch & 0x07) << 18)
                | ((s[1] as u32 & 0x3f) << 12)
                | ((s[2] as u32 & 0x3f) << 6)
                | (s[3] as u32 & 0x3f);
            if wc < 0x10000 {
                return (-(cnt as i32), UNICODE_R_CHAR); // Overlong sequence.
            }
        }
        _ => {
            // Others are all invalid sequence.
            cnt = if ch == 0xc0 || ch == 0xc1 {
                2
            } else if (0xf5..=0xf7).contains(&ch) {
                4
            } else if (0xf8..=0xfb).contains(&ch) {
                5
            } else if ch == 0xfc || ch == 0xfd {
                6
            } else {
                1
            };
            if n < cnt {
                cnt = n;
            }
            for i in 1..cnt {
                if !cont(i) {
                    cnt = i;
                    break;
                }
            }
            return (-(cnt as i32), UNICODE_R_CHAR);
        }
    }
    // The code point larger than 0x10FFFF is not legal Unicode values.
    if wc > UNICODE_MAX {
        return (-(cnt as i32), UNICODE_R_CHAR);
    }
    (cnt as i32, wc)
}

fn is_high_surrogate(uc: u32) -> bool {
    (0xD800..=0xDBFF).contains(&uc)
}
fn is_low_surrogate(uc: u32) -> bool {
    (0xDC00..=0xDFFF).contains(&uc)
}
fn is_surrogate_pair(uc: u32) -> bool {
    (0xD800..=0xDFFF).contains(&uc)
}

/// C: `utf8_to_unicode`.
fn utf8_to_unicode(s: &[u8]) -> (i32, u32) {
    let (cnt, uc) = _utf8_to_unicode(s);
    // Any of Surrogate pair is not legal Unicode values.
    if cnt == 3 && is_surrogate_pair(uc) {
        return (-3, uc);
    }
    (cnt, uc)
}

fn combine_surrogate_pair(uc: u32, uc2: u32) -> u32 {
    let mut uc = uc.wrapping_sub(0xD800);
    uc = uc.wrapping_mul(0x400);
    uc = uc.wrapping_add(uc2.wrapping_sub(0xDC00));
    uc.wrapping_add(0x10000)
}

/// C: `cesu8_to_unicode`.
fn cesu8_to_unicode(s: &[u8]) -> (i32, u32) {
    let n = s.len();
    let (mut cnt, mut wc) = _utf8_to_unicode(s);
    let invalid = |cnt: i32| -> (i32, u32) {
        (if cnt > 0 { -cnt } else { cnt }, UNICODE_R_CHAR)
    };
    if cnt == 3 && is_high_surrogate(wc) {
        if n - 3 < 3 {
            return invalid(cnt);
        }
        let (cnt2, wc2) = _utf8_to_unicode(&s[3..]);
        cnt = cnt2;
        if cnt != 3 || !is_low_surrogate(wc2) {
            return invalid(cnt);
        }
        wc = combine_surrogate_pair(wc, wc2);
        cnt = 6;
    } else if cnt == 3 && is_low_surrogate(wc) {
        return invalid(cnt);
    }
    (cnt, wc)
}

/// C: `unicode_to_utf8` (always succeeds with enough room).
fn unicode_to_utf8(out: &mut Vec<u8>, mut uc: u32) {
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

/// C: `utf16_to_unicode`.
fn utf16_to_unicode(s: &[u8], be: bool) -> (i32, u32) {
    let n = s.len();
    if n == 0 {
        return (0, 0);
    }
    if n == 1 {
        return (-1, UNICODE_R_CHAR);
    }
    let dec = |i: usize| -> u32 {
        if be {
            u16::from_be_bytes([s[i], s[i + 1]]) as u32
        } else {
            u16::from_le_bytes([s[i], s[i + 1]]) as u32
        }
    };
    let mut uc = dec(0);
    let mut used = 2usize;
    // If this is a surrogate pair, assemble the full code point.
    if is_high_surrogate(uc) {
        let uc2 = if n >= 4 { dec(2) } else { 0 };
        if is_low_surrogate(uc2) {
            uc = combine_surrogate_pair(uc, uc2);
            used += 2;
        } else {
            // Undescribed code point should be U+FFFD (replacement character).
            return (-2, UNICODE_R_CHAR);
        }
    }
    // Surrogate pair values are only used by UTF-16; larger than 0x10ffff is not legal.
    if is_surrogate_pair(uc) || uc > UNICODE_MAX {
        return (-(used as i32), UNICODE_R_CHAR);
    }
    (used as i32, uc)
}

fn unicode_to_utf16be(out: &mut Vec<u8>, mut uc: u32) {
    if uc > 0xffff {
        // We have a code point that won't fit into a wchar_t; convert it to a surrogate pair.
        uc -= 0x10000;
        out.extend_from_slice(&((((uc >> 10) & 0x3ff) + 0xD800) as u16).to_be_bytes());
        out.extend_from_slice(&(((uc & 0x3ff) + 0xDC00) as u16).to_be_bytes());
    } else {
        out.extend_from_slice(&(uc as u16).to_be_bytes());
    }
}

fn unicode_to_utf16le(out: &mut Vec<u8>, mut uc: u32) {
    if uc > 0xffff {
        uc -= 0x10000;
        out.extend_from_slice(&((((uc >> 10) & 0x3ff) + 0xD800) as u16).to_le_bytes());
        out.extend_from_slice(&(((uc & 0x3ff) + 0xDC00) as u16).to_le_bytes());
    } else {
        out.extend_from_slice(&(uc as u16).to_le_bytes());
    }
}

/// C: `strncat_from_utf8_to_utf8`.
fn strncat_from_utf8_to_utf8(as_: &mut ArchiveString, src: &[u8]) -> i32 {
    let mut ret = 0;
    let mut pos = 0usize;
    let len = src.len();
    as_.ensure(as_.len() + len + 1);
    loop {
        let start = pos;
        let (mut n, mut uc);
        // Skip UTF-8 sequences until we reach end-of-string or a code point that needs
        // conversion.
        loop {
            let r = utf8_to_unicode(&src[pos..]);
            n = r.0;
            uc = r.1;
            if n > 0 {
                pos += n as usize;
            } else {
                break;
            }
        }
        // Copy the part that doesn't need conversion.
        if pos > start {
            as_.append(&src[start..pos]);
        }
        if n == 0 {
            return ret;
        }
        // Next code point needs conversion.  Try decoding a surrogate pair.
        if n == -3 && is_surrogate_pair(uc) {
            let r = cesu8_to_unicode(&src[pos..]);
            n = r.0;
            uc = r.1;
        }
        // Not a (valid) surrogate, so use a replacement char.
        if n < 0 {
            ret = -1;
            n = -n;
        }
        pos += n as usize;
        let mut t = Vec::with_capacity(4);
        unicode_to_utf8(&mut t, uc);
        as_.append(&t);
    }
}

#[derive(Copy, Clone)]
struct UniIo {
    parse_be: bool,
    parse_utf16: bool,
    unparse: Unparse,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Unparse {
    Utf8,
    Utf16Be,
    Utf16Le,
}

impl UniIo {
    fn parse(&self, s: &[u8]) -> (i32, u32) {
        if self.parse_utf16 {
            utf16_to_unicode(s, self.parse_be)
        } else {
            cesu8_to_unicode(s)
        }
    }
    fn unparse(&self, out: &mut Vec<u8>, uc: u32) {
        match self.unparse {
            Unparse::Utf8 => unicode_to_utf8(out, uc),
            Unparse::Utf16Be => unicode_to_utf16be(out, uc),
            Unparse::Utf16Le => unicode_to_utf16le(out, uc),
        }
    }
}

/// Selection of the parse/unparse pair shared by `archive_string_append_unicode`, `_normalize_C`
/// and `_normalize_D`.
fn uni_io(sc: &StringConv, iconv_fallback_from: bool) -> UniIo {
    let flag = sc.flag;
    let unparse = if flag & SCONV_TO_UTF16BE != 0 {
        Unparse::Utf16Be
    } else if flag & SCONV_TO_UTF16LE != 0 {
        Unparse::Utf16Le
    } else if flag & SCONV_TO_UTF8 != 0 {
        Unparse::Utf8
    } else {
        // This case is going to be converted to another character-set through iconv.
        let _ = iconv_fallback_from;
        if flag & SCONV_FROM_UTF16BE != 0 {
            Unparse::Utf16Be
        } else if flag & SCONV_FROM_UTF16LE != 0 {
            Unparse::Utf16Le
        } else {
            Unparse::Utf8
        }
    };
    let (parse_utf16, parse_be) = if flag & SCONV_FROM_UTF16BE != 0 {
        (true, true)
    } else if flag & SCONV_FROM_UTF16LE != 0 {
        (true, false)
    } else {
        (false, false)
    };
    UniIo { parse_be, parse_utf16, unparse }
}

/// C: `archive_string_append_unicode`.
fn archive_string_append_unicode(as_: &mut ArchiveString, p: &[u8], sc: &StringConv) -> i32 {
    let io = uni_io(sc, true);
    let mut ret = 0;
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(p.len() * 2 + 2);
    loop {
        let (mut n, uc) = io.parse(&p[pos..]);
        if n == 0 {
            break;
        }
        if n < 0 {
            // Use a replaced unicode character.
            n = -n;
            ret = -1;
        }
        pos += n as usize;
        io.unparse(&mut out, uc);
    }
    as_.append(&out);
    ret
}

// -- Normalization ---------------------------------------------------------------------------

const HC_SBASE: i64 = 0xAC00;
const HC_LBASE: i64 = 0x1100;
const HC_VBASE: i64 = 0x1161;
const HC_TBASE: i64 = 0x11A7;
const HC_LCOUNT: i64 = 19;
const HC_VCOUNT: i64 = 21;
const HC_TCOUNT: i64 = 28;
const HC_NCOUNT: i64 = HC_VCOUNT * HC_TCOUNT;
const HC_SCOUNT: i64 = HC_LCOUNT * HC_NCOUNT;
const FDC_MAX: usize = 10;

fn ccc(uc: u32) -> i32 {
    if uc > 0x1D244 {
        0
    } else {
        CCC_VAL[CCC_VAL_INDEX[CCC_INDEX[(uc >> 8) as usize] as usize][((uc >> 4) & 0x0F) as usize]
            as usize][(uc & 0x0F) as usize] as i32
    }
}

fn is_decomposable_block(uc: u32) -> bool {
    (uc >> 8) <= 0x1D2 && U_DECOMPOSABLE_BLOCKS[(uc >> 8) as usize] != 0
}

fn get_nfc(uc: u32, uc2: u32) -> u32 {
    let (mut t, mut b) = (0i32, U_COMPOSITION_TABLE.len() as i32 - 1);
    while b >= t {
        let m = ((t + b) / 2) as usize;
        let (cp1, cp2, nfc) = U_COMPOSITION_TABLE[m];
        if cp1 < uc {
            t = m as i32 + 1;
        } else if cp1 > uc {
            b = m as i32 - 1;
        } else if cp2 < uc2 {
            t = m as i32 + 1;
        } else if cp2 > uc2 {
            b = m as i32 - 1;
        } else {
            return nfc;
        }
    }
    0
}

fn get_nfd(uc: u32) -> Option<(u32, u32)> {
    // These are not converted to NFD on Mac OS.
    if (0x2000..=0x2FFF).contains(&uc)
        || (0xF900..=0xFAFF).contains(&uc)
        || (0x2F800..=0x2FAFF).contains(&uc)
    {
        return None;
    }
    if uc == 0x1109A || uc == 0x1109C || uc == 0x110AB {
        return None;
    }
    let (mut t, mut b) = (0i32, U_DECOMPOSITION_TABLE.len() as i32 - 1);
    while b >= t {
        let m = ((t + b) / 2) as usize;
        let (nfc, cp1, cp2) = U_DECOMPOSITION_TABLE[m];
        if nfc < uc {
            t = m as i32 + 1;
        } else if nfc > uc {
            b = m as i32 - 1;
        } else {
            return Some((cp1, cp2));
        }
    }
    None
}

/// C: `archive_string_normalize_C`.
fn archive_string_normalize_c(as_: &mut ArchiveString, p: &[u8], sc: &StringConv) -> i32 {
    let io = uni_io(sc, false);
    let mut ret = 0;
    let mut s = 0usize; // position in `p`
    let mut out: Vec<u8> = Vec::with_capacity(p.len() + 2);

    macro_rules! unparse {
        ($uc:expr) => {
            io.unparse(&mut out, $uc)
        };
    }

    'outer: loop {
        let (n, mut uc) = io.parse(&p[s..]);
        if n == 0 {
            break;
        }
        if n < 0 {
            // Use a replaced unicode character.
            unparse!(uc);
            s += (-n) as usize;
            ret = -1;
            continue;
        }
        s += n as usize;
        // Read second code point.
        let (mut n2, mut uc2);
        loop {
            let r = io.parse(&p[s..]);
            n2 = r.0;
            uc2 = r.1;
            if n2 <= 0 {
                break;
            }
            s += n2 as usize;
            // If current second code point is out of decomposable code points, finding
            // compositions is unneeded.
            if !is_decomposable_block(uc2) {
                unparse!(uc);
                uc = uc2;
                continue;
            }
            // Try to combine current code points.  Hangul characters are combined according to
            // http://unicode.org/reports/tr15/#Hangul
            let lindex = uc as i64 - HC_LBASE;
            let sindex = uc as i64 - HC_SBASE;
            let nfc;
            let cl;
            if (0..HC_LCOUNT).contains(&lindex) {
                // Hangul Composition. 1. Two current code points are L and V.
                let vindex = uc2 as i64 - HC_VBASE;
                if (0..HC_VCOUNT).contains(&vindex) {
                    // Make syllable of form LV.
                    uc = (HC_SBASE + (lindex * HC_VCOUNT + vindex) * HC_TCOUNT) as u32;
                } else {
                    unparse!(uc);
                    uc = uc2;
                }
                continue;
            } else if (0..HC_SCOUNT).contains(&sindex) && sindex % HC_TCOUNT == 0 {
                // Hangul Composition. 2. Two current code points are LV and T.
                let tindex = uc2 as i64 - HC_TBASE;
                if 0 < tindex && tindex < HC_TCOUNT {
                    // Make syllable of form LVT.
                    uc = (uc as i64 + tindex) as u32;
                } else {
                    unparse!(uc);
                    uc = uc2;
                }
                continue;
            } else if {
                nfc = get_nfc(uc, uc2);
                nfc != 0
            } {
                // A composition to current code points is found.
                uc = nfc;
                continue;
            } else if {
                cl = ccc(uc2);
                cl == 0
            } {
                // Clearly 'uc2' the second code point is not a decomposable code.
                unparse!(uc);
                uc = uc2;
                continue;
            }
            let mut cl = cl;
            // Collect following decomposable code points.
            let mut cx = 0;
            let mut ucx = [0u32; FDC_MAX];
            let mut ccx = [0i32; FDC_MAX];
            let mut nx: i32;
            let mut ucx_size: usize;
            ucx[0] = uc2;
            ccx[0] = cl;

            macro_rules! collect_cps {
                ($start:expr) => {{
                    let mut i = $start;
                    nx = 0;
                    while i < FDC_MAX {
                        let r = io.parse(&p[s..]);
                        nx = r.0;
                        ucx[i] = r.1;
                        if nx <= 0 {
                            break;
                        }
                        cx = ccc(ucx[i]);
                        if cl >= cx && cl != 228 && cx != 228 {
                            break;
                        }
                        s += nx as usize;
                        cl = cx;
                        ccx[i] = cx;
                        i += 1;
                    }
                    if i >= FDC_MAX {
                        ret = -1;
                        ucx_size = FDC_MAX;
                    } else {
                        ucx_size = i;
                    }
                }};
            }
            collect_cps!(1);

            // Find a composed code in the collected code points.
            let mut i = 1usize;
            while i < ucx_size {
                let nfc = get_nfc(uc, ucx[i]);
                if nfc == 0 {
                    i += 1;
                    continue;
                }
                // nfc is composed of uc and ucx[i].
                uc = nfc;
                // Remove ucx[i] by shifting following code points.
                let mut j = i;
                while j + 1 < ucx_size {
                    ucx[j] = ucx[j + 1];
                    ccx[j] = ccx[j + 1];
                    j += 1;
                }
                ucx_size -= 1;
                // Collect following code points blocked by ucx[i] the removed code point.
                if ucx_size > 0 && i == ucx_size && nx > 0 && cx == cl {
                    cl = ccx[ucx_size - 1];
                    collect_cps!(ucx_size);
                }
                // Restart finding a composed code with the updated uc from the top of the
                // collected code points.
                i = 0;
            }
            // Apparently the current code points are not decomposed characters or already
            // composed.
            unparse!(uc);
            for k in 0..ucx_size {
                unparse!(ucx[k]);
            }
            // Flush out remaining canonical combining characters.
            if nx > 0 && cx == cl && s < p.len() {
                loop {
                    let r = io.parse(&p[s..]);
                    nx = r.0;
                    ucx[0] = r.1;
                    if nx <= 0 {
                        break;
                    }
                    cx = ccc(ucx[0]);
                    if cl > cx {
                        break;
                    }
                    s += nx as usize;
                    cl = cx;
                    unparse!(ucx[0]);
                }
            }
            break;
        }
        if n2 < 0 {
            unparse!(uc);
            // Use a replaced unicode character.
            unparse!(uc2);
            s += (-n2) as usize;
            ret = -1;
            continue 'outer;
        } else if n2 == 0 {
            unparse!(uc);
            break;
        }
    }
    as_.append(&out);
    ret
}

/// C: `archive_string_normalize_D`.
fn archive_string_normalize_d(as_: &mut ArchiveString, p: &[u8], sc: &StringConv) -> i32 {
    let io = uni_io(sc, false);
    let mut ret = 0;
    let mut s = 0usize;
    let mut out: Vec<u8> = Vec::with_capacity(p.len() + 2);

    let (mut n, mut uc) = io.parse(&p[s..]);
    while n != 0 {
        // check_first_code:
        if n < 0 {
            // Use a replaced unicode character.
            io.unparse(&mut out, uc);
            s += (-n) as usize;
            ret = -1;
            let r = io.parse(&p[s..]);
            n = r.0;
            uc = r.1;
            continue;
        }
        s += n as usize;
        // Hangul Decomposition.
        let sindex = uc as i64 - HC_SBASE;
        if (0..HC_SCOUNT).contains(&sindex) {
            let l = HC_LBASE + sindex / HC_NCOUNT;
            let v = HC_VBASE + (sindex % HC_NCOUNT) / HC_TCOUNT;
            let t = HC_TBASE + sindex % HC_TCOUNT;
            io.unparse(&mut out, l as u32);
            io.unparse(&mut out, v as u32);
            if t != HC_TBASE {
                io.unparse(&mut out, t as u32);
            }
            let r = io.parse(&p[s..]);
            n = r.0;
            uc = r.1;
            continue;
        }
        if is_decomposable_block(uc) && ccc(uc) != 0 {
            io.unparse(&mut out, uc);
            let r = io.parse(&p[s..]);
            n = r.0;
            uc = r.1;
            continue;
        }
        let mut fdc: [(u32, i32); FDC_MAX + 1] = [(0, 0); FDC_MAX + 1];
        let mut fdi = 0usize;
        loop {
            let (cp1, cp2) = match get_nfd(uc) {
                Some(x) => x,
                None => break,
            };
            if fdi >= FDC_MAX {
                break;
            }
            for k in (1..=fdi).rev() {
                fdc[k] = fdc[k - 1];
            }
            fdc[0] = (cp2, ccc(cp2));
            fdi += 1;
            uc = cp1;
        }
        // Read following code points.
        let (mut n2, mut uc2);
        loop {
            let r = io.parse(&p[s..]);
            n2 = r.0;
            uc2 = r.1;
            if n2 <= 0 {
                break;
            }
            let c = ccc(uc2);
            if c == 0 || fdi >= FDC_MAX {
                break;
            }
            s += n2 as usize;
            let mut j = 0;
            while j < fdi {
                if fdc[j].1 > c {
                    break;
                }
                j += 1;
            }
            if j < fdi {
                for k in (j + 1..=fdi).rev() {
                    fdc[k] = fdc[k - 1];
                }
                fdc[j] = (uc2, c);
            } else {
                fdc[fdi] = (uc2, c);
            }
            fdi += 1;
        }
        io.unparse(&mut out, uc);
        for k in 0..fdi {
            io.unparse(&mut out, fdc[k].0);
        }
        if n2 == 0 {
            break;
        }
        uc = uc2;
        n = n2;
    }
    as_.append(&out);
    ret
}

/// C: `strncat_from_utf8_libarchive2`.
fn strncat_from_utf8_libarchive2(as_: &mut ArchiveString, p: &[u8]) -> i32 {
    let mut pos = 0usize;
    let mut tmp = [0u8; 8];
    loop {
        let (mut n, unicode) = _utf8_to_unicode(&p[pos..]);
        if n == 0 {
            break;
        }
        let wc;
        if n < 0 {
            n = -n;
            wc = b'?' as u32;
        } else {
            wc = unicode;
        }
        pos += n as usize;
        // Translates the wide-character into the current locale MBS.
        match wcrtomb(wc, &mut tmp) {
            Some(k) => {
                as_.append(&tmp[..k]);
            }
            None => return -1,
        }
    }
    0
}

/// C: `best_effort_strncat_from_utf16`.
fn best_effort_strncat_from_utf16(as_: &mut ArchiveString, p: &[u8], be: bool) -> i32 {
    // Other case, we should do the best effort.  If all character are ASCII(<0x7f), we can
    // convert it.  if not, we set a alternative character and return -1.
    let mut ret = 0;
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let (mut n, uc) = utf16_to_unicode(&p[pos..], be);
        if n == 0 {
            break;
        }
        if n < 0 {
            n = -n;
            ret = -1;
        }
        pos += n as usize;
        if uc > 127 {
            // We cannot handle it.
            out.push(b'?');
            ret = -1;
        } else {
            out.push(uc as u8);
        }
    }
    as_.append(&out);
    ret
}

/// C: `best_effort_strncat_to_utf16`.
fn best_effort_strncat_to_utf16(as16: &mut ArchiveString, p: &[u8], bigendian: bool) -> i32 {
    let mut ret = 0;
    let mut out = Vec::with_capacity(p.len() * 2);
    for &b in p {
        let mut c = b as u32;
        if c > 127 {
            // We cannot handle it.
            c = UNICODE_R_CHAR;
            ret = -1;
        }
        if bigendian {
            out.extend_from_slice(&(c as u16).to_be_bytes());
        } else {
            out.extend_from_slice(&(c as u16).to_le_bytes());
        }
    }
    as16.append(&out);
    ret
}

#[allow(dead_code)]
fn _unused(_: Locale) {
    let _ = locale();
}
