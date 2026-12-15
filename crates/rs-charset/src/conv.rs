//! `struct archive_string_conv`: converter selection (`create_sconv_object`,
//! `setup_converter`) and the conversion entry point (`archive_strncat_l`).

use crate::codec::Ctx;
use crate::flags::*;
use crate::norm::{normalize_c, normalize_d};
use crate::unicode::*;

/// Result of a conversion that produced output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConvStatus {
    /// Every character was converted (C return value `0`).
    Complete,
    /// Some input was invalid or unrepresentable and was replaced by `?` or
    /// U+FFFD (C return value `-1`). The output is still usable.
    Replaced,
}

/// Conversion failure (the C code's `ENOMEM` returns).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConvError {
    /// The output buffer could not be grown.
    OutOfMemory,
}

impl std::fmt::Display for ConvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("out of memory in charset conversion")
    }
}

impl std::error::Error for ConvError {}

/// How the process locale encodes multibyte strings. The port assumes UTF-8
/// (or the C locale); this only matters for the best-effort "same charset"
/// validity check (`invalid_mbs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Locale {
    #[default]
    Utf8,
    /// "C"/"POSIX": plain ASCII.
    Ascii,
    /// A locale whose `nl_langinfo(CODESET)` is the given charset (KOI8-R, EUC-JP, ...).
    Charset(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Conv {
    Utf8ToUtf8,
    AppendUnicode,
    NormC,
    NormD,
    Iconv,
    BestEffortLocale,
    BestEffortToUtf16Be,
    BestEffortToUtf16Le,
    BestEffortFromUtf16Be,
    BestEffortFromUtf16Le,
}

/// A string conversion object.
pub struct Converter {
    from_charset: String,
    to_charset: String,
    flag: u32,
    same: bool,
    locale: Locale,
    cd: Option<Ctx>,
    converters: Vec<Conv>,
    utftmp: Vec<u8>,
}

/// C: `canonical_charset_name` (only UTF-8, UTF-16BE/LE and CP932 are folded).
fn canonical_charset_name(charset: &str) -> &str {
    if charset.is_empty() || charset.len() > 15 {
        return charset;
    }
    let up = charset.to_ascii_uppercase();
    match up.as_str() {
        "UTF-8" | "UTF8" => "UTF-8",
        "UTF-16BE" | "UTF16BE" => "UTF-16BE",
        "UTF-16LE" | "UTF16LE" => "UTF-16LE",
        "CP932" => "CP932",
        _ => charset,
    }
}

impl Converter {
    /// `get_sconv_object(a, from, to, flags)`: build a converter between two
    /// named charsets. `flags` is `SCONV_TO_CHARSET` (the *from* side is the
    /// locale) or `SCONV_FROM_CHARSET` (the *to* side is the locale), plus
    /// optionally `SCONV_BEST_EFFORT`. Returns `None` where the C code would
    /// return `NULL` ("iconv_open failed: Cannot handle ...").
    pub fn new(from: &str, to: &str, flags: u32) -> Option<Converter> {
        Self::with_locale(from, to, flags, Locale::Utf8)
    }

    /// [`Converter::new`] with an explicit locale model.
    pub fn with_locale(from: &str, to: &str, flags: u32, locale: Locale) -> Option<Converter> {
        let fc = canonical_charset_name(from);
        let tc = canonical_charset_name(to);
        let mut flag = flags & (SCONV_TO_CHARSET | SCONV_FROM_CHARSET | SCONV_BEST_EFFORT);

        // Same charset on both sides? (non-Windows: code pages are -1.)
        let same = fc == tc;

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

        // Unicode input from an archive is normalized to NFC (the Apple NFD
        // special cases do not apply on this platform).
        if flag & SCONV_FROM_CHARSET != 0 && flag & (SCONV_FROM_UTF16 | SCONV_FROM_UTF8) != 0 {
            flag |= SCONV_NORMALIZATION_C;
        }

        // Create an iconv object unless both sides are Unicode handled natively.
        let cd = if flag & (SCONV_TO_UTF8 | SCONV_TO_UTF16) != 0
            && flag & (SCONV_FROM_UTF8 | SCONV_FROM_UTF16) != 0
        {
            None
        } else {
            // DEVIATION: the C code retries "CP932" as "SJIS" when iconv_open
            // fails; CP932 is implemented here, so that path cannot trigger
            // (it was also dead in C: it tested `sc->flag` before assigning it).
            // iconv_open("") means "the locale's charset".
            let loc = match locale {
                Locale::Utf8 => "UTF-8",
                Locale::Ascii => "ANSI_X3.4-1968",
                Locale::Charset(n) => n,
            };
            Ctx::open(
                if tc.is_empty() { loc } else { tc },
                if fc.is_empty() { loc } else { fc },
            )
        };

        let mut sc = Converter {
            from_charset: fc.to_string(),
            to_charset: tc.to_string(),
            flag,
            same,
            locale,
            cd,
            converters: Vec::new(),
            utftmp: Vec::new(),
        };
        sc.setup_converter();
        if sc.converters.is_empty() {
            return None;
        }
        Some(sc)
    }

    /// `archive_string_conversion_charset_name`.
    pub fn charset_name(&self) -> &str {
        if self.flag & SCONV_TO_CHARSET != 0 {
            &self.to_charset
        } else {
            &self.from_charset
        }
    }

    /// The (canonicalized) source charset name.
    pub fn from_charset(&self) -> &str {
        &self.from_charset
    }

    /// The (canonicalized) destination charset name.
    pub fn to_charset(&self) -> &str {
        &self.to_charset
    }

    /// `archive_string_conversion_set_opt`.
    pub fn set_opt(&mut self, opt: u32) {
        match opt {
            SCONV_SET_OPT_UTF8_LIBARCHIVE2X => {
                // glibc defines __STDC_ISO_10646__ (wchar_t is Unicode), so the
                // C code does nothing here.
            }
            SCONV_SET_OPT_NORMALIZATION_C => {
                if self.flag & SCONV_NORMALIZATION_C == 0 {
                    self.flag |= SCONV_NORMALIZATION_C;
                    self.flag &= !SCONV_NORMALIZATION_D;
                    self.setup_converter();
                }
            }
            SCONV_SET_OPT_NORMALIZATION_D => {
                // If iconv will take the string, do not change the setting.
                if self.flag & (SCONV_FROM_UTF16 | SCONV_FROM_UTF8) != 0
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

    /// C: `setup_converter`.
    fn setup_converter(&mut self) {
        let flag = self.flag;
        let c = &mut self.converters;
        c.clear();

        if flag & SCONV_UTF8_LIBARCHIVE_2 != 0 {
            // Unreachable on this platform (see set_opt); kept for fidelity.
            return;
        }

        // Convert a string to UTF-16BE/LE.
        if flag & SCONV_TO_UTF16 != 0 {
            if flag & SCONV_FROM_UTF8 != 0 {
                c.push(Conv::AppendUnicode);
                return;
            }
            if self.cd.is_some() {
                c.push(Conv::Iconv);
                return;
            }
            if flag & SCONV_BEST_EFFORT != 0 {
                if flag & SCONV_TO_UTF16BE != 0 {
                    c.push(Conv::BestEffortToUtf16Be);
                } else {
                    c.push(Conv::BestEffortToUtf16Le);
                }
            } else {
                c.clear();
            }
            return;
        }

        // Convert a string from UTF-16BE/LE.
        if flag & SCONV_FROM_UTF16 != 0 {
            if flag & SCONV_NORMALIZATION_D != 0 {
                c.push(Conv::NormD);
            } else if flag & SCONV_NORMALIZATION_C != 0 {
                c.push(Conv::NormC);
            }
            if flag & SCONV_TO_UTF8 != 0 {
                if flag & (SCONV_NORMALIZATION_D | SCONV_NORMALIZATION_C) == 0 {
                    c.push(Conv::AppendUnicode);
                }
                return;
            }
            if self.cd.is_some() {
                c.push(Conv::Iconv);
                return;
            }
            if flag & (SCONV_BEST_EFFORT | SCONV_FROM_UTF16BE)
                == (SCONV_BEST_EFFORT | SCONV_FROM_UTF16BE)
            {
                c.push(Conv::BestEffortFromUtf16Be);
            } else if flag & (SCONV_BEST_EFFORT | SCONV_FROM_UTF16LE)
                == (SCONV_BEST_EFFORT | SCONV_FROM_UTF16LE)
            {
                c.push(Conv::BestEffortFromUtf16Le);
            } else {
                c.clear();
            }
            return;
        }

        if flag & SCONV_FROM_UTF8 != 0 {
            if flag & SCONV_NORMALIZATION_D != 0 {
                c.push(Conv::NormD);
            } else if flag & SCONV_NORMALIZATION_C != 0 {
                c.push(Conv::NormC);
            }
            if flag & SCONV_TO_UTF8 != 0 {
                if flag & (SCONV_NORMALIZATION_D | SCONV_NORMALIZATION_C) == 0 {
                    c.push(Conv::Utf8ToUtf8);
                }
                return;
            }
        }

        if self.cd.is_some() {
            c.push(Conv::Iconv);
            // iconv does not know UTF-8-MAC: normalize its UTF-8 output.
            if flag & SCONV_FROM_CHARSET != 0
                && flag & SCONV_TO_UTF8 != 0
                && flag & SCONV_NORMALIZATION_D != 0
            {
                c.push(Conv::NormD);
            }
            return;
        }

        // Best effort or no conversion.
        if flag & SCONV_BEST_EFFORT != 0 || self.same {
            c.push(Conv::BestEffortLocale);
        } else {
            c.clear();
        }
    }

    /// `archive_strncat_l`: convert `input` (up to its first NUL, or the first
    /// zero UTF-16 unit for UTF-16 sources) and append to `out`.
    ///
    /// Unlike the C function this does not append a terminating NUL.
    pub fn convert(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<ConvStatus, ConvError> {
        let length = if self.flag & SCONV_FROM_UTF16 != 0 {
            utf16nbytes(input)
        } else {
            mbsnbytes(input)
        };
        if length == 0 {
            return Ok(ConvStatus::Complete);
        }
        let input = &input[..length];
        out.try_reserve(length.saturating_mul(2).saturating_add(4))
            .map_err(|_| ConvError::OutOfMemory)?;

        let mut r = 0i32;
        let mut i = 0usize;
        let conv = self.converters.clone();
        let mut tmp = std::mem::take(&mut self.utftmp);
        let mut use_tmp = false;
        if conv.len() > 1 {
            tmp.clear();
            let r2 = self.run_converter(conv[0], &mut tmp, input);
            r = r.min(r2);
            use_tmp = true;
            i = 1;
        }
        let r2 = if use_tmp {
            self.run_converter(conv[i], out, &tmp)
        } else {
            self.run_converter(conv[i], out, input)
        };
        r = r.min(r2);
        self.utftmp = tmp;
        Ok(if r == 0 {
            ConvStatus::Complete
        } else {
            ConvStatus::Replaced
        })
    }

    fn run_converter(&mut self, c: Conv, out: &mut Vec<u8>, input: &[u8]) -> i32 {
        match c {
            Conv::Utf8ToUtf8 => strncat_from_utf8_to_utf8(out, input),
            Conv::AppendUnicode => append_unicode(out, input, self.flag),
            Conv::NormC => normalize_c(out, input, self.flag),
            Conv::NormD => normalize_d(out, input, self.flag),
            Conv::Iconv => self.iconv_strncat_in_locale(out, input),
            Conv::BestEffortLocale => self.best_effort_strncat_in_locale(out, input),
            Conv::BestEffortToUtf16Be => best_effort_to_utf16(out, input, true),
            Conv::BestEffortToUtf16Le => best_effort_to_utf16(out, input, false),
            Conv::BestEffortFromUtf16Be => best_effort_from_utf16(out, input, true),
            Conv::BestEffortFromUtf16Le => best_effort_from_utf16(out, input, false),
        }
    }

    /// C: `iconv_strncat_in_locale`.
    fn iconv_strncat_in_locale(&mut self, out: &mut Vec<u8>, input: &[u8]) -> i32 {
        let flag = self.flag;
        let from_size = if flag & SCONV_FROM_UTF16 != 0 { 2 } else { 1 };
        let Some(cd) = self.cd.as_mut() else {
            return -1;
        };
        let mut ret = 0;
        let mut pos = 0usize;
        while input.len() - pos >= from_size {
            let (consumed, illegal) = cd.run(&input[pos..], out);
            pos += consumed;
            if !illegal {
                break; // Conversion completed.
            }
            // EILSEQ / EINVAL.
            if flag & (SCONV_TO_UTF8 | SCONV_TO_UTF16) != 0 {
                if flag & SCONV_TO_UTF8 != 0 {
                    out.extend_from_slice(&[0xef, 0xbf, 0xbd]);
                } else if flag & SCONV_TO_UTF16BE != 0 {
                    out.extend_from_slice(&0xFFFDu16.to_be_bytes());
                } else {
                    out.extend_from_slice(&0xFFFDu16.to_le_bytes());
                }
            } else {
                // Skip the illegal input bytes.
                out.push(b'?');
            }
            pos += from_size;
            ret = -1;
            if pos > input.len() {
                // DEVIATION: glibc can report an error after consuming the
                // whole remaining input (UHC 0xA2 0xE8); the C loop then
                // underflows `remaining` and walks off the buffer. Stop here.
                break;
            }
        }
        ret
    }

    /// C: `best_effort_strncat_in_locale` (with `invalid_mbs`).
    fn best_effort_strncat_in_locale(&mut self, out: &mut Vec<u8>, input: &[u8]) -> i32 {
        if self.same {
            out.extend_from_slice(input);
            return self.invalid_mbs(input);
        }
        // DEVIATION: the C loop never decrements `remaining` and so reads up
        // to the first NUL even beyond `length`; the slice bound is used here.
        let mut ret = 0;
        for &b in input {
            if b == 0 {
                break;
            }
            if b > 127 {
                if self.flag & SCONV_TO_UTF8 != 0 {
                    out.extend_from_slice(&[0xef, 0xbf, 0xbd]);
                } else {
                    out.push(b'?');
                }
                ret = -1;
            } else {
                out.push(b);
            }
        }
        ret
    }

    /// C: `invalid_mbs` — would `mbrtowc` reject this string in the locale?
    fn invalid_mbs(&self, s: &[u8]) -> i32 {
        match self.locale {
            Locale::Ascii => {
                if s.iter().take_while(|&&b| b != 0).any(|&b| b > 0x7f) {
                    -1
                } else {
                    0
                }
            }
            Locale::Charset(name) => {
                // A codeset this crate cannot decode behaves like the C locale (ASCII only).
                let mb = crate::mb::MbLocale::new(name);
                let mut p = 0;
                while p < s.len() {
                    if s[p] == 0 {
                        break;
                    }
                    let r = match &mb {
                        Some(m) => m.mbrtowc(&s[p..]),
                        None if s[p] < 0x80 => crate::mb::MbDecode::Ok(s[p] as u32, 1),
                        None => crate::mb::MbDecode::Invalid,
                    };
                    match r {
                        crate::mb::MbDecode::Ok(_, 0) => break,
                        crate::mb::MbDecode::Ok(_, n) => p += n,
                        crate::mb::MbDecode::Invalid => return -1,
                    }
                }
                0
            }
            Locale::Utf8 => {
                let mut p = 0;
                while p < s.len() {
                    if s[p] == 0 {
                        break;
                    }
                    match crate::codec::utf8_decode_pub(&s[p..]) {
                        Some((_, n)) => p += n,
                        None => return -1,
                    }
                }
                0
            }
        }
    }
}

/// C: `mbsnbytes` — strlen limited to `n`.
fn mbsnbytes(p: &[u8]) -> usize {
    p.iter().position(|&b| b == 0).unwrap_or(p.len())
}

/// C: `utf16nbytes` — length up to the first zero 16-bit unit.
fn utf16nbytes(p: &[u8]) -> usize {
    let mut s = 0usize;
    let n = p.len() >> 1;
    while s < n && (p[2 * s] != 0 || p[2 * s + 1] != 0) {
        s += 1;
    }
    s << 1
}

/// C: `strncat_from_utf8_to_utf8`.
fn strncat_from_utf8_to_utf8(out: &mut Vec<u8>, src: &[u8]) -> i32 {
    let mut ret = 0;
    let mut pos = 0usize;
    loop {
        let start = pos;
        let (mut n, mut uc);
        loop {
            let r = utf8_to_unicode(&src[pos..]);
            n = r.0;
            uc = r.1;
            if n <= 0 {
                break;
            }
            pos += n as usize;
        }
        if pos > start {
            out.extend_from_slice(&src[start..pos]);
        }
        if n == 0 {
            return ret;
        }
        // Try decoding a surrogate pair.
        if n == -3 && is_surrogate(uc) {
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
        unicode_to_utf8(out, uc);
    }
}

/// C: `archive_string_append_unicode`.
fn append_unicode(out: &mut Vec<u8>, s: &[u8], flag: u32) -> i32 {
    type Unparse = fn(&mut Vec<u8>, u32);
    type Parse = fn(&[u8]) -> (i32, u32);
    let unparse: Unparse = if flag & SCONV_TO_UTF16BE != 0 {
        unicode_to_utf16be
    } else if flag & SCONV_TO_UTF16LE != 0 {
        unicode_to_utf16le
    } else if flag & SCONV_TO_UTF8 != 0 {
        unicode_to_utf8
    } else if flag & SCONV_FROM_UTF16BE != 0 {
        unicode_to_utf16be
    } else if flag & SCONV_FROM_UTF16LE != 0 {
        unicode_to_utf16le
    } else {
        unicode_to_utf8
    };
    let parse: Parse = if flag & SCONV_FROM_UTF16BE != 0 {
        utf16be_to_unicode
    } else if flag & SCONV_FROM_UTF16LE != 0 {
        utf16le_to_unicode
    } else {
        cesu8_to_unicode
    };
    let mut pos = 0usize;
    let mut ret = 0;
    loop {
        let (mut n, uc) = parse(&s[pos..]);
        if n == 0 {
            break;
        }
        if n < 0 {
            // Use a replaced unicode character.
            n = -n;
            ret = -1;
        }
        pos += n as usize;
        unparse(out, uc);
    }
    ret
}

/// C: `best_effort_strncat_to_utf16`.
fn best_effort_to_utf16(out: &mut Vec<u8>, s: &[u8], be: bool) -> i32 {
    let mut ret = 0;
    for &b in s {
        let mut c = b as u32;
        if c > 127 {
            c = UNICODE_R_CHAR;
            ret = -1;
        }
        unicode_to_utf16(out, c, be);
    }
    ret
}

/// C: `best_effort_strncat_from_utf16`.
fn best_effort_from_utf16(out: &mut Vec<u8>, s: &[u8], be: bool) -> i32 {
    let mut ret = 0;
    let mut pos = 0usize;
    loop {
        let (mut n, uc) = utf16_to_unicode(&s[pos..], be);
        if n == 0 {
            break;
        }
        if n < 0 {
            n = -n;
            ret = -1;
        }
        pos += n as usize;
        if uc > 127 {
            out.push(b'?');
            ret = -1;
        } else {
            out.push(uc as u8);
        }
    }
    ret
}
