//! Port of `libarchive/archive_string.c` (basic strings, locale helpers, multi-string)
//! and `libarchive/archive_string_sprintf.c`.
//!
//! * [`ArchiveString`] / [`ArchiveWString`]: growable byte / wide-char strings.  Like the C
//!   `struct archive_string` the buffer is always followed by a terminating NUL once it has
//!   been allocated, so a pointer to [`ArchiveString::as_bytes`] can be handed to C
//!   (`archive-capi`) as a C string.  `wchar_t` is 32 bit (`u32`) as on LP64 Linux.
//! * [`ArchiveMString`]: the "multistring" (`struct archive_mstring`), holding one of the MBS /
//!   UTF-8 / WCS forms and converting lazily (and transparently) to the others.
//! * Locale: the port does not call into libc.  The "current locale" used by the MBS<->WCS
//!   conversions (`mbrtowc` / `wcrtomb` in C) is a process-wide setting, see [`Locale`].
//!
//! DEVIATION: C reports "errno" side channels (`EILSEQ`, `ENOMEM`) from the conversion
//! helpers.  Allocation failure does not exist here; `EILSEQ` is implied by a `-1` return.
#![allow(
    clippy::too_many_arguments,
    clippy::needless_range_loop,
    clippy::collapsible_if,
    clippy::collapsible_match,
    clippy::while_let_loop,
    clippy::blocks_in_conditions,
    clippy::needless_late_init,
    clippy::should_implement_trait,
    clippy::unnecessary_map_or
)]

#[path = "sconv.rs"]
pub mod sconv;
use self::sconv::StringConv;
use rs_charset::mb::{MbDecode, MbLocale};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

/// Locale model for `mbrtowc`/`wcrtomb` emulation (the `LC_CTYPE` category of the process).
///
/// `Utf8` mimics glibc in a `*.UTF-8` locale (the default for Rust programs); `C` mimics the
/// glibc `C`/`POSIX` locale (7-bit ASCII only); `Charset(name)` mimics a locale whose
/// `nl_langinfo(CODESET)` is the single- or multi-byte charset `name` (`KOI8-R`, `CP1251`,
/// `IBM866`, `EUC-JP`, `SHIFT_JIS`, ...): glibc's `mbrtowc`/`wcrtomb` are then the table
/// conversion between that charset and Unicode (`rs-charset`).  `archive-capi` mirrors the
/// process locale with [`set_locale`] on every entry point; use [`locale_from_codeset`] to turn an
/// `nl_langinfo(CODESET)` string into a `Locale`.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Locale {
    Utf8,
    C,
    /// The locale charset, spelled as `nl_langinfo(CODESET)` returns it (see [`intern_codeset`]).
    Charset(&'static str),
}

const KIND_UTF8: u8 = 0;
const KIND_C: u8 = 1;
const KIND_CHARSET: u8 = 2;

static LOCALE: AtomicU8 = AtomicU8::new(KIND_UTF8);

/// The state behind `Locale::Charset`: the codeset name and its multibyte tables (`None` when
/// `rs-charset` does not implement the charset; it then behaves like the C locale).
static CHARSET: RwLock<(&'static str, Option<MbLocale>)> = RwLock::new(("UTF-8", None));

/// Distinct codeset names seen so far (they are kept for the life of the process).
static CODESETS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

/// A `'static` copy of a codeset name (each distinct name is allocated once).
pub fn intern_codeset(name: &str) -> &'static str {
    let mut g = CODESETS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&s) = g.iter().find(|&&s| s == name) {
        return s;
    }
    let s: &'static str = Box::leak(name.to_string().into_boxed_str());
    g.push(s);
    s
}

/// The `Locale` of a process whose `nl_langinfo(CODESET)` is `codeset`.
pub fn locale_from_codeset(codeset: &str) -> Locale {
    let up = codeset.to_ascii_uppercase();
    match up.as_str() {
        "UTF-8" | "UTF8" => Locale::Utf8,
        "ANSI_X3.4-1968" | "ANSI_X3.4-1986" | "US-ASCII" | "ASCII" | "646" | "" => Locale::C,
        _ => Locale::Charset(intern_codeset(codeset)),
    }
}

/// The `Locale` selected by a `setlocale` name such as `ru_RU.KOI8-R`, `ja_JP.eucJP@modifier`,
/// `C` or `POSIX`.  The codeset is the part after the first `.` (up to `@`); names without one
/// are taken as UTF-8.  This is a name-based approximation for pure-Rust users; the C ABI layer
/// asks libc for the real codeset instead.
pub fn locale_from_name(name: &str) -> Locale {
    if name.is_empty() || name == "C" || name == "POSIX" {
        return Locale::C;
    }
    let base = name.split('@').next().unwrap_or(name);
    match base.split_once('.') {
        Some((_, cs)) if !cs.is_empty() => locale_from_codeset(cs),
        _ => Locale::Utf8,
    }
}

/// The locale named by the environment, resolved like `setlocale(LC_CTYPE, "")`
/// (`LC_ALL`, then `LC_CTYPE`, then `LANG`; see [`locale_from_name`]).
pub fn locale_from_env() -> Locale {
    for var in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                return locale_from_name(&v);
            }
        }
    }
    Locale::C
}

/// Select the locale model used by the MBS/WCS conversion helpers.
pub fn set_locale(l: Locale) {
    match l {
        Locale::Utf8 => LOCALE.store(KIND_UTF8, Ordering::Relaxed),
        Locale::C => LOCALE.store(KIND_C, Ordering::Relaxed),
        Locale::Charset(name) => {
            let mb = MbLocale::new(name);
            *CHARSET.write().unwrap_or_else(|e| e.into_inner()) = (name, mb);
            LOCALE.store(KIND_CHARSET, Ordering::Relaxed);
        }
    }
}

/// Currently selected locale model.
pub fn locale() -> Locale {
    match LOCALE.load(Ordering::Relaxed) {
        KIND_C => Locale::C,
        KIND_CHARSET => Locale::Charset(CHARSET.read().unwrap_or_else(|e| e.into_inner()).0),
        _ => Locale::Utf8,
    }
}

/// `nl_langinfo(CODESET)` of the current locale model (`default_iconv_charset("")`).
pub fn locale_charset() -> &'static str {
    match locale() {
        Locale::Utf8 => "UTF-8",
        Locale::C => "ANSI_X3.4-1968",
        Locale::Charset(n) => n,
    }
}

/// `rs-charset`'s view of the current locale (for `Converter::with_locale`).
pub(crate) fn rs_locale() -> rs_charset::Locale {
    match locale() {
        Locale::Utf8 => rs_charset::Locale::Utf8,
        Locale::C => rs_charset::Locale::Ascii,
        Locale::Charset(n) => rs_charset::Locale::Charset(n),
    }
}

/// Result of an `mbrtowc` emulation step.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Mbr {
    /// Decoded one wide char, consuming `n` bytes (`n == 0` for a NUL).
    Ok(u32, usize),
    /// `(size_t)-1` (EILSEQ).
    Invalid,
    /// `(size_t)-2` (incomplete sequence).
    Incomplete,
}

/// Emulates glibc `mbrtowc` on `s` (non-empty) in the current locale model.
pub(crate) fn mbrtowc(s: &[u8]) -> Mbr {
    let b0 = s[0];
    if b0 == 0 {
        return Mbr::Ok(0, 0);
    }
    let kind = LOCALE.load(Ordering::Relaxed);
    if kind == KIND_CHARSET {
        return mbrtowc_charset(s);
    }
    if b0 < 0x80 {
        return Mbr::Ok(b0 as u32, 1);
    }
    if kind == KIND_C {
        return Mbr::Invalid;
    }
    // glibc UTF-8: up to 6 byte forms (31 bit), no overlong forms, no surrogates.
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

/// `mbrtowc` in a `Locale::Charset` locale (the table conversion of the locale's charset).
fn mbrtowc_charset(s: &[u8]) -> Mbr {
    let g = CHARSET.read().unwrap_or_else(|e| e.into_inner());
    match &g.1 {
        Some(mb) => match mb.mbrtowc(s) {
            MbDecode::Ok(wc, n) => Mbr::Ok(wc, n),
            MbDecode::Invalid => Mbr::Invalid,
        },
        // A charset `rs-charset` lacks behaves like the C locale.
        None if s[0] < 0x80 => Mbr::Ok(s[0] as u32, 1),
        None => Mbr::Invalid,
    }
}

/// `wcrtomb` in a `Locale::Charset` locale.
fn wcrtomb_charset(wc: u32, out: &mut [u8; 8]) -> Option<usize> {
    let g = CHARSET.read().unwrap_or_else(|e| e.into_inner());
    match &g.1 {
        Some(mb) => mb.wcrtomb(wc, out),
        None if wc < 0x80 => {
            out[0] = wc as u8;
            Some(1)
        }
        None => None,
    }
}

/// Emulates glibc `wcrtomb`; `None` means EILSEQ.
pub(crate) fn wcrtomb(wc: u32, out: &mut [u8; 8]) -> Option<usize> {
    let kind = LOCALE.load(Ordering::Relaxed);
    if kind == KIND_CHARSET {
        return wcrtomb_charset(wc, out);
    }
    if wc < 0x80 {
        out[0] = wc as u8;
        return Some(1);
    }
    if kind == KIND_C {
        return None;
    }
    if wc >= 0x8000_0000 || (0xD800..=0xDFFF).contains(&wc) {
        return None;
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
    Some(n)
}

static NUL8: [u8; 1] = [0];
static NUL32: [u32; 1] = [0];

// ---------------------------------------------------------------------------------------------
// ArchiveString
// ---------------------------------------------------------------------------------------------

/// Growable byte string (`struct archive_string`).
///
/// Invariant: `buf` is empty ("never allocated", `s == NULL` in C) or `buf.len() == length + 1`
/// with `buf[length] == 0`.
#[derive(Clone, Default, Debug)]
pub struct ArchiveString {
    buf: Vec<u8>,
    /// Modelled `buffer_length` of the C struct (growth policy of `archive_string_ensure`).
    blen: usize,
}

impl PartialEq for ArchiveString {
    fn eq(&self, other: &Self) -> bool {
        self.buf == other.buf
    }
}
impl Eq for ArchiveString {}
impl std::hash::Hash for ArchiveString {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.buf.hash(state);
    }
}

impl ArchiveString {
    /// `archive_string_init`.
    pub const fn new() -> Self {
        ArchiveString {
            buf: Vec::new(),
            blen: 0,
        }
    }

    /// New string holding a copy of `b` (embedded NULs are kept, like `archive_array_append`).
    pub fn from_bytes(b: &[u8]) -> Self {
        let mut s = ArchiveString::new();
        s.append(b);
        s
    }

    /// `archive_strlen`.
    pub fn len(&self) -> usize {
        self.buf.len().saturating_sub(1)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `true` once storage has been allocated (`as->s != NULL`).
    pub fn is_allocated(&self) -> bool {
        !self.buf.is_empty()
    }

    /// The string contents (without the terminating NUL).
    pub fn as_bytes(&self) -> &[u8] {
        if self.buf.is_empty() {
            // Point at a static NUL so that "the byte after the slice is 0" always holds.
            return &NUL8[..0];
        }
        let n = self.len();
        &self.buf[..n]
    }

    /// The contents including the terminating NUL (`&[0]` when never allocated).
    pub fn as_bytes_with_nul(&self) -> &[u8] {
        if self.buf.is_empty() {
            &[0]
        } else {
            &self.buf
        }
    }

    /// Lossy UTF-8 view, for messages.
    pub fn to_string_lossy(&self) -> String {
        String::from_utf8_lossy(self.as_bytes()).into_owned()
    }

    /// `archive_string_empty`: set the length to zero, keeping the storage.
    pub fn empty(&mut self) {
        if !self.buf.is_empty() {
            self.buf.clear();
            self.buf.push(0);
        }
    }

    /// Shorten to `len` bytes (no-op if already shorter).
    pub fn truncate(&mut self, len: usize) {
        if len < self.len() {
            self.buf.truncate(len);
            self.buf.push(0);
        }
    }

    /// `archive_string_free`.
    pub fn free(&mut self) {
        self.buf = Vec::new();
        self.blen = 0;
    }

    /// `archive_string_ensure`: make sure the allocation is non-empty and has room for `s` bytes
    /// in total (including the NUL).
    pub fn ensure(&mut self, s: usize) -> &mut Self {
        if !self.buf.is_empty() && s <= self.blen {
            return self;
        }
        // C: the growth policy of `archive_string_ensure`.
        let mut new_length = if self.blen < 32 {
            32
        } else if self.blen < 8192 {
            self.blen + self.blen
        } else {
            self.blen + self.blen / 4
        };
        if new_length < s {
            new_length = s;
        }
        if self.buf.is_empty() {
            self.buf.push(0);
        }
        if new_length > self.buf.len() {
            self.buf.reserve(new_length - self.buf.len());
        }
        self.blen = new_length;
        self
    }

    /// `buffer_length` of the C struct (0 while never allocated).
    pub fn buffer_length(&self) -> usize {
        self.blen
    }

    /// `archive_array_append`: append raw bytes (NULs allowed).
    pub fn append(&mut self, p: &[u8]) -> &mut Self {
        self.ensure(self.len() + p.len() + 1);
        self.buf.pop();
        self.buf.extend_from_slice(p);
        self.buf.push(0);
        self
    }

    /// `archive_strncat`: append at most `n` bytes of `p`, stopping at the first NUL.
    pub fn strncat(&mut self, p: &[u8], n: usize) -> &mut Self {
        let lim = n.min(p.len());
        let s = p[..lim].iter().position(|&c| c == 0).unwrap_or(lim);
        self.append(&p[..s])
    }

    /// `archive_strcat`.
    pub fn strcat(&mut self, p: &[u8]) -> &mut Self {
        self.strncat(p, 0x100_0000)
    }

    /// `archive_strncpy`.
    pub fn strncpy(&mut self, p: &[u8], n: usize) -> &mut Self {
        self.empty();
        self.strncat(p, n)
    }

    /// `archive_strcpy`.
    pub fn strcpy(&mut self, p: &[u8]) -> &mut Self {
        self.strncpy(p, p.len())
    }

    /// `archive_strappend_char`.
    pub fn strappend_char(&mut self, c: u8) -> &mut Self {
        self.append(&[c])
    }

    /// `archive_string_concat`.
    pub fn concat(&mut self, src: &ArchiveString) {
        self.append(src.as_bytes());
    }

    /// `archive_string_copy`.
    pub fn copy_from(&mut self, src: &ArchiveString) {
        self.empty();
        self.concat(src);
    }

    /// `archive_string_dirname`: equivalent to dirname(3), in place.
    pub fn dirname(&mut self) -> &mut Self {
        let mut len = self.len();
        // strip trailing separators
        while len > 1 && self.buf[len - 1] == b'/' {
            len -= 1;
        }
        // strip final component
        while len > 0 && self.buf[len - 1] != b'/' {
            len -= 1;
        }
        // empty path -> cwd
        if len == 0 {
            self.truncate(0);
            return self.strcat(b".");
        }
        // strip separator(s)
        while len > 1 && self.buf[len - 1] == b'/' {
            len -= 1;
        }
        self.truncate(len);
        self
    }

    /// `archive_string_append_from_wcs`: translate a wide string to the current locale
    /// multibyte encoding and append.  Returns -1 if a character could not be converted (it is
    /// replaced by `?`).
    pub fn append_from_wcs(&mut self, w: &[u32]) -> i32 {
        let mut ret = 0;
        let mut tmp = [0u8; 8];
        self.ensure(self.len() + w.len() + 1);
        for &wc in w {
            if wc == 0 {
                break;
            }
            match wcrtomb(wc, &mut tmp) {
                Some(n) => {
                    self.append(&tmp[..n]);
                }
                None => {
                    self.append(b"?");
                    ret = -1;
                }
            }
        }
        ret
    }

    /// `archive_strncat_l`.  `sc == None` copies.  Returns 0 on success, -1 on a conversion
    /// failure (the string still receives a best-effort result).
    pub fn strncat_l(&mut self, p: &[u8], n: usize, sc: Option<&StringConv>) -> i32 {
        sconv::archive_strncat_l(self, p, n, sc)
    }

    /// `archive_strncpy_l`.
    pub fn strncpy_l(&mut self, p: &[u8], n: usize, sc: Option<&StringConv>) -> i32 {
        self.empty();
        self.strncat_l(p, n, sc)
    }

    /// `archive_strcpy_l`.
    pub fn strcpy_l(&mut self, p: &[u8], sc: Option<&StringConv>) -> i32 {
        self.strncpy_l(p, p.len(), sc)
    }

    /// `archive_string_sprintf` / `archive_string_vsprintf` (appends).  Implements the same small
    /// printf subset as the C: `%%`, `%c`, `%d`, `%s`, `%S`, `%o`, `%u`, `%x`, `%X` with the
    /// `l`, `ll`, `j`, `z` length modifiers.  Arguments are supplied explicitly in `args`.
    pub fn sprintf(&mut self, fmt: &[u8], args: &[FmtArg<'_>]) {
        archive_string_vsprintf(self, fmt, args)
    }

    /// Replace the contents by the bytes of `s` wholesale (internal helper for sibling modules).
    #[allow(dead_code)]
    pub(crate) fn set_bytes(&mut self, b: &[u8]) {
        self.empty();
        self.append(b);
    }
}

impl From<&str> for ArchiveString {
    fn from(s: &str) -> Self {
        ArchiveString::from_bytes(s.as_bytes())
    }
}

impl From<&[u8]> for ArchiveString {
    fn from(s: &[u8]) -> Self {
        ArchiveString::from_bytes(s)
    }
}

// ---------------------------------------------------------------------------------------------
// ArchiveWString
// ---------------------------------------------------------------------------------------------

/// Growable wide-character string (`struct archive_wstring`, `wchar_t` = 32 bit).
///
/// Same layout invariant as [`ArchiveString`] (trailing 0 once allocated).
#[derive(Clone, Default, Debug)]
pub struct ArchiveWString {
    buf: Vec<u32>,
    /// Modelled `buffer_length` (in bytes) of the C struct.
    blen: usize,
}

impl PartialEq for ArchiveWString {
    fn eq(&self, other: &Self) -> bool {
        self.buf == other.buf
    }
}
impl Eq for ArchiveWString {}
impl std::hash::Hash for ArchiveWString {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.buf.hash(state);
    }
}

impl ArchiveWString {
    pub const fn new() -> Self {
        ArchiveWString {
            buf: Vec::new(),
            blen: 0,
        }
    }

    pub fn from_slice(w: &[u32]) -> Self {
        let mut s = ArchiveWString::new();
        s.append(w);
        s
    }

    pub fn from_str(s: &str) -> Self {
        let v: Vec<u32> = s.chars().map(|c| c as u32).collect();
        ArchiveWString::from_slice(&v)
    }

    pub fn len(&self) -> usize {
        self.buf.len().saturating_sub(1)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_allocated(&self) -> bool {
        !self.buf.is_empty()
    }

    pub fn as_slice(&self) -> &[u32] {
        if self.buf.is_empty() {
            return &NUL32[..0];
        }
        let n = self.len();
        &self.buf[..n]
    }

    pub fn as_slice_with_nul(&self) -> &[u32] {
        if self.buf.is_empty() {
            &[0]
        } else {
            &self.buf
        }
    }

    pub fn empty(&mut self) {
        if !self.buf.is_empty() {
            self.buf.clear();
            self.buf.push(0);
        }
    }

    pub fn truncate(&mut self, len: usize) {
        if len < self.len() {
            self.buf.truncate(len);
            self.buf.push(0);
        }
    }

    pub fn free(&mut self) {
        self.buf = Vec::new();
        self.blen = 0;
    }

    /// `archive_wstring_ensure`: `archive_string_ensure(s * sizeof(wchar_t))`, so the modelled
    /// `buffer_length` counts bytes.
    pub fn ensure(&mut self, s: usize) -> &mut Self {
        let s = s.wrapping_mul(4);
        if !self.buf.is_empty() && s <= self.blen {
            return self;
        }
        let mut new_length = if self.blen < 32 {
            32
        } else if self.blen < 8192 {
            self.blen + self.blen
        } else {
            self.blen + self.blen / 4
        };
        if new_length < s {
            new_length = s;
        }
        if self.buf.is_empty() {
            self.buf.push(0);
        }
        let wide = new_length.div_ceil(4);
        if wide > self.buf.len() {
            self.buf.reserve(wide - self.buf.len());
        }
        self.blen = new_length;
        self
    }

    /// `buffer_length` of the C struct, in bytes.
    pub fn buffer_length(&self) -> usize {
        self.blen
    }

    /// `archive_wstring_append` (raw, NULs allowed).
    pub fn append(&mut self, p: &[u32]) -> &mut Self {
        self.ensure(self.len() + p.len() + 1);
        self.buf.pop();
        self.buf.extend_from_slice(p);
        self.buf.push(0);
        self
    }

    /// `archive_wstrncat`.
    pub fn wstrncat(&mut self, p: &[u32], n: usize) -> &mut Self {
        let lim = n.min(p.len());
        let s = p[..lim].iter().position(|&c| c == 0).unwrap_or(lim);
        self.append(&p[..s])
    }

    /// `archive_wstrcat`.
    pub fn wstrcat(&mut self, p: &[u32]) -> &mut Self {
        self.wstrncat(p, 0x100_0000)
    }

    /// `archive_wstrncpy`.
    pub fn wstrncpy(&mut self, p: &[u32], n: usize) -> &mut Self {
        self.empty();
        self.wstrncat(p, n)
    }

    /// `archive_wstrcpy`.
    pub fn wstrcpy(&mut self, p: &[u32]) -> &mut Self {
        self.wstrncpy(p, p.len())
    }

    /// `archive_wstrappend_wchar`.
    pub fn wstrappend_wchar(&mut self, c: u32) -> &mut Self {
        self.append(&[c])
    }

    pub fn concat(&mut self, src: &ArchiveWString) {
        self.append(src.as_slice());
    }

    pub fn copy_from(&mut self, src: &ArchiveWString) {
        self.empty();
        self.concat(src);
    }

    /// `archive_wstring_append_from_mbs`: translate the current-locale multibyte string `p`
    /// (up to its length or the first NUL) and append.  Returns -1 on an invalid sequence
    /// (conversion stops there).
    pub fn append_from_mbs(&mut self, p: &[u8]) -> i32 {
        let mut ret = 0;
        let mut i = 0;
        self.ensure(self.len() + p.len() + 1);
        while i < p.len() && p[i] != 0 {
            match mbrtowc(&p[i..]) {
                Mbr::Invalid | Mbr::Incomplete => {
                    ret = -1;
                    break;
                }
                Mbr::Ok(wc, n) => {
                    if n == 0 || n > p.len() - i {
                        break;
                    }
                    self.buf_push(wc);
                    i += n;
                }
            }
        }
        if self.buf.is_empty() {
            self.buf.push(0);
        }
        ret
    }

    fn buf_push(&mut self, wc: u32) {
        if self.buf.is_empty() {
            self.buf.push(0);
        }
        self.buf.pop();
        self.buf.push(wc);
        self.buf.push(0);
    }

    /// Lossy conversion to a Rust string (for messages).
    pub fn to_string_lossy(&self) -> String {
        self.as_slice()
            .iter()
            .map(|&c| char::from_u32(c).unwrap_or('\u{FFFD}'))
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// sprintf
// ---------------------------------------------------------------------------------------------

/// One argument for [`ArchiveString::sprintf`].
#[derive(Copy, Clone, Debug)]
pub enum FmtArg<'a> {
    /// Signed integer (`%d`, `%c`).
    Int(i64),
    /// Unsigned integer (`%o`, `%u`, `%x`, `%X`).
    Uint(u64),
    /// Narrow string for `%s`; `None` prints `(null)`.
    Str(Option<&'a [u8]>),
    /// Wide string for `%ls`, `%lls`, `%S`; `None` prints `(null)`.
    WStr(Option<&'a [u32]>),
}

impl FmtArg<'_> {
    fn as_i64(&self) -> i64 {
        match *self {
            FmtArg::Int(v) => v,
            FmtArg::Uint(v) => v as i64,
            _ => 0,
        }
    }
    fn as_u64(&self) -> u64 {
        match *self {
            FmtArg::Int(v) => v as u64,
            FmtArg::Uint(v) => v,
            _ => 0,
        }
    }
}

fn append_uint(as_: &mut ArchiveString, d: u64, base: u64) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    if d >= base {
        append_uint(as_, d / base, base);
    }
    as_.strappend_char(DIGITS[(d % base) as usize]);
}

fn append_int(as_: &mut ArchiveString, d: i64, base: u64) {
    let ud;
    if d < 0 {
        as_.strappend_char(b'-');
        ud = if d == i64::MIN {
            i64::MAX as u64 + 1
        } else {
            (-d) as u64
        };
    } else {
        ud = d as u64;
    }
    append_uint(as_, ud, base);
}

/// C: libarchive/archive_string_sprintf.c `archive_string_vsprintf`.
fn archive_string_vsprintf(as_: &mut ArchiveString, fmt: &[u8], args: &[FmtArg<'_>]) {
    as_.ensure(64);
    let mut ai = 0usize;
    let next_arg = |ai: &mut usize| -> Option<FmtArg<'_>> {
        let a = args.get(*ai).copied();
        *ai += 1;
        a
    };
    let at = |i: usize| -> u8 { fmt.get(i).copied().unwrap_or(0) };
    let mut p = 0usize;
    while at(p) != 0 {
        let saved_p = p;
        if at(p) != b'%' {
            as_.strappend_char(at(p));
            p += 1;
            continue;
        }
        p += 1;
        let mut long_flag = 0u8;
        match at(p) {
            b'l' => {
                if at(p + 1) == b'l' {
                    long_flag = b'L';
                    p += 2;
                } else {
                    long_flag = b'l';
                    p += 1;
                }
            }
            b'j' | b'z' => {
                long_flag = at(p);
                p += 1;
            }
            _ => {}
        }
        match at(p) {
            b'%' => {
                as_.strappend_char(b'%');
            }
            b'c' => {
                let s = next_arg(&mut ai).map(|a| a.as_i64()).unwrap_or(0);
                as_.strappend_char(s as i32 as u8);
            }
            b'd' => {
                let a = next_arg(&mut ai);
                let v = a.map(|a| a.as_i64()).unwrap_or(0);
                let s = if long_flag == 0 { v as i32 as i64 } else { v };
                append_int(as_, s, 10);
            }
            b's' => match long_flag {
                b'l' | b'L' => {
                    let pw = match next_arg(&mut ai) {
                        Some(FmtArg::WStr(w)) => w,
                        _ => None,
                    };
                    append_wide_arg(as_, pw);
                }
                _ => {
                    let p2 = match next_arg(&mut ai) {
                        Some(FmtArg::Str(s)) => s,
                        _ => None,
                    };
                    as_.strcat(p2.unwrap_or(b"(null)"));
                }
            },
            b'S' => {
                let pw = match next_arg(&mut ai) {
                    Some(FmtArg::WStr(w)) => w,
                    _ => None,
                };
                append_wide_arg(as_, pw);
            }
            c @ (b'o' | b'u' | b'x' | b'X') => {
                let a = next_arg(&mut ai);
                let v = a.map(|a| a.as_u64()).unwrap_or(0);
                let u = if long_flag == 0 { v as u32 as u64 } else { v };
                match c {
                    b'o' => append_uint(as_, u, 8),
                    b'u' => append_uint(as_, u, 10),
                    _ => append_uint(as_, u, 16),
                }
            }
            _ => {
                // Rewind and print the initial '%' literally.
                p = saved_p;
                as_.strappend_char(at(p));
            }
        }
        p += 1;
    }
}

fn append_wide_arg(as_: &mut ArchiveString, pw: Option<&[u32]>) {
    const NULLW: [u32; 6] = [0x28, 0x6e, 0x75, 0x6c, 0x6c, 0x29];
    let w = pw.unwrap_or(&NULLW);
    let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    as_.append_from_wcs(&w[..end]);
}

// ---------------------------------------------------------------------------------------------
// ArchiveMString
// ---------------------------------------------------------------------------------------------

/// `AES_SET_*` bitmap values of `struct archive_mstring` (for API completeness).
pub const AES_SET_MBS: i32 = 1;
pub const AES_SET_UTF8: i32 = 2;
pub const AES_SET_WCS: i32 = 4;

#[derive(Clone, Debug, Default)]
enum Src {
    #[default]
    None,
    Mbs(ArchiveString),
    Utf8(ArchiveString),
    Wcs(ArchiveWString),
}

/// Multistring: remembers the form it was set in and converts lazily to the others.
///
/// Observable behaviour matches C's `archive_mstring_*`: the stored form is returned
/// verbatim; other forms are derived through the locale / UTF-8 conversions with the same
/// failure semantics (the `i32` of the `get_*` functions is the C return value and the
/// `Option` is what C stores in `*p`).
#[derive(Debug, Default)]
pub struct ArchiveMString {
    src: Src,
    d_mbs: OnceLock<(i32, ArchiveString)>,
    d_utf8: OnceLock<(i32, ArchiveString)>,
    d_wcs: OnceLock<(i32, ArchiveWString)>,
}

impl Clone for ArchiveMString {
    /// `archive_mstring_copy`.
    fn clone(&self) -> Self {
        ArchiveMString {
            src: self.src.clone(),
            d_mbs: OnceLock::new(),
            d_utf8: OnceLock::new(),
            d_wcs: OnceLock::new(),
        }
    }
}

impl ArchiveMString {
    pub fn new() -> Self {
        Self::default()
    }

    fn reset(&mut self, src: Src) {
        self.src = src;
        self.d_mbs = OnceLock::new();
        self.d_utf8 = OnceLock::new();
        self.d_wcs = OnceLock::new();
    }

    /// `archive_mstring_clean`.
    pub fn clean(&mut self) {
        self.reset(Src::None);
    }

    /// `aes_set != 0`: a value has been stored.
    pub fn is_set(&self) -> bool {
        !matches!(self.src, Src::None)
    }

    /// `archive_mstring_copy`.
    pub fn copy_from(&mut self, src: &ArchiveMString) {
        self.reset(src.src.clone());
    }

    /// `archive_mstring_get_mbs`.
    pub fn get_mbs(&self) -> (i32, Option<&[u8]>) {
        let (r, s) = self.get_mbs_str();
        (r, s.map(|s| s.as_bytes()))
    }

    pub(crate) fn get_mbs_str(&self) -> (i32, Option<&ArchiveString>) {
        match &self.src {
            Src::Mbs(s) => (0, Some(s)),
            Src::None => (0, None),
            Src::Wcs(w) => {
                let (r, s) = self.d_mbs.get_or_init(|| {
                    let mut m = ArchiveString::new();
                    let r = m.append_from_wcs(w.as_slice());
                    (r, m)
                });
                (*r, Some(s))
            }
            Src::Utf8(u) => {
                let (r, s) = self.d_mbs.get_or_init(|| {
                    let mut m = ArchiveString::new();
                    let sc = match StringConv::from_charset("UTF-8", true) {
                        Ok(sc) => sc,
                        Err(_) => return (-1, m),
                    };
                    let r = m.strncpy_l(u.as_bytes(), u.len(), Some(&sc));
                    (r, m)
                });
                (*r, Some(s))
            }
        }
    }

    /// `archive_mstring_get_utf8`.
    pub fn get_utf8(&self) -> (i32, Option<&[u8]>) {
        let (r, s) = self.get_utf8_str();
        (r, s.map(|s| s.as_bytes()))
    }

    pub(crate) fn get_utf8_str(&self) -> (i32, Option<&ArchiveString>) {
        match &self.src {
            Src::Utf8(s) => return (0, Some(s)),
            Src::None => return (0, None),
            _ => {}
        }
        // Try converting WCS to MBS first if MBS does not exist yet; MBS only counts if the
        // conversion fully succeeded.
        let mbs: &ArchiveString = match &self.src {
            Src::Mbs(m) => m,
            _ => match self.get_mbs_str() {
                (0, Some(m)) => m,
                _ => return (0, None),
            },
        };
        let (r, s) = self.d_utf8.get_or_init(|| {
            let mut u = ArchiveString::new();
            let sc = match StringConv::to_charset("UTF-8", true) {
                Ok(sc) => sc,
                Err(_) => return (-1, u),
            };
            let r = u.strncpy_l(mbs.as_bytes(), mbs.len(), Some(&sc));
            (r, u)
        });
        if *r == 0 {
            (0, Some(s))
        } else {
            (-1, None)
        }
    }

    /// `archive_mstring_get_wcs`.
    pub fn get_wcs(&self) -> (i32, Option<&[u32]>) {
        let (r, s) = self.get_wcs_str();
        (r, s.map(|s| s.as_slice()))
    }

    pub(crate) fn get_wcs_str(&self) -> (i32, Option<&ArchiveWString>) {
        match &self.src {
            Src::Wcs(w) => return (0, Some(w)),
            Src::None => return (0, None),
            _ => {}
        }
        let mbs: &ArchiveString = match &self.src {
            Src::Mbs(m) => m,
            _ => match self.get_mbs_str() {
                (0, Some(m)) => m,
                _ => return (0, None),
            },
        };
        let (r, w) = self.d_wcs.get_or_init(|| {
            let mut w = ArchiveWString::new();
            let r = w.append_from_mbs(mbs.as_bytes());
            (r, w)
        });
        if *r == 0 {
            (0, Some(w))
        } else {
            (-1, None)
        }
    }

    /// `archive_mstring_get_mbs_l`: MBS form translated to the charset of `sc` (`None` = no
    /// conversion).  The returned status is 0 or -1; the string is returned even on failure.
    pub fn get_mbs_l(&self, sc: Option<&StringConv>) -> (i32, Option<std::borrow::Cow<'_, [u8]>>) {
        use std::borrow::Cow;
        // If there is not an MBS form but there is a WCS or UTF8 form, try converting with the
        // native locale first (errors ignored); only a fully converted MBS is used.
        let mbs: &ArchiveString = match &self.src {
            Src::Mbs(m) => m,
            Src::None => return (0, None),
            _ => match self.get_mbs_str() {
                (0, Some(m)) => m,
                _ => return (0, None),
            },
        };
        match sc {
            None => (0, Some(Cow::Borrowed(mbs.as_bytes()))),
            Some(sc) => {
                let mut out = ArchiveString::new();
                let r = out.strncpy_l(mbs.as_bytes(), mbs.len(), Some(sc));
                (r, Some(Cow::Owned(out.as_bytes().to_vec())))
            }
        }
    }

    /// `archive_mstring_copy_mbs` (`None` clears).
    pub fn copy_mbs(&mut self, mbs: Option<&[u8]>) -> i32 {
        match mbs {
            None => {
                self.reset(Src::None);
                0
            }
            Some(m) => self.copy_mbs_len(Some(m), m.len()),
        }
    }

    /// `archive_mstring_copy_mbs_len`.
    pub fn copy_mbs_len(&mut self, mbs: Option<&[u8]>, len: usize) -> i32 {
        match mbs {
            None => {
                self.reset(Src::None);
            }
            Some(m) => {
                let mut s = ArchiveString::new();
                s.strncpy(m, len);
                self.reset(Src::Mbs(s));
            }
        }
        0
    }

    /// `archive_mstring_copy_utf8`; returns `strlen(utf8)` like C (0 for `None`).
    pub fn copy_utf8(&mut self, utf8: Option<&[u8]>) -> i32 {
        match utf8 {
            None => {
                self.reset(Src::None);
                0
            }
            Some(u) => {
                let mut s = ArchiveString::new();
                s.strncpy(u, u.len());
                let n = s.len() as i32;
                self.reset(Src::Utf8(s));
                n
            }
        }
    }

    /// `archive_mstring_copy_wcs`.
    pub fn copy_wcs(&mut self, wcs: Option<&[u32]>) -> i32 {
        match wcs {
            None => {
                self.reset(Src::None);
                0
            }
            Some(w) => self.copy_wcs_len(Some(w), w.len()),
        }
    }

    /// `archive_mstring_copy_wcs_len`.
    pub fn copy_wcs_len(&mut self, wcs: Option<&[u32]>, len: usize) -> i32 {
        match wcs {
            None => self.reset(Src::None),
            Some(w) => {
                let mut s = ArchiveWString::new();
                s.wstrncpy(w, len);
                self.reset(Src::Wcs(s));
            }
        }
        0
    }

    /// `archive_mstring_copy_mbs_len_l`: store `mbs` converted from the charset of `sc` into the
    /// current locale.  On failure the string is left unset and -1 is returned.
    pub fn copy_mbs_len_l(
        &mut self,
        mbs: Option<&[u8]>,
        len: usize,
        sc: Option<&StringConv>,
    ) -> i32 {
        let m = match mbs {
            None => {
                self.reset(Src::None);
                return 0;
            }
            Some(m) => m,
        };
        let mut s = ArchiveString::new();
        let r = s.strncpy_l(m, len, sc);
        if r == 0 {
            self.reset(Src::Mbs(s));
        } else {
            self.reset(Src::None);
        }
        r
    }

    /// `archive_mstring_update_utf8`: store `utf8` and eagerly verify that the MBS and WCS forms
    /// can be derived; returns -1 if any conversion fails (the UTF-8 form stays stored).
    pub fn update_utf8(&mut self, utf8: Option<&[u8]>) -> i32 {
        let u = match utf8 {
            None => {
                self.reset(Src::None);
                return 0;
            }
            Some(u) => u,
        };
        let mut s = ArchiveString::new();
        s.strcpy(u);
        self.reset(Src::Utf8(s));
        let (r, _) = self.get_mbs_str();
        if r != 0 {
            return -1;
        }
        // Try converting MBS to WCS.
        let mbs = self.d_mbs.get().map(|(_, m)| m.as_bytes()).unwrap_or(b"");
        let mut w = ArchiveWString::new();
        if w.append_from_mbs(mbs) != 0 {
            return -1;
        }
        // C stores the WCS form too (`aes_set |= AES_SET_WCS`).
        let _ = self.d_wcs.set((0, w));
        0
    }

    /// The forms that are currently valid (C: the `AES_SET_MBS` / `AES_SET_UTF8` / `AES_SET_WCS`
    /// bits of `aes_set` and the strings they guard): the stored form plus every form derived
    /// from it by a conversion that fully succeeded.
    pub fn forms(&self) -> MStringForms<'_> {
        fn ok(c: &OnceLock<(i32, ArchiveString)>) -> Option<&ArchiveString> {
            c.get()
                .and_then(|(r, s)| if *r == 0 { Some(s) } else { None })
        }
        MStringForms {
            mbs: match &self.src {
                Src::Mbs(s) => Some(s),
                _ => ok(&self.d_mbs),
            },
            utf8: match &self.src {
                Src::Utf8(s) => Some(s),
                _ => ok(&self.d_utf8),
            },
            wcs: match &self.src {
                Src::Wcs(w) => Some(w),
                _ => self
                    .d_wcs
                    .get()
                    .and_then(|(r, w)| if *r == 0 { Some(w) } else { None }),
            },
        }
    }
}

/// The valid forms of an [`ArchiveMString`], see [`ArchiveMString::forms`].
#[derive(Debug, Clone, Copy)]
pub struct MStringForms<'a> {
    pub mbs: Option<&'a ArchiveString>,
    pub utf8: Option<&'a ArchiveString>,
    pub wcs: Option<&'a ArchiveWString>,
}

#[cfg(test)]
mod locale_name_tests {
    use super::*;

    #[test]
    fn codeset_to_locale() {
        assert_eq!(locale_from_codeset("UTF-8"), Locale::Utf8);
        assert_eq!(locale_from_codeset("ANSI_X3.4-1968"), Locale::C);
        match locale_from_codeset("KOI8-R") {
            Locale::Charset(n) => assert_eq!(n, "KOI8-R"),
            l => panic!("{l:?}"),
        }
        // Interned: the same name yields the same allocation.
        let (a, b) = (intern_codeset("IBM866"), intern_codeset("IBM866"));
        assert!(std::ptr::eq(a, b));
    }

    #[test]
    fn setlocale_name_to_locale() {
        assert_eq!(locale_from_name("C"), Locale::C);
        assert_eq!(locale_from_name("POSIX"), Locale::C);
        assert_eq!(locale_from_name("en_US.UTF-8"), Locale::Utf8);
        assert_eq!(locale_from_name("de_DE.utf8@euro"), Locale::Utf8);
        assert_eq!(
            locale_from_name("ja_JP.eucJP"),
            Locale::Charset(intern_codeset("eucJP"))
        );
    }
}
