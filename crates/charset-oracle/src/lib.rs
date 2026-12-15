//! Dev-only oracle for `rs-charset`.
//!
//! Two things live here:
//!
//! * a minimal safe wrapper over glibc `iconv(3)` (used by the table generator
//!   and by the differential tests), and
//! * a wrapper over the *pinned, unmodified* libarchive `archive_string.c`
//!   (compiled from the read-only oracle checkout by `build.rs`), which is the
//!   real reference for `Converter` behaviour.
//!
//! `unsafe` is confined to this crate; `rs-charset` itself forbids it.

use std::ffi::{c_char, c_int, c_void, CStr, CString};

extern "C" {
    fn iconv_open(tocode: *const c_char, fromcode: *const c_char) -> *mut c_void;
    fn iconv(
        cd: *mut c_void,
        inbuf: *mut *mut c_char,
        inbytesleft: *mut usize,
        outbuf: *mut *mut c_char,
        outbytesleft: *mut usize,
    ) -> usize;
    fn iconv_close(cd: *mut c_void) -> c_int;
    fn __errno_location() -> *mut c_int;

    fn shim_error() -> *const c_char;
    fn shim_new(current_code: *const c_char) -> *mut c_void;
    fn shim_free(a: *mut c_void);
    fn shim_conv_from(a: *mut c_void, cs: *const c_char, best_effort: c_int) -> *mut c_void;
    fn shim_conv_to(a: *mut c_void, cs: *const c_char, best_effort: c_int) -> *mut c_void;
    fn shim_set_opt(sc: *mut c_void, opt: c_int);
    fn shim_strncat_l(
        sc: *mut c_void,
        p: *const c_void,
        n: usize,
        out: *mut *mut u8,
        outlen: *mut usize,
    ) -> c_int;
    fn shim_buf_free(p: *mut c_void);
    fn setlocale(category: c_int, locale: *const c_char) -> *const c_char;
}

const EILSEQ: i32 = 84;
const EINVAL: i32 = 22;
const E2BIG: i32 = 7;

/// Outcome of one `iconv()` run over a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconvErr {
    /// Whole input consumed.
    None,
    /// `EILSEQ`: invalid input or unmappable output character at `consumed`.
    Ilseq,
    /// `EINVAL`: incomplete multibyte sequence at the end of the input.
    Inval,
}

/// A glibc iconv descriptor.
pub struct Iconv {
    cd: *mut c_void,
    buf: Vec<u8>,
}

impl Iconv {
    /// `iconv_open(to, from)`; `None` when glibc does not know the pair.
    pub fn open(to: &str, from: &str) -> Option<Iconv> {
        let t = CString::new(to).ok()?;
        let f = CString::new(from).ok()?;
        // SAFETY: both pointers are valid NUL-terminated strings.
        let cd = unsafe { iconv_open(t.as_ptr(), f.as_ptr()) };
        if cd as isize == -1 {
            None
        } else {
            Some(Iconv {
                cd,
                buf: Vec::new(),
            })
        }
    }

    /// Convert as much of `input` as possible, appending to `out`. Returns the
    /// number of input bytes consumed and the reason it stopped. `E2BIG` is
    /// handled internally by growing the output.
    pub fn step(&mut self, input: &[u8], out: &mut Vec<u8>) -> (usize, IconvErr) {
        let mut consumed = 0usize;
        loop {
            let want = 4096.max(input.len() * 4 + 16);
            if self.buf.len() < want {
                self.buf.resize(want, 0);
            }
            let buf = &mut self.buf;
            let mut inp = input[consumed..].as_ptr() as *mut c_char;
            let mut inleft = input.len() - consumed;
            let start_left = inleft;
            let mut outp = buf.as_mut_ptr() as *mut c_char;
            let mut outleft = buf.len();
            // SAFETY: pointers/lengths describe live buffers; iconv only
            // reads `input` and writes within `buf`.
            let r = unsafe { iconv(self.cd, &mut inp, &mut inleft, &mut outp, &mut outleft) };
            // SAFETY: __errno_location is always valid.
            let errno = unsafe { *__errno_location() };
            let produced = buf.len() - outleft;
            out.extend_from_slice(&buf[..produced]);
            consumed += start_left - inleft;
            if r != usize::MAX {
                return (consumed, IconvErr::None);
            }
            match errno {
                EILSEQ => return (consumed, IconvErr::Ilseq),
                EINVAL => return (consumed, IconvErr::Inval),
                E2BIG => continue,
                e => panic!("unexpected iconv errno {e}"),
            }
        }
    }
}

impl Iconv {
    /// `iconv(cd, NULL, NULL, &out, &outleft)`: flush any buffered character
    /// and reset the conversion state; appends the flushed bytes to `out`.
    pub fn flush(&mut self, out: &mut Vec<u8>) {
        let mut buf = [0u8; 64];
        let mut outp = buf.as_mut_ptr() as *mut c_char;
        let mut outleft = buf.len();
        // SAFETY: a NULL inbuf asks iconv to flush into the valid output buffer.
        let r = unsafe {
            iconv(
                self.cd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut outp,
                &mut outleft,
            )
        };
        assert_ne!(r, usize::MAX, "iconv flush failed");
        out.extend_from_slice(&buf[..buf.len() - outleft]);
    }

    /// Reset conversion state, discarding any buffered output.
    pub fn reset(&mut self) {
        let mut sink = Vec::new();
        self.flush(&mut sink);
    }
}

impl Drop for Iconv {
    fn drop(&mut self) {
        // SAFETY: cd came from a successful iconv_open and is closed once.
        unsafe {
            iconv_close(self.cd);
        }
    }
}

// SAFETY: the descriptor is only used from one thread at a time through &mut self.
// through &mut self.
unsafe impl Send for Iconv {}

/// Set the process locale (e.g. "C.UTF-8"); test helper.
pub fn set_locale(name: &str) -> bool {
    let n = CString::new(name).unwrap();
    // SAFETY: valid C string; LC_ALL == 6 on glibc.
    unsafe { !setlocale(6, n.as_ptr()).is_null() }
}

/// SCONV_SET_OPT_* values from archive_string.h.
pub const OPT_UTF8_LIBARCHIVE2X: i32 = 1;
pub const OPT_NORMALIZATION_C: i32 = 2;
pub const OPT_NORMALIZATION_D: i32 = 4;

/// An `archive` object (only the string-conversion fields) from the C oracle.
pub struct CArchive {
    a: *mut c_void,
}

/// A C `struct archive_string_conv *`, owned by its [`CArchive`].
#[derive(Clone, Copy)]
pub struct CConv {
    sc: *mut c_void,
}

impl CArchive {
    /// `current_code` is the "locale" charset name used as the other side of
    /// every conversion (e.g. "UTF-8", "ANSI_X3.4-1968").
    pub fn new(current_code: &str) -> CArchive {
        let c = CString::new(current_code).unwrap();
        // SAFETY: valid C string; shim_new copies it.
        CArchive {
            a: unsafe { shim_new(c.as_ptr()) },
        }
    }

    /// `archive_string_conversion_from_charset`.
    pub fn conv_from(&mut self, charset: &str, best_effort: bool) -> Option<CConv> {
        let c = CString::new(charset).unwrap();
        // SAFETY: valid archive and C string.
        let sc = unsafe { shim_conv_from(self.a, c.as_ptr(), best_effort as c_int) };
        (!sc.is_null()).then_some(CConv { sc })
    }

    /// `archive_string_conversion_to_charset`.
    pub fn conv_to(&mut self, charset: &str, best_effort: bool) -> Option<CConv> {
        let c = CString::new(charset).unwrap();
        // SAFETY: valid archive and C string.
        let sc = unsafe { shim_conv_to(self.a, c.as_ptr(), best_effort as c_int) };
        (!sc.is_null()).then_some(CConv { sc })
    }

    /// Last `archive_set_error` text recorded by the shim.
    pub fn last_error(&self) -> String {
        // SAFETY: shim_error returns a pointer to a static NUL-terminated buffer.
        unsafe { CStr::from_ptr(shim_error()).to_string_lossy().into_owned() }
    }
}

impl Drop for CArchive {
    fn drop(&mut self) {
        // SAFETY: frees the archive and every sconv it owns, once.
        unsafe { shim_free(self.a) }
    }
}

impl CConv {
    /// `archive_string_conversion_set_opt`.
    pub fn set_opt(&self, opt: i32) {
        // SAFETY: sc is live while its CArchive is.
        unsafe { shim_set_opt(self.sc, opt) }
    }

    /// `archive_strncat_l` into a fresh string; returns (result, bytes).
    /// The C converters keep iconv state in `sc`, so repeated calls observe
    /// the same cross-call state as libarchive.
    pub fn strncat_l(&self, input: &[u8]) -> (i32, Vec<u8>) {
        let mut buf = input.to_vec();
        buf.extend_from_slice(&[0, 0]);
        let mut out: *mut u8 = std::ptr::null_mut();
        let mut len = 0usize;
        // SAFETY: `buf` is readable for input.len() (+2 terminator bytes the C
        // may peek at for UTF-16); out/len are valid for writing.
        let r = unsafe {
            shim_strncat_l(
                self.sc,
                buf.as_ptr() as *const c_void,
                input.len(),
                &mut out,
                &mut len,
            )
        };
        // SAFETY: shim allocated len+2 bytes at out.
        let v = unsafe { std::slice::from_raw_parts(out, len).to_vec() };
        // SAFETY: out was malloc'ed by the shim.
        unsafe { shim_buf_free(out as *mut c_void) };
        (r, v)
    }
}
