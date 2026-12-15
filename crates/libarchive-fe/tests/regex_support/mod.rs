//! glibc `regcomp`/`regexec` oracle for the differential tests. The only `unsafe` of the regex
//! tests lives here.
#![allow(dead_code)]

use libarchive_fe::regex::{Regex, REG_EXTENDED, REG_ICASE, REG_NEWLINE, REG_NOTBOL, REG_NOTEOL};
use std::os::raw::{c_char, c_int};

#[repr(C)]
#[derive(Clone, Copy)]
struct RegMatch {
    rm_so: i32,
    rm_eo: i32,
}

extern "C" {
    fn regcomp(preg: *mut u64, pattern: *const c_char, cflags: c_int) -> c_int;
    fn regexec(
        preg: *const u64,
        string: *const c_char,
        nmatch: usize,
        pmatch: *mut RegMatch,
        eflags: c_int,
    ) -> c_int;
    fn regerror(errcode: c_int, preg: *const u64, errbuf: *mut c_char, errbuf_size: usize)
        -> usize;
    fn regfree(preg: *mut u64);
}

/// glibc `regex_t` (64 bytes on aarch64/x86-64 glibc): an over-sized, 8-byte aligned buffer.
pub struct CRegex {
    buf: Box<[u64; 32]>,
}

impl Drop for CRegex {
    fn drop(&mut self) {
        // SAFETY: `buf` holds a regex_t that a successful regcomp initialised and that has not
        // been freed yet (Drop runs once).
        unsafe { regfree(self.buf.as_mut_ptr()) }
    }
}

pub fn c_compile(pattern: &[u8], cflags: u32) -> Result<CRegex, (i32, String)> {
    let mut cpat: Vec<u8> = pattern.to_vec();
    cpat.push(0);
    let mut re = CRegex {
        buf: Box::new([0; 32]),
    };
    // SAFETY: `cpat` is NUL terminated, `re.buf` is larger than regex_t and 8-byte aligned.
    let r = unsafe {
        regcomp(
            re.buf.as_mut_ptr(),
            cpat.as_ptr() as *const c_char,
            cflags as c_int,
        )
    };
    if r != 0 {
        let mut msg = vec![0u8; 256];
        // SAFETY: `msg` is a writable 256 byte buffer; regerror NUL-terminates within its size.
        unsafe {
            regerror(
                r,
                re.buf.as_ptr(),
                msg.as_mut_ptr() as *mut c_char,
                msg.len(),
            );
        }
        let end = msg.iter().position(|&b| b == 0).unwrap_or(msg.len());
        msg.truncate(end);
        // A failed regcomp leaves nothing to free: forget the buffer.
        std::mem::forget(re);
        return Err((r, String::from_utf8_lossy(&msg).into_owned()));
    }
    Ok(re)
}

pub fn c_exec(re: &CRegex, text: &[u8], eflags: u32) -> Option<[(i32, i32); 10]> {
    let mut t: Vec<u8> = text.to_vec();
    t.push(0);
    let mut m = [RegMatch {
        rm_so: -2,
        rm_eo: -2,
    }; 10];
    // SAFETY: `re` was compiled by regcomp, `t` is NUL terminated, `m` has 10 entries.
    let r = unsafe {
        regexec(
            re.buf.as_ptr(),
            t.as_ptr() as *const c_char,
            10,
            m.as_mut_ptr(),
            eflags as c_int,
        )
    };
    if r != 0 {
        return None;
    }
    let mut out = [(0, 0); 10];
    for i in 0..10 {
        out[i] = (m[i].rm_so, m[i].rm_eo);
    }
    Some(out)
}

pub const MODES: [u32; 6] = [
    0,
    REG_EXTENDED,
    REG_ICASE,
    REG_EXTENDED | REG_ICASE,
    REG_NEWLINE,
    REG_EXTENDED | REG_NEWLINE,
];

/// Compare compile result and exec result of one case; `Err(description)` on disagreement.
pub fn compare(pattern: &[u8], cflags: u32, text: &[u8], eflags: u32) -> Result<(), String> {
    let c = c_compile(pattern, cflags);
    let r = Regex::compile(pattern, cflags);
    let desc = || {
        format!(
            "pattern={:?} cflags={} text={:?} eflags={}",
            String::from_utf8_lossy(pattern),
            cflags,
            String::from_utf8_lossy(text),
            eflags
        )
    };
    match (c, r) {
        (Err((code, msg)), Err(e)) => {
            if code as u32 != e.code() || msg != e.message() {
                return Err(format!(
                    "{} : error C={} {:?} Rust={} {:?}",
                    desc(),
                    code,
                    msg,
                    e.code(),
                    e.message()
                ));
            }
            Ok(())
        }
        (Ok(_), Err(e)) => Err(format!(
            "{} : C compiles, Rust error {} {:?}",
            desc(),
            e.code(),
            e.message()
        )),
        (Err((code, msg)), Ok(_)) => Err(format!(
            "{} : C error {} {:?}, Rust compiles",
            desc(),
            code,
            msg
        )),
        (Ok(cre), Ok(rre)) => {
            let cm = c_exec(&cre, text, eflags);
            let rm = rre.exec(text, 10, eflags);
            let rm_c: Option<[(i32, i32); 10]> = rm.map(|v| {
                let mut a = [(-1, -1); 10];
                for (i, x) in v.iter().enumerate() {
                    if let Some((s, e)) = x {
                        a[i] = (*s as i32, *e as i32);
                    }
                }
                a
            });
            if cm != rm_c {
                return Err(format!("{} : exec C={:?} Rust={:?}", desc(), cm, rm_c));
            }
            Ok(())
        }
    }
}

/// Run `compare` and also print nothing on success.
pub fn flag_names(cflags: u32) -> &'static str {
    match cflags {
        0 => "BRE",
        1 => "ERE",
        2 => "BRE|ICASE",
        3 => "ERE|ICASE",
        4 => "BRE|NEWLINE",
        5 => "ERE|NEWLINE",
        _ => "?",
    }
}

pub const EFLAGS: [u32; 4] = [0, REG_NOTBOL, REG_NOTEOL, REG_NOTBOL | REG_NOTEOL];
