//! Shared helpers for the differential tests.
#![allow(dead_code)]

use std::ffi::{c_char, c_int, c_void};

/// xorshift64* PRNG (no third-party crates allowed).
pub struct Rng(pub u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform in `0..n` (n > 0).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn range(&mut self, lo: i64, hi: i64) -> i64 {
        lo + self.below((hi - lo + 1) as u64) as i64
    }
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
    pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len() as u64) as usize]
    }
}

extern "C" {
    pub fn shim_set_tz(tz: *const c_char);
    pub fn free(p: *mut c_void);
}

/// Set (or unset) `TZ` for the C library.
pub fn set_c_tz(tz: Option<&str>) {
    match tz {
        Some(t) => {
            let c = std::ffi::CString::new(t).unwrap();
            // SAFETY: valid NUL-terminated string; the shim copies it into the environment.
            unsafe { shim_set_tz(c.as_ptr()) }
        }
        // SAFETY: NULL is documented to unset TZ.
        None => unsafe { shim_set_tz(std::ptr::null()) },
    }
}

pub type CInt = c_int;

/// `TZ` is process-global state in the C library: every test that changes it
/// holds this lock for its whole duration.
pub fn tz_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// The C PPMd shim arms a process-wide `alarm`; tests that use it serialise.
pub fn ppmd_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Minimal `uudecode` of a libarchive `.uu` test file.
pub fn uudecode(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut on = false;
    for line in text.split(|&b| b == b'\n') {
        if line.starts_with(b"begin ") {
            on = true;
            continue;
        }
        if line.starts_with(b"end") {
            break;
        }
        if !on || line.is_empty() {
            continue;
        }
        let d = |c: u8| (c.wrapping_sub(32)) & 0x3f;
        let n = d(line[0]) as usize;
        let mut chunk = Vec::new();
        for q in line[1..].chunks(4) {
            let g = |i: usize| q.get(i).map_or(0, |&c| d(c));
            chunk.push(g(0) << 2 | g(1) >> 4);
            chunk.push(g(1) << 4 | g(2) >> 2);
            chunk.push(g(2) << 6 | g(3));
        }
        chunk.truncate(n);
        out.extend_from_slice(&chunk);
    }
    out
}

/// Path of a file in the libarchive `test/` directory (sibling of the C
/// source directory build.rs compiles).
pub fn test_file(name: &str) -> std::path::PathBuf {
    let src = std::env::var("LIBARCHIVE_SRC")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default())
                .join("curiva/libarchive-rs-oracle-src/libarchive/libarchive")
        });
    src.join("test").join(name)
}
