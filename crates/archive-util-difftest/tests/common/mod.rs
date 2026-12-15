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
