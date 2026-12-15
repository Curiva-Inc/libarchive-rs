//! Random byte generator.
//!
//! C: libarchive/archive_random.c (`archive_random`, backed by
//! `arc4random_buf` or the bundled OpenBSD ARC4 generator seeded from
//! `/dev/urandom`).
//!
//! DEVIATION: when the platform offers a kernel CSPRNG the C asks it
//! directly (`arc4random_buf`); here the kernel is read through
//! `/dev/urandom`, which is the same source and needs no `unsafe`.  Only if
//! that device cannot be read do we fall back to the bundled ARC4 generator
//! (seeded from the clock and process id, exactly the C's last resort), so
//! `archive_random` never fails.

#[cfg(unix)]
use std::io::Read;
use std::sync::Mutex;

/// `ARCHIVE_OK`
const ARCHIVE_OK: i32 = 0;

const KEYSIZE: usize = 128;

struct Arc4 {
    i: u8,
    j: u8,
    s: [u8; 256],
    initialized: bool,
    stir_pid: u32,
    count: i32,
}

static ARC4: Mutex<Arc4> = Mutex::new(Arc4 {
    i: 0,
    j: 0,
    s: [0; 256],
    initialized: false,
    stir_pid: 0,
    count: 0,
});

/// Kernel randomness: `/dev/urandom` on Unix.
#[cfg(unix)]
fn os_random(rnd: &mut [u8]) -> bool {
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(rnd))
        .is_ok()
}

/// DEVIATION: the C build for Windows asks `BCryptGenRandom`/`RtlGenRandom`; std seeds every `RandomState` from the
/// same kernel source (`BCryptGenRandom`), so the keys of fresh `RandomState`s are used as the kernel entropy.
#[cfg(windows)]
fn os_random(rnd: &mut [u8]) -> bool {
    use std::hash::{BuildHasher, Hasher, RandomState};
    for chunk in rnd.chunks_mut(8) {
        let v = RandomState::new().build_hasher().finish().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
    true
}

impl Arc4 {
    // C: libarchive/archive_random.c:185 (arc4_init)
    fn init(&mut self) {
        for (n, v) in self.s.iter_mut().enumerate() {
            *v = n as u8;
        }
        self.i = 0;
        self.j = 0;
    }

    // C: libarchive/archive_random.c:196 (arc4_addrandom)
    fn addrandom(&mut self, dat: &[u8]) {
        self.i = self.i.wrapping_sub(1);
        for n in 0..256 {
            self.i = self.i.wrapping_add(1);
            let si = self.s[usize::from(self.i)];
            self.j = self.j.wrapping_add(si).wrapping_add(dat[n % dat.len()]);
            self.s[usize::from(self.i)] = self.s[usize::from(self.j)];
            self.s[usize::from(self.j)] = si;
        }
        self.j = self.i;
    }

    // C: libarchive/archive_random.c:210 (arc4_stir)
    fn stir(&mut self) {
        let mut rnd = [0u8; KEYSIZE];
        if !self.initialized {
            self.init();
            self.initialized = true;
        }
        let done = os_random(&mut rnd);
        if !done {
            // Last resort: clock and pid.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            let mut seed = Vec::with_capacity(20);
            seed.extend_from_slice(&now.as_secs().to_le_bytes());
            seed.extend_from_slice(&now.subsec_nanos().to_le_bytes());
            seed.extend_from_slice(&std::process::id().to_le_bytes());
            for (n, b) in rnd.iter_mut().enumerate() {
                *b = seed[n % seed.len()];
            }
        }
        self.addrandom(&rnd);

        // Discard early keystream, as per the C.
        for _ in 0..3072 {
            let _ = self.getbyte();
        }
        self.count = 1_600_000;
    }

    // C: libarchive/archive_random.c:246 (arc4_stir_if_needed)
    fn stir_if_needed(&mut self) {
        let pid = std::process::id();
        if self.count <= 0 || !self.initialized || self.stir_pid != pid {
            self.stir_pid = pid;
            self.stir();
        }
    }

    // C: libarchive/archive_random.c:257 (arc4_getbyte)
    fn getbyte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        let si = self.s[usize::from(self.i)];
        self.j = self.j.wrapping_add(si);
        let sj = self.s[usize::from(self.j)];
        self.s[usize::from(self.i)] = sj;
        self.s[usize::from(self.j)] = si;
        self.s[usize::from(si.wrapping_add(sj))]
    }

    // C: libarchive/archive_random.c:270 (la_arc4random_buf)
    fn random_buf(&mut self, buf: &mut [u8]) {
        self.stir_if_needed();
        let mut n = buf.len();
        while n > 0 {
            n -= 1;
            self.count -= 1;
            if self.count <= 0 {
                self.stir();
            }
            buf[n] = self.getbyte();
        }
    }
}

/// Fill `buf` with random bytes.  Always returns `ARCHIVE_OK` (0).
// C: libarchive/archive_random.c:85 (archive_random)
pub fn archive_random(buf: &mut [u8]) -> i32 {
    if buf.is_empty() {
        return ARCHIVE_OK;
    }
    let from_kernel = os_random(buf);
    if !from_kernel {
        let mut g = ARC4.lock().unwrap_or_else(|e| e.into_inner());
        g.random_buf(buf);
    }
    ARCHIVE_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_and_differs() {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        assert_eq!(archive_random(&mut a), 0);
        assert_eq!(archive_random(&mut b), 0);
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 64]);
        assert_eq!(archive_random(&mut []), 0);
    }

    #[test]
    fn arc4_fallback_works() {
        let mut g = Arc4 {
            i: 0,
            j: 0,
            s: [0; 256],
            initialized: false,
            stir_pid: 0,
            count: 0,
        };
        let mut a = [0u8; 300];
        g.random_buf(&mut a);
        assert_ne!(a[..16], a[16..32]);
    }
}
