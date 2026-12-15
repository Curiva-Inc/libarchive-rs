//! PBKDF2 (RFC 8018). C: libarchive/archive_cryptor.c (`pbkdf2_sha1`, which
//! calls `PKCS5_PBKDF2_HMAC_SHA1`); generalised over the digest.

use crate::hmac::Hmac;
use crate::{Digest, Sha1, Sha256};

/// Derive `out.len()` bytes. Returns false (leaving `out` untouched) for a
/// zero iteration count, which OpenSSL 3 rejects as well.
pub fn pbkdf2_hmac<D: Digest>(password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) -> bool {
    if rounds == 0 {
        return false;
    }
    let keyed = Hmac::<D>::new(password);
    for (idx, chunk) in out.chunks_mut(D::OUTPUT_LEN).enumerate() {
        let mut h = keyed.clone();
        h.update(salt);
        h.update(&((idx as u32).wrapping_add(1)).to_be_bytes());
        let mut u = h.finalize();
        let mut t = u;
        for _ in 1..rounds {
            // `finalize` re-arms `h` with the same key.
            h.update(u.as_ref());
            u = h.finalize();
            for (a, b) in t.as_mut().iter_mut().zip(u.as_ref()) {
                *a ^= b;
            }
        }
        chunk.copy_from_slice(&t.as_ref()[..chunk.len()]);
    }
    true
}

/// C: `archive_pbkdf2_sha1`.
pub fn pbkdf2_sha1(password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) -> bool {
    pbkdf2_hmac::<Sha1>(password, salt, rounds, out)
}

pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) -> bool {
    pbkdf2_hmac::<Sha256>(password, salt, rounds, out)
}
