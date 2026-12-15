//! Pure-Rust port of the cryptographic support libarchive v3.8.4 needs:
//! `archive_digest.c` (MD5, SHA-1, SHA-2, RIPEMD-160), `archive_hmac.c`
//! (HMAC), `archive_cryptor.c` (PBKDF2, AES and the WinZip AES-CTR
//! construction) and the in-tree BLAKE2s/BLAKE2sp reference code.
//!
//! The digests follow the C "init / update / final" shape: construct (or
//! [`Digest::init`]) a context, feed it with `update`, then `finalize`.

#![forbid(unsafe_code)]

mod buffer;

pub mod aes;
pub mod blake2;
pub mod hmac;
pub mod md5;
pub mod pbkdf2;
pub mod rmd160;
pub mod sha1;
pub mod sha2;

pub use aes::{Aes, AesCtrLe, InvalidKeyLength};
pub use hmac::{Hmac, HmacSha1, HmacSha256};
pub use md5::Md5;
pub use rmd160::Rmd160;
pub use sha1::Sha1;
pub use sha2::{Sha224, Sha256, Sha384, Sha512};

/// A streaming message digest.
pub trait Digest: Clone {
    /// Internal block size in bytes (HMAC needs it).
    const BLOCK_LEN: usize;
    /// Digest size in bytes.
    const OUTPUT_LEN: usize;
    /// Fixed-size output array type.
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy;

    /// A freshly initialised context (`archive_*_init`).
    fn new() -> Self;
    /// Absorb more input (`archive_*_update`).
    fn update(&mut self, data: &[u8]);
    /// Produce the digest (`archive_*_final`). The context must be
    /// re-initialised with [`Digest::init`] before reuse.
    fn finalize(&mut self) -> Self::Output;

    /// Reset to the initial state (`archive_*_init` on an existing context).
    fn init(&mut self) {
        *self = Self::new();
    }

    /// One-shot convenience.
    fn digest(data: &[u8]) -> Self::Output {
        let mut d = Self::new();
        d.update(data);
        d.finalize()
    }
}

/// Compare two byte strings without an early exit on the first difference.
/// Different lengths compare unequal.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= x ^ y;
    }
    std::hint::black_box(acc) == 0
}
