//! HMAC (RFC 2104). C: libarchive/archive_hmac.c (`archive_hmac_sha1_*`),
//! generalised over the digest so HMAC-SHA256 (rar5, 7zip key schemes) is
//! available too.

use crate::{Digest, Sha1, Sha256};

/// HMAC keyed state. Cloning a keyed context is cheap and is what PBKDF2
/// relies on.
#[derive(Clone)]
pub struct Hmac<D: Digest> {
    inner: D,
    outer: D,
    inner0: D,
    outer0: D,
}

pub type HmacSha1 = Hmac<Sha1>;
pub type HmacSha256 = Hmac<Sha256>;

impl<D: Digest> Hmac<D> {
    /// C: `archive_hmac_sha1_init`. Any key length is accepted (a key longer
    /// than the block size is hashed first, per RFC 2104).
    pub fn new(key: &[u8]) -> Self {
        let mut block = [0u8; 128];
        let block = &mut block[..D::BLOCK_LEN];
        if key.len() > D::BLOCK_LEN {
            let h = D::digest(key);
            block[..D::OUTPUT_LEN].copy_from_slice(h.as_ref());
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0u8; 128];
        let mut opad = [0u8; 128];
        for i in 0..D::BLOCK_LEN {
            ipad[i] = block[i] ^ 0x36;
            opad[i] = block[i] ^ 0x5c;
        }
        let mut inner0 = D::new();
        inner0.update(&ipad[..D::BLOCK_LEN]);
        let mut outer0 = D::new();
        outer0.update(&opad[..D::BLOCK_LEN]);
        Hmac {
            inner: inner0.clone(),
            outer: outer0.clone(),
            inner0,
            outer0,
        }
    }

    /// C: `archive_hmac_sha1_update`.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// C: `archive_hmac_sha1_final`. Rearms the context with the same key so
    /// it can be used for another message.
    pub fn finalize(&mut self) -> D::Output {
        let ih = self.inner.finalize();
        self.outer.update(ih.as_ref());
        let out = self.outer.finalize();
        self.reset();
        out
    }

    /// Restart with the same key.
    pub fn reset(&mut self) {
        self.inner = self.inner0.clone();
        self.outer = self.outer0.clone();
    }

    /// One-shot convenience.
    pub fn mac(key: &[u8], data: &[u8]) -> D::Output {
        let mut h = Self::new(key);
        h.update(data);
        h.finalize()
    }
}
